//! The update worker: drive one queued package through the update
//! pipeline (branch, bump, clean, build, validate, audit, file).
//!
//! The worker follows `worker/brief.md`. For one queue entry it:
//!
//! 1. resolves the devel project (via the OBS public API),
//! 2. re-checks the deduplication rules (devel already has the version?
//!    open SR already targets the package?) — the queue entry may be
//!    stale, so the checks run again at dispatch time, fail-closed,
//! 3. resolves the branch project (the per-submission branch
//!    subproject the branch lives in: `home:{acting login}` — a
//!    configured `home_project` is accepted only when it names
//!    that same home — plus `:branches:<package>-<upstream
//!    version>` — one subproject per submission, holding only that
//!    one package; see `resolve_branch_project`),
//! 4. builds the [`UpdatePlan`] — the structured, validated plan for
//!    the update, including the one `.changes` entry and the SR
//!    description — and enforces the changelog rules (a security entry
//!    must name its CVE; see `docs/leap-and-cve.md`),
//! 5. builds the [`SrPayload`](geectl::obs::SrPayload) for the submission,
//! 6. executes the update steps through the [`UpdateExecutor`], and
//! 7. files the SR through the [`ObsGateway`](crate::obs_gateway::ObsGateway)
//!    (geectl's `SrFiling` behind it).
//!
//! A Leap entry takes a different path (`Worker::run_maintenance`):
//! the forge is routed by release (`Target::maintenance_route`, one
//! helper shared by the filing and the executor's branch step) — an
//! OBS incident for a release with a known update project (the
//! maintained instances are listed, the incident payload is built
//! from the matching instance), a Gitea pull request for a
//! git-maintained release (the pool repo and fix branch name the
//! target), and NotMaintained for anything else — and the update is
//! filed through the gateway's one maintenance operation (geectl's
//! unified maintenance submission behind it) instead of a submit
//! request. Before either arm, the SLE/SLFO membership of the
//! package in the Leap target is consulted (geectl's
//! `sle_membership` leaf): an SLE-base or SLFO package refuses
//! with the SLE-workflow / feature-request redirect named, and
//! an unjudgeable membership escalates — never a default to the
//! community Leap route. There is no devel project, no devel-version check, and
//! no open-SR check on that path — the open-incident dedup lives in
//! geectl's filing path.
//!
//! The update steps themselves (branch, bump, spec-cleaner, OBS build,
//! rpmcrab, adversarial audit) are performed by the executor. Only the
//! [`DryRunExecutor`] is shipped: in dry-run it logs the would-do steps
//! and returns `Planned`; in live mode it refuses, so an SR is filed
//! only on a plan that was actually executed. The live executor (the
//! agent/CI step, per `worker/brief.md`) is the remaining work. Filing a
//! live SR for an update that never happened would file a bogus request,
//! so the pipeline stops and escalates instead.
//!
//! Dry-run / live boundary: external steps go through
//! `DryRun::allow`, state mutations through the shadow state
//! gate. In dry-run the worker logs the full plan and the exact
//! SR payload and files nothing; the shadow queue entry stays
//! `pending`. In live mode (only reachable with a live executor)
//! the worker records the gate run for the completed plan and hands
//! the filing to the submitter queue (`ReadyToFile`): the worker
//! never files inline. The submitter files it, after re-checking
//! the gate stamp for the filing's exact tree.

use crate::abi_symbols::{
    MAX_JUDGED_SONAMES_PER_BINARY, MAX_LEG_DOWNLOAD_BYTES, MAX_LEG_EXTRACTED_BYTES,
    MAX_LEG_SYMBOL_BINARIES, MAX_TOTAL_ENTRIES, MAX_TOTAL_SYMBOL_BYTES, MAX_TOTAL_SYMBOLS,
    PreviousSymbols, SymbolSurface, abi_symbols_outcome, bounded_join, canonical_soname,
    canonical_sonames_bounded, symbol_name_bytes,
};
use crate::build_cycle::build_cycle_outcome;
use crate::config::PackageOverride;
use crate::cve::changelog_names_cve;
use crate::digest::{is_gate_tree_key, is_gate_tree_prefix};
use crate::dry_run::DryRun;
use crate::duplicated_binaries::{
    CandidateBinaries, PublishedBinaryRow, RepoListing, duplicated_binaries_outcome,
};
use crate::gates::{
    CheckOutcome, DaemonGateEvidence, GateCheck, GateRecord, GateVerdict, LegEvidence, PreviousAbi,
    RpmcrabRunner, SpecCleanerRunner, build_gate_outcome, daemon_adversarial_outcome,
    daemon_gate_outcomes, daemon_spec_notices_evidence, daemon_spec_notices_outcome, evaluate_gate,
    is_changes_file, is_non_abi_binary, is_rpmlintrc_file, is_spec_file, is_text_file,
    soname_abi_outcome, spec_cleaner_outcome, validate_changelog_snapshots,
};
use crate::grader::{DaemonGrader, GraderRequest};
pub use crate::live_executor::CompletionFile;
use crate::live_executor::{VERDICT_FILE, WorkdirReadError, read_workdir_file};
use crate::metrics::{Metrics, STAGE_DAEMON_GRADER, STAGE_SPAWN};
use crate::obs_gateway::{ObsGateway, is_missing_gitea_arm, ownership_outcome_for_owners};
use crate::provenance::EvidenceProvenance;
use crate::queue::{
    HandoffDecision, HandoffKind, HandoffProgress, HandoffRecord, OCR_REVIEW_STEP, PendingFiling,
    Queue, QueueEntry, SpawnRecord, StampIdentity, UpdateKind, now_unix,
};
use crate::rdeps::dropped_names;
use crate::scope::{
    RepositoryArm, ValidationContext, repository_arm, repository_identity, specified_repository,
};
use crate::signing_delta::SigningState;
use crate::target::{MaintenanceRoute, Target, sle_routing};
use crate::version::landed_at_or_past;
use crate::waits::{BuildMatrix, JudgedCellDisposition, judged_main_cells};
use geectl::changelog::{ExpectedRefs, PackageSnapshot, ValidateOptions};
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{GiteaMaintenanceBranchOptions, PrCreateOptions};
use geectl::obs::{
    CveId, MaintainedInstance, MaintenanceBranchOptions, MaintenanceIncidentPayload, PackageDeps,
    Repository, SrPayload,
};
use geectl::pull_request::MaintenanceTarget;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

/// The packager identity used for `.changes` entries (see
/// `worker/brief.md`).
pub const CHANGELOG_AUTHOR: &str = "Tomáš Chvátal <tomas.chvatal@gmail.com>";

/// The maintenance project a Leap incident targets on api.opensuse.org.
pub const MAINTENANCE_PROJECT: &str = "openSUSE:Maintenance";

/// The structured plan for updating one package: the steps from
/// `worker/brief.md`, as data. Built purely from the queue entry, the
/// devel project, and the branch project; executing it is the
/// executor's job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePlan {
    pub package: String,
    /// The review instance this entry's work belongs to (see
    /// `QueueEntry::instance`): the executor renders it into the
    /// handover file, so the watcher can heartbeat and collect
    /// against the right entry. Empty for plans built from
    /// entries written before the field existed (serde default).
    #[serde(default)]
    pub instance: String,
    pub factory_version: String,
    pub upstream_version: String,
    /// The collector that confirmed the upstream version.
    pub source: String,
    /// The devel project the SR targets (Factory only). None for a
    /// Leap plan: a maintenance incident has no devel project and no
    /// SR.
    pub devel_project: Option<String>,
    /// The devel package the SR targets (Factory only): the package
    /// name in the devel project, which can differ from the entry
    /// package after a rename. None for a Leap plan.
    pub devel_package: Option<String>,
    /// The per-submission branch subproject the branch lives in
    /// (`home:{login}:branches:<package>-<upstream version>` — one
    /// subproject per submission, holding only that one package; see
    /// `resolve_branch_project`). For a git-maintained Leap plan
    /// this is the candidate build project: the executor lands
    /// the scmsync package there and the filing carries it as
    /// its source project, so the submitter reads the candidate
    /// build matrix from it. None when it could not be resolved
    /// (no `home_project` in config and no acting login): the plan is
    /// still built and logged, but no SR payload can be built from it
    /// — an unresolved branch project is an error (see
    /// `payload_from_plan`): a payload with a made-up
    /// source project would file to the wrong place.
    pub branch_project: Option<String>,
    pub kind: UpdateKind,
    pub target: Target,
    /// The one `.changes` entry for this submission.
    pub changes_entry: String,
    /// The SR description text.
    pub description: String,
    /// The CVEs this submission claims to fix (empty for routine
    /// bumps). Carried so the SR payload can enforce the
    /// changelog-CVE rule at build time (see `payload_from_plan`).
    pub cves: Vec<CveId>,
    /// The `%check` CVE regression-test requirement, for security
    /// entries: add a test that fails on the unpatched code and passes
    /// with the fix, or document why none is feasible. Routine bumps
    /// carry None (no CVE, no regression test required).
    pub cve_regression_test: Option<String>,
    /// The dispatch intent's pre-assigned run id (see
    /// `DispatchIntent`): a spawning executor uses it as the
    /// spawn's run id instead of minting its own, so the
    /// durable intent recorded before the spawn names the
    /// container/handover/workdir the spawn creates. `None`
    /// for plans built without a dispatch intent (collect,
    /// tests, dry-run): the executor mints a fresh id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_run_id: Option<String>,
    /// The operating mode stamped at dispatch (see
    /// `crate::live_gate`): the broker scope carries it, so a
    /// mutating broker operation judges by the more
    /// restrictive of stamp and current gate. `None` for
    /// plans built without a dispatch stamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<crate::live_gate::LiveGate>,
    /// The coordinated-release batch this member plan belongs
    /// to, when the plan drives one member of a batch: the
    /// shared branch subproject is `branch_project`, and the
    /// brief carries the batch section. None for a solo plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<crate::batch::BatchPlanContext>,
}

/// The batch plan: the shared branch project, devel project
/// and release key, plus one member plan per package in
/// dependency order. Each member plan is the solo plan shape
/// with the batch branch project and batch context stamped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPlan {
    pub batch_id: String,
    pub devel_project: String,
    pub branch_project: Option<String>,
    pub factory_version: String,
    pub upstream_version: String,
    pub members: Vec<UpdatePlan>,
}

/// What one batch member drive needs beside the entry: the
/// resolved shared branch subproject and the batch context
/// the member plan carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchDrive {
    pub branch_project: String,
    pub context: crate::batch::BatchPlanContext,
}

/// The filing payload a plan carries: a submit request for Factory,
/// a maintenance target for Leap (OBS incident or Gitea pull
/// request, routed by release). The dispatcher treats both the
/// same (a filed id marks the entry done); only the worker builds
/// them — the submitter files them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilingPayload {
    Submit(SrPayload),
    Maintenance(MaintenanceTarget),
}

/// What the executor did with the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Execution {
    /// Dry-run: the steps were logged as would-do; nothing was executed.
    Planned,
    /// Live: the update steps were performed and the SR may be filed.
    /// The steps the executor attests it performed, and the OCR verdict
    /// it reported for the exact final diff. The verdict is mandatory
    /// in Completed: an executor that ran no grader reports no
    /// Completed, it errors instead — so a filing built from a Completed
    /// always carries a verdict. A verdict-less filing persisted from
    /// before verdicts became mandatory still reaches the submitter
    /// and drops as Stale for want of a verdict. The completion is
    /// a claim, not evidence: the gate recomputes every
    /// daemon-judgeable leg from the exact checked tree; the
    /// adversarial leg is the daemon grader's bound verdict,
    /// the spec-notices leg is the daemon's own rpmcrab run
    /// over the built RPMs it downloaded, and skill-scripts
    /// reads the attested branch+bump steps — a bare
    /// Completed with no attested steps leaves both
    /// Unknown, so the run stays NOT-PROVEN however clean the
    /// daemon legs read, and a forged GREEN claim recomputes
    /// RED or NOT-PROVEN on daemon evidence. The reported verdict is
    /// only a blocking signal (a NO-GO blocks): live filing
    /// rests on the daemon-run grader's verdict over the exact
    /// checked tree (see `crate::grader`), never on this claim.
    /// The evidence carries the executor's reported rpmcrab
    /// counters for the metrics ledger; the gate judges none
    /// of them.
    Completed(CompletedSteps, OcrVerdict, CompletedEvidence),
    /// Live: the update was handed to an agent backend, which
    /// runs the steps asynchronously. The spawn record carries
    /// the run id and the handover path (Muse) or the container
    /// (opencode); the entry stays parked with its lock held
    /// until the collect step finishes it (see
    /// [`WorkerOutcome::Started`]).
    Started { spawn: crate::queue::SpawnRecord },
}

/// Extra grader files: branch and target text maps, or the
/// unavailable reason when the daemon cannot stage them.
type GraderExtraFiles = Result<GraderStagedFiles, String>;

/// Why recording a gate run did not hand over a filing: a
/// daemon read/gate failure the caller escalates as a gate
/// failure, or the daemon grader's NO-GO verdict — already
/// recorded on the entry by the gate recorder — which the
/// caller escalates with the `ocr-review` handoff, exactly
/// like a worker NO-GO in collect. A NO-GO is never folded
/// into a gate error string: the verdict, its findings and
/// the streak reset are the record.
enum GateRecordFailure {
    Error(GeectlError),
    DaemonNoGo(Box<OcrVerdict>),
}

impl From<GeectlError> for GateRecordFailure {
    fn from(error: GeectlError) -> Self {
        GateRecordFailure::Error(error)
    }
}

/// The staged grader evidence beyond the snapshots: the
/// extra branch/target text, the target listing the diff
/// base names, and the changed files whose contents are not
/// staged, named for the grader brief.
#[derive(Debug, Default)]
pub struct GraderStagedFiles {
    pub extra_local: BTreeMap<String, String>,
    pub extra_target: BTreeMap<String, String>,
    /// The target listing (stamped-file filter applied), or
    /// `None` when the target names no package: a new package
    /// grades against an absent base, stated in the brief.
    pub base_files: Option<BTreeMap<String, String>>,
    /// Added/changed/deleted files whose contents are not
    /// staged, one `name (added|changed|deleted)` line each,
    /// plus changed files whose target side is not staged,
    /// named as such — never silently new.
    pub unstaged_changes: Vec<String>,
}

/// The evidence an executor reports beside its steps: the
/// rpmcrab counters and tool identity its validate run
/// reported, carried for the metrics ledger. The gate
/// judges none of it — the `spec-notices` leg is the
/// daemon's own rpmcrab run over the built RPMs it
/// downloaded, so fabricated clean counters prove nothing
/// and missing counters block nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompletedEvidence {
    pub rpmcrab_metrics: Option<crate::api_dto::RpmcrabMetricsDto>,
    /// The rpmcrab tool identity the counters came from
    /// (`rpmcrab <version>`, the program/version the JSON
    /// report names), or `None` when the completion carries
    /// none.
    pub rpmcrab_tool: Option<String>,
}

impl CompletedEvidence {
    /// Clean rpmcrab counters: the test executors' premise,
    /// like [`CompletedSteps::all`].
    pub fn clean() -> Self {
        Self {
            rpmcrab_tool: Some("rpmcrab 0.4.7".to_string()),
            rpmcrab_metrics: Some(crate::api_dto::RpmcrabMetricsDto {
                checks_run: 10,
                checks_skipped: 0,
                packages_parsed: 1,
                specfiles_parsed: 1,
                parse_failures: 0,
                findings_error: 0,
                findings_warning: 0,
                findings_info: 0,
                findings_filtered: 0,
            }),
        }
    }
}

/// The update steps an executor attests it performed (see
/// [`Execution::Completed`]): branch, bump, spec-cleaner, OBS
/// build, rpmcrab, and the adversarial audit — the step list the
/// [`UpdateExecutor`] trait promises. The claim decides only
/// the attested skill-scripts leg (branch+bump steps): the
/// adversarial leg is the daemon-run grader's bound verdict
/// and the spec-notices leg is the daemon's own rpmcrab run
/// over the built RPMs; every other leg is
/// daemon-computed from the exact tree, so an unattested or
/// forged step neither proves nor blocks them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletedSteps {
    /// The branch step ran (branched the package).
    pub branch: bool,
    /// The bump step ran (version bump + sources + services).
    pub bump: bool,
    /// The spec-cleaner step ran (full-mode clean + header,
    /// comments, patch tags).
    pub spec_cleaner: bool,
    /// The OBS build ran (`%prep` + the build itself).
    pub obs_build: bool,
    /// The rpmcrab step ran (spec notices).
    pub rpmcrab: bool,
    /// The adversarial-audit step ran.
    pub adversarial_audit: bool,
}

impl CompletedSteps {
    /// Every step attested: the claim a live executor reports only
    /// when it ran each step, and the test executors' premise.
    pub fn all() -> Self {
        Self {
            branch: true,
            bump: true,
            spec_cleaner: true,
            obs_build: true,
            rpmcrab: true,
            adversarial_audit: true,
        }
    }
}

/// The independent OCR verdict on the exact final diff: the grader's
/// verdict, bound to the gate-stamp tree key it judged. The executor
/// reports its claim with its [`CompletedSteps`] through the executor
/// return (see [`Execution::Completed`]) — a NO-GO claim blocks
/// before daemon grading or stamping, a GO claim proves
/// nothing — and [`WorkerOutcome::ReadyToFile`] carries the
/// daemon grader's verdict (deferred grading: the GO claim
/// capped attested, held only). The construction invariant:
/// a GO verdict carries zero lows — nits allowed
/// (see [`OcrVerdict::go_with_nits`]) — and a NO-GO verdict
/// carries at least one low (see [`OcrVerdict::no_go`]). The
/// fields are private so a verdict is only ever built through the
/// validated constructors or validated deserialization; a
/// contradictory verdict fails to load instead of failing later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OcrVerdictShape")]
pub struct OcrVerdict {
    /// GO / NO-GO.
    verdict: OcrVerdictKind,
    /// Graded lows and nits; zero lows on GO, at least one low on NO-GO.
    findings: Vec<OcrFinding>,
    /// The gate-stamp tree key the verdict judged.
    tree: String,
    /// The grader identity (OCR run id / reviewer).
    grader: String,
    /// The model that graded, when the grader is a model.
    model: Option<String>,
    /// Timestamp of the verdict (RFC 3339).
    at: String,
    /// Who stands behind the verdict. A grader-reported verdict
    /// is `attested`: the daemon recorded the claim, it did not
    /// run the grader. Legacy records and verdict files carry
    /// `unknown` until the daemon stamps them at record time; a
    /// verdict file claiming `proven` is capped to `attested`
    /// when recorded (see `Queue::record_ocr_verdict`).
    #[serde(default)]
    provenance: EvidenceProvenance,
    /// The daemon grader evidence this verdict judged, present
    /// only on a verdict the daemon itself ran and recorded
    /// through `Queue::record_daemon_ocr_verdict`: the tree,
    /// evidence digest, grader identity, tool and model. A
    /// worker-written verdict carrying this field is a forged
    /// claim — the attested recording path strips it and caps
    /// provenance, so it never files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    daemon_evidence: Option<crate::grader::DaemonGraderEvidence>,
}

/// The OCR verdict: GO (file) or NO-GO (refuse).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OcrVerdictKind {
    Go,
    NoGo,
}

/// One graded OCR finding: a low or a nit on the exact final diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OcrFinding {
    /// The file the finding is on.
    pub file: String,
    /// The line the finding is on.
    pub line: u32,
    /// The evidence: the diff hunk or the claim it contradicts.
    pub evidence: String,
    /// The grade: a low or a nit.
    pub grade: OcrGrade,
}

/// The grade of one OCR finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OcrGrade {
    Low,
    Nit,
}

/// Display only. A blocked completion without a filing must never supply gate proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcrSummary {
    pub verdict: OcrVerdict,
    pub truncated: bool,
}

impl OcrSummary {
    pub(crate) fn blocked(source: &OcrVerdict) -> Self {
        let mut summary = Self::bounded(source, true);
        summary.verdict.model = None;
        summary.verdict.at.clear();
        summary
    }

    pub(crate) fn bounded(source: &OcrVerdict, withhold: bool) -> Self {
        const LIMIT: usize = 50;
        let mut truncated = source.findings.len() > LIMIT;
        let mut clip = |s: &str, max: usize| {
            let mut value = if s.len() <= max {
                s.to_owned()
            } else {
                truncated = true;
                format!("{}…", &s[..s.floor_char_boundary(max)])
            };
            value.retain(|c| !display_control(c));
            value
        };
        // Keep a Low even if a long prefix of nits would hide the blocker.
        let mut selected: Vec<_> = source.findings.iter().take(LIMIT).collect();
        if source.kind() == OcrVerdictKind::NoGo
            && selected.iter().all(|f| f.grade == OcrGrade::Nit)
        {
            let low = source.findings.iter().find(|f| f.grade == OcrGrade::Low);
            if let (Some(last), Some(low)) = (selected.last_mut(), low) {
                *last = low;
            }
        }
        let findings = selected
            .into_iter()
            .map(|f| {
                let hide_file = sensitive_evidence(&f.file);
                OcrFinding {
                    file: if hide_file {
                        "[withheld]".into()
                    } else {
                        clip(&f.file, 512)
                    },
                    line: f.line,
                    grade: f.grade,
                    evidence: if withhold || hide_file || sensitive_evidence(&f.evidence) {
                        "[withheld]".into()
                    } else {
                        clip(&f.evidence, 1024)
                    },
                }
            })
            .collect();
        let grader = clip(source.grader(), 256);
        let verdict = OcrVerdict {
            verdict: source.kind(),
            findings,
            tree: clip(source.tree(), 256),
            grader: if grader.trim().is_empty() {
                "[unknown]".into()
            } else {
                grader
            },
            model: source.model().map(|m| clip(m, 256)),
            at: clip(source.at(), 128),
            // Display only: a summary never carries the daemon
            // evidence that makes a verdict proven, so it can
            // never supply filing proof.
            provenance: if source.provenance() == EvidenceProvenance::Proven {
                EvidenceProvenance::Attested
            } else {
                source.provenance()
            },
            daemon_evidence: None,
        };
        Self { verdict, truncated }
    }
}

fn display_control(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

// Scan before clipping: a disclosure marker may follow the excerpt it covers.
pub(crate) fn sensitive_evidence(text: &str) -> bool {
    let mut lower = text.to_ascii_lowercase();
    lower.retain(|c| !display_control(c));
    [
        "withheld",
        "redacted",
        "confidential",
        "sensitive",
        "embargo",
        "password",
        "secret",
        "token",
        "authorization:",
        "bearer ",
        "credential",
        "passwd",
        "api key",
        "private",
        "internal",
        "://",
        "api_key",
        "api-key",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

impl OcrVerdict {
    /// A GO verdict for `tree`: zero findings by construction, and
    /// the grader named — the same validation as the other
    /// constructors, so a GO without a grader cannot be built (a
    /// verdict that cannot name its grader cannot gate a filing).
    pub fn go(
        tree: String,
        grader: String,
        model: Option<String>,
        at: String,
    ) -> Result<Self, String> {
        let verdict = Self {
            verdict: OcrVerdictKind::Go,
            findings: Vec::new(),
            tree,
            grader,
            model,
            at,
            provenance: EvidenceProvenance::Attested,
            daemon_evidence: None,
        };
        verdict.validate()?;
        Ok(verdict)
    }

    /// A GO verdict for `tree` carrying only nits — the
    /// GO-with-nits shape — a GO carries zero lows, so a finding
    /// graded Low is refused.
    pub fn go_with_nits(
        tree: String,
        grader: String,
        model: Option<String>,
        at: String,
        findings: Vec<OcrFinding>,
    ) -> Result<Self, String> {
        let verdict = Self {
            verdict: OcrVerdictKind::Go,
            findings,
            tree,
            grader,
            model,
            at,
            provenance: EvidenceProvenance::Attested,
            daemon_evidence: None,
        };
        verdict.validate()?;
        Ok(verdict)
    }

    /// A NO-GO verdict for `tree` with the graded `findings`: the
    /// findings are what blocks filing, so a NO-GO carries the ones
    /// that do — an empty NO-GO gives the fix loop and the human
    /// nothing to act on. A NO-GO carries at least one Low: nits
    /// alone never block filing, so a NO-GO on nits alone is
    /// incoherent and refused.
    pub fn no_go(
        tree: String,
        grader: String,
        model: Option<String>,
        at: String,
        findings: Vec<OcrFinding>,
    ) -> Result<Self, String> {
        let verdict = Self {
            verdict: OcrVerdictKind::NoGo,
            findings,
            tree,
            grader,
            model,
            at,
            provenance: EvidenceProvenance::Attested,
            daemon_evidence: None,
        };
        verdict.validate()?;
        Ok(verdict)
    }

    /// The construction invariant: a GO carries
    /// zero Lows (nits allowed); a NO-GO carries at least one Low
    /// (nits may ride along). A verdict with no grader is refused
    /// at the same point: the grader identity is what the
    /// independence rule compares, so a verdict that cannot name
    /// its grader cannot gate a filing. The grader-vs-fixer
    /// comparison itself waits on the live executor supplying the
    /// fixer identity through the executor return; until then
    /// the gate enforces the identity is present.
    /// The single enforcement point — every constructor,
    /// deserialization, and `record_ocr_verdict` route through it;
    /// `go`'s findings invariant is vacuous by construction (zero
    /// findings), so the validation there is the grader check.
    pub fn validate(&self) -> Result<(), String> {
        if self.grader.trim().is_empty() {
            return Err(
                "an OCR verdict names its grader: a verdict with no grader cannot be proven independent"
                    .to_string(),
            );
        }
        match self.verdict {
            OcrVerdictKind::Go => {
                if self.findings.iter().any(|f| f.grade == OcrGrade::Low) {
                    return Err("a GO verdict carries no lows".to_string());
                }
            }
            OcrVerdictKind::NoGo => {
                if !self.findings.iter().any(|f| f.grade == OcrGrade::Low) {
                    return Err("a NO-GO verdict carries at least one low".to_string());
                }
            }
        }
        // Proven means the daemon ran the grader: the evidence
        // record must be present, well-formed, and name this
        // verdict's tree and grader. Evidence without proven
        // provenance is a claim dressing itself as proof and
        // is refused wherever it is read; the attested
        // recording path strips it before storage.
        match (&self.daemon_evidence, self.provenance) {
            (Some(evidence), EvidenceProvenance::Proven) => {
                evidence.validate()?;
                if evidence.tree != self.tree || evidence.grader != self.grader {
                    return Err(
                        "daemon grader evidence does not name this verdict's tree and grader"
                            .to_string(),
                    );
                }
            }
            (Some(_), _) => {
                return Err(
                    "daemon grader evidence without proven provenance proves nothing".to_string(),
                );
            }
            (None, EvidenceProvenance::Proven) => {
                return Err("a proven OCR verdict carries its daemon grader evidence".to_string());
            }
            (None, _) => {}
        }
        Ok(())
    }

    /// The daemon grader evidence, on a daemon-run verdict.
    pub(crate) fn daemon_evidence(&self) -> Option<&crate::grader::DaemonGraderEvidence> {
        self.daemon_evidence.as_ref()
    }

    /// True only for a verdict the daemon itself graded:
    /// proven provenance with bound evidence naming this
    /// tree and grader. The one filing-proof predicate.
    pub fn is_daemon_proven(&self) -> bool {
        self.provenance == EvidenceProvenance::Proven
            && self.daemon_evidence.as_ref().is_some_and(|evidence| {
                evidence.validate().is_ok()
                    && evidence.tree == self.tree
                    && evidence.grader == self.grader
            })
    }

    /// This verdict bound to the daemon grader evidence that
    /// produced it: stamps `proven`. Only the daemon grader
    /// path calls this, on a verdict read from the staging
    /// workdir it created.
    pub(crate) fn with_daemon_evidence(
        mut self,
        evidence: crate::grader::DaemonGraderEvidence,
    ) -> Result<Self, String> {
        self.daemon_evidence = Some(evidence);
        self.provenance = EvidenceProvenance::Proven;
        self.validate()?;
        Ok(self)
    }

    /// The verdict kind: GO or NO-GO.
    pub fn kind(&self) -> OcrVerdictKind {
        self.verdict
    }

    /// The graded findings: zero lows on GO, at least one low on NO-GO.
    pub fn findings(&self) -> &[OcrFinding] {
        &self.findings
    }

    /// The gate-stamp tree key the verdict judged.
    pub fn tree(&self) -> &str {
        &self.tree
    }

    /// The grader identity (OCR run id / reviewer).
    pub fn grader(&self) -> &str {
        &self.grader
    }

    /// The model that graded, when the grader is a model.
    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    /// Timestamp of the verdict (RFC 3339).
    pub fn at(&self) -> &str {
        &self.at
    }

    /// Who stands behind the verdict (see the field docs).
    pub fn provenance(&self) -> EvidenceProvenance {
        self.provenance
    }

    /// This verdict with its provenance stamped by the daemon
    /// recording it. Recording caps a grader-reported verdict at
    /// `attested`: only a grader the daemon itself ran could
    /// stamp `proven`, through a recording path that proves it.
    pub(crate) fn with_provenance(mut self, provenance: EvidenceProvenance) -> Self {
        self.provenance = provenance;
        if provenance != EvidenceProvenance::Proven {
            // Capping provenance strips the daemon evidence: a
            // worker-written verdict claiming proven evidence
            // records as the attested claim it is.
            self.daemon_evidence = None;
        }
        self
    }
}

/// The skill's review verdict kinds: the changes-review agent
/// (the adversarial review of the daemon's own change) is binary
/// PASS/BLOCK; the incoming-review agent (the text-only review
/// of one contributor's submission) is ternary
/// PASS/FIXABLE/BLOCK. Both write a verdict file whose first
/// line names the kind and the tree key it judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillVerdictKind {
    Pass,
    Fixable,
    Block,
}

impl SkillVerdictKind {
    /// The skill's spelling of this kind: the first token of a
    /// verdict file's first line.
    pub fn as_str(&self) -> &'static str {
        match self {
            SkillVerdictKind::Pass => "PASS",
            SkillVerdictKind::Fixable => "FIXABLE",
            SkillVerdictKind::Block => "BLOCK",
        }
    }
}

/// Which skill agent wrote the verdict: it names the grader the
/// mapped sidecar carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillVerdictSource {
    /// `agents/changes-review.md`: the adversarial review of the
    /// daemon's own change. First line
    /// `PASS — tree <key12> — <reason>` or `BLOCK — tree <key12>`.
    ChangesReview,
    /// `agents/incoming-review.md`: the text-only review of one
    /// contributor's submission. First line
    /// `PASS|FIXABLE|BLOCK <id> key <sha256>`.
    IncomingReview,
}

impl SkillVerdictSource {
    /// The grader identity a verdict mapped from this source
    /// carries: the skill agent, not a person or a model run, so
    /// the mapped sidecar can never pass a Muse run's grader
    /// binding (`merge_muse_verdict` requires
    /// `muse-ocr-delegate:<run_id>`) — the mapping feeds the
    /// queue's verdict leg (`record_ocr_verdict`), never a Muse
    /// run's sidecar.
    pub fn grader(&self) -> &'static str {
        match self {
            SkillVerdictSource::ChangesReview => "skill-changes-review",
            SkillVerdictSource::IncomingReview => "skill-incoming-review",
        }
    }
}

/// The longest evidence one carried finding keeps: a skill
/// verdict's comment can run long, and a finding's evidence
/// rides into handoff reasons — overlong evidence is cut with
/// a marker, never silently dropped.
const SKILL_FINDING_EVIDENCE_CAP: usize = 2000;

/// A parsed skill review verdict file: the kind, the tree key it
/// names, and the findings it carries, already in sidecar form.
/// The formats are read from the pinned skill version
/// (Dockerfile `PACKAGING_SKILL_TAG`; a pin bump must re-check
/// the first-line shapes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillVerdict {
    kind: SkillVerdictKind,
    /// The tree key the verdict names: the full 64-hex key
    /// (incoming-review `key <sha256>`) or the 12-or-more-hex
    /// prefix (changes-review `tree <key12>`).
    named_key: String,
    source: SkillVerdictSource,
    /// The blockers, one finding each: a blocker naming a
    /// `file:line` is located there; any other blocker is
    /// located in the verdict file itself, at the line where its
    /// list item starts, so the fix loop can find it without
    /// inventing a code location. Every finding is a Low: a
    /// blocker is what blocks filing.
    findings: Vec<OcrFinding>,
}

impl SkillVerdict {
    /// The verdict kind: PASS, FIXABLE or BLOCK.
    pub fn kind(&self) -> SkillVerdictKind {
        self.kind
    }

    /// The tree key the verdict names (full key or prefix).
    pub fn named_key(&self) -> &str {
        &self.named_key
    }

    /// Which skill agent wrote the verdict.
    pub fn source(&self) -> SkillVerdictSource {
        self.source
    }

    /// The findings the verdict carries.
    pub fn findings(&self) -> &[OcrFinding] {
        &self.findings
    }

    /// Map this skill verdict onto the verdict sidecar
    /// (`OcrVerdict`) for `tree` — the full 64-hex gate key the
    /// verdict must bind: PASS→Go, FIXABLE→NoGo, BLOCK→NoGo,
    /// findings carried. Only list items are findings: the
    /// reviewer's prose comment is not carried, so a PASS whose
    /// file carries only a comment maps to a Go with zero
    /// findings. FIXABLE is a NoGo, not a Go: it is not
    /// a PASS, and the skill's accept-with-holds flow is a human
    /// accept path, not a file path — the findings say what to
    /// fix, and the run files only on a Go. The verdict's named
    /// key must be `tree` itself or a prefix of it (12 or more
    /// hex chars), else the mapping refuses: a verdict for
    /// another tree never binds this filing. A PASS carrying
    /// findings, or a FIXABLE/BLOCK carrying none, is
    /// contradictory and refused — a NO-GO with nothing to act
    /// on, or a PASS that lists blockers, fails the mapping
    /// instead of filing on it. `at` is the grading time
    /// (RFC 3339); the mapped verdict carries no model.
    pub fn to_ocr_verdict(&self, tree: &str, at: &str) -> Result<OcrVerdict, String> {
        if !valid_gate_stamp_tree(tree) {
            return Err(format!("gate tree {tree:?} is not a 64-hex gate key"));
        }
        if !is_gate_tree_prefix(&self.named_key) || !tree.starts_with(&self.named_key) {
            return Err(format!(
                "skill verdict names tree {} but the gate tree is {}",
                self.named_key, tree
            ));
        }
        match self.kind {
            SkillVerdictKind::Pass => {
                if !self.findings.is_empty() {
                    return Err(
                        "skill PASS verdict carries findings: a PASS lists no blockers".to_string(),
                    );
                }
                OcrVerdict::go(
                    tree.to_string(),
                    self.source.grader().to_string(),
                    None,
                    at.to_string(),
                )
            }
            SkillVerdictKind::Fixable | SkillVerdictKind::Block => {
                if self.findings.is_empty() {
                    return Err(format!(
                        "skill {} verdict carries no findings: a NO-GO needs at least one low",
                        self.kind.as_str()
                    ));
                }
                OcrVerdict::no_go(
                    tree.to_string(),
                    self.source.grader().to_string(),
                    None,
                    at.to_string(),
                    self.findings.clone(),
                )
            }
        }
    }
}

/// Parse a skill review verdict file (`text`) into its kind, the
/// tree key it names, and its findings. `source_file` names the
/// file the verdict was read from: findings the verdict does not
/// locate at a `file:line` are located there, at the line where
/// their list item starts. The first non-empty line is the
/// verdict line, in either skill format (changes-review
/// `PASS — tree <key12> — <reason>` / `BLOCK — tree <key12>`,
/// or incoming-review `PASS|FIXABLE|BLOCK <id> key <sha256>`);
/// any other first line is refused, never guessed. Only list
/// items are findings — a numbered blocker or a `-` bullet; the
/// reviewer's prose comment (the lead, the closing line) is not
/// carried, so a PASS with a comment maps to a Go with zero
/// findings.
pub fn parse_skill_verdict(text: &str, source_file: &str) -> Result<SkillVerdict, String> {
    let all: Vec<&str> = text.lines().collect();
    let verdict_idx = all
        .iter()
        .position(|line| !line.trim().is_empty())
        .ok_or_else(|| "skill verdict file is empty".to_string())?;
    let first = all[verdict_idx].trim();
    let kind = parse_skill_verdict_kind(first)?;
    let (named_key, source) = parse_skill_verdict_key(first)?;
    let body: Vec<(u32, &str)> = all[verdict_idx + 1..]
        .iter()
        .enumerate()
        .map(|(i, line)| ((verdict_idx + 2 + i) as u32, *line))
        .collect();
    let findings = skill_verdict_findings(&body, source_file);
    Ok(SkillVerdict {
        kind,
        named_key,
        source,
        findings,
    })
}

/// The kind a skill verdict file's first line names: the first
/// token, `PASS`, `FIXABLE` or `BLOCK`. Anything else is refused.
fn parse_skill_verdict_kind(first: &str) -> Result<SkillVerdictKind, String> {
    let first_token = first.split_whitespace().next().unwrap_or("");
    match first_token {
        "PASS" => Ok(SkillVerdictKind::Pass),
        "FIXABLE" => Ok(SkillVerdictKind::Fixable),
        "BLOCK" => Ok(SkillVerdictKind::Block),
        _ => Err(format!(
            "skill verdict first line names no verdict: {first:?}"
        )),
    }
}

/// The tree key a skill verdict file's first line names, and
/// which skill agent wrote it: incoming-review names the full
/// key (`key <sha256>`); changes-review names the gate's GREEN
/// prefix (`tree <key12>`). A line naming neither is refused.
fn parse_skill_verdict_key(first: &str) -> Result<(String, SkillVerdictSource), String> {
    let tokens: Vec<&str> = first.split_whitespace().collect();
    for window in tokens.windows(2) {
        if window[0] == "key" && is_gate_tree_key(window[1]) {
            return Ok((window[1].to_string(), SkillVerdictSource::IncomingReview));
        }
        if window[0] == "tree" && is_gate_tree_prefix(window[1]) {
            return Ok((window[1].to_string(), SkillVerdictSource::ChangesReview));
        }
    }
    Err(format!(
        "skill verdict first line names no tree key: {first:?}"
    ))
}

/// The findings a skill verdict's body carries, one per list
/// item: a numbered blocker (`1. ...`, `2. ...`) or a `-` bullet.
/// A blocker naming a `file:line` is located there; any other
/// item is located in the verdict file itself, at the line where
/// its list item starts, so the fix loop can find it without
/// inventing a code location. Prose is the reviewer's comment,
/// not a blocker, and is not carried. Every finding is a Low:
/// a blocker is what blocks filing.
fn skill_verdict_findings(body: &[(u32, &str)], source_file: &str) -> Vec<OcrFinding> {
    let items = split_skill_verdict_items(body);
    items
        .iter()
        .map(|(line_no, item)| {
            let (file, line) =
                locate_skill_finding(item).unwrap_or_else(|| (source_file.to_string(), *line_no));
            OcrFinding {
                file,
                line,
                evidence: cap_skill_finding_evidence(item),
                grade: OcrGrade::Low,
            }
        })
        .collect()
}

/// Split a skill verdict body into items: a line starting a
/// numbered item (`1. `, `1) `) or a bullet (`- `, `* `) starts a
/// new item; a non-empty line that follows one with no blank
/// line between continues it; any other line is the reviewer's
/// comment and is not carried. A blank line closes the current
/// item. A `- ` line inside a numbered item is a diff hunk line,
/// not a new bullet: it continues the numbered item. An empty
/// body has no items.
fn split_skill_verdict_items(body: &[(u32, &str)]) -> Vec<(u32, String)> {
    let mut items: Vec<(u32, String)> = Vec::new();
    let mut current: Option<(u32, String, bool)> = None;
    for &(line_no, raw) in body {
        let line = raw.trim();
        if line.is_empty() {
            if let Some((no, text, _)) = current.take() {
                items.push((no, text));
            }
            continue;
        }
        if is_numbered_item_start(line) {
            if let Some((no, text, _)) = current.take() {
                items.push((no, text));
            }
            current = Some((line_no, line.to_string(), true));
        } else if is_bullet_start(line) {
            match current.take() {
                Some((no, mut text, true)) => {
                    text.push(' ');
                    text.push_str(line);
                    current = Some((no, text, true));
                }
                Some((no, text, false)) => {
                    items.push((no, text));
                    current = Some((line_no, line.to_string(), false));
                }
                None => {
                    current = Some((line_no, line.to_string(), false));
                }
            }
        } else if let Some((_, text, _)) = current.as_mut() {
            text.push(' ');
            text.push_str(line);
        }
    }
    if let Some((no, text, _)) = current.take() {
        items.push((no, text));
    }
    items
}

/// Whether a line starts a bullet: `- ` or `* `.
fn is_bullet_start(line: &str) -> bool {
    line.starts_with("- ") || line.starts_with("* ")
}

/// Whether a line starts a numbered item: `<digits>. ` or
/// `<digits>) `.
fn is_numbered_item_start(line: &str) -> bool {
    let mut digits = 0;
    for c in line.chars() {
        if c.is_ascii_digit() {
            digits += 1;
        } else {
            break;
        }
    }
    digits > 0
        && line
            .chars()
            .nth(digits)
            .is_some_and(|c| c == '.' || c == ')')
        && line.chars().nth(digits + 1).is_some_and(|c| c == ' ')
}

/// The `file:line` a skill verdict item names, when it names
/// one: a token `<path>:<digits>` where the path holds a `/` or
/// ends in a package-file suffix. Backticks around the path are
/// stripped first (the skill writes `` `foo.spec`: ... ``); a URL
/// never locates, even when its path looks like a file, and a
/// token whose path holds no letter (a date, a time) never
/// locates either. Anything
/// else — a bare path, a diff hunk, prose — names no location:
/// the caller locates the finding in the verdict file instead,
/// and the evidence still carries the full item text.
fn locate_skill_finding(item: &str) -> Option<(String, u32)> {
    const SUFFIXES: [&str; 13] = [
        ".spec", ".changes", ".patch", ".diff", ".service", ".sh", ".py", ".rs", ".md", ".yaml",
        ".yml", ".toml", ".txt",
    ];
    for token in item.split_whitespace() {
        let token = token.trim_matches(|c: char| {
            matches!(
                c,
                ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '.' | '!' | '?' | '`'
            )
        });
        let token = token.replace('`', "");
        let Some((path, line)) = token.rsplit_once(':') else {
            continue;
        };
        if path.contains("://") {
            continue;
        }
        if !path.chars().any(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let Ok(line_no): Result<u32, _> = line.parse() else {
            continue;
        };
        if line_no == 0 || line_no > 999_999 {
            continue;
        }
        if path.contains('/')
            || SUFFIXES
                .iter()
                .any(|suffix| path.to_ascii_lowercase().ends_with(suffix))
        {
            return Some((path.to_string(), line_no));
        }
    }
    None
}

/// Cap one carried finding's evidence: overlong evidence is cut
/// with a marker, never silently dropped.
fn cap_skill_finding_evidence(item: &str) -> String {
    let item = item.split_whitespace().collect::<Vec<_>>().join(" ");
    if item.chars().count() <= SKILL_FINDING_EVIDENCE_CAP {
        item
    } else {
        let kept: String = item.chars().take(SKILL_FINDING_EVIDENCE_CAP).collect();
        format!("{kept}…[truncated]")
    }
}

/// The completion file a Muse worker writes
/// (`completion.json`): the same contract as the opencode
/// completion — [`CompletionFile`] is the one completion shape,
/// shared by both backends, so the field names, the
/// `deny_unknown_fields` strictness, the bounded read, and
/// `validate_for` are the same for Muse and opencode instead of
/// re-spelled per backend. The Muse deltas are value-level, not
/// shape-level: the verdict is always null (the OCR delegate
/// owns the sidecar; the worker never writes its own verdict —
/// a completion carrying one is contradictory and never proven,
/// see [`muse_completion_proven`]) and the metered tokens and
/// model are null (a Muse worker cannot meter its own Hatch
/// usage — the daemon commits the observer's estimate instead).
/// Field names are the schema; a missing or mistyped field fails
/// the collect reader fail-closed, so the shape is pinned by the
/// schema test below, not by convention — a Muse completion
/// carrying `tokens_input` parses, one carrying the
/// `tokens_in` name fails the read. Collect reads this shape;
/// the schema test below pins the contract.
pub type MuseCompletion = CompletionFile;

/// Why a Muse completion is not proven: the
/// one proof-failure taxonomy `muse_completion_proven` and
/// `merge_muse_verdict` both read — the four gate conditions,
/// kind judgment excluded. A NO-GO sidecar on the matching tree
/// is NOT a failure: its kind refuses the filing, but the pair
/// is proven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuseProofFailure {
    /// The completion carries its own verdict — the worker never
    /// writes its own.
    OwnVerdict,
    /// The completion does not attest all six steps.
    UnattestedSteps,
    /// No verdict sidecar yet — the run stays parked until the
    /// delegate grades it.
    MissingSidecar,
    /// The sidecar graded a different tree than the completion's
    /// gate-stamp tree.
    TreeMismatch,
}

/// The proof failure of a Muse completion and its verdict
/// sidecar, or `None` when the pair is proven: every step
/// attested, the completion itself carrying no verdict, a sidecar
/// present, and the sidecar judging the completion's exact
/// gate-stamp tree. A missing sidecar is a failure, never a
/// pass. The verdict KIND is not judged here — a NO-GO sidecar
/// with a matching tree is a proven completion whose verdict
/// refuses the filing.
pub fn muse_completion_proof_failure(
    completion: &MuseCompletion,
    verdict_sidecar: Option<&OcrVerdict>,
) -> Option<MuseProofFailure> {
    if completion.verdict.is_some() {
        return Some(MuseProofFailure::OwnVerdict);
    }
    if completion.steps != CompletedSteps::all() {
        return Some(MuseProofFailure::UnattestedSteps);
    }
    let Some(verdict) = verdict_sidecar else {
        return Some(MuseProofFailure::MissingSidecar);
    };
    if verdict.tree() != completion.gate_stamp_tree {
        return Some(MuseProofFailure::TreeMismatch);
    }
    None
}

/// Validate the handover deltas of a completion: the shared
/// shape first, then the two handover deltas. The shared
/// `CompletionFile::validate_for` pins the run id, the
/// package, the timestamps, and the log-tail cap — the same
/// checks it runs for opencode — and refuses tokens without
/// a model, so metered tokens always price. The handover
/// deltas are value-level, not shape-level: the gate-stamp
/// tree and the branch project must have their shapes, not
/// merely be non-empty (both flow into the re-spawn prompt
/// and the delegate's shell commands). Whether metered tokens
/// and a model are accepted is the backend's: a Muse worker
/// cannot meter its own Hatch usage, so any reported tokens
/// are fabricated and the observer's estimate stands
/// (`metered` false); an external watcher meters its own
/// usage, so its reported tokens and model are real and
/// accepted (`metered` true). A worker-written verdict is NOT
/// rejected here: the merge routes it to Escalated, where the
/// reason names it — the run finished and attested its steps,
/// only the verdict is untrusted.
pub(crate) fn validate_handover_completion(
    completion: &MuseCompletion,
    spawn: &SpawnRecord,
    entry: &QueueEntry,
    metered: bool,
) -> Result<(), String> {
    completion.validate_for(spawn, entry)?;
    if !valid_gate_stamp_tree(&completion.gate_stamp_tree) {
        return Err(format!(
            "completion gate_stamp_tree {:?} is not a 64-hex gate key",
            completion.gate_stamp_tree
        ));
    }
    if !valid_branch_project(&completion.branch_project) {
        return Err(format!(
            "completion branch_project {:?} is not a valid OBS project name",
            completion.branch_project
        ));
    }
    if !metered {
        if completion.has_tokens() {
            return Err(
                "completion reports metered tokens: a Muse worker cannot meter its own usage"
                    .to_string(),
            );
        }
        if completion.model.is_some() {
            return Err(
                "completion reports a model: a Muse worker's model is not metered".to_string(),
            );
        }
    }
    Ok(())
}

/// Validate the Muse deltas of a completion: the handover
/// validation with metering refused — a Muse worker cannot
/// meter its own usage.
pub(crate) fn validate_muse_completion(
    completion: &MuseCompletion,
    spawn: &SpawnRecord,
    entry: &QueueEntry,
) -> Result<(), String> {
    validate_handover_completion(completion, spawn, entry, false)
}

/// Validate the external deltas of a completion: the handover
/// validation with metering accepted — an external watcher
/// meters its own usage, so its reported tokens and model are
/// real and kept for the metered-spend commit.
pub(crate) fn validate_external_completion(
    completion: &MuseCompletion,
    spawn: &SpawnRecord,
    entry: &QueueEntry,
) -> Result<(), String> {
    validate_handover_completion(completion, spawn, entry, true)
}

/// Whether a string is a valid OBS branch-project name:
/// the shape the daemon checks before the value flows
/// into the re-spawn prompt or the delegate's shell
/// commands. OBS project names carry letters, digits, `_`,
/// `:`, `.`, `-`, `+` — no slash, no whitespace, no shell
/// metacharacter — and start with an alphanumeric, so a
/// crafted completion cannot smuggle a path or a command
/// into either use. The 200-char cap is generous: real project
/// names are far shorter.
pub(crate) fn valid_branch_project(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-' | '+'))
}

/// Whether a string is a gate-stamp tree key: gate.sh `key()`
/// is sha256 over the `<md5>  <name>` lines, so a real key is
/// exactly 64 lowercase hex chars. A tree of any other
/// shape never came from the gate, so collect refuses it
/// before the value reaches the prompt or the shell.
pub(crate) fn valid_gate_stamp_tree(tree: &str) -> bool {
    is_gate_tree_key(tree)
}

/// The grader identity the OCR delegate writes for one Muse
/// run: the delegate brief template renders exactly this
/// string, so collect binds the verdict sidecar to the
/// delegate the watcher spawned for this run id. A verdict
/// copied from another run, or a worker-forged verdict
/// with a free-form grader, fails the binding and
/// escalates instead of filing.
pub(crate) fn muse_delegate_grader(run_id: &str) -> String {
    format!("muse-ocr-delegate:{run_id}")
}

/// Whether a Muse completion is proven — complete and
/// consistent, so collect may route it. The proof gate is
/// [`muse_completion_proof_failure`]: proven is no failure. The
/// verdict KIND is not judged here — a NO-GO sidecar with a
/// matching tree is a proven completion whose verdict refuses
/// the filing; collect routes it to Escalated, not ReadyToFile.
pub fn muse_completion_proven(
    completion: &MuseCompletion,
    verdict_sidecar: Option<&OcrVerdict>,
) -> bool {
    muse_completion_proof_failure(completion, verdict_sidecar).is_none()
}

/// Escalation reasons leave the queue. Findings stay in the local fix-loop handoff.
pub fn no_go_reason(verdict: &OcrVerdict) -> String {
    format!("OCR NO-GO on tree {}", verdict.tree())
}

/// Older journal entries and unflushed notifications embed the findings verbatim.
pub(crate) fn public_escalation_reason(reason: &str) -> &str {
    if reason.contains("OCR NO-GO") {
        "OCR NO-GO (see OCR findings)"
    } else {
        reason
    }
}

/// The tree-mismatch reason: the sidecar graded another tree
/// than the completion's gate-stamp tree. Shared by the opencode
/// collect and the Muse merge.
pub fn tree_mismatch_reason(verdict: &OcrVerdict, gate_stamp_tree: &str) -> String {
    format!(
        "verdict grades tree {} but the completion's gate_stamp_tree is {}",
        verdict.tree(),
        gate_stamp_tree
    )
}

/// Read the verdict sidecar (`verdict.json`) from a Muse
/// workdir, when present: the file the OCR
/// delegate writes in `OcrVerdictShape` form. Absent is not an
/// error — the run stays parked until the delegate grades it.
/// A present but malformed or contradictory sidecar fails the
/// read: the run escalates fail-closed instead of filing on an
/// unproven verdict. Deserialization runs through
/// `OcrVerdict`'s validated constructors, so a GO carrying a
/// low or a NO-GO carrying none fails here, not later.
pub fn read_verdict_sidecar(workdir: &Path) -> Result<Option<OcrVerdict>, String> {
    let path = workdir.join(VERDICT_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!("cannot read verdict file {}: {e}", path.display()));
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(format!(
                "verdict file {} is not a regular file",
                path.display()
            ));
        }
        Ok(_) => {}
    }
    // The inner read's NotFound maps back to absent, like
    // the probe above: a sidecar vanishing between the probe
    // and the read parks the run instead of erroring on the
    // race.
    let text = match read_workdir_file(workdir, VERDICT_FILE, "verdict file") {
        Ok(text) => text,
        Err(WorkdirReadError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    serde_json::from_str(&text)
        .map_err(|e| format!("cannot parse verdict file {}: {e}", path.display()))
}

/// What collect may do with a Muse completion and its verdict
/// sidecar: the merge function collect calls.
/// A missing sidecar parks the run — the watcher spawns the
/// delegate — never a pass. A GO on the completion's exact tree
/// files; a NO-GO escalates with the verdict attached, so
/// collect builds the `ocr-review` handoff from it; a tree
/// mismatch, a worker-written verdict, unattested steps, or a
/// verdict whose grader is not the delegate for this run
/// escalate without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuseVerdictMerge {
    /// No verdict sidecar yet: the run stays parked until the
    /// delegate grades it.
    Parked,
    /// GO on the completion's exact tree, every step attested:
    /// collect may file.
    ReadyToFile { verdict: OcrVerdict },
    /// The pair refuses filing. The verdict rides along when one
    /// judged the tree (NO-GO); a mismatch, a worker-written
    /// verdict, or unattested steps carry none.
    Escalated {
        reason: String,
        verdict: Option<OcrVerdict>,
    },
}

/// Merge a handover completion with its verdict sidecar into
/// the collect decision, binding the sidecar to the expected
/// grader the handover file carries (`{identity}:{run_id}`).
/// The verdict KIND is judged here, unlike
/// [`muse_completion_proven`]: a NO-GO sidecar with a
/// matching tree is a proven completion whose verdict refuses
/// the filing, so it escalates with the verdict attached
/// instead of parking.
/// `expected_label` names the binding the mismatch reason
/// reports: `the OCR delegate` for the Muse path (the
/// pre-existing wording, kept so in-flight retry fingerprints
/// keep matching) and `the expected grader` for the generic
/// handover path.
pub fn merge_handover_verdict(
    completion: &MuseCompletion,
    verdict_sidecar: Option<&OcrVerdict>,
    expected_grader: &str,
    expected_label: &str,
) -> MuseVerdictMerge {
    if let Some(failure) = muse_completion_proof_failure(completion, verdict_sidecar) {
        return match failure {
            MuseProofFailure::OwnVerdict => MuseVerdictMerge::Escalated {
                reason: "completion carries its own verdict".to_string(),
                verdict: None,
            },
            MuseProofFailure::UnattestedSteps => MuseVerdictMerge::Escalated {
                reason: "completion does not attest all six steps".to_string(),
                verdict: None,
            },
            MuseProofFailure::MissingSidecar => MuseVerdictMerge::Parked,
            // The sidecar is present here — a missing one is
            // MissingSidecar — so the tree read is safe.
            MuseProofFailure::TreeMismatch => MuseVerdictMerge::Escalated {
                reason: tree_mismatch_reason(
                    verdict_sidecar.expect("TreeMismatch implies a sidecar"),
                    &completion.gate_stamp_tree,
                ),
                verdict: None,
            },
        };
    }
    // Proven, so the sidecar is present (a missing one is a
    // failure, handled above).
    let verdict = verdict_sidecar.expect("proven pair carries a sidecar");
    // The verdict must be bound to the review agent for this
    // run: the grader names the expected grader from the
    // handover file, and the run id is the completion's own —
    // already proved equal to the spawn record's by
    // `validate_for` before the merge runs. A sidecar with any
    // other grader is not the review agent's verdict: it
    // escalates without one, so a worker forging a GO with a
    // free-form grader cannot file on it.
    // Residual, stated plainly: a worker that knows the
    // convention can write the exact grader string too. The
    // binding is role separation between two separate agent
    // sessions (worker vs review agent), not filesystem
    // containment — the external worker shares the watcher
    // container's filesystem and the Muse worker likewise
    // writes into the daemon-host workdir, so a worker that
    // deliberately forges the verdict file and the
    // attestation defeats it; the protocol assumes cooperative
    // agents in separate roles. The bar is still strictly
    // above opencode, where the worker writes its own verdict
    // with no separate reviewer, no binding, and no
    // attestation at all.
    if verdict.grader() != expected_grader {
        return MuseVerdictMerge::Escalated {
            reason: format!(
                "verdict grader {} is not {} for this run",
                verdict.grader(),
                expected_label
            ),
            verdict: None,
        };
    }
    if verdict.kind() == OcrVerdictKind::NoGo {
        return MuseVerdictMerge::Escalated {
            reason: no_go_reason(verdict),
            verdict: Some(verdict.clone()),
        };
    }
    MuseVerdictMerge::ReadyToFile {
        verdict: verdict.clone(),
    }
}

/// Merge a Muse completion with its verdict sidecar: the
/// handover merge with the grader pinned to the OCR delegate
/// for the run. The mismatch wording stays the Muse one, so
/// retry fingerprints from before the generic handover merge
/// keep matching.
pub fn merge_muse_verdict(
    completion: &MuseCompletion,
    verdict_sidecar: Option<&OcrVerdict>,
) -> MuseVerdictMerge {
    let expected = muse_delegate_grader(&completion.run_id);
    merge_handover_verdict(completion, verdict_sidecar, &expected, "the OCR delegate")
}

/// The stable escalation class for a merge-Escalated reason:
/// the handoff fingerprint is step + reason, so a reason
/// embedding worker-controlled values is a fresh fingerprint
/// every cycle and the per-fingerprint respawn cap never
/// trips. The grader binding and the tree mismatch both
/// embed the worker's values — the grader string, the
/// graded tree — so they map to fixed classes; the other merge
/// reasons are fixed phrases already and pass through. The full
/// reason is logged by the caller before escalating (like the
/// crash path), so the detail lives in the agent log, not the
/// fingerprint.
/// The grader mismatch has two classes: the Muse one keeps
/// the pre-existing wording (`the OCR delegate`), so
/// in-flight Muse retry fingerprints keep matching; the
/// generic handover one uses `the expected grader`. The
/// labels match by exact suffix, never by a catch-all prefix:
/// a future label passes through unchanged instead of
/// silently reclassifying into the generic class — the
/// exhaustive test below enumerates every reason the merge
/// produces, so a new label fails the test until it is
/// deliberately given a class. The no-binding reason maps to
/// one class for every backend: the backend is bounded, and
/// the fingerprint must not mint one class per backend name.
pub(crate) fn stable_merge_escalation_reason(reason: &str) -> String {
    if let Some(rest) = reason.strip_prefix("verdict grader ") {
        if rest.ends_with(" is not the OCR delegate for this run") {
            return "verdict grader is not the OCR delegate for this run".to_string();
        }
        if rest.ends_with(" is not the expected grader for this run") {
            return "verdict grader is not the expected grader for this run".to_string();
        }
        return reason.to_string();
    }
    if reason.starts_with("verdict grades tree ") {
        return "verdict grades a different tree than the completion".to_string();
    }
    if reason
        .strip_prefix("backend ")
        .and_then(|rest| rest.strip_suffix(" has no handover grader binding"))
        .is_some()
    {
        return "backend has no handover grader binding".to_string();
    }
    reason.to_string()
}

/// The deserialized shape of [`OcrVerdict`]: the same fields, with
/// no invariant — [`TryFrom`] validates it into a verdict, so a
/// hand-built or deserialized contradictory verdict fails to load
/// instead of failing later.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OcrVerdictShape {
    verdict: OcrVerdictKind,
    findings: Vec<OcrFinding>,
    tree: String,
    grader: String,
    model: Option<String>,
    at: String,
    #[serde(default)]
    provenance: EvidenceProvenance,
    #[serde(default)]
    daemon_evidence: Option<crate::grader::DaemonGraderEvidence>,
}

impl TryFrom<OcrVerdictShape> for OcrVerdict {
    type Error = String;

    fn try_from(shape: OcrVerdictShape) -> Result<Self, Self::Error> {
        let verdict = Self {
            verdict: shape.verdict,
            findings: shape.findings,
            tree: shape.tree,
            grader: shape.grader,
            model: shape.model,
            at: shape.at,
            provenance: shape.provenance,
            daemon_evidence: shape.daemon_evidence,
        };
        verdict.validate()?;
        Ok(verdict)
    }
}

/// The handoff record a NO-GO verdict escalates with: the
/// `ocr-review` step with the verdict's tree as the question,
/// carrying the full verdict as evidence, so the re-spawned
/// agent receives it as context. The fingerprint is
/// `ocr-review:<tree>`. Shared by the opencode collect below
/// and the Muse merge, so the two backends escalate a NO-GO
/// the same way.
pub fn ocr_no_go_handoff(
    entry: &QueueEntry,
    verdict: &OcrVerdict,
    branch_project: &str,
) -> HandoffRecord {
    HandoffRecord::from_entry(
        entry,
        HandoffKind::Llm,
        OCR_REVIEW_STEP,
        Vec::new(),
        verdict.tree(),
        &ocr_no_go_evidence(verdict),
        Some(branch_project),
    )
}

/// Render a NO-GO verdict as the handoff evidence for the OCR
/// fix loop: the grader identity plus
/// every finding, lows and nits, so the re-spawned agent receives
/// the full verdict as context. Text, not JSON: the record caps
/// the field at `HANDOFF_TEXT_CAP`, and a text rendering degrades
/// gracefully under the cap where JSON would truncate
/// mid-structure.
fn ocr_no_go_evidence(verdict: &OcrVerdict) -> String {
    let mut out = format!(
        "OCR NO-GO on tree {} (grader {}, model {}, at {}):",
        verdict.tree(),
        verdict.grader(),
        verdict.model().unwrap_or("-"),
        verdict.at()
    );
    for finding in verdict.findings() {
        let grade = match finding.grade {
            OcrGrade::Low => "low",
            OcrGrade::Nit => "nit",
        };
        out.push_str(&format!(
            "\n- [{grade}] {}:{} {}",
            finding.file, finding.line, finding.evidence
        ));
    }
    out
}

/// Executes the update steps for a plan (branch, bump, spec-cleaner,
/// OBS build, rpmcrab, adversarial audit). The SR is filed only after
/// the executor reports [`Execution::Completed`], with the steps it
/// performed and the OCR verdict it reported for the exact final diff
/// (see [`CompletedSteps`], [`OcrVerdict`]): the verdict is mandatory
/// in Completed — an executor that ran no grader reports no
/// Completed, it errors instead. The completion is a claim: the
/// gate recomputes every daemon-judgeable leg from the exact
/// tree; the adversarial leg is the daemon grader's bound
/// verdict, the spec-notices leg is the daemon's own
/// rpmcrab run over the built RPMs it downloaded, and
/// skill-scripts reads the attested branch+bump steps. A plan
/// alone files nothing.
pub trait UpdateExecutor {
    /// Execute the update steps for `plan`. Returns [`Execution::Planned`]
    /// in dry-run (steps logged, nothing executed) or
    /// [`Execution::Completed`] with the steps it performed in live mode
    /// when the update is really done, and the OCR verdict it reported
    /// for the exact final diff — mandatory in Completed; an
    /// executor that ran no grader errors instead of completing.
    /// A reported NO-GO blocks (recorded, `ocr-review`
    /// handoff, streak reset) before any daemon grading or
    /// stamping; a reported GO proves nothing. Err when the
    /// update cannot be performed (with the reason).
    ///
    /// `report` is the progress surface: the executor calls it at
    /// every step boundary it reaches, with the step name (branch,
    /// bump, build, validate, file) and the artifact refs produced
    /// so far (the branch project once the branch step resolved
    /// one; the gate-stamp tree and pending filing stay empty here
    /// — the gate runs after execution, the submitter owns the
    /// filing). The caller wires it to the store
    /// (`Queue::heartbeat_entry`), so a report refreshes the lock's
    /// progress timestamp and, when the step or refs advance, its
    /// content. A failed report fails the execution: a worker that
    /// cannot report progress must not keep mutating — the lock may
    /// have been reclaimed mid-run, and the next step would run on
    /// an assignment the daemon no longer believes is held. In
    /// dry-run the store call records into the shadow preview,
    /// so the shipped executor's reports show up in the preview.
    /// The live executor reports through the same surface,
    /// via the `freshcrab heartbeat` CLI (see `worker/brief.md`).
    ///
    /// `handoff` is the re-spawn context: the record the worker
    /// left when it stopped mid-item (stuck, crash, or escalated
    /// with a decision), parked on the queue entry. `Some` when
    /// the entry carries one, `None` on a first run. The executor
    /// writes it into the context file the agent reads
    /// (`WorkerContext`, the Muse handover file) — a re-spawned
    /// agent resumes from the unknown instead of starting cold.
    /// A spawning executor never drops a `Some` record silently;
    /// `DryRunExecutor` performs nothing, so the parked record
    /// stays on the entry for the next live run.
    /// `handoff_decision` is the human decision answering that
    /// unknown, if one was recorded. The crash path parks its own
    /// record (`route_crash_handoff`), so a re-spawn after a crash
    /// carries it the same way.
    ///
    /// Branching is the first step, and it differs by target: a
    /// Factory plan branches from its devel project; a Leap plan
    /// branches with the gateway's `maintenance_branch` into
    /// `plan.branch_project` (the server-derived maintenance branch)
    /// — never a plain branch, and never from a devel project, which
    /// a Leap plan does not have — or, for a git-maintained Leap
    /// release, with the gateway's `maintenance_branch_gitea`, which
    /// forks the pool repo and sets up the OBS package behind it.
    /// Land it in `plan.branch_project` either way: pass
    /// `MaintenanceBranchOptions::with_target_project` (OBS arm)
    /// or `GiteaMaintenanceBranchOptions.target_project` (Gitea
    /// arm) for it, or verify the result's `target_project`
    /// equals it. The Gitea arm's branch project is the
    /// candidate build project the submitter judges, so landing
    /// the package anywhere else leaves the filing without
    /// candidate build evidence. The branch step also ensures
    /// the candidate project carries the specified repository
    /// for the release ([`ensure_specified_repository`]): the
    /// Gitea maintenance branch copies no repositories, so
    /// without this step the candidate builds nowhere and the
    /// submitter's 1:1 judge has no candidate cells; a branch
    /// `standard` repository is not that evidence.
    /// The gateway is passed in so the branch step goes through the
    /// gateway seam (`ObsGateway`), never through geectl's clients
    /// directly.
    fn execute(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        dry_run: &DryRun,
        report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        handoff: Option<&HandoffRecord>,
        handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String>;

    /// Stop the possible worker container for a spawn or
    /// dispatch intent that never landed. Returns whether the
    /// spawn is confirmed stopped: killed or already gone. An
    /// unconfirmed stop returns false — the caller must keep
    /// the spawn/intent record, or clearing it would orphan a
    /// possibly-live worker with no record.
    ///
    /// Required, never defaulted: every executor states how it
    /// confirms. The production executors use the
    /// backend-agnostic authority (see
    /// `live_executor::stop_spawn_backend_agnostic`): it kills
    /// the container derived from the run id whatever backend
    /// the executor serves, because selection falls back when
    /// a backend is down or config changed across a crash —
    /// an executor that spawns nothing itself must never
    /// report an opencode orphan stopped without touching it.
    /// A test stub that spawns no container confirms directly:
    /// there is no orphan, and dispatch logic must never shell
    /// the host's podman to learn that.
    fn stop_spawn(&self, spawn: &SpawnRecord) -> bool;

    /// The backend a dispatch through this executor may
    /// spawn under, named on the dispatch intent before the
    /// worker runs: the intent's resolution stops a
    /// container only for a run that may have one (see
    /// `DispatchIntent::backend`).
    ///
    /// Required, never defaulted, like `stop_spawn`: a
    /// spawning executor that omitted the override would
    /// record a no-spawn intent, and its crash orphan
    /// would resolve by revoke alone with the container
    /// never stopped. The spawning executors name their
    /// resolved backend; an executor that spawns nothing
    /// (the dry-run fallback, a test stub) states `None`
    /// explicitly, so its intents resolve by handover
    /// revoke alone and never need podman to confirm a
    /// container that cannot exist. A wrapper forwards the
    /// wrapped executor's backend.
    fn spawn_backend(&self) -> Option<crate::config::AgentBackend>;
}

/// The release project a maintenance target's baseline builds
/// in: the update project on the OBS arm, the Leap project
/// itself on the Gitea arm, `None` for a target with no
/// maintenance route. The candidate's specified repository
/// derives from it ([`specified_repository`]) and builds
/// against its `standard` repository.
fn maintenance_release_project(target: &Target) -> Option<String> {
    match target.maintenance_route() {
        MaintenanceRoute::Obs { update_project } => Some(update_project),
        MaintenanceRoute::Gitea => Some(target.obs_project()),
        MaintenanceRoute::NotMaintained => None,
    }
}

/// The candidate graph evidence the `build-cycle` and `rdeps`
/// gate legs judge, read once for both: the target projects'
/// solver-resolved build dependency graphs (`standard`/`x86_64`,
/// the judged cell) and the candidate entry's resolved
/// dependencies and subpackages. The candidate entry is read
/// from the branch project under the repository the filing
/// builds against: the specified repository for a maintenance
/// filing, else the Factory-arm repositories a devel branch
/// carries, in order — the first read that answers is the
/// evidence, and no answering repository is Unknown, never a
/// pass. A failed target-graph read is partial evidence, not
/// the end of the read: the remaining target graphs and the
/// candidate entry are still read, so a cycle or dropped name
/// a readable graph proves still fails its leg whichever
/// graph failed first; the unread graph keeps every leg it
/// cannot prove Fail at Unknown, never Pass. An
/// auth failure on either read propagates: it aborts the run,
/// it does not escalate one package. No branch project names
/// no candidate evidence: Unknown. The judged graph cell is
/// deliberately `standard`/`x86_64` only — other repositories
/// and architectures are not graph-judged and no claim is made
/// over them (see `crate::build_cycle` for the bound and why);
/// the `rdeps` leg's `whatdependson` reads then cover every
/// repository cell on a judged arch of the target projects.
struct CandidateGraphEvidence {
    /// The target projects whose graph was read, aligned
    /// with `graphs`.
    target_projects: Vec<String>,
    graphs: Vec<Vec<PackageDeps>>,
    entry: PackageDeps,
    build_package: String,
    /// Why each unread target graph could not be read:
    /// partial evidence the legs judge beside the readable
    /// graphs, never a silent narrower graph set.
    unread_graphs: Vec<String>,
}

/// The candidate graph evidence read: the evidence both legs
/// judge, or the Unknown outcome both legs record when the
/// read named no evidence. An auth failure is neither: it
/// propagates as the outer error and aborts the run.
enum CandidateGraphEvidenceOutcome {
    Read(CandidateGraphEvidence),
    Unknown(CheckOutcome),
}

fn candidate_graph_evidence(
    gateway: &dyn ObsGateway,
    plan: &UpdatePlan,
    maintenance_target: Option<&MaintenanceTarget>,
    branch_package: &str,
) -> Result<CandidateGraphEvidenceOutcome, GeectlError> {
    let Some(branch_project) = plan.branch_project.as_deref() else {
        return Ok(CandidateGraphEvidenceOutcome::Unknown(
            CheckOutcome::Unknown {
                reason: format!(
                    "no candidate project names graph evidence for {}",
                    plan.package
                ),
            },
        ));
    };
    // The judged graphs: the target project, plus — for an OBS
    // maintenance filing, whose release project is the `:Update`
    // project — the base release project under it, so a cycle
    // or a dropped name through base members is judged, not
    // read as external leaves. Each graph judges separately;
    // Fail dominates, then Unknown.
    let (target_projects, candidate_repositories): (Vec<String>, Vec<String>) =
        match maintenance_target {
            Some(_) => {
                let Some(release_project) = maintenance_release_project(&plan.target) else {
                    return Ok(CandidateGraphEvidenceOutcome::Unknown(
                        CheckOutcome::Unknown {
                            reason: format!(
                                "no release project names the target graph for {}",
                                plan.package
                            ),
                        },
                    ));
                };
                let specified = specified_repository(&release_project);
                let mut projects = vec![release_project.clone()];
                if let Some(base) = release_project.strip_suffix(":Update") {
                    projects.push(base.to_string());
                }
                (projects, vec![specified])
            }
            None => (
                vec![plan.target.obs_project()],
                vec![
                    "openSUSE_Factory".to_string(),
                    "openSUSE_Tumbleweed".to_string(),
                    "standard".to_string(),
                ],
            ),
        };
    let mut read_projects = Vec::new();
    let mut graphs = Vec::new();
    let mut unread_graphs = Vec::new();
    for target_project in &target_projects {
        match gateway.build_dependencies(target_project, "standard", "x86_64", None) {
            Ok(graph) => {
                read_projects.push(target_project.clone());
                graphs.push(graph);
            }
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            // One unread graph drops no independent evidence:
            // the other target graph and the candidate entry
            // can still prove a cycle or a dropped name, and
            // an auth failure on either still propagates.
            Err(e) => unread_graphs.push(format!(
                "daemon target graph read failed for {target_project}: {e}"
            )),
        }
    }
    let build_package = match maintenance_target {
        Some(MaintenanceTarget::Gitea { .. }) => plan.package.clone(),
        _ => branch_package.to_string(),
    };
    let mut last_error = None;
    for repository in &candidate_repositories {
        match gateway.build_dependencies(branch_project, repository, "x86_64", Some(&build_package))
        {
            Ok(entries) => {
                let matching: Vec<_> = entries
                    .into_iter()
                    .filter(|entry| entry.name == build_package)
                    .collect();
                let mut matching = matching.into_iter();
                let Some(entry) = matching.next() else {
                    // No entry is not answering evidence (an empty
                    // builddepinfo parses as an empty list): try
                    // the next candidate repository.
                    last_error = Some(GeectlError::new(
                        ErrorKind::NotFound,
                        format!(
                            "candidate build dependencies in {branch_project}/{repository} name no {build_package}"
                        ),
                    ));
                    continue;
                };
                let duplicates = matching.count();
                if duplicates > 0 {
                    let mut reasons = unread_graphs;
                    reasons.push(format!(
                        "candidate build dependencies in {branch_project}/{repository} list {build_package} {} times",
                        duplicates + 1
                    ));
                    return Ok(CandidateGraphEvidenceOutcome::Unknown(
                        CheckOutcome::Unknown {
                            reason: reasons.join("; "),
                        },
                    ));
                }
                return Ok(CandidateGraphEvidenceOutcome::Read(
                    CandidateGraphEvidence {
                        target_projects: read_projects,
                        graphs,
                        entry,
                        build_package,
                        unread_graphs,
                    },
                ));
            }
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(e) => last_error = Some(e),
        }
    }
    let mut reasons = unread_graphs;
    reasons.push(format!(
        "daemon candidate build-dependency read failed for {}: {}",
        plan.package,
        last_error.map(|e| e.to_string()).unwrap_or_default()
    ));
    Ok(CandidateGraphEvidenceOutcome::Unknown(
        CheckOutcome::Unknown {
            reason: reasons.join("; "),
        },
    ))
}

/// One graph leg's outcome beside unread target graphs: a
/// proven Fail on a readable graph dominates the unread
/// graph; anything else the readable graphs judge reads
/// Unknown naming the unread graph, never Pass over a
/// narrower graph set than the filing targets.
fn partial_graph_outcome(outcome: CheckOutcome, unread_graphs: &[String]) -> CheckOutcome {
    if unread_graphs.is_empty() || matches!(outcome, CheckOutcome::Fail { .. }) {
        return outcome;
    }
    let unread = unread_graphs.join("; ");
    match outcome {
        CheckOutcome::Unknown { reason } => CheckOutcome::Unknown {
            reason: format!("{unread}; {reason}"),
        },
        _ => CheckOutcome::Unknown { reason: unread },
    }
}

/// The `build-cycle` verdict over the candidate graph evidence:
/// the target graphs with the candidate's resolved dependencies
/// substituted for the submitted package (`crate::build_cycle`).
/// `allowlist` is the operator config's intentional cycles.
fn build_cycle_gate_verdict(
    evidence: &CandidateGraphEvidence,
    submitted: &str,
    allowlist: &[Vec<String>],
) -> CheckOutcome {
    let aliases: Vec<String> = if evidence.build_package == submitted {
        Vec::new()
    } else {
        vec![evidence.build_package.clone()]
    };
    let mut verdict = CheckOutcome::Pass;
    for graph in &evidence.graphs {
        match build_cycle_outcome(
            graph,
            submitted,
            &evidence.entry.dependencies,
            &evidence.entry.subpackages,
            &aliases,
            allowlist,
        ) {
            fail @ CheckOutcome::Fail { .. } => return fail,
            unknown @ CheckOutcome::Unknown { .. } => verdict = unknown,
            _ => {}
        }
    }
    partial_graph_outcome(verdict, &evidence.unread_graphs)
}

/// The `rdeps` verdict over the candidate graph evidence: the
/// binary/subpackage names the candidate drops against the
/// target graphs, judged through the gateway's
/// `whatdependson` reads (`crate::rdeps`). No dropped name
/// passes with no query; an unread name set is Unknown, never
/// Pass; an auth rejection propagates.
fn rdeps_gate_outcome(
    gateway: &dyn ObsGateway,
    submitted: &str,
    evidence: &CandidateGraphEvidence,
) -> Result<CheckOutcome, GeectlError> {
    let dropped = match dropped_names(
        &evidence.graphs,
        submitted,
        &evidence.entry.subpackages,
        &evidence.build_package,
    ) {
        Ok(dropped) => dropped,
        Err(reason) => {
            return Ok(partial_graph_outcome(
                CheckOutcome::Unknown { reason },
                &evidence.unread_graphs,
            ));
        }
    };
    if dropped.iter().all(|names| names.is_empty()) {
        return Ok(partial_graph_outcome(
            CheckOutcome::Pass,
            &evidence.unread_graphs,
        ));
    }
    Ok(partial_graph_outcome(
        gateway.dropped_name_rdeps(&evidence.target_projects, submitted, &dropped)?,
        &evidence.unread_graphs,
    ))
}

/// The shipped previous projects the soname-abi leg judges
/// against: Factory for a devel filing; for maintenance the
/// update project and the release project it updates
/// (`openSUSE:Leap:15.6:Update` and `openSUSE:Leap:15.6`) —
/// absence from the update project alone proves nothing,
/// the shipped package lives in the release project until
/// an update supersedes it — or the Leap release project
/// itself on the Gitea arm. The release baseline is the
/// target's own OBS project, never derived by stripping a
/// suffix from the update project's name: a differently
/// named maintenance project still judges against the
/// release it updates, and the update project is kept
/// beside it whenever the two are distinct. Empty when
/// the target has no maintenance route: no previous
/// evidence exists to judge.
fn soname_previous_projects(target: &Target, maintenance: bool) -> Vec<String> {
    if !maintenance {
        return vec![target.obs_project()];
    }
    let release = target.obs_project();
    match target.maintenance_route() {
        MaintenanceRoute::Obs { update_project } if update_project != release => {
            vec![update_project, release]
        }
        MaintenanceRoute::Obs { .. } | MaintenanceRoute::Gitea => vec![release],
        MaintenanceRoute::NotMaintained => Vec::new(),
    }
}

/// The soname-abi and abi-symbols gate legs, daemon-computed
/// in one traversal of the same evidence: candidate
/// binaries from every credited repository of the branch
/// project, each judged against the shipped previous
/// build. Credited repositories are derived, never spelled
/// at the call site: for maintenance the specified
/// repository only; for a devel filing every repository in
/// the candidate matrix on the Factory arm
/// ([`repository_arm`]: `openSUSE_Factory`, its suffixed
/// variants, `openSUSE_Tumbleweed`, case variants, and
/// `standard` only inside a Factory/Tumbleweed project
/// itself — a branch project's own `standard` earns no
/// credit, its definition was never verified). Two
/// spellings of one canonical identity
/// (`openSUSE_Factory`/`openSUSE_Tumbleweed`, case variants)
/// are two physical repositories whose surfaces can differ:
/// each credited spelling is read for the settled arches of
/// that physical repository and judged, never vanished
/// unread because the judged-cell dedupe kept the other
/// spelling, and never read for an arch only the other
/// spelling built — the identity's arches are not pooled
/// across physical repositories. Every credited spelling
/// with settled evidence has its surface read even when
/// another already proves Fail; the Fail dominates after
/// the reads.
///
/// Which cells of a credited repository are settled
/// evidence is the shared judged-cell derivation
/// ([`judged_main_cells`]), per [`ValidationContext`]: the
/// devel judged subset (x86_64/aarch64; a skipped
/// repository or status alone vanishes, a skipped duplicate
/// beside a retained cell of the same identity conflicts
/// Unknown) or the maintenance
/// specified repository over every arch (no skip). The
/// candidate surface is read for exactly the
/// settled-succeeded main-package arches and filtered to
/// them, so a locked, excluded, failed or out-of-scope
/// arch cell's retained stale binaries never earn credit,
/// and a credited repository whose cells all vanish
/// beside settled evidence dead-legs nothing. A judged
/// but unsettled cell (building, dirty, conflicting
/// duplicates) dead-legs its repository as Unknown: its
/// future surface is unknown. Settled-not-succeeded cells
/// vanish from the surface — the parity or 1:1 build
/// judge owns their status. No credited repository, no
/// candidate project or matrix, a flavor package, no
/// judgeable surface, or an unread candidate surface reads
/// Unknown, never Pass, and the previous side is not read
/// at all when no candidate surface can be judged. A
/// candidate surface carrying installed binaries for only
/// some settled arches — a requested cell whose listing is
/// present but empty or source-RPM-only counts absent in
/// the gateway read, and a surface missing a settled arch
/// here is partial the same way — reads Unknown for the
/// missing arch, never Pass on the common arches alone; a
/// proven Fail on a present arch still dominates.
/// `removal_allow` is the judged package's
/// `soname_removal_allow:` exact names: it exempts only a
/// proven removal of a named soname in the judge, never
/// Unknown evidence here. The
/// previous surface is the union over `previous_projects`,
/// every one read: absent from every one is a new package,
/// any unread one is Unread. An auth failure on any read
/// propagates, a later project's included: it
/// aborts the run, it does not escalate one package. A
/// proven Fail in any credited repository dominates
/// Unknown in another. The abi-symbols warning leg rides
/// the same credited repositories and previous projects:
/// only when a candidate surface is judgeable and the
/// previous package is present are RPMs downloaded for
/// their exported symbols, and only the binaries providing
/// a soname retained on a common architecture (metadata
/// prefilter: a bumped/dropped soname, a soname-free
/// candidate and unjudged arches download nothing; a new
/// package passes without a download, an unread previous
/// reads Unknown). Each credited spelling and shipped
/// project downloads its own RPMs (identical filenames
/// across physical repositories/projects can carry
/// different bytes; only a re-read of the same
/// project/repository dedupes), the leg's total unique
/// downloads and downloaded bytes
/// are bounded (excess is Unknown, never a truncated
/// comparison), a proven symbol removal in any credited
/// repository records its Note beside any Unknown, and an
/// auth failure on a download propagates like every other
/// read. Returns `(soname-abi, abi-symbols)`.
#[allow(clippy::too_many_arguments)]
fn soname_and_symbol_legs(
    gateway: &dyn ObsGateway,
    candidate_matrix: Option<&BuildMatrix>,
    build_package: &str,
    package: &str,
    maintenance: bool,
    specified_repo: Option<&str>,
    previous_projects: &[String],
    removal_allow: &[String],
) -> Result<(CheckOutcome, CheckOutcome), GeectlError> {
    let unknown = |reason: String| CheckOutcome::Unknown { reason };
    // Both legs share the early evidence failures: no
    // judged surface, no symbol comparison either.
    let both_unknown = |reason: String| {
        let outcome = unknown(reason);
        (outcome.clone(), outcome)
    };
    if build_package.contains(':') {
        return Ok(both_unknown(format!(
            "flavor package {build_package} carries no judged soname surface"
        )));
    }
    let Some(matrix) = candidate_matrix else {
        return Ok(both_unknown(format!(
            "no candidate build matrix names soname evidence for {package}"
        )));
    };
    let candidate_project = matrix.project.as_str();
    let context = if maintenance {
        ValidationContext::Maintenance
    } else {
        ValidationContext::Devel
    };
    let credited: Vec<String> = if maintenance {
        specified_repo
            .map(|repo| vec![repo.to_string()])
            .unwrap_or_default()
    } else {
        matrix
            .results
            .results
            .iter()
            .filter(|cell| cell.project == candidate_project)
            .map(|cell| cell.repository.clone())
            .filter(|repository| {
                repository_arm(candidate_project, repository) == Some(RepositoryArm::Factory)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    if credited.is_empty() {
        return Ok(both_unknown(format!(
            "no credited repository in {candidate_project} carries soname evidence for {package}"
        )));
    }
    // The shared judged-cell derivation for this context:
    // one disposition per judged main-package cell, deduped
    // by canonical repository identity. The devel derivation
    // also names Leap-arm cells; the credited filter above
    // is what earns a repository soname credit, so only
    // credited identities' cells are read here. The dedupe
    // keys by identity, so a disposition names an arch of
    // the identity, not of one spelling: each credited
    // spelling's settled arches are that disposition
    // restricted to the arches the exact physical repository
    // carries a main-package cell for in the matrix, so
    // `openSUSE_Factory` built only on x86_64 and
    // `openSUSE_Tumbleweed` only on aarch64 are each read
    // for their own arch alone, while two spellings that
    // both built one arch are each read for it.
    let judged = judged_main_cells(context, matrix, build_package, specified_repo);
    // Read every credited candidate surface first: the
    // previous side is read only when at least one surface
    // can actually be judged.
    let mut outcomes: Vec<CheckOutcome> = Vec::new();
    let mut symbol_outcomes: Vec<CheckOutcome> = Vec::new();
    // A per-repository evidence failure unjudges both legs
    // for that repository; the present surfaces still judge.
    let push_both = |outcomes: &mut Vec<CheckOutcome>,
                     symbol_outcomes: &mut Vec<CheckOutcome>,
                     outcome: CheckOutcome| {
        symbol_outcomes.push(outcome.clone());
        outcomes.push(outcome);
    };
    let mut judgeable: Vec<(String, Vec<crate::gates::BinaryAbi>)> = Vec::new();
    for repository in &credited {
        let identity = repository_identity(candidate_project, repository);
        // The arches this exact physical repository carries
        // a main-package cell for: the disposition pool is
        // the identity's, the surface read is this
        // repository's, so only their intersection is this
        // repository's settled evidence. A flavor-only cell
        // carries no main surface and names no arch here.
        let physical_arches: BTreeSet<&str> = matrix
            .results
            .results
            .iter()
            .filter(|cell| {
                cell.project == candidate_project
                    && &cell.repository == repository
                    && cell
                        .statuses
                        .iter()
                        .any(|status| status.package == build_package)
            })
            .map(|cell| cell.arch.as_str())
            .collect();
        let cells: Vec<_> = judged
            .iter()
            .filter(|cell| {
                repository_identity(candidate_project, &cell.repository) == identity
                    && physical_arches.contains(cell.arch.as_str())
            })
            .collect();
        if cells
            .iter()
            .any(|cell| cell.disposition == JudgedCellDisposition::Unsettled)
        {
            push_both(
                &mut outcomes,
                &mut symbol_outcomes,
                unknown(format!(
                    "credited repository {repository} in {candidate_project} carries unsettled judged cells for {build_package}"
                )),
            );
            continue;
        }
        let settled_arches: BTreeSet<String> = cells
            .iter()
            .filter(|cell| cell.disposition == JudgedCellDisposition::SettledSucceeded)
            .map(|cell| cell.arch.clone())
            .collect();
        if settled_arches.is_empty() {
            // Every judged cell vanished or settled
            // not-succeeded: no surface evidence here, and
            // no dead leg beside settled evidence in
            // another credited repository.
            continue;
        }
        match gateway.binary_abi(
            candidate_project,
            build_package,
            repository,
            Some(&settled_arches),
        ) {
            Ok(Some(surface)) => {
                // Filter to exactly the settled cells even
                // though the read named them: a surface
                // carrying another arch's binaries is stale
                // evidence, never credit.
                let surface: Vec<_> = surface
                    .into_iter()
                    .filter(|binary| settled_arches.contains(&binary.arch))
                    .collect();
                if surface.is_empty() {
                    push_both(
                        &mut outcomes,
                        &mut symbol_outcomes,
                        unknown(format!(
                            "candidate binaries in {candidate_project}/{repository} carry no settled surface to judge"
                        )),
                    );
                } else {
                    // Every settled arch must carry installed
                    // binaries in the surface: a settled arch
                    // with none is partial evidence, Unknown
                    // for that arch, never Pass on the arches
                    // present. The present surface still
                    // judges, so a proven Fail dominates.
                    let surface_arches: BTreeSet<&str> =
                        surface.iter().map(|binary| binary.arch.as_str()).collect();
                    let missing: Vec<&str> = settled_arches
                        .iter()
                        .map(String::as_str)
                        .filter(|arch| !surface_arches.contains(arch))
                        .collect();
                    if !missing.is_empty() {
                        push_both(
                            &mut outcomes,
                            &mut symbol_outcomes,
                            unknown(format!(
                                "candidate binaries in {candidate_project}/{repository} carry no installed binaries for settled arch(es) {}: partial surface",
                                missing.join(", ")
                            )),
                        );
                    }
                    judgeable.push((repository.clone(), surface));
                }
            }
            Ok(None) => push_both(
                &mut outcomes,
                &mut symbol_outcomes,
                unknown(format!(
                    "candidate binaries in {candidate_project}/{repository} carry no surface to judge"
                )),
            ),
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(e) => push_both(
                &mut outcomes,
                &mut symbol_outcomes,
                unknown(format!(
                    "candidate binary metadata read failed for {candidate_project}/{repository}: {e}"
                )),
            ),
        }
    }
    if judgeable.is_empty() {
        let outcome = outcomes.into_iter().next().unwrap_or_else(|| {
            unknown(format!(
                "no credited repository in {candidate_project} carries settled soname evidence for {package}"
            ))
        });
        return Ok((outcome.clone(), outcome));
    }
    // The previous surface: union over the shipped
    // projects, absent from all of them a new package, any
    // unread one Unread (fail-closed: the readable side
    // alone never proves the comparison).
    let mut previous_surfaces: Vec<(String, Vec<crate::gates::BinaryAbi>)> = Vec::new();
    let previous = if previous_projects.is_empty() {
        PreviousAbi::Unread
    } else {
        let mut union: Vec<crate::gates::BinaryAbi> = Vec::new();
        let mut present = false;
        let mut unread = false;
        for project in previous_projects {
            match gateway.binary_abi(project, package, "standard", None) {
                Ok(Some(surface)) => {
                    present = true;
                    for binary in &surface {
                        if !union.contains(binary) {
                            union.push(binary.clone());
                        }
                    }
                    previous_surfaces.push((project.clone(), surface));
                }
                Ok(None) => {}
                Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                // Read every shipped project even after an
                // unread one: an auth failure in a later
                // project still propagates, never hides
                // behind the first unread read.
                Err(_) => {
                    unread = true;
                }
            }
        }
        if unread {
            PreviousAbi::Unread
        } else if present {
            PreviousAbi::Surface(union)
        } else {
            PreviousAbi::NewPackage
        }
    };
    // The retained-soname overlap from metadata alone:
    // canonical soname/arch keys a runtime binary provides
    // on both sides. Only binaries providing an overlap
    // key download, on either side — a bumped or dropped
    // soname, a soname-free candidate, and arches only one
    // side carries (the previous project's full arch set
    // beside a devel candidate's settled subset) download
    // nothing and cannot pollute the verdict.
    // Retained metadata is bounded before expansion: a
    // surface claiming more soname/arch keys than one
    // surface may judge reads Unknown and downloads
    // nothing, rather than retaining the claimed keys
    // whole to compute the overlap.
    let mut metadata_bound_exceeded = false;
    let mut previous_keys: BTreeSet<(String, String)> = BTreeSet::new();
    for (_, surface) in &previous_surfaces {
        let (keys, overflow) = retained_soname_keys(surface);
        metadata_bound_exceeded |= overflow;
        for key in keys {
            if previous_keys.len() >= MAX_TOTAL_ENTRIES && !previous_keys.contains(&key) {
                metadata_bound_exceeded = true;
                break;
            }
            previous_keys.insert(key);
        }
    }
    let overlaps: Vec<BTreeSet<(String, String)>> = judgeable
        .iter()
        .map(|(_, surface)| {
            let (keys, overflow) = retained_soname_keys(surface);
            metadata_bound_exceeded |= overflow;
            keys.intersection(&previous_keys).cloned().collect()
        })
        .collect();
    let overlap_union: BTreeSet<(String, String)> = overlaps
        .iter()
        .flat_map(|overlap| overlap.iter().cloned())
        .collect();
    // The leg-wide download plan: unique RPMs per side,
    // project and repository — a candidate rebuild may
    // reuse the previous filename with different bytes,
    // and the same filename in another credited spelling
    // or shipped project is another physical build — after
    // prefilter and dedupe. Past the aggregate bound
    // nothing downloads and the comparison reads Unknown.
    let mut planned: BTreeSet<SymbolDownloadKey> = BTreeSet::new();
    // The plan is bounded before expansion: counting
    // stops one past the leg bound, so claimed metadata
    // past it is never retained whole as download keys.
    'plan: {
        for (project, surface) in &previous_surfaces {
            for binary in filtered_symbol_binaries(surface, &overlap_union) {
                planned.insert(symbol_download_key(true, project, "standard", &binary));
                if planned.len() > MAX_LEG_SYMBOL_BINARIES {
                    break 'plan;
                }
            }
        }
        for ((repository, surface), overlap) in judgeable.iter().zip(&overlaps) {
            for binary in filtered_symbol_binaries(surface, overlap) {
                planned.insert(symbol_download_key(
                    false,
                    candidate_project,
                    repository,
                    &binary,
                ));
                if planned.len() > MAX_LEG_SYMBOL_BINARIES {
                    break 'plan;
                }
            }
        }
    }
    let plan_bound_exceeded = metadata_bound_exceeded || planned.len() > MAX_LEG_SYMBOL_BINARIES;
    let mut downloads = SymbolDownloads::default();
    // The previous symbol surface, read only when the
    // previous package is present and some credited
    // repository retains a soname: a new package passes
    // the warning leg with no download, an unread previous
    // reads Unknown. A failed symbol read unjudges the
    // warning leg alone; the soname leg still judges.
    let previous_symbols = match &previous {
        PreviousAbi::NewPackage => PreviousSymbols::NewPackage,
        PreviousAbi::Unread => PreviousSymbols::Unread,
        PreviousAbi::Surface(_) if plan_bound_exceeded || overlap_union.is_empty() => {
            // Nothing downloads: the bound outcome is
            // recorded per repository below, and a
            // no-overlap surface still carries the previous
            // binary/arch truth the outcome judges by.
            PreviousSymbols::Surface(SymbolSurface {
                binaries: previous_surfaces
                    .iter()
                    .map(|(_, surface)| surface.len())
                    .sum(),
                arches: previous_surfaces
                    .iter()
                    .flat_map(|(_, surface)| surface.iter().map(|binary| binary.arch.clone()))
                    .collect(),
                ..SymbolSurface::default()
            })
        }
        PreviousAbi::Surface(_) => {
            let mut union = SymbolSurface::default();
            let mut unread = false;
            for (project, surface) in &previous_surfaces {
                let filtered = filtered_symbol_binaries(surface, &overlap_union);
                if filtered.is_empty() {
                    continue;
                }
                match downloads.surface(gateway, true, project, package, "standard", &filtered) {
                    Ok(symbols) => union.absorb(symbols),
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    Err(_) => unread = true,
                }
            }
            if unread {
                PreviousSymbols::Unread
            } else {
                union.binaries = previous_surfaces
                    .iter()
                    .map(|(_, surface)| surface.len())
                    .sum();
                union.arches =
                    bounded_arches(previous_surfaces.iter().flat_map(|(_, surface)| {
                        surface.iter().map(|binary| binary.arch.as_str())
                    }));
                if union.arches.len() >= MAX_TOTAL_ENTRIES {
                    union.bound_exceeded = true;
                }
                PreviousSymbols::Surface(union)
            }
        }
    };
    for ((repository, surface), overlap) in judgeable.iter().zip(&overlaps) {
        outcomes.push(soname_abi_outcome(&previous, Some(surface), removal_allow));
        let symbol_outcome = if plan_bound_exceeded
            && matches!(previous_symbols, PreviousSymbols::Surface(_))
        {
            unknown(format!(
                "abi symbol comparison unjudgeable: retained symbol metadata or unique RPM downloads planned over the leg bounds ({MAX_TOTAL_ENTRIES} soname/arch keys, {MAX_LEG_SYMBOL_BINARIES} downloads)"
            ))
        } else {
            match &previous_symbols {
                PreviousSymbols::NewPackage => CheckOutcome::Pass,
                PreviousSymbols::Unread => unknown(
                    "previous symbol evidence was not read, so the symbol comparison did not run"
                        .to_string(),
                ),
                PreviousSymbols::Surface(previous_surface) if overlap.is_empty() => {
                    // No retained soname on a common arch:
                    // Pass when a common arch exists (the
                    // soname leg owns the bump/drop), Unknown
                    // when the evidence itself is missing.
                    let candidate_arches: BTreeSet<&str> =
                        surface.iter().map(|binary| binary.arch.as_str()).collect();
                    if previous_surface.binaries == 0 {
                        unknown(
                            "previous package exists but carries no binaries to judge symbols against"
                                .to_string(),
                        )
                    } else if candidate_arches
                        .iter()
                        .all(|arch| !previous_surface.arches.contains(*arch))
                    {
                        unknown(
                            "candidate and previous builds share no architecture to judge the symbol comparison on"
                                .to_string(),
                        )
                    } else {
                        CheckOutcome::Pass
                    }
                }
                PreviousSymbols::Surface(_) => {
                    let filtered = filtered_symbol_binaries(surface, overlap);
                    match downloads.surface(
                        gateway,
                        false,
                        candidate_project,
                        build_package,
                        repository,
                        &filtered,
                    ) {
                        Ok(mut symbols) => {
                            symbols.binaries = surface.len();
                            symbols.arches =
                                bounded_arches(surface.iter().map(|binary| binary.arch.as_str()));
                            if symbols.arches.len() >= MAX_TOTAL_ENTRIES {
                                symbols.bound_exceeded = true;
                            }
                            abi_symbols_outcome(&previous_symbols, Some(&symbols))
                        }
                        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                        Err(e) => unknown(format!(
                            "candidate symbol read failed for {candidate_project}/{repository}: {e}"
                        )),
                    }
                }
            }
        };
        symbol_outcomes.push(symbol_outcome);
    }
    let soname_outcome = if let Some(fail) = outcomes
        .iter()
        .find(|outcome| matches!(outcome, CheckOutcome::Fail { .. }))
    {
        fail.clone()
    } else if let Some(unknown_outcome) = outcomes
        .into_iter()
        .find(|outcome| matches!(outcome, CheckOutcome::Unknown { .. }))
    {
        unknown_outcome
    } else {
        CheckOutcome::Pass
    };
    // A proven removal dominates Unknown, like a proven
    // Fail on the soname leg; every repository's Note is
    // kept (deduped across identical spellings), and the
    // Unknown reasons stand beside it, bounded — neither
    // is dropped behind the other.
    // Retained aggregation detail is bounded across
    // repositories too: dedupe through a set, retain at
    // most the reason bound of each kind, and count the
    // rest as omitted rather than retaining every
    // repository detail whole.
    let mut notes: BTreeSet<String> = BTreeSet::new();
    let mut unknowns: BTreeSet<String> = BTreeSet::new();
    let mut omitted_notes = 0usize;
    let mut omitted_unknowns = 0usize;
    for outcome in &symbol_outcomes {
        match outcome {
            CheckOutcome::Note { detail } if !notes.contains(detail) => {
                if notes.len() >= crate::abi_symbols::MAX_RETAINED_REASONS {
                    omitted_notes += 1;
                } else {
                    notes.insert(detail.clone());
                }
            }
            CheckOutcome::Unknown { reason } if !unknowns.contains(reason) => {
                if unknowns.len() >= crate::abi_symbols::MAX_RETAINED_REASONS {
                    omitted_unknowns += 1;
                } else {
                    unknowns.insert(reason.clone());
                }
            }
            _ => {}
        }
    }
    let notes: Vec<String> = notes.into_iter().collect();
    let unknowns: Vec<String> = unknowns.into_iter().collect();
    let symbol_outcome = if !notes.is_empty() {
        let mut detail = bounded_join(&notes, 10, usize::MAX, 16_384);
        if omitted_notes > 0 {
            detail.push_str(&format!("; +{omitted_notes} more note(s) omitted"));
        }
        if !unknowns.is_empty() {
            detail.push_str(&format!(
                "; unjudgeable beside the proven removal: {}",
                bounded_join(&unknowns, 10, 512, 4_096)
            ));
            if omitted_unknowns > 0 {
                detail.push_str(&format!("; +{omitted_unknowns} more omitted"));
            }
        }
        CheckOutcome::Note { detail }
    } else if !unknowns.is_empty() {
        let mut reason = bounded_join(&unknowns, 10, 512, 4_096);
        if omitted_unknowns > 0 {
            reason.push_str(&format!("; +{omitted_unknowns} more omitted"));
        }
        unknown(reason)
    } else {
        CheckOutcome::Pass
    };
    Ok((soname_outcome, symbol_outcome))
}

/// Distinct arch strings retained bounded: claimed
/// arch metadata past the aggregate entry bound or the
/// name-length bound is never retained whole.
fn bounded_arches<'a>(arches: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
    let mut retained = BTreeSet::new();
    for arch in arches {
        if arch.len() > crate::abi_symbols::MAX_SYMBOL_NAME_BYTES {
            continue;
        }
        if retained.len() >= MAX_TOTAL_ENTRIES && !retained.contains(arch) {
            break;
        }
        retained.insert(arch.to_string());
    }
    retained
}

/// Canonical soname/arch keys the runtime binaries of one
/// surface provide: the metadata surface the abi-symbols
/// prefilter judges overlap by, retained bounded at the
/// aggregate entry bound with overflow reported rather
/// than retained whole. Non-ABI siblings
/// (`-devel`/`-debuginfo`/`-debugsource`) provide no
/// runtime surface.
fn retained_soname_keys(
    binaries: &[crate::gates::BinaryAbi],
) -> (BTreeSet<(String, String)>, bool) {
    let mut keys = BTreeSet::new();
    for binary in binaries
        .iter()
        .filter(|binary| !is_non_abi_binary(&binary.name))
    {
        for soname in &binary.sonames {
            let canonical = canonical_soname(soname);
            if canonical.len() > crate::abi_symbols::MAX_SYMBOL_NAME_BYTES
                || binary.arch.len() > crate::abi_symbols::MAX_SYMBOL_NAME_BYTES
            {
                return (keys, true);
            }
            let key = (canonical, binary.arch.clone());
            if keys.len() >= MAX_TOTAL_ENTRIES && !keys.contains(&key) {
                return (keys, true);
            }
            keys.insert(key);
        }
    }
    (keys, false)
}

/// The binaries of one surface providing an overlap key,
/// cloned with their sonames filtered to the overlap: only
/// these download, and only their retained sonames judge.
/// Duplicates dedupe before any download is planned and
/// the list stops one past the leg download bound, so
/// claimed metadata past it is never retained whole.
fn filtered_symbol_binaries(
    binaries: &[crate::gates::BinaryAbi],
    overlap: &BTreeSet<(String, String)>,
) -> Vec<crate::gates::BinaryAbi> {
    let mut seen: BTreeSet<(String, String, Vec<String>)> = BTreeSet::new();
    let mut filtered = Vec::new();
    for binary in binaries
        .iter()
        .filter(|binary| !is_non_abi_binary(&binary.name))
    {
        // One spelling per canonical soname, bounded one
        // past the judged bound so an over-bound binary
        // still reads unjudgeable: duplicate and
        // symbol-version variants of one retained soname
        // cannot expand retained leg metadata.
        let mut kept: BTreeSet<String> = BTreeSet::new();
        let mut sonames: Vec<String> = Vec::new();
        for soname in &binary.sonames {
            let canonical = canonical_soname(soname);
            if !overlap.contains(&(canonical.clone(), binary.arch.clone()))
                || !kept.insert(canonical)
            {
                continue;
            }
            sonames.push(soname.clone());
            if sonames.len() > crate::abi_symbols::MAX_JUDGED_SONAMES_PER_BINARY {
                break;
            }
        }
        if sonames.is_empty() {
            continue;
        }
        if !seen.insert((
            binary.arch.clone(),
            binary.filename.clone(),
            sonames.clone(),
        )) {
            continue;
        }
        let mut binary = binary.clone();
        binary.sonames = sonames;
        filtered.push(binary);
        if filtered.len() > MAX_LEG_SYMBOL_BINARIES {
            break;
        }
    }
    filtered
}

/// One planned download's identity: (side, project,
/// repository, arch, exact RPM filename, canonical judged
/// sonames).
type SymbolDownloadKey = (bool, String, String, String, String, Vec<String>);

/// One planned download's identity. The project and
/// repository are part of it: credited spellings are two
/// physical repositories and shipped projects are distinct
/// builds, so the same filename across them can carry
/// different bytes and symbol sets and must download (and
/// judge) separately; only a re-read of the same
/// project/repository shares a key and downloads once.
fn symbol_download_key(
    previous_side: bool,
    project: &str,
    repository: &str,
    binary: &crate::gates::BinaryAbi,
) -> SymbolDownloadKey {
    let canonical: BTreeSet<String> = binary
        .sonames
        .iter()
        .map(|soname| canonical_soname(soname))
        .collect();
    (
        previous_side,
        project.to_string(),
        repository.to_string(),
        binary.arch.clone(),
        binary.filename.clone(),
        canonical.into_iter().collect(),
    )
}

/// The leg's symbol downloads: per-project/repository
/// dedupe and the shared downloaded/extracted-byte budgets. Download
/// keys dedupe before any reading, cached fragments are
/// shared rather than deep-copied, and retained cache
/// metadata (keys, entries, symbols, reasons) is bounded
/// across both caches together: a fragment past the cache
/// bound is absorbed but not retained, so a re-read
/// downloads again under the byte budget instead of the
/// cache holding unbounded symbol copies beside the
/// union's own bound. Once the byte budget is spent,
/// further binaries are unjudgeable rather than
/// downloaded, with reasons and judged keys bounded
/// before expansion.
struct SymbolDownloads {
    previous_cache: BTreeMap<SymbolDownloadKey, std::rc::Rc<SymbolSurface>>,
    candidate_cache: BTreeMap<SymbolDownloadKey, std::rc::Rc<SymbolSurface>>,
    spent_bytes: usize,
    spent_extracted: u64,
    cached_symbols: usize,
    cached_symbol_bytes: usize,
    cached_entries: usize,
    cached_reasons: usize,
    cached_key_sonames: usize,
    cached_key_bytes: usize,
    /// Retained cached symbols across both caches; a field
    /// so tests can prove the bound at small scale.
    cache_symbol_bound: usize,
}

impl Default for SymbolDownloads {
    fn default() -> Self {
        Self {
            previous_cache: BTreeMap::new(),
            candidate_cache: BTreeMap::new(),
            spent_bytes: 0,
            spent_extracted: 0,
            cached_symbols: 0,
            cached_symbol_bytes: 0,
            cached_entries: 0,
            cached_reasons: 0,
            cached_key_sonames: 0,
            cached_key_bytes: 0,
            cache_symbol_bound: MAX_TOTAL_SYMBOLS,
        }
    }
}

impl SymbolDownloads {
    /// Retain one downloaded fragment in its side's cache
    /// when the retained metadata across both caches stays
    /// within bounds; past them the fragment is not
    /// retained and a re-read downloads again.
    fn cache_fragment(
        &mut self,
        previous_side: bool,
        key: SymbolDownloadKey,
        fragment: &std::rc::Rc<SymbolSurface>,
    ) {
        let symbols: usize = fragment
            .entries
            .iter()
            .map(|entry| entry.symbols.len())
            .sum();
        let symbol_bytes: usize = fragment
            .entries
            .iter()
            .map(|entry| symbol_name_bytes(&entry.symbols))
            .sum();
        // Key soname strings are retained cache metadata
        // too, counted like entries and reasons.
        let key_sonames = key.5.len();
        let key_bytes: usize = key.5.iter().map(|soname| soname.len()).sum();
        let reasons = fragment.unjudgeable.len()
            + fragment
                .unjudgeable
                .iter()
                .map(|reason| reason.omitted_scopes.len())
                .sum::<usize>();
        if self.previous_cache.len() + self.candidate_cache.len() >= MAX_LEG_SYMBOL_BINARIES
            || self.cached_symbols + symbols > self.cache_symbol_bound
            || self.cached_symbol_bytes + symbol_bytes > MAX_TOTAL_SYMBOL_BYTES
            || self.cached_entries + fragment.entries.len() > MAX_TOTAL_ENTRIES
            || self.cached_reasons + reasons > MAX_TOTAL_ENTRIES
            || self.cached_key_sonames + key_sonames > MAX_TOTAL_ENTRIES
            || self.cached_key_bytes + key_bytes > MAX_TOTAL_SYMBOL_BYTES
        {
            return;
        }
        self.cached_symbols += symbols;
        self.cached_symbol_bytes += symbol_bytes;
        self.cached_entries += fragment.entries.len();
        self.cached_reasons += reasons;
        self.cached_key_sonames += key_sonames;
        self.cached_key_bytes += key_bytes;
        if previous_side {
            self.previous_cache.insert(key, fragment.clone());
        } else {
            self.candidate_cache.insert(key, fragment.clone());
        }
    }

    /// One filtered surface's exported symbols, downloading
    /// each not-yet-downloaded binary through the gateway.
    fn surface(
        &mut self,
        gateway: &dyn ObsGateway,
        previous_side: bool,
        project: &str,
        package: &str,
        repository: &str,
        binaries: &[crate::gates::BinaryAbi],
    ) -> Result<SymbolSurface, GeectlError> {
        // Download keys dedupe before any reading: a
        // binary listed twice downloads and absorbs once.
        // A binary claiming more judged sonames than one
        // binary may judge is never deduped or cached by a
        // truncated key; it reads alone and the gateway
        // bound unjudges it.
        let mut seen: BTreeSet<SymbolDownloadKey> = BTreeSet::new();
        let mut planned: Vec<(
            &crate::gates::BinaryAbi,
            Option<SymbolDownloadKey>,
            BTreeSet<String>,
            bool,
        )> = Vec::new();
        for binary in binaries {
            let (canonical, overflow) =
                canonical_sonames_bounded(&binary.sonames, MAX_TOTAL_ENTRIES);
            let cacheable = !overflow && canonical.len() <= MAX_JUDGED_SONAMES_PER_BINARY;
            let key = cacheable.then(|| {
                (
                    previous_side,
                    project.to_string(),
                    repository.to_string(),
                    binary.arch.clone(),
                    binary.filename.clone(),
                    canonical.iter().cloned().collect::<Vec<String>>(),
                )
            });
            if let Some(key) = &key
                && !seen.insert(key.clone())
            {
                continue;
            }
            planned.push((binary, key, canonical, overflow));
            if planned.len() > MAX_LEG_SYMBOL_BINARIES {
                break;
            }
        }
        let mut union = SymbolSurface::default();
        if planned.len() > MAX_LEG_SYMBOL_BINARIES {
            // Past the leg download bound nothing downloads;
            // judged keys record bounded and the comparison
            // reads bound-exceeded.
            union.bound_exceeded = true;
            for (binary, _, canonical, overflow) in &planned {
                union.add_judged_keys(&binary.arch, canonical, *overflow);
            }
            union.bound_metadata();
            return Ok(union);
        }
        for (index, (binary, key, canonical, overflow)) in planned.iter().enumerate() {
            // The judged keys are metadata truth, recorded
            // bounded whether the fragment downloads, hits
            // the cache or fails: they scope unjudgeable
            // reasons.
            union.add_judged_keys(&binary.arch, canonical, *overflow);
            if union.bound_exceeded && index > 0 {
                // Bound-exceeded judges nothing; further
                // downloads cannot change the outcome.
                break;
            }
            if let Some(key) = key {
                let cache = if previous_side {
                    &self.previous_cache
                } else {
                    &self.candidate_cache
                };
                if let Some(fragment) = cache.get(key) {
                    let fragment = fragment.clone();
                    union.absorb_ref(&fragment);
                    union.downloaded_bytes -= fragment.downloaded_bytes;
                    union.extracted_bytes -= fragment.extracted_bytes;
                    continue;
                }
            }
            if self.spent_bytes >= MAX_LEG_DOWNLOAD_BYTES
                || self.spent_extracted >= MAX_LEG_EXTRACTED_BYTES
            {
                // Every remaining binary is unjudged, scoped
                // per judged soname (judged keys recorded
                // for all of them) so a spelling retaining
                // only some of them reads Unknown for its
                // own sonames and is not polluted by the
                // rest. Reasons and keys are bounded before
                // expansion: past the bounds the summary
                // carries the scopes and the surface reads
                // bound-exceeded, never one retained reason
                // per remaining binary and soname.
                for (remaining, _, canonical, overflow) in &planned[index..] {
                    union.add_judged_keys(&remaining.arch, canonical, *overflow);
                    union.add_scoped_unjudgeable(
                        &remaining.arch,
                        canonical,
                        *overflow,
                        &format!(
                            "abi-symbols leg download/extracted byte bound spent before {} ({})",
                            remaining.name, remaining.arch
                        ),
                    );
                    if union.bound_exceeded {
                        break;
                    }
                }
                break;
            }
            let fragment = std::rc::Rc::new(gateway.binary_symbols(
                project,
                package,
                repository,
                std::slice::from_ref(binary),
                MAX_LEG_DOWNLOAD_BYTES - self.spent_bytes,
                MAX_LEG_EXTRACTED_BYTES - self.spent_extracted,
            )?);
            self.spent_bytes += fragment.downloaded_bytes;
            self.spent_extracted += fragment.extracted_bytes;
            if let Some(key) = key {
                self.cache_fragment(previous_side, key.clone(), &fragment);
            }
            union.absorb_ref(&fragment);
        }
        union.bound_metadata();
        Ok(union)
    }
}

/// The filing target project the daemon gate's
/// version-downgrade rule classifies by: the resolved changelog
/// target's project when one exists; on the Gitea arm, which
/// resolves no OBS changelog target, the Leap release project
/// — a release kind, so the downgrade rule judges the branch
/// spec against the pool base snapshot. `None` otherwise: the
/// source leg then reads Unknown rather than stamping a proven
/// Pass over an unjudged downgrade.
fn gate_target_project(
    changelog_project: Option<&str>,
    gitea_arm: bool,
    target: &Target,
) -> Option<String> {
    match changelog_project {
        Some(project) => Some(project.to_string()),
        None if gitea_arm => maintenance_release_project(target),
        None => None,
    }
}

/// The `ownership` gate outcome for one plan, daemon-read
/// through the gateway. A maintenance filing introduces no
/// package (the package already lives in the Leap target), and
/// neither does a Factory filing for a package Factory already
/// holds: both pass. A package Factory does not hold yet is
/// judged on the devel pair's effective ownership — the
/// package- and project-scoped owner entries' bugowner and
/// maintainer holders, read package-scoped first and only
/// until each role carries a live holder (the shared
/// ownership judge decides). A failed read is Unknown,
/// never a pass and never proven-empty; an auth failure
/// propagates and aborts the run, like the build leg.
fn ownership_gate_outcome(
    gateway: &dyn ObsGateway,
    plan: &UpdatePlan,
    maintenance: bool,
) -> Result<CheckOutcome, GeectlError> {
    if maintenance {
        return Ok(CheckOutcome::Pass);
    }
    let Some(devel_project) = plan.devel_project.as_deref() else {
        return Ok(CheckOutcome::Unknown {
            reason: format!(
                "no devel project names ownership evidence for {}",
                plan.package
            ),
        });
    };
    let devel_package = plan.devel_package.as_deref().unwrap_or(&plan.package);
    match gateway.source_files(geectl::obs::FACTORY_PROJECT, &plan.package) {
        Ok(_) => return Ok(CheckOutcome::Pass),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
        Err(e) => {
            return Ok(CheckOutcome::Unknown {
                reason: format!(
                    "daemon Factory-existence read failed for {}: {e}",
                    plan.package
                ),
            });
        }
    }
    let owners = match gateway.owners(devel_project, devel_package) {
        Ok(owners) => owners,
        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
        Err(e) => {
            return Ok(CheckOutcome::Unknown {
                reason: format!(
                    "daemon ownership read failed for {devel_project}/{devel_package}: {e}"
                ),
            });
        }
    };
    // The shared judge reads the effective holders
    // package-scoped first, stopping at each role's first
    // live holder. This leg reaches it only when Factory's
    // meta already named the devel pair; a package absent
    // from Factory never resolves a plan, so its
    // introduction is judged on the forward path, which
    // knows the devel pair independently (see
    // `ownership_outcome_for_owners`).
    let acting_login = gateway
        .acting_login()
        .filter(|login| !login.trim().is_empty());
    ownership_outcome_for_owners(gateway, &owners, devel_package, acting_login.as_deref())
}

/// The specified-repository definition the candidate branch
/// project must carry for `release_project`: named
/// [`specified_repository`], building against the release
/// project's `standard` repository, for exactly that
/// repository's architectures, with no other definition
/// fields — no rebuild/block/linkedbuild mode, no
/// download-on-demand source, no release target, no
/// hostsystem. The architectures are read
/// from the release project, never assumed: a release project
/// with no `standard` repository, or one with no
/// architectures, is no baseline to build a candidate
/// against and fails closed.
fn specified_repository_definition(
    gateway: &dyn ObsGateway,
    release_project: &str,
) -> Result<Repository, GeectlError> {
    let repositories = gateway.list_repositories(release_project)?;
    let standard = repositories
        .iter()
        .find(|repository| repository.name == "standard")
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "release project {release_project} carries no standard repository: no baseline architectures to build the candidate against; determination required"
                ),
            )
        })?;
    if standard.arch.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "release project {release_project} standard repository carries no architectures: no baseline cells to compare 1:1; determination required"
            ),
        ));
    }
    Ok(Repository {
        name: specified_repository(release_project),
        arch: standard.arch.clone(),
        paths: vec![(release_project.to_string(), "standard".to_string())],
        rebuild: None,
        block: None,
        linkedbuild: None,
        downloads: Vec::new(),
        release_targets: Vec::new(),
        hostsystem: Vec::new(),
    })
}

/// Whether `actual` is the specified-repository definition
/// `expected`, every field of it: the same name, the same
/// architecture set (order is not identity, a duplicate is),
/// the same rebuild paths, and the same rebuild, block and
/// linkedbuild modes, downloads, release targets and
/// hostsystem — all empty or unset in the expected
/// definition. Any other definition builds in another
/// environment than the baseline (a download-on-demand
/// source can supply inputs the release standard lacks and
/// mask a regression; a release target can auto-release
/// candidate builds), or for other architectures, and is
/// not 1:1 evidence.
fn repository_definition_matches(actual: &Repository, expected: &Repository) -> bool {
    fn arch_set(repository: &Repository) -> Vec<&str> {
        let mut arch: Vec<&str> = repository.arch.iter().map(String::as_str).collect();
        arch.sort_unstable();
        arch
    }
    actual.name == expected.name
        && arch_set(actual) == arch_set(expected)
        && actual.paths == expected.paths
        && actual.rebuild == expected.rebuild
        && actual.block == expected.block
        && actual.linkedbuild == expected.linkedbuild
        && actual.downloads == expected.downloads
        && actual.release_targets == expected.release_targets
        && actual.hostsystem == expected.hostsystem
}

/// Verify the candidate branch project carries the specified
/// repository for `release_project` with the exact definition
/// ([`specified_repository_definition`], every field).
/// Missing, or present with another definition, fails closed
/// naming the gap: a candidate carrying only `standard` (or
/// nothing — the Gitea maintenance branch copies no
/// repositories) has no specified-repository build evidence.
/// The worker verifies it when the maintenance run finishes
/// and the submitter re-verifies it at filing time, so a
/// definition that drifted in between, or a legacy pending
/// filing whose candidate never got the repository,
/// escalates naming the gap instead of filing on
/// wrong-baseline cells or deferring undetermined hourly
/// forever. A definition gap is `InvalidInput`; a read
/// failure propagates its own kind, so callers stop on auth
/// and defer only a transient read.
pub(crate) fn verify_specified_repository(
    gateway: &dyn ObsGateway,
    candidate_project: &str,
    release_project: &str,
) -> Result<(), GeectlError> {
    let expected = specified_repository_definition(gateway, release_project)?;
    let repositories = gateway.list_repositories(candidate_project)?;
    let Some(actual) = repositories
        .iter()
        .find(|repository| repository.name == expected.name)
    else {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "candidate project {candidate_project} carries no {} repository building against {release_project}/standard: the worker route must add it (geectl remote repo-add) before filing; a standard repository there is not specified-repository evidence; determination required",
                expected.name
            ),
        ));
    };
    if !repository_definition_matches(actual, &expected) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "candidate project {candidate_project} repository {} definition {actual:?} is not the specified definition {expected:?} building against {release_project}/standard: it does not build in the baseline environment; determination required",
                expected.name
            ),
        ));
    }
    Ok(())
}

/// Ensure the candidate branch project carries the specified
/// repository for `release_project`: verify the exact
/// definition when present, add it through the gateway
/// (geectl's typed `add_repository`) when absent, then verify
/// what landed. A same-named repository with another
/// definition fails closed, never overwritten. In dry-run
/// the step is planned and nothing is read or added: the
/// branch project itself may not exist yet.
fn ensure_specified_repository(
    gateway: &dyn ObsGateway,
    candidate_project: &str,
    release_project: &str,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    if !dry_run.live() {
        dry_run.note(&format!(
            "would ensure repository {} in {candidate_project} building against {release_project}/standard with the release standard architectures",
            specified_repository(release_project)
        ));
        return Ok(());
    }
    let expected = specified_repository_definition(gateway, release_project)?;
    let repositories = gateway.list_repositories(candidate_project)?;
    if let Some(actual) = repositories
        .iter()
        .find(|repository| repository.name == expected.name)
    {
        if repository_definition_matches(actual, &expected) {
            return Ok(());
        }
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "candidate project {candidate_project} repository {} definition {actual:?} is not the specified definition {expected:?} building against {release_project}/standard: refusing to overwrite it; determination required",
                expected.name
            ),
        ));
    }
    gateway.add_repository(candidate_project, &expected, dry_run)?;
    verify_specified_repository(gateway, candidate_project, release_project)
}

/// The shipped executor: in dry-run it logs the would-do
/// steps (branch, bump, spec-cleaner, build, rpmcrab, audit) and returns
/// [`Execution::Planned`]; in live mode it refuses, because the live
/// executor is the agent/CI step and is the remaining work. Refusing is
/// the safe answer: a live SR is filed only for an update that was
/// actually performed.
pub struct DryRunExecutor;

impl UpdateExecutor for DryRunExecutor {
    fn execute(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        dry_run: &DryRun,
        report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        _handoff: Option<&HandoffRecord>,
        _handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String> {
        if dry_run.live() {
            return Err(
                "live update executor is not configured yet (the agent/CI step); \
                 refusing to file a submit request on an unexecuted plan"
                    .to_string(),
            );
        }
        let branch = plan
            .branch_project
            .clone()
            .unwrap_or_else(|| "<unresolved home project>".to_string());
        // The branch step's refs: the branch project once the plan
        // resolved one. The gate-stamp tree and pending filing stay
        // empty here — the gate runs after execution, the submitter
        // owns the filing — and `report_content` merges refs
        // incrementally, so a report that carries only the branch
        // project never drops a ref recorded earlier.
        let branch_progress = || HandoffProgress {
            branch_project: plan.branch_project.clone(),
            ..HandoffProgress::default()
        };
        match &plan.target {
            // A Leap update is a backport, not a version bump, and
            // its branch is the server-derived maintenance branch
            // (from the maintained project, not a devel project).
            Target::Leap { .. } => {
                // The branch step routes by release, like the filing
                // (`Target::maintenance_route`, one helper shared
                // with `run_maintenance`): a NotMaintained target
                // never reaches here through `run_maintenance` (it
                // refuses first), so fail closed rather than
                // branching a release with no maintenance.
                let route = plan.target.maintenance_route();
                if matches!(route, MaintenanceRoute::Obs { .. }) {
                    match &plan.branch_project {
                        Some(branch_project) => {
                            let options = MaintenanceBranchOptions::new()
                                .with_target_project(branch_project)
                                .map_err(|e| e.to_string())?;
                            let landed = gateway
                                .maintenance_branch(&plan.package, &options, dry_run)
                                .map_err(|e| e.to_string())?;
                            if let Some(result) = landed
                                && result.target_project != *branch_project
                            {
                                return Err(format!(
                                    "maintenance branch for {} landed in {}, not the plan's branch project {}",
                                    plan.package, result.target_project, branch_project
                                ));
                            }
                        }
                        None => {
                            // No branch project resolved: the branch
                            // cannot be requested. The OBS route
                            // always carries a matched instance
                            // through `run_maintenance`, so this is
                            // unreachable there — fail closed rather
                            // than planning update steps with nowhere
                            // to branch.
                            return Err(format!(
                                "no branch project resolved for {} on {}: no maintenance branch can be requested",
                                plan.package, plan.target
                            ));
                        }
                    }
                } else if matches!(route, MaintenanceRoute::Gitea) {
                    // No Gitea arm wired: the branch cannot be
                    // requested — the target build already planned
                    // with a note for this (see `run_maintenance`
                    // step 4), so note it here too and continue
                    // instead of escalating a dry-run that has
                    // nothing to execute. Any other branch failure
                    // propagates like the OBS arm's.
                    let options = GiteaMaintenanceBranchOptions {
                        target_project: plan.branch_project.clone(),
                        ..GiteaMaintenanceBranchOptions::default()
                    };
                    match gateway.maintenance_branch_gitea(
                        &plan.package,
                        &plan.target.to_string(),
                        &options,
                        dry_run,
                    ) {
                        Ok(Some(result))
                            if plan
                                .branch_project
                                .as_deref()
                                .is_some_and(|branch| result.target_project != branch) =>
                        {
                            return Err(format!(
                                "maintenance branch for {} landed in {}, not the plan's branch project {}",
                                plan.package,
                                result.target_project,
                                plan.branch_project.as_deref().unwrap_or_default()
                            ));
                        }
                        Ok(_) => {}
                        Err(e) if is_missing_gitea_arm(&e) => {
                            dry_run.note(&format!(
                                "would fork pool/{} for {} (no Gitea client configured)",
                                plan.package, plan.target
                            ));
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                } else {
                    // NotMaintained: no branch can be requested for
                    // a release with no maintenance — fail closed
                    // rather than planning update steps for a
                    // target that can never be filed.
                    return Err(format!(
                        "{} is not a maintained Leap release: no maintenance branch can be requested for it",
                        plan.target
                    ));
                }
                // The candidate project must carry the
                // specified repository for the release, building
                // against the release project's `standard` with
                // its architectures: the OBS maintenance branch
                // creates it server-side, the Gitea branch
                // copies no repositories at all. Verify, and
                // add it when absent; a same-named repository
                // with another definition fails closed.
                if let (Some(branch_project), Some(release_project)) = (
                    plan.branch_project.as_deref(),
                    maintenance_release_project(&plan.target),
                ) {
                    ensure_specified_repository(gateway, branch_project, &release_project, dry_run)
                        .map_err(|e| e.to_string())?;
                }
                report("branch", branch_progress())?;
                dry_run.note(&format!(
                    "would apply the Leap update for {} (backport patch + Release bump + one .changes entry)",
                    plan.package
                ));
                report("bump", HandoffProgress::default())?;
            }
            Target::Factory => {
                dry_run.note(&format!(
                    "would branch {} from {} into {}",
                    plan.package,
                    plan.devel_project
                        .as_deref()
                        .unwrap_or("<no devel project>"),
                    branch
                ));
                report("branch", branch_progress())?;
                dry_run.note(&format!(
                    "would bump {} to {} (tarball + Version + one .changes entry)",
                    plan.package, plan.upstream_version
                ));
                report("bump", HandoffProgress::default())?;
            }
        }
        dry_run.note(&format!(
            "would run spec-cleaner -i --remove-groups --suse-copyright on {}",
            plan.package
        ));
        dry_run.note(&format!("would build {} in OBS ({})", plan.package, branch));
        report("build", HandoffProgress::default())?;
        dry_run.note(&format!(
            "would run rpmcrab over the built RPMs for {} (target 0E/0W)",
            plan.package
        ));
        if let Some(note) = &plan.cve_regression_test {
            dry_run.note(&format!("would {note}"));
        }
        dry_run.note(&format!(
            "would run the pre-filing adversarial audit for {}",
            plan.package
        ));
        report("validate", HandoffProgress::default())?;
        Ok(Execution::Planned)
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // The dry-run fallback spawns nothing (live mode
        // refuses in `execute`): its intent names no
        // backend and resolves by revoke alone.
        None
    }

    /// Backend-agnostic orphan stop (see
    /// `UpdateExecutor::stop_spawn`): selection can
    /// fall back to this executor after a crash under
    /// another backend, so the derived container is
    /// stopped and confirmed here, never assumed gone.
    fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
        crate::live_executor::stop_spawn_backend_agnostic(spawn)
    }
}

/// Which forge an auth failure names. The dispatcher renders the
/// remediation from it: OBS failures name `GEECTL_OBS_*`, Gitea failures
/// name the Gitea token — a Gitea failure must never render as an
/// OBS credential failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthForge {
    Obs,
    Gitea,
}

/// Map a geectl failure to the outcome: an auth failure is a
/// run-level failure ([`WorkerOutcome::AuthRejected`]), anything else
/// escalates the package. `what` names the step ("open-SR check failed
/// for foo", "SR filing failed", "maintenance incident filing failed").
/// `forge` names the forge the call ran against, so the auth outcome
/// carries the right remediation. The variant is preserved: an auth
/// failure at filing time stays distinguishable so the dispatcher
/// fails the run loudly instead of escalating the package. Geectl's
/// no-credentials error names its own `GEECTL_OBS_*` variables and
/// freshcrab reads the same ones, so the reason carries them
/// verbatim. The kind is preserved, so the auth/escalate decision is
/// unaffected.
fn map_failure_to_outcome(e: &GeectlError, what: &str, forge: AuthForge) -> WorkerOutcome {
    let reason = format!("{what}: {e}");
    if e.kind() == ErrorKind::AuthFailed {
        WorkerOutcome::AuthRejected { reason, forge }
    } else {
        WorkerOutcome::Escalated {
            reason,
            handoff: None,
        }
    }
}

/// The outcome of driving one queue entry through the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerOutcome {
    /// The dedup re-check says the update is already handled (the devel
    /// project already has the version, or an open SR targets the
    /// package). No SR is filed.
    Skipped { reason: String },
    /// No devel project could be resolved for the package. The entry
    /// escalates; filing needs a target.
    NoDevelProject,
    /// The package is not maintained on the entry's target (no
    /// maintained instance for it), so no maintenance incident can
    /// be filed. The entry escalates; the dispatcher handles it
    /// like `NoDevelProject`.
    NotMaintained { reason: String },
    /// Dry-run: the full plan and (when the branch project resolved)
    /// the exact filing payload (submit request or maintenance
    /// incident) were logged and verified; nothing was filed and
    /// nothing changed. `payload` is None when the branch project
    /// could not be resolved (see `UpdatePlan::branch_project`).
    Planned {
        plan: UpdatePlan,
        payload: Option<FilingPayload>,
    },
    /// The worker stopped mid-item and hands the handoff record
    /// back: the dispatcher re-spawns the worker with the record as
    /// context (the LLM-side takeover, while the per-fingerprint
    /// attempts and the remaining allocation allow it) or escalates
    /// with the record when they do not. The live executor is the
    /// remaining work, so the current worker never returns this;
    /// the variant is the seam the LLM worker reports through.
    Stuck { handoff: HandoffRecord },
    /// The update could not be completed (a check failed, the plan was
    /// invalid, or live mode lacks its executor). Escalate with the
    /// reason and, when the stop carries a handoff record, the
    /// record: the dispatcher routes it by kind (an `Llm` record is
    /// the LLM-side takeover, a `Human` record the human escalation).
    Escalated {
        reason: String,
        handoff: Option<HandoffRecord>,
    },
    /// The forge API rejected the credentials (401/403) on a check or on
    /// filing. This is a run-level failure — bad or rotated
    /// credentials: the dispatcher stops the batch and fails the run
    /// loudly. The entry stays pending for the next run. `forge`
    /// names the forge whose credentials failed, so the dispatcher
    /// renders that forge's remediation (OBS: `GEECTL_OBS_*`; Gitea: the
    /// Gitea token) instead of always naming OBS.
    AuthRejected { reason: String, forge: AuthForge },
    /// Live: the update is done and the gate run is recorded, so
    /// the filing is ready for the submitter queue: the plain
    /// parts the submitter rebuilds the payload from, bound to the
    /// gate stamp's tree. The worker never files inline; the
    /// dispatcher records the filing as pending and the submitter
    /// files it after re-checking the stamp for the exact tree.
    /// `ocr_verdict` is the daemon grader's verdict on the
    /// exact tree — or, when grading is deferred (dry/report/
    /// drain), the worker GO claim capped attested for the
    /// held filing. A claimed NO-GO never reaches this
    /// outcome: the finish judged it before grading/stamping.
    /// Boxed: the verdict is a
    /// heap record, and inline it makes this variant trip
    /// `clippy::large_enum_variant` — the filing is boxed for the
    /// same reason.
    ReadyToFile {
        plan: UpdatePlan,
        filing: Box<PendingFiling>,
        ocr_verdict: Box<OcrVerdict>,
    },
    /// Live: the update was handed to an agent backend (Muse
    /// handover file or opencode container). The entry stays
    /// parked with its lock held and the spawn record on it
    /// until the collect step finishes it — the dispatcher
    /// records the spawn and keeps the lock (see the `Started`
    /// arm); it never marks the entry done or escalated here.
    Started { spawn: crate::queue::SpawnRecord },
}

/// The Factory prologue, factored for `run` and `collect`: the
/// devel lookup, the two dedup re-checks, the branch project,
/// and the plan. An early return is a `WorkerOutcome`, not an
/// error — the caller returns it as the outcome.
struct FactoryPlan {
    devel_project: String,
    devel_package: String,
    plan: UpdatePlan,
}

/// The maintenance prologue, factored for `run_maintenance` and
/// `collect`: the forge route, the maintained instance, the plan,
/// and the maintenance target. `target` is `None` only in
/// dry-run when the Gitea arm is missing (a note, not an
/// escalation); live mode escalates there instead, so `collect`
/// treats a missing target as an escalation.
struct MaintenancePlan {
    instance: Option<MaintainedInstance>,
    target: Option<MaintenanceTarget>,
    plan: UpdatePlan,
}

/// Error from worker operations (kept as a plain String in
/// [`WorkerOutcome::Escalated`]; this type is for the plan builder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerError(pub String);

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "worker error: {}", self.0)
    }
}

impl std::error::Error for WorkerError {}

/// The duplicated-binaries outcome over one published-binary
/// search per distinct candidate name. A non-auth search
/// failure is partial evidence, never the end of the read:
/// the remaining names' independent searches still run with
/// the partial set, so a duplicate a later name proves fails
/// the leg whichever name sorts first, and an auth failure
/// on a later search still propagates. A duplicate already
/// proven on the rows read dominates the failed searches;
/// an Unknown carries every failure. No search read at all
/// (every search failed, or the candidate named no binary
/// to search) is Unread, never a partial listing with no
/// rows behind it.
fn duplicated_binaries_search_outcome<F>(
    own_sources: &[String],
    candidate: &CandidateBinaries,
    target_project: &str,
    mut search: F,
) -> Result<CheckOutcome, GeectlError>
where
    F: FnMut(&str) -> Result<(Vec<PublishedBinaryRow>, bool), GeectlError>,
{
    let names: BTreeSet<&str> = candidate
        .binaries
        .iter()
        .map(|binary| binary.name.as_str())
        .collect();
    let mut rows = Vec::new();
    let mut partial = false;
    let mut reads_ok = 0usize;
    let mut read_failures: Vec<String> = Vec::new();
    for name in names {
        match search(name) {
            Ok((found, complete)) => {
                reads_ok += 1;
                rows.extend(found);
                // A listing the read cannot prove complete
                // is partial evidence: a proven duplicate
                // still fails, absence proves nothing.
                partial |= !complete;
            }
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(e) => {
                partial = true;
                // Preserve which target project and binary
                // the failed search was for, and the error:
                // a bare partial listing hides why the leg
                // could not prove absence.
                read_failures.push(format!(
                    "published-binary search for {name} in {target_project}/standard failed ({e})"
                ));
            }
        }
    }
    let listing = if reads_ok == 0 {
        RepoListing::Unread
    } else if partial {
        RepoListing::Partial(rows)
    } else {
        RepoListing::Complete(rows)
    };
    let outcome = duplicated_binaries_outcome(own_sources, Some(candidate), &listing);
    Ok(match outcome {
        CheckOutcome::Unknown { reason } if !read_failures.is_empty() => CheckOutcome::Unknown {
            reason: format!("{}; {reason}", read_failures.join("; ")),
        },
        outcome => outcome,
    })
}

/// The worker: one queue entry, one update.
pub struct Worker<'a> {
    gateway: &'a dyn ObsGateway,
    executor: &'a dyn UpdateExecutor,
    /// The OBS home project from config (empty = unset; see
    /// `resolve_branch_project`).
    home_project: String,
    dry_run: &'a DryRun,
    /// The shared stage-timing store, when the caller attached
    /// one with [`Worker::with_metrics`]: spawn/run/collect
    /// timings record into it. `None` keeps the worker
    /// metric-free, so the existing `Worker::new` call sites
    /// don't change.
    metrics: Option<&'a Metrics>,
    /// The daemon spec-cleaner runner for the gate's spec legs:
    /// the pinned system tool in production, a clean test double
    /// under test support, an injected runner in forged-claim
    /// probes. Never the worker's attested step.
    spec_cleaner: &'a dyn SpecCleanerRunner,
    /// The daemon rpmcrab runner for the spec-notices leg:
    /// the pinned system tool in production, a clean test
    /// double under test support, an injected runner in
    /// forged-claim probes. Never the worker's attested step
    /// or its reported counters.
    rpmcrab: &'a dyn RpmcrabRunner,
    /// The operator-configured intentional build cycles the
    /// `build-cycle` gate leg allows to close
    /// (`build_cycle_allowlist:` in config.yaml). Empty by
    /// default: no cycle is pre-approved.
    build_cycle_allowlist: Vec<Vec<String>>,
    /// The loaded config's watch scope, for the gate's
    /// tracked leg: the daemon re-reads the exclusion at
    /// filing time. `None` until the pipeline attaches it
    /// with [`Worker::with_watch_scope`] — the tracked leg
    /// then reads Unknown, never an unattested Pass.
    watch_scope: Option<crate::config::PreparedWatchScope>,
    /// The daemon-run grader for the adversarial leg: the
    /// separate container the pipeline wires from the agent
    /// config in production, a clean test double under test
    /// support, unavailable otherwise — never the worker's
    /// attested verdict.
    grader: &'a dyn DaemonGrader,
    /// Whether this run may spend the daemon grader: testing
    /// and live collect/dispatch grade; dry-run and drain
    /// (report-only/kill) collect defer grading, so those
    /// modes are unaffected — the held/planned filing carries
    /// the attested claim and live filing refuses it until a
    /// grading collect replaces it.
    grader_enabled: bool,
    /// Daemon grader outcomes this worker produced, drained
    /// by the pipeline/dispatcher into the observer ledger:
    /// the grader container reports no tokens, so a spawned
    /// run meters at the observer's action-unit estimate,
    /// attributed to the package under the grader model, and
    /// a definite pre-launch failure releases it unspent.
    grader_spends: std::cell::RefCell<Vec<GraderSpend>>,
    /// The budget decision for this entry's fresh grader,
    /// taken by the pipeline/dispatcher (which owns the
    /// observer) before the worker runs: a reservation to
    /// commit on spawn and release without one, or a denial
    /// that leaves the leg NOT-PROVEN without launching the
    /// grader. Cached verdict reuse never consults it, so
    /// reuse stays free even on an exhausted budget.
    grader_budget: std::cell::RefCell<GraderBudget>,
    /// The per-package overrides from config, for the
    /// `source-binaries` gate leg's exact-name allowlist and
    /// the `soname-abi` gate leg's exact-name removal
    /// allowlist. Empty when the caller attached none: every
    /// artifact name / uncovered soname removal then fails
    /// that leg.
    package_overrides: &'a [PackageOverride],
    /// The operator's recorded intentional-downgrade
    /// decisions from config, for the daemon gate's EVR
    /// downgrade leg. Empty authorizes nothing.
    downgrade_overrides: &'a [crate::config::DowngradeOverride],
    /// The URL downloader for the gate source leg's URL
    /// enforce comparison: the system downloader in
    /// production, a no-fetch double under test support, an
    /// injected downloader in probes. `None` leaves a pending
    /// URL download unjudged and the leg Unknown.
    url_downloader: Option<&'a (dyn geectl::local_build::UrlDownloader + Send + Sync)>,
}

/// One daemon grader outcome to settle in the observer
/// ledger: `spawned` commits the estimate (the run started,
/// whatever it later did), not-spawned releases the
/// reservation with no charge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraderSpend {
    pub package: String,
    pub model: String,
    /// The observer reservation taken before the fresh
    /// grade, when the caller reserved one.
    pub reservation: Option<u64>,
    pub spawned: bool,
}

/// The per-entry grader budget decision (see the worker
/// field): set by the caller that owns the observer before
/// each collect/dispatch entry, consumed by the first fresh
/// grade, and drained after the entry so an unused
/// reservation (cached reuse, other legs red, deferred,
/// staging failure before the request) releases unspent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraderBudget {
    /// No observer reservation: the grade proceeds and a
    /// spawned run drains for metering, as before.
    Unchecked,
    /// The estimate is reserved under this observer
    /// reservation id.
    Reserved(u64),
    /// The budget check refused (exhausted, throttled, or
    /// the ledger cannot account the estimate): a fresh
    /// grader must not launch.
    Denied(String),
    /// This entry's reservation was already consumed by a
    /// fresh grade: a second fresh grade in the same entry
    /// has no reservation and must not launch unreserved.
    Spent,
}

impl<'a> Worker<'a> {
    pub fn new(
        gateway: &'a dyn ObsGateway,
        executor: &'a dyn UpdateExecutor,
        home_project: &str,
        dry_run: &'a DryRun,
    ) -> Self {
        Worker {
            gateway,
            executor,
            home_project: home_project.to_string(),
            dry_run,
            metrics: None,
            // Production starts scopeless (tracked Unknown,
            // fail-closed) until the pipeline attaches the
            // loaded config's scope; tests get the
            // empty-config scope, like the clean spec-cleaner
            // double above.
            #[cfg(any(test, feature = "test-support"))]
            watch_scope: Some(crate::test_support::broad_watch_scope()),
            #[cfg(not(any(test, feature = "test-support")))]
            watch_scope: None,
            #[cfg(any(test, feature = "test-support"))]
            spec_cleaner: &crate::test_support::CLEAN_SPEC_CLEANER,
            #[cfg(not(any(test, feature = "test-support")))]
            spec_cleaner: &crate::gates::SYSTEM_SPEC_CLEANER,
            #[cfg(any(test, feature = "test-support"))]
            rpmcrab: &crate::test_support::CLEAN_RPMCRAB,
            #[cfg(not(any(test, feature = "test-support")))]
            rpmcrab: &crate::gates::SYSTEM_RPMCRAB,
            build_cycle_allowlist: Vec::new(),
            #[cfg(any(test, feature = "test-support"))]
            grader: &crate::test_support::CLEAN_GRADER,
            #[cfg(not(any(test, feature = "test-support")))]
            grader: &crate::grader::UNAVAILABLE_GRADER,
            grader_enabled: true,
            grader_spends: std::cell::RefCell::new(Vec::new()),
            grader_budget: std::cell::RefCell::new(GraderBudget::Unchecked),
            package_overrides: &[],
            downgrade_overrides: &[],
            #[cfg(any(test, feature = "test-support"))]
            url_downloader: Some(&crate::source_policy::TOO_LARGE_URL_DOWNLOADER),
            #[cfg(not(any(test, feature = "test-support")))]
            url_downloader: Some(&crate::source_policy::SYSTEM_URL_DOWNLOADER),
        }
    }

    /// Attach the daemon grader: a builder, so the existing
    /// `Worker::new` call sites don't change. The pipeline
    /// wires the container grader from the agent config;
    /// forged-claim probes inject unavailable/NO-GO graders.
    pub(crate) fn with_daemon_grader(mut self, grader: &'a dyn DaemonGrader) -> Self {
        self.grader = grader;
        self
    }

    /// Whether this run may spend the daemon grader (see the
    /// field docs): the pipeline disables it for dry-run and
    /// drain collect.
    pub fn with_daemon_grader_enabled(mut self, enabled: bool) -> Self {
        self.grader_enabled = enabled;
        self
    }

    /// Attach the daemon spec-cleaner runner: a builder, so the
    /// existing `Worker::new` call sites don't change.
    pub fn with_spec_cleaner_runner(mut self, runner: &'a dyn SpecCleanerRunner) -> Self {
        self.spec_cleaner = runner;
        self
    }

    /// Attach the daemon rpmcrab runner: a builder, so the
    /// existing `Worker::new` call sites don't change.
    pub fn with_rpmcrab_runner(mut self, runner: &'a dyn RpmcrabRunner) -> Self {
        self.rpmcrab = runner;
        self
    }

    /// Attach the operator-configured build-cycle allowlist: a
    /// builder, so the existing `Worker::new` call sites don't
    /// change. Production wiring passes the loaded config's
    /// list; a worker without it pre-approves no cycle.
    pub fn with_build_cycle_allowlist(mut self, allowlist: Vec<Vec<String>>) -> Self {
        self.build_cycle_allowlist = allowlist;
        self
    }

    /// Attach the operator's recorded intentional-downgrade
    /// decisions: a builder, so the existing `Worker::new`
    /// call sites don't change. Without it no downgrade is
    /// authorized.
    pub fn with_downgrade_overrides(
        mut self,
        overrides: &'a [crate::config::DowngradeOverride],
    ) -> Self {
        self.downgrade_overrides = overrides;
        self
    }

    /// Attach the loaded config's watch scope for the
    /// gate's tracked leg. A builder, so the existing
    /// `Worker::new` call sites don't change; the pipeline
    /// attaches it at every production construction.
    pub fn with_watch_scope(mut self, scope: crate::config::PreparedWatchScope) -> Self {
        self.watch_scope = Some(scope);
        self
    }

    /// Attach the shared stage-timing store: the spawn step in
    /// [`Worker::run`] records into it, and the run timings record
    /// in the collector when the spawn clears (see
    /// `route_collected_outcome`). A builder, so the existing
    /// `Worker::new` call sites don't change.
    pub fn with_metrics(mut self, metrics: &'a Metrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Attach the config's per-package overrides: the judged
    /// package's `source_binaries_allow:` exact names exempt
    /// those files from the daemon `source-binaries` gate
    /// leg, and its `soname_removal_allow:` exact names
    /// exempt those proven soname removals from the daemon
    /// `soname-abi` gate leg. A builder, so the existing
    /// `Worker::new` call sites don't change; production
    /// sites with config attach it.
    pub fn with_package_overrides(mut self, overrides: &'a [PackageOverride]) -> Self {
        self.package_overrides = overrides;
        self
    }

    /// The shared stage-timing store, for the collector: the run
    /// timings record when the spawn clears, not in
    /// [`Worker::collect`], so the router reads it through the
    /// worker instead of the worker recording on every attempt.
    pub(crate) fn metrics(&self) -> Option<&Metrics> {
        self.metrics
    }

    /// Drain the daemon grader outcomes this worker
    /// produced, for the caller to settle in the observer
    /// ledger.
    pub(crate) fn take_grader_spends(&self) -> Vec<GraderSpend> {
        std::mem::take(&mut *self.grader_spends.borrow_mut())
    }

    /// The model a fresh grader run would spend on, for the
    /// caller's budget reservation: `None` when no grader
    /// can spawn, so nothing reserves.
    pub(crate) fn grader_model(&self) -> Option<&str> {
        self.grader_enabled.then(|| self.grader.model()).flatten()
    }

    /// Set this entry's grader budget decision, taken by
    /// the caller against the observer before the worker
    /// runs (see [`GraderBudget`]).
    pub(crate) fn set_grader_budget(&self, budget: GraderBudget) {
        *self.grader_budget.borrow_mut() = budget;
    }

    /// Drain this entry's unconsumed grader budget decision
    /// after the entry, so the caller releases a reservation
    /// no fresh grade consumed. Resets to `Unchecked` for
    /// the next entry.
    pub(crate) fn take_grader_budget(&self) -> GraderBudget {
        std::mem::replace(
            &mut *self.grader_budget.borrow_mut(),
            GraderBudget::Unchecked,
        )
    }

    /// Stop the worker container for a spawn that never landed:
    /// delegates to the executor, which owns the container seam.
    /// Returns the executor's confirmed-stopped signal (see
    /// `UpdateExecutor::stop_spawn`).
    pub(crate) fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
        self.executor.stop_spawn(spawn)
    }

    /// The backend a dispatch through this worker may spawn
    /// under (see `UpdateExecutor::spawn_backend`): named
    /// on the dispatch intent before the worker runs.
    pub(crate) fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        self.executor.spawn_backend()
    }

    /// Escalate with the handoff record for the step that stopped:
    /// a mechanical unknown for the LLM (kind `Llm`), the reason as
    /// the question. The dispatcher routes the record by kind (the
    /// LLM-side takeover while attempts and allocation allow it, the
    /// human escalation when they do not). `pub(crate)` so the
    /// Muse collect path can escalate a merge-Escalated outcome
    /// with the merge's precise reason.
    pub(crate) fn escalate(
        &self,
        entry: &QueueEntry,
        step: &str,
        reason: String,
        branch_project: Option<&str>,
    ) -> WorkerOutcome {
        WorkerOutcome::Escalated {
            handoff: Some(HandoffRecord::from_entry(
                entry,
                HandoffKind::Llm,
                step,
                Vec::new(),
                &reason,
                "",
                branch_project,
            )),
            reason,
        }
    }

    /// Check the completion's branch project against the plan's:
    /// the one branch-project check the Leap and Factory collect
    /// arms both read. A completion filed from another branch
    /// project than the plan built escalates, with the plan value
    /// as the escalate branch — `None` (no plan branch) reads as
    /// the empty default, like the plans' own `unwrap_or_default`.
    fn check_branch_project(
        &self,
        entry: &QueueEntry,
        completion: &CompletionFile,
        plan_branch_project: Option<&str>,
    ) -> Option<WorkerOutcome> {
        if completion.branch_project != plan_branch_project.unwrap_or_default() {
            return Some(self.escalate(
                entry,
                "collect",
                format!(
                    "completion branch_project {} does not match the plan's {}",
                    completion.branch_project,
                    plan_branch_project.unwrap_or_default()
                ),
                plan_branch_project,
            ));
        }
        None
    }

    /// Judge a claimed NO-GO verdict: record it on the entry
    /// first — a NO-GO resets the graduation streak and clears
    /// a stale approve for the tree — then escalate with the
    /// verdict as the handoff unknown: the `ocr-review` step
    /// with the tree as the question, so the fingerprint is
    /// `ocr-review:<tree>` and the re-spawned agent receives
    /// the verdict as context. The per-fingerprint cap counts
    /// re-spawns on this tree: a NO-GO on a new tree is a new
    /// unknown with a fresh budget. `None` for a GO claim: it
    /// proves nothing and the daemon grader decides the leg.
    /// Shared by collect and both finishes, so a NO-GO blocks
    /// on every path that carries a claimed verdict — before
    /// any daemon grading or gate stamping, never beside a
    /// daemon GO or a deferred GREEN stamp. `step` names the
    /// record-failure escalation for the calling path.
    fn judge_claimed_no_go(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        verdict: &OcrVerdict,
        branch_project: &str,
        step: &str,
    ) -> Option<WorkerOutcome> {
        if verdict.kind() != OcrVerdictKind::NoGo {
            return None;
        }
        if let Err(e) = queue.record_ocr_verdict_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            verdict.clone(),
            verdict.tree(),
            self.dry_run,
        ) {
            return Some(self.escalate(
                entry,
                step,
                format!("cannot record OCR verdict for {}: {e}", entry.package),
                Some(branch_project),
            ));
        }
        Some(WorkerOutcome::Escalated {
            reason: no_go_reason(verdict),
            handoff: Some(ocr_no_go_handoff(entry, verdict, branch_project)),
        })
    }

    pub(crate) fn handover_alias(&self, instance: &str) -> Result<String, GeectlError> {
        self.gateway
            .resolve_instance(instance)
            .map(|resolved| resolved.alias)
    }

    /// Map a geectl failure to the outcome, attaching the handoff
    /// record for the step that failed: a mechanical unknown for the
    /// LLM (kind `Llm`), with the failing read as the evidence
    /// pointer. An auth failure stays run-level (`AuthRejected`,
    /// no record) — the batch stops instead of escalating one
    /// package.
    /// The gateway view for this entry's instance: filings and
    /// reads for the entry go through its own instance's client.
    /// A missing client escalates the entry instead of routing
    /// its work through another instance's credentials.
    #[allow(clippy::result_large_err)]
    pub(crate) fn gateway_for(&self, entry: &QueueEntry) -> Result<&dyn ObsGateway, WorkerOutcome> {
        self.gateway.for_instance(&entry.instance).map_err(|e| {
            self.escalate_failure(
                entry,
                &e,
                &format!("instance client resolution failed for {}", entry.package),
                AuthForge::Obs,
                "instance",
                None,
            )
        })
    }

    pub(crate) fn escalate_failure(
        &self,
        entry: &QueueEntry,
        e: &GeectlError,
        what: &str,
        forge: AuthForge,
        step: &str,
        branch_project: Option<&str>,
    ) -> WorkerOutcome {
        match map_failure_to_outcome(e, what, forge) {
            WorkerOutcome::Escalated { reason, .. } => WorkerOutcome::Escalated {
                handoff: Some(HandoffRecord::from_entry(
                    entry,
                    HandoffKind::Llm,
                    step,
                    Vec::new(),
                    &reason,
                    what,
                    branch_project,
                )),
                reason,
            },
            // Anything else the mapper returns (an auth failure)
            // passes through unchanged: the mapped outcome is
            // computed once, and every arm is reachable.
            other => other,
        }
    }

    /// Drive one queue entry through the pipeline. See the module docs
    /// for the steps and the dry-run / live boundary.
    /// Build the per-step progress reporter for `entry`: the
    /// report is wired to the entry's lock, so a long step keeps
    /// the lock alive and a re-spawned worker re-verifies the refs
    /// instead of redoing them. A failed report fails the execution
    /// (see `UpdateExecutor::execute`); the reporter is dropped
    /// before the outcome is handled, so the queue borrow ends
    /// with the call.
    fn progress_reporter<'b>(
        &'b self,
        entry: &'b QueueEntry,
        queue: &'b mut Queue,
    ) -> impl FnMut(&str, HandoffProgress) -> Result<(), String> + 'b {
        move |step: &str, progress: HandoffProgress| {
            queue
                .heartbeat_entry_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    Some(step.to_string()),
                    progress,
                    now_unix(),
                    self.dry_run,
                )
                .map_err(|e| e.to_string())
        }
    }

    /// Finish one parked live-executor run from its completion
    /// file: the collect step. The
    /// completion is the agent's attestation that step 7
    /// finished; the daemon re-derives the plan and the gate
    /// from the server and files only what it can prove — a
    /// completion the daemon cannot verify escalates the entry
    /// instead of filing on it. The caller validated the
    /// completion's run and package against the spawn record
    /// (`CompletionFile::validate_for`); this method checks the
    /// rest: every step attested, a filing and a verdict
    /// present, the verdict a GO on the completion's tree, the
    /// branch the plan resolves, and the rebuilt filing equal to
    /// the completion's, field for field. A NO-GO verdict
    /// escalates instead of filing, with the verdict as the
    /// handoff unknown (fingerprint `ocr-review:<tree>`).
    pub fn collect(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        completion: &CompletionFile,
    ) -> WorkerOutcome {
        // No stage timings here: the run timings record once, in
        // `route_collected_outcome`, when the spawn clears — a
        // cap-stopped collect re-collects the same run next cycle,
        // and recording on every attempt would count one
        // execution once per capped cycle.
        // Every step attested: a completion that does not attest
        // the whole run is not a finished run.
        if completion.steps != CompletedSteps::all() {
            return self.escalate(
                entry,
                "collect",
                "completion does not attest all six steps".to_string(),
                Some(completion.branch_project.as_str()),
            );
        }
        // The stamp identity the heartbeat reported when the
        // gate stamp was known and the identity the completion
        // carries are the same evidence: a disagreement is
        // contradictory stamp provenance and escalates instead
        // of filing on either telling. An unreported heartbeat
        // identity proves nothing either way — the completion
        // identity is judged against the daemon capture below.
        if let Some(lock) = &entry.lock {
            let reported = &lock.progress.identity.0;
            let carried = &completion.identity.0;
            if !reported.is_empty() && !reported.agrees_with(carried) {
                return self.escalate(
                    entry,
                    "collect",
                    format!(
                        "gate stamp identity reported by heartbeat disagrees with the completion gate stamp identity for {}",
                        entry.package
                    ),
                    Some(completion.branch_project.as_str()),
                );
            }
        }
        // A filing and a verdict are mandatory for the opencode
        // contract: without a filing there is nothing to file,
        // without a verdict nothing graded the tree.
        if completion.pending_filing.is_none() {
            if let Some(verdict) = completion
                .verdict
                .as_ref()
                .filter(|v| v.kind() == OcrVerdictKind::NoGo)
                && let Err(error) = queue.remember_blocked_ocr(
                    entry,
                    verdict,
                    &completion.gate_stamp_tree,
                    self.dry_run,
                )
            {
                eprintln!(
                    "collect: {}: cannot retain blocked OCR summary: {error}",
                    entry.package
                );
            }
            return self.escalate(
                entry,
                "collect",
                "completion carries no pending filing".to_string(),
                Some(completion.branch_project.as_str()),
            );
        }
        let Some(verdict) = &completion.verdict else {
            return self.escalate(
                entry,
                "collect",
                "completion carries no OCR verdict".to_string(),
                Some(completion.branch_project.as_str()),
            );
        };
        // The verdict must grade the completion's own tree: a GO
        // on another tree grades nothing the daemon files.
        if verdict.tree() != completion.gate_stamp_tree {
            return self.escalate(
                entry,
                "collect",
                tree_mismatch_reason(verdict, &completion.gate_stamp_tree),
                Some(completion.branch_project.as_str()),
            );
        }
        // A NO-GO is not a filing: judged here, before either
        // finish grades or stamps anything.
        if let Some(outcome) = self.judge_claimed_no_go(
            entry,
            queue,
            verdict,
            completion.branch_project.as_str(),
            "collect",
        ) {
            return outcome;
        }
        if entry.target.is_leap() {
            let maint = match self.resolve_maintenance_plan(entry) {
                Ok(maint) => maint,
                Err(outcome) => return outcome,
            };
            if let Some(outcome) =
                self.check_branch_project(entry, completion, maint.plan.branch_project.as_deref())
            {
                return outcome;
            }
            let Some(target) = maint.target else {
                return self.escalate(
                    entry,
                    "target",
                    format!("maintenance target not built for {}", entry.package),
                    maint.plan.branch_project.as_deref(),
                );
            };
            return self.finish_maintenance(
                entry,
                queue,
                maint.plan,
                target,
                maint.instance.as_ref(),
                &completion.steps,
                verdict.clone(),
                &CompletedEvidence {
                    rpmcrab_metrics: completion.rpmcrab_metrics.clone(),
                    rpmcrab_tool: completion.rpmcrab_tool.clone(),
                },
                Some(completion),
            );
        }
        // A batch member collects against the batch's shared
        // branch subproject, resolved once at batch dispatch
        // and stored on the record: re-resolving solo would
        // name a per-submission subproject the member never
        // branched into.
        let batch_drive = entry.batch_id.as_ref().and_then(|batch_id| {
            queue
                .batches()
                .iter()
                .find(|batch| &batch.id == batch_id)
                .and_then(|batch| {
                    batch
                        .branch_project
                        .as_ref()
                        .map(|branch_project| BatchDrive {
                            branch_project: branch_project.clone(),
                            context: crate::batch::BatchPlanContext::from_batch(
                                batch,
                                branch_project,
                                &batch.members,
                            ),
                        })
                })
        });
        if entry.batch_id.is_some() && batch_drive.is_none() {
            return self.escalate(
                entry,
                "collect",
                "batch member collect has no stored batch branch project".to_string(),
                Some(completion.branch_project.as_str()),
            );
        }
        let factory = match self.resolve_factory_plan(entry, batch_drive.as_ref()) {
            Ok(factory) => factory,
            Err(outcome) => return outcome,
        };
        if let Some(outcome) =
            self.check_branch_project(entry, completion, factory.plan.branch_project.as_deref())
        {
            return outcome;
        }
        self.finish_factory(
            entry,
            queue,
            factory.plan,
            factory.devel_project,
            factory.devel_package,
            &completion.steps,
            verdict.clone(),
            &CompletedEvidence {
                rpmcrab_metrics: completion.rpmcrab_metrics.clone(),
                rpmcrab_tool: completion.rpmcrab_tool.clone(),
            },
            Some(completion),
        )
    }

    /// The Factory prologue (steps 1-5 of `run`): resolve the
    /// devel project, re-check both dedups, resolve the branch
    /// project, build the plan. An early return is the outcome
    /// `run` would have returned at that step.
    #[allow(clippy::result_large_err)]
    fn resolve_factory_plan(
        &self,
        entry: &QueueEntry,
        batch: Option<&BatchDrive>,
    ) -> Result<FactoryPlan, WorkerOutcome> {
        // 1. Resolve the devel project (public API read) against
        // Factory, the target the lookup reads.
        let gateway = self.gateway_for(entry)?;
        let (devel_project, devel_package) =
            match gateway.devel_project(geectl::obs::FACTORY_PROJECT, &entry.package) {
                Ok(Some((project, package))) => (project, package),
                Ok(None) => return Err(WorkerOutcome::NoDevelProject),
                Err(e) => {
                    return Err(self.escalate_failure(
                        entry,
                        &e,
                        &format!("devel project lookup failed for {}", entry.package),
                        AuthForge::Obs,
                        "devel",
                        None,
                    ));
                }
            };
        // 2. Dedup re-check: the devel project may already have the new
        // version (the queue entry may be stale). A failed check
        // escalates (fail-closed): filing on an unchecked dedup would
        // file a duplicate.
        match gateway.devel_version(&entry.package) {
            Ok(Some(current)) => {
                if landed_at_or_past(&current, &entry.upstream_version) {
                    return Err(WorkerOutcome::Skipped {
                        reason: format!("devel already has {current}"),
                    });
                }
            }
            Ok(None) => {}
            Err(e) => {
                return Err(self.escalate_failure(
                    entry,
                    &e,
                    &format!("devel version check failed for {}", entry.package),
                    AuthForge::Obs,
                    "dedup",
                    None,
                ));
            }
        }
        // 3. Dedup re-check: an open SR may already target the package.
        // The check names the devel package: the SR targets the devel
        // project under the devel name, so the Factory name misses an
        // open SR for a renamed target.
        match gateway.has_open_sr(&devel_package) {
            Ok(true) => {
                return Err(WorkerOutcome::Skipped {
                    reason: "open submit request already targets it".to_string(),
                });
            }
            Ok(false) => {}
            Err(e) => {
                return Err(self.escalate_failure(
                    entry,
                    &e,
                    &format!("open-SR check failed for {}", entry.package),
                    AuthForge::Obs,
                    "dedup",
                    None,
                ));
            }
        }
        // A batch member must still resolve to the batch's
        // devel project: a member whose devel moved since
        // grouping no longer belongs to the coordinated
        // release, and driving it would file it into the wrong
        // project under the batch description.
        if let Some(batch) = batch
            && !batch
                .context
                .release_key
                .starts_with(&format!("{devel_project} "))
        {
            return Err(self.escalate(
                entry,
                "devel",
                format!(
                    "batch member {} resolves to devel project {devel_project}, not the batch release {}",
                    entry.package, batch.context.release_key
                ),
                Some(batch.branch_project.as_str()),
            ));
        }
        // 4. Resolve the branch project (may be None; see the field docs).
        // A failed resolution escalates, like a failed devel lookup
        // above: the branch project must be known-good before the
        // plan is built. A batch member branches into the batch's
        // shared subproject, occupancy-resolved once for the
        // whole batch at dispatch.
        let branch_project = match batch {
            Some(batch) => Ok(Some(batch.branch_project.clone())),
            None => self.resolve_branch_project(gateway, entry, &devel_package),
        };
        let branch_project = match branch_project {
            Ok(project) => project,
            Err(e) => {
                return Err(self.escalate_failure(
                    entry,
                    &e,
                    &format!("branch project resolution failed for {}", entry.package),
                    AuthForge::Obs,
                    "branch-project",
                    None,
                ));
            }
        };
        // 5. Build the plan (validates the CVE changelog rule for
        // security entries).
        let mut plan = match self.build_plan(
            entry,
            Some(&devel_project),
            Some(&devel_package),
            branch_project.clone(),
        ) {
            Ok(plan) => plan,
            Err(e) => {
                return Err(self.escalate(entry, "plan", e.0, branch_project.as_deref()));
            }
        };
        if let Some(batch) = batch {
            plan.batch = Some(batch.context.clone());
        }
        Ok(FactoryPlan {
            devel_project,
            devel_package,
            plan,
        })
    }

    /// The maintenance prologue (steps 1-4 of
    /// `run_maintenance`): route the forge by release, read the
    /// maintained instances, build the plan, build the
    /// maintenance target. An early return is the outcome
    /// `run_maintenance` would have returned at that step.
    #[allow(clippy::result_large_err)]
    fn resolve_maintenance_plan(
        &self,
        entry: &QueueEntry,
    ) -> Result<MaintenancePlan, WorkerOutcome> {
        // 1. Route the forge by release (`Target::maintenance_route`,
        // one helper shared with the executor's branch step, so the
        // two can never route the same release to different forges).
        // A release with a known update project files an OBS
        // incident; a git-maintained release (16.0/16.1, no
        // `:Update` project) files a Gitea pull
        // request; anything else is not maintained — refuse before
        // any listing lookup, so a 15.5/15.4/unknown target can
        // never fall through to the Gitea arm. The OBS arm needs
        // the maintained-instances listing; the Gitea arm needs no
        // OBS read at all. The OBS listing read runs before the plan
        // is built, so a release that cannot be filed needs no
        // further work; the Gitea pool/login reads run in step 4,
        // after the plan is built, and a failure there escalates
        // with the plan discarded.
        let gateway = self.gateway_for(entry)?;
        // A not-maintained release refuses before any read: no
        // membership verdict can give it a maintenance route.
        if matches!(
            entry.target.maintenance_route(),
            MaintenanceRoute::NotMaintained
        ) {
            return Err(WorkerOutcome::NotMaintained {
                reason: format!(
                    "{} is not a maintained Leap release: no update project and not git-maintained, so no maintenance update can be filed for it",
                    entry.target
                ),
            });
        }
        // SLE/SLFO membership before the listing, the pool, or
        // any branch: an SLE-base package belongs to the SLE
        // workflow (maintenance incident to the SLE update
        // project) and an SLFO package to a Leap feature
        // request, so neither files through the community Leap
        // route. A membership read that fails escalates
        // fail-closed — unjudgeable is never NotSle and never
        // defaults to community filing.
        match gateway.sle_membership_kind(&entry.target.obs_project(), &entry.package) {
            Ok(kind) => {
                if let Some(reason) =
                    sle_routing(&kind).refusal_reason(&entry.target, &entry.package)
                {
                    return Err(WorkerOutcome::NotMaintained { reason });
                }
            }
            Err(e) => {
                return Err(self.escalate_failure(
                    entry,
                    &e,
                    &format!("SLE/SLFO membership lookup failed for {}", entry.package),
                    AuthForge::Obs,
                    "sle-membership",
                    None,
                ));
            }
        }
        let (maintained_project, instances) = match entry.target.maintenance_route() {
            MaintenanceRoute::Obs { update_project } => {
                let instances = match gateway
                    .maintained_instances(&entry.package, &MaintenanceBranchOptions::new())
                {
                    Ok(instances) => instances,
                    Err(e) => {
                        return Err(self.escalate_failure(
                            entry,
                            &e,
                            &format!("maintained-instances lookup failed for {}", entry.package),
                            AuthForge::Obs,
                            "listing",
                            None,
                        ));
                    }
                };
                (Some(update_project), instances)
            }
            // No known update project: the Gitea arm, which reads
            // the pool, not the OBS listing.
            MaintenanceRoute::Gitea => (None, Vec::new()),
            // Refused above before the membership read; the
            // route is deterministic for the entry target.
            MaintenanceRoute::NotMaintained => {
                unreachable!("not-maintained release refused before membership read")
            }
        };
        // 2. Maintained instances (OBS arm only): the read that
        // proves the package is maintained on this target and names
        // the branch project the incident files from. The listing's
        // source project is the maintained project found above.
        let instance = match &maintained_project {
            Some(maintained_project) => {
                let Some(instance) = instances
                    .iter()
                    .find(|i| i.source_project == *maintained_project)
                else {
                    return Err(WorkerOutcome::NotMaintained {
                        reason: format!(
                            "no maintained instance for {} on {}: the package is not maintained on this target",
                            entry.package, entry.target
                        ),
                    });
                };
                Some(instance)
            }
            None => None,
        };
        // The candidate build project: the OBS arm's matched
        // instance names it; the Gitea arm resolves the
        // per-submission branch subproject the executor lands
        // the scmsync package in, so the filing carries it and
        // the submitter can read the candidate matrix. A failed
        // resolution escalates like the Factory path's.
        let branch_project = match instance {
            Some(instance) => Some(instance.target_project.clone()),
            None => match self.resolve_branch_project(gateway, entry, &entry.package) {
                Ok(project) => project,
                Err(e) => {
                    return Err(self.escalate_failure(
                        entry,
                        &e,
                        &format!("branch project resolution failed for {}", entry.package),
                        AuthForge::Obs,
                        "branch-project",
                        None,
                    ));
                }
            },
        };
        // 3. Build the plan (validates the CVE changelog rule for
        // security entries). A Leap plan has no devel project.
        let plan = match self.build_plan(entry, None, None, branch_project.clone()) {
            Ok(plan) => plan,
            Err(e) => {
                return Err(self.escalate(entry, "plan", e.0, branch_project.as_deref()));
            }
        };
        // 4. Build the maintenance target from the plan. Only the
        // deterministic missing-arm refusal takes the payload path:
        // in dry-run it is a planned outcome with a note, in live
        // mode it escalates (nothing may be filed without a
        // target). Any other target-build failure is a failed read
        // (the Gitea pool/login reads are network reads): it
        // escalates like the OBS listing path does, even in
        // dry-run — a failed read must not read as planned, and an
        // auth failure must abort the batch instead of escalating
        // one package.
        let target = match self.maintenance_target(gateway, &plan, instance) {
            Ok(target) => Some(target),
            Err(e) => {
                if is_missing_gitea_arm(&e) {
                    if self.dry_run.live() {
                        return Err(self.escalate(
                            entry,
                            "target",
                            e.to_string(),
                            plan.branch_project.as_deref(),
                        ));
                    }
                    self.dry_run.note(&format!(
                        "maintenance target not built for {}: {e}",
                        entry.package
                    ));
                    None
                } else {
                    // The forge follows the arm: the OBS arm ran
                    // exactly when an instance matched (step 2
                    // returns early when no instance matches), so
                    // `instance.is_some()` means the failure came
                    // from the OBS target build, and `None` means
                    // it came from the Gitea pool/login reads.
                    let forge = if instance.is_some() {
                        AuthForge::Obs
                    } else {
                        AuthForge::Gitea
                    };
                    return Err(self.escalate_failure(
                        entry,
                        &e,
                        "maintenance target build failed",
                        forge,
                        "target",
                        plan.branch_project.as_deref(),
                    ));
                }
            }
        };
        Ok(MaintenancePlan {
            instance: instance.cloned(),
            target,
            plan,
        })
    }

    /// The Factory finish (the `Completed` tail of `run`):
    /// resolve the changelog target from the server, record the
    /// gate run, rebuild the filing from the plan. `completion`
    /// is `Some` on the collect path, where the recorded tree
    /// must equal the completion's gate stamp and the rebuilt
    /// filing must equal the completion's pending filing;
    /// `None` on the run path, where the executor already
    /// proved the tree.
    #[allow(clippy::too_many_arguments)]
    fn finish_factory(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        plan: UpdatePlan,
        devel_project: String,
        devel_package: String,
        steps: &CompletedSteps,
        verdict: OcrVerdict,
        evidence: &CompletedEvidence,
        completion: Option<&CompletionFile>,
    ) -> WorkerOutcome {
        // A claimed NO-GO blocks before any daemon grading or
        // stamping (collect judged its own already; the live
        // Completed path reaches here unjudged).
        if let Some(outcome) = self.judge_claimed_no_go(
            entry,
            queue,
            &verdict,
            plan.branch_project.as_deref().unwrap_or_default(),
            "gate",
        ) {
            return outcome;
        }
        let Some(branch_project) = plan.branch_project.clone() else {
            return self.escalate(
                entry,
                "file",
                "cannot file: no branch project resolved".to_string(),
                None,
            );
        };
        let gateway = match self.gateway_for(entry) {
            Ok(gateway) => gateway,
            Err(outcome) => return outcome,
        };
        // The changelog target comes from the server now:
        // geectl's resolve_changelog_target_server resolves the
        // branch package's maintenance link origin, else the devel
        // pair the step-1 lookup already resolved - never re-read,
        // never the plan target as `explicit`. A failed read
        // escalates: an unresolvable target is UNKNOWN, never
        // targetless-green.
        let resolved_target = match gateway.resolve_changelog_target_server(
            geectl::obs::FACTORY_PROJECT,
            &entry.package,
            Some((devel_project.as_str(), devel_package.as_str())),
        ) {
            Ok(target) => target,
            Err(e) => {
                return self.escalate_failure(
                    entry,
                    &e,
                    &format!("changelog target resolution failed for {}", plan.package),
                    AuthForge::Obs,
                    "target",
                    plan.branch_project.as_deref(),
                );
            }
        };
        let (tree, pin, daemon_verdict) = match self.record_gate_for_completed(
            queue,
            &plan,
            steps,
            evidence,
            &verdict,
            resolved_target
                .as_ref()
                .map(|(project, package)| (project.as_str(), package.as_str())),
            None,
            completion.map(|c| c.identity.0.clone()),
        ) {
            Ok(recorded) => recorded,
            Err(GateRecordFailure::DaemonNoGo(verdict)) => {
                return WorkerOutcome::Escalated {
                    reason: no_go_reason(&verdict),
                    handoff: Some(ocr_no_go_handoff(entry, &verdict, &branch_project)),
                };
            }
            Err(GateRecordFailure::Error(e)) => {
                return self.escalate_failure(
                    entry,
                    &e,
                    &format!("gate run failed for {}", plan.package),
                    AuthForge::Obs,
                    "gate",
                    plan.branch_project.as_deref(),
                );
            }
        };
        // Collect only: the recorded tree is the branch's real
        // current tree — the completion's gate stamp must name
        // exactly it, or something changed the branch after the
        // agent finished and the filing would file the wrong tree.
        if let Some(completion) = completion
            && tree != completion.gate_stamp_tree
        {
            return self.escalate(
                entry,
                "gate",
                format!(
                    "gate tree {tree} does not match the completion's gate_stamp_tree {}",
                    completion.gate_stamp_tree
                ),
                plan.branch_project.as_deref(),
            );
        }
        // Live: the payload build above validated the SR (step 6
        // escalates in live mode when the branch project is
        // unresolved, so a missing payload here is unreachable);
        // the filing carries the same parts and the submitter
        // rebuilds the payload from them.
        let Some(pin) = pin.obs() else {
            return self.escalate(
                entry,
                "gate",
                format!(
                    "gate stamped a Gitea head pin for the OBS submit filing of {}",
                    plan.package
                ),
                plan.branch_project.as_deref(),
            );
        };
        let filing = filing_for_submit(&plan, &branch_project, &devel_project, tree, pin);
        // Collect only: the completion's pending filing must be
        // exactly the filing the daemon rebuilds from the plan —
        // the agent files what the daemon would file, field for
        // field, or the run escalates instead of filing a filing
        // nobody verified.
        if let Some(completion) = completion
            && let Some(pending) = &completion.pending_filing
            && let Some(field) = pending_filing_mismatch(&filing, pending)
        {
            return self.escalate(
                entry,
                "file",
                format!("completion pending_filing disagrees with the rebuilt filing on {field}"),
                plan.branch_project.as_deref(),
            );
        }
        // The filing carries the daemon grader's verdict, not
        // the worker's claim: a claimed NO-GO was judged at
        // the finish entry and never reaches here, and only
        // the daemon-run verdict proves the adversarial leg.
        WorkerOutcome::ReadyToFile {
            plan,
            filing: Box::new(filing),
            ocr_verdict: Box::new(daemon_verdict),
        }
    }

    fn fresh_pool_entry(queue: &Queue, entry: &QueueEntry) -> Option<QueueEntry> {
        queue
            .find_for_target(&entry.target, &entry.package, &entry.instance)
            .cloned()
    }

    /// The maintenance finish (the `Completed` tail of
    /// `run_maintenance`): resolve the changelog target, record
    /// the gate run, pass the exact-tree pool gate on the Gitea
    /// arm, rebuild the filing from the plan. `completion` is
    /// `Some` on the collect path, with the same tree and
    /// filing checks as `finish_factory`.
    #[allow(clippy::too_many_arguments)]
    fn finish_maintenance(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        plan: UpdatePlan,
        target: MaintenanceTarget,
        instance: Option<&MaintainedInstance>,
        steps: &CompletedSteps,
        verdict: OcrVerdict,
        evidence: &CompletedEvidence,
        completion: Option<&CompletionFile>,
    ) -> WorkerOutcome {
        // A claimed NO-GO blocks before any daemon grading or
        // stamping (collect judged its own already; the live
        // Completed path reaches here unjudged).
        if let Some(outcome) = self.judge_claimed_no_go(
            entry,
            queue,
            &verdict,
            plan.branch_project.as_deref().unwrap_or_default(),
            "gate",
        ) {
            return outcome;
        }
        // A Gitea filing without a candidate build project can
        // never acquire candidate build evidence: escalate
        // instead of handing the submitter a filing it defers
        // on every retry.
        if matches!(target, MaintenanceTarget::Gitea { .. }) && plan.branch_project.is_none() {
            return self.escalate(
                entry,
                "branch-project",
                format!(
                    "no candidate build project resolved for {} on {}: no home project or acting login names one",
                    entry.package, entry.target
                ),
                None,
            );
        }
        // The candidate project must carry the specified
        // repository for the release with the exact definition:
        // the submitter judges its cells 1:1 against the
        // release project's `standard`, and a candidate with
        // no such repository (the Gitea branch copies none) or
        // only a `standard` repository defers undetermined on
        // every retry. Verify before recording the gate, so a
        // completion that skipped the repository step
        // escalates naming the gap instead of handing the
        // submitter a filing it can never judge.
        {
            let candidate_project = plan
                .branch_project
                .clone()
                .or_else(|| instance.map(|instance| instance.target_project.clone()));
            let release_project = maintenance_release_project(&plan.target);
            match (candidate_project, release_project) {
                (Some(candidate_project), Some(release_project)) => {
                    let gateway = match self.gateway_for(entry) {
                        Ok(gateway) => gateway,
                        Err(outcome) => return outcome,
                    };
                    if let Err(e) =
                        verify_specified_repository(gateway, &candidate_project, &release_project)
                    {
                        return self.escalate_failure(
                            entry,
                            &e,
                            &format!(
                                "specified-repository verification failed for {}",
                                plan.package
                            ),
                            AuthForge::Obs,
                            "branch-repository",
                            plan.branch_project.as_deref(),
                        );
                    }
                }
                _ => {
                    return self.escalate(
                        entry,
                        "branch-repository",
                        format!(
                            "no candidate or release project names the specified repository for {} on {}",
                            entry.package, entry.target
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
            }
        }
        // Record the gate run for the completed plan first: the
        // pool gate below reads the stamp, and the filing carries
        // its tree. The changelog target comes from the server for
        // the OBS arm: the branch package's link origin (the
        // maintained source) via geectl's
        // resolve_changelog_target_server, never the plan's
        // instance pair; the Gitea arm has no OBS target snapshot.
        // A missing branch project reads as no target - UNKNOWN,
        // never targetless-green.
        let gateway = match self.gateway_for(entry) {
            Ok(gateway) => gateway,
            Err(outcome) => return outcome,
        };
        let resolved_target: Option<(String, String)> = match &target {
            MaintenanceTarget::Obs(payload) => {
                let branch_package = match payload.source_packages().first() {
                    Some(package) => package.as_str(),
                    None => {
                        return self.escalate(
                            entry,
                            "target",
                            format!(
                                "cannot record the gate run for {}: maintenance payload names no source package",
                                plan.package
                            ),
                            plan.branch_project.as_deref(),
                        );
                    }
                };
                match plan.branch_project.as_deref() {
                    Some(branch_project) => {
                        match gateway.resolve_changelog_target_server(
                            branch_project,
                            branch_package,
                            None,
                        ) {
                            Ok(target) => target,
                            Err(e) => {
                                return self.escalate_failure(
                                    entry,
                                    &e,
                                    &format!(
                                        "changelog target resolution failed for {}",
                                        plan.package
                                    ),
                                    AuthForge::Obs,
                                    "target",
                                    plan.branch_project.as_deref(),
                                );
                            }
                        }
                    }
                    None => None,
                }
            }
            MaintenanceTarget::Gitea { .. } => None,
        };
        let changelog_target = resolved_target
            .as_ref()
            .map(|(project, package)| (project.as_str(), package.as_str()));
        let (tree, pin, daemon_verdict) = match self.record_gate_for_completed(
            queue,
            &plan,
            steps,
            evidence,
            &verdict,
            changelog_target,
            Some(&target),
            completion.map(|c| c.identity.0.clone()),
        ) {
            Ok(recorded) => recorded,
            Err(GateRecordFailure::DaemonNoGo(verdict)) => {
                return WorkerOutcome::Escalated {
                    reason: no_go_reason(&verdict),
                    handoff: Some(ocr_no_go_handoff(
                        entry,
                        &verdict,
                        plan.branch_project.as_deref().unwrap_or_default(),
                    )),
                };
            }
            Err(GateRecordFailure::Error(e)) => {
                // The forge follows the arm: the Gitea arm reads
                // ran against Gitea, the OBS arm reads against
                // OBS, so the auth outcome names the right token
                // to refresh.
                let forge = match &target {
                    MaintenanceTarget::Gitea { .. } => AuthForge::Gitea,
                    _ => AuthForge::Obs,
                };
                return self.escalate_failure(
                    entry,
                    &e,
                    &format!("gate run failed for {}", plan.package),
                    forge,
                    "gate",
                    plan.branch_project.as_deref(),
                );
            }
        };
        // Collect only: the recorded tree is the branch's real
        // current tree — the completion's gate stamp must name
        // exactly it.
        if let Some(completion) = completion
            && tree != completion.gate_stamp_tree
        {
            return self.escalate(
                entry,
                "gate",
                format!(
                    "gate tree {tree} does not match the completion's gate_stamp_tree {}",
                    completion.gate_stamp_tree
                ),
                plan.branch_project.as_deref(),
            );
        }
        // Deferred grading holds the Gitea completion like the
        // other arms: the stamp carries no adversarial digest,
        // so there is no judged evidence to bind or route on —
        // binding it would replace a graded pool stamp for the
        // same tree and base with unknown provenance, and
        // routing on it would escalate a completion that is
        // only waiting for a grading collect. The held filing
        // records through the collect/dispatch router and live
        // filing refuses the inconsistent stamp until a graded
        // run replaces it.
        // Exact-tree pool gate: a Leap pool PR opens only
        // with a GREEN build + PASS review for HEAD's exact tree
        // and base. The gate binds to the filed PR base: the pool
        // branch the target resolves (slfo-1.2 for a leap-16.0
        // entry), not the entry's target (leap-16.0), which names
        // the release, not the branch the PR lands on. The gate
        // stamp's verdicts are bound to that base in the
        // pool-stamp store and the route reads the store record —
        // the gate stamp alone never authorizes a filing. No stamp,
        // or a stamp without the build or the review, escalates
        // instead of filing. The OBS arm files maintenance
        // incidents, not pool PRs, so the gate does not apply
        // there. The own-open-PR flag is false — no own PR known
        // open — because the gateway exposes no pull-request search
        // to ask; a route that opens when one is already open
        // fails at the create, and the submitter backs off on the
        // duplicate refusal instead of filing twice (see
        // `crate::submitter`).
        if self.grader_enabled
            && let MaintenanceTarget::Gitea { options, .. } = &target
        {
            let base = options.base.clone();
            // The stamp was just recorded on the queue's entry, not
            // on the passed batch clone: read it fresh, or the bind
            // below reads no stamp.
            let Some(fresh) = Self::fresh_pool_entry(queue, entry) else {
                return self.escalate(
                    entry,
                    "pool-gate",
                    format!(
                        "no queue entry for {}: cannot bind the pool stamp",
                        entry.package
                    ),
                    plan.branch_project.as_deref(),
                );
            };
            if !crate::gates::record_pool_stamp_from_gate(queue, &fresh, &base, self.dry_run) {
                return self.escalate(
                    entry,
                    "pool-gate",
                    format!(
                        "no consistent gate stamp for {}: a pool PR opens only with a GREEN build + PASS review for HEAD's exact tree and base",
                        entry.package
                    ),
                    plan.branch_project.as_deref(),
                );
            }
            let Some(input) = crate::gates::pool_gate_input(queue, &fresh, &base, false) else {
                return self.escalate(
                    entry,
                    "pool-gate",
                    format!(
                        "no pool stamp for {} on {base}: a pool PR opens only with a GREEN build + PASS review for HEAD's exact tree and base",
                        entry.package
                    ),
                    plan.branch_project.as_deref(),
                );
            };
            match crate::gates::pool_route(&input) {
                // Update falls through to create: updating the
                // already-open own PR is unsupported until the
                // gateway exposes a pull-request search/update API.
                // Unreachable today — the worker passes false for
                // own_open_pr_on_base — and a route that opens when
                // one is already open fails at the create with
                // AlreadyExists, escalated as a duplicate for human
                // triage.
                crate::gates::PoolRoute::Open | crate::gates::PoolRoute::Update => {}
                crate::gates::PoolRoute::NotReady {
                    build_green,
                    review_pass,
                } => {
                    return self.escalate(
                        entry,
                        "pool-gate",
                        format!(
                            "pool gate not met for {} on {base}: build_green={build_green}, review_pass={review_pass}, provenance={}",
                            entry.package,
                            input.provenance.label()
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
                crate::gates::PoolRoute::Refused { reasons } => {
                    return self.escalate(
                        entry,
                        "pool-gate",
                        format!(
                            "pool gate refused for {} on {base}: {}",
                            entry.package,
                            reasons
                                .iter()
                                .map(crate::gates::PoolRefusal::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
            }
        }
        // Hand the filing to the submitter queue: the submitter
        // rebuilds the target from the filing's plain parts and
        // files it after re-checking the gate stamp for the exact
        // tree. The duplicate handling that lived here (an open
        // incident or PR may be another maintainer's, or the
        // crash-recovery case) moves to the submitter: it checks
        // for an open submission before filing and backs off on a
        // failed filing instead of filing twice.
        let filing = match (&target, instance) {
            (MaintenanceTarget::Obs(_), Some(instance)) => match pin.obs() {
                Some(pin) => filing_for_maintenance_obs(&plan, instance, tree, pin),
                None => {
                    return self.escalate(
                        entry,
                        "gate",
                        format!(
                            "gate stamped a Gitea head pin for the OBS maintenance filing of {}",
                            plan.package
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
            },
            (
                MaintenanceTarget::Gitea {
                    owner,
                    repo,
                    options,
                },
                _,
            ) => match pin.gitea() {
                Some(pin) => filing_for_maintenance_gitea(&plan, owner, repo, options, tree, pin),
                None => {
                    return self.escalate(
                        entry,
                        "gate",
                        format!(
                            "gate stamped an OBS revision pin for the Gitea maintenance filing of {}",
                            plan.package
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
            },
            _ => {
                return self.escalate(
                    entry,
                    "file",
                    format!(
                        "maintenance target without its instance for {}",
                        entry.package
                    ),
                    plan.branch_project.as_deref(),
                );
            }
        };
        // Collect only: the completion's pending filing must be
        // exactly the filing the daemon rebuilds from the plan.
        if let Some(completion) = completion
            && let Some(pending) = &completion.pending_filing
            && let Some(field) = pending_filing_mismatch(&filing, pending)
        {
            return self.escalate(
                entry,
                "file",
                format!("completion pending_filing disagrees with the rebuilt filing on {field}"),
                plan.branch_project.as_deref(),
            );
        }
        // The filing carries the daemon grader's verdict, not
        // the worker's claim: a claimed NO-GO was judged at
        // the finish entry and never reaches here, and only
        // the daemon-run verdict proves the adversarial leg.
        WorkerOutcome::ReadyToFile {
            plan,
            filing: Box::new(filing),
            ocr_verdict: Box::new(daemon_verdict),
        }
    }

    pub fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
        // A batch member never runs solo: the batch dispatches
        // as one unit through `run_batch_member`.
        if let Some(batch_id) = &entry.batch_id {
            return self.escalate(
                entry,
                "dispatch",
                format!(
                    "entry is held in batch {batch_id}; it dispatches with its batch, not solo"
                ),
                None,
            );
        }
        self.run_inner(entry, queue, None)
    }

    /// Drive one member of a batched coordinated release: the
    /// solo Factory route with the batch's shared branch
    /// subproject and batch context stamped on the plan. The
    /// member's own build verdict, validator pass and gate
    /// stamp are produced exactly as solo; only the branch
    /// project and the filing handoff differ (the dispatcher
    /// accumulates the member filing on the batch).
    pub fn run_batch_member(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        batch: &BatchDrive,
    ) -> WorkerOutcome {
        if entry.target.is_leap() || entry.kind != UpdateKind::Routine {
            return self.escalate(
                entry,
                "dispatch",
                "only routine Factory entries batch".to_string(),
                Some(batch.branch_project.as_str()),
            );
        }
        self.run_inner(entry, queue, Some(batch))
    }

    fn run_inner(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        batch: Option<&BatchDrive>,
    ) -> WorkerOutcome {
        // Leap entries file maintenance updates, not submit
        // requests: a different lookup, payload, and filing path.
        // The queue is the single store the maintenance arm reads
        // its pool-stamp proof from (and binds it into); the
        // Factory path never touches it.
        if entry.target.is_leap() {
            return self.run_maintenance(entry, queue);
        }
        let FactoryPlan {
            devel_project,
            devel_package,
            plan,
        } = match self.resolve_factory_plan(entry, batch) {
            Ok(factory) => factory,
            Err(outcome) => return outcome,
        };
        // 6. Build the SR payload, judged against the acting
        // home proven from this entry's gateway view. When the
        // branch project is unresolved, the payload stays
        // unbuilt: in dry-run that is a planned outcome with a
        // clear note (the plan is still logged); in live mode
        // it is an escalation (filing needs a source project).
        let gateway = match self.gateway_for(entry) {
            Ok(gateway) => gateway,
            Err(outcome) => return outcome,
        };
        let own_home = match own_home_project(&self.home_project, gateway.acting_login().as_deref())
        {
            Ok(own_home) => own_home,
            Err(reason) => {
                return self.escalate(entry, "payload", reason, plan.branch_project.as_deref());
            }
        };
        let payload = match payload_from_plan(&plan, own_home.as_deref()) {
            Ok(payload) => Some(payload),
            Err(e) => {
                if self.dry_run.live() {
                    return self.escalate(
                        entry,
                        "payload",
                        e.to_string(),
                        plan.branch_project.as_deref(),
                    );
                }
                self.dry_run
                    .note(&format!("SR payload not built for {}: {e}", entry.package));
                None
            }
        };
        // 7. Execute the update steps.
        let mut report = self.progress_reporter(entry, queue);
        // The spawn step: container spawn for the opencode
        // backend, handover-file write for the Muse backend —
        // the "spinning machines" step. Timed per entry, quiet:
        // one log line per spawn would flood the log, and the
        // aggregates carry the signal.
        let mut spawn_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.timer_quiet(STAGE_SPAWN));
        // The batch handoff reaches the member run on retry:
        // the member entry carries no handoff while batched,
        // so without this the re-drive brief never sees why
        // the batch stopped.
        let batch_handoff = batch.and_then(|b| b.context.handoff.as_ref());
        let execution = self.executor.execute(
            &plan,
            gateway,
            self.dry_run,
            &mut report,
            entry.handoff.as_ref().or(batch_handoff),
            entry.handoff_decision.as_ref(),
        );
        drop(report);
        let execution = match execution {
            Ok(execution) => execution,
            Err(reason) => {
                // The spawn was attempted and failed: the
                // attempt is timed.
                drop(spawn_timer);
                return self.escalate(entry, "execute", reason, plan.branch_project.as_deref());
            }
        };
        // No spawn happened here, so no spawn is timed: a Planned
        // execution never spawns, and a Completed execution in
        // dry-run is downgraded to Planned below without a spawn
        // either — only a live Completed run spins a machine.
        if (matches!(execution, Execution::Planned) || !self.dry_run.live())
            && let Some(timer) = spawn_timer.as_mut()
        {
            timer.cancel();
        }
        drop(spawn_timer);
        match execution {
            Execution::Planned => WorkerOutcome::Planned {
                plan,
                payload: payload.map(FilingPayload::Submit),
            },
            Execution::Completed(steps, verdict, evidence) => {
                // Dry-run never records a gate run or hands a filing
                // to the submitter: a completed executor in dry-run
                // stays Planned, like the executor's own Planned.
                if !self.dry_run.live() {
                    return WorkerOutcome::Planned {
                        plan,
                        payload: payload.map(FilingPayload::Submit),
                    };
                }
                // Live: record the gate run for the completed plan,
                // then hand the filing to the submitter queue. The
                // payload build above validated the SR (step 6
                // escalates in live mode when the branch project is
                // unresolved, so a missing payload here is
                // unreachable); the filing carries the same parts
                // and the submitter rebuilds the payload from them.
                let Some(_payload) = payload else {
                    return self.escalate(
                        entry,
                        "file",
                        "cannot file: no SR payload was built".to_string(),
                        plan.branch_project.as_deref(),
                    );
                };
                self.finish_factory(
                    entry,
                    queue,
                    plan,
                    devel_project,
                    devel_package,
                    &steps,
                    verdict,
                    &evidence,
                    None,
                )
            }
            Execution::Started { spawn } => WorkerOutcome::Started { spawn },
        }
    }

    /// Drive one Leap queue entry through the maintenance pipeline:
    /// route the forge by release, build the plan and the maintenance
    /// target, execute the update steps, record the gate run, and
    /// hand the filing to the submitter queue. The worker never
    /// files inline.
    ///
    /// Routing: a release with a known update project (15.6) files
    /// an OBS incident — the maintained instances are listed (the
    /// read that proves the package is maintained on this target
    /// and names the branch project) and the incident payload is
    /// built from the matching instance. A git-maintained release
    /// (16.0/16.1, no `:Update` project) files a Gitea pull request
    /// against the pool repo's codestream branch, from a fix branch
    /// in the token owner's fork (see `gitea_fix_branch_name`).
    /// Anything else is not maintained and is refused before any
    /// listing lookup (`Target::maintenance_route`). The caller names
    /// the forge explicitly in the target; there is no silent
    /// fallback between forges.
    ///
    /// Instance matching (OBS vs IBS): freshcrab files to OBS
    /// (`api.opensuse.org`)
    /// only. The geectl client is pointed at one base URL, and IBS
    /// (`build.suse.com`) is a separate instance with separate
    /// credentials and is not targeted here; an IBS maintenance flow
    /// is a separate decision, not a silent fallback. Within OBS,
    /// the listing is matched by release: the worker takes the first
    /// instance whose `source_project` equals the entry target's
    /// update project (`Target::maintenance_route`, e.g. leap-15.6 maps
    /// to `openSUSE:Leap:15.6:Update`); instances for other releases
    /// are ignored, and no match escalates as `NotMaintained`. The
    /// branch project is the matched instance's server-derived
    /// `target_project`, and the branch step targets exactly that
    /// project — never a devel project, and never a maintained
    /// product directly.
    ///
    /// The devel-project lookup, devel-version check, and open-SR
    /// check of the Factory path do not apply: a Leap update has no
    /// devel project, and an open maintenance incident is refused by
    /// geectl's filing-time dedup (the gateway's
    /// `file_maintenance_update` in live mode), so there is no
    /// worker-side open-incident
    /// check — geectl exposes none. A duplicate found that way
    /// escalates with the blocking id for human triage, not
    /// `Skipped`: the dedup identity carries no fix/CVE identity,
    /// so the open incident may be another maintainer's or for a
    /// different CVE (see the submitter's duplicate handling).
    /// The branch itself is an executor step, as on the Factory path:
    /// for the OBS arm the plan names the branch project the listing
    /// reports, and the live executor creates it with geectl's
    /// `SshObsClient::maintenance_branch` before executing the steps
    /// (see `UpdateExecutor`); for the Gitea arm the executor forks
    /// the pool repo with the gateway's `maintenance_branch_gitea`
    /// into the plan's branch project — the candidate build
    /// project the filing carries — and the fix branch is
    /// created by the live executor's apply step under the
    /// conventional name before filing.
    fn run_maintenance(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
        let MaintenancePlan {
            instance,
            target,
            plan,
        } = match self.resolve_maintenance_plan(entry) {
            Ok(maint) => maint,
            Err(outcome) => return outcome,
        };
        // 5. Execute the update steps, through the entry's
        // resolved gateway view — never the root gateway, so a
        // tagged maintenance entry executes against its own
        // instance's client like the Factory path does.
        let gateway = match self.gateway_for(entry) {
            Ok(gateway) => gateway,
            Err(outcome) => return outcome,
        };
        let mut report = self.progress_reporter(entry, queue);
        // The spawn step: container spawn for the opencode
        // backend, handover-file write for the Muse backend —
        // the "spinning machines" step. Timed per entry, quiet:
        // one log line per spawn would flood the log, and the
        // aggregates carry the signal.
        let mut spawn_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.timer_quiet(STAGE_SPAWN));
        let execution = self.executor.execute(
            &plan,
            gateway,
            self.dry_run,
            &mut report,
            entry.handoff.as_ref(),
            entry.handoff_decision.as_ref(),
        );
        drop(report);
        let execution = match execution {
            Ok(execution) => execution,
            Err(reason) => {
                // The spawn was attempted and failed: the
                // attempt is timed.
                drop(spawn_timer);
                return self.escalate(entry, "execute", reason, plan.branch_project.as_deref());
            }
        };
        // No spawn happened here, so no spawn is timed: a Planned
        // execution never spawns, and a Completed execution in
        // dry-run is downgraded to Planned below without a spawn
        // either — only a live Completed run spins a machine.
        if (matches!(execution, Execution::Planned) || !self.dry_run.live())
            && let Some(timer) = spawn_timer.as_mut()
        {
            timer.cancel();
        }
        drop(spawn_timer);
        match execution {
            Execution::Planned => WorkerOutcome::Planned {
                plan,
                payload: target.map(FilingPayload::Maintenance),
            },
            Execution::Completed(steps, verdict, evidence) => {
                // Dry-run never records a gate run or hands a filing
                // to the submitter: a completed executor in dry-run
                // stays Planned, like the executor's own Planned.
                if !self.dry_run.live() {
                    return WorkerOutcome::Planned {
                        plan,
                        payload: target.map(FilingPayload::Maintenance),
                    };
                }
                // A target failure escalates before execution in
                // live mode (see step 4), so this is unreachable
                // there; fail closed rather than filing nothing.
                let Some(target) = target else {
                    return self.escalate(
                        entry,
                        "target",
                        format!("maintenance target not built for {}", entry.package),
                        plan.branch_project.as_deref(),
                    );
                };
                self.finish_maintenance(
                    entry,
                    queue,
                    plan,
                    target,
                    instance.as_ref(),
                    &steps,
                    verdict,
                    &evidence,
                    None,
                )
            }
            Execution::Started { spawn } => WorkerOutcome::Started { spawn },
        }
    }

    /// The spec version the plan says the branch tree carries: the
    /// upstream version for a Factory bump, the shipped version for
    /// a Leap backport (a Release bump, no version change). The
    /// upstream-releases whitelist (see
    /// [`validate_changelog_snapshots`]) holds only for a tree at
    /// this version.
    fn planned_spec_version(plan: &UpdatePlan) -> &str {
        if plan.target.is_leap() {
            &plan.factory_version
        } else {
            &plan.upstream_version
        }
    }

    /// The duplicated-binaries leg's target project and
    /// judged-cell discipline for one plan: a maintenance
    /// incident judges the maintenance release project (the
    /// Update project on the OBS arm) in its specified
    /// repository — never the release project an update
    /// shadows, whose duplicates the update does not carry —
    /// and a Factory submission judges the target project in
    /// the devel subset.
    fn duplicated_binaries_target(
        plan: &UpdatePlan,
        maintenance: bool,
    ) -> (String, ValidationContext, Option<String>) {
        if maintenance {
            let release = maintenance_release_project(&plan.target);
            (
                release.clone().unwrap_or_else(|| plan.target.obs_project()),
                ValidationContext::Maintenance,
                release.map(|release| specified_repository(&release)),
            )
        } else {
            (plan.target.obs_project(), ValidationContext::Devel, None)
        }
    }

    /// The duplicated-binaries outcome for one completed plan:
    /// the candidate binaries the branch build produced, judged
    /// against the published rows for those names in the target
    /// project's `standard` repository. One published-binary
    /// search per distinct candidate name — the whole-repository
    /// file listing carries no source attribution, so the
    /// per-name search is the typed route that names the other
    /// source. A failed search is a partial listing (a
    /// duplicate another name's search proves still fails;
    /// otherwise Unknown): every other name's independent
    /// search still runs, so duplicate detection never
    /// depends on which name sorts first; an auth failure
    /// propagates.
    fn duplicated_binaries_leg(
        gateway: &dyn ObsGateway,
        plan: &UpdatePlan,
        candidate_project: &str,
        build_package: &str,
        maintenance_target: Option<&MaintenanceTarget>,
    ) -> Result<CheckOutcome, GeectlError> {
        let (target_project, context, specified) =
            Worker::duplicated_binaries_target(plan, maintenance_target.is_some());
        let candidate = match gateway.candidate_binaries(
            candidate_project,
            build_package,
            context,
            specified.as_deref(),
        ) {
            Ok(candidate) => candidate,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(e) => {
                // The failed read is the diagnostic: name the
                // candidate project and build package and keep
                // the error, never a bare unread.
                return Ok(CheckOutcome::Unknown {
                    reason: format!(
                        "candidate binaries for {build_package} in {candidate_project} could not be read ({e}), so the duplicated-binaries comparison did not run"
                    ),
                });
            }
        };
        // Only the target-repository source name is own there:
        // a renamed devel package's name in the target
        // repository is a different source, and treating it as
        // own would mask exactly the duplicate this leg judges.
        let own_sources: Vec<String> = vec![plan.package.clone()];
        duplicated_binaries_search_outcome(&own_sources, &candidate, &target_project, |name| {
            gateway.published_binary_sources(&target_project, "standard", name)
        })
    }

    /// Record the gate run for a completed plan and return the
    /// stamped tree: the pre-submit gates as a verdict over
    /// the evidence the worker has, bound to the branch tree the
    /// executor committed. The tree comes from the branch listing
    /// on OBS — the tree the filing files and the OBS build built.
    /// The run is GREEN only when every red-able check passed; a
    /// RED or not-proven run stamps nothing and the caller
    /// escalates instead of handing over a filing with no proof.
    /// The error keeps the failure kind: a failed read (a 401 on
    /// the changelog snapshots, a failed tree listing) reaches the
    /// caller as the same error, so the caller can tell an auth
    /// failure — a run-level abort — from a failure that
    /// escalates the package.
    ///
    /// The outcomes and their provenance are
    /// [`daemon_gate_outcomes`]: a check reads Pass only on
    /// evidence the daemon computed itself from the exact tree —
    /// the expanded listing view, the hash-verified snapshot of
    /// every spec/changes in it, the pinned spec-cleaner, the
    /// OBS build-state read. The adversarial leg is the
    /// daemon-run grader's bound verdict over the exact tree
    /// (unavailable reads Unknown, never an attested fallback);
    /// spec-notices is the daemon's own rpmcrab run over the
    /// built RPMs it downloaded, and skill-scripts rests on
    /// the executor's
    /// attested branch+bump steps. A check with no daemon
    /// evidence reads Unknown, never Pass.
    #[allow(clippy::too_many_arguments)]
    fn record_gate_for_completed(
        &self,
        queue: &mut Queue,
        plan: &UpdatePlan,
        steps: &CompletedSteps,
        // The executor's reported rpmcrab counters ride the
        // metrics ledger only; the gate judges none of them.
        _evidence: &CompletedEvidence,
        claimed_verdict: &OcrVerdict,
        changelog_target: Option<(&str, &str)>,
        maintenance_target: Option<&MaintenanceTarget>,
        stamp_identity: Option<StampIdentity>,
    ) -> Result<(String, CheckedPin, OcrVerdict), GateRecordFailure> {
        // The gate tree and changelog reads go through the plan's
        // instance client; the Gitea arm reads through the same
        // view and fails closed when it carries no Gitea client.
        let gateway = self.gateway.for_instance(&plan.instance)?;
        // The branch source: an OBS branch project for the Factory
        // and OBS-maintenance arms; the fork's fix branch for the
        // Gitea arm, whose tree lives in the fork (its OBS
        // candidate build project carries build evidence, not
        // the gated tree). The tree and
        // the changelog snapshot both come from that source. The
        // tree listing and the changelog snapshot both address the
        // branch package: for the OBS maintenance arm that is the
        // payload's dotted source package
        // (`foo.openSUSE_Leap_15.6_Update`), not the entry package.
        // The files inside keep the base package's names after
        // branching, so the maintenance arm's changelog read uses
        // the entry package as the file stem; the Factory arm's
        // uses the devel package instead (see below).
        //
        // The branch package and the local file stem: the OBS
        // maintenance arm branches the dotted source package, but
        // its files keep the base package's names, so the stem
        // stays the entry package there. The Factory arm branches
        // the devel package itself: a renamed devel package's
        // branch carries the devel name, not the Factory name, so
        // addressing it by the entry name 404s the local read into
        // Unknown instead of the real baseline. Both the gate-tree
        // read inside the match and the changelog read after it
        // need the stem, so it is computed here.
        let (branch_package, local_stem): (&str, &str) = match maintenance_target {
            Some(MaintenanceTarget::Obs(payload)) => (
                payload
                    .source_packages()
                    .first()
                    .map(String::as_str)
                    .ok_or_else(|| {
                        GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "cannot record the gate run for {}: maintenance payload names no source package",
                                plan.package
                            ),
                        )
                    })?,
                plan.package.as_str(),
            ),
            _ => {
                let devel = plan
                    .devel_package
                    .as_deref()
                    .unwrap_or(plan.package.as_str());
                (devel, devel)
            }
        };
        queue.staged_comparison = None;
        let mut comparison = None;
        // The changelog gate is `geectl changelog validate` over
        // the branch snapshot (see `changelog_outcome`): the
        // executor generates the real entry from upstream, so no
        // plan-entry match is asked for.
        let (files, changelog, local_snapshot, target_snapshot, pin, byte_files, target_signing) =
            match maintenance_target {
                Some(MaintenanceTarget::Gitea {
                    owner,
                    repo,
                    options,
                    ..
                }) => {
                    let Some((login, branch)) = options.head.split_once(':') else {
                        return Err(GateRecordFailure::Error(GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "cannot record the gate run for {}: malformed Gitea head {:?}",
                                plan.package, options.head
                            ),
                        )));
                    };
                    let branch_tree =
                        gateway
                            .gitea_branch_tree(login, repo, branch)
                            .map_err(|e| {
                                GeectlError::new(
                                    e.kind(),
                                    format!("gate tree read failed for {}: {e}", plan.package),
                                )
                            })?;
                    if !crate::obs_gateway::is_commit_sha(&branch_tree.head_sha) {
                        return Err(GateRecordFailure::Error(GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "cannot record the gate run for {}: the fork branch head {:?} is not a commit SHA to pin",
                                plan.package, branch_tree.head_sha
                            ),
                        )));
                    }
                    let pin = CheckedPin::Gitea(branch_tree.head_sha.clone());
                    let files = branch_tree.files;
                    let (changelog, local_snapshot, target_snapshot, base_listing) = self
                        .gitea_changelog_outcome(
                            plan,
                            gateway,
                            login,
                            repo,
                            branch,
                            owner,
                            &options.base,
                            &files,
                        )?;
                    let byte_files = read_byte_evidence(
                        gateway,
                        &files,
                        ByteEvidenceArm::Gitea { owner: login, repo },
                    )?;
                    // The pool base's signing state: the previous
                    // side of the signing delta guard, over the
                    // base listing the changelog comparison
                    // already read — one pinned snapshot for
                    // both. Only an early changelog return
                    // (no local snapshot to compare) left the
                    // base unread; then the signing read
                    // fetches it, still one listing total.
                    let target_signing = match base_listing {
                        Some(read) => signing_state_from_target_listing(
                            gateway,
                            SigningArm::Gitea {
                                owner,
                                repo,
                                branch: &options.base,
                            },
                            read,
                        )?,
                        None => read_target_signing_state(
                            gateway,
                            SigningArm::Gitea {
                                owner,
                                repo,
                                branch: &options.base,
                            },
                        )?,
                    };
                    (
                        files,
                        changelog,
                        local_snapshot,
                        target_snapshot,
                        pin,
                        byte_files,
                        target_signing,
                    )
                }
                _ => {
                    let branch_project = plan.branch_project.as_deref().ok_or_else(|| {
                        GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "cannot record the gate run for {}: no branch project resolved",
                                plan.package
                            ),
                        )
                    })?;
                    let source_tree = gateway
                        .source_tree(branch_project, branch_package)
                        .map_err(|e| {
                            GeectlError::new(
                                e.kind(),
                                format!("gate tree read failed for {}: {e}", plan.package),
                            )
                        })?;
                    // The pin comes from the same listing that stamps
                    // the tree: a listing with no expanded srcmd5
                    // cannot name the checked revision, so the gate
                    // cannot stamp a filing that would file unpinned.
                    let pin = CheckedPin::Obs(
                    source_tree
                        .srcmd5
                        .clone()
                        .filter(|srcmd5| crate::obs_gateway::is_srcmd5_digest(srcmd5))
                        .ok_or_else(|| {
                            GeectlError::new(
                                ErrorKind::InternalError,
                                format!(
                                    "cannot record the gate run for {}: the source listing for {branch_project}/{branch_package} carries no expanded srcmd5 to pin the checked tree",
                                    plan.package
                                ),
                            )
                        })?,
                );
                    let files = source_tree.files;
                    let baseline = maintenance_target.is_none().then(|| {
                        crate::filing_diff::pin(gateway, plan, changelog_target, branch_package)
                    });
                    let (changelog, local_snapshot, target_snapshot, target_listing) = self
                        .changelog_outcome(
                            plan,
                            gateway,
                            branch_project,
                            branch_package,
                            local_stem,
                            changelog_target,
                            &files,
                        )?;
                    comparison = baseline.map(|pin| (pin, target_snapshot.clone()));
                    let byte_files = read_byte_evidence(
                        gateway,
                        &files,
                        ByteEvidenceArm::Obs {
                            project: branch_project,
                            package: branch_package,
                        },
                    )?;
                    // The changelog target's signing state: the
                    // previous side of the signing delta guard,
                    // over the target listing the changelog
                    // comparison already read — one pinned
                    // snapshot for both, missing target
                    // included. Only an early changelog return
                    // left the target unread; then the signing
                    // read fetches it, still one listing
                    // total. No target named is no previous
                    // state read; the source leg reads Unknown
                    // over it, as it does over the missing
                    // base snapshot.
                    let target_signing = match (changelog_target, target_listing) {
                        (Some((project, package)), Some(read)) => {
                            signing_state_from_target_listing(
                                gateway,
                                SigningArm::Obs { project, package },
                                read,
                            )?
                        }
                        (Some((project, package)), None) => read_target_signing_state(
                            gateway,
                            SigningArm::Obs { project, package },
                        )?,
                        (None, _) => None,
                    };
                    (
                        files,
                        changelog,
                        local_snapshot,
                        target_snapshot,
                        pin,
                        byte_files,
                        target_signing,
                    )
                }
            };
        // Bind the captured pin to the gate stamp's identity
        // before stamping: on the collect path the completion
        // carries the identity the gate evidence judged, and
        // the daemon capture must name that same expansion —
        // a retarget between the gate stamp and the freeze is
        // captured by both the agent and the daemon, so
        // freeze/daemon agreement alone would file the moved
        // tree. Missing, malformed, cross-arm, extra-package,
        // or disagreeing stamp identity escalates for a
        // re-check; a legacy completion without identity is
        // unknown provenance and never files on the freeze pin
        // alone. On the run path there is no completion and no
        // separate freeze: the daemon gate judged the evidence
        // at this capture, so the stamp identity is the
        // capture itself and the window is zero by
        // construction.
        let identity = match stamp_identity {
            Some(identity) => {
                let expected = match &pin {
                    CheckedPin::Obs(srcmd5) => StampIdentity::obs(branch_package, srcmd5),
                    CheckedPin::Gitea(head) => StampIdentity::gitea(head),
                };
                if identity.is_empty() {
                    return Err(GateRecordFailure::Error(GeectlError::new(
                        ErrorKind::InternalError,
                        format!(
                            "gate stamp identity missing for {}: the completion carries no gate stamp identity, so the checked expansion is unknown provenance",
                            plan.package
                        ),
                    )));
                }
                if !identity.agrees_with(&expected)
                    || identity
                        .source_revs
                        .values()
                        .any(|pin| !crate::obs_gateway::is_srcmd5_digest(pin))
                    || identity
                        .gitea_head_sha
                        .as_deref()
                        .is_some_and(|head| !crate::obs_gateway::is_commit_sha(head))
                {
                    return Err(GateRecordFailure::Error(GeectlError::new(
                        ErrorKind::InternalError,
                        format!(
                            "gate stamp identity for {} does not match the captured checked identity: the expansion moved between the gate stamp and the freeze",
                            plan.package
                        ),
                    )));
                }
                identity
            }
            None => match &pin {
                CheckedPin::Obs(srcmd5) => StampIdentity::obs(branch_package, srcmd5),
                CheckedPin::Gitea(head) => StampIdentity::gitea(head),
            },
        };
        // Daemon-computed gate: the build leg reads OBS build
        // state through the gateway (candidate project for the
        // Gitea arm, branch project otherwise) and judges it
        // with the shared evidence discipline — the devel
        // subset for a Factory submission, the specified
        // repository only for a maintenance incident — the
        // spec legs run the pinned spec-cleaner over the
        // verified snapshot, and the typed validators judge
        // the exact listing. The spec-notices leg is the
        // daemon's own rpmcrab run over the built RPMs it
        // downloads (below) and skill-scripts reads the
        // attested branch+bump steps; the adversarial leg is
        // the daemon grader's. An auth failure on the
        // build read propagates: it aborts the run, it does
        // not escalate one package.
        // The package both evidence reads judge, derived
        // once: the build-state read and the soname-abi
        // candidate read target the same package by
        // construction, never by two matches staying in
        // step through a routing change.
        let build_package = match maintenance_target {
            Some(MaintenanceTarget::Gitea { .. }) => plan.package.as_str(),
            _ => branch_package,
        };
        // The judged-cell discipline every candidate read
        // shares — build state, soname-abi, duplicated
        // binaries, and the daemon rpmcrab leg's RPM
        // download — derived once.
        let (validation_context, specified_repo) = match maintenance_target {
            Some(_) => (
                ValidationContext::Maintenance,
                maintenance_release_project(&plan.target)
                    .map(|release| specified_repository(&release)),
            ),
            None => (ValidationContext::Devel, None),
        };
        let (build, candidate_matrix) = match plan.branch_project.as_deref() {
            Some(candidate_project) => {
                match gateway.build_results(candidate_project, build_package) {
                    Ok(results) => {
                        // One matrix, judged by reference by
                        // both the build leg here and the
                        // soname-abi leg below: a large
                        // repository matrix is never cloned
                        // per judge.
                        let matrix = BuildMatrix::new(candidate_project, results);
                        let outcome = build_gate_outcome(
                            &matrix,
                            build_package,
                            validation_context,
                            specified_repo.as_deref(),
                        );
                        (outcome, Some(matrix))
                    }
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e.into()),
                    Err(e) => (
                        CheckOutcome::Unknown {
                            reason: format!(
                                "daemon build-state read failed for {}: {e}",
                                plan.package
                            ),
                        },
                        None,
                    ),
                }
            }
            None => (
                CheckOutcome::Unknown {
                    reason: format!(
                        "no candidate project names build evidence for {}",
                        plan.package
                    ),
                },
                None,
            ),
        };
        // The downgrade rule's target kind: the changelog
        // target's project, or — on the Gitea arm, which has no
        // OBS changelog target — the Leap release project, so
        // the rule judges the branch spec against the pool base
        // snapshot instead of skipping inside a proven leg.
        let gate_target_project = gate_target_project(
            changelog_target.map(|(project, _)| project),
            matches!(maintenance_target, Some(MaintenanceTarget::Gitea { .. })),
            &plan.target,
        );
        // Sibling source packages beyond the branch package:
        // the gate evidence binds one tree, so a payload
        // naming more stays NOT-PROVEN naming them (the
        // payload builders construct single-package filings;
        // a multi-package payload must not stamp proven over
        // trees the daemon never judged).
        let sibling_packages: Vec<String> = match maintenance_target {
            Some(MaintenanceTarget::Obs(payload)) => {
                payload.source_packages().get(1..).unwrap_or(&[]).to_vec()
            }
            _ => Vec::new(),
        };
        // The stamped listing and tree the evidence binds: the
        // stamp drops `_link`/`_service:*`, so the grader and
        // the spec-notices digest judge the same file set the
        // stamp records.
        let stamped_files: BTreeMap<String, String> = files
            .iter()
            .filter(|(name, _)| name.as_str() != "_link" && !name.starts_with("_service:"))
            .map(|(name, hash)| (name.clone(), hash.clone()))
            .collect();
        let tree = QueueEntry::gate_tree_key(&stamped_files);
        // The daemon rpmcrab leg downloads the built RPMs:
        // it runs only when every other non-grader leg passes
        // (below), so a gate that cannot stamp GREEN spends
        // no download. The placeholder entry is replaced by
        // the decided leg, like the grader's.
        let spec_notices = LegEvidence::rpmcrab_unavailable("daemon rpmcrab pending".to_string());
        let spec_cleaner = spec_cleaner_outcome(self.spec_cleaner, local_snapshot.as_ref());
        // The build-cycle and rdeps legs judge one candidate
        // graph evidence read; an unread graph or candidate
        // entry reads Unknown on both, never a pass.
        let (build_cycle, rdeps) =
            match candidate_graph_evidence(gateway, plan, maintenance_target, branch_package)? {
                CandidateGraphEvidenceOutcome::Read(evidence) => (
                    build_cycle_gate_verdict(&evidence, &plan.package, &self.build_cycle_allowlist),
                    rdeps_gate_outcome(gateway, &plan.package, &evidence)?,
                ),
                CandidateGraphEvidenceOutcome::Unknown(unknown) => (unknown.clone(), unknown),
            };
        let source_binaries_allow: &[String] = self
            .package_overrides
            .iter()
            .find(|entry| entry.package == plan.package)
            .map(|entry| entry.source_binaries_allow.as_slice())
            .unwrap_or(&[]);
        let ownership = ownership_gate_outcome(gateway, plan, maintenance_target.is_some())?;
        // The soname-abi leg: candidate binaries from every
        // credited repository of the branch project (the
        // specified repository for maintenance, every
        // Factory-arm repository in the daemon-read matrix
        // otherwise — a branch project's own `standard`
        // earns no credit), each judged against the shipped
        // previous build (Factory for a devel filing, the
        // Leap update and release projects for maintenance,
        // never the devel baseline), with the abi-symbols
        // warning leg riding the same evidence. See
        // `soname_and_symbol_legs` for the evidence
        // discipline; an auth failure propagates like the
        // build read.
        let soname_removal_allow: &[String] = self
            .package_overrides
            .iter()
            .find(|entry| entry.package == plan.package)
            .map(|entry| entry.soname_removal_allow.as_slice())
            .unwrap_or(&[]);
        let (soname_abi, abi_symbols) = {
            let maintenance = maintenance_target.is_some();
            soname_and_symbol_legs(
                gateway,
                candidate_matrix.as_ref(),
                build_package,
                &plan.package,
                maintenance,
                specified_repo.as_deref(),
                &soname_previous_projects(&plan.target, maintenance),
                soname_removal_allow,
            )?
        };
        // The warning leg's Note is its whole point, and a
        // GREEN run records no per-check detail in the
        // stamp: surface the removal in the daemon log like
        // the filing warnings, or the warning warns nobody.
        // The detail is one bounded line by construction
        // (symbol names carry no control characters).
        if let CheckOutcome::Note { detail } = &abi_symbols {
            eprintln!(
                "gate: {}: abi-symbols: {}",
                plan.package,
                crate::notify::strip_newlines(detail)
            );
        }
        // The duplicated-binaries leg: the candidate's binaries
        // from the branch build judged against the target
        // repository's published listing. An auth failure
        // propagates like the build leg's; any other failed read
        // is Unknown, never Pass.
        let duplicated_binaries = match plan.branch_project.as_deref() {
            Some(candidate_project) => {
                match Worker::duplicated_binaries_leg(
                    gateway,
                    plan,
                    candidate_project,
                    build_package,
                    maintenance_target,
                ) {
                    Ok(outcome) => outcome,
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e.into()),
                    Err(e) => CheckOutcome::Unknown {
                        reason: format!(
                            "duplicated-binaries read failed for {}: {e}",
                            plan.package
                        ),
                    },
                }
            }
            None => CheckOutcome::Unknown {
                reason: format!(
                    "no candidate project names candidate binaries for {}",
                    plan.package
                ),
            },
        };
        // The merged-repo installcheck leg: the gateway
        // snapshot judged by the typed judge. No judged
        // cell, a failed read, or no candidate project
        // reads Unknown and the run stays NOT-PROVEN —
        // never a defaulted Pass.
        // An auth failure propagates, like the build read.
        // The repository the candidate lands in, derived
        // from the plan target itself - the maintenance
        // release project on a maintenance arm, the
        // target's OBS project otherwise - never the
        // changelog target and never a silent default.
        let installcheck_target = match maintenance_target {
            Some(_) => maintenance_release_project(&plan.target)
                .unwrap_or_else(|| plan.target.obs_project()),
            None => plan.target.obs_project(),
        };
        let installcheck = match plan.branch_project.as_deref() {
            Some(candidate_project) => installcheck_leg(
                gateway,
                candidate_project,
                build_package,
                installcheck_target.as_str(),
                &plan.package,
            )?,
            // No candidate project names build evidence:
            // the leg is unjudged.
            None => crate::installcheck::installcheck_outcome(None),
        };
        // The non-grader outcomes, computed exactly once:
        // the source leg's URL validator spends a fresh
        // download budget per computation, so computing them
        // again for the final verdict would repeat the
        // network reads and could change the evidence after
        // the decision to spend on grading. The adversarial
        // entry starts as the pending placeholder the
        // other-legs decision reads past, and the decided
        // grader leg replaces that one entry below
        // ([`daemon_adversarial_outcome`]).
        let mut outcomes = daemon_gate_outcomes(
            DaemonGateEvidence {
                listing: &files,
                local: local_snapshot.as_ref(),
                target: target_snapshot.as_ref(),
                target_project: gate_target_project.as_deref(),
                package: Some(&plan.package),
                // The filing target package: the devel name on
                // the Factory arm (a renamed devel package
                // files under its own name), the entry name on
                // the maintenance and Gitea arms. The stem
                // computed above is that name on every arm.
                filing_package: Some(local_stem),
                url_downloader: self.url_downloader,
                listing_kind: if matches!(maintenance_target, Some(MaintenanceTarget::Gitea { .. }))
                {
                    crate::source_policy::ListingKind::GitTree
                } else {
                    crate::source_policy::ListingKind::Obs
                },
                changelog: changelog.clone(),
                build: build.clone(),
                spec_cleaner: spec_cleaner.clone(),
                build_cycle: build_cycle.clone(),
                rdeps: rdeps.clone(),
                tracked: self
                    .watch_scope
                    .as_ref()
                    .map(|scope| !scope.excludes_name(&plan.package)),
                // The skill-driven steps: branch and bump ran
                // under the packaging skill. Their attestation
                // is the skill-scripts leg's evidence.
                skill_scripts_attested: steps.branch && steps.bump,
                ownership: ownership.clone(),
                sibling_packages: &sibling_packages,
                source_binaries_allow,
                soname_abi: soname_abi.clone(),
                abi_symbols: abi_symbols.clone(),
                downgrade_overrides: self.downgrade_overrides,
                duplicated_binaries: duplicated_binaries.clone(),
                installcheck: installcheck.clone(),
                byte_files: byte_files.as_ref(),
                target_signing: target_signing.as_ref(),
            },
            &LegEvidence::grader_unavailable("daemon grader pending".to_string()),
            &spec_notices,
        );
        // The daemon rpmcrab leg over the built RPMs: the
        // daemon downloads them from the judged build cells
        // and runs the pinned rpmcrab itself, so the leg is
        // proven, never the executor's reported counters.
        // The download is real spend, so it runs only when
        // every other non-grader leg passes: a gate that
        // cannot stamp GREEN downloads no RPMs, and the leg
        // reads NOT-PROVEN naming why. The decided leg
        // replaces the placeholder entry above; no leg is
        // recomputed for the final verdict. An auth failure
        // on the download propagates like the build read.
        let legs_before_rpmcrab_green = outcomes
            .iter()
            .filter(|result| {
                result.check.is_red_able()
                    && result.check != GateCheck::AdversarialAudit
                    && result.check != GateCheck::SpecNotices
            })
            .all(|result| result.outcome == CheckOutcome::Pass);
        let spec_notices = if legs_before_rpmcrab_green {
            self.daemon_spec_notices_leg(
                gateway,
                plan,
                maintenance_target,
                branch_package,
                build_package,
                validation_context,
                specified_repo.as_deref(),
                local_snapshot.as_ref(),
                &tree,
                &identity,
                &stamped_files,
            )?
        } else {
            LegEvidence::rpmcrab_unavailable(
                "daemon rpmcrab not run: other gate legs are not green".to_string(),
            )
        };
        let spec_notices_outcome = daemon_spec_notices_outcome(&spec_notices, &sibling_packages);
        match outcomes
            .iter_mut()
            .find(|result| result.check == GateCheck::SpecNotices)
        {
            Some(slot) => *slot = spec_notices_outcome,
            None => outcomes.push(spec_notices_outcome),
        }
        // The daemon grader over the exact checked tree: extra
        // text files (patches and the like) are read by the
        // daemon and verified against the listing before
        // staging; anything the daemon cannot stage completely
        // leaves the leg NOT-PROVEN instead of grading a
        // partial tree. The worker's attested adversarial step
        // decides nothing here and its GO claim proves
        // nothing — a NO-GO claim was judged at the finish
        // entry, before grading. The grader is
        // an agent run with real spend and a bounded collect
        // wait, so it grades only when every other leg passes:
        // a gate that cannot stamp GREEN spends no grader.
        let other_legs_green = outcomes
            .iter()
            .filter(|result| {
                result.check.is_red_able() && result.check != GateCheck::AdversarialAudit
            })
            .all(|result| result.outcome == CheckOutcome::Pass);
        let (adversarial, daemon_verdict) = if !self.grader_enabled {
            // Deferred grading carries the worker GO claim
            // capped attested with any claimed daemon evidence
            // stripped: a forged proven verdict records as the
            // claim it is, never daemon-proven. A NO-GO claim
            // never reaches here — the finish judged it before
            // grading, so no held GREEN stamps beside it.
            (
                LegEvidence::grader_deferred(),
                Some(
                    claimed_verdict
                        .clone()
                        .with_provenance(crate::provenance::EvidenceProvenance::Attested),
                ),
            )
        } else if !other_legs_green {
            (
                LegEvidence::grader_unavailable(
                    "daemon grader not run: other gate legs are not green".to_string(),
                ),
                None,
            )
        } else {
            match self.grader_extra_files(
                gateway,
                plan,
                maintenance_target,
                changelog_target,
                branch_package,
                &stamped_files,
                local_snapshot.as_ref(),
                target_snapshot.as_ref(),
            )? {
                Ok(staged) => {
                    let request = GraderRequest {
                        package: &plan.package,
                        tree: tree.clone(),
                        identity: &identity,
                        files: &stamped_files,
                        base_files: staged.base_files.as_ref(),
                        local: local_snapshot.as_ref(),
                        target: target_snapshot.as_ref(),
                        extra_local: &staged.extra_local,
                        extra_target: &staged.extra_target,
                        unstaged_changes: &staged.unstaged_changes,
                        description: &plan.description,
                        changes_entry: &plan.changes_entry,
                    };
                    // A recorded daemon verdict bound to this
                    // exact evidence set grades the tree
                    // already: reuse it instead of spending a
                    // second grader run on a re-collect.
                    let reused = queue
                        .find_for_target(&plan.target, &plan.package, &plan.instance)
                        .and_then(|entry| entry.ocr_verdict.clone())
                        .filter(|verdict| {
                            verdict.is_daemon_proven()
                                && verdict.tree() == tree
                                && verdict.daemon_evidence().is_some_and(|evidence| {
                                    evidence.evidence_digest == request.evidence_digest()
                                })
                        });
                    let graded = match reused {
                        // Cached reuse is free: it never
                        // consults the budget decision, so an
                        // exhausted budget still reuses the
                        // recorded verdict and the caller's
                        // drain releases the unused reservation.
                        Some(verdict) => Ok(verdict),
                        None => {
                            // Consume the decision: a reserved
                            // estimate covers one fresh grade
                            // (a second would launch
                            // unreserved), a denial stands for
                            // every fresh grade this entry, and
                            // the unreserved regime stays
                            // unreserved for callers that take
                            // no reservation.
                            let budget = self.grader_budget.borrow().clone();
                            match budget {
                                GraderBudget::Denied(reason) => Err(format!(
                                    "daemon grader not run: {reason}"
                                )),
                                GraderBudget::Spent => Err(
                                    "daemon grader not run: this entry already consumed its grader budget reservation"
                                        .to_string(),
                                ),
                                GraderBudget::Unchecked | GraderBudget::Reserved(_) => {
                                    let reservation = match budget {
                                        GraderBudget::Reserved(id) => {
                                            *self.grader_budget.borrow_mut() =
                                                GraderBudget::Spent;
                                            Some(id)
                                        }
                                        _ => None,
                                    };
                                    let _timer = self
                                        .metrics
                                        .map(|metrics| metrics.timer(STAGE_DAEMON_GRADER));
                                    let outcome = self.grader.grade(&request);
                                    // Spend records on a launched
                                    // spawn, including a run that
                                    // later times out or an
                                    // uncertain startup reconciled
                                    // to launched; a definite
                                    // pre-launch failure queues only
                                    // the reservation release.
                                    if outcome.spawned || reservation.is_some() {
                                        self.grader_spends.borrow_mut().push(GraderSpend {
                                            package: plan.package.clone(),
                                            model: self
                                                .grader
                                                .model()
                                                .unwrap_or_default()
                                                .to_string(),
                                            reservation,
                                            spawned: outcome.spawned,
                                        });
                                    }
                                    outcome.verdict
                                }
                            }
                        }
                    };
                    match graded {
                    Ok(verdict)
                        if verdict.is_daemon_proven()
                            && verdict.tree() == tree
                            && verdict
                                .daemon_evidence()
                                .is_some_and(|e| e.evidence_digest == request.evidence_digest()) =>
                    {
                        let digest = verdict
                            .daemon_evidence()
                            .expect("daemon-proven verdict carries evidence")
                            .evidence_digest
                            .clone();
                        let leg = match verdict.kind() {
                            OcrVerdictKind::Go => LegEvidence::daemon_go(digest),
                            OcrVerdictKind::NoGo => LegEvidence::daemon_no_go(
                                digest,
                                format!(
                                    "daemon grader NO-GO on tree {tree}: {}",
                                    verdict
                                        .findings()
                                        .iter()
                                        .map(|f| format!(
                                            "{}:{} ({:?}) {}",
                                            f.file, f.line, f.grade, f.evidence
                                        ))
                                        .collect::<Vec<_>>()
                                        .join("; ")
                                ),
                            ),
                        };
                        (leg, Some(verdict))
                    }
                    Ok(_) => (
                        LegEvidence::grader_unavailable(
                            "daemon grader returned a verdict not bound to the exact checked tree"
                                .to_string(),
                        ),
                        None,
                    ),
                    Err(reason) => (LegEvidence::grader_unavailable(reason), None),
                }
                }
                Err(reason) => (LegEvidence::grader_unavailable(reason), None),
            }
        };
        // The decided grader leg replaces the placeholder
        // entry in the outcomes computed above: no leg is
        // recomputed for the final verdict.
        let adversarial_outcome = daemon_adversarial_outcome(&adversarial, &sibling_packages);
        match outcomes
            .iter_mut()
            .find(|result| result.check == GateCheck::AdversarialAudit)
        {
            Some(slot) => *slot = adversarial_outcome,
            None => outcomes.push(adversarial_outcome),
        }
        let mut run = evaluate_gate(outcomes);
        run.identity = identity;
        let record = queue.stamp_gate_run_for(
            &plan.target,
            &plan.package,
            &plan.instance,
            files,
            &run,
            &audit_sha_for_plan(plan),
            self.dry_run,
        );
        // A daemon NO-GO records on the entry — after the red
        // run dropped the stamp (the drop clears any recorded
        // verdict), so the record stands: the streak resets, a
        // stale approve clears, and a re-collect of identical
        // evidence reuses this verdict instead of re-grading.
        // The caller escalates it with the `ocr-review`
        // handoff, mirroring the worker NO-GO in collect; it
        // is never dropped into a gate error string.
        if let Some(verdict) = &daemon_verdict
            && verdict.kind() == OcrVerdictKind::NoGo
            && verdict.is_daemon_proven()
        {
            if let Err(e) = queue.record_daemon_ocr_verdict_target(
                &plan.target,
                &plan.package,
                &plan.instance,
                verdict.clone(),
                &tree,
                self.dry_run,
            ) {
                return Err(GateRecordFailure::Error(GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot record daemon OCR verdict for {}: {e}", plan.package),
                )));
            }
            return Err(GateRecordFailure::DaemonNoGo(Box::new(verdict.clone())));
        }
        match record {
            GateRecord::Stamped => {
                let entry = queue.find_for_target(&plan.target, &plan.package, &plan.instance);
                let tree = entry
                    .and_then(|e| e.gate_stamp.as_ref())
                    .map(|stamp| stamp.tree.clone());
                if let (Some((pin, target)), Some(entry)) = (comparison, entry) {
                    queue.staged_comparison = crate::filing_diff::capture(
                        gateway,
                        entry,
                        plan,
                        pin,
                        target.as_ref(),
                        local_snapshot.as_ref(),
                    );
                }
                let tree = tree.ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("gate stamped for {} but no stamp reads back", plan.package),
                    )
                })?;
                let verdict = daemon_verdict.ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!(
                            "gate stamped GREEN for {} without a daemon grader verdict",
                            plan.package
                        ),
                    )
                })?;
                Ok((tree, pin, verdict))
            }
            _ => Err(GateRecordFailure::Error(GeectlError::new(
                ErrorKind::InternalError,
                format!(
                    "gate {} for {}: {}",
                    gate_verdict_reason(&run.verdict),
                    plan.package,
                    run.results
                        .iter()
                        .filter_map(|result| match &result.outcome {
                            CheckOutcome::Fail { reason } | CheckOutcome::Unknown { reason } => {
                                Some(format!("{}: {reason}", result.check.name()))
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            ))),
        }
    }

    /// The daemon `spec-notices` leg: download the built
    /// RPMs from the candidate project's judged build cells
    /// (the build leg's cell discipline) into a fresh temp
    /// dir and run the pinned rpmcrab over them plus the
    /// branch specs from the verified snapshot, with the
    /// listing's rpmlintrc filter files read from the branch
    /// and hash-verified against the stamped listing staged
    /// beside the specs. An
    /// incomplete RPM set, no candidate project, or no
    /// verified snapshot reads NOT-PROVEN naming why — never
    /// the executor's reported counters. An auth failure on
    /// the download propagates: it aborts the run, it does
    /// not escalate one package.
    #[allow(clippy::too_many_arguments)]
    fn daemon_spec_notices_leg(
        &self,
        gateway: &dyn ObsGateway,
        plan: &UpdatePlan,
        maintenance_target: Option<&MaintenanceTarget>,
        branch_package: &str,
        build_package: &str,
        context: ValidationContext,
        specified_repository: Option<&str>,
        local_snapshot: Option<&PackageSnapshot>,
        tree: &str,
        identity: &StampIdentity,
        stamped_files: &BTreeMap<String, String>,
    ) -> Result<LegEvidence, GeectlError> {
        let Some(candidate_project) = plan.branch_project.as_deref() else {
            return Ok(LegEvidence::rpmcrab_unavailable(format!(
                "no candidate project names built RPMs for {}",
                plan.package
            )));
        };
        let Some(snapshot) = local_snapshot else {
            return Ok(LegEvidence::rpmcrab_unavailable(
                "no verified branch snapshot to judge beside the built RPMs".to_string(),
            ));
        };
        let specs: Vec<(String, String)> = snapshot
            .files
            .iter()
            .filter(|(name, _)| is_spec_file(name))
            .map(|(name, text)| (name.clone(), text.clone()))
            .collect();
        // The listing's rpmlintrc filters, read from the
        // branch source and verified against the stamped
        // listing hashes before any download spend: a filter
        // the daemon cannot read or verify leaves the leg
        // NOT-PROVEN instead of judging unfiltered.
        let mut filters: Vec<(String, String)> = Vec::new();
        let mut filter_bytes = 0usize;
        for (name, listed) in stamped_files
            .iter()
            .filter(|(name, _)| is_rpmlintrc_file(name))
        {
            if listed == "-" {
                return Ok(LegEvidence::rpmcrab_unavailable(format!(
                    "daemon rpmcrab cannot verify rpmlintrc {name:?}: the listing carries no hash"
                )));
            }
            let read = match maintenance_target {
                Some(MaintenanceTarget::Gitea { options, repo, .. }) => {
                    let Some((login, branch)) = options.head.split_once(':') else {
                        return Ok(LegEvidence::rpmcrab_unavailable(format!(
                            "daemon rpmcrab cannot read rpmlintrc {name:?}: malformed Gitea head {:?}",
                            options.head
                        )));
                    };
                    gateway
                        .gitea_file(login, repo, branch, name)
                        .map(|text| (text, gitea_blob_sha as fn(&str) -> String))
                }
                _ => gateway
                    .source_file(candidate_project, branch_package, name, None)
                    .map(|text| (text, obs_content_md5 as fn(&str) -> String)),
            };
            let (text, hash) = match read {
                Ok(read) => read,
                Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                Err(e) => {
                    return Ok(LegEvidence::rpmcrab_unavailable(format!(
                        "daemon rpmcrab cannot read rpmlintrc {name:?}: {e}"
                    )));
                }
            };
            if hash(&text) != *listed {
                return Ok(LegEvidence::rpmcrab_unavailable(format!(
                    "rpmlintrc {name:?} moved between the tree read and the rpmcrab staging read"
                )));
            }
            filter_bytes += text.len();
            if filter_bytes > 2 * 1024 * 1024 {
                return Ok(LegEvidence::rpmcrab_unavailable(
                    "daemon rpmcrab cannot stage rpmlintrc files over 2097152 bytes".to_string(),
                ));
            }
            filters.push((name.clone(), text));
        }
        let dir = match tempfile::tempdir().map_err(|e| {
            LegEvidence::rpmcrab_unavailable(format!(
                "cannot stage built RPMs for {}: {e}",
                plan.package
            ))
        }) {
            Ok(dir) => dir,
            Err(leg) => return Ok(leg),
        };
        let rpms = match gateway.candidate_rpms(
            candidate_project,
            build_package,
            context,
            specified_repository,
            dir.path(),
        ) {
            Ok(rpms) => rpms,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(e) => {
                return Ok(LegEvidence::rpmcrab_unavailable(format!(
                    "daemon built-RPM download failed for {}: {e}",
                    plan.package
                )));
            }
        };
        if !rpms.complete {
            return Ok(LegEvidence::rpmcrab_unavailable(
                rpms.incomplete_reason.unwrap_or_else(|| {
                    format!(
                        "built RPM set for {} in {candidate_project} is incomplete",
                        plan.package
                    )
                }),
            ));
        }
        Ok(daemon_spec_notices_evidence(
            self.rpmcrab,
            &rpms.files,
            &specs,
            &filters,
            tree,
            identity,
            stamped_files,
        ))
    }

    /// The extra evidence the daemon grader stages beyond
    /// the spec/changes snapshots, with the target snapshot
    /// verified against the target listing it is staged
    /// beside: patches and other text in
    /// the exact listing, read by the daemon from the branch
    /// and verified against the listing hash, the same names
    /// read from the target as the diff base, deleted text
    /// files staged on the base side, the target listing
    /// itself, and every added/changed/deleted file whose
    /// contents are not staged, named. A deletion or a
    /// non-allowlist change is visible to the grader, never
    /// silently absent from both sides. `Ok(Err)` is
    /// grader-unavailable (a text file the daemon cannot
    /// read, verify, or stage within bounds — the leg stays
    /// NOT-PROVEN rather than grading a partial tree); an
    /// auth failure propagates as `Err`, aborting the run
    /// like every other daemon read.
    #[allow(clippy::too_many_arguments)]
    fn grader_extra_files(
        &self,
        gateway: &dyn ObsGateway,
        plan: &UpdatePlan,
        maintenance_target: Option<&MaintenanceTarget>,
        changelog_target: Option<(&str, &str)>,
        branch_package: &str,
        stamped_files: &BTreeMap<String, String>,
        local_snapshot: Option<&PackageSnapshot>,
        target_snapshot: Option<&PackageSnapshot>,
    ) -> Result<GraderExtraFiles, GeectlError> {
        const MAX_FILES: usize = 64;
        const MAX_BYTES: usize = 2 * 1024 * 1024;
        // The snapshots stage as text beside the extra files,
        // so the same binary check applies: a spec/changes
        // snapshot carrying NUL leaves the grader unavailable
        // instead of staging as text on either side.
        for (side, snapshot) in [("branch", local_snapshot), ("target", target_snapshot)] {
            if let Some(snapshot) = snapshot {
                for (name, text) in &snapshot.files {
                    if text.contains('\0') {
                        return Ok(Err(format!(
                            "daemon grader cannot stage {side} snapshot file {name:?} as text: binary content"
                        )));
                    }
                }
            }
        }
        let names: Vec<&String> = stamped_files
            .keys()
            .filter(|name| {
                !local_snapshot.is_some_and(|snapshot| snapshot.files.contains_key(*name))
                    && grader_text_file(name)
            })
            .collect();
        if names.len() > MAX_FILES {
            return Ok(Err(format!(
                "daemon grader cannot stage {} extra text files (bound {MAX_FILES})",
                names.len()
            )));
        }
        // The branch and target readers for this arm.
        enum Source<'a> {
            Obs {
                branch_project: &'a str,
                branch_package: &'a str,
                target: Option<(&'a str, &'a str)>,
            },
            Gitea {
                login: String,
                repo: &'a str,
                branch: String,
                base_owner: &'a str,
                base_branch: &'a str,
            },
        }
        let source = match maintenance_target {
            Some(MaintenanceTarget::Gitea {
                owner,
                repo,
                options,
            }) => {
                let Some((login, branch)) = options.head.split_once(':') else {
                    return Ok(Err(format!(
                        "daemon grader cannot stage a malformed Gitea head {:?}",
                        options.head
                    )));
                };
                Source::Gitea {
                    login: login.to_string(),
                    repo,
                    branch: branch.to_string(),
                    base_owner: owner,
                    base_branch: &options.base,
                }
            }
            _ => {
                let Some(branch_project) = plan.branch_project.as_deref() else {
                    return Ok(Err(
                        "daemon grader cannot stage without a branch project".to_string()
                    ));
                };
                Source::Obs {
                    branch_project,
                    branch_package,
                    target: changelog_target,
                }
            }
        };
        let read_branch = |name: &str| -> Result<String, GeectlError> {
            match &source {
                Source::Obs {
                    branch_project,
                    branch_package,
                    ..
                } => gateway.source_file(branch_project, branch_package, name, None),
                Source::Gitea {
                    login,
                    repo,
                    branch,
                    ..
                } => gateway.gitea_file(login, repo, branch, name),
            }
        };
        let read_target = |name: &str| -> Result<Option<String>, GeectlError> {
            let read = match &source {
                Source::Obs { target, .. } => match target {
                    Some((project, package)) => gateway.source_file(project, package, name, None),
                    None => return Ok(None),
                },
                Source::Gitea {
                    repo,
                    base_owner,
                    base_branch,
                    ..
                } => gateway.gitea_file(base_owner, repo, base_branch, name),
            };
            match read {
                Ok(text) => Ok(Some(text)),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };
        let hash = match &source {
            Source::Obs { .. } => obs_content_md5 as fn(&str) -> String,
            Source::Gitea { .. } => gitea_blob_sha as fn(&str) -> String,
        };
        // The target listing: the diff base the grader judges
        // additions, changes and deletions against. A target
        // naming no package is an absent base (a new package),
        // stated as such; any other failed read leaves the
        // leg NOT-PROVEN instead of grading without a base.
        let base_read = match &source {
            Source::Obs { target, .. } => target
                .as_ref()
                .map(|(project, package)| gateway.source_files(project, package)),
            Source::Gitea {
                repo,
                base_owner,
                base_branch,
                ..
            } => Some(gateway.gitea_branch_files(base_owner, repo, base_branch)),
        };
        let base_files: Option<BTreeMap<String, String>> = match base_read {
            None => None,
            Some(Ok(files)) => Some(
                files
                    .into_iter()
                    .filter(|(name, _)| name.as_str() != "_link" && !name.starts_with("_service:"))
                    .collect(),
            ),
            Some(Err(e)) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Some(Err(e)) if e.kind() == ErrorKind::NotFound => None,
            Some(Err(e)) => {
                return Ok(Err(format!(
                    "daemon grader cannot read the target listing: {e}"
                )));
            }
        };
        // The target snapshot stages as the diff base beside
        // the base listing, so it verifies against that
        // listing before any request is built: snapshot bytes
        // that do not hash to their listing entry, a snapshot
        // file beside no listing entry or beside an absent
        // base, and a branch spec/changes the listing carries
        // but the snapshot lacks are an unverified base, and
        // grading against it would judge a diff that is not
        // the filing's.
        if let Some(reason) =
            target_snapshot_mismatch(target_snapshot, local_snapshot, base_files.as_ref(), hash)
        {
            return Ok(Err(reason));
        }
        let mut extra_local = BTreeMap::new();
        let mut extra_target = BTreeMap::new();
        let mut unstaged_changes: Vec<String> = Vec::new();
        let mut total = 0usize;
        let stage_bytes = |total: &mut usize, text: &str| -> Result<(), String> {
            *total += text.len();
            if *total > MAX_BYTES {
                return Err(format!(
                    "daemon grader cannot stage extra text over {MAX_BYTES} bytes"
                ));
            }
            Ok(())
        };
        for name in names {
            let listed = &stamped_files[name];
            if listed == "-" {
                return Ok(Err(format!(
                    "daemon grader cannot verify branch file {name:?}: the listing carries no hash"
                )));
            }
            let text = match read_branch(name) {
                Ok(text) => text,
                Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                Err(e) => {
                    return Ok(Err(format!(
                        "daemon grader cannot read branch file {name:?}: {e}"
                    )));
                }
            };
            if hash(&text) != *listed {
                return Ok(Err(format!(
                    "branch file {name:?} moved between the tree read and the grader staging read"
                )));
            }
            if text.contains('\0') {
                return Ok(Err(format!(
                    "daemon grader cannot stage branch file {name:?} as text: binary content"
                )));
            }
            if let Err(reason) = stage_bytes(&mut total, &text) {
                return Ok(Err(reason));
            }
            extra_local.insert(name.clone(), text);
            // The target side verifies against the base
            // listing like the branch side verifies against
            // the stamped listing: a target read that does not
            // hash to its listing entry — or a present target
            // beside no listing entry, or a missing target
            // beside one — is an unverified base, and grading
            // against it (or reading the file as new) would
            // judge a diff that is not the filing's.
            match read_target(name) {
                Ok(Some(text)) => {
                    let verified = base_files
                        .as_ref()
                        .and_then(|base| base.get(name))
                        .is_some_and(|base_hash| hash(&text) == *base_hash);
                    if !verified {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing"
                        )));
                    }
                    if text.contains('\0') {
                        return Ok(Err(format!(
                            "daemon grader cannot stage target file {name:?} as text: binary content"
                        )));
                    }
                    if !target_snapshot.is_some_and(|snapshot| snapshot.files.contains_key(name)) {
                        if let Err(reason) = stage_bytes(&mut total, &text) {
                            return Ok(Err(reason));
                        }
                        extra_target.insert(name.clone(), text);
                    }
                }
                Ok(None) => {
                    if base_files
                        .as_ref()
                        .is_some_and(|base| base.contains_key(name))
                    {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing: the listing carries it but the read is absent"
                        )));
                    }
                }
                Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                Err(e) => {
                    return Ok(Err(format!(
                        "daemon grader cannot read target file {name:?}: {e}"
                    )));
                }
            }
        }
        // Deletions and non-allowlist changes, judged against
        // the base listing. Deleted text stages on the base
        // side; a changed file outside the text allowlist
        // stages when its bytes read as verified text, and
        // otherwise names itself in `unstaged_changes` for
        // the brief's Low rule. Nothing changed is invisible.
        if let Some(base) = &base_files {
            let mut deleted_text = 0usize;
            for (name, base_hash) in base {
                if stamped_files.contains_key(name)
                    || target_snapshot.is_some_and(|snapshot| snapshot.files.contains_key(name))
                {
                    continue;
                }
                if grader_text_file(name) || is_text_file(name) {
                    deleted_text += 1;
                    if deleted_text > MAX_FILES {
                        return Ok(Err(format!(
                            "daemon grader cannot stage {deleted_text} deleted text files (bound {MAX_FILES})"
                        )));
                    }
                    match read_target(name) {
                        Ok(Some(text)) if hash(&text) == *base_hash => {
                            if text.contains('\0') {
                                return Ok(Err(format!(
                                    "daemon grader cannot stage deleted file {name:?} as text: binary content"
                                )));
                            }
                            if let Err(reason) = stage_bytes(&mut total, &text) {
                                return Ok(Err(reason));
                            }
                            extra_target.insert(name.clone(), text);
                        }
                        Ok(_) => {
                            return Ok(Err(format!(
                                "daemon grader cannot verify deleted file {name:?} against the target listing"
                            )));
                        }
                        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                        Err(e) => {
                            return Ok(Err(format!(
                                "daemon grader cannot read deleted file {name:?}: {e}"
                            )));
                        }
                    }
                } else {
                    unstaged_changes.push(format!("{name} (deleted)"));
                }
            }
        }
        for (name, listed) in stamped_files {
            if extra_local.contains_key(name)
                || local_snapshot.is_some_and(|snapshot| snapshot.files.contains_key(name))
                || grader_text_file(name)
            {
                continue;
            }
            let base_hash = base_files.as_ref().and_then(|base| base.get(name));
            // Two `-` placeholders are not an unchanged file:
            // neither side carries a verifiable digest, so the
            // file names itself unstaged below instead of
            // comparing equal and vanishing from the evidence.
            if listed != "-" && base_hash == Some(listed) {
                continue;
            }
            let change = if base_hash.is_some() {
                "changed"
            } else {
                "added"
            };
            // Stage verified text whatever its extension; a
            // binary or unverifiable read names the change
            // instead of pretending the file is unchanged.
            // Known archive/binary names are not read at all:
            // downloading a source tarball to prove it is not
            // text spends the forge read for nothing.
            let lower = name.to_ascii_lowercase();
            let binary_name = [
                ".tar", ".tgz", ".tbz2", ".txz", ".zip", ".gz", ".bz2", ".xz", ".zst", ".lzma",
                ".7z", ".rpm", ".deb", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff",
                ".woff2", ".ttf", ".otf", ".so", ".a", ".o", ".bin",
            ]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
                || lower.contains(".tar.");
            let staged = !binary_name
                && match read_branch(name) {
                    // A read that succeeds but hashes to other
                    // bytes than the stamped listing disagrees
                    // with the tree being graded: fail the
                    // grade, as the allowlist and target paths
                    // do, instead of naming it unstaged like a
                    // binary or oversized file.
                    Ok(text) if listed != "-" && hash(&text) != *listed => {
                        return Ok(Err(format!(
                            "branch file {name:?} moved between the tree read and the grader staging read"
                        )));
                    }
                    Ok(text)
                        if listed != "-"
                            && !text.contains('\0')
                            && total + text.len() <= MAX_BYTES =>
                    {
                        total += text.len();
                        extra_local.insert(name.clone(), text);
                        true
                    }
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    _ => false,
                };
            if staged {
                // The target side of a staged change is never
                // silently absent: absent beside a staged
                // branch file reads as a new file, so a
                // changed file whose target cannot stage as
                // verified text either fails closed (read
                // error, missing or hash-mismatched against
                // the base listing — an unverified base) or
                // names itself unstaged (binary or over the
                // staging bound — a legitimate content shape
                // the brief's Low rule judges). An added file
                // verifies the other way: a present target
                // beside no listing entry is unverified.
                match (base_hash, read_target(name)) {
                    (_, Err(e)) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    (_, Ok(_))
                        if target_snapshot
                            .is_some_and(|snapshot| snapshot.files.contains_key(name)) => {}
                    (None, Ok(None)) => {}
                    (None, Ok(Some(_))) => {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing"
                        )));
                    }
                    (Some(base_hash), Ok(Some(text))) if hash(&text) != *base_hash => {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing"
                        )));
                    }
                    (Some(_), Ok(Some(text))) if text.contains('\0') => {
                        unstaged_changes
                            .push(format!("{name} (changed; target side not staged: binary)"));
                    }
                    (Some(_), Ok(Some(text))) if total + text.len() > MAX_BYTES => {
                        unstaged_changes.push(format!(
                            "{name} (changed; target side not staged: over the staging bound)"
                        ));
                    }
                    (Some(_), Ok(Some(text))) => {
                        total += text.len();
                        extra_target.insert(name.clone(), text);
                    }
                    (Some(_), Ok(None)) => {
                        return Ok(Err(format!(
                            "daemon grader cannot verify target file {name:?} against the target listing: the listing carries it but the read is absent"
                        )));
                    }
                    (_, Err(e)) => {
                        return Ok(Err(format!(
                            "daemon grader cannot read target file {name:?}: {e}"
                        )));
                    }
                }
            } else {
                unstaged_changes.push(format!("{name} ({change})"));
            }
        }
        unstaged_changes.sort();
        Ok(Ok(GraderStagedFiles {
            extra_local,
            extra_target,
            base_files,
            unstaged_changes,
        }))
    }

    /// The validate options for the daemon's changelog checks: the
    /// submitter identity the daemon files under, so the
    /// entry-author-matches-submitter rule judges the branch entry's
    /// author instead of skipping. The rule needs a resolved
    /// identity to judge; without one it skips and the check reads
    /// Note, never Pass. Releases stay unfetched: the
    /// upstream-releases skip is whitelisted by version match in
    /// `validate_changelog_snapshots`. The branch entry is the
    /// generated entry, judged on its own by the validator — no
    /// plan-entry match is asked for.
    #[cfg(test)]
    fn changelog_validate_options() -> ValidateOptions<'static> {
        Self::changelog_validate_options_allowing(false)
    }

    /// The changelog options with the downgrade rule allowed:
    /// only when the operator's recorded override authorizes
    /// exactly the downgrade these snapshots carry (see
    /// `downgrade_authorized`), so the changelog leg does not
    /// refuse a second time what the source leg let through
    /// on the recorded decision.
    fn changelog_validate_options_allowing(downgrade_allowed: bool) -> ValidateOptions<'static> {
        ValidateOptions {
            expected_author: Some(CHANGELOG_AUTHOR),
            downgrade_allowed,
            // The future-entry-date rule judges against the
            // system clock instead of skipping unjudged.
            now: Some(opensuse_source_validator::changelog::system_now()),
            ..Default::default()
        }
    }

    /// Whether a recorded override authorizes every proven
    /// downgrade between these snapshots against
    /// `target_project`: the shared guard's verdict, so the
    /// changelog leg and the source leg cannot diverge.
    fn downgrade_authorized(
        &self,
        package: &str,
        local: &PackageSnapshot,
        target: Option<&PackageSnapshot>,
        target_project: Option<&str>,
    ) -> bool {
        if self.downgrade_overrides.is_empty() {
            return false;
        }
        let local_pairs = crate::gates::snapshot_pairs(local);
        let target_pairs = target.map(crate::gates::snapshot_pairs);
        crate::downgrade_guard::downgrade_fully_authorized(
            &local_pairs,
            target_pairs.as_deref(),
            Some(package),
            target_project,
            self.downgrade_overrides,
        )
    }

    /// The CVEs the plan's submission claims to fix, as the
    /// strings the changelog validator's expected-refs check
    /// matches against (see `ExpectedRefs`): the plan carries
    /// them parsed (`CveId`), so `as_str` is already the
    /// uppercase `CVE-YYYY-NNNNN` form, and the leaf
    /// canonicalizes both sides of the match — a zero-padded
    /// citation names the same id either way. Empty for routine
    /// bumps: no expectations means the completeness half does
    /// not run. Bug references ride separately from the plan entry
    /// (see `changelog_expected_bug_refs`).
    fn changelog_expected_cve_ids(plan: &UpdatePlan) -> BTreeSet<String> {
        plan.cves
            .iter()
            .map(|cve| cve.as_str().to_string())
            .collect()
    }

    /// The bug references the plan's entry claims: the branch
    /// entry must retain each boo#/bsc# tag, so a rewrite that
    /// drops the tag refuses at the gate.
    fn changelog_expected_bug_refs(plan: &UpdatePlan) -> BTreeSet<String> {
        crate::submitter::bug_refs_in_changes_entry(&plan.changes_entry)
            .into_iter()
            .collect()
    }

    /// The changelog check for a completed plan: the real geectl
    /// validation over the branch snapshot against the filing
    /// target's snapshot, both read through the gateway (no
    /// worktree). A missing target package (a new package) reads
    /// as no target; any other failed read is an error, never
    /// Unknown — the caller maps an auth failure to AuthRejected,
    /// so a 401 aborts the run instead of escalating the package.
    /// The changelog check for a Gitea-arm plan: the real geectl
    /// validation over the fix branch's spec + changes against no
    /// target snapshot (the Gitea arm has no OBS target). A file
    /// the branch has no copy of (404) is skipped; any other failed
    /// read is an error, like the OBS arm.
    #[allow(clippy::too_many_arguments)]
    fn gitea_changelog_outcome(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        owner: &str,
        repo: &str,
        branch: &str,
        base_owner: &str,
        base_branch: &str,
        listing: &BTreeMap<String, String>,
    ) -> Result<ChangelogOutcome, GeectlError> {
        let text_files = listing_text_files(listing);
        let local = match self.read_gitea_changelog_snapshot(
            gateway,
            owner,
            repo,
            branch,
            &plan.package,
            &text_files,
            true,
        )? {
            Some(snapshot) => snapshot,
            None => {
                return Ok((
                    CheckOutcome::Unknown {
                        reason: format!("no .changes file on the fix branch for {}", plan.package),
                    },
                    None,
                    None,
                    None,
                ));
            }
        };
        // The snapshot and the listing are two reads of the same
        // branch tip: verify the validated bytes against the
        // stamped hashes before judging them, so a branch that
        // moved between the reads cannot stamp one tree while
        // validating another's.
        if let Some(moved) = snapshot_mismatch(&local, &text_files, listing, gitea_blob_sha) {
            return Ok((
                CheckOutcome::Unknown {
                    reason: format!(
                        "fix branch moved between the tree read and the changelog read for {}: {moved} changed",
                        plan.package
                    ),
                },
                None,
                None,
                None,
            ));
        }
        // The validation target is the pool base the pull
        // request files against: without it every
        // target-dependent rule skips, the outcome reads Note,
        // and the run can never be GREEN — a completed Leap
        // 16.0 run would escalate no matter how clean the
        // branch is. A base with a spec but no .changes keeps
        // its spec bytes as the downgrade/copyright base (the
        // changelog comparison itself reads Note, never Pass);
        // a base with nothing read escalates instead of
        // filing. The target
        // is advisory for validation, like the OBS arm's: its
        // movement cannot misbind the stamp, which binds the
        // fix branch tree alone.
        // The base snapshot carries the same names the branch
        // snapshot read, plus every spec/changes name standing
        // on the base itself, so a renamed base spec still
        // judges instead of reading Unknown forever.
        let mut target_names: Vec<String> = local.files.keys().cloned().collect();
        let mut seen_target_names: std::collections::HashSet<String> =
            target_names.iter().cloned().collect();
        // A missing base tree is no base snapshot; any other
        // failed tree read is an error, never a silently
        // narrower snapshot falling back to Unknown. The
        // listing read rides back to the caller: the
        // signing delta guard judges the same pinned base
        // snapshot instead of re-reading the tree.
        let base_listing = match gateway.gitea_branch_tree(base_owner, repo, base_branch) {
            Ok(tree) => {
                for name in tree.files.keys() {
                    if (crate::gates::is_spec_file(name) || crate::gates::is_changes_file(name))
                        && seen_target_names.insert(name.clone())
                    {
                        target_names.push(name.clone());
                    }
                }
                TargetListingRead::Present(tree.files)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => TargetListingRead::Missing,
            Err(e) => return Err(e),
        };
        let target = self.read_gitea_changelog_snapshot(
            gateway,
            base_owner,
            repo,
            base_branch,
            &plan.package,
            &target_names,
            false,
        )?;
        // The claimed CVEs ride into the validator as expected
        // refs, so the rewritten branch entry must name each one:
        // a mention in older history never satisfies the check.
        let expected_cves = Self::changelog_expected_cve_ids(plan);
        let expected_bugs = Self::changelog_expected_bug_refs(plan);
        let expected = ExpectedRefs {
            cves: if expected_cves.is_empty() {
                None
            } else {
                Some(&expected_cves)
            },
            bugs: if expected_bugs.is_empty() {
                None
            } else {
                Some(&expected_bugs)
            },
        };
        let spec_name = format!("{}.spec", plan.package);
        let release_project = maintenance_release_project(&plan.target);
        let outcome = validate_changelog_snapshots(
            &local,
            target.as_ref(),
            &Self::changelog_validate_options_allowing(self.downgrade_authorized(
                &plan.package,
                &local,
                target.as_ref(),
                release_project.as_deref(),
            )),
            Self::planned_spec_version(plan),
            &spec_name,
            &expected,
        );
        Ok((outcome, Some(local), target, Some(base_listing)))
    }

    /// Read one side's spec/changes snapshot from the Gitea
    /// arm. `require_stem_changes` is the branch side: no stem
    /// `.changes` (any case spelling the listing predicate
    /// reads) is no snapshot. The base side retains whatever
    /// bytes were read — a base spec without `.changes` is
    /// still the downgrade/copyright base — and reads None
    /// only when nothing was read at all.
    #[allow(clippy::too_many_arguments)]
    fn read_gitea_changelog_snapshot(
        &self,
        gateway: &dyn ObsGateway,
        owner: &str,
        repo: &str,
        branch: &str,
        package: &str,
        names: &[String],
        require_stem_changes: bool,
    ) -> Result<Option<PackageSnapshot>, GeectlError> {
        let mut files: BTreeMap<String, String> = BTreeMap::new();
        for name in snapshot_read_names(package, names) {
            match gateway.gitea_file(owner, repo, branch, &name) {
                Ok(text) => {
                    files.insert(name, text);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e);
                }
            }
        }
        if require_stem_changes {
            if !has_stem_changes(&files, package) {
                return Ok(None);
            }
        } else if files.is_empty() {
            return Ok(None);
        }
        Ok(Some(PackageSnapshot { files }))
    }

    #[allow(clippy::too_many_arguments)]
    fn changelog_outcome(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        branch_project: &str,
        branch_package: &str,
        file_stem: &str,
        target: Option<(&str, &str)>,
        listing: &BTreeMap<String, String>,
    ) -> Result<ChangelogOutcome, GeectlError> {
        let text_files = listing_text_files(listing);
        let local = match self.read_changelog_snapshot(
            gateway,
            branch_project,
            branch_package,
            file_stem,
            &text_files,
            true,
        )? {
            Some(snapshot) => snapshot,
            None => {
                return Ok((
                    CheckOutcome::Unknown {
                        reason: format!("no .changes file on the branch for {}", plan.package),
                    },
                    None,
                    None,
                    None,
                ));
            }
        };
        // The snapshot and the listing are two reads of the same
        // branch: verify the validated bytes against the stamped
        // hashes before judging them, so a branch that moved
        // between the reads cannot stamp one tree while validating
        // another's. The target snapshot is not stamp-bound, so
        // its movement cannot misbind the stamp.
        if let Some(moved) = snapshot_mismatch(&local, &text_files, listing, obs_content_md5) {
            return Ok((
                CheckOutcome::Unknown {
                    reason: format!(
                        "branch moved between the tree read and the changelog read for {}: {moved} changed",
                        plan.package
                    ),
                },
                None,
                None,
                None,
            ));
        }
        // The target snapshot carries the same names the branch
        // snapshot read, plus every spec/changes name standing
        // in the target package itself, so a renamed target
        // spec still judges instead of reading Unknown forever.
        let mut target_names: Vec<String> = local.files.keys().cloned().collect();
        let mut seen_target_names: std::collections::HashSet<String> =
            target_names.iter().cloned().collect();
        // A missing target package is a new package; any
        // other failed listing read is an error, never a
        // silently narrower snapshot falling back to Unknown.
        // The listing read rides back to the caller: the
        // signing delta guard judges the same pinned target
        // snapshot instead of re-reading the listing. No
        // target named is no listing read at all.
        let target_listing = match target {
            Some((project, package)) => match gateway.source_files(project, package) {
                Ok(listing) => {
                    for name in listing.keys() {
                        if (crate::gates::is_spec_file(name) || crate::gates::is_changes_file(name))
                            && seen_target_names.insert(name.clone())
                        {
                            target_names.push(name.clone());
                        }
                    }
                    Some(TargetListingRead::Present(listing))
                }
                Err(e) if e.kind() == ErrorKind::NotFound => Some(TargetListingRead::Missing),
                Err(e) => return Err(e),
            },
            None => None,
        };
        let target_snapshot = match target {
            None => None,
            Some((project, package)) => self.read_changelog_snapshot(
                gateway,
                project,
                package,
                package,
                &target_names,
                false,
            )?,
        };
        // The claimed CVEs ride into the validator as expected
        // refs, so the rewritten branch entry must name each one:
        // a mention in older history never satisfies the check.
        let expected_cves = Self::changelog_expected_cve_ids(plan);
        let expected_bugs = Self::changelog_expected_bug_refs(plan);
        let expected = ExpectedRefs {
            cves: if expected_cves.is_empty() {
                None
            } else {
                Some(&expected_cves)
            },
            bugs: if expected_bugs.is_empty() {
                None
            } else {
                Some(&expected_bugs)
            },
        };
        let spec_name = format!("{file_stem}.spec");
        Ok((
            validate_changelog_snapshots(
                &local,
                target_snapshot.as_ref(),
                &Self::changelog_validate_options_allowing(self.downgrade_authorized(
                    &plan.package,
                    &local,
                    target_snapshot.as_ref(),
                    target.map(|(project, _)| project),
                )),
                Self::planned_spec_version(plan),
                &spec_name,
                &expected,
            ),
            Some(local),
            target_snapshot,
            target_listing,
        ))
    }

    /// Read a package's spec + changes files into a snapshot for
    /// changelog validation: the stem pair plus every other name
    /// in `names` (every spec/changes in the branch listing for
    /// the local snapshot, the local snapshot's names for the
    /// target), so a multi-spec package is judged whole, never
    /// stem-only. A file the server has no copy of (404) is
    /// skipped — the listing hash verification then reads the
    /// branch as moved for a local file the listing carries; any
    /// other failed read is an error. With
    /// `require_stem_changes` (the branch side) None when the
    /// package carries no stem `.changes` file at all, in any
    /// case spelling the listing predicate reads. Without it
    /// (the target side) whatever bytes were read are retained
    /// — a target spec without `.changes` is still the
    /// downgrade/copyright base — and None means nothing was
    /// read at all (a new package, or a target with nothing
    /// to compare against). The stem files are named after
    /// `file_stem`, not `package`: after branching the package
    /// is renamed (the maintenance arm's dotted name) but the
    /// files keep the source package's names.
    fn read_changelog_snapshot(
        &self,
        gateway: &dyn ObsGateway,
        project: &str,
        package: &str,
        file_stem: &str,
        names: &[String],
        require_stem_changes: bool,
    ) -> Result<Option<PackageSnapshot>, GeectlError> {
        let mut files: BTreeMap<String, String> = BTreeMap::new();
        for name in snapshot_read_names(file_stem, names) {
            match gateway.source_file(project, package, &name, None) {
                Ok(text) => {
                    files.insert(name, text);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e);
                }
            }
        }
        if require_stem_changes {
            if !has_stem_changes(&files, file_stem) {
                return Ok(None);
            }
        } else if files.is_empty() {
            return Ok(None);
        }
        Ok(Some(PackageSnapshot { files }))
    }

    /// Build the maintenance target for a Leap plan: an OBS incident
    /// payload for a 15.6 plan (from the matched maintained
    /// instance), a Gitea pull request for a git-maintained plan
    /// (pool repo + codestream branch from the gateway's pool
    /// resolution, fork owner from the gateway's Gitea login, fix
    /// branch under the conventional name). The title is the plan
    /// description's first line; the body is the full description.
    /// The Gitea reads run here, so a missing Gitea arm fails the
    /// target build (planned with a note in dry-run, escalated in
    /// live mode) instead of filing to the wrong forge. A failed
    /// Gitea read (pool or login) escalates instead — see step 4 in
    /// `run_maintenance`; only the missing arm takes the payload
    /// path.
    fn maintenance_target(
        &self,
        gateway: &dyn ObsGateway,
        plan: &UpdatePlan,
        instance: Option<&MaintainedInstance>,
    ) -> Result<MaintenanceTarget, GeectlError> {
        match instance {
            Some(instance) => {
                let payload = maintenance_incident_payload_from_plan(plan, instance)?;
                Ok(MaintenanceTarget::Obs(payload))
            }
            None => {
                let release = plan.target.to_string();
                let pool = gateway.maintenance_pool(&plan.package, &release)?;
                let login = gateway.gitea_login()?;
                let head = format!(
                    "{login}:{}",
                    gitea_fix_branch_name(&plan.package, &plan.target)
                );
                let title = plan.description.lines().next().unwrap_or("");
                let mut options = PrCreateOptions::new(&head, &pool.branch, title)?;
                options.body = Some(plan.description.clone());
                Ok(MaintenanceTarget::Gitea {
                    owner: pool.owner,
                    repo: pool.repo,
                    options,
                })
            }
        }
    }

    /// Resolve the branch project (the per-submission branch
    /// subproject the branch lives in): the base is the acting
    /// login's own home (`home:{acting login}` from the entry's
    /// instance gateway view; a configured `home_project` is
    /// accepted only when it names that same home, and a
    /// mismatch — or a config home with no acting login proven
    /// — is an error, never a fallback), plus
    /// `:branches:<package>-<upstream version>` (see
    /// `branch_subproject_name`) — one subproject per submission,
    /// holding only that one package, so a sibling branched package
    /// or a shared home-project config can never leak into the
    /// build. None only when neither a config home nor an
    /// acting login is known. The view is the one the caller
    /// already resolved for the entry, so a missing
    /// client escalates before this runs and never falls through
    /// to the default's login here.
    ///
    /// When the candidate subproject already exists holding a
    /// package other than this entry's, the name collides with
    /// another submission's subproject: fall back to the same
    /// segment with the entry-identity suffix
    /// (`branch_subproject_fallback_suffix`). The fallback segment
    /// keeps the same 64-char cap as the plain segment. A
    /// subproject holding only this package — or nothing yet — is
    /// this submission's own (a re-dispatch resumes into it). A
    /// failed occupancy read is an error: sharing a subproject with
    /// a foreign package would silently reintroduce the poisoning
    /// this naming exists to prevent, so the plan escalates instead
    /// of guessing. The occupancy check keys on the branch package
    /// — the devel package name, resolved before this runs —
    /// because a renamed package lands in the subproject under its
    /// devel name, not the Factory name.
    pub fn resolve_branch_project(
        &self,
        gateway: &dyn ObsGateway,
        entry: &QueueEntry,
        branch_package: &str,
    ) -> Result<Option<String>, GeectlError> {
        let base = match own_home_project(&self.home_project, gateway.acting_login().as_deref()) {
            Ok(Some(base)) => base,
            Ok(None) => return Ok(None),
            Err(reason) => {
                return Err(GeectlError::new(ErrorKind::InvalidInput, reason));
            }
        };
        let segment = branch_subproject_name(&entry.package, &entry.upstream_version);
        let candidate = format!("{base}:branches:{segment}");
        match self.subproject_occupancy(gateway, &candidate, branch_package)? {
            SubprojectOccupancy::Ours => Ok(Some(candidate)),
            SubprojectOccupancy::Foreign => {
                // The fallback segment keeps the same 64-char cap as
                // the plain segment: cut the base so the suffix
                // still fits.
                let suffix = branch_subproject_fallback_suffix(entry);
                let mut fallback_segment = segment.clone();
                const FALLBACK_SUFFIX_LEN: usize = 9; // "-" + 8 hex
                if fallback_segment.len() + FALLBACK_SUFFIX_LEN > 64 {
                    fallback_segment = fallback_segment
                        .chars()
                        .take(64 - FALLBACK_SUFFIX_LEN)
                        .collect();
                    fallback_segment = fallback_segment
                        .trim_end_matches(['-', '.', '_', '+'])
                        .to_string();
                }
                let fallback = format!("{base}:branches:{fallback_segment}-{suffix}");
                match self.subproject_occupancy(gateway, &fallback, branch_package)? {
                    SubprojectOccupancy::Ours => Ok(Some(fallback)),
                    SubprojectOccupancy::Foreign => Err(GeectlError::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "branch subproject {candidate} and its fallback {fallback} both already hold another package: refusing to share a subproject"
                        ),
                    )),
                }
            }
        }
    }

    /// The occupancy of a candidate branch subproject: whether
    /// the worker may branch this entry's branch package into it.
    /// `branch_subproject_packages` answers None when the project
    /// does not exist (a 404 reads as unoccupied, never an error)
    /// — a fresh subproject — and Some(packages) when it does. A
    /// read error propagates: the caller escalates.
    fn subproject_occupancy(
        &self,
        gateway: &dyn ObsGateway,
        project: &str,
        branch_package: &str,
    ) -> Result<SubprojectOccupancy, GeectlError> {
        self.subproject_occupancy_for(gateway, project, &[branch_package.to_string()])
    }

    /// The occupancy of a candidate subproject for a set of
    /// branch packages: absent, empty, or holding only a subset
    /// of the set (a resumed run; flavor packages of a member
    /// count as the member) is ours; holding any package
    /// outside the set is foreign.
    fn subproject_occupancy_for(
        &self,
        gateway: &dyn ObsGateway,
        project: &str,
        branch_packages: &[String],
    ) -> Result<SubprojectOccupancy, GeectlError> {
        let packages = gateway.branch_subproject_packages(project)?;
        Ok(match packages {
            None => SubprojectOccupancy::Ours,
            Some(packages)
                if packages.iter().all(|p| {
                    branch_packages
                        .iter()
                        .any(|member| p == member || p.starts_with(&format!("{member}:")))
                }) =>
            {
                SubprojectOccupancy::Ours
            }
            Some(_) => SubprojectOccupancy::Foreign,
        })
    }

    /// Resolve the one branch subproject holding a whole batch:
    /// `home:<login>:branches:<release segment>`, reused when
    /// absent or holding only a subset of the batch, with the
    /// deterministic hash-suffixed fallback (suffix from the
    /// batch identity) when foreign, and a refusal when both
    /// names are foreign. Occupancy keys on branch package
    /// names (the devel names), so a renamed member reuses its
    /// place. The conditioned rpmcrab stanza and the
    /// repositories are ensured once for the subproject by the
    /// member runs (the brief's batch section): the first
    /// member ensures, siblings verify present.
    pub fn resolve_batch_branch_project(
        &self,
        gateway: &dyn ObsGateway,
        batch: &crate::batch::BatchRecord,
        branch_packages: &[String],
    ) -> Result<Option<String>, GeectlError> {
        let base = match own_home_project(&self.home_project, gateway.acting_login().as_deref()) {
            Ok(Some(base)) => base,
            Ok(None) => return Ok(None),
            Err(reason) => {
                return Err(GeectlError::new(ErrorKind::InvalidInput, reason));
            }
        };
        let segment = crate::batch::release_segment(&batch.devel_project, &batch.upstream_version);
        let candidate = format!("{base}:branches:{segment}");
        match self.subproject_occupancy_for(gateway, &candidate, branch_packages)? {
            SubprojectOccupancy::Ours => Ok(Some(candidate)),
            SubprojectOccupancy::Foreign => {
                let suffix = batch
                    .id
                    .strip_prefix("batch-")
                    .unwrap_or(&batch.id)
                    .chars()
                    .take(8)
                    .collect::<String>();
                let mut fallback_segment = segment.clone();
                const FALLBACK_SUFFIX_LEN: usize = 9;
                if fallback_segment.len() + FALLBACK_SUFFIX_LEN > 64 {
                    fallback_segment = fallback_segment
                        .chars()
                        .take(64 - FALLBACK_SUFFIX_LEN)
                        .collect();
                    fallback_segment = fallback_segment
                        .trim_end_matches(['-', '.', '_', '+'])
                        .to_string();
                }
                let fallback = format!("{base}:branches:{fallback_segment}-{suffix}");
                match self.subproject_occupancy_for(gateway, &fallback, branch_packages)? {
                    SubprojectOccupancy::Ours => Ok(Some(fallback)),
                    SubprojectOccupancy::Foreign => Err(GeectlError::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "batch branch subproject {candidate} and its fallback {fallback} both already hold a package outside the batch: refusing to share a subproject"
                        ),
                    )),
                }
            }
        }
    }

    /// The batch members' build-dependency graph, member ->
    /// members it build-requires, read from the devel
    /// project's solver graph. Fail-closed completeness: a
    /// split decision may only read a graph proven complete
    /// — every member resolved to its devel name in the
    /// batch's devel project (a renamed member maps by its
    /// devel name, never the Factory name), every
    /// repository/arch cell read, every member present in
    /// every cell, and every dependency name the graph
    /// knows. Anything absent, arch-excluded, renamed away
    /// or newly introduced reads as unknown (`None`):
    /// ordering falls back to sorted and a split holds all,
    /// never splits on an unproven graph.
    pub fn batch_dependency_graph(
        &self,
        gateway: &dyn ObsGateway,
        batch: &crate::batch::BatchRecord,
    ) -> Option<BTreeMap<String, BTreeSet<String>>> {
        // Resolve each member's devel package name.
        let mut devel_names: BTreeMap<String, String> = BTreeMap::new();
        for member in &batch.members {
            let (project, package) = gateway
                .devel_project(geectl::obs::FACTORY_PROJECT, member)
                .ok()??;
            if project != batch.devel_project {
                return None;
            }
            devel_names.insert(member.clone(), package);
        }
        let repositories = gateway.list_repositories(&batch.devel_project).ok()?;
        if repositories.is_empty() {
            return None;
        }
        let mut deps: BTreeMap<String, BTreeSet<String>> = batch
            .members
            .iter()
            .map(|member| (member.clone(), BTreeSet::new()))
            .collect();
        let mut cells = 0usize;
        for repository in &repositories {
            if repository.arch.is_empty() {
                return None;
            }
            for arch in &repository.arch {
                cells += 1;
                let graph = gateway
                    .build_dependencies(&batch.devel_project, &repository.name, arch, None)
                    .ok()?;
                // Map every name the graph knows (package,
                // source, subpackages) to the batch member it
                // belongs to, by devel name.
                let mut owner: BTreeMap<String, String> = BTreeMap::new();
                for entry in &graph {
                    let member = [Some(entry.name.as_str()), entry.source.as_deref()]
                        .into_iter()
                        .flatten()
                        .find_map(|name| {
                            devel_names
                                .iter()
                                .find(|(_, devel)| devel.as_str() == name)
                                .map(|(member, _)| member.clone())
                        });
                    if let Some(member) = member {
                        owner.insert(entry.name.clone(), member.clone());
                        for sub in &entry.subpackages {
                            owner.insert(sub.clone(), member.clone());
                        }
                    }
                }
                // Every member present in this cell.
                if batch
                    .members
                    .iter()
                    .any(|m| !owner.values().any(|o| o == m))
                {
                    return None;
                }
                let known: BTreeSet<&str> = graph
                    .iter()
                    .flat_map(|entry| {
                        std::iter::once(entry.name.as_str())
                            .chain(entry.subpackages.iter().map(String::as_str))
                    })
                    .collect();
                for entry in &graph {
                    let Some(member) = owner.get(&entry.name) else {
                        continue;
                    };
                    for dep in &entry.dependencies {
                        if !known.contains(dep.as_str()) {
                            // A dependency the graph does not
                            // know (newly introduced, renamed
                            // away): the graph is incomplete.
                            return None;
                        }
                        if let Some(dep_member) = owner.get(dep)
                            && dep_member != member
                        {
                            deps.entry(member.clone())
                                .or_default()
                                .insert(dep_member.clone());
                        }
                    }
                }
            }
        }
        if cells == 0 {
            return None;
        }
        Some(deps)
    }

    /// Build the batch plan: one member plan per entry, in the
    /// given (dependency) order, sharing the batch branch
    /// subproject and batch context.
    pub fn build_batch_plan(
        &self,
        batch: &crate::batch::BatchRecord,
        entries: &[QueueEntry],
        branch_project: Option<String>,
    ) -> Result<BatchPlan, WorkerError> {
        let ordered: Vec<String> = entries.iter().map(|e| e.package.clone()).collect();
        let context = branch_project
            .as_ref()
            .map(|branch| crate::batch::BatchPlanContext::from_batch(batch, branch, &ordered));
        let mut members = Vec::new();
        for entry in entries {
            let mut plan = self.build_plan(
                entry,
                Some(&batch.devel_project),
                Some(&entry.package),
                branch_project.clone(),
            )?;
            plan.batch = context.clone();
            members.push(plan);
        }
        Ok(BatchPlan {
            batch_id: batch.id.clone(),
            devel_project: batch.devel_project.clone(),
            branch_project,
            factory_version: batch.factory_version.clone(),
            upstream_version: batch.upstream_version.clone(),
            members,
        })
    }

    /// Build the update plan for `entry`. Enforces the changelog rules:
    /// a security entry must carry its CVE ids, and the generated
    /// `.changes` entry must name each of them (see
    /// `docs/leap-and-cve.md`). The devel project is `None` for a
    /// Leap plan: a maintenance incident has no devel project and no
    /// SR.
    pub fn build_plan(
        &self,
        entry: &QueueEntry,
        devel_project: Option<&str>,
        devel_package: Option<&str>,
        branch_project: Option<String>,
    ) -> Result<UpdatePlan, WorkerError> {
        let cves: Vec<CveId> = entry
            .cves
            .iter()
            .map(|s| {
                CveId::parse(s).map_err(|e| {
                    WorkerError(format!(
                        "invalid CVE id {s:?} on entry {}: {e}",
                        entry.package
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if entry.kind == UpdateKind::Security && cves.is_empty() {
            return Err(WorkerError(format!(
                "security entry for {} names no CVE: a security fix must name its CVE \
                 (see docs/leap-and-cve.md)",
                entry.package
            )));
        }
        let changes_entry = changes_entry_for(
            &entry.package,
            &entry.factory_version,
            &entry.upstream_version,
            &cves,
            &entry.target,
        );
        // The generated entry must name every CVE it claims to fix
        // (defense in depth: the generator above names them, this
        // re-checks the text that would actually be filed).
        for cve in &cves {
            if !changelog_names_cve(&changes_entry, cve) {
                return Err(WorkerError(format!(
                    "generated .changes entry for {} does not name {cve}",
                    entry.package
                )));
            }
        }
        let description = description_for(
            &entry.package,
            &entry.factory_version,
            &entry.upstream_version,
            &entry.source,
            &cves,
            &entry.target,
        );
        let cve_regression_test = if cves.is_empty() {
            None
        } else {
            Some(format!(
                "add a %check regression test for {} that fails on the unpatched code and passes with the fix, or document why none is feasible",
                cves.iter()
                    .map(|c| c.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        };
        Ok(UpdatePlan {
            package: entry.package.clone(),
            instance: entry.instance.clone(),
            factory_version: entry.factory_version.clone(),
            upstream_version: entry.upstream_version.clone(),
            source: entry.source.clone(),
            devel_project: devel_project.map(str::to_string),
            devel_package: devel_package.map(str::to_string),
            branch_project,
            kind: entry.kind,
            target: entry.target.clone(),
            changes_entry,
            description,
            cves,
            cve_regression_test,
            dispatch_run_id: entry
                .dispatch_intent
                .as_ref()
                .map(|intent| intent.run_id.clone()),
            // The one stamped-mode derivation: spawn union
            // matching intent, primary intent only without
            // a spawn (see `QueueEntry::stamped_mode`).
            mode: entry.stamped_mode(),
            batch: None,
        })
    }
}

/// Whether a candidate branch subproject may hold this entry's
/// package: `Ours` (absent, empty, or holding only this package)
/// or `Foreign` (holding another package).
enum SubprojectOccupancy {
    Ours,
    Foreign,
}

/// The per-submission branch-subproject name for a submission:
/// `<package>-<upstream version>`, sanitized to the OBS project
/// name shape (`valid_branch_project` allows letters, digits, `_`,
/// `:`, `.`, `-`, `+`). A version already carries `.` and `-`;
/// anything else (a `~`, `/`, space, ...) becomes `-`, so two
/// distinct raw pairs can sanitize to the same segment — the
/// collision fallback in `resolve_branch_project` covers that.
/// The segment is capped at 64 chars: the full branch project
/// (`home:{login}:branches:<segment>`) must stay far under the
/// 200-char branch-project cap, and a long package or version
/// must not push it over. The version tail is truncated first;
/// the package is truncated only when it alone exceeds the cap.
pub fn branch_subproject_name(package: &str, upstream_version: &str) -> String {
    const MAX_SEGMENT: usize = 64;
    fn sanitize(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for c in raw.chars() {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '+') {
                out.push(c);
            } else {
                out.push('-');
            }
        }
        // No leading or trailing separator: a branch project must
        // start alphanumeric, and a trailing `-` reads as a cut.
        out.trim_matches(['-', '.', '_', '+']).to_string()
    }
    fn truncate(s: &str, n: usize) -> String {
        s.chars().take(n).collect()
    }
    let package = sanitize(package);
    let version = sanitize(upstream_version);
    let mut segment = if package.is_empty() {
        // A package name is never empty in practice (the queue
        // never holds one); fall back to the version alone rather
        // than producing an invalid empty segment.
        version.clone()
    } else if version.is_empty() {
        package.clone()
    } else {
        format!("{package}-{version}")
    };
    if segment.is_empty() {
        segment = "pkg".to_string();
    }
    if segment.len() > MAX_SEGMENT {
        if package.is_empty() {
            // The segment is the version alone: truncate it alone.
            // Rejoining it with the empty package would put the
            // separator back in front, undoing what sanitize did.
            segment = truncate(&version, MAX_SEGMENT);
        } else {
            // Truncate the version tail first, keeping the package
            // whole: the package is the identity, the version the
            // disambiguator.
            let keep_version = MAX_SEGMENT.saturating_sub(package.len() + 1);
            if keep_version > 0 {
                segment = format!("{}-{}", package, truncate(&version, keep_version));
            } else {
                segment = truncate(&package, MAX_SEGMENT);
            }
        }
        // Truncation can leave a trailing separator.
        segment = segment.trim_end_matches(['-', '.', '_', '+']).to_string();
    }
    segment
}

/// The collision fallback suffix for a branch subproject: the
/// first 8 hex chars of the sha256 over the entry's stable item
/// identity (package, instance, target, versions). A per-attempt
/// run id cannot serve here: collect re-resolves the plan, so a
/// suffix that changes per attempt would make the dispatch-time
/// and collect-time resolutions disagree and escalate on a
/// mismatch — the suffix must be a deterministic function of the
/// entry, and the entry identity is the item id the naming falls
/// back to.
fn branch_subproject_fallback_suffix(entry: &QueueEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(entry.package.as_bytes());
    hasher.update([0]);
    hasher.update(entry.instance.as_bytes());
    hasher.update([0]);
    hasher.update(entry.target.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(entry.factory_version.as_bytes());
    hasher.update([0]);
    hasher.update(entry.upstream_version.as_bytes());
    let digest = hasher.finalize();
    digest[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// The acting user's own home project (`home:<user>`), proven
/// against the acting login: the login is the identity, and a
/// configured `home_project` is accepted only when it names
/// that login's home. A config home naming another user, or a
/// config home with no acting login to prove it against, is
/// an identity mismatch and refuses — branching or judging
/// cleanup under an unproven home would file from, and on
/// acceptance delete, a source the acting identity never
/// proved its own. `Ok(None)` only when neither is known: the
/// plan then carries no branch project and the live filing
/// path fails closed before anything files.
pub(crate) fn own_home_project(
    config_home: &str,
    acting_login: Option<&str>,
) -> Result<Option<String>, String> {
    let config_home = config_home.trim();
    let acting_login = acting_login
        .map(str::trim)
        .filter(|login| !login.is_empty());
    match (config_home.is_empty(), acting_login) {
        (true, None) => Ok(None),
        (true, Some(login)) => Ok(Some(format!("home:{login}"))),
        (false, None) => Err(format!(
            "home_project {config_home:?} is configured but the OBS credential \
             proves no acting login to bind it to: configure GEECTL_OBS_USERNAME \
             with GEECTL_OBS_SSH_KEY (or the alias forms) so the acting identity \
             is known"
        )),
        (false, Some(login)) if config_home == format!("home:{login}") => {
            Ok(Some(config_home.to_string()))
        }
        (false, Some(login)) => Err(format!(
            "home_project {config_home:?} does not name the acting login {login:?} \
             (expected \"home:{login}\"): refusing to branch or file under \
             another user's home project"
        )),
    }
}

/// Why a cleanup-carrying payload must refuse `source_project`,
/// or `None` when cleanup may delete it on acceptance. Cleanup
/// is explicit at every builder — never the payload default
/// alone: cleanup sources are home branches
/// (`home:<user>:branches:<segment>`), so a devel project or a
/// shared top-level home project is a wrong source and refuses
/// (escalates) instead of filing with cleanup that deletes it,
/// or silently without cleanup, which would mask the wrong
/// source. Callers whose source is the per-submission branch
/// under the acting user's own home project (the direct submit
/// builders) pass `own_home`, and another user's home branch
/// refuses the same way; the maintenance builders pass `None`
/// because their branch is the server-derived instance target
/// and may be another maintainer's home branch. The direct
/// builders resolve the own home through [`own_home_project`]
/// first and refuse an unknown or foreign one before calling,
/// so a `None` own home here is only the maintenance case.
pub(crate) fn cleanup_source_refusal(
    source_project: &str,
    own_home: Option<&str>,
) -> Option<String> {
    let branch = source_project
        .strip_prefix("home:")
        .and_then(|rest| rest.split_once(":branches:"))
        .filter(|(user, segment)| !user.is_empty() && !user.contains(':') && !segment.is_empty());
    if branch.is_none() {
        return Some(format!(
            "refusing cleanup from {source_project}: cleanup deletes the source package on acceptance and applies only to a home branch (home:<user>:branches:<segment>); a foreign or shared source is a wrong source, not a no-cleanup filing"
        ));
    }
    if let Some(own_home) = own_home
        && !source_project.starts_with(&format!("{own_home}:branches:"))
    {
        return Some(format!(
            "refusing cleanup from {source_project}: cleanup deletes the source package on acceptance and the source is not a branch under the acting home project {own_home}; a foreign source is a wrong source, not a no-cleanup filing"
        ));
    }
    None
}

/// Build a geectl SR payload from an update plan (Factory only).
/// The plan must carry a devel project and the branch project must
/// be resolved (see `UpdatePlan::branch_project`); an unresolved
/// branch project is an error, not a placeholder — a payload with a
/// made-up source project would file to the wrong place. A Leap plan
/// has no devel project, so this is never called for one (see
/// `maintenance_incident_payload_from_plan`). The plan already carries
/// geectl's `CveId` (validated by `build_plan`), and the payload enforces the
/// changelog-CVE rule and the never-Factory target rule itself.
fn payload_from_plan(plan: &UpdatePlan, own_home: Option<&str>) -> Result<SrPayload, GeectlError> {
    let source_project = plan.branch_project.clone().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot build an SR payload: the branch project is unresolved \
             (no acting OBS identity is proven: configure GEECTL_OBS_USERNAME with \
             GEECTL_OBS_SSH_KEY, or their alias forms; OBS authentication is SSH-only)",
        )
    })?;
    let devel_project = plan.devel_project.clone().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot build an SR payload: the plan has no devel project \
             (a Leap plan carries a maintenance incident payload, not an SR payload)",
        )
    })?;
    // Cleanup is opted into explicitly, never inherited from
    // the payload default alone: the source is the
    // per-submission branch under the acting home project, and
    // a foreign source refuses here instead of filing a
    // request whose acceptance deletes it. Without a proven
    // acting home the source identity is unproven and the
    // payload refuses outright, never shape-only.
    let Some(own_home) = own_home else {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot build an SR payload: no acting OBS identity is proven (configure \
             GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or the alias forms), so the \
             branch source cannot be proven the acting user\'s own",
        ));
    };
    if let Some(refusal) = cleanup_source_refusal(&source_project, Some(own_home)) {
        return Err(GeectlError::new(ErrorKind::InvalidInput, refusal));
    }
    // The SR files the devel package under its own name: a renamed
    // devel package's branch and devel entry both carry the devel
    // name, not the Factory name.
    let devel_package = plan
        .devel_package
        .as_deref()
        .unwrap_or(plan.package.as_str());
    let payload = SrPayload::new(
        &source_project,
        devel_package,
        &devel_project,
        devel_package,
        &plan.description,
        &plan.changes_entry,
        &plan.cves,
    )?;
    payload.check_cleanup_scope()?;
    Ok(payload)
}

/// Build a geectl maintenance-incident payload from a Leap plan and
/// the maintained instance it was built from. The source is the
/// branch the instance names: the branch project plus the branch
/// package name from the listing (`foo.openSUSE_Leap_15.6_Update`),
/// not the plain package — that dotted name is the package that
/// lands in the branch project. The target is the maintenance
/// project; the release project is the target's update project when
/// known (see `Target::update_project`), and otherwise omitted —
/// geectl documents the server stores a filing-time-resolved value
/// when none is filed. What it resolves from for a release with no
/// `:Update` project is unverified (see `docs/leap-and-cve.md`); the
/// omit is unreachable via `run_maintenance` today (unknown versions
/// are refused first) and exists for a future release mapping.
/// Cleanup is opted in: OBS deletes the branch package (and its
/// project when it was the last package) when the incident is
/// accepted, so accepted branches never pile up.
/// The fix-branch name a git-maintained Leap update files from:
/// `{package}-{release}` (e.g. `foo-leap-16.0`). A pure function
/// of the package and target, so the filing step and the live
/// executor's apply step agree on the branch name: the target
/// names it, the executor creates it before filing.
pub(crate) fn gitea_fix_branch_name(package: &str, target: &Target) -> String {
    format!("{package}-{target}")
}

fn maintenance_incident_payload_from_plan(
    plan: &UpdatePlan,
    instance: &MaintainedInstance,
) -> Result<MaintenanceIncidentPayload, GeectlError> {
    let source_project = plan.branch_project.clone().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot build a maintenance incident payload: the branch project is unresolved \
             (no acting OBS identity is proven: configure GEECTL_OBS_USERNAME with \
             GEECTL_OBS_SSH_KEY, or their alias forms; OBS authentication is SSH-only)",
        )
    })?;
    // Cleanup is opted into explicitly below; a source that is
    // not a home branch refuses first, so acceptance never
    // deletes a devel or shared source. The maintenance branch
    // is the server-derived instance target and may be another
    // maintainer's home branch, so no own-home check applies
    // here, unlike the direct submit source.
    if let Some(refusal) = cleanup_source_refusal(&source_project, None) {
        return Err(GeectlError::new(ErrorKind::InvalidInput, refusal));
    }
    let mut payload = MaintenanceIncidentPayload::new(
        &source_project,
        &[instance.target_package.as_str()],
        MAINTENANCE_PROJECT,
        &plan.description,
    )?
    .with_cleanup()?;
    if let Some(release_project) = plan.target.update_project() {
        payload = payload.with_release_project(&release_project)?;
    }
    Ok(payload)
}

/// The first field where a completion's pending filing differs
/// from the filing the daemon rebuilt from the plan, or `None`
/// when they agree field for field.
/// `retry_after` is compared too: a worker-set retry has no
/// business in a completion filing.
fn pending_filing_mismatch(
    expected: &PendingFiling,
    actual: &PendingFiling,
) -> Option<&'static str> {
    if expected.kind != actual.kind {
        return Some("kind");
    }
    if expected.source_project != actual.source_project {
        return Some("source_project");
    }
    if expected.source_packages != actual.source_packages {
        return Some("source_packages");
    }
    if expected.target_project != actual.target_project {
        return Some("target_project");
    }
    if expected.target_releaseproject != actual.target_releaseproject {
        return Some("target_releaseproject");
    }
    if expected.description != actual.description {
        return Some("description");
    }
    // The `.changes` entry is not compared: the plan carries the
    // generated template entry while the agent carries the real
    // entry it generated from upstream (`geectl changelog
    // generate`, TODO filled in) — the two are expected to
    // differ, and the validator already judged the branch
    // entry, so a body difference here proves nothing about
    // the filing. Every other field compares, the
    // checked-revision pins included: the completion's pin is
    // the identity the agent checked at the freeze, the
    // daemon's is captured at collect, and the gate tree key
    // drops `_link` and `_service:*` — a link retarget, a
    // service rerun, or a fork head move inside that window
    // leaves the tree equal while the captured pin names a
    // tree nobody checked. A completion carrying no pin binds
    // nothing and mismatches the same way.
    if expected.cves != actual.cves {
        return Some("cves");
    }
    if expected.gitea_owner != actual.gitea_owner {
        return Some("gitea_owner");
    }
    if expected.gitea_repo != actual.gitea_repo {
        return Some("gitea_repo");
    }
    if expected.gitea_head != actual.gitea_head {
        return Some("gitea_head");
    }
    if expected.gitea_base != actual.gitea_base {
        return Some("gitea_base");
    }
    if expected.gitea_title != actual.gitea_title {
        return Some("gitea_title");
    }
    if expected.retry_after != actual.retry_after {
        return Some("retry_after");
    }
    if expected.validator_refusal_rule != actual.validator_refusal_rule {
        return Some("validator_refusal_rule");
    }
    if expected.validator_refusal_count != actual.validator_refusal_count {
        return Some("validator_refusal_count");
    }
    if expected.tree != actual.tree {
        return Some("tree");
    }
    // Pin case proves nothing: every later leg compares
    // digests case-insensitively, so the collect compare does
    // too — an agent carrying an uppercase pin agrees with
    // the daemon capture instead of escalating on spelling.
    // The package keys still compare exactly.
    let pins_agree = expected.identity.source_revs.len() == actual.identity.source_revs.len()
        && expected.identity.source_revs.iter().all(|(package, pin)| {
            actual
                .identity
                .source_revs
                .get(package)
                .is_some_and(|actual_pin| pin.eq_ignore_ascii_case(actual_pin))
        });
    if !pins_agree {
        return Some("source_revs");
    }
    let head_agrees = match (
        &expected.identity.gitea_head_sha,
        &actual.identity.gitea_head_sha,
    ) {
        (Some(expected_sha), Some(actual_sha)) => expected_sha.eq_ignore_ascii_case(actual_sha),
        (None, None) => true,
        _ => false,
    };
    if !head_agrees {
        return Some("gitea_head_sha");
    }
    None
}

/// The checked revision a completed plan's gate stamped: the
/// expanded source md5 for the OBS arms, the fork head commit
/// for the Gitea arm. Captured from the same listing that
/// stamped the gate tree, carried on the pending filing, and
/// pinned by the submitter so the filing files the checked
/// tree or refuses — never whatever is current at POST time.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CheckedPin {
    Obs(String),
    Gitea(String),
}

impl CheckedPin {
    /// The expanded srcmd5, when this is an OBS pin. A filing
    /// builder for one arm never receives the other arm's pin
    /// and silently files unpinned: the caller escalates.
    fn obs(&self) -> Option<&str> {
        match self {
            CheckedPin::Obs(srcmd5) => Some(srcmd5),
            CheckedPin::Gitea(_) => None,
        }
    }

    /// The checked head commit, when this is a Gitea pin.
    fn gitea(&self) -> Option<&str> {
        match self {
            CheckedPin::Gitea(sha) => Some(sha),
            CheckedPin::Obs(_) => None,
        }
    }
}

/// Build the pending submit filing for a completed Factory plan:
/// the plain parts the submitter rebuilds the SR payload from,
/// bound to the gate stamp's tree.
fn filing_for_submit(
    plan: &UpdatePlan,
    branch_project: &str,
    devel_project: &str,
    tree: String,
    pin: &str,
) -> PendingFiling {
    let source_package = plan
        .devel_package
        .clone()
        .unwrap_or_else(|| plan.package.clone());
    let source_revs = [(source_package.clone(), pin.to_string())]
        .into_iter()
        .collect();
    PendingFiling {
        kind: "submit".to_string(),
        source_project: branch_project.to_string(),
        source_packages: vec![source_package],
        target_project: devel_project.to_string(),
        target_releaseproject: None,
        description: plan.description.clone(),
        changes_entry: plan.changes_entry.clone(),
        cves: plan.cves.iter().map(|c| c.as_str().to_string()).collect(),
        tree,
        identity: crate::queue::StampIdentity {
            source_revs,
            gitea_head_sha: None,
        },
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

/// Build the pending OBS maintenance filing for a completed Leap
/// plan: the plain parts the submitter rebuilds the incident
/// payload from, bound to the gate stamp's tree.
fn filing_for_maintenance_obs(
    plan: &UpdatePlan,
    instance: &MaintainedInstance,
    tree: String,
    pin: &str,
) -> PendingFiling {
    let source_revs = [(instance.target_package.clone(), pin.to_string())]
        .into_iter()
        .collect();
    PendingFiling {
        kind: "maintenance-obs".to_string(),
        source_project: plan
            .branch_project
            .clone()
            .unwrap_or_else(|| instance.target_project.clone()),
        source_packages: vec![instance.target_package.clone()],
        target_project: MAINTENANCE_PROJECT.to_string(),
        target_releaseproject: plan.target.update_project(),
        description: plan.description.clone(),
        changes_entry: String::new(),
        cves: Vec::new(),
        tree,
        identity: crate::queue::StampIdentity {
            source_revs,
            gitea_head_sha: None,
        },
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

/// Build the pending Gitea maintenance filing for a completed Leap
/// plan: the pool target the submitter recreates the pull request
/// in, bound to the gate stamp's tree. The source project is
/// the plan's candidate build project, where the executor
/// landed the scmsync package: the submitter reads the
/// candidate build matrix from it.
fn filing_for_maintenance_gitea(
    plan: &UpdatePlan,
    owner: &str,
    repo: &str,
    options: &PrCreateOptions,
    tree: String,
    pin: &str,
) -> PendingFiling {
    let gitea_head_sha = Some(pin.to_string());
    PendingFiling {
        kind: "maintenance-gitea".to_string(),
        source_project: plan.branch_project.clone().unwrap_or_default(),
        source_packages: vec![plan.package.clone()],
        target_project: owner.to_string(),
        target_releaseproject: None,
        description: plan.description.clone(),
        changes_entry: String::new(),
        cves: Vec::new(),
        tree,
        identity: crate::queue::StampIdentity {
            source_revs: Default::default(),
            gitea_head_sha,
        },
        gitea_owner: Some(owner.to_string()),
        gitea_repo: Some(repo.to_string()),
        gitea_head: Some(options.head.clone()),
        gitea_base: Some(options.base.clone()),
        gitea_title: Some(options.title.clone()),
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

/// Whether a plain file name is byte-judged by geectl's
/// `ByteContentValidator`: patches, zips, signatures, and
/// keyrings. The suffix set mirrors the validator's
/// byte-content set (its exported `is_byte_judged_file`
/// additionally names `baselibs.conf` and `_service`, which
/// freshcrab judges through the source-policy text view, not
/// the byte view); drift fails closed — a byte-judged file
/// this set misses reports skipped in the validator and the
/// source leg reads Unknown, never Pass. Signed payloads
/// ride beside this set through the validator's own
/// `signed_payload_names` derivation, never a local copy.
pub(crate) fn byte_judged_name(name: &str) -> bool {
    [
        ".patch", ".diff", ".dif", ".zip", ".sig", ".sign", ".asc", ".minisig", ".keyring",
    ]
    .iter()
    .any(|suffix| crate::validate::has_suffix_ignore_case(name, suffix))
}

/// The arm a byte-evidence read runs on.
enum ByteEvidenceArm<'a> {
    Obs { project: &'a str, package: &'a str },
    Gitea { owner: &'a str, repo: &'a str },
}

/// Read every byte-judged listing entry's raw bytes for the
/// source leg, plus every signed payload a detached
/// signature in the listing signs (the validator's
/// `signed_payload_names` over the plain names), verified
/// against the listing hash (OBS md5, Gitea blob SHA) so
/// the judged bytes are the stamped tree's: signature
/// verification judges the signed bytes, and a payload the
/// view does not carry would report skipped and read the
/// leg Unknown. Keyed by plain name (service-generated
/// entries under their plain names, as the validator view
/// names them). Duplicate entries under one plain name
/// carrying differing bytes are no evidence either: which
/// copy the byte rules would judge is ambiguous, never the
/// first copy silently. Any failed, oversized, hashless, or
/// mismatched read returns `Ok(None)`: the byte rules
/// report skipped and the leg reads Unknown, never a
/// partial Pass. An authentication rejection is not missing
/// evidence: it propagates as `Err`, as the other gate
/// reads do, so a rejected credential aborts instead of
/// recording an unknown leg. The aggregate evidence is
/// bounded (100 MiB total — the retained-bytes budget
/// geectl's own remote validator views apply, so a signed
/// payload past it is unjudged here exactly as at filing —
/// 1024 entries); the OBS read cap is the remaining
/// aggregate budget, so no file is downloaded past what the
/// evidence could still hold.
/// The file-count bound one evidence read may spend
/// requests on: byte evidence and target keyrings alike
/// pre-count their wanted entries (generated duplicates
/// included) and refuse past it before any read, so many
/// empty or tiny files cannot spend unbounded sequential
/// requests under a byte budget they never approach.
const MAX_BYTE_EVIDENCE_FILES: usize = 1024;

fn read_byte_evidence(
    gateway: &dyn ObsGateway,
    listing: &BTreeMap<String, String>,
    arm: ByteEvidenceArm<'_>,
) -> Result<Option<BTreeMap<String, Vec<u8>>>, GeectlError> {
    const MAX_BYTE_FILE_BYTES: usize = 100 * 1024 * 1024;
    const MAX_BYTE_EVIDENCE_BYTES: usize = 100 * 1024 * 1024;
    // The signed payloads among the plain names, derived by
    // the validator itself so the payload read is the payload
    // verification judges.
    let payloads = opensuse_source_validator::validators::signed_payload_names(
        listing
            .keys()
            .filter(|name| {
                !matches!(
                    crate::validate::listing_metadata(name),
                    Some(
                        crate::validate::ListingMetadata::Link
                            | crate::validate::ListingMetadata::Aggregate
                    )
                )
            })
            .map(|name| crate::validate::generated_plain_name(name).unwrap_or(name.as_str())),
    );
    let wanted = |plain: &str| byte_judged_name(plain) || payloads.contains(plain);
    // Pre-count every wanted entry, duplicates included: the
    // read count is bounded before any read, not by the
    // distinct plain names held afterwards.
    let byte_entries = listing
        .keys()
        .filter(|name| {
            !matches!(
                crate::validate::listing_metadata(name),
                Some(
                    crate::validate::ListingMetadata::Link
                        | crate::validate::ListingMetadata::Aggregate
                )
            ) && wanted(crate::validate::generated_plain_name(name).unwrap_or(name.as_str()))
        })
        .count();
    if byte_entries > MAX_BYTE_EVIDENCE_FILES {
        return Ok(None);
    }
    let mut bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total = 0usize;
    for (name, listed) in listing {
        if matches!(
            crate::validate::listing_metadata(name),
            Some(
                crate::validate::ListingMetadata::Link
                    | crate::validate::ListingMetadata::Aggregate
            )
        ) {
            continue;
        }
        let plain = crate::validate::generated_plain_name(name).unwrap_or(name.as_str());
        if !wanted(plain) {
            continue;
        }
        if listed == "-" {
            return Ok(None);
        }
        // The remaining aggregate budget bounds this read:
        // nothing left is no evidence without a read, and
        // neither arm's cap exceeds what could still be
        // held — the Gitea blob read is capped at the same
        // remaining budget at read time, never fetched
        // whole past it and discarded.
        let remaining = MAX_BYTE_EVIDENCE_BYTES.saturating_sub(total);
        if remaining == 0 {
            return Ok(None);
        }
        let read = match &arm {
            ByteEvidenceArm::Obs { project, package } => gateway.source_file_bytes(
                project,
                package,
                name,
                MAX_BYTE_FILE_BYTES.min(remaining),
            ),
            ByteEvidenceArm::Gitea { owner, repo } => {
                gateway.gitea_blob_bytes(owner, repo, listed, MAX_BYTE_FILE_BYTES.min(remaining))
            }
        };
        let content = match read {
            Ok(content) => content,
            Err(error) if error.kind() == ErrorKind::AuthFailed => return Err(error),
            Err(_) => return Ok(None),
        };
        if content.len() > MAX_BYTE_FILE_BYTES {
            return Ok(None);
        }
        let hash = match &arm {
            ByteEvidenceArm::Obs { .. } => format!("{:x}", md5::compute(&content)),
            ByteEvidenceArm::Gitea { .. } => gitea_blob_sha_bytes(&content),
        };
        if hash != *listed {
            return Ok(None);
        }
        // Every read counts toward the aggregate, duplicates
        // of a held plain name included: they are read and
        // hash-verified before being discarded, so exempting
        // them would let duplicate entries read unbounded
        // bytes under a bounded total.
        let Some(new_total) = total.checked_add(content.len()) else {
            return Ok(None);
        };
        total = new_total;
        if total > MAX_BYTE_EVIDENCE_BYTES
            || (!bytes.contains_key(plain) && bytes.len() >= MAX_BYTE_EVIDENCE_FILES)
        {
            return Ok(None);
        }
        match bytes.entry(plain.to_string()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(content);
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                if entry.get() != &content {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(bytes))
}

/// A changelog comparison's outcome: the check outcome,
/// the local and target snapshots it judged, and the
/// target listing read it made (`None` when an early
/// return left the target unread, or no target was named)
/// for the signing guard to share.
type ChangelogOutcome = (
    CheckOutcome,
    Option<PackageSnapshot>,
    Option<PackageSnapshot>,
    Option<TargetListingRead>,
);

/// One pinned target listing read, shared by the
/// changelog comparison and the signing delta guard so
/// both judge the same target snapshot and the listing is
/// fetched once: present with its name-to-hash entries, or
/// proven missing (a first submission). An unreadable
/// listing is neither: the changelog path propagates that
/// error before a shared read exists, and a signing read
/// that fetches its own listing maps it to unknown (auth
/// rejection aside, which propagates).
#[derive(Debug, PartialEq, Eq)]
enum TargetListingRead {
    Present(BTreeMap<String, String>),
    Missing,
}

/// The arm a target signing-state read runs on.
enum SigningArm<'a> {
    Obs {
        project: &'a str,
        package: &'a str,
    },
    Gitea {
        owner: &'a str,
        repo: &'a str,
        branch: &'a str,
    },
}

/// Read the filing target's signing state for the signing
/// delta guard: the target listing's keyring and signature
/// names (plain-resolved, link/aggregate metadata excluded,
/// as the candidate side reads its listing) and the keyring
/// bytes, verified against the listing hash so the compared
/// material is the listed material. A missing target is a
/// proven-empty state (a first submission: signing added
/// against it is accepted). A linked OBS target is unread:
/// its plain listing carries `_link` plus local overrides
/// only, and the expanded tree's keyring and signature
/// names are absent from it, so the plain names are a
/// partial state a dropped or swapped signing hides behind.
/// The Gitea arm's tree names every committed file, `_link`
/// included, so its state is complete as listed. Any other
/// failed, hashless, or mismatched read is `Ok(None)`: the
/// delta comparison did not run and the source leg reads
/// Unknown, never a proven Pass over an unread previous
/// state. An authentication rejection propagates as `Err`,
/// as the other gate reads do. Keyring bytes are bounded by
/// the same 100 MiB retained budget as the byte evidence;
/// a keyring past it
/// is no evidence, never truncated material compared as
/// whole. Duplicate keyring entries under one plain name
/// carrying differing bytes are likewise no evidence. The
/// keyring entry count is pre-counted against
/// `MAX_BYTE_EVIDENCE_FILES` before any byte read: the
/// byte budget alone would let many empty keyrings spend
/// a sequential request each.
fn read_target_signing_state(
    gateway: &dyn ObsGateway,
    arm: SigningArm<'_>,
) -> Result<Option<SigningState>, GeectlError> {
    let read = match &arm {
        SigningArm::Obs { project, package } => match gateway.source_files(project, package) {
            Ok(listing) => TargetListingRead::Present(listing),
            Err(e) if e.kind() == ErrorKind::NotFound => TargetListingRead::Missing,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(_) => return Ok(None),
        },
        SigningArm::Gitea {
            owner,
            repo,
            branch,
        } => match gateway.gitea_branch_tree(owner, repo, branch) {
            Ok(tree) => TargetListingRead::Present(tree.files),
            Err(e) if e.kind() == ErrorKind::NotFound => TargetListingRead::Missing,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(_) => return Ok(None),
        },
    };
    signing_state_from_target_listing(gateway, arm, read)
}

/// The signing state over one already-read target listing
/// (see `read_target_signing_state` for the outcome
/// contract): a missing target is proven-empty, a present
/// listing's keyring bytes are read and hash-verified
/// against the pinned entries. The gate path passes the
/// listing its changelog comparison already read, so the
/// two comparisons judge one target snapshot and no
/// second listing request can land on a newer revision.
fn signing_state_from_target_listing(
    gateway: &dyn ObsGateway,
    arm: SigningArm<'_>,
    read: TargetListingRead,
) -> Result<Option<SigningState>, GeectlError> {
    const MAX_KEYRING_BYTES: usize = 100 * 1024 * 1024;
    let listing = match read {
        TargetListingRead::Present(listing) => listing,
        TargetListingRead::Missing => return Ok(Some(SigningState::empty())),
    };
    if matches!(&arm, SigningArm::Obs { .. })
        && listing.keys().any(|name| {
            crate::validate::listing_metadata(name) == Some(crate::validate::ListingMetadata::Link)
        })
    {
        return Ok(None);
    }
    // Pre-count the wanted keyring entries, generated
    // duplicates included: past the file bound the state
    // is unknown before a single byte read, however tiny
    // the keyrings are.
    let keyring_entries = listing
        .keys()
        .filter(|name| {
            !matches!(
                crate::validate::listing_metadata(name),
                Some(
                    crate::validate::ListingMetadata::Link
                        | crate::validate::ListingMetadata::Aggregate
                )
            ) && crate::validate::has_suffix_ignore_case(
                crate::validate::generated_plain_name(name).unwrap_or(name.as_str()),
                ".keyring",
            )
        })
        .count();
    if keyring_entries > MAX_BYTE_EVIDENCE_FILES {
        return Ok(None);
    }
    let mut keyring_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total = 0usize;
    for (name, listed) in &listing {
        if matches!(
            crate::validate::listing_metadata(name),
            Some(
                crate::validate::ListingMetadata::Link
                    | crate::validate::ListingMetadata::Aggregate
            )
        ) {
            continue;
        }
        let plain = crate::validate::generated_plain_name(name).unwrap_or(name.as_str());
        if !crate::validate::has_suffix_ignore_case(plain, ".keyring") {
            continue;
        }
        if listed == "-" {
            return Ok(None);
        }
        let remaining = MAX_KEYRING_BYTES.saturating_sub(total);
        if remaining == 0 {
            return Ok(None);
        }
        let read = match &arm {
            SigningArm::Obs { project, package } => {
                gateway.source_file_bytes(project, package, name, remaining)
            }
            SigningArm::Gitea { owner, repo, .. } => {
                gateway.gitea_blob_bytes(owner, repo, listed, remaining)
            }
        };
        let content = match read {
            Ok(content) => content,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(_) => return Ok(None),
        };
        let hash = match &arm {
            SigningArm::Obs { .. } => format!("{:x}", md5::compute(&content)),
            SigningArm::Gitea { .. } => gitea_blob_sha_bytes(&content),
        };
        if hash != *listed {
            return Ok(None);
        }
        let Some(new_total) = total.checked_add(content.len()) else {
            return Ok(None);
        };
        total = new_total;
        if total > MAX_KEYRING_BYTES {
            return Ok(None);
        }
        match keyring_bytes.entry(plain.to_string()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(content);
            }
            std::collections::btree_map::Entry::Occupied(entry) => {
                if entry.get() != &content {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(SigningState::from_names(
        listing
            .keys()
            .filter(|name| {
                !matches!(
                    crate::validate::listing_metadata(name),
                    Some(
                        crate::validate::ListingMetadata::Link
                            | crate::validate::ListingMetadata::Aggregate
                    )
                )
            })
            .map(|name| crate::validate::generated_plain_name(name).unwrap_or(name.as_str())),
        |name| keyring_bytes.get(name).cloned(),
    )))
}

/// The git blob SHA of raw file bytes.
fn gitea_blob_sha_bytes(content: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(format!("blob {}\0", content.len()).as_bytes());
    hasher.update(content);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The OBS source md5 of file content: the listing's per-file hash.
pub(crate) fn obs_content_md5(content: &str) -> String {
    format!("{:x}", md5::compute(content.as_bytes()))
}

/// The git blob SHA of file content: the Gitea listing's per-file hash.
pub(crate) fn gitea_blob_sha(content: &str) -> String {
    gitea_blob_sha_bytes(content.as_bytes())
}

/// Whether a listing file is text the daemon grader stages:
/// patches and the other plain-text package files whose
/// contents the audit judges. Binary/source archives are not
/// staged — the listing manifest carries their name and hash,
/// and a claim depending on unstaged contents is a grader
/// Low, never a silent pass.
fn grader_text_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let extension = lower.rsplit('.').next().unwrap_or("");
    matches!(
        extension,
        "patch"
            | "diff"
            | "txt"
            | "md"
            | "sh"
            | "py"
            | "pl"
            | "service"
            | "timer"
            | "socket"
            | "yaml"
            | "yml"
            | "toml"
            | "json"
            | "xml"
            | "desktop"
            | "rules"
            | "conf"
            | "cfg"
            | "ini"
            | "sysusers"
            | "tmpfiles"
            | "preset"
            | "rpmlintrc"
            | "c"
            | "h"
            | "rs"
    ) || !lower.contains('.')
}

/// The plain spec/changes names in a branch listing: every
/// text file the daemon snapshot must carry for the gate view
/// to be complete, plus the `_service` definition and
/// `baselibs.conf` plain and generated, whose bytes the
/// source-policy judge reads. Other service-generated
/// entries stay out — a generated spec/changes has no
/// committed bytes to read, and the gate reads Unknown
/// over it rather than judging a namesake.
fn listing_text_files(listing: &BTreeMap<String, String>) -> Vec<String> {
    listing
        .keys()
        .filter(|name| {
            name.as_str() == "_service"
                || name.as_str() == "baselibs.conf"
                || crate::validate::generated_plain_name(name) == Some("baselibs.conf")
                || (!name.starts_with("_service:") && is_text_file(name))
        })
        .cloned()
        .collect()
}

/// Whether the read files carry the stem `.changes`, in any
/// case spelling of the suffix the listing predicate reads
/// (`foo.CHANGES` is the stem changelog the snapshot read).
fn has_stem_changes(files: &BTreeMap<String, String>, stem: &str) -> bool {
    files.keys().any(|name| {
        is_changes_file(name) && name[..name.len() - ".changes".len()].eq_ignore_ascii_case(stem)
    })
}

/// The names one snapshot read fetches: the stem spec/changes
/// pair plus `names`, deduplicated. The stem pair always reads
/// even when the listing does not carry it (the read then
/// proves absence, and the hash verification decides).
fn snapshot_read_names(stem: &str, names: &[String]) -> Vec<String> {
    let mut read: Vec<String> = vec![format!("{stem}.spec"), format!("{stem}.changes")];
    for name in names {
        if !read.contains(name) {
            read.push(name.clone());
        }
    }
    read
}

/// The first snapshot file whose bytes do not match the tree listing
/// under `hash`, or whose expected name the listing carries but the
/// snapshot lacks: either means the branch moved between the tree
/// read (which the stamp binds) and the changelog read (which the
/// validation judges). A listing entry of `-` carries no hash to
/// compare against, so for a validated file it cannot prove the
/// bytes match and reads as a mismatch; for any other snapshot file
/// it is skipped. None when every validated byte matches the
/// stamped hashes.
fn snapshot_mismatch(
    snapshot: &PackageSnapshot,
    expected: &[String],
    listing: &BTreeMap<String, String>,
    hash: fn(&str) -> String,
) -> Option<String> {
    for (name, content) in &snapshot.files {
        match listing.get(name) {
            None => return Some(name.clone()),
            Some(listed) if listed == "-" && expected.iter().any(|e| e == name) => {
                return Some(name.clone());
            }
            Some(listed) if listed != "-" && hash(content) != *listed => {
                return Some(name.clone());
            }
            _ => {}
        }
    }
    for name in expected {
        if listing.contains_key(name) && !snapshot.files.contains_key(name) {
            return Some(name.clone());
        }
    }
    None
}

/// Why the target snapshot cannot stage beside the base
/// listing, or `None` when every staged base byte verifies:
/// a snapshot file beside an absent base or beside no listing
/// entry is phantom, bytes that do not hash to the listing
/// entry (or an entry carrying no hash) are unverified, an
/// empty snapshot is no snapshot at all, and a branch file
/// the listing carries but the snapshot lacks is missing —
/// the snapshot read names every branch snapshot file, so
/// its absence beside a listing entry means the base moved
/// between the reads. No snapshot beside an absent base is
/// the new package; no snapshot beside a listing carrying
/// none of the branch snapshot's files is a base with
/// nothing to compare.
fn target_snapshot_mismatch(
    target: Option<&PackageSnapshot>,
    local: Option<&PackageSnapshot>,
    base: Option<&BTreeMap<String, String>>,
    hash: fn(&str) -> String,
) -> Option<String> {
    if let Some(snapshot) = target {
        if snapshot.files.is_empty() {
            return Some(
                "daemon grader cannot verify the target snapshot against the target listing: the snapshot is empty"
                    .to_string(),
            );
        }
        for (name, content) in &snapshot.files {
            match base.and_then(|base| base.get(name)) {
                Some(listed) if listed != "-" && hash(content) == *listed => {}
                Some(_) => {
                    return Some(format!(
                        "daemon grader cannot verify target snapshot file {name:?} against the target listing"
                    ));
                }
                None if base.is_some() => {
                    return Some(format!(
                        "daemon grader cannot verify target snapshot file {name:?} against the target listing: the listing carries no such file"
                    ));
                }
                None => {
                    return Some(format!(
                        "daemon grader cannot verify target snapshot file {name:?} against the target listing: the target listing is absent"
                    ));
                }
            }
        }
    }
    if let (Some(base), Some(local)) = (base, local) {
        for name in local.files.keys() {
            if base.contains_key(name)
                && !target.is_some_and(|snapshot| snapshot.files.contains_key(name))
            {
                return Some(format!(
                    "daemon grader cannot verify target snapshot file {name:?} against the target listing: the listing carries it but the snapshot lacks it"
                ));
            }
        }
    }
    None
}

/// The sha of the audited plan: the review sub-record binds
/// an attested (deferred-grading) review by this sha — the
/// plan the worker claim reviewed — to the tree's prefix. A
/// daemon-proven review binds by the grader evidence digest
/// instead (see `Queue::stamp_gate_run_for`).
fn audit_sha_for_plan(plan: &UpdatePlan) -> String {
    let mut hasher = Sha256::new();
    for part in [
        plan.package.as_str(),
        plan.upstream_version.as_str(),
        plan.factory_version.as_str(),
        plan.description.as_str(),
        plan.changes_entry.as_str(),
    ] {
        hasher.update(part.as_bytes());
        hasher.update(b"\n");
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The gate verdict as a reason line: GREEN, or the failed /
/// unproven check names for a RED / not-proven run.
fn gate_verdict_reason(verdict: &GateVerdict) -> String {
    match verdict {
        GateVerdict::Green => "GREEN".to_string(),
        GateVerdict::Red { failed } => format!(
            "RED: {}",
            failed
                .iter()
                .map(|check| check.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        GateVerdict::NotProven { unproven } => format!(
            "not proven: {}",
            unproven
                .iter()
                .map(|check| check.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Build the one `.changes` entry for a submission. The entry is dated
/// now (UTC) and authored with the packager identity. A security entry
/// names each CVE it fixes; a routine Factory entry is a version bump
/// that also states the version move (the replaced version): geectl's
/// `entry-needs-detail` fails a bare `Update to <version>` line with no
/// substantive line, and the move is the detail the plan can state
/// faithfully - no upstream summary exists in plan data to state.
/// A Leap entry is a backport, not a version bump: it says so
/// (Release bump, no version change) and never claims a version bump.
fn changes_entry_for(
    package: &str,
    factory_version: &str,
    upstream_version: &str,
    cves: &[CveId],
    target: &Target,
) -> String {
    let date = format_changes_date(now_unix());
    let body = if cves.is_empty() {
        match target {
            Target::Factory => format!(
                "- Update to version {upstream_version}.\n- Update {package} from {factory_version} to {upstream_version}."
            ),
            Target::Leap { .. } => {
                "- Backport the upstream fix (Release bump, no version change).".to_string()
            }
        }
    } else {
        let list = cves
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        match target {
            Target::Factory => format!(
                "- Update to version {upstream_version} (fixes {list}).\n- Update {package} from {factory_version} to {upstream_version}."
            ),
            Target::Leap { .. } => {
                format!("- Backport the fix for {list} (Release bump, no version change).")
            }
        }
    };
    format!(
        "-------------------------------------------------------------------\n{date} - {CHANGELOG_AUTHOR}\n\n{body}\n"
    )
}

/// Build the SR description text: what the submission does, in a few
/// lines, current status only.
fn description_for(
    package: &str,
    factory_version: &str,
    upstream_version: &str,
    source: &str,
    cves: &[CveId],
    target: &Target,
) -> String {
    // The shipped version belongs to the entry's target, not always
    // to Factory — and a Leap update is a backport, not a version
    // bump, so its description must not claim one.
    let mut text = match target {
        Target::Factory => format!(
            "Update {package} to {upstream_version}\n\nUpstream {upstream_version} is available (confirmed by {source}); Factory ships {factory_version}. Bumps Version and the tarball, one .changes entry."
        ),
        Target::Leap { version } => format!(
            "Backport the fix for {package} to Leap {version} (Release bump, no version change)\n\nUpstream {upstream_version} is available (confirmed by {source}); Leap {version} ships {factory_version}."
        ),
    };
    if !cves.is_empty() {
        let list = cves
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!("\n\nSecurity fix for {list}."));
    }
    text
}

/// Format an epoch-seconds timestamp as an OBS `.changes` date:
/// "Fri Nov 20 07:00:00 UTC 2026" (UTC, English abbreviations, the day
/// not zero-padded). Pure function (no I/O) so tests can pin it.
fn format_changes_date(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let (year, month, day) = crate::observer::civil_from_days(days);
    let weekday =
        ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][((days + 4).rem_euclid(7)) as usize];
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    format!("{weekday} {month_name} {day} {hh:02}:{mm:02}:{ss:02} UTC {year}")
}

#[cfg(test)]
pub(crate) use tests::factory_gateway;

/// The merged-repo installcheck leg for one submission:
/// the candidate-only leaf first — candidate binaries plus
/// the target snapshot identity, no target repodata — and
/// when the snapshot-index cache holds every judged cell's
/// identity the leg judges against the cached index with
/// no target re-read. On a cache miss the merged leaf reads
/// the target whole and the judge caches its index for the
/// next submission. No judged cell, an unbound snapshot, or
/// a failed read reads Unknown and the run stays
/// NOT-PROVEN — never a defaulted Pass. An auth failure
/// propagates, like the build read.
fn installcheck_leg(
    gateway: &dyn ObsGateway,
    candidate_project: &str,
    build_package: &str,
    target_project: &str,
    package: &str,
) -> Result<CheckOutcome, GeectlError> {
    let bound = |cells: &[crate::installcheck::RepoCell]| {
        cells.is_empty()
            || crate::installcheck::snapshot_bound(cells, target_project, build_package)
    };
    let unbound = || CheckOutcome::Unknown {
        reason: format!(
            "merged-repo snapshot for {package} does not name {target_project} with a judged candidate cell for source {build_package}"
        ),
    };
    let candidate =
        match gateway.candidate_repo_cells(candidate_project, build_package, target_project) {
            Ok(cells) => cells,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(e) => {
                return Ok(CheckOutcome::Unknown {
                    reason: format!("daemon candidate-repo read failed for {package}: {e}"),
                });
            }
        };
    if !bound(&candidate) {
        return Ok(unbound());
    }
    if candidate.is_empty() {
        return Ok(crate::installcheck::installcheck_outcome(Some(&candidate)));
    }
    if let Some(outcome) = crate::installcheck::installcheck_outcome_if_cached(&candidate) {
        return Ok(outcome);
    }
    match gateway.merged_repo_cells(candidate_project, build_package, target_project) {
        Ok(cells) if !bound(&cells) => Ok(unbound()),
        Ok(cells) => Ok(crate::installcheck::installcheck_outcome(Some(&cells))),
        Err(e) if e.kind() == ErrorKind::AuthFailed => Err(e),
        Err(e) => Ok(CheckOutcome::Unknown {
            reason: format!("daemon merged-repo read failed for {package}: {e}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::{STAGE_SPAWN_TO_COLLECT, STAGE_WORKER_RUN};
    use crate::obs_gateway::FakeObsGateway;
    use crate::queue::DedupChecks;
    use crate::test_support::{
        build_matrix, factory_plan_with_instance, gateway_for_foo, gateway_for_leap_16_foo,
        gateway_for_leap_foo, leap_15_5_instance, leap_15_6_instance,
    };
    use geectl::obs::SourceUpdate;

    fn entry(package: &str) -> QueueEntry {
        QueueEntry::new(
            package,
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        )
    }

    #[test]
    fn installcheck_leg_skips_merged_read_on_snapshot_cache_hit() {
        // On a snapshot-index cache hit the leg judges the
        // candidate-only cells and never calls the merged
        // leaf, so target repodata is not re-read per
        // submission; on a miss it falls back to the merged
        // read exactly once.
        use crate::installcheck::{
            BinaryPackage, PackageFile, RepoCell, SnapshotChecksum, SnapshotIdentity,
            SnapshotSource,
        };
        let binary = |evr: &str| BinaryPackage {
            name: "foo".to_string(),
            arch: "x86_64".to_string(),
            evr: evr.to_string(),
            provides: vec![],
            requires: vec![],
            conflicts: vec![],
            obsoletes: vec![],
            files: vec![PackageFile {
                path: "/usr/bin/foo".to_string(),
                is_dir: false,
                ghost: false,
                digest: Some(format!("digest-{evr}")),
                link_target: None,
                mode: Some("0100755".to_string()),
                owner: Some("root:root".to_string()),
            }],
        };
        let identity = |tag: &str| SnapshotIdentity {
            project: "openSUSE:Factory".to_string(),
            repository: "standard".to_string(),
            arch: "x86_64".to_string(),
            sources: vec![SnapshotSource {
                url: format!("https://example.invalid/worker-leg-{tag}"),
                arch: Some("x86_64".to_string()),
                archfilter: None,
                repomd_revision: Some(tag.to_string()),
                primary_checksum: SnapshotChecksum {
                    algorithm: "sha256".to_string(),
                    value: "a".repeat(64),
                },
                filelists_checksum: SnapshotChecksum {
                    algorithm: "sha256".to_string(),
                    value: "b".repeat(64),
                },
            }],
        };
        let cell = |tag: &str, target: Vec<BinaryPackage>| RepoCell {
            project: "openSUSE:Factory".to_string(),
            source_package: "foo".to_string(),
            repository: "standard".to_string(),
            arch: "x86_64".to_string(),
            complete: true,
            judged: true,
            target_identity: Some(identity(tag)),
            candidate: vec![binary("2.0-1")],
            target,
        };
        // Populate the global snapshot cache for the hit tag.
        assert_eq!(
            crate::installcheck::installcheck_outcome(Some(&[cell(
                "hit-1148",
                vec![binary("1.0-1")]
            )])),
            CheckOutcome::Pass
        );
        let mut gateway = FakeObsGateway::new();
        gateway.candidate_repo_cells = Some(Ok(vec![cell("hit-1148", Vec::new())]));
        gateway.merged_repo_cells = Some(Err(GeectlError::new(
            ErrorKind::ServerError,
            "merged read must not run on a cache hit",
        )));
        assert_eq!(
            installcheck_leg(
                &gateway,
                "home:alice:branches:devel:foo",
                "foo",
                "openSUSE:Factory",
                "foo",
            )
            .expect("leg"),
            CheckOutcome::Pass
        );
        assert_eq!(gateway.candidate_repo_cells_calls.get(), 1);
        assert_eq!(gateway.merged_repo_cells_calls.get(), 0);

        let mut gateway = FakeObsGateway::new();
        gateway.candidate_repo_cells = Some(Ok(vec![cell("miss-1148", Vec::new())]));
        gateway.merged_repo_cells = Some(Ok(vec![cell("miss-1148", vec![binary("1.0-1")])]));
        assert_eq!(
            installcheck_leg(
                &gateway,
                "home:alice:branches:devel:foo",
                "foo",
                "openSUSE:Factory",
                "foo",
            )
            .expect("leg"),
            CheckOutcome::Pass
        );
        assert_eq!(gateway.merged_repo_cells_calls.get(), 1);
    }

    #[test]
    fn listing_text_files_carries_baselibs_and_service_bytes() {
        // The snapshot reads every byte the source-policy
        // judge judges: plain spec/changes, the _service
        // definition, and baselibs.conf plain and
        // generated. Other generated entries and tarballs
        // carry no committed text to read.
        let listing: BTreeMap<String, String> = [
            "foo.spec",
            "foo.changes",
            "_service",
            "baselibs.conf",
            "_service:generate:baselibs.conf",
            "foo-2.0.tar.gz",
            "_service:tar_scm:bar.spec",
        ]
        .iter()
        .map(|name| (name.to_string(), "a".repeat(32)))
        .collect();
        assert_eq!(
            listing_text_files(&listing),
            vec![
                "_service".to_string(),
                "_service:generate:baselibs.conf".to_string(),
                "baselibs.conf".to_string(),
                "foo.changes".to_string(),
                "foo.spec".to_string(),
            ]
        );
    }

    #[test]
    fn dry_run_executor_stop_spawn_is_backend_agnostic() {
        // The dry-run fallback executor's explicit stop: an
        // invalid run id is unconfirmed, never a silent true
        // that clears an opencode orphan the selected backend
        // never touched.
        let spawn = crate::queue::SpawnRecord::new(
            "../escape",
            "cid-1",
            "freshcrab-worker-escape",
            "/srv/work/escape",
        );
        assert!(!DryRunExecutor.stop_spawn(&spawn));
    }

    #[test]
    fn format_changes_date_epoch_zero() {
        assert_eq!(format_changes_date(0), "Thu Jan 1 00:00:00 UTC 1970");
    }

    /// The snapshot pair for the changelog-options tests: target
    /// foo 1.0, local foo 1.1 with the patch mentioned, the local
    /// newest entry authored by `author`.
    fn changelog_snapshot_pair(author: &str) -> (PackageSnapshot, PackageSnapshot) {
        let target_spec = "Name:           foo\nVersion:        1.0\nRelease:        0\nSummary:        Foo test package\nLicense:        MIT\nSource0:        foo-1.0.tar.gz\n\n%description\nFoo test package.\n\n%changelog\n";
        let target_changes = "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.0.\n";
        let local_spec = "Name:           foo\nVersion:        1.1\nRelease:        0\nSummary:        Foo test package\nLicense:        MIT\nSource0:        foo-1.1.tar.gz\nPatch0:         foo-crash.patch\n\n%description\nFoo test package.\n\n%changelog\n";
        let local_changes = format!(
            "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {author}\n\n- Update to 1.1.\n  * Fix the crash when opening an empty file (foo-crash.patch).\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.0.\n"
        );
        let mut target_files = BTreeMap::new();
        target_files.insert("foo.spec".to_string(), target_spec.to_string());
        target_files.insert("foo.changes".to_string(), target_changes.to_string());
        let mut local_files = BTreeMap::new();
        local_files.insert("foo.spec".to_string(), local_spec.to_string());
        local_files.insert("foo.changes".to_string(), local_changes);
        local_files.insert(
            "foo-crash.patch".to_string(),
            "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-foo\n+bar\n".to_string(),
        );
        (
            PackageSnapshot { files: local_files },
            PackageSnapshot {
                files: target_files,
            },
        )
    }

    #[test]
    fn gitea_blob_sha_matches_git_blob_id() {
        assert_eq!(
            gitea_blob_sha("hello\n"),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
        assert_eq!(
            gitea_blob_sha(""),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
    }

    #[test]
    fn read_byte_evidence_verifies_listing_hash() {
        // Byte-judged entries read raw and verify against
        // the listing md5; a mismatched read is no evidence
        // (None), never judged bytes from another tree.
        let patch = b"--- a/x\n+++ b/x\n".to_vec();
        let listing = BTreeMap::from([
            (
                "fix.patch".to_string(),
                format!("{:x}", md5::compute(&patch)),
            ),
            ("foo.spec".to_string(), "a".repeat(32)),
        ]);
        let mut gateway = FakeObsGateway::default();
        gateway.source_file_bytes_by_key.insert(
            (
                "home:fluff:branches:openSUSE:Factory".to_string(),
                "foo".to_string(),
                "fix.patch".to_string(),
            ),
            patch.clone(),
        );
        let bytes = read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Obs {
                project: "home:fluff:branches:openSUSE:Factory",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .expect("verified byte evidence");
        assert_eq!(bytes.get("fix.patch"), Some(&patch));
        assert_eq!(bytes.len(), 1);
        gateway.source_file_bytes_by_key.insert(
            (
                "home:fluff:branches:openSUSE:Factory".to_string(),
                "foo".to_string(),
                "fix.patch".to_string(),
            ),
            b"other".to_vec(),
        );
        assert!(
            read_byte_evidence(
                &gateway,
                &listing,
                ByteEvidenceArm::Obs {
                    project: "home:fluff:branches:openSUSE:Factory",
                    package: "foo",
                },
            )
            .expect("no auth failure")
            .is_none()
        );
    }

    #[test]
    fn byte_judged_name_multibyte_misses_cleanly() {
        // A multibyte listing name must miss, never panic on
        // a char boundary; an ASCII suffix still matches.
        assert!(!byte_judged_name("\u{e9}\u{e9}\u{e9}"));
        assert!(byte_judged_name("x\u{e9}.patch"));
        assert!(byte_judged_name("FOO.ZIP"));
        assert!(!byte_judged_name("foo.tar.gz"));
    }

    #[test]
    fn read_byte_evidence_carries_signed_payload() {
        // A detached signature's payload rides the evidence
        // beside the signature and keyring, so verification
        // judges the signed bytes; an unsigned tarball beside
        // it is not read.
        let payload = b"payload bytes".to_vec();
        let sig = b"signature".to_vec();
        let keyring = b"keyring".to_vec();
        let listing = BTreeMap::from([
            (
                "foo-2.0.tar.gz".to_string(),
                format!("{:x}", md5::compute(&payload)),
            ),
            (
                "foo-2.0.tar.gz.asc".to_string(),
                format!("{:x}", md5::compute(&sig)),
            ),
            (
                "foo.keyring".to_string(),
                format!("{:x}", md5::compute(&keyring)),
            ),
            ("other.tar.gz".to_string(), "a".repeat(32)),
        ]);
        let mut gateway = FakeObsGateway::default();
        for (name, bytes) in [
            ("foo-2.0.tar.gz", &payload),
            ("foo-2.0.tar.gz.asc", &sig),
            ("foo.keyring", &keyring),
        ] {
            gateway.source_file_bytes_by_key.insert(
                ("devel:foo".to_string(), "foo".to_string(), name.to_string()),
                bytes.clone(),
            );
        }
        let bytes = read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .expect("signed byte evidence");
        assert_eq!(bytes.get("foo-2.0.tar.gz"), Some(&payload));
        assert_eq!(bytes.get("foo-2.0.tar.gz.asc"), Some(&sig));
        assert_eq!(bytes.get("foo.keyring"), Some(&keyring));
        assert_eq!(bytes.len(), 3);
    }

    #[test]
    fn read_target_signing_state_reads_keyring_and_names() {
        // The target listing's keyring bytes verify against
        // the listing md5 and its signature names ride the
        // state; a missing target is proven-empty; a
        // mismatched keyring read is no state at all.
        let keyring = b"keyring material".to_vec();
        let listing = BTreeMap::from([
            (
                "foo.keyring".to_string(),
                format!("{:x}", md5::compute(&keyring)),
            ),
            ("foo-1.0.tar.gz.asc".to_string(), "s".repeat(32)),
            ("foo.spec".to_string(), "a".repeat(32)),
        ]);
        let mut gateway = FakeObsGateway::default();
        gateway
            .source_files_by_key
            .insert(("openSUSE:Factory".to_string(), "foo".to_string()), listing);
        gateway.source_file_bytes_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.keyring".to_string(),
            ),
            keyring.clone(),
        );
        let state = read_target_signing_state(
            &gateway,
            SigningArm::Obs {
                project: "openSUSE:Factory",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .expect("target signing state");
        assert_eq!(state.keyring_bytes.get("foo.keyring"), Some(&keyring));
        assert!(state.signatures.contains("foo-1.0.tar.gz.asc"));

        // Missing target: proven-empty, not unread.
        let mut gateway = FakeObsGateway::default();
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "absent".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        let state = read_target_signing_state(
            &gateway,
            SigningArm::Obs {
                project: "openSUSE:Factory",
                package: "absent",
            },
        )
        .expect("no auth failure");
        assert_eq!(state, Some(SigningState::empty()));

        // Mismatched keyring bytes: no state, delta unknown.
        let mut gateway = FakeObsGateway::default();
        gateway.source_files_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            BTreeMap::from([("foo.keyring".to_string(), "k".repeat(32))]),
        );
        gateway.source_file_bytes_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.keyring".to_string(),
            ),
            b"other material".to_vec(),
        );
        assert!(
            read_target_signing_state(
                &gateway,
                SigningArm::Obs {
                    project: "openSUSE:Factory",
                    package: "foo",
                },
            )
            .expect("no auth failure")
            .is_none()
        );
    }

    #[test]
    fn read_target_signing_state_linked_target_is_unread() {
        // A linked target's plain listing carries `_link` plus
        // local overrides only: the expanded tree's keyring
        // and signature names are absent, so the plain names
        // are a partial previous state, never a proven one.
        // The read is no state at all (the delta reads
        // Unknown), whether the local overrides name no
        // signing or only part of it.
        for listing in [
            BTreeMap::from([
                ("_link".to_string(), "l".repeat(32)),
                ("foo.spec".to_string(), "a".repeat(32)),
            ]),
            BTreeMap::from([
                ("_link".to_string(), "l".repeat(32)),
                ("foo.keyring".to_string(), "k".repeat(32)),
                ("foo-1.0.tar.gz.asc".to_string(), "s".repeat(32)),
            ]),
        ] {
            let mut gateway = FakeObsGateway::default();
            gateway
                .source_files_by_key
                .insert(("openSUSE:Factory".to_string(), "foo".to_string()), listing);
            assert!(
                read_target_signing_state(
                    &gateway,
                    SigningArm::Obs {
                        project: "openSUSE:Factory",
                        package: "foo",
                    },
                )
                .expect("no auth failure")
                .is_none()
            );
        }
    }

    #[test]
    fn read_target_signing_state_gitea_base_tree() {
        // The Gitea arm over the pool base tree: keyring
        // bytes verify against the listed blob SHA and
        // signature names ride the state; a missing base is
        // proven-empty; a mismatched blob, an ordinary tree
        // or blob failure is no state (unknown); an auth
        // rejection on either read propagates as an error.
        // Empty, unknown, and error stay distinct.
        let keyring = b"keyring material".to_vec();
        let sha = gitea_blob_sha_bytes(&keyring);
        let listing = BTreeMap::from([
            ("foo.keyring".to_string(), sha.clone()),
            ("foo-1.0.tar.gz.asc".to_string(), "s".repeat(40)),
            ("foo.spec".to_string(), "a".repeat(40)),
        ]);
        let arm = || SigningArm::Gitea {
            owner: "pool",
            repo: "foo",
            branch: "factory",
        };
        let mut gateway = FakeObsGateway::default();
        gateway.gitea_branch_files_by_key.insert(
            ("pool".to_string(), "foo".to_string(), "factory".to_string()),
            listing.clone(),
        );
        gateway.gitea_blob_bytes_by_key.insert(
            ("pool".to_string(), "foo".to_string(), sha.clone()),
            keyring.clone(),
        );
        let state = read_target_signing_state(&gateway, arm())
            .expect("no auth failure")
            .expect("gitea target signing state");
        assert_eq!(state.keyring_bytes.get("foo.keyring"), Some(&keyring));
        assert!(state.signatures.contains("foo-1.0.tar.gz.asc"));

        // Mismatched blob bytes for the listed SHA: no state.
        let mut gateway = FakeObsGateway::default();
        gateway.gitea_branch_files_by_key.insert(
            ("pool".to_string(), "foo".to_string(), "factory".to_string()),
            listing.clone(),
        );
        gateway.gitea_blob_bytes_by_key.insert(
            ("pool".to_string(), "foo".to_string(), sha.clone()),
            b"other material".to_vec(),
        );
        assert!(
            read_target_signing_state(&gateway, arm())
                .expect("no auth failure")
                .is_none(),
            "mismatched blob is unknown, not a state"
        );

        // Missing base: proven-empty, not unknown.
        let gateway = FakeObsGateway {
            gitea_branch_files: Err(GeectlError::new(ErrorKind::NotFound, "no such branch")),
            ..Default::default()
        };
        assert_eq!(
            read_target_signing_state(&gateway, arm()).expect("no auth failure"),
            Some(SigningState::empty())
        );

        // Auth rejection on the tree read propagates; an
        // ordinary tree failure is unknown.
        for (kind, propagates) in [
            (ErrorKind::AuthFailed, true),
            (ErrorKind::ServerError, false),
        ] {
            let gateway = FakeObsGateway {
                gitea_branch_files: Err(GeectlError::new(kind, "boom")),
                ..Default::default()
            };
            let outcome = read_target_signing_state(&gateway, arm());
            if propagates {
                assert_eq!(outcome.unwrap_err().kind(), kind);
            } else {
                assert_eq!(outcome.expect("no auth failure"), None);
            }
        }

        // Auth rejection on the blob read propagates; an
        // ordinary blob failure (and an absent blob) is
        // unknown.
        for (kind, propagates) in [
            (ErrorKind::AuthFailed, true),
            (ErrorKind::ServerError, false),
        ] {
            let mut gateway = FakeObsGateway::default();
            gateway.gitea_branch_files_by_key.insert(
                ("pool".to_string(), "foo".to_string(), "factory".to_string()),
                listing.clone(),
            );
            gateway.gitea_blob_err_by_key.insert(
                ("pool".to_string(), "foo".to_string(), sha.clone()),
                GeectlError::new(kind, "boom"),
            );
            let outcome = read_target_signing_state(&gateway, arm());
            if propagates {
                assert_eq!(outcome.unwrap_err().kind(), kind);
            } else {
                assert_eq!(outcome.expect("no auth failure"), None);
            }
        }
        let mut gateway = FakeObsGateway::default();
        gateway.gitea_branch_files_by_key.insert(
            ("pool".to_string(), "foo".to_string(), "factory".to_string()),
            listing,
        );
        assert_eq!(
            read_target_signing_state(&gateway, arm()).expect("no auth failure"),
            None,
            "absent blob is unknown"
        );
    }

    #[test]
    fn gitea_blob_reads_capped_at_remaining_budget() {
        // The Gitea arm's cap is the remaining aggregate
        // budget at read time, on both byte-evidence and
        // target-keyring reads: a second 60 MiB blob after a
        // first is read under a 40 MiB cap and refused over
        // it, never fetched whole past the budget and
        // discarded after decoding.
        let big = vec![b'x'; 60 * 1024 * 1024];
        let sha = gitea_blob_sha_bytes(&big);
        let other = vec![b'y'; 60 * 1024 * 1024];
        let other_sha = gitea_blob_sha_bytes(&other);

        // Target keyrings.
        let listing = BTreeMap::from([
            ("a.keyring".to_string(), sha.clone()),
            ("b.keyring".to_string(), other_sha.clone()),
        ]);
        let mut gateway = FakeObsGateway::default();
        gateway.gitea_branch_files_by_key.insert(
            ("pool".to_string(), "foo".to_string(), "factory".to_string()),
            listing,
        );
        gateway.gitea_blob_bytes_by_key.insert(
            ("pool".to_string(), "foo".to_string(), sha.clone()),
            big.clone(),
        );
        gateway.gitea_blob_bytes_by_key.insert(
            ("pool".to_string(), "foo".to_string(), other_sha.clone()),
            other.clone(),
        );
        assert_eq!(
            read_target_signing_state(
                &gateway,
                SigningArm::Gitea {
                    owner: "pool",
                    repo: "foo",
                    branch: "factory",
                },
            )
            .expect("no auth failure"),
            None,
            "second keyring past the remaining budget is no state"
        );
        assert_eq!(
            *gateway.gitea_blob_caps.borrow(),
            vec![100 * 1024 * 1024, 40 * 1024 * 1024],
            "keyring caps are the remaining budget"
        );

        // Byte evidence, the sibling Gitea read.
        let listing = BTreeMap::from([
            ("a.patch".to_string(), sha.clone()),
            ("b.patch".to_string(), other_sha.clone()),
        ]);
        let mut gateway = FakeObsGateway::default();
        gateway
            .gitea_blob_bytes_by_key
            .insert(("alice".to_string(), "foo".to_string(), sha), big);
        gateway
            .gitea_blob_bytes_by_key
            .insert(("alice".to_string(), "foo".to_string(), other_sha), other);
        assert!(
            read_byte_evidence(
                &gateway,
                &listing,
                ByteEvidenceArm::Gitea {
                    owner: "alice",
                    repo: "foo",
                },
            )
            .expect("no auth failure")
            .is_none(),
            "second patch past the remaining budget is no evidence"
        );
        assert_eq!(
            *gateway.gitea_blob_caps.borrow(),
            vec![100 * 1024 * 1024, 40 * 1024 * 1024],
            "byte-evidence caps are the remaining budget"
        );
    }

    #[test]
    fn read_target_signing_state_pre_counts_keyring_entries() {
        // Many tiny keyrings are bounded by request count,
        // not bytes: past the file bound the state is
        // unknown before any byte read, generated
        // duplicates of one plain name included in the
        // count.
        let mut listing = BTreeMap::new();
        for i in 0..=MAX_BYTE_EVIDENCE_FILES / 2 {
            listing.insert(format!("k{i}.keyring"), "k".repeat(32));
            listing.insert(format!("_service:generate:k{i}.keyring"), "k".repeat(32));
        }
        assert!(listing.len() > MAX_BYTE_EVIDENCE_FILES);
        let mut gateway = FakeObsGateway::default();
        gateway
            .source_files_by_key
            .insert(("openSUSE:Factory".to_string(), "foo".to_string()), listing);
        assert_eq!(
            read_target_signing_state(
                &gateway,
                SigningArm::Obs {
                    project: "openSUSE:Factory",
                    package: "foo",
                },
            )
            .expect("no auth failure"),
            None
        );
        assert!(
            gateway.source_file_bytes_caps.borrow().is_empty(),
            "over-bound keyrings refused before any byte read"
        );
    }

    #[test]
    fn signing_state_from_shared_target_listing_reads_no_listing() {
        // The shared-listing path judges the pinned listing
        // it is handed: a gateway whose listing read would
        // auth-fail still yields the state from the present
        // listing (keyring bytes read against its hashes),
        // and a missing listing is proven-empty — the
        // changelog comparison's snapshot is the signing
        // comparison's, with no second listing request.
        let keyring = b"keyring material".to_vec();
        let listing = BTreeMap::from([
            (
                "foo.keyring".to_string(),
                format!("{:x}", md5::compute(&keyring)),
            ),
            ("foo-1.0.tar.gz.asc".to_string(), "s".repeat(32)),
        ]);
        let mut gateway = FakeObsGateway::default();
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::AuthFailed, "listing must not be re-read"),
        );
        gateway.source_file_bytes_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.keyring".to_string(),
            ),
            keyring.clone(),
        );
        let state = signing_state_from_target_listing(
            &gateway,
            SigningArm::Obs {
                project: "openSUSE:Factory",
                package: "foo",
            },
            TargetListingRead::Present(listing),
        )
        .expect("no listing re-read")
        .expect("shared listing signing state");
        assert_eq!(state.keyring_bytes.get("foo.keyring"), Some(&keyring));
        assert!(state.signatures.contains("foo-1.0.tar.gz.asc"));
        assert_eq!(
            signing_state_from_target_listing(
                &gateway,
                SigningArm::Obs {
                    project: "openSUSE:Factory",
                    package: "foo",
                },
                TargetListingRead::Missing,
            )
            .expect("no listing re-read"),
            Some(SigningState::empty())
        );
    }

    #[test]
    fn read_byte_evidence_gitea_generated_and_hashless() {
        // Gitea arm verifies the blob SHA; a generated entry
        // keys by plain name; a hashless entry is no evidence.
        let patch = b"--- a/x\n+++ b/x\n".to_vec();
        let sha = gitea_blob_sha_bytes(&patch);
        let listing = BTreeMap::from([("fix.patch".to_string(), sha.clone())]);
        let mut gateway = FakeObsGateway::default();
        gateway
            .gitea_blob_bytes_by_key
            .insert(("alice".to_string(), "foo".to_string(), sha), patch.clone());
        let bytes = read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Gitea {
                owner: "alice",
                repo: "foo",
            },
        )
        .expect("no auth failure")
        .expect("gitea byte evidence");
        assert_eq!(bytes.get("fix.patch"), Some(&patch));

        let generated = BTreeMap::from([(
            "_service:download_files:fix.patch".to_string(),
            format!("{:x}", md5::compute(&patch)),
        )]);
        let mut gateway = FakeObsGateway::default();
        gateway.source_file_bytes_by_key.insert(
            (
                "devel:foo".to_string(),
                "foo".to_string(),
                "_service:download_files:fix.patch".to_string(),
            ),
            patch.clone(),
        );
        let bytes = read_byte_evidence(
            &gateway,
            &generated,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .expect("generated byte evidence");
        assert_eq!(bytes.get("fix.patch"), Some(&patch));

        let hashless = BTreeMap::from([("fix.patch".to_string(), "-".to_string())]);
        assert!(
            read_byte_evidence(
                &gateway,
                &hashless,
                ByteEvidenceArm::Obs {
                    project: "devel:foo",
                    package: "foo",
                },
            )
            .expect("no auth failure")
            .is_none()
        );
    }

    #[test]
    fn read_byte_evidence_bounds_and_duplicate_plain_name() {
        // Aggregate oversize and entry-count oversize are
        // no evidence; a generated duplicate keys by plain
        // name, and duplicates carrying differing bytes are
        // no evidence — which copy the byte rules would
        // judge is ambiguous, so the leg reads Unknown
        // instead of judging the first copy.
        let big = vec![b'x'; 60 * 1024 * 1024];
        let listing = BTreeMap::from([
            ("a.patch".to_string(), format!("{:x}", md5::compute(&big))),
            ("b.patch".to_string(), format!("{:x}", md5::compute(&big))),
        ]);
        let mut gateway = FakeObsGateway::default();
        for name in ["a.patch", "b.patch"] {
            gateway.source_file_bytes_by_key.insert(
                ("devel:foo".to_string(), "foo".to_string(), name.to_string()),
                big.clone(),
            );
        }
        assert!(
            read_byte_evidence(
                &gateway,
                &listing,
                ByteEvidenceArm::Obs {
                    project: "devel:foo",
                    package: "foo",
                },
            )
            .expect("no auth failure")
            .is_none(),
            "aggregate over 100 MiB is no evidence"
        );

        // Duplicates of one plain name count toward the
        // aggregate too: generated + committed at 60 MiB
        // each is no evidence, exactly as distinct names.
        let dup_listing = BTreeMap::from([
            (
                "_service:download_files:fix.patch".to_string(),
                format!("{:x}", md5::compute(&big)),
            ),
            ("fix.patch".to_string(), format!("{:x}", md5::compute(&big))),
        ]);
        let mut gateway = FakeObsGateway::default();
        for name in ["_service:download_files:fix.patch", "fix.patch"] {
            gateway.source_file_bytes_by_key.insert(
                ("devel:foo".to_string(), "foo".to_string(), name.to_string()),
                big.clone(),
            );
        }
        assert!(
            read_byte_evidence(
                &gateway,
                &dup_listing,
                ByteEvidenceArm::Obs {
                    project: "devel:foo",
                    package: "foo",
                },
            )
            .expect("no auth failure")
            .is_none(),
            "duplicate plain-name reads over 100 MiB aggregate are no evidence"
        );

        // Duplicates of one plain name, every read canned
        // to succeed: only the pre-count refuses, the
        // distinct-name bound never triggers.
        let patch = b"--- a/x\n+++ b/x\n".to_vec();
        let many: BTreeMap<String, String> = (0..1025)
            .map(|i| {
                (
                    format!("_service:s{i}:fix.patch"),
                    format!("{:x}", md5::compute(&patch)),
                )
            })
            .collect();
        let mut gateway = FakeObsGateway::default();
        for name in many.keys() {
            gateway.source_file_bytes_by_key.insert(
                ("devel:foo".to_string(), "foo".to_string(), name.clone()),
                patch.clone(),
            );
        }
        assert!(
            read_byte_evidence(
                &gateway,
                &many,
                ByteEvidenceArm::Obs {
                    project: "devel:foo",
                    package: "foo",
                },
            )
            .expect("no auth failure")
            .is_none(),
            "entry count over the bound is refused before reads"
        );

        let generated = b"--- a/x\n+++ b/x\n".to_vec();
        let committed = b"--- a/y\n+++ b/y\n".to_vec();
        let listing = BTreeMap::from([
            (
                "_service:download_files:fix.patch".to_string(),
                format!("{:x}", md5::compute(&generated)),
            ),
            (
                "fix.patch".to_string(),
                format!("{:x}", md5::compute(&committed)),
            ),
        ]);
        let mut gateway = FakeObsGateway::default();
        gateway.source_file_bytes_by_key.insert(
            (
                "devel:foo".to_string(),
                "foo".to_string(),
                "_service:download_files:fix.patch".to_string(),
            ),
            generated.clone(),
        );
        gateway.source_file_bytes_by_key.insert(
            (
                "devel:foo".to_string(),
                "foo".to_string(),
                "fix.patch".to_string(),
            ),
            committed,
        );
        assert!(
            read_byte_evidence(
                &gateway,
                &listing,
                ByteEvidenceArm::Obs {
                    project: "devel:foo",
                    package: "foo",
                },
            )
            .expect("no auth failure")
            .is_none(),
            "duplicate plain-name entries with differing bytes are no evidence"
        );
        // The same bytes on both copies are one evidence.
        gateway.source_file_bytes_by_key.insert(
            (
                "devel:foo".to_string(),
                "foo".to_string(),
                "fix.patch".to_string(),
            ),
            generated.clone(),
        );
        let listing = BTreeMap::from([
            (
                "_service:download_files:fix.patch".to_string(),
                format!("{:x}", md5::compute(&generated)),
            ),
            (
                "fix.patch".to_string(),
                format!("{:x}", md5::compute(&generated)),
            ),
        ]);
        let bytes = read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .expect("duplicate byte evidence with identical bytes");
        assert_eq!(bytes.get("fix.patch"), Some(&generated));
    }

    #[test]
    fn read_byte_evidence_propagates_auth_failure() {
        // A rejected byte fetch is an authentication
        // failure, not missing evidence: it propagates
        // instead of reading as no evidence.
        let patch = b"--- a/x\n+++ b/x\n".to_vec();
        let listing = BTreeMap::from([(
            "fix.patch".to_string(),
            format!("{:x}", md5::compute(&patch)),
        )]);
        let mut gateway = FakeObsGateway::default();
        gateway.source_file_err_by_key.insert(
            (
                "devel:foo".to_string(),
                "foo".to_string(),
                "fix.patch".to_string(),
            ),
            GeectlError::new(ErrorKind::AuthFailed, "unauthorized"),
        );
        let error = read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect_err("auth failure propagates");
        assert_eq!(error.kind(), ErrorKind::AuthFailed);
    }

    #[test]
    fn read_byte_evidence_caps_obs_read_at_remaining_budget() {
        // The OBS read cap is the remaining aggregate
        // budget: a first file held shrinks the second
        // read's cap, and a full budget reads nothing more.
        let first = vec![b'x'; 40 * 1024 * 1024];
        let second = b"--- a/y\n+++ b/y\n".to_vec();
        let listing = BTreeMap::from([
            ("a.patch".to_string(), format!("{:x}", md5::compute(&first))),
            (
                "b.patch".to_string(),
                format!("{:x}", md5::compute(&second)),
            ),
        ]);
        let mut gateway = FakeObsGateway::default();
        gateway.source_file_bytes_by_key.insert(
            (
                "devel:foo".to_string(),
                "foo".to_string(),
                "a.patch".to_string(),
            ),
            first,
        );
        gateway.source_file_bytes_by_key.insert(
            (
                "devel:foo".to_string(),
                "foo".to_string(),
                "b.patch".to_string(),
            ),
            second,
        );
        let bytes = read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .expect("byte evidence within budget");
        assert_eq!(bytes.len(), 2);
        assert_eq!(
            *gateway.source_file_bytes_caps.borrow(),
            vec![100 * 1024 * 1024, 60 * 1024 * 1024],
            "each OBS read is capped at the remaining evidence budget"
        );
    }

    #[test]
    fn snapshot_mismatch_dash_for_a_validated_file_is_a_mismatch() {
        let mut files = BTreeMap::new();
        files.insert("foo.spec".to_string(), "spec".to_string());
        files.insert("foo.changes".to_string(), "changes".to_string());
        let snapshot = PackageSnapshot { files };
        let mut listing = BTreeMap::new();
        listing.insert("foo.spec".to_string(), obs_content_md5("spec"));
        listing.insert("foo.changes".to_string(), "-".to_string());
        assert_eq!(
            snapshot_mismatch(
                &snapshot,
                &["foo.spec".to_string(), "foo.changes".to_string()],
                &listing,
                obs_content_md5,
            ),
            Some("foo.changes".to_string())
        );
    }

    #[test]
    fn snapshot_mismatch_dash_for_an_unvalidated_file_is_skipped() {
        let mut files = BTreeMap::new();
        files.insert("foo.spec".to_string(), "spec".to_string());
        files.insert("foo.changes".to_string(), "changes".to_string());
        files.insert("foo-crash.patch".to_string(), "patch".to_string());
        let snapshot = PackageSnapshot { files };
        let mut listing = BTreeMap::new();
        listing.insert("foo.spec".to_string(), obs_content_md5("spec"));
        listing.insert("foo.changes".to_string(), obs_content_md5("changes"));
        listing.insert("foo-crash.patch".to_string(), "-".to_string());
        assert_eq!(
            snapshot_mismatch(
                &snapshot,
                &["foo.spec".to_string(), "foo.changes".to_string()],
                &listing,
                obs_content_md5,
            ),
            None
        );
    }

    #[test]
    fn target_snapshot_mismatch_dash_and_empty_never_verify() {
        // A base listing entry carrying no hash proves nothing
        // about the snapshot bytes beside it, and an empty
        // snapshot is no snapshot: both fail closed.
        let snapshot = PackageSnapshot {
            files: BTreeMap::from([("foo.spec".to_string(), "spec".to_string())]),
        };
        let listing = BTreeMap::from([("foo.spec".to_string(), "-".to_string())]);
        let reason =
            target_snapshot_mismatch(Some(&snapshot), None, Some(&listing), obs_content_md5)
                .expect("dash listing entry is unverified");
        assert!(reason.contains("foo.spec"), "{reason}");
        let empty = PackageSnapshot {
            files: BTreeMap::new(),
        };
        let reason = target_snapshot_mismatch(Some(&empty), None, Some(&listing), obs_content_md5)
            .expect("empty snapshot is unverified");
        assert!(reason.contains("empty"), "{reason}");
    }

    #[test]
    fn changelog_validate_options_threads_the_submitter_identity() {
        let options = Worker::changelog_validate_options();
        assert_eq!(options.expected_author, Some(CHANGELOG_AUTHOR));
        assert!(options.releases.is_none());
    }

    #[test]
    fn changelog_validate_options_let_a_clean_tree_pass() {
        let (local, target) = changelog_snapshot_pair(CHANGELOG_AUTHOR);
        assert_eq!(
            validate_changelog_snapshots(
                &local,
                Some(&target),
                &Worker::changelog_validate_options(),
                "1.1",
                "foo.spec",
                &ExpectedRefs::default()
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn changelog_validate_options_fail_an_entry_under_another_author() {
        let (local, target) = changelog_snapshot_pair("Someone Else <someone@example.com>");
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &Worker::changelog_validate_options(),
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("entry-author-matches-submitter"),
                    "fail names the author rule: {reason}"
                );
            }
            other => panic!("expected Fail on the mismatched author, got {other:?}"),
        }
    }

    #[test]
    fn gitea_changelog_outcome_fails_an_entry_under_another_author() {
        // The Gitea arm threads the submitter identity too: a fix
        // branch entry under another author fails the changelog
        // check, naming the author rule. The OBS-arm tests pin
        // only the target-Some shape; this pins the target-None
        // shape through `gitea_changelog_outcome`.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_leap_16_foo();
        let branch_spec = changelog_spec("1.9");
        let branch_changes =
            changelog_branch_changes_under_author("Someone Else <someone@example.com>");
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        can_gitea_base_target(&mut gateway);
        let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &leap_16_entry("foo"),
                None,
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        match worker.gitea_changelog_outcome(
            &plan,
            &gateway,
            "scarabeus_iv",
            "foo",
            "foo-leap-16.0",
            "pool",
            "slfo-1.2",
            &listing,
        ) {
            Ok((CheckOutcome::Fail { reason }, _, _, _)) => {
                assert!(
                    reason.contains("entry-author-matches-submitter"),
                    "fail names the author rule: {reason}"
                );
            }
            other => panic!("expected Fail on the mismatched author, got {other:?}"),
        }
    }

    #[test]
    fn plan_mode_reads_matching_intent_from_orphan_list() {
        // The spawn's matching intent stands in the orphan
        // list beside a distinct primary: its restrictive
        // stamp judges the plan, never the primary's live
        // stamp or the spawn's alone.
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut entry = entry("foo");
        let mut spawn =
            crate::queue::SpawnRecord::new("run-a", "cid-a", "renamed-a", "/srv/work/run-a");
        spawn.mode = Some(crate::live_gate::LiveGate::Live);
        entry.spawn_record = Some(spawn);
        entry.dispatch_intent = Some(
            crate::queue::DispatchIntent::new("run-other", "1000")
                .with_mode(Some(crate::live_gate::LiveGate::Live)),
        );
        entry.dispatch_orphans = vec![
            crate::queue::DispatchIntent::new("run-a", "1000")
                .with_mode(Some(crate::live_gate::LiveGate::Testing)),
        ];
        let plan = worker.build_plan(&entry, None, None, None).unwrap();
        assert_eq!(plan.mode, Some(crate::live_gate::LiveGate::Testing));
    }

    #[test]
    fn plan_mode_ignores_distinct_primary_intent_beside_live_spawn() {
        // A spawn with no matching intent judges by its own
        // stamp: a distinct primary intent's restrictive mode
        // belongs to another run and must not change this
        // spawn's effective mode. Without a spawn, the primary
        // intent still judges.
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut entry = entry("foo");
        let mut spawn =
            crate::queue::SpawnRecord::new("run-a", "cid-a", "renamed-a", "/srv/work/run-a");
        spawn.mode = Some(crate::live_gate::LiveGate::Live);
        entry.spawn_record = Some(spawn);
        entry.dispatch_intent = Some(
            crate::queue::DispatchIntent::new("run-other", "1000")
                .with_mode(Some(crate::live_gate::LiveGate::Testing)),
        );
        let plan = worker.build_plan(&entry, None, None, None).unwrap();
        assert_eq!(plan.mode, Some(crate::live_gate::LiveGate::Live));
        entry.spawn_record = None;
        let plan = worker.build_plan(&entry, None, None, None).unwrap();
        assert_eq!(plan.mode, Some(crate::live_gate::LiveGate::Testing));
    }

    #[test]
    fn changelog_outcome_unknown_when_branch_moves_between_reads() {
        // The listing the gate read first names the old branch
        // contents; the snapshot it then validates carries new
        // contents. The validated bytes are not the stamped
        // bytes, so the check reads Unknown naming the moved
        // file instead of stamping a tree the gate never
        // validated.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        let branch_spec = changelog_spec("2.0");
        let branch_changes = changelog_branch_changes(None);
        gateway.source_files = Ok(gate_tree_files_for(
            &changelog_spec("1.9"),
            &changelog_target_changes(),
        ));
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec,
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes,
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_devel_base_listing(&mut gateway);
        let listing = gate_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes());
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
            )
            .unwrap();
        match worker.changelog_outcome(
            &plan,
            &gateway,
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo",
            Some(("devel:languages:python", "foo")),
            &listing,
        ) {
            Ok((CheckOutcome::Unknown { reason }, _, _, _)) => {
                assert!(reason.contains("moved"), "unknown names the move: {reason}");
                assert!(
                    reason.contains("foo.changes"),
                    "unknown names the moved file: {reason}"
                );
            }
            other => panic!("expected Unknown on the moved branch, got {other:?}"),
        }
    }

    #[test]
    fn changelog_outcome_passes_on_a_clean_backport() {
        // A clean backport entry reads Pass with no
        // template match asked for.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_leap_foo();
        let branch_spec = changelog_spec("1.9");
        let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
        gateway.source_files_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
            ),
            gate_tree_files_for(&branch_spec, &branch_changes),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_leap_base_listing(&mut gateway);
        let listing = gate_tree_files_for(&branch_spec, &branch_changes);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &leap_entry("foo"),
                None,
                None,
                Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string()),
            )
            .unwrap();
        match worker.changelog_outcome(
            &plan,
            &gateway,
            "home:scarabeus_iv:branches:OBS_Maintained:foo",
            "foo.openSUSE_Leap_15.6_Update",
            "foo",
            Some(("openSUSE:Leap:15.6:Update", "foo")),
            &listing,
        ) {
            Ok((CheckOutcome::Pass, _, _, _)) => (),
            other => panic!("expected Pass on a clean backport, got {other:?}"),
        }
    }

    #[test]
    fn changelog_outcome_fails_an_unchanged_entry() {
        // A branch entry identical to the target entry carries no
        // change: the validator refuses it, so the run cannot
        // file on it. The run-level test pins the filing
        // decision; this pins the verdict.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        let branch_spec = changelog_spec("2.0");
        let branch_changes = changelog_target_changes();
        gateway.source_files = Ok(gate_tree_files_for(&branch_spec, &branch_changes));
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_devel_base_listing(&mut gateway);
        let listing = gate_tree_files_for(&branch_spec, &branch_changes);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
            )
            .unwrap();
        match worker.changelog_outcome(
            &plan,
            &gateway,
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo",
            Some(("devel:languages:python", "foo")),
            &listing,
        ) {
            Ok((CheckOutcome::Fail { reason }, _, _, _)) => {
                assert!(
                    reason.contains("submission-carries-entry"),
                    "fail names the carried-entry rule: {reason}"
                );
            }
            other => panic!("expected Fail on the unchanged entry, got {other:?}"),
        }
    }

    #[test]
    fn changelog_outcome_fails_an_empty_entry() {
        // A branch entry with a header but no body lines carries
        // no change either: the validator refuses it, so the run
        // cannot file on it.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        let branch_spec = changelog_spec("2.0");
        let branch_changes = "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n".to_string()
            + &changelog_target_changes();
        gateway.source_files = Ok(gate_tree_files_for(&branch_spec, &branch_changes));
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_devel_base_listing(&mut gateway);
        let listing = gate_tree_files_for(&branch_spec, &branch_changes);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
            )
            .unwrap();
        match worker.changelog_outcome(
            &plan,
            &gateway,
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo",
            Some(("devel:languages:python", "foo")),
            &listing,
        ) {
            Ok((CheckOutcome::Fail { reason }, _, _, _)) => {
                assert!(
                    reason.contains("changes-file-format"),
                    "fail names the format rule: {reason}"
                );
                assert!(
                    reason.contains("entry has no body"),
                    "fail names the empty entry: {reason}"
                );
            }
            other => panic!("expected Fail on the empty entry, got {other:?}"),
        }
    }

    #[test]
    fn gitea_changelog_outcome_unknown_when_branch_moves_between_reads() {
        // Gitea arm, same shape as the OBS moved-branch test:
        // the listing names the old blob SHAs, the snapshot
        // carries new contents.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_leap_16_foo();
        let branch_spec = changelog_spec("1.9");
        let branch_changes = changelog_branch_changes_backport();
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        can_gitea_base_target(&mut gateway);
        let listing = gitea_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes());
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &leap_16_entry("foo"),
                None,
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        match worker.gitea_changelog_outcome(
            &plan,
            &gateway,
            "scarabeus_iv",
            "foo",
            "foo-leap-16.0",
            "pool",
            "slfo-1.2",
            &listing,
        ) {
            Ok((CheckOutcome::Unknown { reason }, _, _, _)) => {
                assert!(reason.contains("moved"), "unknown names the move: {reason}");
                assert!(
                    reason.contains("foo.changes"),
                    "unknown names the moved file: {reason}"
                );
            }
            other => panic!("expected Unknown on the moved branch, got {other:?}"),
        }
    }

    #[test]
    fn gitea_changelog_outcome_passes_on_a_clean_backport() {
        // Gitea arm, the valid shape: the pool base gives the
        // validator its target, so a clean backport entry reads
        // Pass — the arm can go GREEN, which it could not do targetless.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_leap_16_foo();
        let branch_spec = changelog_spec("1.9");
        let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        can_gitea_base_target(&mut gateway);
        let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &leap_16_entry("foo"),
                None,
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        match worker.gitea_changelog_outcome(
            &plan,
            &gateway,
            "scarabeus_iv",
            "foo",
            "foo-leap-16.0",
            "pool",
            "slfo-1.2",
            &listing,
        ) {
            Ok((CheckOutcome::Pass, _, _, _)) => (),
            other => panic!("expected Pass on a clean backport, got {other:?}"),
        }
    }

    #[test]
    fn gate_target_project_names_the_leap_kind_on_the_gitea_arm() {
        // The Gitea arm resolves no OBS changelog target: the
        // downgrade rule classifies by the Leap release project
        // instead of skipping. A resolved changelog target wins;
        // no target off the Gitea arm stays None (source leg
        // Unknown, never a proven Pass over an unjudged rule).
        let leap = Target::Leap {
            version: "16.0".to_string(),
        };
        assert_eq!(
            gate_target_project(None, true, &leap).as_deref(),
            Some("openSUSE:Leap:16.0")
        );
        assert_eq!(
            gate_target_project(Some("devel:languages:python"), true, &leap).as_deref(),
            Some("devel:languages:python")
        );
        assert_eq!(gate_target_project(None, false, &leap), None);
        assert_eq!(gate_target_project(None, false, &Target::Factory), None);
    }

    fn ownership_owner(persons: &[(&str, &str)], groups: &[(&str, &str)]) -> geectl::obs::Owner {
        let role = |(name, role): &(&str, &str)| geectl::obs::NamedRole {
            name: name.to_string(),
            role: role.to_string(),
            email: None,
            realname: None,
        };
        geectl::obs::Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("foo".to_string()),
            persons: persons.iter().map(role).collect(),
            groups: groups.iter().map(role).collect(),
        }
    }

    fn new_package_gateway() -> FakeObsGateway {
        let mut gateway = FakeObsGateway::new();
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway
    }

    fn confirmed_person(login: &str) -> geectl::obs::Person {
        geectl::obs::Person {
            login: login.to_string(),
            email: None,
            realname: None,
            state: "confirmed".to_string(),
        }
    }

    #[test]
    fn ownership_leg_passes_existing_and_maintenance_filings() {
        // Factory already holds foo (the fake's default listing
        // reads Ok): no ownership read decides, empty owners
        // still pass. Maintenance introduces nothing either.
        let gateway = FakeObsGateway::new();
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
            CheckOutcome::Pass
        );
        let gateway = new_package_gateway();
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), true).unwrap(),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn ownership_leg_judges_new_package_holders() {
        let mut gateway = new_package_gateway();
        gateway.owners = Ok(vec![ownership_owner(
            &[("alice", "bugowner"), ("alice", "maintainer")],
            &[],
        )]);
        gateway
            .persons
            .insert("alice".to_string(), Ok(confirmed_person("alice")));
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
            CheckOutcome::Pass
        );

        // No holders at all: proven-empty, refuse.
        let gateway = new_package_gateway();
        match ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap() {
            CheckOutcome::Fail { reason } => assert!(reason.contains("bugowner"), "{reason}"),
            other => panic!("expected Fail, got {other:?}"),
        }

        // A bugowner who does not exist (person read 404s in
        // the fake) refuses even with a live maintainer.
        let mut gateway = new_package_gateway();
        gateway.owners = Ok(vec![ownership_owner(
            &[("ghost", "bugowner"), ("alice", "maintainer")],
            &[],
        )]);
        gateway
            .persons
            .insert("alice".to_string(), Ok(confirmed_person("alice")));
        match ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap() {
            CheckOutcome::Fail { reason } => assert!(reason.contains("ghost"), "{reason}"),
            other => panic!("expected Fail, got {other:?}"),
        }
    }

    #[test]
    fn ownership_leg_group_needs_an_active_member() {
        let mut gateway = new_package_gateway();
        gateway.owners = Ok(vec![ownership_owner(
            &[("alice", "maintainer")],
            &[("team", "bugowner")],
        )]);
        gateway
            .persons
            .insert("alice".to_string(), Ok(confirmed_person("alice")));
        gateway.group_members = Ok(vec!["ghost".to_string()]);
        match ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap() {
            CheckOutcome::Fail { reason } => {
                assert!(reason.contains("team"), "{reason}");
                assert!(reason.contains("active"), "{reason}");
            }
            other => panic!("expected Fail, got {other:?}"),
        }
        gateway
            .persons
            .insert("ghost".to_string(), Ok(confirmed_person("ghost")));
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn ownership_leg_counts_project_scoped_and_ignores_other_packages() {
        // Project-scoped holders (devel project / ancestors)
        // count; an entry for another package names someone
        // else's ownership and never counts.
        let mut gateway = new_package_gateway();
        let mut project_entry =
            ownership_owner(&[("alice", "bugowner"), ("alice", "maintainer")], &[]);
        project_entry.package = None;
        let mut other_entry = ownership_owner(&[("mallory", "bugowner")], &[]);
        other_entry.package = Some("bar".to_string());
        gateway.owners = Ok(vec![project_entry, other_entry]);
        gateway
            .persons
            .insert("alice".to_string(), Ok(confirmed_person("alice")));
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
            CheckOutcome::Pass
        );
        // Only the other package's entry: proven-empty here.
        let mut gateway = new_package_gateway();
        let mut other_entry =
            ownership_owner(&[("alice", "bugowner"), ("alice", "maintainer")], &[]);
        other_entry.package = Some("bar".to_string());
        gateway.owners = Ok(vec![other_entry]);
        gateway
            .persons
            .insert("alice".to_string(), Ok(confirmed_person("alice")));
        assert!(matches!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn ownership_leg_auth_failure_propagates_and_unread_factory_is_unknown() {
        let auth = || GeectlError::new(ErrorKind::AuthFailed, "unauthorized");
        // Factory-existence read auth failure aborts.
        let mut gateway = FakeObsGateway::new();
        gateway
            .source_files_err_by_key
            .insert(("openSUSE:Factory".to_string(), "foo".to_string()), auth());
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        // Factory listing unread for another reason: Unknown,
        // never judged as new or existing.
        let mut gateway = FakeObsGateway::new();
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::ServerError, "boom"),
        );
        assert!(matches!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
            CheckOutcome::Unknown { .. }
        ));
        // Owner-search auth failure aborts.
        let mut gateway = new_package_gateway();
        gateway.owners = Err(auth());
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        // Person-read auth failure aborts. The acting login
        // is someone else: the acting holder needs no read,
        // authentication already proves that holder live.
        let mut gateway = new_package_gateway();
        gateway.acting_login = Some("bob".to_string());
        gateway.owners = Ok(vec![ownership_owner(
            &[("alice", "bugowner"), ("alice", "maintainer")],
            &[],
        )]);
        gateway.persons.insert("alice".to_string(), Err(auth()));
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        // Group-read auth failure aborts.
        let mut gateway = new_package_gateway();
        gateway.owners = Ok(vec![ownership_owner(
            &[("alice", "maintainer")],
            &[("team", "bugowner")],
        )]);
        gateway
            .persons
            .insert("alice".to_string(), Ok(confirmed_person("alice")));
        gateway.group_members = Err(auth());
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
    }

    #[test]
    fn ownership_leg_dead_ancestor_beside_live_package_holder_passes_unread() {
        // Package-scoped alice holds both roles live; ancestor
        // entries name holders whose person read would abort on
        // auth failure. A proven-live role reads no further
        // holders, so the ancestor holders are never read and
        // cannot red (or abort) a well-owned filing.
        let mut gateway = new_package_gateway();
        let mut ancestor = ownership_owner(
            &[
                ("locked-ancestor", "bugowner"),
                ("locked-ancestor", "maintainer"),
            ],
            &[("ancestor-team", "maintainer")],
        );
        ancestor.package = None;
        gateway.owners = Ok(vec![
            ownership_owner(&[("alice", "bugowner"), ("alice", "maintainer")], &[]),
            ancestor,
        ]);
        gateway
            .persons
            .insert("alice".to_string(), Ok(confirmed_person("alice")));
        gateway.persons.insert(
            "locked-ancestor".to_string(),
            Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
        );
        gateway.group_members = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        assert_eq!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn ownership_leg_unread_owners_is_unknown() {
        let mut gateway = new_package_gateway();
        gateway.owners = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        assert!(matches!(
            ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn changelog_outcome_reads_every_spec_in_the_listing() {
        // Multi-spec package: the snapshot the daemon judges
        // carries every spec/changes in the exact listing, not
        // only the stem pair, and the target snapshot carries
        // the same names so the second spec's downgrade and
        // copyright comparisons judge too.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        let branch_spec = changelog_spec("2.0");
        let branch_changes = changelog_branch_changes(None);
        let bar_spec = "Name:           bar\nVersion:        1.0\nRelease:        0\nSummary:        Bar\nLicense:        MIT\nSource0:        bar-1.0.tar.gz\n\n%description\nBar.\n\n%changelog\n".to_string();
        let bar_changes = changelog_target_changes();
        let mut listing = gate_tree_files_for(&branch_spec, &branch_changes);
        listing.insert("bar.spec".to_string(), obs_content_md5(&bar_spec));
        listing.insert("bar.changes".to_string(), obs_content_md5(&bar_changes));
        listing.insert(
            "bar-1.0.tar.gz".to_string(),
            obs_content_md5("tarball:bar-1.0.tar.gz"),
        );
        for (project, package, name, text) in [
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "foo.spec",
                branch_spec.clone(),
            ),
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "foo.changes",
                branch_changes.clone(),
            ),
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "bar.spec",
                bar_spec.clone(),
            ),
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "bar.changes",
                bar_changes.clone(),
            ),
            (
                "devel:languages:python",
                "foo",
                "foo.spec",
                changelog_spec("1.9"),
            ),
            (
                "devel:languages:python",
                "foo",
                "foo.changes",
                changelog_target_changes(),
            ),
            (
                "devel:languages:python",
                "foo",
                "bar.spec",
                bar_spec.clone(),
            ),
            (
                "devel:languages:python",
                "foo",
                "bar.changes",
                bar_changes.clone(),
            ),
        ] {
            gateway.source_file_by_key.insert(
                (project.to_string(), package.to_string(), name.to_string()),
                text,
            );
        }
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
            )
            .unwrap();
        let (_, local, target, _) = worker
            .changelog_outcome(
                &plan,
                &gateway,
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "foo",
                Some(("devel:languages:python", "foo")),
                &listing,
            )
            .unwrap();
        let local = local.expect("local snapshot");
        assert_eq!(local.files.get("bar.spec"), Some(&bar_spec), "{local:?}");
        assert_eq!(
            local.files.get("bar.changes"),
            Some(&bar_changes),
            "{local:?}"
        );
        let target = target.expect("target snapshot");
        assert_eq!(target.files.get("bar.spec"), Some(&bar_spec), "{target:?}");
    }

    #[test]
    fn gitea_changelog_outcome_reads_every_spec_in_the_listing() {
        // Gitea arm, same shape: every spec/changes in the fix
        // branch listing is read and hash-verified, and the pool
        // base snapshot carries the same names.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_leap_16_foo();
        let branch_spec = changelog_spec("1.9");
        let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
        let bar_spec = "Name:           bar\nVersion:        1.0\nRelease:        0\nSummary:        Bar\nLicense:        MIT\nSource0:        bar-1.0.tar.gz\n\n%description\nBar.\n\n%changelog\n".to_string();
        let bar_changes = changelog_target_changes();
        let mut listing = gitea_tree_files_for(&branch_spec, &branch_changes);
        listing.insert("bar.spec".to_string(), gitea_blob_sha(&bar_spec));
        listing.insert("bar.changes".to_string(), gitea_blob_sha(&bar_changes));
        listing.insert(
            "bar-1.0.tar.gz".to_string(),
            gitea_blob_sha("tarball:bar-1.0.tar.gz"),
        );
        for (owner, branch, name, text) in [
            (
                "scarabeus_iv",
                "foo-leap-16.0",
                "foo.spec",
                branch_spec.clone(),
            ),
            (
                "scarabeus_iv",
                "foo-leap-16.0",
                "foo.changes",
                branch_changes.clone(),
            ),
            (
                "scarabeus_iv",
                "foo-leap-16.0",
                "bar.spec",
                bar_spec.clone(),
            ),
            (
                "scarabeus_iv",
                "foo-leap-16.0",
                "bar.changes",
                bar_changes.clone(),
            ),
            ("pool", "slfo-1.2", "foo.spec", changelog_spec("1.9")),
            (
                "pool",
                "slfo-1.2",
                "foo.changes",
                changelog_target_changes(),
            ),
            ("pool", "slfo-1.2", "bar.spec", bar_spec.clone()),
            ("pool", "slfo-1.2", "bar.changes", bar_changes.clone()),
        ] {
            gateway.gitea_file_by_key.insert(
                (
                    owner.to_string(),
                    "foo".to_string(),
                    branch.to_string(),
                    name.to_string(),
                ),
                text,
            );
        }
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &leap_16_entry("foo"),
                None,
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        let (_, local, target, _) = worker
            .gitea_changelog_outcome(
                &plan,
                &gateway,
                "scarabeus_iv",
                "foo",
                "foo-leap-16.0",
                "pool",
                "slfo-1.2",
                &listing,
            )
            .unwrap();
        let local = local.expect("local snapshot");
        assert_eq!(local.files.get("bar.spec"), Some(&bar_spec), "{local:?}");
        let target = target.expect("target snapshot");
        assert_eq!(target.files.get("bar.spec"), Some(&bar_spec), "{target:?}");
    }

    #[test]
    fn changelog_outcome_target_without_changes_retains_spec_bytes() {
        // The target carries a spec but no stem `.changes`
        // (changelog in `%changelog`): the read spec bytes are
        // the downgrade/copyright base and must not be
        // discarded with the missing `.changes`.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        let branch_spec = changelog_spec("2.0");
        let branch_changes = changelog_branch_changes(None);
        let listing = gate_tree_files_for(&branch_spec, &branch_changes);
        for (project, name, text) in [
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo.spec",
                branch_spec.clone(),
            ),
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo.changes",
                branch_changes.clone(),
            ),
            ("devel:languages:python", "foo.spec", changelog_spec("3.0")),
        ] {
            gateway.source_file_by_key.insert(
                (project.to_string(), "foo".to_string(), name.to_string()),
                text,
            );
        }
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
            )
            .unwrap();
        let (_, _local, target, _) = worker
            .changelog_outcome(
                &plan,
                &gateway,
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "foo",
                Some(("devel:languages:python", "foo")),
                &listing,
            )
            .unwrap();
        let target = target.expect("spec-only target snapshot retained");
        assert_eq!(
            target.files.get("foo.spec"),
            Some(&changelog_spec("3.0")),
            "{target:?}"
        );
    }

    #[test]
    fn gitea_changelog_outcome_base_without_changes_retains_spec_bytes() {
        // Gitea arm, same shape: the pool base carries a spec
        // but no stem `.changes`; its spec bytes are the
        // downgrade base and stay.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_leap_16_foo();
        let branch_spec = changelog_spec("1.9");
        let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        gateway.gitea_file_by_key.insert(
            (
                "pool".to_string(),
                "foo".to_string(),
                "slfo-1.2".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("3.0"),
        );
        let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &leap_16_entry("foo"),
                None,
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        let (_, _local, target, _) = worker
            .gitea_changelog_outcome(
                &plan,
                &gateway,
                "scarabeus_iv",
                "foo",
                "foo-leap-16.0",
                "pool",
                "slfo-1.2",
                &listing,
            )
            .unwrap();
        let target = target.expect("spec-only pool base snapshot retained");
        assert_eq!(
            target.files.get("foo.spec"),
            Some(&changelog_spec("3.0")),
            "{target:?}"
        );
    }

    #[test]
    fn changelog_outcome_case_variant_stem_changes_reads() {
        // The branch listing carries `foo.CHANGES`: the listing
        // predicate reads it into the snapshot, so the stem
        // check must accept the same spelling instead of
        // discarding the snapshot as changeless.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        let branch_spec = changelog_spec("2.0");
        let branch_changes = changelog_branch_changes(None);
        let mut listing = gate_tree_files_for(&branch_spec, &branch_changes);
        listing.remove("foo.changes");
        listing.insert("foo.CHANGES".to_string(), obs_content_md5(&branch_changes));
        for (project, name, text) in [
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo.spec",
                branch_spec.clone(),
            ),
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo.CHANGES",
                branch_changes.clone(),
            ),
            ("devel:languages:python", "foo.spec", changelog_spec("1.9")),
            (
                "devel:languages:python",
                "foo.changes",
                changelog_target_changes(),
            ),
        ] {
            gateway.source_file_by_key.insert(
                (project.to_string(), "foo".to_string(), name.to_string()),
                text,
            );
        }
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
            )
            .unwrap();
        let (_, local, _target, _) = worker
            .changelog_outcome(
                &plan,
                &gateway,
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "foo",
                Some(("devel:languages:python", "foo")),
                &listing,
            )
            .unwrap();
        let local = local.expect("case-variant stem changes snapshot");
        assert_eq!(
            local.files.get("foo.CHANGES"),
            Some(&branch_changes),
            "{local:?}"
        );
    }

    #[test]
    fn changelog_outcome_renamed_target_spec_and_listing_failures() {
        // The target package's spec stands under a renamed
        // file: the target listing names it, so the snapshot
        // carries it and the comparison judges. A failed
        // target listing (auth or server) propagates instead
        // of silently narrowing the snapshot to Unknown; a
        // missing target package is a new package.
        let dry = DryRun::new(true);
        let branch_spec = changelog_spec("2.0");
        let branch_changes = changelog_branch_changes(None);
        let listing = gate_tree_files_for(&branch_spec, &branch_changes);
        let renamed_spec = changelog_spec("1.9");
        let setup = |gateway: &mut FakeObsGateway| {
            for (project, name, text) in [
                (
                    "home:scarabeus_iv:branches:foo-2.0",
                    "foo.spec",
                    branch_spec.clone(),
                ),
                (
                    "home:scarabeus_iv:branches:foo-2.0",
                    "foo.changes",
                    branch_changes.clone(),
                ),
                (
                    "devel:languages:python",
                    "renamed.spec",
                    renamed_spec.clone(),
                ),
                (
                    "devel:languages:python",
                    "renamed.changes",
                    changelog_target_changes(),
                ),
            ] {
                gateway.source_file_by_key.insert(
                    (project.to_string(), "foo".to_string(), name.to_string()),
                    text,
                );
            }
            gateway.source_files_by_key.insert(
                ("devel:languages:python".to_string(), "foo".to_string()),
                BTreeMap::from([
                    ("renamed.spec".to_string(), obs_content_md5(&renamed_spec)),
                    (
                        "renamed.changes".to_string(),
                        obs_content_md5(&changelog_target_changes()),
                    ),
                ]),
            );
        };
        let executor = DryRunExecutor;
        let mut gateway = gateway_for_foo("1.9", false);
        setup(&mut gateway);
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
            )
            .unwrap();
        let (_, _local, target, target_listing) = worker
            .changelog_outcome(
                &plan,
                &gateway,
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "foo",
                Some(("devel:languages:python", "foo")),
                &listing,
            )
            .unwrap();
        // The target listing rides back for the signing
        // guard: the same pinned snapshot, read once.
        match target_listing {
            Some(TargetListingRead::Present(listing)) => {
                assert!(listing.contains_key("renamed.spec"), "{listing:?}");
            }
            other => panic!("expected present target listing, got {other:?}"),
        }
        let target = target.expect("renamed target snapshot");
        assert_eq!(
            target.files.get("renamed.spec"),
            Some(&renamed_spec),
            "{target:?}"
        );
        for kind in [ErrorKind::AuthFailed, ErrorKind::ServerError] {
            let mut gateway = gateway_for_foo("1.9", false);
            setup(&mut gateway);
            gateway.source_files_err_by_key.insert(
                ("devel:languages:python".to_string(), "foo".to_string()),
                GeectlError::new(kind, "boom"),
            );
            let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
            let err = worker
                .changelog_outcome(
                    &plan,
                    &gateway,
                    "home:scarabeus_iv:branches:foo-2.0",
                    "foo",
                    "foo",
                    Some(("devel:languages:python", "foo")),
                    &listing,
                )
                .unwrap_err();
            assert_eq!(err.kind(), kind);
        }
        // Missing target package: no target snapshot, no error.
        let mut gateway = gateway_for_foo("1.9", false);
        setup(&mut gateway);
        gateway.source_files_err_by_key.insert(
            ("devel:languages:python".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway
            .source_file_by_key
            .retain(|(project, _, _), _| project != "devel:languages:python");
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let (_, _local, target, target_listing) = worker
            .changelog_outcome(
                &plan,
                &gateway,
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "foo",
                Some(("devel:languages:python", "foo")),
                &listing,
            )
            .unwrap();
        assert!(target.is_none());
        // Missing stays missing for the signing guard:
        // proven-empty, never re-read as unknown.
        assert_eq!(target_listing, Some(TargetListingRead::Missing));
    }

    #[test]
    fn gitea_changelog_outcome_base_tree_failure_propagates() {
        // Gitea arm: a failed base tree read propagates; only
        // a missing base reads as no base snapshot.
        let dry = DryRun::new(true);
        let branch_spec = changelog_spec("1.9");
        let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
        let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
        let executor = DryRunExecutor;
        for (kind, propagates) in [
            (ErrorKind::AuthFailed, true),
            (ErrorKind::ServerError, true),
            (ErrorKind::NotFound, false),
        ] {
            let mut gateway = gateway_for_leap_16_foo();
            gateway.gitea_file_by_key.insert(
                (
                    "scarabeus_iv".to_string(),
                    "foo".to_string(),
                    "foo-leap-16.0".to_string(),
                    "foo.spec".to_string(),
                ),
                branch_spec.clone(),
            );
            gateway.gitea_file_by_key.insert(
                (
                    "scarabeus_iv".to_string(),
                    "foo".to_string(),
                    "foo-leap-16.0".to_string(),
                    "foo.changes".to_string(),
                ),
                branch_changes.clone(),
            );
            gateway.gitea_branch_files = Err(GeectlError::new(kind, "boom"));
            let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
            let plan = worker
                .build_plan(
                    &leap_16_entry("foo"),
                    None,
                    None,
                    Some("home:scarabeus_iv".to_string()),
                )
                .unwrap();
            let outcome = worker.gitea_changelog_outcome(
                &plan,
                &gateway,
                "scarabeus_iv",
                "foo",
                "foo-leap-16.0",
                "pool",
                "slfo-1.2",
                &listing,
            );
            if propagates {
                assert_eq!(outcome.unwrap_err().kind(), kind);
            } else {
                // A missing base rides back as missing for
                // the signing guard: proven-empty there.
                let (_, _, _, base_listing) = outcome.unwrap();
                assert_eq!(base_listing, Some(TargetListingRead::Missing));
            }
        }
    }

    #[test]
    fn downgrade_authorized_wiring_is_exact() {
        // The worker changelog-override wiring: only the
        // exact recorded pair authorizes, an unknown beside
        // an allowed downgrade does not, and the epoch-bump
        // sibling authorizes through the same entry.
        let dry = DryRun::new(true);
        let executor = DryRunExecutor;
        let gateway = FakeObsGateway::new();
        let entry = crate::config::DowngradeOverride {
            package: "foo".to_string(),
            target_project: "devel:languages:python".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        };
        let snapshot = |spec: String| PackageSnapshot {
            files: BTreeMap::from([("foo.spec".to_string(), spec)]),
        };
        let local = snapshot(changelog_spec("1.0"));
        let target = snapshot(changelog_spec("2.0"));
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_downgrade_overrides(std::slice::from_ref(&entry));
        assert!(worker.downgrade_authorized(
            "foo",
            &local,
            Some(&target),
            Some("devel:languages:python"),
        ));
        assert!(!worker.downgrade_authorized(
            "bar",
            &local,
            Some(&target),
            Some("devel:languages:python"),
        ));
        assert!(!worker.downgrade_authorized(
            "foo",
            &local,
            Some(&target),
            Some("openSUSE:Factory"),
        ));
        let bare = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert!(!bare.downgrade_authorized(
            "foo",
            &local,
            Some(&target),
            Some("devel:languages:python"),
        ));
        // An unjudgeable second spec beside the allowed
        // downgrade: no authorization.
        let mut local_unknown = local.clone();
        local_unknown.files.insert(
            "bar.spec".to_string(),
            "Name: bar\nRelease: 0\n".to_string(),
        );
        let mut target_unknown = target.clone();
        target_unknown
            .files
            .insert("bar.spec".to_string(), changelog_spec("2.0"));
        assert!(!worker.downgrade_authorized(
            "foo",
            &local_unknown,
            Some(&target_unknown),
            Some("devel:languages:python"),
        ));
        // Epoch-bump sibling through the same wiring.
        let mut bump_entry = entry.clone();
        bump_entry.filed_evr = "1:1.0-0".to_string();
        let bumped = snapshot("Name: foo\nEpoch: 1\nVersion: 1.0\nRelease: 0\n".to_string());
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_downgrade_overrides(std::slice::from_ref(&bump_entry));
        assert!(worker.downgrade_authorized(
            "foo",
            &bumped,
            Some(&target),
            Some("devel:languages:python"),
        ));
    }

    #[test]
    fn run_live_missing_audit_escalates_naming_adversarial_audit() {
        // A completed executor attesting a clean GO cannot file
        // live when the daemon grader is unavailable: the
        // adversarial-audit leg stays NOT-PROVEN and the run
        // escalates naming it — a forged or self-attested GO
        // never substitutes for the daemon-run grader.
        struct NoAuditExecutor;
        impl UpdateExecutor for NoAuditExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps {
                        adversarial_audit: false,
                        ..CompletedSteps::all()
                    },
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.source_files = Ok(gate_tree_files_for(
            &changelog_spec("2.0"),
            &changelog_branch_changes(None),
        ));
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes(None),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_devel_base_listing(&mut gateway);
        let executor = NoAuditExecutor;
        let unavailable = crate::grader::UnavailableGrader::new("test: no grader");
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_daemon_grader(&unavailable);
        let mut queue = test_queue();
        queue
            .add(entry("foo"), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry("foo"), &mut queue) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("adversarial-audit"),
                    "escalation names the unproven audit leg: {reason}"
                );
            }
            other => panic!("expected Escalated on the missing audit, got {other:?}"),
        }
    }

    #[test]
    fn run_live_valid_rewrite_stamps_fixture_tree() {
        // A valid non-template rewrite (the branch entry carries
        // a detail line the plan entry lacks) files, and the
        // stamp binds exactly the fixture tree the gate
        // validated — not some other tree.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        let listing = gate_tree_files_for(&changelog_spec("2.0"), &changelog_branch_changes(None));
        gateway.source_files = Ok(listing.clone());
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes(None),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_devel_base_listing(&mut gateway);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut queue = test_queue();
        queue
            .add(entry("foo"), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry("foo"), &mut queue) {
            WorkerOutcome::ReadyToFile { filing, .. } => {
                assert_eq!(
                    filing.tree,
                    QueueEntry::gate_tree_key(&listing),
                    "the stamp binds the validated fixture tree"
                );
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
    }

    /// An executor claiming every step: the forged GREEN claim
    /// the daemon gate must recompute from its own evidence.
    struct AllStepsExecutor;
    impl UpdateExecutor for AllStepsExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
            ))
        }

        fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
            // Fake confirmer: this stub spawns no container,
            // so no orphan stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }

    /// The clean Factory branch fixture the forged-claim
    /// probes mutate one daemon leg at a time: listing and
    /// snapshot bytes agree, the target snapshot judges, and
    /// only the mutated leg can redden the run.
    fn forged_claim_gateway() -> FakeObsGateway {
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.source_files = Ok(gate_tree_files_for(
            &changelog_spec("2.0"),
            &changelog_branch_changes(None),
        ));
        can_devel_base_listing(&mut gateway);
        for (project, name, text) in [
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo.spec",
                changelog_spec("2.0"),
            ),
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo.changes",
                changelog_branch_changes(None),
            ),
            ("devel:languages:python", "foo.spec", changelog_spec("1.9")),
            (
                "devel:languages:python",
                "foo.changes",
                changelog_target_changes(),
            ),
        ] {
            gateway.source_file_by_key.insert(
                (project.to_string(), "foo".to_string(), name.to_string()),
                text,
            );
        }
        gateway
    }

    fn run_forged_claim(worker: &Worker<'_>, dry: &DryRun) -> WorkerOutcome {
        let mut queue = test_queue();
        queue
            .add(entry("foo"), DedupChecks::none(), dry)
            .expect("queue add");
        worker.run(&entry("foo"), &mut queue)
    }

    #[test]
    fn run_forged_claim_daemon_failed_build_escalates() {
        // Full claim, daemon build-state read settled-failed
        // for the branch project/package: RED naming the build
        // legs, and the read addressed the candidate pair —
        // the fake's default green cell never decides.
        let dry = DryRun::new(false);
        let mut gateway = forged_claim_gateway();
        gateway.build_results_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
            ),
            Ok(build_matrix(
                "home:scarabeus_iv:branches:foo-2.0",
                "openSUSE_Factory",
                "foo",
                "failed",
            )),
        );
        let executor = AllStepsExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match run_forged_claim(&worker, &dry) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("RED"), "{reason}");
                assert!(reason.contains("build-summary"), "{reason}");
                assert!(reason.contains("rpmspec"), "{reason}");
            }
            other => panic!("expected Escalated on daemon-failed build, got {other:?}"),
        }
        assert!(
            gateway.build_results_calls.borrow().contains(&(
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
            )),
            "build read addressed the candidate project/package: {:?}",
            gateway.build_results_calls.borrow()
        );
    }

    #[test]
    fn run_forged_claim_rewriting_spec_cleaner_escalates() {
        // Full claim, injected daemon spec-cleaner would
        // rewrite the snapshot spec: RED naming the cleaner
        // family. The injected runner is the daemon leg; the
        // test-support clean default never decides here.
        struct RewritingCleaner;
        impl SpecCleanerRunner for RewritingCleaner {
            fn check(&self, _spec_name: &str, _spec_text: &str) -> CheckOutcome {
                CheckOutcome::Fail {
                    reason: "would rewrite".to_string(),
                }
            }
        }
        let dry = DryRun::new(false);
        let gateway = forged_claim_gateway();
        let executor = AllStepsExecutor;
        let cleaner = RewritingCleaner;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_spec_cleaner_runner(&cleaner);
        match run_forged_claim(&worker, &dry) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("RED"), "{reason}");
                assert!(reason.contains("spec-cleaner"), "{reason}");
                assert!(reason.contains("patch-tags"), "{reason}");
            }
            other => panic!("expected Escalated on rewriting cleaner, got {other:?}"),
        }
    }

    #[test]
    fn run_forged_claim_unresolved_source_escalates() {
        // Full claim, branch listing carries no tarball the
        // spec sources: the daemon source validator fails the
        // run RED despite the claim.
        let dry = DryRun::new(false);
        let mut gateway = forged_claim_gateway();
        let mut listing =
            gate_tree_files_for(&changelog_spec("2.0"), &changelog_branch_changes(None));
        listing.remove("foo-2.0.tar.gz");
        gateway.source_files = Ok(listing);
        let executor = AllStepsExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match run_forged_claim(&worker, &dry) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("RED"), "{reason}");
                assert!(reason.contains("source_validator"), "{reason}");
            }
            other => panic!("expected Escalated on unresolved source, got {other:?}"),
        }
    }

    #[test]
    fn run_gate_computes_url_source_evidence_once() {
        // The non-grader outcomes are computed once and the
        // decided grader leg replaces the placeholder entry:
        // the source leg's URL download runs one batch for
        // the whole gate, never a second fresh-budget batch
        // for the final verdict.
        struct CountingDownloader {
            calls: std::sync::atomic::AtomicUsize,
            md5: String,
        }
        impl geectl::local_build::UrlDownloader for CountingDownloader {
            fn download_urls(
                &self,
                _workdir: &std::path::Path,
                urls: &[String],
            ) -> Result<
                Vec<geectl::local_build::ServiceUrlOutcome>,
                opensuse_source_validator::error::Error,
            > {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(urls
                    .iter()
                    .map(|_| geectl::local_build::ServiceUrlOutcome::Downloaded {
                        md5: self.md5.clone(),
                        size: 1,
                    })
                    .collect())
            }
        }
        let dry = DryRun::new(false);
        let spec =
            changelog_spec("2.0").replace("foo-2.0.tar.gz", "https://example.com/foo-2.0.tar.gz");
        let mut gateway = forged_claim_gateway();
        gateway.source_files = Ok(gate_tree_files_for(&spec, &changelog_branch_changes(None)));
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            spec,
        );
        let downloader = CountingDownloader {
            calls: std::sync::atomic::AtomicUsize::new(0),
            md5: obs_content_md5("tarball:foo-2.0.tar.gz"),
        };
        let executor = AllStepsExecutor;
        let mut worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        worker.url_downloader = Some(&downloader);
        match run_forged_claim(&worker, &dry) {
            WorkerOutcome::ReadyToFile { .. } => {}
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
        assert_eq!(
            downloader.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one URL download batch for the whole gate"
        );
    }

    fn abi_binary(name: &str, sonames: &[&str], arch: &str) -> crate::gates::BinaryAbi {
        crate::gates::BinaryAbi {
            name: name.to_string(),
            filename: format!("{name}-1.9-1.{arch}.rpm"),
            sonames: sonames.iter().map(|s| s.to_string()).collect(),
            obsoletes: Vec::new(),
            evr: Some("1.9-1".to_string()),
            arch: arch.to_string(),
        }
    }

    type MatrixCell<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

    fn matrix_cells(project: &str, cells: &[MatrixCell<'_>]) -> geectl::obs::BuildResults {
        geectl::obs::BuildResults {
            state: None,
            results: cells
                .iter()
                .map(|(repository, arch, statuses)| geectl::obs::BuildResult {
                    project: project.to_string(),
                    repository: repository.to_string(),
                    arch: arch.to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: statuses
                        .iter()
                        .map(|(package, code)| geectl::obs::PackageBuildStatus {
                            package: package.to_string(),
                            code: code.to_string(),
                            details: None,
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    #[test]
    fn run_soname_abi_branch_standard_earns_no_credit_factory_judged() {
        // The branch project carries both its own `standard`
        // (soname kept there) and the Factory arm (soname
        // dropped): only the Factory arm is credited, so the
        // leg fails RED and `standard` is never read.
        let dry = DryRun::new(false);
        let mut gateway = forged_claim_gateway();
        let branch = "home:scarabeus_iv:branches:foo-2.0";
        gateway.build_results_by_key.insert(
            (branch.to_string(), "foo".to_string()),
            Ok(matrix_cells(
                branch,
                &[
                    ("standard", "x86_64", &[("foo", "succeeded")]),
                    ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
                ],
            )),
        );
        gateway.binary_abi_by_key.insert(
            (
                branch.to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )])),
        );
        gateway.binary_abi_by_key.insert(
            (
                branch.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Ok(Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.2()(64bit)"],
                "x86_64",
            )])),
        );
        gateway.binary_abi_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
            ])),
        );
        let executor = AllStepsExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match run_forged_claim(&worker, &dry) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("RED"), "{reason}");
                assert!(reason.contains("soname-abi"), "{reason}");
            }
            other => panic!("expected Escalated on the Factory-arm soname drop, got {other:?}"),
        }
        assert!(
            !gateway.binary_abi_calls.borrow().contains(&(
                branch.to_string(),
                "foo".to_string(),
                "standard".to_string()
            )),
            "branch standard never read: {:?}",
            gateway.binary_abi_calls.borrow()
        );
    }

    #[test]
    fn run_soname_abi_multibuild_and_excluded_arch_cells_still_judge() {
        // Main package succeeded on x86_64 with a failed
        // flavor beside it and excluded on aarch64: the
        // flavor and excluded cells are skipped, the judged
        // arch keeps the soname, previous-only arches do not
        // dead-leg the filing.
        let dry = DryRun::new(false);
        let mut gateway = forged_claim_gateway();
        let branch = "home:scarabeus_iv:branches:foo-2.0";
        gateway.build_results_by_key.insert(
            (branch.to_string(), "foo".to_string()),
            Ok(matrix_cells(
                branch,
                &[
                    (
                        "openSUSE_Factory",
                        "x86_64",
                        &[("foo", "succeeded"), ("foo:flavor", "failed")],
                    ),
                    ("openSUSE_Factory", "aarch64", &[("foo", "excluded")]),
                ],
            )),
        );
        gateway.binary_abi_by_key.insert(
            (
                branch.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Ok(Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )])),
        );
        gateway.binary_abi_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "s390x"),
            ])),
        );
        let executor = AllStepsExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match run_forged_claim(&worker, &dry) {
            WorkerOutcome::ReadyToFile { .. } => {}
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
    }

    #[test]
    fn run_soname_abi_removal_allow_from_package_override() {
        // The Factory arm drops the soname with no version
        // bump: RED by default, ReadyToFile only when the
        // judged package's own override names the exact
        // removed soname. Another package's allow entry
        // exempts nothing here.
        let dry = DryRun::new(false);
        let branch = "home:scarabeus_iv:branches:foo-2.0";
        let gateway_with_drop = || {
            let mut gateway = forged_claim_gateway();
            gateway.build_results_by_key.insert(
                (branch.to_string(), "foo".to_string()),
                Ok(matrix_cells(
                    branch,
                    &[("openSUSE_Factory", "x86_64", &[("foo", "succeeded")])],
                )),
            );
            gateway.binary_abi_by_key.insert(
                (
                    branch.to_string(),
                    "foo".to_string(),
                    "openSUSE_Factory".to_string(),
                ),
                Ok(Some(vec![abi_binary("libfoo1", &[], "x86_64")])),
            );
            gateway.binary_abi_by_key.insert(
                (
                    "openSUSE:Factory".to_string(),
                    "foo".to_string(),
                    "standard".to_string(),
                ),
                Ok(Some(vec![abi_binary(
                    "libfoo1",
                    &["libfoo.so.1()(64bit)"],
                    "x86_64",
                )])),
            );
            gateway
        };
        let override_for = |package: &str| crate::config::PackageOverride {
            package: package.to_string(),
            track: None,
            pin: None,
            lockstep_with: None,
            skip: None,
            source_binaries_allow: Vec::new(),
            soname_removal_allow: vec!["libfoo.so.1()(64bit)".to_string()],
        };
        let executor = AllStepsExecutor;
        let gateway = gateway_with_drop();
        let overrides = vec![override_for("foo")];
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_package_overrides(&overrides);
        match run_forged_claim(&worker, &dry) {
            WorkerOutcome::ReadyToFile { .. } => {}
            other => panic!("expected ReadyToFile with the exact allow, got {other:?}"),
        }
        let gateway = gateway_with_drop();
        let overrides = vec![override_for("bar")];
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_package_overrides(&overrides);
        match run_forged_claim(&worker, &dry) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("soname-abi"), "{reason}");
            }
            other => panic!("expected Escalated for another package's allow, got {other:?}"),
        }
    }

    const LEG_BRANCH: &str = "home:alice:branches:foo-2.0";

    fn pin_abi(
        gateway: &mut FakeObsGateway,
        project: &str,
        repository: &str,
        surface: Option<Vec<crate::gates::BinaryAbi>>,
    ) {
        gateway.binary_abi_by_key.insert(
            (
                project.to_string(),
                "foo".to_string(),
                repository.to_string(),
            ),
            Ok(surface),
        );
    }

    fn leg(
        gateway: &FakeObsGateway,
        matrix: &geectl::obs::BuildResults,
        maintenance: bool,
        specified: Option<&str>,
        previous_projects: &[&str],
    ) -> Result<CheckOutcome, GeectlError> {
        let previous: Vec<String> = previous_projects.iter().map(|p| p.to_string()).collect();
        let matrix = BuildMatrix::new(LEG_BRANCH, matrix.clone());
        soname_and_symbol_legs(
            gateway,
            Some(&matrix),
            "foo",
            "foo",
            maintenance,
            specified,
            &previous,
            &[],
        )
        .map(|(soname, _symbols)| soname)
    }

    fn settled_matrix(repositories: &[(&str, &str)]) -> geectl::obs::BuildResults {
        let cells: Vec<MatrixCell<'_>> = repositories
            .iter()
            .map(|(repository, arch)| (*repository, *arch, &[("foo", "succeeded")][..]))
            .collect();
        matrix_cells(LEG_BRANCH, &cells)
    }

    fn symbol_surface_fixture(symbols: &[&str]) -> crate::abi_symbols::SymbolSurface {
        crate::abi_symbols::SymbolSurface {
            binaries: 1,
            arches: ["x86_64".to_string()].into_iter().collect(),
            entries: vec![crate::abi_symbols::SonameSymbols {
                soname: "libfoo.so.1(64bit)".to_string(),
                arch: "x86_64".to_string(),
                symbols: symbols.iter().map(|symbol| symbol.to_string()).collect(),
            }],
            ..crate::abi_symbols::SymbolSurface::default()
        }
    }

    #[test]
    fn symbol_leg_notes_removal_beside_soname_pass_and_skips_new_package_downloads() {
        // The soname is retained (soname-abi Pass) but an
        // exported symbol is gone: abi-symbols records the
        // Note naming it, never a Fail. A new package
        // passes both legs and downloads nothing.
        let matrix = settled_matrix(&[("openSUSE_Factory", "x86_64")]);
        let build_matrix = BuildMatrix::new(LEG_BRANCH, matrix);
        let previous = vec!["openSUSE:Factory".to_string()];
        let run = |gateway: &FakeObsGateway| {
            soname_and_symbol_legs(
                gateway,
                Some(&build_matrix),
                "foo",
                "foo",
                false,
                None,
                &previous,
                &[],
            )
            .unwrap()
        };
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_symbols_by_key.insert(
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_baz"])),
        );
        gateway.binary_symbols_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
        );
        let (soname, symbols) = run(&gateway);
        assert_eq!(soname, CheckOutcome::Pass);
        match symbols {
            CheckOutcome::Note { detail } => {
                assert!(detail.contains("libfoo.so.1(64bit)"), "{detail}");
                assert!(detail.contains("foo_bar"), "{detail}");
            }
            other => panic!("expected abi-symbols Note, got {other:?}"),
        }
        assert_eq!(gateway.binary_symbols_calls.borrow().len(), 2);

        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(&mut gateway, "openSUSE:Factory", "standard", None);
        let (soname, symbols) = run(&gateway);
        assert_eq!(soname, CheckOutcome::Pass);
        assert_eq!(symbols, CheckOutcome::Pass);
        assert!(
            gateway.binary_symbols_calls.borrow().is_empty(),
            "new package downloads nothing: {:?}",
            gateway.binary_symbols_calls.borrow()
        );
    }

    #[test]
    fn symbol_leg_no_retained_soname_overlap_downloads_nothing() {
        // A bumped soname retains nothing to compare: the
        // warning leg Passes (the soname leg owns the bump)
        // and downloads neither side.
        let matrix = BuildMatrix::new(
            LEG_BRANCH,
            settled_matrix(&[("openSUSE_Factory", "x86_64")]),
        );
        let previous = vec!["openSUSE:Factory".to_string()];
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo2",
                &["libfoo.so.2()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        let (_soname, symbols) = soname_and_symbol_legs(
            &gateway,
            Some(&matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap();
        assert_eq!(symbols, CheckOutcome::Pass);
        assert!(
            gateway.binary_symbols_calls.borrow().is_empty(),
            "no overlap downloads nothing: {:?}",
            gateway.binary_symbols_calls.borrow()
        );
    }

    #[test]
    fn symbol_leg_downloads_only_common_arch_retained_binaries() {
        // Candidate settled x86_64+aarch64, previous carries
        // x86_64+ppc64le: only the common-arch retained
        // binaries download, on either side.
        let matrix = BuildMatrix::new(
            LEG_BRANCH,
            settled_matrix(&[
                ("openSUSE_Factory", "x86_64"),
                ("openSUSE_Factory", "aarch64"),
            ]),
        );
        let previous = vec!["openSUSE:Factory".to_string()];
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            ]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
            ]),
        );
        gateway.binary_symbols_by_key.insert(
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar"])),
        );
        gateway.binary_symbols_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar"])),
        );
        let (_soname, symbols) = soname_and_symbol_legs(
            &gateway,
            Some(&matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap();
        assert_eq!(symbols, CheckOutcome::Pass);
        let calls = gateway.binary_symbols_calls.borrow();
        assert_eq!(calls.len(), 2, "{calls:?}");
        for call in calls.iter() {
            assert_eq!(
                call.3,
                vec![("x86_64".to_string(), "libfoo1-1.9-1.x86_64.rpm".to_string())],
                "only the common arch downloads: {call:?}"
            );
        }
    }

    #[test]
    fn symbol_leg_duplicate_spellings_download_each_note_once() {
        // Two credited spellings are two physical
        // repositories whose surfaces can differ, and two
        // shipped projects likewise: the identical filename
        // downloads once per repository/project, never
        // reused across them, and the removal Note still
        // records once.
        let matrix = BuildMatrix::new(
            LEG_BRANCH,
            settled_matrix(&[
                ("openSUSE_Factory", "x86_64"),
                ("openSUSE_Tumbleweed", "x86_64"),
            ]),
        );
        // Two shipped projects carrying the identical
        // previous filename download each project's own.
        let previous = vec![
            "openSUSE:Factory".to_string(),
            "openSUSE:Factory:Update".to_string(),
        ];
        let mut gateway = FakeObsGateway::new();
        for repository in ["openSUSE_Factory", "openSUSE_Tumbleweed"] {
            pin_abi(
                &mut gateway,
                LEG_BRANCH,
                repository,
                Some(vec![abi_binary(
                    "libfoo1",
                    &["libfoo.so.1()(64bit)"],
                    "x86_64",
                )]),
            );
            gateway.binary_symbols_by_key.insert(
                (
                    LEG_BRANCH.to_string(),
                    "foo".to_string(),
                    repository.to_string(),
                ),
                Ok(symbol_surface_fixture(&["foo_baz"])),
            );
        }
        for project in ["openSUSE:Factory", "openSUSE:Factory:Update"] {
            pin_abi(
                &mut gateway,
                project,
                "standard",
                Some(vec![abi_binary(
                    "libfoo1",
                    &["libfoo.so.1()(64bit)"],
                    "x86_64",
                )]),
            );
            gateway.binary_symbols_by_key.insert(
                (
                    project.to_string(),
                    "foo".to_string(),
                    "standard".to_string(),
                ),
                Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
            );
        }
        let (_soname, symbols) = soname_and_symbol_legs(
            &gateway,
            Some(&matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap();
        match symbols {
            CheckOutcome::Note { detail } => {
                assert_eq!(
                    detail.matches("exported symbol(s) removed").count(),
                    1,
                    "{detail}"
                );
            }
            other => panic!("expected Note, got {other:?}"),
        }
        assert_eq!(
            gateway.binary_symbols_calls.borrow().len(),
            4,
            "each previous project and each credited spelling downloads its own: {:?}",
            gateway.binary_symbols_calls.borrow()
        );
    }

    #[test]
    fn symbol_leg_same_filename_spellings_judge_their_own_symbols() {
        // The same RPM filename in two credited spellings
        // (two physical repositories) can carry different
        // bytes: the spelling whose build dropped the
        // symbol notes the removal even though the other
        // spelling retained it, and each spelling
        // downloads its own RPM.
        let matrix = BuildMatrix::new(
            LEG_BRANCH,
            settled_matrix(&[
                ("openSUSE_Factory", "x86_64"),
                ("openSUSE_Tumbleweed", "x86_64"),
            ]),
        );
        let previous = vec!["openSUSE:Factory".to_string()];
        let mut gateway = FakeObsGateway::new();
        for (repository, symbols) in [
            ("openSUSE_Factory", &["foo_bar", "foo_baz"][..]),
            ("openSUSE_Tumbleweed", &["foo_baz"][..]),
        ] {
            pin_abi(
                &mut gateway,
                LEG_BRANCH,
                repository,
                Some(vec![abi_binary(
                    "libfoo1",
                    &["libfoo.so.1()(64bit)"],
                    "x86_64",
                )]),
            );
            gateway.binary_symbols_by_key.insert(
                (
                    LEG_BRANCH.to_string(),
                    "foo".to_string(),
                    repository.to_string(),
                ),
                Ok(symbol_surface_fixture(symbols)),
            );
        }
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_symbols_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
        );
        let (_soname, symbols) = soname_and_symbol_legs(
            &gateway,
            Some(&matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap();
        match symbols {
            CheckOutcome::Note { detail } => {
                assert!(detail.contains("foo_bar"), "{detail}");
            }
            other => panic!("expected Note from the dropping spelling, got {other:?}"),
        }
        assert_eq!(
            gateway.binary_symbols_calls.borrow().len(),
            3,
            "previous once, each spelling its own download: {:?}",
            gateway.binary_symbols_calls.borrow()
        );
    }

    #[test]
    fn symbol_leg_same_filename_previous_projects_judge_their_own_symbols() {
        // The same previous filename in two shipped
        // projects (release beside update) can carry
        // different symbol sets: both download, and the
        // differing sets read ambiguous/Unknown rather
        // than the first project's set judging for both.
        let matrix = BuildMatrix::new(
            LEG_BRANCH,
            settled_matrix(&[("openSUSE_Factory", "x86_64")]),
        );
        let previous = vec![
            "openSUSE:Factory".to_string(),
            "openSUSE:Factory:Update".to_string(),
        ];
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_symbols_by_key.insert(
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
        );
        for (project, symbols) in [
            ("openSUSE:Factory", &["foo_bar"][..]),
            ("openSUSE:Factory:Update", &["foo_baz"][..]),
        ] {
            pin_abi(
                &mut gateway,
                project,
                "standard",
                Some(vec![abi_binary(
                    "libfoo1",
                    &["libfoo.so.1()(64bit)"],
                    "x86_64",
                )]),
            );
            gateway.binary_symbols_by_key.insert(
                (
                    project.to_string(),
                    "foo".to_string(),
                    "standard".to_string(),
                ),
                Ok(symbol_surface_fixture(symbols)),
            );
        }
        let (_soname, symbols) = soname_and_symbol_legs(
            &gateway,
            Some(&matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap();
        assert!(
            matches!(symbols, CheckOutcome::Unknown { .. }),
            "differing previous sets read Unknown: {symbols:?}"
        );
        assert_eq!(
            gateway.binary_symbols_calls.borrow().len(),
            3,
            "each previous project its own download, candidate once: {:?}",
            gateway.binary_symbols_calls.borrow()
        );
    }

    #[test]
    fn symbol_leg_note_keeps_unknown_beside_it() {
        // A partial candidate surface (settled aarch64
        // missing) is Unknown beside the proven removal on
        // x86_64: the Note keeps both.
        let matrix = BuildMatrix::new(
            LEG_BRANCH,
            settled_matrix(&[
                ("openSUSE_Factory", "x86_64"),
                ("openSUSE_Factory", "aarch64"),
            ]),
        );
        let previous = vec!["openSUSE:Factory".to_string()];
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_symbols_by_key.insert(
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_baz"])),
        );
        gateway.binary_symbols_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
        );
        let (_soname, symbols) = soname_and_symbol_legs(
            &gateway,
            Some(&matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap();
        match symbols {
            CheckOutcome::Note { detail } => {
                assert!(detail.contains("foo_bar"), "{detail}");
                assert!(detail.contains("partial surface"), "{detail}");
            }
            other => panic!("expected Note, got {other:?}"),
        }
    }

    #[test]
    fn symbol_leg_aggregate_download_bound_is_unjudgeable() {
        // Past the leg-wide unique-download bound the leg
        // downloads nothing and reads Unknown, never an
        // unbounded download loop or a truncated Pass.
        let matrix = BuildMatrix::new(
            LEG_BRANCH,
            settled_matrix(&[("openSUSE_Factory", "x86_64")]),
        );
        let previous = vec!["openSUSE:Factory".to_string()];
        let binaries: Vec<crate::gates::BinaryAbi> = (0..1_025)
            .map(|index| {
                abi_binary(
                    &format!("libfoo{index}"),
                    &[&format!("libfoo{index}.so.1()(64bit)")],
                    "x86_64",
                )
            })
            .collect();
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(binaries.clone()),
        );
        pin_abi(&mut gateway, "openSUSE:Factory", "standard", Some(binaries));
        let (_soname, symbols) = soname_and_symbol_legs(
            &gateway,
            Some(&matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap();
        assert!(
            matches!(symbols, CheckOutcome::Unknown { .. }),
            "bound excess reads Unknown: {symbols:?}"
        );
        assert!(
            gateway.binary_symbols_calls.borrow().is_empty(),
            "bound excess downloads nothing: {:?}",
            gateway.binary_symbols_calls.borrow().len()
        );
    }

    #[test]
    fn symbol_leg_download_byte_bound_stops_further_downloads() {
        // Once the leg byte budget is spent on the previous
        // side, the candidate RPM is not downloaded and the
        // comparison reads Unknown naming the bound.
        let matrix = BuildMatrix::new(
            LEG_BRANCH,
            settled_matrix(&[("openSUSE_Factory", "x86_64")]),
        );
        let previous = vec!["openSUSE:Factory".to_string()];
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        let mut previous_surface = symbol_surface_fixture(&["foo_bar"]);
        previous_surface.downloaded_bytes = crate::abi_symbols::MAX_LEG_DOWNLOAD_BYTES;
        gateway.binary_symbols_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(previous_surface),
        );
        gateway.binary_symbols_by_key.insert(
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar"])),
        );
        let (_soname, symbols) = soname_and_symbol_legs(
            &gateway,
            Some(&matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap();
        match symbols {
            CheckOutcome::Unknown { reason } => {
                assert!(reason.contains("download/extracted byte bound"), "{reason}");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
        assert_eq!(
            gateway.binary_symbols_calls.borrow().len(),
            1,
            "candidate not downloaded past the byte bound: {:?}",
            gateway.binary_symbols_calls.borrow()
        );
    }

    #[test]
    fn symbol_downloads_bound_reasons_keys_and_cache_across_the_leg() {
        // Byte-budget exhaustion with more than 64
        // remaining binary/soname reasons: retained
        // reasons and judged keys stay within their bounds
        // and the omitted scopes ride the summary, never
        // one retained reason per remaining pair.
        let gateway = FakeObsGateway::new();
        let binaries: Vec<crate::gates::BinaryAbi> = (0..200)
            .map(|index| {
                abi_binary(
                    &format!("libfoo{index}"),
                    &[&format!("libfoo{index}.so.1()(64bit)")],
                    "x86_64",
                )
            })
            .collect();
        let mut downloads = SymbolDownloads {
            spent_bytes: MAX_LEG_DOWNLOAD_BYTES,
            ..SymbolDownloads::default()
        };
        let union = downloads
            .surface(&gateway, false, "proj", "foo", "standard", &binaries)
            .unwrap();
        assert!(
            union.unjudgeable.len() <= crate::abi_symbols::MAX_RETAINED_REASONS,
            "retained reasons {} past the bound",
            union.unjudgeable.len()
        );
        assert!(union.judged_keys.len() <= MAX_TOTAL_ENTRIES);
        assert!(
            union
                .unjudgeable
                .iter()
                .any(|reason| !reason.omitted_scopes.is_empty()),
            "omitted scopes ride the summary: {:?}",
            union.unjudgeable.len()
        );
        assert!(gateway.binary_symbols_calls.borrow().is_empty());

        // Download keys dedupe before reading: the same
        // binary listed twice downloads once, and a
        // re-read of the same key hits the shared cache
        // with no second download or deep copy retained.
        let mut gateway = FakeObsGateway::new();
        gateway.binary_symbols_by_key.insert(
            (
                "proj".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar"])),
        );
        let binary = abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64");
        let mut downloads = SymbolDownloads::default();
        for _ in 0..2 {
            let union = downloads
                .surface(
                    &gateway,
                    false,
                    "proj",
                    "foo",
                    "standard",
                    &[binary.clone(), binary.clone()],
                )
                .unwrap();
            assert_eq!(union.entries.len(), 1);
        }
        assert_eq!(
            gateway.binary_symbols_calls.borrow().len(),
            1,
            "duplicate keys download once across re-reads"
        );
        assert_eq!(downloads.candidate_cache.len(), 1);
        assert_eq!(downloads.cached_symbols, 1);

        // Retained cache metadata is bounded across both
        // caches: a fragment past the symbol bound is
        // absorbed but not retained, so the cache never
        // holds symbol copies past the union's own bound.
        let mut downloads = SymbolDownloads {
            cache_symbol_bound: 1,
            ..SymbolDownloads::default()
        };
        let fragment = std::rc::Rc::new(symbol_surface_fixture(&["foo_bar", "foo_baz"]));
        downloads.cache_fragment(
            false,
            (
                false,
                "proj".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                "libfoo1-1.9-1.x86_64.rpm".to_string(),
                vec!["libfoo.so.1(64bit)".to_string()],
            ),
            &fragment,
        );
        assert!(downloads.candidate_cache.is_empty());
        assert_eq!(downloads.cached_symbols, 0);
    }

    #[test]
    fn soname_leg_judges_every_factory_arm_repository() {
        // Suffixed Factory and case-variant Tumbleweed are
        // credited and each judged; the Leap 16 repository
        // and the branch `standard` are not read. One
        // credited repository dropping the soname fails the
        // leg even though the other keeps it.
        let mut gateway = FakeObsGateway::new();
        let matrix = settled_matrix(&[
            ("standard", "x86_64"),
            ("openSUSE_Leap_16.0", "x86_64"),
            ("openSUSE_Factory_ARM", "aarch64"),
            ("OPENSUSE_TUMBLEWEED", "x86_64"),
        ]);
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory_ARM",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "aarch64",
            )]),
        );
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "OPENSUSE_TUMBLEWEED",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.2()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            ]),
        );
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        // Exact reads, each row's own project: the two
        // credited branch repositories (sorted), then the
        // previous Factory `standard` — the branch
        // `standard` and the Leap repository are never read.
        assert_eq!(
            *gateway.binary_abi_calls.borrow(),
            vec![
                (
                    LEG_BRANCH.to_string(),
                    "foo".to_string(),
                    "OPENSUSE_TUMBLEWEED".to_string()
                ),
                (
                    LEG_BRANCH.to_string(),
                    "foo".to_string(),
                    "openSUSE_Factory_ARM".to_string()
                ),
                (
                    "openSUSE:Factory".to_string(),
                    "foo".to_string(),
                    "standard".to_string()
                ),
            ]
        );
    }

    #[test]
    fn soname_leg_alias_spellings_of_one_identity_each_judged() {
        // Two spellings of one canonical identity
        // (openSUSE_Factory / openSUSE_Tumbleweed, and a case
        // variant) are two physical repositories whose
        // surfaces can differ: each credited spelling is read
        // for the settled arches of its identity and judged,
        // so the spelling dropping the soname fails the leg
        // whichever spelling the judged-cell dedupe kept, and
        // whichever order the matrix names them in.
        for (keep, drop) in [
            ("openSUSE_Factory", "openSUSE_Tumbleweed"),
            ("openSUSE_Factory", "OPENSUSE_FACTORY"),
        ] {
            for repositories in [[keep, drop], [drop, keep]] {
                let mut gateway = FakeObsGateway::new();
                let matrix =
                    settled_matrix(&[(repositories[0], "x86_64"), (repositories[1], "x86_64")]);
                pin_abi(
                    &mut gateway,
                    LEG_BRANCH,
                    keep,
                    Some(vec![abi_binary(
                        "libfoo1",
                        &["libfoo.so.1()(64bit)"],
                        "x86_64",
                    )]),
                );
                pin_abi(
                    &mut gateway,
                    LEG_BRANCH,
                    drop,
                    Some(vec![abi_binary(
                        "libfoo1",
                        &["libfoo.so.2()(64bit)"],
                        "x86_64",
                    )]),
                );
                pin_abi(
                    &mut gateway,
                    "openSUSE:Factory",
                    "standard",
                    Some(vec![abi_binary(
                        "libfoo1",
                        &["libfoo.so.1()(64bit)"],
                        "x86_64",
                    )]),
                );
                let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
                assert!(
                    matches!(outcome, CheckOutcome::Fail { .. }),
                    "{keep} keeps, {drop} drops, matrix {repositories:?}: {outcome:?}"
                );
                let calls = gateway.binary_abi_calls.borrow();
                for repository in [keep, drop] {
                    assert!(
                        calls.iter().any(|(project, _, read)| {
                            project == LEG_BRANCH && read == repository
                        }),
                        "{repository} surface read: {calls:?}"
                    );
                }
                assert_eq!(
                    *gateway.binary_abi_arch_calls.borrow(),
                    vec![
                        Some(vec!["x86_64".to_string()]),
                        Some(vec!["x86_64".to_string()]),
                        None
                    ],
                    "each spelling read for the identity's settled arches"
                );
            }
        }
    }

    #[test]
    fn soname_leg_alias_arches_are_per_physical_repository() {
        // openSUSE_Factory built only x86_64 and
        // openSUSE_Tumbleweed only aarch64: one canonical
        // identity, two physical repositories. Each ABI read
        // names only its own repository's settled arch, never
        // the pooled identity set.
        let mut gateway = FakeObsGateway::new();
        let matrix = settled_matrix(&[
            ("openSUSE_Factory", "x86_64"),
            ("openSUSE_Tumbleweed", "aarch64"),
        ]);
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Tumbleweed",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "aarch64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            ]),
        );
        assert_eq!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
            CheckOutcome::Pass
        );
        assert_eq!(
            *gateway.binary_abi_arch_calls.borrow(),
            vec![
                Some(vec!["x86_64".to_string()]),
                Some(vec!["aarch64".to_string()]),
                None
            ],
            "each physical repository read for its own settled arch"
        );
        // An unsettled arch on one spelling dead-legs that
        // spelling alone: the settled spelling is still read
        // and its proven soname drop still fails the leg.
        let mut gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")][..]),
                ("openSUSE_Tumbleweed", "aarch64", &[("foo", "building")][..]),
            ],
        );
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.2()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        assert_eq!(
            *gateway.binary_abi_arch_calls.borrow(),
            vec![Some(vec!["x86_64".to_string()]), None],
            "the unsettled spelling is not read; the settled one is"
        );
    }

    #[test]
    fn soname_leg_default_candidate_surface_follows_settled_arches() {
        // The fake's unpinned candidate surface is generated
        // for the requested settled arches: an aarch64-only
        // credited repository judges its aarch64 surface,
        // never an x86_64 fixture the leg filters away as
        // no settled surface. Explicit canned surfaces
        // (including absent/unread) still win over the
        // default in the tests that pin them.
        let mut gateway = FakeObsGateway::new();
        let matrix = settled_matrix(&[("openSUSE_Factory", "aarch64")]);
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary("foo", &[], "aarch64")]),
        );
        assert_eq!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
            CheckOutcome::Pass
        );
        assert_eq!(
            *gateway.binary_abi_arch_calls.borrow(),
            vec![Some(vec!["aarch64".to_string()]), None]
        );
    }

    #[test]
    fn soname_leg_no_credited_repository_reads_nothing() {
        // Branch `standard` plus a Leap repository: no
        // Factory-arm evidence, Unknown, and neither side is
        // read.
        let gateway = FakeObsGateway::new();
        let matrix = settled_matrix(&[("standard", "x86_64"), ("openSUSE_Leap_16.0", "x86_64")]);
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        assert!(gateway.binary_abi_calls.borrow().is_empty());
        // Maintenance without a specified repository likewise.
        let outcome = leg(&gateway, &matrix, true, None, &["openSUSE:Leap:15.6"]).unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        assert!(gateway.binary_abi_calls.borrow().is_empty());
    }

    #[test]
    fn soname_leg_maintenance_judges_specified_repository_only() {
        let mut gateway = FakeObsGateway::new();
        let matrix = settled_matrix(&[
            ("openSUSE_Factory", "x86_64"),
            ("openSUSE_Leap_15.6_Update", "x86_64"),
        ]);
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Leap_15.6_Update",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(&mut gateway, "openSUSE:Leap:15.6:Update", "standard", None);
        pin_abi(
            &mut gateway,
            "openSUSE:Leap:15.6",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        let outcome = leg(
            &gateway,
            &matrix,
            true,
            Some("openSUSE_Leap_15.6_Update"),
            &["openSUSE:Leap:15.6:Update", "openSUSE:Leap:15.6"],
        )
        .unwrap();
        assert_eq!(outcome, CheckOutcome::Pass);
        let calls = gateway.binary_abi_calls.borrow();
        assert_eq!(
            *calls,
            vec![
                (
                    LEG_BRANCH.to_string(),
                    "foo".to_string(),
                    "openSUSE_Leap_15.6_Update".to_string()
                ),
                (
                    "openSUSE:Leap:15.6:Update".to_string(),
                    "foo".to_string(),
                    "standard".to_string()
                ),
                (
                    "openSUSE:Leap:15.6".to_string(),
                    "foo".to_string(),
                    "standard".to_string()
                ),
            ]
        );
    }

    #[test]
    fn soname_leg_maintenance_previous_union_shapes() {
        let matrix = settled_matrix(&[("openSUSE_Leap_15.6_Update", "x86_64")]);
        let previous = ["openSUSE:Leap:15.6:Update", "openSUSE:Leap:15.6"];
        let candidate = || {
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )])
        };
        let shipped = |soname: &str| Some(vec![abi_binary("libfoo1", &[soname], "x86_64")]);
        // Absent from :Update, shipped in the release
        // project with a dropped soname: Fail, never the
        // new-package Pass.
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Leap_15.6_Update",
            candidate(),
        );
        pin_abi(&mut gateway, previous[0], "standard", None);
        pin_abi(
            &mut gateway,
            previous[1],
            "standard",
            shipped("libfoo.so.0()(64bit)"),
        );
        assert!(matches!(
            leg(
                &gateway,
                &matrix,
                true,
                Some("openSUSE_Leap_15.6_Update"),
                &previous
            )
            .unwrap(),
            CheckOutcome::Fail { .. }
        ));
        // Union: each shipped project provides a soname the
        // other does not; keeping only one fails.
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Leap_15.6_Update",
            candidate(),
        );
        pin_abi(
            &mut gateway,
            previous[0],
            "standard",
            shipped("libfoo.so.1()(64bit)"),
        );
        pin_abi(
            &mut gateway,
            previous[1],
            "standard",
            shipped("libbar.so.1()(64bit)"),
        );
        assert!(matches!(
            leg(
                &gateway,
                &matrix,
                true,
                Some("openSUSE_Leap_15.6_Update"),
                &previous
            )
            .unwrap(),
            CheckOutcome::Fail { .. }
        ));
        // Absent from both: a new package passes.
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Leap_15.6_Update",
            candidate(),
        );
        pin_abi(&mut gateway, previous[0], "standard", None);
        pin_abi(&mut gateway, previous[1], "standard", None);
        assert_eq!(
            leg(
                &gateway,
                &matrix,
                true,
                Some("openSUSE_Leap_15.6_Update"),
                &previous
            )
            .unwrap(),
            CheckOutcome::Pass
        );
        // Any unread shipped project is Unread, whichever
        // side carries the surface.
        for unread in previous {
            let mut gateway = FakeObsGateway::new();
            pin_abi(
                &mut gateway,
                LEG_BRANCH,
                "openSUSE_Leap_15.6_Update",
                candidate(),
            );
            for project in previous {
                if project == unread {
                    gateway.binary_abi_by_key.insert(
                        (
                            project.to_string(),
                            "foo".to_string(),
                            "standard".to_string(),
                        ),
                        Err(GeectlError::new(ErrorKind::InternalError, "read failed")),
                    );
                } else {
                    pin_abi(
                        &mut gateway,
                        project,
                        "standard",
                        shipped("libfoo.so.1()(64bit)"),
                    );
                }
            }
            assert!(
                matches!(
                    leg(
                        &gateway,
                        &matrix,
                        true,
                        Some("openSUSE_Leap_15.6_Update"),
                        &previous
                    )
                    .unwrap(),
                    CheckOutcome::Unknown { .. }
                ),
                "unread {unread} must not pass"
            );
        }
    }

    #[test]
    fn soname_leg_cells_settled_discipline() {
        // Flavor statuses and excluded/disabled/locked main
        // statuses are skipped; the judged main cell settles.
        let mut gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                (
                    "openSUSE_Factory",
                    "x86_64",
                    &[("foo", "succeeded"), ("foo:flavor", "locked")],
                ),
                ("openSUSE_Factory", "aarch64", &[("foo", "disabled")]),
                ("openSUSE_Factory", "ppc64le", &[("foo", "locked")]),
            ],
        );
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        assert_eq!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
            CheckOutcome::Pass
        );
        // All main statuses skipped is not settled, and the
        // previous side is not read.
        let gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                ("openSUSE_Factory", "x86_64", &[("foo", "excluded")]),
                (
                    "openSUSE_Factory",
                    "aarch64",
                    &[("foo:flavor", "succeeded")],
                ),
            ],
        );
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        assert!(gateway.binary_abi_calls.borrow().is_empty());
        // A dirty or building main cell, or an unsettled
        // repository code, is not settled either.
        for (code, dirty, status) in [
            ("published", true, "succeeded"),
            ("published", false, "building"),
            ("locked", false, "succeeded"),
            ("unknown", false, "succeeded"),
        ] {
            let gateway = FakeObsGateway::new();
            let mut matrix = settled_matrix(&[("openSUSE_Factory", "x86_64")]);
            matrix.results[0].code = code.to_string();
            matrix.results[0].dirty = dirty;
            matrix.results[0].statuses[0].code = status.to_string();
            let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{code} dirty={dirty} {status}: {outcome:?}"
            );
            assert!(gateway.binary_abi_calls.borrow().is_empty());
        }
    }

    #[test]
    fn soname_leg_stale_locked_arch_surface_earns_no_credit() {
        // x86_64 main status locked (its listing still
        // carries the previous binaries), aarch64 succeeded:
        // the candidate surface is filtered to the settled
        // aarch64 cell, so the stale x86_64 soname cannot
        // cover the previous x86_64 surface — no common
        // judged arch reads Unknown, never Pass.
        let mut gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                ("openSUSE_Factory", "x86_64", &[("foo", "locked")]),
                ("openSUSE_Factory", "aarch64", &[("foo", "succeeded")]),
            ],
        );
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            ]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "stale locked-arch surface must not pass: {outcome:?}"
        );
        // The candidate read named exactly the settled
        // aarch64 cell; the previous read named every arch.
        assert_eq!(
            *gateway.binary_abi_arch_calls.borrow(),
            vec![Some(vec!["aarch64".to_string()]), None]
        );
    }

    #[test]
    fn soname_leg_skipped_repository_vanishes_beside_settled() {
        // A credited repository whose main cells are all
        // skipped (excluded here; the suffixed Factory repo
        // is its own identity) vanishes beside a settled
        // credited repository, as judge_cells lets a skipped
        // cell alone vanish: Pass on the settled evidence, and
        // the skipped repository is never read.
        let mut gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Factory_ARM", "x86_64", &[("foo", "excluded")]),
                ("openSUSE_Factory_ARM", "armv7l", &[("foo", "excluded")]),
            ],
        );
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        assert_eq!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
            CheckOutcome::Pass
        );
        assert!(
            gateway
                .binary_abi_calls
                .borrow()
                .iter()
                .all(|(_, _, repository)| repository != "openSUSE_Factory_ARM"),
            "skipped repository never read: {:?}",
            gateway.binary_abi_calls.borrow()
        );
    }

    #[test]
    fn soname_leg_out_of_scope_arch_cells_do_not_dead_leg() {
        // The devel judged subset is x86_64/aarch64: a
        // failed ppc64le and a building s390x cell in the
        // credited Factory repository neither unsettle the
        // settled x86_64 cell nor enter its surface.
        let mut gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Factory", "ppc64le", &[("foo", "failed")]),
                ("openSUSE_Factory", "s390x", &[("foo", "building")]),
            ],
        );
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
            ]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
            ]),
        );
        assert_eq!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn soname_leg_repository_code_skips_vanish_beside_settled() {
        // A broken/excluded/disabled repository-code cell
        // carrying a succeeded status is skipped by the
        // devel judge: it neither unsettles the settled
        // x86_64 cell nor lends its stale aarch64 surface.
        for code in ["broken", "excluded", "disabled"] {
            let mut gateway = FakeObsGateway::new();
            let mut matrix = matrix_cells(
                LEG_BRANCH,
                &[
                    ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
                    ("openSUSE_Factory", "aarch64", &[("foo", "succeeded")]),
                ],
            );
            matrix.results[1].code = code.to_string();
            matrix.results[1].state = code.to_string();
            pin_abi(
                &mut gateway,
                LEG_BRANCH,
                "openSUSE_Factory",
                Some(vec![
                    abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                    abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
                ]),
            );
            pin_abi(
                &mut gateway,
                "openSUSE:Factory",
                "standard",
                Some(vec![
                    abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                    abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
                ]),
            );
            assert_eq!(
                leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
                CheckOutcome::Pass,
                "repository code {code}"
            );
        }
    }

    #[test]
    fn soname_leg_conflicting_duplicate_cells_read_unknown() {
        // Succeeded + excluded duplicates for one repo/arch
        // are contradictory evidence: the repository reads
        // Unknown and its surface is never read, even with
        // a settled aarch64 cell beside the conflict.
        let gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                (
                    "openSUSE_Factory",
                    "x86_64",
                    &[("foo", "succeeded"), ("foo", "excluded")],
                ),
                ("openSUSE_Factory", "aarch64", &[("foo", "succeeded")]),
            ],
        );
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        assert!(gateway.binary_abi_calls.borrow().is_empty());
    }

    #[test]
    fn soname_leg_unsettled_judged_arch_still_dead_legs() {
        // A building in-scope arch beside a settled one is
        // unsettled evidence: its future surface is unknown,
        // so the repository reads Unknown and is not read.
        // A settled failed arch is final: the parity judge
        // owns it, its stale surface is filtered, and the
        // settled arch judges.
        let gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Factory", "aarch64", &[("foo", "building")]),
            ],
        );
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        assert!(gateway.binary_abi_calls.borrow().is_empty());

        let mut gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Factory", "aarch64", &[("foo", "failed")]),
            ],
        );
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            ]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            ]),
        );
        assert_eq!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn soname_leg_maintenance_judges_every_arch_of_specified_repository() {
        // Maintenance is 1:1 over every arch of the
        // specified repository: a ppc64le drop fails even
        // though x86_64 keeps the soname and the s390x cell
        // is excluded (its stale surface filtered). A
        // building flavor does not gate the main surface —
        // flavor binaries list under the flavor package and
        // the 1:1 judge owns flavor status.
        let mut gateway = FakeObsGateway::new();
        let matrix = matrix_cells(
            LEG_BRANCH,
            &[
                (
                    "openSUSE_Leap_15.6_Update",
                    "x86_64",
                    &[("foo", "succeeded"), ("foo:flavor", "building")],
                ),
                (
                    "openSUSE_Leap_15.6_Update",
                    "ppc64le",
                    &[("foo", "succeeded")],
                ),
                ("openSUSE_Leap_15.6_Update", "s390x", &[("foo", "excluded")]),
            ],
        );
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Leap_15.6_Update",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.2()(64bit)"], "ppc64le"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "s390x"),
            ]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Leap:15.6",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "s390x"),
            ]),
        );
        let outcome = leg(
            &gateway,
            &matrix,
            true,
            Some("openSUSE_Leap_15.6_Update"),
            &["openSUSE:Leap:15.6"],
        )
        .unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        // A broken repository code in maintenance is
        // unsettled evidence, never skipped: Unknown.
        let gateway = FakeObsGateway::new();
        let mut matrix = settled_matrix(&[("openSUSE_Leap_15.6_Update", "x86_64")]);
        matrix.results[0].code = "broken".to_string();
        matrix.results[0].state = "broken".to_string();
        let outcome = leg(
            &gateway,
            &matrix,
            true,
            Some("openSUSE_Leap_15.6_Update"),
            &["openSUSE:Leap:15.6"],
        )
        .unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        assert!(gateway.binary_abi_calls.borrow().is_empty());
    }

    #[test]
    fn soname_leg_auth_propagates_and_unread_candidate_skips_previous() {
        let matrix = settled_matrix(&[("openSUSE_Factory", "x86_64")]);
        // Candidate auth failure propagates.
        let mut gateway = FakeObsGateway::new();
        gateway.binary_abi_by_key.insert(
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
        );
        assert_eq!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"])
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        // Candidate unread: Unknown, previous never read.
        let mut gateway = FakeObsGateway::new();
        gateway.binary_abi_by_key.insert(
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Err(GeectlError::new(ErrorKind::InternalError, "read failed")),
        );
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        assert_eq!(gateway.binary_abi_calls.borrow().len(), 1);
        // Previous auth failure propagates.
        let mut gateway = FakeObsGateway::new();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_abi_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
        );
        assert_eq!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"])
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
    }

    #[test]
    fn soname_leg_partial_settled_arch_surface_reads_unknown() {
        // Settled-succeeded on both judged arches, but the
        // candidate surface carries installed binaries on
        // only one: the missing arch's soname drop is
        // unjudged, so the leg reads Unknown, never Pass on
        // the common arch alone — in either arch direction,
        // and in maintenance over every arch of the
        // specified repository.
        for present in ["x86_64", "aarch64"] {
            let mut gateway = FakeObsGateway::new();
            let matrix = settled_matrix(&[
                ("openSUSE_Factory", "x86_64"),
                ("openSUSE_Factory", "aarch64"),
            ]);
            pin_abi(
                &mut gateway,
                LEG_BRANCH,
                "openSUSE_Factory",
                Some(vec![abi_binary(
                    "libfoo1",
                    &["libfoo.so.1()(64bit)"],
                    present,
                )]),
            );
            pin_abi(
                &mut gateway,
                "openSUSE:Factory",
                "standard",
                Some(vec![
                    abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                    abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
                ]),
            );
            let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "only {present} surface present: {outcome:?}"
            );
        }
        // A proven drop on the present arch still fails:
        // partial evidence dead-legs Pass, it does not mask
        // a proven Fail.
        let mut gateway = FakeObsGateway::new();
        let matrix = settled_matrix(&[
            ("openSUSE_Factory", "x86_64"),
            ("openSUSE_Factory", "aarch64"),
        ]);
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary("libfoo1", &[], "x86_64")]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            ]),
        );
        assert!(matches!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
            CheckOutcome::Fail { .. }
        ));
        // Maintenance: settled on x86_64 and ppc64le of the
        // specified repository, surface on x86_64 only.
        let mut gateway = FakeObsGateway::new();
        let matrix = settled_matrix(&[
            ("openSUSE_Leap_15.6_Update", "x86_64"),
            ("openSUSE_Leap_15.6_Update", "ppc64le"),
        ]);
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Leap_15.6_Update",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Leap:15.6",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
            ]),
        );
        let outcome = leg(
            &gateway,
            &matrix,
            true,
            Some("openSUSE_Leap_15.6_Update"),
            &["openSUSE:Leap:15.6"],
        )
        .unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "maintenance partial surface: {outcome:?}"
        );
    }

    #[test]
    fn soname_leg_flavor_package_reads_unknown_and_reads_nothing() {
        // A flavor build package carries no judged main
        // surface: Unknown before any read, never Pass.
        let gateway = FakeObsGateway::new();
        let matrix = BuildMatrix::new(
            LEG_BRANCH,
            settled_matrix(&[("openSUSE_Factory", "x86_64")]),
        );
        let previous = vec!["openSUSE:Factory".to_string()];
        let (outcome, symbols) = soname_and_symbol_legs(
            &gateway,
            Some(&matrix),
            "foo:flavor",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap();
        // The warning leg shares the evidence failure and
        // downloads nothing.
        assert!(
            matches!(symbols, CheckOutcome::Unknown { .. }),
            "{symbols:?}"
        );
        assert!(gateway.binary_symbols_calls.borrow().is_empty());
        match outcome {
            CheckOutcome::Unknown { reason } => {
                assert!(reason.contains("flavor package foo:flavor"), "{reason}");
            }
            other => panic!("expected Unknown for flavor package, got {other:?}"),
        }
        assert!(gateway.binary_abi_calls.borrow().is_empty());
    }

    #[test]
    fn soname_leg_previous_auth_after_unread_propagates() {
        // The previous union reads every shipped project: a
        // non-auth unread first project does not hide an
        // auth failure in a later one.
        let mut gateway = FakeObsGateway::new();
        let matrix = settled_matrix(&[("openSUSE_Leap_15.6_Update", "x86_64")]);
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Leap_15.6_Update",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_abi_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Err(GeectlError::new(ErrorKind::InternalError, "read failed")),
        );
        gateway.binary_abi_by_key.insert(
            (
                "openSUSE:Leap:15.6".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
        );
        assert_eq!(
            leg(
                &gateway,
                &matrix,
                true,
                Some("openSUSE_Leap_15.6_Update"),
                &["openSUSE:Leap:15.6:Update", "openSUSE:Leap:15.6"],
            )
            .unwrap_err()
            .kind(),
            ErrorKind::AuthFailed
        );
        assert_eq!(
            gateway.binary_abi_calls.borrow().len(),
            3,
            "candidate plus both previous projects read: {:?}",
            gateway.binary_abi_calls.borrow()
        );
    }

    #[test]
    fn soname_previous_projects_shapes() {
        assert_eq!(
            soname_previous_projects(&Target::Factory, false),
            vec!["openSUSE:Factory".to_string()]
        );
        assert_eq!(
            soname_previous_projects(
                &Target::Leap {
                    version: "15.6".to_string()
                },
                true
            ),
            vec![
                "openSUSE:Leap:15.6:Update".to_string(),
                "openSUSE:Leap:15.6".to_string()
            ]
        );
        assert_eq!(
            soname_previous_projects(
                &Target::Leap {
                    version: "16.0".to_string()
                },
                true
            ),
            vec!["openSUSE:Leap:16.0".to_string()]
        );
    }

    #[test]
    fn format_changes_date_known_day() {
        assert_eq!(
            format_changes_date(1_795_089_600),
            "Thu Nov 19 12:00:00 UTC 2026"
        );
    }

    #[test]
    fn build_plan_routine() {
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        assert_eq!(plan.package, "foo");
        assert_eq!(
            plan.devel_project.as_deref(),
            Some("devel:languages:python")
        );
        assert_eq!(plan.branch_project.as_deref(), Some("home:scarabeus_iv"));
        assert!(plan.changes_entry.contains("Update to version 2.0."));
        // The Factory entry carries the version move as its detail
        // line: a bare update line trips entry-needs-detail, and the
        // move is the detail the plan states faithfully.
        assert!(plan.changes_entry.contains("Update foo from 1.9 to 2.0."));
        assert!(plan.changes_entry.contains(CHANGELOG_AUTHOR));
        assert!(plan.description.contains("Update foo to 2.0"));
        assert!(plan.cve_regression_test.is_none());
    }

    #[test]
    fn build_plan_security_names_cve() {
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut e = entry("foo");
        e.kind = UpdateKind::Security;
        e.cves = vec!["CVE-2026-12345".to_string()];
        let plan = worker
            .build_plan(
                &e,
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        assert!(plan.changes_entry.contains("CVE-2026-12345"));
        assert!(plan.changes_entry.contains("Update foo from 1.9 to 2.0."));
        assert!(plan.description.contains("CVE-2026-12345"));
        assert!(plan.cve_regression_test.is_some());
    }

    #[test]
    fn build_plan_security_without_cve_escalates() {
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut e = entry("foo");
        e.kind = UpdateKind::Security;
        let err = worker
            .build_plan(
                &e,
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap_err();
        assert!(err.0.contains("names no CVE"));
    }

    #[test]
    fn resolve_branch_project_prefers_config() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        // The branch project is the per-submission subproject
        // under the configured home project, never the home
        // project itself.
        assert_eq!(
            worker
                .resolve_branch_project(&gateway, &entry("foo"), "foo")
                .unwrap()
                .as_deref(),
            Some("home:scarabeus_iv:branches:foo-2.0")
        );
        // No config: the branch project comes from the entry's
        // instance gateway view, never the pipeline's default
        // credentials.
        gateway.acting_login = Some("someone".to_string());
        let worker2 = Worker::new(&gateway, &executor, "", &dry);
        assert_eq!(
            worker2
                .resolve_branch_project(&gateway, &entry("foo"), "foo")
                .unwrap()
                .as_deref(),
            Some("home:someone:branches:foo-2.0")
        );
        gateway.acting_login = None;
        let worker3 = Worker::new(&gateway, &executor, "", &dry);
        assert!(
            worker3
                .resolve_branch_project(&gateway, &entry("foo"), "foo")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn branch_subproject_name_sanitizes_and_caps() {
        assert_eq!(branch_subproject_name("nnn", "5.3"), "nnn-5.3");
        assert_eq!(branch_subproject_name("foo", "1.0~rc1"), "foo-1.0-rc1");
        assert_eq!(branch_subproject_name("foo", "1.0+git.2"), "foo-1.0+git.2");
        assert_eq!(branch_subproject_name("foo_bar", "2.0"), "foo_bar-2.0");
        // A version that is only separators leaves the package alone.
        assert_eq!(branch_subproject_name("foo", "~~~"), "foo");
        // The segment caps at 64 chars, truncating the version
        // tail first and keeping the package whole.
        let long = branch_subproject_name("foo", &"1.".repeat(40));
        assert!(long.len() <= 64, "{long}");
        assert!(long.starts_with("foo-1"), "{long}");
        assert!(
            !long.ends_with(['-', '.', '_', '+']),
            "truncation leaves no trailing separator: {long}"
        );
        assert!(valid_branch_project(&format!("home:alice:branches:{long}")));
        // A package that sanitizes to empty leaves the version
        // alone: the cap truncates the version, it must not rejoin
        // it with the empty package and reintroduce a leading
        // separator.
        let empty_package = branch_subproject_name("---", &"a".repeat(65));
        assert_eq!(empty_package, "a".repeat(64), "{empty_package}");
        assert!(
            valid_branch_project(&format!("home:alice:branches:{empty_package}")),
            "empty package keeps a valid segment: {empty_package}"
        );
        // The same version-alone truncation must not leave a
        // trailing separator either.
        let empty_trailing = branch_subproject_name("---", &"a-".repeat(40));
        assert!(empty_trailing.len() <= 64, "{empty_trailing}");
        assert!(
            !empty_trailing.ends_with(['-', '.', '_', '+']),
            "truncation leaves no trailing separator: {empty_trailing}"
        );
        assert!(
            valid_branch_project(&format!("home:alice:branches:{empty_trailing}")),
            "empty package keeps a valid segment: {empty_trailing}"
        );
    }

    #[test]
    fn resolve_branch_project_reuses_own_subproject() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        // The subproject already exists holding only this package:
        // a re-dispatch resumes into it.
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            Some(vec!["foo".to_string()]),
        );
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert_eq!(
            worker
                .resolve_branch_project(&gateway, &entry("foo"), "foo")
                .unwrap()
                .as_deref(),
            Some("home:scarabeus_iv:branches:foo-2.0")
        );
    }

    #[test]
    fn resolve_branch_project_reuses_renamed_subproject() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        // A renamed package lands in the subproject under its devel
        // name: the occupancy check keys on the branch package, so a
        // re-dispatch resumes into the subproject holding it.
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            Some(vec!["foo-renamed".to_string()]),
        );
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert_eq!(
            worker
                .resolve_branch_project(&gateway, &entry("foo"), "foo-renamed")
                .unwrap()
                .as_deref(),
            Some("home:scarabeus_iv:branches:foo-2.0")
        );
    }

    #[test]
    fn resolve_branch_project_refuses_factory_named_package_for_renamed() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        // The subproject holds a package under the Factory name, but
        // the branch package is the devel name: that is a foreign
        // subproject, not this submission's own.
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            Some(vec!["foo".to_string()]),
        );
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:foo-2.0-5d2a49da".to_string(),
            None,
        );
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert_eq!(
            worker
                .resolve_branch_project(&gateway, &entry("foo"), "foo-renamed")
                .unwrap()
                .as_deref(),
            Some("home:scarabeus_iv:branches:foo-2.0-5d2a49da")
        );
    }

    #[test]
    fn resolve_branch_project_fallback_segment_stays_capped() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        // A 60-char package name makes the plain segment exactly 64
        // chars; the fallback still fits the cap instead of growing
        // past it.
        let package = "a".repeat(60);
        let entry = entry(&package);
        gateway.branch_subproject_packages_by_key.insert(
            format!("home:scarabeus_iv:branches:{package}-2.0"),
            Some(vec!["other".to_string()]),
        );
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let resolved = worker
            .resolve_branch_project(&gateway, &entry, &package)
            .unwrap()
            .expect("fallback resolves");
        let segment = resolved.rsplit(':').next().expect("segment");
        assert!(segment.len() <= 64, "fallback segment capped: {segment}");
        assert!(segment.len() > 55, "suffix kept, base cut: {segment}");
        assert_eq!(
            worker
                .resolve_branch_project(&gateway, &entry, &package)
                .unwrap()
                .as_deref(),
            Some(resolved.as_str()),
            "the capped fallback is stable across resolutions"
        );
    }

    #[test]
    fn resolve_branch_project_fallback_keeps_empty_package_valid() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        // Package sanitizes to empty and the version is long: the
        // plain segment is the truncated version alone, and the
        // fallback keeps it valid instead of reintroducing a
        // leading separator.
        let entry = QueueEntry::new(
            "---",
            "1.9",
            &"a".repeat(65),
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let plain = "a".repeat(64);
        gateway.branch_subproject_packages_by_key.insert(
            format!("home:scarabeus_iv:branches:{plain}"),
            Some(vec!["other".to_string()]),
        );
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let resolved = worker
            .resolve_branch_project(&gateway, &entry, "---")
            .unwrap()
            .expect("fallback resolves");
        let segment = resolved.rsplit(':').next().expect("segment");
        assert!(segment.len() <= 64, "fallback segment capped: {segment}");
        assert!(
            segment
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric()),
            "fallback keeps a leading alphanumeric: {segment}"
        );
        assert!(
            valid_branch_project(&resolved),
            "fallback stays a valid branch project"
        );
    }

    #[test]
    fn batch_dependency_graph_requires_complete_proven_graph() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        // pkg-a is renamed in devel: the graph knows it as
        // pkg-a-devel, and only the devel name maps it.
        gateway.devel_project_by_key.insert(
            "pkg-a".to_string(),
            ("KDE:Gear".to_string(), "pkg-a-devel".to_string()),
        );
        gateway.devel_project_by_key.insert(
            "pkg-b".to_string(),
            ("KDE:Gear".to_string(), "pkg-b".to_string()),
        );
        gateway.repositories_by_project.borrow_mut().insert(
            "KDE:Gear".to_string(),
            Ok(vec![crate::test_support::repository(
                "openSUSE_Factory",
                &["x86_64", "aarch64"],
                &[],
            )]),
        );
        let deps = |name: &str, dependencies: &[&str]| geectl::obs::PackageDeps {
            name: name.to_string(),
            source: None,
            dependencies: dependencies.iter().map(|d| d.to_string()).collect(),
            subpackages: vec![name.to_string()],
        };
        for arch in ["x86_64", "aarch64"] {
            gateway.build_dependencies_by_key.insert(
                (
                    "KDE:Gear".to_string(),
                    "openSUSE_Factory".to_string(),
                    arch.to_string(),
                    None,
                ),
                Ok(vec![
                    deps("pkg-a-devel", &[]),
                    deps("pkg-b", &["pkg-a-devel"]),
                ]),
            );
        }
        let batch = crate::batch::BatchRecord {
            id: "batch-graph".to_string(),
            devel_project: "KDE:Gear".to_string(),
            factory_version: "24.08".to_string(),
            upstream_version: "24.12".to_string(),
            target: Target::Factory,
            members: vec!["pkg-a".to_string(), "pkg-b".to_string()],
            release_identity: None,
            status: "pending".to_string(),
            lock: None,
            attempts: 0,
            action_intent: None,
            pending_filing: None,
            member_filings: Vec::new(),
            member_outcomes: Vec::new(),
            sr_id: None,
            filed_at: None,
            branch_project: None,
            handoff: None,
            spawn_record: None,
            ocr_verdict: None,
            batch_stamp: None,
            testing: false,
            escalation_reason: None,
            blocking_member: None,
            partial_approved: false,
            decision: None,
            decided_by: None,
            testing_approved_stamp: None,
            nits_waived_stamp: None,
            budget_charged: Vec::new(),
            created_at: "100".to_string(),
            updated_at: "100".to_string(),
        };
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:alice", &dry);
        let graph = worker
            .batch_dependency_graph(&gateway, &batch)
            .expect("complete graph across both cells");
        assert!(graph["pkg-b"].contains("pkg-a"), "renamed devel dep maps");
        // A member absent from one cell: incomplete, unknown.
        gateway.build_dependencies_by_key.insert(
            (
                "KDE:Gear".to_string(),
                "openSUSE_Factory".to_string(),
                "aarch64".to_string(),
                None,
            ),
            Ok(vec![deps("pkg-b", &[])]),
        );
        let worker = Worker::new(&gateway, &executor, "home:alice", &dry);
        assert!(worker.batch_dependency_graph(&gateway, &batch).is_none());
        // A dependency the graph does not know: incomplete.
        gateway.build_dependencies_by_key.insert(
            (
                "KDE:Gear".to_string(),
                "openSUSE_Factory".to_string(),
                "aarch64".to_string(),
                None,
            ),
            Ok(vec![
                deps("pkg-a-devel", &[]),
                deps("pkg-b", &["newly-introduced"]),
            ]),
        );
        let worker = Worker::new(&gateway, &executor, "home:alice", &dry);
        assert!(worker.batch_dependency_graph(&gateway, &batch).is_none());
    }

    #[test]
    fn resolve_branch_project_falls_back_on_foreign_occupancy() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        // The plain name already holds another package, the
        // fallback is free: the resolution carries the
        // entry-identity suffix, deterministically.
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            Some(vec!["other".to_string()]),
        );
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:foo-2.0-5d2a49da".to_string(),
            None,
        );
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let first = worker
            .resolve_branch_project(&gateway, &entry("foo"), "foo")
            .unwrap();
        assert_eq!(
            first.as_deref(),
            Some("home:scarabeus_iv:branches:foo-2.0-5d2a49da")
        );
        let second = worker
            .resolve_branch_project(&gateway, &entry("foo"), "foo")
            .unwrap();
        assert_eq!(first, second, "the fallback is stable across resolutions");
    }

    #[test]
    fn resolve_branch_project_refuses_a_shared_subproject() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        // Both the plain name and the fallback already hold
        // another package: the resolution fails instead of
        // sharing a subproject.
        gateway.branch_subproject_packages = Ok(Some(vec!["other".to_string()]));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let err = worker
            .resolve_branch_project(&gateway, &entry("foo"), "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(err.to_string().contains("foo-2.0"), "{err}");
    }

    #[test]
    fn resolve_batch_branch_project_subset_foreign_and_refusal() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        let batch = crate::batch::BatchRecord {
            id: "batch-abcdef1234567890".to_string(),
            devel_project: "KDE:Gear".to_string(),
            factory_version: "24.08".to_string(),
            upstream_version: "24.12".to_string(),
            target: Target::Factory,
            members: vec!["pkg-a".to_string(), "pkg-b".to_string()],
            release_identity: None,
            status: "pending".to_string(),
            lock: None,
            attempts: 0,
            action_intent: None,
            pending_filing: None,
            member_filings: Vec::new(),
            member_outcomes: Vec::new(),
            sr_id: None,
            filed_at: None,
            branch_project: None,
            handoff: None,
            spawn_record: None,
            ocr_verdict: None,
            batch_stamp: None,
            testing: false,
            escalation_reason: None,
            blocking_member: None,
            partial_approved: false,
            decision: None,
            decided_by: None,
            testing_approved_stamp: None,
            nits_waived_stamp: None,
            budget_charged: Vec::new(),
            created_at: "100".to_string(),
            updated_at: "100".to_string(),
        };
        let packages = vec!["pkg-a".to_string(), "pkg-b".to_string()];
        let executor = DryRunExecutor;
        // Absent: the release-segment name.
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert_eq!(
            worker
                .resolve_batch_branch_project(&gateway, &batch, &packages)
                .unwrap()
                .as_deref(),
            Some("home:scarabeus_iv:branches:kde-gear-24.12")
        );
        // Holding only a subset of the batch (plus a flavor):
        // reused, a resumed run.
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:kde-gear-24.12".to_string(),
            Some(vec!["pkg-a".to_string(), "pkg-b:flavor".to_string()]),
        );
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert_eq!(
            worker
                .resolve_batch_branch_project(&gateway, &batch, &packages)
                .unwrap()
                .as_deref(),
            Some("home:scarabeus_iv:branches:kde-gear-24.12")
        );
        // Foreign package: deterministic hash fallback from the
        // batch identity.
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:kde-gear-24.12".to_string(),
            Some(vec!["foreign".to_string()]),
        );
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert_eq!(
            worker
                .resolve_batch_branch_project(&gateway, &batch, &packages)
                .unwrap()
                .as_deref(),
            Some("home:scarabeus_iv:branches:kde-gear-24.12-abcdef12")
        );
        // Both foreign: refuse.
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:kde-gear-24.12-abcdef12".to_string(),
            Some(vec!["foreign".to_string()]),
        );
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let err = worker
            .resolve_batch_branch_project(&gateway, &batch, &packages)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(err.to_string().contains("kde-gear-24.12"), "{err}");
    }

    #[test]
    fn resolve_branch_project_propagates_a_failed_occupancy_read() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        gateway.branch_subproject_packages = Err(GeectlError::new(
            ErrorKind::NetworkError,
            "the server is unreachable",
        ));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let err = worker
            .resolve_branch_project(&gateway, &entry("foo"), "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
    }

    #[test]
    fn gateway_for_missing_instance_escalates_instead_of_routing_to_default() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway
            .by_instance
            .insert("default".to_string(), FakeObsGateway::new());
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "", &dry);
        let mut entry = leap_16_entry("foo");
        entry.instance = "missing".to_string();
        let outcome = match worker.gateway_for(&entry) {
            Ok(_) => panic!("gateway_for routed a tagged entry with no client"),
            Err(outcome) => outcome,
        };
        assert!(
            matches!(outcome, WorkerOutcome::Escalated { .. }),
            "a tagged entry with no client must escalate, got {outcome:?}"
        );
    }

    #[test]
    fn run_skips_when_devel_already_new() {
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("2.0", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert!(matches!(
            worker.run(&entry("foo"), &mut test_queue()),
            WorkerOutcome::Skipped { .. }
        ));
    }

    #[test]
    fn run_skips_when_open_sr_exists() {
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("1.9", true);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert!(matches!(
            worker.run(&entry("foo"), &mut test_queue()),
            WorkerOutcome::Skipped { .. }
        ));
    }

    #[test]
    fn run_escalates_when_the_entry_instance_has_no_client() {
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway
            .by_instance
            .insert("default".to_string(), gateway_for_foo("1.9", false));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut entry = entry("foo");
        entry.instance = "missing".to_string();
        let outcome = worker.run(&entry, &mut test_queue());
        assert!(
            matches!(outcome, WorkerOutcome::Escalated { .. }),
            "unexpected outcome: {outcome:?}"
        );
    }

    #[test]
    fn run_open_sr_check_names_renamed_devel_package() {
        // The open-SR pre-check names the devel package: the SR
        // targets the devel project under the devel name, so the
        // Factory name misses an open SR for a renamed target.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", true);
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        )));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert!(matches!(
            worker.run(&entry("foo"), &mut test_queue()),
            WorkerOutcome::Skipped { .. }
        ));
        assert_eq!(gateway.has_open_sr_calls(), vec!["foo-renamed".to_string()]);
    }

    #[test]
    fn run_auth_rejected_on_open_sr_check() {
        // The open-SR check rejects the credentials (rotated
        // credentials): the worker reports AuthRejected — a run-level
        // failure — not an escalation of the package.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.has_open_sr = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert!(matches!(
            worker.run(&entry("foo"), &mut test_queue()),
            WorkerOutcome::AuthRejected { .. }
        ));
    }

    #[test]
    fn run_transport_error_on_open_sr_check_escalates() {
        // A non-auth failure of the open-SR check still escalates the
        // package; only auth rejection is run-level.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.has_open_sr = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert!(matches!(
            worker.run(&entry("foo"), &mut test_queue()),
            WorkerOutcome::Escalated { .. }
        ));
    }

    #[test]
    fn run_auth_rejected_on_changelog_read() {
        // A 401 on the gate changelog reads aborts the run: the
        // reads keep the failure kind instead of stringifying it
        // into an Unknown outcome, so the run reports AuthRejected
        // instead of escalating the package and exiting 0.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.source_file = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&entry("foo"), &mut test_queue()) {
            WorkerOutcome::AuthRejected { reason, forge } => {
                assert_eq!(forge, AuthForge::Obs);
                assert!(reason.contains("gate run failed"), "{reason}");
            }
            other => panic!("expected AuthRejected, got {other:?}"),
        }
    }

    #[test]
    fn run_transport_error_on_changelog_read_escalates() {
        // A non-auth failure of the changelog reads still
        // escalates the package; only auth rejection is run-level.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.source_file = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("gate run failed"), "{reason}");
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn run_no_devel_project() {
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert!(matches!(
            worker.run(&entry("foo"), &mut test_queue()),
            WorkerOutcome::NoDevelProject
        ));
    }

    #[test]
    fn run_dry_run_plans_with_payload() {
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&entry("foo"), &mut test_queue()) {
            WorkerOutcome::Planned { plan, payload } => {
                assert_eq!(plan.package, "foo");
                let payload = payload.expect("payload built in dry-run");
                match &payload {
                    FilingPayload::Submit(payload) => {
                        assert_eq!(payload.target_project(), "devel:languages:python");
                        assert_eq!(
                            payload.source_project(),
                            "home:scarabeus_iv:branches:foo-2.0"
                        );
                        assert!(payload.validate_xml().is_ok());
                    }
                    other => panic!("expected Submit payload, got {other:?}"),
                }
                // The dry-run plan records the would-do steps.
                assert!(
                    dry.plan()
                        .iter()
                        .any(|l| l.contains("would branch foo from devel:languages:python"))
                );
            }
            other => panic!("expected Planned, got {other:?}"),
        }
    }

    #[test]
    fn run_dry_run_with_completed_executor_stays_planned() {
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        // A completed executor in dry-run mode: the worker takes the
        // Completed arm, the gateway files nothing (Ok(None)), and the
        // outcome stays Planned — with the submit payload carried for
        // the plan record. (The would-file lines geectl's filing
        // produces live behind the gateway, so they are not asserted
        // here: geectl's behaviour is tested in geectl.)
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("1.9", false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&entry("foo"), &mut test_queue()) {
            WorkerOutcome::Planned { plan, payload } => {
                assert_eq!(plan.package, "foo");
                assert!(matches!(payload, Some(FilingPayload::Submit(_))));
            }
            other => panic!("expected Planned, got {other:?}"),
        }
    }

    #[test]
    fn run_live_without_live_executor_escalates() {
        let dry = DryRun::new(false);
        let gateway = gateway_for_foo("1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert!(matches!(
            worker.run(&entry("foo"), &mut test_queue()),
            WorkerOutcome::Escalated { .. }
        ));
    }

    /// A spec that passes geectl's changelog validation, at the
    /// given version: the shape the `gates` fixtures use.
    fn changelog_spec(version: &str) -> String {
        format!(
            "Name:           foo\nVersion:        {version}\nRelease:        0\nSummary:        Foo test package\nLicense:        MIT\nSource0:        foo-{version}.tar.gz\n\n%description\nFoo test package.\n\n%changelog\n"
        )
    }

    /// A `.changes` file with one entry for the target version: the
    /// target snapshot a changelog check reads.
    fn changelog_target_changes() -> String {
        "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string()
    }

    /// A `.changes` file with one new entry for 2.0 on top of the
    /// target's entry: the branch snapshot a changelog check reads.
    /// A security entry names its CVE, like the plan's generated
    /// entry does. The new entry carries a detail line: geectl's
    /// `entry-needs-detail` fails a bare `Update to <version>` line,
    /// so a plain bump states `* No user-visible changes` and a
    /// security bump names the fix.
    fn changelog_branch_changes(cve: Option<&str>) -> String {
        let (detail, cve_suffix) = match cve {
            Some(cve) => (format!("  * Fix {cve}."), format!(" ({cve})")),
            // The marker is a nested bullet: a top-level `*` fails
            // `changes-file-format` — use `-` at the first level and
            // `*` only nested under it.
            None => ("  * No user-visible changes.".to_string(), String::new()),
        };
        format!(
            "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 2.0{cve_suffix}.\n{detail}\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
        )
    }
    /// A `.changes` file with one new entry for the Leap plan on top
    /// of the target entry: the branch snapshot a Leap changelog
    /// check reads. The entry body is the generated backport line
    /// from the plan verbatim; a backport line names no version
    /// update, so the entry-needs-detail
    /// rule does not fire on it the way it would on a bare
    /// `Update to <version>` line. The entry is authored by the
    /// submitter identity.
    fn changelog_branch_changes_backport() -> String {
        format!(
            "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {CHANGELOG_AUTHOR}\n\n- Backport the upstream fix (Release bump, no version change).\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
        )
    }

    /// A `.changes` file with one new entry for the Leap plan on
    /// top of the target entry, the backport entry naming `cve`:
    /// the branch snapshot a Leap changelog check reads when the
    /// plan claims a CVE.
    fn changelog_branch_changes_backport_cve(cve: &str) -> String {
        format!(
            "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {CHANGELOG_AUTHOR}\n\n- Backport the upstream fix (Release bump, no version change).\n  * Fix {cve}.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
        )
    }

    /// The devel base listing for the canned `foo` target
    /// snapshot (spec 1.9, target changes), keyed apart from
    /// the branch listing: the grader verifies the target
    /// snapshot against it.
    fn can_devel_base_listing(gateway: &mut FakeObsGateway) {
        gateway.source_files_by_key.insert(
            ("devel:languages:python".to_string(), "foo".to_string()),
            gate_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes()),
        );
    }

    /// The Leap update base listing for the canned `foo`
    /// target snapshot, keyed apart from the branch listing.
    fn can_leap_base_listing(gateway: &mut FakeObsGateway) {
        gateway.source_files_by_key.insert(
            ("openSUSE:Leap:15.6:Update".to_string(), "foo".to_string()),
            gate_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes()),
        );
    }

    /// The pool base snapshot the Gitea arm validates against:
    /// the base branch's spec and .changes for the fix branch's
    /// package.
    fn can_gitea_base_target(gateway: &mut FakeObsGateway) {
        // The pool base listing, keyed apart from the fix
        // branch listing: the grader verifies the base
        // snapshot against it.
        gateway.gitea_branch_files_by_key.insert(
            (
                "pool".to_string(),
                "foo".to_string(),
                "slfo-1.2".to_string(),
            ),
            gitea_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes()),
        );
        gateway.gitea_file_by_key.insert(
            (
                "pool".to_string(),
                "foo".to_string(),
                "slfo-1.2".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.gitea_file_by_key.insert(
            (
                "pool".to_string(),
                "foo".to_string(),
                "slfo-1.2".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
    }

    /// A `.changes` file with one new entry for 2.0 on top of the
    /// target's entry: the branch snapshot a Factory changelog check
    /// reads. The entry body is the plan's generated entry verbatim;
    /// the plan entry carries the version move as its detail line, so
    /// entry-needs-detail does not
    /// fire on it the way it would on a bare `Update to <version>`
    /// line. The entry is authored by the submitter identity.
    fn changelog_branch_changes_from_plan() -> String {
        format!(
            "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {CHANGELOG_AUTHOR}\n\n- Update to version 2.0.\n- Update foo from 1.9 to 2.0.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
        )
    }

    /// A `.changes` file with one new entry for 1.9 on top of the
    /// target's entry, the new entry authored by `author`: the
    /// branch snapshot the Gitea-arm changelog test reads. A Leap
    /// backport is a Release bump, so the entry keeps version 1.9.
    fn changelog_branch_changes_under_author(author: &str) -> String {
        format!(
            "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {author}\n\n- Update to 1.9.\n  * No user-visible changes.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
        )
    }

    /// The two-file tree the gate stamps read for the given branch
    /// contents, with the listing hashes computed from those
    /// contents: the gate verifies the validated snapshot bytes
    /// against these hashes, so a placeholder hash would read as a
    /// moved branch.
    fn tree_files_for(
        stem: &str,
        spec: &str,
        changes: &str,
        hash: fn(&str) -> String,
    ) -> std::collections::BTreeMap<String, String> {
        // The listing a real branch carries: spec, changes, and
        // the Source0 tarball the daemon source validator resolves.
        let mut files = std::collections::BTreeMap::from([
            (format!("{stem}.spec"), hash(spec)),
            (format!("{stem}.changes"), hash(changes)),
        ]);
        if let Some(source) = spec.lines().find_map(|line| {
            line.strip_prefix("Source0:")
                .map(|value| value.trim().rsplit("/").next().unwrap_or("").to_string())
        }) && !source.is_empty()
        {
            files.insert(source.clone(), hash(&format!("tarball:{source}")));
        }
        files
    }

    /// The OBS-arm listing for the `foo` branch files.
    fn gate_tree_files_for(
        spec: &str,
        changes: &str,
    ) -> std::collections::BTreeMap<String, String> {
        tree_files_for("foo", spec, changes, obs_content_md5)
    }

    /// The Gitea-arm equivalent of `gate_tree_files_for`: blob SHAs,
    /// not md5s.
    fn gitea_tree_files_for(
        spec: &str,
        changes: &str,
    ) -> std::collections::BTreeMap<String, String> {
        tree_files_for("foo", spec, changes, gitea_blob_sha)
    }

    #[test]
    fn run_live_with_completed_executor_files_generated_entry() {
        // A completed executor in live mode files: the changelog
        // check passes (the worker threads the submitter
        // identity, so the author rule judges; the
        // upstream-releases skip is whitelisted by version
        // match), and the branch entry carries the detail line
        // the plan entry lacks — a generated entry, not the
        // plan template — with no plan-entry match asked for.
        // The abbreviated gate is the validator alone, so the
        // run is ReadyToFile and the filing is handed to the
        // submitter.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.source_files = Ok(gate_tree_files_for(
            &changelog_spec("2.0"),
            &changelog_branch_changes(None),
        ));
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes(None),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_devel_base_listing(&mut gateway);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        // The gate run stamps the queue entry, like the dispatcher
        // dispatches entries that are in the queue: seat it first.
        let entry = entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::ReadyToFile { filing, .. } => {
                assert_eq!(
                    filing.source_project, "home:scarabeus_iv:branches:foo-2.0",
                    "the filing files from the branch project"
                );
                assert_eq!(
                    filing.target_project, "devel:languages:python",
                    "the filing files to the devel project"
                );
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
    }

    #[test]
    fn run_factory_resolves_changelog_target_through_gateway() {
        // The Factory path resolves the changelog target through
        // the gateway's server-side precedence, not the plan: the
        // call names Factory as `own`, the entry package, and the
        // devel pair the step-1 lookup already resolved. A worker
        // that answered the plan target instead would fail this
        // pin on the args, not on the outcome. The run files: the
        // generated branch entry passes the validator, and no
        // plan-entry match is asked for.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.source_files = Ok(gate_tree_files_for(
            &changelog_spec("2.0"),
            &changelog_branch_changes(None),
        ));
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes(None),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_devel_base_listing(&mut gateway);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::ReadyToFile { .. } => {}
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
        assert_eq!(
            gateway.resolve_changelog_target_server_calls(),
            vec![(
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                Some(("devel:languages:python".to_string(), "foo".to_string(),)),
            )],
            "the target resolves through the gateway with the step-1 pair"
        );
    }

    #[test]
    fn run_factory_target_resolution_failure_escalates() {
        // A failed target resolution escalates fail-closed: no gate
        // run is recorded and no filing is handed over. The
        // escalation names the target step, so the remediation
        // points at the resolution read, not the gate.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.resolve_changelog_target_server =
            Err(GeectlError::new(ErrorKind::InternalError, "boom"));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("changelog target resolution failed for foo"),
                    "escalation names the target step: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        assert_eq!(
            gateway.resolve_changelog_target_server_calls().len(),
            1,
            "the resolution was attempted once before escalating"
        );
    }

    #[test]
    fn run_renamed_devel_reads_target_by_devel_name() {
        // A renamed devel package (Factory `foo`, devel
        // `foo-renamed`): the changelog target reads under the
        // devel name, so the target snapshot resolves and the
        // generated branch entry passes the validator against
        // it — no target-less skip, and no plan-entry match is
        // asked for. The branch snapshot reads under the devel
        // name too (see the sibling test): a branch fixture
        // keyed under the Factory name 404s the local read into
        // Unknown before the validator ever runs, so this test
        // keys the branch files under the devel name as well.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        )));
        gateway.resolve_changelog_target_server = Ok(Some((
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        )));
        let branch_spec = "Name:           foo-renamed\nVersion:        2.0\nRelease:        0\nSummary:        foo-renamed test package\nLicense:        MIT\nSource0:        foo-renamed-2.0.tar.gz\n\n%description\nfoo-renamed test package.\n\n%changelog\n"
            .to_string();
        gateway.source_files = Ok(tree_files_for(
            "foo-renamed",
            &branch_spec,
            &changelog_branch_changes(None),
            obs_content_md5,
        ));
        // The subproject already holds the renamed branch package:
        // the resolution must see it as this submission's own, not
        // fall back on a foreign occupancy.
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            Some(vec!["foo-renamed".to_string()]),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.spec".to_string(),
            ),
            branch_spec,
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.changes".to_string(),
            ),
            changelog_branch_changes(None),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        gateway.source_files_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo-renamed".to_string(),
            ),
            tree_files_for(
                "foo-renamed",
                &changelog_spec("1.9"),
                &changelog_target_changes(),
                obs_content_md5,
            ),
        );
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        // The gate run stamps the queue entry, like the dispatcher
        // dispatches entries that are in the queue: seat it first.
        let entry = entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::ReadyToFile { filing, .. } => {
                assert_eq!(
                    filing.source_packages,
                    vec!["foo-renamed".to_string()],
                    "the filing files the branch package under the devel name"
                );
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
    }

    #[test]
    fn run_unchanged_entry_escalates_instead_of_filing() {
        // A renamed devel package whose branch entry is unchanged
        // from the target: the validator refuses it
        // (`submission-carries-entry`), so the gate reads RED and
        // the run escalates instead of filing. The direct
        // changelog_outcome tests pin the validator's verdict;
        // this pins the filing decision on it.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        )));
        gateway.resolve_changelog_target_server = Ok(Some((
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        )));
        let branch_spec = "Name:           foo-renamed\nVersion:        2.0\nRelease:        0\nSummary:        foo-renamed test package\nLicense:        MIT\nSource0:        foo-renamed-2.0.tar.gz\n\n%description\nfoo-renamed test package.\n\n%changelog\n"
            .to_string();
        gateway.source_files = Ok(tree_files_for(
            "foo-renamed",
            &branch_spec,
            &changelog_target_changes(),
            obs_content_md5,
        ));
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            Some(vec!["foo-renamed".to_string()]),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.spec".to_string(),
            ),
            branch_spec,
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        gateway.source_files_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo-renamed".to_string(),
            ),
            tree_files_for(
                "foo-renamed",
                &changelog_spec("1.9"),
                &changelog_target_changes(),
                obs_content_md5,
            ),
        );
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("changelog-validate"),
                    "escalation names the failed changelog check: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn run_renamed_devel_reads_branch_by_devel_name() {
        // A renamed devel package (Factory `foo`, devel
        // `foo-renamed`): the gate reads the branch snapshot under
        // the devel name too, so the changelog check resolves
        // against the real baseline. Without the fix the branch
        // read 404s under the Factory name and the changelog check
        // reads Unknown instead. The run files: the generated
        // branch entry passes the validator, and no plan-entry
        // match is asked for.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        )));
        gateway.resolve_changelog_target_server = Ok(Some((
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        )));
        let branch_spec = "Name:           foo-renamed\nVersion:        2.0\nRelease:        0\nSummary:        foo-renamed test package\nLicense:        MIT\nSource0:        foo-renamed-2.0.tar.gz\n\n%description\nfoo-renamed test package.\n\n%changelog\n"
        .to_string();
        gateway.source_files = Ok(tree_files_for(
            "foo-renamed",
            &branch_spec,
            &changelog_branch_changes(None),
            obs_content_md5,
        ));
        // The subproject already holds the renamed branch package:
        // the resolution must see it as this submission's own, not
        // fall back on a foreign occupancy.
        gateway.branch_subproject_packages_by_key.insert(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            Some(vec!["foo-renamed".to_string()]),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.spec".to_string(),
            ),
            branch_spec,
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.changes".to_string(),
            ),
            changelog_branch_changes(None),
        );
        let target_spec = "Name:           foo-renamed\nVersion:        1.9\nRelease:        0\nSummary:        foo-renamed test package\nLicense:        MIT\nSource0:        foo-renamed-1.9.tar.gz\n\n%description\nfoo-renamed test package.\n\n%changelog\n"
            .to_string();
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.spec".to_string(),
            ),
            target_spec.clone(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo-renamed".to_string(),
                "foo-renamed.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        gateway.source_files_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo-renamed".to_string(),
            ),
            tree_files_for(
                "foo-renamed",
                &target_spec,
                &changelog_target_changes(),
                obs_content_md5,
            ),
        );
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        // The gate run stamps the queue entry, like the dispatcher
        // dispatches entries that are in the queue: seat it first.
        let entry = entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::ReadyToFile { filing, .. } => {
                assert_eq!(
                    filing.source_packages,
                    vec!["foo-renamed".to_string()],
                    "the filing files the branch package under the devel name"
                );
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
    }

    #[test]
    fn own_home_project_refuses_a_foreign_config_home() {
        // Identity fail-closed: a configured home_project that
        // is not the acting login's home proves nothing about
        // the acting user and must not judge cleanup or branch
        // placement.
        assert!(
            own_home_project("home:mallory", Some("alice")).is_err(),
            "foreign config home must not be the acting home"
        );
        assert!(
            own_home_project("home:alice", None).is_err(),
            "config home without an acting login proves no identity"
        );
        assert_eq!(
            own_home_project("home:alice", Some("alice")).unwrap(),
            Some("home:alice".to_string())
        );
        assert_eq!(
            own_home_project("", Some("alice")).unwrap(),
            Some("home:alice".to_string())
        );
        assert_eq!(own_home_project("", None).unwrap(), None);
        assert_eq!(own_home_project("", Some("  ")).unwrap(), None);
    }

    #[test]
    fn payload_from_plan_renamed_devel_names_devel_package() {
        // A renamed devel package (Factory `foo`, devel
        // `foo-renamed`): the SR files the devel package under its
        // own name on both ends — the branch source and the devel
        // target — not the Factory name.
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                Some("foo-renamed"),
                Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
            )
            .unwrap();
        let payload = payload_from_plan(&plan, Some("home:scarabeus_iv")).expect("payload builds");
        assert_eq!(payload.source_package(), "foo-renamed");
        assert_eq!(payload.target_package(), "foo-renamed");
        assert_eq!(payload.target_project(), "devel:languages:python");
        // OBS deletes the branch package (and its project when it
        // was the last package) when the request is accepted.
        assert_eq!(payload.source_update(), SourceUpdate::Cleanup);
    }

    #[test]
    fn payload_from_plan_refuses_foreign_cleanup_source() {
        // The SR payload carries cleanup by default, deleting the
        // source on acceptance: a plan whose branch project is a
        // devel project or another user's home branch refuses
        // instead of filing a request whose acceptance deletes
        // that source.
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        for source in ["devel:languages:python", "home:someoneelse:branches:foo"] {
            let plan = worker
                .build_plan(
                    &entry("foo"),
                    Some("devel:languages:python"),
                    None,
                    Some(source.to_string()),
                )
                .unwrap();
            let err = payload_from_plan(&plan, Some("home:scarabeus_iv")).unwrap_err();
            assert!(format!("{err}").contains("cleanup"), "{source}: {err}");
        }
    }

    #[test]
    fn filing_for_submit_renamed_devel_names_devel_package() {
        // The pending filing hands the submitter the branch package
        // under the devel name: the branch holds the renamed
        // package, so naming the Factory name would file from a
        // package that is not there.
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                Some("foo-renamed"),
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        let filing = filing_for_submit(
            &plan,
            "home:scarabeus_iv",
            "devel:languages:python",
            "tree".to_string(),
            "0123456789abcdef0123456789abcdef",
        );
        assert_eq!(filing.source_packages, vec!["foo-renamed".to_string()]);
        assert_eq!(
            filing
                .identity
                .source_revs
                .get("foo-renamed")
                .map(String::as_str),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(filing.target_project, "devel:languages:python");
    }

    #[test]
    fn filing_for_maintenance_arms_carry_only_their_own_pin() {
        // Each maintenance filing carries the pin its arm
        // files by and nothing from the other arm: the OBS
        // incident pins the expanded srcmd5 per source
        // package, the Gitea filing pins the checked head.
        // A cross-arm pin would drop the filing at the
        // submitter's shape judgement.
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        let instance = leap_15_6_instance();
        let filing = filing_for_maintenance_obs(
            &plan,
            &instance,
            "tree".to_string(),
            "0123456789abcdef0123456789abcdef",
        );
        assert_eq!(
            filing
                .identity
                .source_revs
                .get("foo.openSUSE_Leap_15.6_Update")
                .map(String::as_str),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(filing.identity.source_revs.len(), 1);
        assert!(filing.identity.gitea_head_sha.is_none());

        let options = PrCreateOptions::new(
            "scarabeus_iv:foo-leap-16.0",
            "slfo-1.2",
            "Update foo to 2.0",
        )
        .unwrap();
        let filing = filing_for_maintenance_gitea(
            &plan,
            "pool",
            "foo",
            &options,
            "tree".to_string(),
            "0123456789abcdef0123456789abcdef01234567",
        );
        assert_eq!(
            filing.identity.gitea_head_sha.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        assert!(filing.identity.source_revs.is_empty());
    }

    #[test]
    fn run_escalates_when_devel_version_recheck_fails() {
        // Dispatch-time dedup re-check: the devel project resolves,
        // but the devel-version check fails — the worker escalates
        // fail-closed instead of filing on an unchecked dedup.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.devel_version = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated {
                reason, handoff, ..
            } => {
                assert!(reason.contains("devel version check failed"));
                // The escalation carries the handoff record for the
                // LLM: kind, step, and fingerprint identify the
                // unknown; no lock is held in this test, so no time
                // remainder is measured.
                let record = handoff.expect("escalation carries a handoff record");
                assert_eq!(record.kind, HandoffKind::Llm);
                assert_eq!(record.step, "dedup");
                assert_eq!(record.fingerprint, format!("dedup:{reason}"),);
                assert_eq!(record.attempt, 1);
                assert_eq!(record.time_remaining_secs, None);
                assert_eq!(record.tokens_remaining, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn run_escalates_when_open_sr_recheck_fails() {
        // The devel version check passes, but the open-SR check fails
        // — escalate fail-closed.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.has_open_sr = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("open-SR check failed"));
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn run_live_without_credentials_escalates_at_open_sr_check() {
        // No credentials: the open-SR re-check reports the missing
        // credentials, so the run escalates fail-closed there and
        // never reaches filing. The filing-level no-creds fail-closed
        // is covered by tests/test_sr.rs.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.has_open_sr = Err(GeectlError::new(
            ErrorKind::MissingCredentials,
            "checking for open submit requests requires OBS credentials (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY)",
        ));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("open-SR check failed"), "{reason}");
                // The geectl no-credentials error names GEECTL_OBS_*;
                // freshcrab reads the same variables, so the worker
                // reason names them verbatim.
                assert!(reason.contains("GEECTL_OBS_USERNAME"), "{reason}");
                assert!(reason.contains("GEECTL_OBS_SSH_KEY"), "{reason}");
                assert!(!reason.contains("OSC_USERNAME"), "{reason}");
                assert!(!reason.contains("OSC_PASSWORD"), "{reason}");
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn map_failure_to_outcome_names_geectl_credential_vars_and_preserves_kind() {
        // A fake geectl error naming GEECTL_OBS_* variables: the
        // outcome reason names them verbatim — freshcrab reads the
        // same variables — and the kind still decides auth-reject
        // vs escalate. One mapper serves both the OBS-check and the
        // filing paths; only `what` differs.
        let err = GeectlError::new(
            ErrorKind::MissingCredentials,
            "checking for open submit requests requires OBS credentials (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY)",
        );
        match map_failure_to_outcome(&err, "open-SR check failed for foo", AuthForge::Obs) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("open-SR check failed for foo"), "{reason}");
                assert!(
                    reason.contains("(GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY)"),
                    "{reason}"
                );
                assert!(!reason.contains("OSC_"), "{reason}");
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        match map_failure_to_outcome(&err, "SR filing failed", AuthForge::Obs) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("SR filing failed"), "{reason}");
                assert!(
                    reason.contains("(GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY)"),
                    "{reason}"
                );
                assert!(!reason.contains("OSC_"), "{reason}");
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        let auth_err = GeectlError::new(
            ErrorKind::AuthFailed,
            "set GEECTL_OBS_USERNAME and GEECTL_OBS_SSH_KEY",
        );
        match map_failure_to_outcome(&auth_err, "open-SR check failed for foo", AuthForge::Obs) {
            WorkerOutcome::AuthRejected { reason, forge } => {
                assert_eq!(forge, AuthForge::Obs);
                assert!(reason.contains("GEECTL_OBS_USERNAME"), "{reason}");
                assert!(reason.contains("GEECTL_OBS_SSH_KEY"), "{reason}");
                assert!(!reason.contains("OSC_USERNAME"), "{reason}");
                assert!(!reason.contains("OSC_PASSWORD"), "{reason}");
            }
            other => panic!("expected AuthRejected, got {other:?}"),
        }
        match map_failure_to_outcome(&auth_err, "SR filing failed", AuthForge::Obs) {
            WorkerOutcome::AuthRejected { reason, forge } => {
                assert_eq!(forge, AuthForge::Obs);
                assert!(reason.contains("GEECTL_OBS_USERNAME"), "{reason}");
                assert!(reason.contains("GEECTL_OBS_SSH_KEY"), "{reason}");
                assert!(!reason.contains("OSC_USERNAME"), "{reason}");
                assert!(!reason.contains("OSC_PASSWORD"), "{reason}");
            }
            other => panic!("expected AuthRejected, got {other:?}"),
        }
        // A Gitea auth failure carries the Gitea forge: the
        // dispatcher renders the Gitea token remediation from it,
        // never the OBS one. The Gitea wording passes through
        // unchanged.
        let gitea_auth_err = GeectlError::new(
            ErrorKind::AuthFailed,
            "Gitea authentication failed: check GEECTL_GITEA_TOKEN",
        );
        match map_failure_to_outcome(
            &gitea_auth_err,
            "maintenance target build failed",
            AuthForge::Gitea,
        ) {
            WorkerOutcome::AuthRejected { reason, forge } => {
                assert_eq!(forge, AuthForge::Gitea);
                assert!(reason.contains("GEECTL_GITEA_TOKEN"), "{reason}");
            }
            other => panic!("expected AuthRejected, got {other:?}"),
        }
    }

    #[test]
    fn escalate_failure_maps_once_and_attaches_the_handoff() {
        // The failure maps to its outcome once: a non-auth
        // failure escalates with the handoff record for the
        // step attached, and an auth failure stays run-level
        // (`AuthRejected`, no record) — the batch stops instead
        // of escalating one package.
        let dry = DryRun::new(false);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = entry("foo");
        let err = GeectlError::new(ErrorKind::NetworkError, "transport error");
        match worker.escalate_failure(
            &entry,
            &err,
            "open-SR check failed for foo",
            AuthForge::Obs,
            "dedup",
            None,
        ) {
            WorkerOutcome::Escalated { reason, handoff } => {
                assert!(reason.contains("open-SR check failed for foo"), "{reason}");
                let record = handoff.expect("escalation carries a handoff record");
                assert_eq!(record.step, "dedup");
                assert_eq!(record.kind, HandoffKind::Llm);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        let auth_err = GeectlError::new(
            ErrorKind::AuthFailed,
            "set GEECTL_OBS_USERNAME and GEECTL_OBS_SSH_KEY",
        );
        match worker.escalate_failure(
            &entry,
            &auth_err,
            "open-SR check failed for foo",
            AuthForge::Obs,
            "dedup",
            None,
        ) {
            WorkerOutcome::AuthRejected { reason, forge } => {
                assert_eq!(forge, AuthForge::Obs);
                assert!(reason.contains("GEECTL_OBS_USERNAME"), "{reason}");
                assert!(!reason.contains("OSC_USERNAME"), "{reason}");
                assert!(!reason.contains("OSC_PASSWORD"), "{reason}");
            }
            other => panic!("expected AuthRejected, got {other:?}"),
        }
    }

    #[test]
    fn build_plan_parses_entry_cves_through_cve_id() {
        // Queue entries carry CVE ids as strings; the plan carries
        // them as geectl CveIds, parsed here — a mistyped id fails
        // the plan instead of flowing into the payload raw.
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "", &dry);
        let good = entry("foo").with_cves(vec![
            "cve-2026-12345".to_string(),
            "CVE-2024-1234".to_string(),
        ]);
        let plan = worker
            .build_plan(&good, Some("devel:languages:python"), None, None)
            .unwrap();
        assert_eq!(
            plan.cves.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
            vec!["CVE-2026-12345", "CVE-2024-1234"]
        );
        // A mistyped CVE fails the plan, never the payload.
        let bad = entry("foo").with_cves(vec!["not-a-cve".to_string()]);
        assert!(
            worker
                .build_plan(&bad, Some("devel:languages:python"), None, None)
                .is_err()
        );
    }

    #[test]
    fn payload_from_plan_without_branch_project_errors() {
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "", &dry);
        let plan = worker
            .build_plan(&entry("foo"), Some("devel:languages:python"), None, None)
            .unwrap();
        let err = payload_from_plan(&plan, Some("home:scarabeus_iv")).unwrap_err();
        assert!(
            format!("{err}").contains("branch project is unresolved"),
            "{err}"
        );
        assert!(format!("{err}").contains("GEECTL_OBS_SSH_KEY"), "{err}");
        assert!(format!("{err}").contains("SSH-only"), "{err}");
    }

    /// A Leap 15.6 security entry for `package` (CVE-driven, as the
    /// Leap watcher will produce; see docs/leap-and-cve.md).
    fn leap_entry(package: &str) -> QueueEntry {
        let mut e = QueueEntry::new(
            package,
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Security,
        );
        e.cves = vec!["CVE-2026-12345".to_string()];
        e
    }

    /// A fresh single store for one `run`: a unique temp path so
    /// parallel tests never share a queue file (and its flock).
    /// The store file itself is never saved by a `run`, so only
    /// the empty lock file is left behind in the temp dir.
    fn test_queue() -> Queue {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = format!(
            "{}/freshcrab-worker-test-queue-{}-{n}.json",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        );
        Queue::open(&path).expect("test queue")
    }

    /// A Leap 16.0 security entry for `package`: the git-maintained
    /// release, so `run_maintenance` routes it to the Gitea arm.
    fn leap_16_entry(package: &str) -> QueueEntry {
        let mut e = QueueEntry::new(
            package,
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "16.0".to_string(),
            },
            UpdateKind::Security,
        );
        e.cves = vec!["CVE-2026-12345".to_string()];
        e
    }

    /// A Leap 16.0 entry whose tree carries a GREEN gate stamp with
    /// the build and the review recorded: the worker binds the
    /// build and the review from this stamp to the filed base in
    /// the pool-stamp store, and the exact-tree pool gate reads
    /// the store record.
    fn stamped_leap_16_entry(package: &str) -> QueueEntry {
        let mut entry = leap_16_entry(package);
        let files = std::collections::BTreeMap::from([
            (
                "foo.spec".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
            (
                "foo.changes".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
        ]);
        assert!(entry.record_gate_green_stamped(
            files,
            crate::provenance::EvidenceProvenance::Attested,
            crate::test_support::attested_gate_checks(),
        ));
        let tree = entry
            .gate_stamp
            .as_ref()
            .expect("stamped entry")
            .tree
            .clone();
        assert!(
            entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
        );
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            &"e".repeat(64),
            crate::provenance::EvidenceProvenance::Proven
        ));
        entry
    }

    #[test]
    fn pool_gate_reads_the_fresh_stamp_for_the_planned_instance() {
        let dry = DryRun::new(false);
        let mut queue = test_queue();
        let mut other = leap_16_entry("foo");
        other.instance = "other".into();
        queue.add(other.clone(), DedupChecks::none(), &dry).unwrap();
        let mut stamped = stamped_leap_16_entry("foo");
        stamped.instance = "planned".into();
        let mut batch = stamped.clone();
        batch.gate_stamp = None;
        queue.add(stamped, DedupChecks::none(), &dry).unwrap();
        let fresh = Worker::fresh_pool_entry(&queue, &batch).unwrap();
        assert!(crate::gates::record_pool_stamp_from_gate(
            &mut queue, &fresh, "slfo-1.2", &dry
        ));
        assert!(crate::gates::pool_gate_input(&queue, &fresh, "slfo-1.2", false).is_some());
        assert!(
            Worker::fresh_pool_entry(&queue, &other)
                .unwrap()
                .gate_stamp
                .is_none()
        );
    }

    #[test]
    fn build_plan_leap_has_no_devel_project() {
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &leap_entry("foo"),
                None,
                None,
                Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string()),
            )
            .unwrap();
        assert_eq!(plan.devel_project, None);
        assert_eq!(
            plan.target,
            Target::Leap {
                version: "15.6".to_string()
            }
        );
        assert!(plan.description.contains("Leap 15.6 ships 1.9"));
        assert!(plan.description.contains("CVE-2026-12345"));
        // A Leap plan is a backport: its description and .changes
        // entry must not claim a version bump.
        assert!(
            plan.description
                .contains("Backport the fix for foo to Leap 15.6")
        );
        assert!(!plan.description.contains("Bumps Version"));
        assert!(
            plan.changes_entry
                .contains("Backport the fix for CVE-2026-12345")
        );
        assert!(!plan.changes_entry.contains("Update to version"));
    }

    #[test]
    fn run_maintenance_dry_run_plans_with_incident_payload() {
        let dry = DryRun::new(true);
        let gateway = gateway_for_leap_foo();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Planned { plan, payload } => {
                assert_eq!(plan.package, "foo");
                assert_eq!(plan.devel_project, None);
                let payload = payload.expect("payload built in dry-run");
                match &payload {
                    FilingPayload::Maintenance(MaintenanceTarget::Obs(payload)) => {
                        assert_eq!(
                            payload.source_project(),
                            "home:scarabeus_iv:branches:OBS_Maintained:foo"
                        );
                        assert_eq!(payload.source_packages().len(), 1);
                        assert_eq!(
                            payload.source_packages()[0],
                            "foo.openSUSE_Leap_15.6_Update"
                        );
                        assert_eq!(payload.target_project(), "openSUSE:Maintenance");
                        assert_eq!(
                            payload.target_releaseproject(),
                            Some("openSUSE:Leap:15.6:Update")
                        );
                        // Cleanup opted in: OBS deletes the branch
                        // package on acceptance.
                        assert_eq!(payload.source_update(), Some(SourceUpdate::Cleanup));
                        assert!(payload.validate_xml().is_ok());
                        // The filed description is the backport text,
                        // not a version-bump claim.
                        assert!(
                            payload
                                .description()
                                .contains("Backport the fix for foo to Leap 15.6")
                        );
                        assert!(!payload.description().contains("Bumps Version"));
                    }
                    other => panic!("expected Maintenance payload, got {other:?}"),
                }
                // The maintenance branch step goes through the
                // gateway: the executor requested the branch for the
                // package (the fake records the call; the real gateway
                // records the would-branch line in dry-run).
                assert_eq!(gateway.maintenance_branch_calls(), vec!["foo".to_string()]);
            }
            other => panic!("expected Planned, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_live_with_completed_executor_escalates_on_unproven_gate() {
        // A completed Leap executor in live mode escalates: the
        // changelog check reads Note (the branch spec is 2.0
        // against the planned 1.9, so the upstream-releases skip
        // is not whitelisted), so the gate run stays NOT-PROVEN
        // and no incident filing is handed over.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_foo();
        // The tree listing is pinned to the branched package name
        // only: the package in the branch project is the dotted
        // `foo.openSUSE_Leap_15.6_Update`, not `foo`, so a gate
        // read for `foo` must fail here instead of passing on a
        // canned listing.
        gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no listing canned"));
        gateway.source_files_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
            ),
            gate_tree_files_for(
                &changelog_spec("2.0"),
                &changelog_branch_changes(Some("CVE-2026-12345")),
            ),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes(Some("CVE-2026-12345")),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_leap_base_listing(&mut gateway);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = leap_entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("not proven"),
                    "escalation names the unproven gate: {reason}"
                );
                assert!(
                    reason.contains("changelog-validate"),
                    "escalation names the unproven changelog check: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_resolves_changelog_target_through_gateway() {
        // The OBS maintenance arm resolves the changelog target
        // through the gateway's server-side precedence, not the
        // plan's instance pair: the call names the branch project
        // as `own`, the dotted branch package, and no devel - a
        // Leap plan has none. A worker that answered the instance
        // pair instead would fail this pin on the args.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_foo();
        gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no listing canned"));
        gateway.source_files_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
            ),
            gate_tree_files_for(
                &changelog_spec("2.0"),
                &changelog_branch_changes(Some("CVE-2026-12345")),
            ),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes(Some("CVE-2026-12345")),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_leap_base_listing(&mut gateway);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = leap_entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("not proven"),
                    "escalation names the unproven gate: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        assert_eq!(
            gateway.resolve_changelog_target_server_calls(),
            vec![(
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                None,
            )],
            "the target resolves through the gateway with the branch pair"
        );
    }

    #[test]
    fn run_maintenance_live_ready_to_file_carries_verdict() {
        // A completed Leap executor in live mode hands a filing to
        // the submitter once the gate is GREEN: the branch entry
        // carries the plan backport line verbatim, the branch spec
        // keeps the Leap version, so the changelog check passes and
        // the branch-entry check matches. The daemon grader's
        // verdict rides the filing outcome, boxed, for the
        // submitter to file with — the executor's GO claim
        // proves nothing and is not what files.
        struct VerdictExecutor {
            verdict: OcrVerdict,
        }
        impl UpdateExecutor for VerdictExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    self.verdict.clone(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_foo();
        gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no listing canned"));
        gateway.source_files_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
            ),
            gate_tree_files_for(&changelog_spec("1.9"), &changelog_branch_changes_backport()),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes_backport(),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_leap_base_listing(&mut gateway);
        let executor = VerdictExecutor {
            verdict: test_verdict(),
        };
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        // A plain Leap entry: the plan backport line is 62 chars, so
        // it fits the .changes 67-char wrap the branch entry must
        // satisfy verbatim.
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::ReadyToFile {
                plan,
                filing,
                ocr_verdict,
            } => {
                assert_eq!(plan.package, "foo");
                assert_eq!(filing.kind, "maintenance-obs");
                let verdict = ocr_verdict;
                assert!(verdict.is_daemon_proven(), "daemon verdict: {verdict:?}");
                assert_eq!(verdict.tree(), filing.tree);
                assert_eq!(verdict.grader(), "daemon-grader:test");
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
        // The daemon build leg read the branch project and
        // the dotted branch package, the pair whose specified
        // repository carries the evidence.
        assert!(
            gateway.build_results_calls.borrow().contains(&(
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
            )),
            "maintenance build read key: {:?}",
            gateway.build_results_calls.borrow()
        );
    }

    #[test]
    fn deferred_grading_strips_a_forged_proven_claim() {
        // Dry/report collect defers grading: the held filing
        // carries the worker claim capped attested with any
        // claimed daemon evidence stripped, and the stamp is
        // inconsistent for live filing. A forged proven verdict
        // for the exact tree never records daemon-proven and
        // never counts toward graduation.
        struct ForgedExecutor {
            verdict: OcrVerdict,
        }
        impl UpdateExecutor for ForgedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    self.verdict.clone(),
                    CompletedEvidence::clean(),
                ))
            }
            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                true
            }
            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_foo();
        can_leap_branch_files(&mut gateway);
        let tree = QueueEntry::gate_tree_key(&gate_tree_files_for(
            &changelog_spec("1.9"),
            &changelog_branch_changes_backport(),
        ));
        let forged = crate::test_support::daemon_go_for_tree(&tree);
        assert!(forged.is_daemon_proven());
        let executor = ForgedExecutor { verdict: forged };
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_daemon_grader_enabled(false);
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::ReadyToFile {
                filing,
                ocr_verdict,
                ..
            } => {
                assert_eq!(filing.tree, tree);
                assert_eq!(
                    ocr_verdict.provenance(),
                    crate::provenance::EvidenceProvenance::Attested
                );
                assert!(ocr_verdict.daemon_evidence().is_none());
                assert!(!ocr_verdict.is_daemon_proven());
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
        let stamp = queue
            .find("foo")
            .expect("entry")
            .gate_stamp
            .as_ref()
            .expect("deferred stamp");
        assert!(!stamp.provenance_consistent(), "deferred stamp: {stamp:?}");
        assert!(stamp.adversarial_evidence_digest().is_none());
    }

    #[test]
    fn grader_is_not_spent_when_another_leg_is_not_green() {
        // The daemon grader is an agent run: it grades only
        // when every other leg passes. An incomplete built-RPM
        // set leaves spec-notices NOT-PROVEN — the executor's
        // clean reported counters prove nothing — so no grader
        // spend and no stamp.
        struct CountingGrader {
            calls: std::cell::Cell<usize>,
        }
        impl crate::grader::DaemonGrader for CountingGrader {
            fn grade(
                &self,
                _request: &crate::grader::GraderRequest<'_>,
            ) -> crate::grader::GradeOutcome {
                self.calls.set(self.calls.get() + 1);
                crate::grader::GradeOutcome::not_spawned("counting grader must not run".to_string())
            }
        }
        struct NoMetricsExecutor;
        impl UpdateExecutor for NoMetricsExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }
            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                true
            }
            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_foo();
        can_leap_branch_files(&mut gateway);
        gateway.candidate_rpms = Some(Ok(crate::gates::CandidateRpms {
            files: Vec::new(),
            complete: false,
            incomplete_reason: Some("judged build cells are not all settled".to_string()),
        }));
        let grader = CountingGrader {
            calls: std::cell::Cell::new(0),
        };
        let executor = NoMetricsExecutor;
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_daemon_grader(&grader);
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("spec-notices"), "{reason}");
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        assert_eq!(grader.calls.get(), 0, "grader spent on a non-green gate");
    }

    #[test]
    fn run_maintenance_soname_absent_from_update_judged_against_release() {
        // First maintenance update of a shipped library:
        // absent from :Update, present in the release
        // project, candidate drops its soname. The leg reads
        // both shipped projects and fails RED, never the
        // new-package Pass absence from :Update alone gave.
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_foo();
        gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no listing canned"));
        gateway.source_files_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
            ),
            gate_tree_files_for(&changelog_spec("1.9"), &changelog_branch_changes_backport()),
        );
        for (project, package, name, text) in [
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo",
                "foo.openSUSE_Leap_15.6_Update",
                "foo.spec",
                changelog_spec("1.9"),
            ),
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo",
                "foo.openSUSE_Leap_15.6_Update",
                "foo.changes",
                changelog_branch_changes_backport(),
            ),
            (
                "openSUSE:Leap:15.6:Update",
                "foo",
                "foo.spec",
                changelog_spec("1.9"),
            ),
            (
                "openSUSE:Leap:15.6:Update",
                "foo",
                "foo.changes",
                changelog_target_changes(),
            ),
        ] {
            gateway.source_file_by_key.insert(
                (project.to_string(), package.to_string(), name.to_string()),
                text,
            );
        }
        gateway.binary_abi_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "openSUSE_Leap_15.6_Update".to_string(),
            ),
            Ok(Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.2()(64bit)"],
                "x86_64",
            )])),
        );
        gateway.binary_abi_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(None),
        );
        gateway.binary_abi_by_key.insert(
            (
                "openSUSE:Leap:15.6".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )])),
        );
        let executor = AllStepsExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("RED"), "{reason}");
                assert!(reason.contains("soname-abi"), "{reason}");
            }
            other => panic!("expected Escalated on the release soname drop, got {other:?}"),
        }
        let calls = gateway.binary_abi_calls.borrow();
        assert!(
            calls.contains(&(
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "standard".to_string()
            )) && calls.contains(&(
                "openSUSE:Leap:15.6".to_string(),
                "foo".to_string(),
                "standard".to_string()
            )),
            "both shipped projects read: {calls:?}"
        );
    }

    #[test]
    fn daemon_no_go_is_recorded_with_ocr_review_handoff_and_reused() {
        // A daemon grader NO-GO is a verdict, not a gate string:
        // it records on the entry (streak reset, daemon-proven),
        // escalates with the `ocr-review` handoff carrying the
        // findings like a worker NO-GO, and a re-collect of the
        // same evidence reuses it instead of re-grading.
        struct CountingNoGoGrader {
            calls: std::cell::Cell<usize>,
        }
        impl crate::grader::DaemonGrader for CountingNoGoGrader {
            fn grade(
                &self,
                request: &crate::grader::GraderRequest<'_>,
            ) -> crate::grader::GradeOutcome {
                self.calls.set(self.calls.get() + 1);
                let evidence = crate::grader::DaemonGraderEvidence {
                    tree: request.tree.clone(),
                    evidence_digest: request.evidence_digest(),
                    tree_digest: crate::grader::evidence_tree_digest(
                        &request.tree,
                        request.identity,
                        request.files,
                    ),
                    grader: "daemon-grader:test".to_string(),
                    tool: "test grader".to_string(),
                    model: "test/model".to_string(),
                };
                crate::grader::GradeOutcome::spawned(
                    OcrVerdict::no_go(
                        request.tree.clone(),
                        "daemon-grader:test".to_string(),
                        Some("test/model".to_string()),
                        "2026-12-23T00:00:00Z".to_string(),
                        vec![OcrFinding {
                            file: "foo.spec".to_string(),
                            line: 3,
                            evidence: "daemon low finding".to_string(),
                            grade: OcrGrade::Low,
                        }],
                    )
                    .and_then(|verdict| verdict.with_daemon_evidence(evidence)),
                )
            }
            fn model(&self) -> Option<&str> {
                Some("test/model")
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_foo();
        can_leap_branch_files(&mut gateway);
        let tree = QueueEntry::gate_tree_key(&gate_tree_files_for(
            &changelog_spec("1.9"),
            &changelog_branch_changes_backport(),
        ));
        let grader = CountingNoGoGrader {
            calls: std::cell::Cell::new(0),
        };
        let executor = CompletedExecutor;
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_daemon_grader(&grader);
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        entry.testing_graduation_streak = 2;
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, handoff } => {
                assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
                let record = handoff.expect("daemon NO-GO carries a handoff record");
                assert_eq!(record.step, "ocr-review");
                assert_eq!(record.fingerprint, format!("ocr-review:{tree}"));
                assert!(
                    record.evidence.contains("daemon low finding"),
                    "handoff evidence carries the finding: {}",
                    record.evidence
                );
                assert!(
                    record.evidence.contains("daemon-grader:test"),
                    "handoff evidence names the grader: {}",
                    record.evidence
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        let stored = queue.find("foo").unwrap();
        let verdict = stored
            .ocr_verdict
            .as_ref()
            .expect("daemon NO-GO recorded on the entry");
        assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
        assert!(verdict.is_daemon_proven(), "recorded verdict: {verdict:?}");
        assert_eq!(verdict.tree(), tree);
        assert_eq!(
            stored.testing_graduation_streak, 0,
            "NO-GO resets the streak"
        );
        assert!(stored.gate_stamp.is_none(), "red run stamps nothing");
        assert_eq!(grader.calls.get(), 1);
        assert_eq!(worker.take_grader_spends().len(), 1, "one grader spend");
        // Re-collect of identical evidence reuses the recorded
        // NO-GO: no second grader spend, same handoff. Reuse
        // is free even when the budget decision denies a
        // fresh grader.
        worker.set_grader_budget(GraderBudget::Denied("month token budget spent".to_string()));
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, handoff } => {
                assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
                assert_eq!(
                    handoff.expect("handoff").fingerprint,
                    format!("ocr-review:{tree}")
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        assert_eq!(
            grader.calls.get(),
            1,
            "recorded NO-GO reused, not re-graded"
        );
        assert!(
            worker.take_grader_spends().is_empty(),
            "reuse spends nothing"
        );
    }

    #[test]
    fn completed_no_go_claim_blocks_before_daemon_grading_and_deferred_stamping() {
        // A live synchronous executor reporting Completed with a
        // NO-GO claim is judged like a collect NO-GO: recorded
        // attested on the entry (streak reset), escalated with
        // the `ocr-review` handoff, and never graded over or
        // stamped beside — neither by a daemon grader GO nor by
        // deferred grading's held GREEN stamp.
        struct CountingGoGrader {
            calls: std::cell::Cell<usize>,
        }
        impl crate::grader::DaemonGrader for CountingGoGrader {
            fn grade(
                &self,
                request: &crate::grader::GraderRequest<'_>,
            ) -> crate::grader::GradeOutcome {
                self.calls.set(self.calls.get() + 1);
                let evidence = crate::grader::DaemonGraderEvidence {
                    tree: request.tree.clone(),
                    evidence_digest: request.evidence_digest(),
                    tree_digest: crate::grader::evidence_tree_digest(
                        &request.tree,
                        request.identity,
                        request.files,
                    ),
                    grader: "daemon-grader:test".to_string(),
                    tool: "test grader".to_string(),
                    model: "test/model".to_string(),
                };
                crate::grader::GradeOutcome::spawned(
                    OcrVerdict::go(
                        request.tree.clone(),
                        "daemon-grader:test".to_string(),
                        Some("test/model".to_string()),
                        "2026-12-23T00:00:00Z".to_string(),
                    )
                    .and_then(|verdict| verdict.with_daemon_evidence(evidence)),
                )
            }
            fn model(&self) -> Option<&str> {
                Some("test/model")
            }
        }
        struct NoGoExecutor {
            verdict: OcrVerdict,
        }
        impl UpdateExecutor for NoGoExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    self.verdict.clone(),
                    CompletedEvidence::clean(),
                ))
            }
            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                true
            }
            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_foo();
        can_leap_branch_files(&mut gateway);
        let tree = QueueEntry::gate_tree_key(&gate_tree_files_for(
            &changelog_spec("1.9"),
            &changelog_branch_changes_backport(),
        ));
        let claim = OcrVerdict::no_go(
            tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-23T00:00:00Z".to_string(),
            vec![OcrFinding {
                file: "foo.spec".to_string(),
                line: 3,
                evidence: "worker low finding".to_string(),
                grade: OcrGrade::Low,
            }],
        )
        .unwrap();
        let executor = NoGoExecutor { verdict: claim };
        let leap_entry = |streak: u32| {
            let mut entry = QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Leap {
                    version: "15.6".to_string(),
                },
                UpdateKind::Routine,
            );
            entry.testing_graduation_streak = streak;
            entry
        };
        // Live grading: the daemon GO never gets to file over
        // the claimed NO-GO — the grader is not even spent.
        let grader = CountingGoGrader {
            calls: std::cell::Cell::new(0),
        };
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_daemon_grader(&grader);
        let entry = leap_entry(2);
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, handoff } => {
                assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
                let record = handoff.expect("claimed NO-GO carries a handoff record");
                assert_eq!(record.step, "ocr-review");
                assert_eq!(record.fingerprint, format!("ocr-review:{tree}"));
                assert!(
                    record.evidence.contains("worker low finding"),
                    "handoff evidence carries the finding: {}",
                    record.evidence
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        assert_eq!(grader.calls.get(), 0, "grader spent beside a claimed NO-GO");
        assert!(worker.take_grader_spends().is_empty());
        let stored = queue.find("foo").unwrap();
        let verdict = stored
            .ocr_verdict
            .as_ref()
            .expect("claimed NO-GO recorded on the entry");
        assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
        assert_eq!(verdict.tree(), tree);
        assert!(
            !verdict.is_daemon_proven(),
            "worker claim records attested, never daemon-proven: {verdict:?}"
        );
        assert_eq!(
            stored.testing_graduation_streak, 0,
            "NO-GO resets the streak"
        );
        assert!(
            stored.gate_stamp.is_none(),
            "no stamp beside a claimed NO-GO"
        );
        // Deferred grading: no held GREEN stamp beside the
        // attested NO-GO either — the same escalation.
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_daemon_grader_enabled(false);
        let entry = leap_entry(2);
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, handoff } => {
                assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
                assert_eq!(
                    handoff.expect("handoff").fingerprint,
                    format!("ocr-review:{tree}")
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        let stored = queue.find("foo").unwrap();
        assert_eq!(
            stored.ocr_verdict.as_ref().map(|verdict| verdict.kind()),
            Some(OcrVerdictKind::NoGo)
        );
        assert_eq!(
            stored.testing_graduation_streak, 0,
            "NO-GO resets the streak"
        );
        assert!(
            stored.gate_stamp.is_none(),
            "deferred grading stamps no GREEN beside a claimed NO-GO"
        );
    }

    #[test]
    fn completed_no_go_claim_blocks_the_factory_finish() {
        // The Factory finish judges the claimed NO-GO the same
        // way: recorded, streak reset, `ocr-review` handoff, no
        // stamp and no ReadyToFile for the daemon GO to file.
        struct NoGoExecutor {
            verdict: OcrVerdict,
        }
        impl UpdateExecutor for NoGoExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    self.verdict.clone(),
                    CompletedEvidence::clean(),
                ))
            }
            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                true
            }
            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = forged_claim_gateway();
        can_devel_base_listing(&mut gateway);
        let tree = QueueEntry::gate_tree_key(&gate_tree_files_for(
            &changelog_spec("2.0"),
            &changelog_branch_changes(None),
        ));
        let claim = OcrVerdict::no_go(
            tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-23T00:00:00Z".to_string(),
            vec![OcrFinding {
                file: "foo.spec".to_string(),
                line: 3,
                evidence: "worker low finding".to_string(),
                grade: OcrGrade::Low,
            }],
        )
        .unwrap();
        let executor = NoGoExecutor { verdict: claim };
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut entry = entry("foo");
        entry.testing_graduation_streak = 2;
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, handoff } => {
                assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
                let record = handoff.expect("claimed NO-GO carries a handoff record");
                assert_eq!(record.step, "ocr-review");
                assert_eq!(record.fingerprint, format!("ocr-review:{tree}"));
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        let stored = queue.find("foo").unwrap();
        assert_eq!(
            stored.ocr_verdict.as_ref().map(|verdict| verdict.kind()),
            Some(OcrVerdictKind::NoGo)
        );
        assert_eq!(
            stored.testing_graduation_streak, 0,
            "NO-GO resets the streak"
        );
        assert!(
            stored.gate_stamp.is_none(),
            "no stamp beside a claimed NO-GO"
        );
    }

    #[test]
    fn grader_target_snapshot_is_verified_against_the_base_listing() {
        // The target spec/changes snapshot is staged as the
        // grader's diff base, so it verifies against the base
        // listing like every other staged base file: bytes that
        // do not hash to their listing entry (mismatch), a file
        // the listing carries but the snapshot lacks beside a
        // branch file of the same name (missing), and a snapshot
        // file beside no listing entry or beside an absent base
        // (phantom) all leave the grader unavailable instead of
        // grading against an unverified base. Both arms, spec
        // and changes.
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let plan = factory_plan_with_instance("");
        let local = PackageSnapshot {
            files: BTreeMap::from([
                ("foo.spec".to_string(), "branch spec".to_string()),
                ("foo.changes".to_string(), "branch changes".to_string()),
            ]),
        };
        let base_contents: &[(&str, &str)] =
            &[("foo.spec", "base spec"), ("foo.changes", "base changes")];
        let snapshot = |files: &[(&str, &str)]| PackageSnapshot {
            files: files
                .iter()
                .map(|(name, text)| (name.to_string(), text.to_string()))
                .collect(),
        };
        // One arm's staging call: the base listing and target
        // snapshot under test, everything else verified-clean.
        // `base: None` is an absent base (the listing read
        // NotFound); `target: None` is no target snapshot.
        let stage_obs =
            |base: Option<&[(&str, &str)]>, target: Option<&PackageSnapshot>| -> GraderExtraFiles {
                let mut gateway = gateway_for_foo("1.9", false);
                match base {
                    Some(files) => {
                        gateway.source_files_by_key.insert(
                            ("devel:languages:python".to_string(), "foo".to_string()),
                            files
                                .iter()
                                .map(|(name, text)| (name.to_string(), obs_content_md5(text)))
                                .collect(),
                        );
                    }
                    None => {
                        gateway.source_files_err_by_key.insert(
                            ("devel:languages:python".to_string(), "foo".to_string()),
                            GeectlError::new(ErrorKind::NotFound, "no such package"),
                        );
                    }
                }
                let stamped: BTreeMap<String, String> = local
                    .files
                    .iter()
                    .map(|(name, text)| (name.clone(), obs_content_md5(text)))
                    .collect();
                let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
                worker
                    .grader_extra_files(
                        &gateway,
                        &plan,
                        None,
                        Some(("devel:languages:python", "foo")),
                        "foo",
                        &stamped,
                        Some(&local),
                        target,
                    )
                    .expect("no auth error")
            };
        let stage_gitea =
            |base: Option<&[(&str, &str)]>, target: Option<&PackageSnapshot>| -> GraderExtraFiles {
                let mut gateway = gateway_for_leap_16_foo();
                match base {
                    Some(files) => {
                        gateway.gitea_branch_files_by_key.insert(
                            (
                                "pool".to_string(),
                                "foo".to_string(),
                                "slfo-1.2".to_string(),
                            ),
                            files
                                .iter()
                                .map(|(name, text)| (name.to_string(), gitea_blob_sha(text)))
                                .collect(),
                        );
                    }
                    None => {
                        gateway.gitea_branch_files =
                            Err(GeectlError::new(ErrorKind::NotFound, "no such branch"));
                    }
                }
                let target_arm = MaintenanceTarget::Gitea {
                    owner: "pool".to_string(),
                    repo: "foo".to_string(),
                    options: PrCreateOptions::new(
                        "scarabeus_iv:foo-leap-16.0",
                        "slfo-1.2",
                        "Update foo to 2.0",
                    )
                    .unwrap(),
                };
                let stamped: BTreeMap<String, String> = local
                    .files
                    .iter()
                    .map(|(name, text)| (name.clone(), gitea_blob_sha(text)))
                    .collect();
                let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
                worker
                    .grader_extra_files(
                        &gateway,
                        &plan,
                        Some(&target_arm),
                        None,
                        "foo",
                        &stamped,
                        Some(&local),
                        target,
                    )
                    .expect("no auth error")
            };
        type Stage<'a> =
            &'a dyn Fn(Option<&[(&str, &str)]>, Option<&PackageSnapshot>) -> GraderExtraFiles;
        for (arm, stage) in [
            ("obs", &stage_obs as Stage<'_>),
            ("gitea", &stage_gitea as Stage<'_>),
        ] {
            // Verified snapshot beside its listing stages.
            let staged = stage(Some(base_contents), Some(&snapshot(base_contents)))
                .unwrap_or_else(|reason| panic!("{arm}: verified target snapshot: {reason}"));
            assert!(staged.base_files.is_some(), "{arm}: base listing staged");
            assert!(
                staged.extra_target.is_empty(),
                "{arm}: snapshot files stage via the request, not extra: {:?}",
                staged.extra_target
            );
            for (index, (name, _)) in base_contents.iter().enumerate() {
                let other = base_contents[1 - index];
                // Mismatch: snapshot bytes moved past the listing.
                let moved = snapshot(&[(*name, "moved base bytes"), other]);
                let err = stage(Some(base_contents), Some(&moved))
                    .expect_err("mismatched target snapshot never stages");
                assert!(
                    err.contains(name) && err.contains("target snapshot"),
                    "{arm} mismatch {name}: {err}"
                );
                // Missing: the listing and the branch carry the
                // file, the snapshot lacks it.
                let missing = snapshot(&[other]);
                let err = stage(Some(base_contents), Some(&missing))
                    .expect_err("missing target snapshot file never stages");
                assert!(
                    err.contains(name) && err.contains("target snapshot"),
                    "{arm} missing {name}: {err}"
                );
                // Phantom: the snapshot carries a file the base
                // listing does not.
                let phantom = snapshot(base_contents);
                let err = stage(Some(&[other]), Some(&phantom))
                    .expect_err("phantom target snapshot file never stages");
                assert!(
                    err.contains(name) && err.contains("target snapshot"),
                    "{arm} phantom {name}: {err}"
                );
            }
            // No snapshot beside a listing that carries the
            // branch's spec/changes is missing, not a new package.
            let err = stage(Some(base_contents), None)
                .expect_err("absent snapshot beside a base listing never stages");
            assert!(
                err.contains("target snapshot"),
                "{arm} absent snapshot: {err}"
            );
            // A snapshot beside an absent base is phantom; no
            // snapshot beside an absent base is the new package.
            let err = stage(None, Some(&snapshot(base_contents)))
                .expect_err("snapshot beside an absent base never stages");
            assert!(err.contains("target snapshot"), "{arm} phantom base: {err}");
            let staged = stage(None, None)
                .unwrap_or_else(|reason| panic!("{arm}: absent base, no snapshot: {reason}"));
            assert!(staged.base_files.is_none(), "{arm}: absent base stated");
        }
    }

    #[test]
    fn grader_target_staging_is_hash_verified_and_never_silently_new() {
        // Target-side staging: an allowlist target file is
        // hash-verified against the base listing (mismatch,
        // missing beside a listing entry, or present beside no
        // listing entry all leave the grader unavailable), and
        // a changed non-allowlist file whose target side cannot
        // stage as verified text is named unstaged or fails
        // closed — never staged local-only as if it were new.
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let plan = factory_plan_with_instance("");
        let stage = |gateway: &FakeObsGateway,
                     stamped: &BTreeMap<String, String>|
         -> Result<GraderExtraFiles, GeectlError> {
            let worker = Worker::new(gateway, &executor, "home:scarabeus_iv", &dry);
            worker.grader_extra_files(
                gateway,
                &plan,
                None,
                Some(("devel:languages:python", "foo")),
                "foo",
                stamped,
                None,
                None,
            )
        };
        let branch = ("home:scarabeus_iv", "foo");
        let target = ("devel:languages:python", "foo");
        let can = |gateway: &mut FakeObsGateway, side: (&str, &str), name: &str, text: &str| {
            gateway.source_file_by_key.insert(
                (side.0.to_string(), side.1.to_string(), name.to_string()),
                text.to_string(),
            );
        };
        let base_listing = |gateway: &mut FakeObsGateway, files: &[(&str, &str)]| {
            gateway.source_files_by_key.insert(
                (target.0.to_string(), target.1.to_string()),
                files
                    .iter()
                    .map(|(name, text)| (name.to_string(), obs_content_md5(text)))
                    .collect(),
            );
        };
        // Allowlist target hash mismatch against the base listing.
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.patch", "new patch");
        can(&mut gateway, target, "foo.patch", "old patch");
        base_listing(&mut gateway, &[("foo.patch", "different patch")]);
        let stamped = BTreeMap::from([("foo.patch".to_string(), obs_content_md5("new patch"))]);
        let err = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect_err("unverified allowlist target never stages");
        assert!(err.contains("foo.patch"), "{err}");
        // Allowlist target missing beside a base listing entry.
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.patch", "new patch");
        base_listing(&mut gateway, &[("foo.patch", "old patch")]);
        let err = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect_err("missing allowlist target never reads as new");
        assert!(err.contains("foo.patch"), "{err}");
        // Allowlist target present beside no base listing entry.
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.patch", "new patch");
        can(&mut gateway, target, "foo.patch", "old patch");
        base_listing(&mut gateway, &[]);
        let err = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect_err("target beside no listing entry is unverified");
        assert!(err.contains("foo.patch"), "{err}");
        // Verified allowlist target stages on the base side.
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.patch", "new patch");
        can(&mut gateway, target, "foo.patch", "old patch");
        base_listing(&mut gateway, &[("foo.patch", "old patch")]);
        let staged = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect("verified target stages");
        assert_eq!(
            staged.extra_target.get("foo.patch").map(String::as_str),
            Some("old patch")
        );
        assert!(
            staged.unstaged_changes.is_empty(),
            "{:?}",
            staged.unstaged_changes
        );
        // Changed non-allowlist file, binary target: named
        // unstaged, never silently new.
        let stamped = BTreeMap::from([("foo.dat".to_string(), obs_content_md5("new data"))]);
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.dat", "new data");
        can(&mut gateway, target, "foo.dat", "old\0data");
        base_listing(&mut gateway, &[("foo.dat", "old\0data")]);
        let staged = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect("binary target names itself unstaged");
        assert!(staged.extra_local.contains_key("foo.dat"));
        assert!(!staged.extra_target.contains_key("foo.dat"));
        assert!(
            staged
                .unstaged_changes
                .iter()
                .any(|line| line.contains("foo.dat") && line.contains("target")),
            "unstaged names the target side: {:?}",
            staged.unstaged_changes
        );
        // Changed non-allowlist file, target hash mismatch:
        // fail closed.
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.dat", "new data");
        can(&mut gateway, target, "foo.dat", "old data");
        base_listing(&mut gateway, &[("foo.dat", "different data")]);
        let err = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect_err("unverified non-allowlist target never stages");
        assert!(err.contains("foo.dat"), "{err}");
        // Changed non-allowlist file, target read error:
        // fail closed; an auth error propagates as an abort.
        for (kind, auth) in [
            (ErrorKind::ServerError, false),
            (ErrorKind::AuthFailed, true),
        ] {
            let mut gateway = gateway_for_foo("1.9", false);
            can(&mut gateway, branch, "foo.dat", "new data");
            gateway.source_file_err_by_key.insert(
                (
                    target.0.to_string(),
                    target.1.to_string(),
                    "foo.dat".to_string(),
                ),
                GeectlError::new(kind, "target read failed"),
            );
            base_listing(&mut gateway, &[("foo.dat", "old data")]);
            match stage(&gateway, &stamped) {
                Err(e) => {
                    assert!(auth, "non-auth target error is grader-unavailable: {e}");
                    assert_eq!(e.kind(), ErrorKind::AuthFailed);
                }
                Ok(Err(reason)) => {
                    assert!(!auth, "auth target error must abort, not degrade: {reason}");
                    assert!(reason.contains("foo.dat"), "{reason}");
                }
                Ok(Ok(staged)) => panic!(
                    "target read error silently staged as new: {:?}",
                    staged.unstaged_changes
                ),
            }
        }
        // Extra file with no verifiable hash on either side:
        // two `-` placeholders never read as unchanged — the
        // file names itself in `unstaged_changes`.
        let stamped = BTreeMap::from([("foo.dat".to_string(), "-".to_string())]);
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.source_files_by_key.insert(
            (target.0.to_string(), target.1.to_string()),
            BTreeMap::from([("foo.dat".to_string(), "-".to_string())]),
        );
        let staged = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect("unverifiable extra file stages as unstaged, not unchanged");
        assert!(
            staged
                .unstaged_changes
                .iter()
                .any(|line| line.contains("foo.dat")),
            "two missing hashes name the file unstaged: {:?}",
            staged.unstaged_changes
        );
        assert!(!staged.extra_local.contains_key("foo.dat"));
        // Changed non-allowlist file, over-budget target:
        // named unstaged.
        let stamped = BTreeMap::from([("foo.dat".to_string(), obs_content_md5("new data"))]);
        let big = "x".repeat(2 * 1024 * 1024 + 1);
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.dat", "new data");
        can(&mut gateway, target, "foo.dat", &big);
        base_listing(&mut gateway, &[("foo.dat", &big)]);
        let staged = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect("over-budget target names itself unstaged");
        assert!(!staged.extra_target.contains_key("foo.dat"));
        assert!(
            staged
                .unstaged_changes
                .iter()
                .any(|line| line.contains("foo.dat") && line.contains("target")),
            "unstaged names the target side: {:?}",
            staged.unstaged_changes
        );
        // Allowlisted binary content never stages as text: an
        // extensionless branch file whose matching-hash bytes
        // carry NUL leaves the grader unavailable, like the
        // non-allowlist branch rejects NUL.
        let stamped = BTreeMap::from([("LICENSE".to_string(), obs_content_md5("new\0text"))]);
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "LICENSE", "new\0text");
        base_listing(&mut gateway, &[]);
        let err = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect_err("binary allowlisted branch file never stages as text");
        assert!(err.contains("LICENSE"), "{err}");
        // The same check on the allowlisted target side.
        let stamped = BTreeMap::from([("foo.patch".to_string(), obs_content_md5("new patch"))]);
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.patch", "new patch");
        can(&mut gateway, target, "foo.patch", "old\0patch");
        base_listing(&mut gateway, &[("foo.patch", "old\0patch")]);
        let err = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect_err("binary allowlisted target file never stages as text");
        assert!(err.contains("foo.patch"), "{err}");
        // And on a deleted target file, allowlisted or
        // spec/changes alike.
        for name in ["LICENSE", "foo.spec"] {
            let stamped = BTreeMap::new();
            let mut gateway = gateway_for_foo("1.9", false);
            can(&mut gateway, target, name, "old\0text");
            base_listing(&mut gateway, &[(name, "old\0text")]);
            let err = stage(&gateway, &stamped)
                .expect("no auth error")
                .expect_err("binary deleted file never stages as text");
            assert!(err.contains(name), "{err}");
        }
        // Snapshot spec/changes are staged text too: a
        // matching-hash branch or target snapshot carrying NUL
        // leaves the grader unavailable, never stages as text.
        for (label, local_files, base_files, target_files) in [
            ("branch", vec![("foo.spec", "branch\0spec")], vec![], None),
            (
                "target",
                vec![("foo.spec", "branch spec")],
                vec![("foo.spec", "base\0spec")],
                Some(vec![("foo.spec", "base\0spec")]),
            ),
        ] {
            let local = PackageSnapshot {
                files: local_files
                    .iter()
                    .map(|(name, text)| (name.to_string(), text.to_string()))
                    .collect(),
            };
            let target_snapshot = target_files.map(|files| PackageSnapshot {
                files: files
                    .iter()
                    .map(|(name, text)| (name.to_string(), text.to_string()))
                    .collect(),
            });
            let stamped: BTreeMap<String, String> = local
                .files
                .iter()
                .map(|(name, text)| (name.clone(), obs_content_md5(text)))
                .collect();
            let mut gateway = gateway_for_foo("1.9", false);
            base_listing(&mut gateway, &base_files);
            let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
            let err = worker
                .grader_extra_files(
                    &gateway,
                    &plan,
                    None,
                    Some(("devel:languages:python", "foo")),
                    "foo",
                    &stamped,
                    Some(&local),
                    target_snapshot.as_ref(),
                )
                .expect("no auth error")
                .expect_err("binary snapshot never stages as text");
            assert!(err.contains("foo.spec"), "{label}: {err}");
        }
        // A changed non-allowlisted file whose branch read
        // succeeds but hashes to other bytes than the stamped
        // listing fails the grade: the read disagrees with the
        // tree being graded, it is not an unstaged binary.
        for base in [vec![("foo.dat", "old data")], vec![]] {
            let stamped = BTreeMap::from([("foo.dat".to_string(), obs_content_md5("new data"))]);
            let mut gateway = gateway_for_foo("1.9", false);
            can(&mut gateway, branch, "foo.dat", "moved data");
            base_listing(&mut gateway, &base);
            let err = stage(&gateway, &stamped)
                .expect("no auth error")
                .expect_err("digest-mismatched branch read never stages unstaged");
            assert!(err.contains("foo.dat"), "{err}");
        }
    }

    #[test]
    fn ensure_specified_repository_adds_missing_and_verifies() {
        // Production Gitea shape: the maintenance branch
        // created the candidate project with no repositories.
        // The route adds the specified repository building
        // against the release project's `standard`, for exactly
        // its architectures, and verifies what landed.
        let gateway = gateway_for_leap_16_foo();
        gateway
            .repositories_by_project
            .borrow_mut()
            .insert("home:alice:branches:foo-2.0".to_string(), Ok(Vec::new()));
        ensure_specified_repository(
            &gateway,
            "home:alice:branches:foo-2.0",
            "openSUSE:Leap:16.0",
            &DryRun::new(false),
        )
        .expect("ensure adds the specified repository");
        let calls = gateway.add_repository_calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "home:alice:branches:foo-2.0");
        assert_eq!(calls[0].1.name, "openSUSE_Leap_16.0");
        assert_eq!(
            calls[0].1.paths,
            vec![("openSUSE:Leap:16.0".to_string(), "standard".to_string())]
        );
        assert_eq!(calls[0].1.arch, vec!["x86_64", "aarch64", "ppc64le"]);
        drop(calls);
        // Already exact: verify passes, nothing re-added.
        ensure_specified_repository(
            &gateway,
            "home:alice:branches:foo-2.0",
            "openSUSE:Leap:16.0",
            &DryRun::new(false),
        )
        .expect("ensure verifies the exact repository");
        assert_eq!(gateway.add_repository_calls.borrow().len(), 1);
        // Dry-run plans the step and reads/adds nothing.
        let dry = DryRun::new(true);
        ensure_specified_repository(
            &gateway,
            "home:alice:branches:foo-2.0",
            "openSUSE:Leap:16.0",
            &dry,
        )
        .expect("dry-run ensure plans");
        assert!(
            dry.plan()
                .iter()
                .any(|line| line.contains("openSUSE_Leap_16.0")),
            "{:?}",
            dry.plan()
        );
        assert_eq!(gateway.add_repository_calls.borrow().len(), 1);
    }

    #[test]
    fn specified_repository_verification_fails_closed() {
        // A candidate carrying only `standard`, a same-named
        // repository building against something else, and a
        // release project with no `standard` all fail closed
        // naming the gap; nothing is overwritten.
        let gateway = gateway_for_leap_16_foo();
        gateway.repositories_by_project.borrow_mut().insert(
            "home:alice:branches:foo-2.0".to_string(),
            Ok(vec![crate::test_support::repository(
                "standard",
                &["x86_64"],
                &[("openSUSE:Leap:16.0", "standard")],
            )]),
        );
        let err = verify_specified_repository(
            &gateway,
            "home:alice:branches:foo-2.0",
            "openSUSE:Leap:16.0",
        )
        .expect_err("standard-only candidate is not evidence");
        assert!(err.to_string().contains("openSUSE_Leap_16.0"), "{err}");
        gateway.repositories_by_project.borrow_mut().insert(
            "home:alice:branches:foo-2.0".to_string(),
            Ok(vec![crate::test_support::repository(
                "openSUSE_Leap_16.0",
                &["x86_64"],
                &[("openSUSE:Factory", "standard")],
            )]),
        );
        let err = ensure_specified_repository(
            &gateway,
            "home:alice:branches:foo-2.0",
            "openSUSE:Leap:16.0",
            &DryRun::new(false),
        )
        .expect_err("wrong definition is never overwritten");
        assert!(err.to_string().contains("refusing to overwrite"), "{err}");
        assert!(gateway.add_repository_calls.borrow().is_empty());
        gateway
            .repositories_by_project
            .borrow_mut()
            .insert("openSUSE:Leap:16.0".to_string(), Ok(Vec::new()));
        let err = verify_specified_repository(
            &gateway,
            "home:alice:branches:foo-2.0",
            "openSUSE:Leap:16.0",
        )
        .expect_err("no baseline standard fails closed");
        assert!(err.to_string().contains("no standard repository"), "{err}");
    }

    #[test]
    fn specified_repository_definition_compares_every_field() {
        // Exact path and arch set is not the definition: an
        // extra download, hostsystem, rebuild/block/linkedbuild
        // mode, or release target builds in another
        // environment (a download can mask a regression, a
        // release target can auto-release) and fails verify
        // and ensure closed, naming the field. Arch order is
        // not identity; a duplicated arch is.
        let exact = crate::test_support::repository(
            "openSUSE_Leap_16.0",
            &["x86_64", "aarch64", "ppc64le"],
            &[("openSUSE:Leap:16.0", "standard")],
        );
        let mut reordered = exact.clone();
        reordered.arch.reverse();
        assert!(repository_definition_matches(&reordered, &exact));
        let mut variants: Vec<(&str, Repository)> = Vec::new();
        let mut variant = exact.clone();
        variant.downloads.push(geectl::obs::RepositoryDownload {
            arch: Some("x86_64".to_string()),
            url: "https://example.com/repo".to_string(),
            repotype: Some("rpmmd".to_string()),
            archfilter: None,
            pubkey: None,
            master: None,
        });
        variants.push(("downloads", variant));
        let mut variant = exact.clone();
        variant.release_targets.push(geectl::obs::ReleaseTarget {
            project: "openSUSE:Leap:16.0".to_string(),
            repository: "standard".to_string(),
            trigger: Some("manual".to_string()),
        });
        variants.push(("release_targets", variant));
        let mut variant = exact.clone();
        variant.hostsystem = vec![("openSUSE:Factory".to_string(), "standard".to_string())];
        variants.push(("hostsystem", variant));
        let mut variant = exact.clone();
        variant.rebuild = Some("local".to_string());
        variants.push(("rebuild", variant));
        let mut variant = exact.clone();
        variant.block = Some("all".to_string());
        variants.push(("block", variant));
        let mut variant = exact.clone();
        variant.linkedbuild = Some("all".to_string());
        variants.push(("linkedbuild", variant));
        for (field, variant) in variants {
            assert!(
                !repository_definition_matches(&variant, &exact),
                "{field} must not match"
            );
            let gateway = gateway_for_leap_16_foo();
            gateway
                .repositories_by_project
                .borrow_mut()
                .insert("home:alice:branches:foo-2.0".to_string(), Ok(vec![variant]));
            let err = verify_specified_repository(
                &gateway,
                "home:alice:branches:foo-2.0",
                "openSUSE:Leap:16.0",
            )
            .expect_err("extra definition field is not 1:1 evidence");
            assert!(err.to_string().contains(field), "{field}: {err}");
            let err = ensure_specified_repository(
                &gateway,
                "home:alice:branches:foo-2.0",
                "openSUSE:Leap:16.0",
                &DryRun::new(false),
            )
            .expect_err("extra definition field is never overwritten");
            assert!(err.to_string().contains("refusing to overwrite"), "{err}");
            assert!(gateway.add_repository_calls.borrow().is_empty());
        }
        let mut duplicated = exact.clone();
        duplicated.arch.push("x86_64".to_string());
        assert!(!repository_definition_matches(&duplicated, &exact));
        let mut renamed = exact.clone();
        renamed.name = "openSUSE_Leap_16.1".to_string();
        assert!(!repository_definition_matches(&renamed, &exact));
    }

    #[test]
    fn run_maintenance_gitea_live_ready_to_file() {
        // A completed Leap 16.0 executor in live mode files: the
        // pool base gives the Gitea changelog check its target,
        // so a clean backport entry naming the claimed CVE reads
        // Pass, the gate goes GREEN, and the stamp binds the
        // fixture tree. Before the base target existed, this
        // shape read Note and escalated no matter how clean the
        // branch was.
        struct VerdictExecutor {
            verdict: OcrVerdict,
        }
        impl UpdateExecutor for VerdictExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    self.verdict.clone(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_16_foo();
        let branch_spec = changelog_spec("1.9");
        let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        can_gitea_base_target(&mut gateway);
        let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
        gateway.gitea_branch_files = Ok(listing.clone());
        let executor = VerdictExecutor {
            verdict: test_verdict(),
        };
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = leap_16_entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::ReadyToFile {
                plan,
                filing,
                ocr_verdict,
            } => {
                assert_eq!(plan.package, "foo");
                assert_eq!(
                    plan.branch_project.as_deref(),
                    Some("home:scarabeus_iv:branches:foo-2.0")
                );
                assert_eq!(filing.kind, "maintenance-gitea");
                assert_eq!(
                    filing.source_project, "home:scarabeus_iv:branches:foo-2.0",
                    "the filing carries the candidate build project"
                );
                assert_eq!(
                    filing.tree,
                    QueueEntry::gate_tree_key(&listing),
                    "the stamp binds the validated fixture tree"
                );
                assert!(
                    ocr_verdict.is_daemon_proven(),
                    "daemon verdict: {ocr_verdict:?}"
                );
                assert_eq!(ocr_verdict.tree(), filing.tree);
                assert_eq!(ocr_verdict.grader(), "daemon-grader:test");
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
        // The daemon build leg read the candidate build
        // project and the plain package on the Gitea arm.
        assert!(
            gateway.build_results_calls.borrow().contains(&(
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
            )),
            "gitea build read key: {:?}",
            gateway.build_results_calls.borrow()
        );
        // The duplicated-binaries leg ran through the production
        // call site with the maintenance discipline: candidate
        // enumeration in the specified repository, never devel.
        assert!(
            gateway.candidate_binaries_calls.borrow().contains(&(
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                ValidationContext::Maintenance,
                Some("openSUSE_Leap_16.0".to_string()),
            )),
            "candidate calls: {:?}",
            gateway.candidate_binaries_calls.borrow()
        );
    }

    #[test]
    fn deferred_gitea_maintenance_holds_without_pool_stamp_replacement() {
        // Drain collect defers grading: the Gitea maintenance
        // completion holds as a pending filing with the attested
        // claim, never escalates on the pool gate, and never
        // replaces a pool stamp an earlier graded run bound for
        // the same tree and base. Live resumption re-runs graded:
        // only then does the daemon verdict record and the pool
        // stamp bind from the graded stamp.
        struct VerdictExecutor {
            verdict: OcrVerdict,
        }
        impl UpdateExecutor for VerdictExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    self.verdict.clone(),
                    CompletedEvidence::clean(),
                ))
            }
            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                true
            }
            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_16_foo();
        let branch_spec = changelog_spec("1.9");
        let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        can_gitea_base_target(&mut gateway);
        let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
        gateway.gitea_branch_files = Ok(listing.clone());
        let tree = QueueEntry::gate_tree_key(&listing);
        let pool_key = crate::gates::pool_stamp_key(&tree, "slfo-1.2");
        let executor = VerdictExecutor {
            verdict: OcrVerdict::go(
                tree.clone(),
                "ocr-run-1".to_string(),
                Some("ocr-model".to_string()),
                "2026-12-09T17:30:00Z".to_string(),
            )
            .expect("grader names the OCR run"),
        };
        let entry = leap_16_entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        // A pool stamp an earlier graded run bound for this exact
        // tree and base.
        queue
            .record_pool_stamp(
                &pool_key,
                true,
                true,
                crate::provenance::EvidenceProvenance::Proven,
                &dry,
            )
            .expect("pool stamp records");
        let deferred = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_daemon_grader_enabled(false);
        let outcome = deferred.run(&entry, &mut queue);
        match &outcome {
            WorkerOutcome::ReadyToFile {
                filing,
                ocr_verdict,
                ..
            } => {
                assert_eq!(filing.kind, "maintenance-gitea");
                assert_eq!(filing.tree, tree);
                assert_eq!(
                    ocr_verdict.provenance(),
                    crate::provenance::EvidenceProvenance::Attested
                );
                assert!(ocr_verdict.daemon_evidence().is_none());
                assert!(!ocr_verdict.is_daemon_proven());
            }
            other => panic!("deferred grading must hold, not escalate: {other:?}"),
        }
        let stamp = queue
            .find("foo")
            .expect("entry")
            .gate_stamp
            .as_ref()
            .expect("deferred stamp");
        assert!(!stamp.provenance_consistent(), "deferred stamp: {stamp:?}");
        assert!(stamp.adversarial_evidence_digest().is_none());
        let pool = queue.pool_stamp(&pool_key).expect("pool stamp stands");
        assert!(pool.build_green && pool.review_pass);
        assert_eq!(
            pool.provenance,
            crate::provenance::EvidenceProvenance::Proven,
            "deferred completion replaced the graded pool stamp"
        );
        // Drain collect routes the held completion: pending
        // filing recorded, testing hold marked, nothing filed.
        let config = crate::config::Config {
            report_only: true,
            ..crate::config::Config::default()
        };
        let router = crate::dispatcher::CollectRouter::new(
            &config,
            &dry,
            crate::live_gate::LiveGate::ReportOnly,
        );
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            review_classification: None,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: None,
            dispatch_by_forge: std::collections::BTreeMap::new(),
            outcomes: Vec::new(),
        };
        let stored = queue.find("foo").expect("entry").clone();
        router
            .route(&mut queue, &None, &stored, outcome, &mut report)
            .expect("drain collect routes");
        assert_eq!(report.escalated, 0);
        assert_eq!(report.outcomes[0].outcome, "pending-filing");
        let held = queue.find("foo").expect("held entry");
        assert!(held.testing, "drain collect marks the hold");
        assert_eq!(
            held.pending_filing
                .as_ref()
                .map(|filing| filing.kind.as_str()),
            Some("maintenance-gitea")
        );
        let verdict = held.ocr_verdict.as_ref().expect("claim recorded");
        assert!(!verdict.is_daemon_proven());
        assert!(verdict.daemon_evidence().is_none());
        let pool = queue.pool_stamp(&pool_key).expect("pool stamp stands");
        assert_eq!(
            pool.provenance,
            crate::provenance::EvidenceProvenance::Proven,
            "drain collect replaced the graded pool stamp"
        );
        // Live resumption re-runs with grading: the daemon
        // verdict records proven and the pool stamp binds from
        // the graded stamp.
        let live_worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let resumed = queue.find("foo").expect("entry").clone();
        match live_worker.run(&resumed, &mut queue) {
            WorkerOutcome::ReadyToFile {
                filing,
                ocr_verdict,
                ..
            } => {
                assert_eq!(filing.tree, tree);
                assert!(
                    ocr_verdict.is_daemon_proven(),
                    "live resumption grades: {ocr_verdict:?}"
                );
            }
            other => panic!("live resumption must grade and hold ready: {other:?}"),
        }
        let stamp = queue
            .find("foo")
            .expect("entry")
            .gate_stamp
            .as_ref()
            .expect("graded stamp");
        assert!(stamp.provenance_consistent(), "graded stamp: {stamp:?}");
        assert!(stamp.adversarial_evidence_digest().is_some());
        let pool = queue.pool_stamp(&pool_key).expect("pool stamp bound");
        assert!(pool.build_green && pool.review_pass);
        assert!(pool.provenance.is_known());
    }

    #[test]
    fn run_maintenance_gitea_routes_16x_to_pool_pr() {
        // A Leap 16.0 entry routes to the Gitea arm: the target
        // names the pool repo, the codestream branch, and the fix
        // branch in the token owner's fork — and the executor's
        // branch step requests the Gitea branch, not the OBS one.
        let dry = DryRun::new(true);
        let gateway = gateway_for_leap_16_foo();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Planned { plan, payload } => {
                assert_eq!(plan.package, "foo");
                let payload = payload.expect("target built in dry-run");
                match &payload {
                    FilingPayload::Maintenance(MaintenanceTarget::Gitea {
                        owner,
                        repo,
                        options,
                    }) => {
                        assert_eq!(owner, "pool");
                        assert_eq!(repo, "foo");
                        assert_eq!(options.head, "scarabeus_iv:foo-leap-16.0");
                        assert_eq!(options.base, "slfo-1.2");
                        assert!(
                            options
                                .title
                                .starts_with("Backport the fix for foo to Leap 16.0"),
                            "{}",
                            options.title
                        );
                        assert_eq!(options.body.as_deref(), Some(plan.description.as_str()));
                    }
                    other => panic!("expected Gitea target, got {other:?}"),
                }
            }
            other => panic!("expected Planned, got {other:?}"),
        }
        assert_eq!(
            gateway.maintenance_branch_gitea_calls(),
            vec![(
                "foo".to_string(),
                "leap-16.0".to_string(),
                Some("home:scarabeus_iv:branches:foo-2.0".to_string())
            )]
        );
        assert_eq!(
            gateway.maintenance_pool_calls(),
            vec![("foo".to_string(), "leap-16.0".to_string())]
        );
        assert!(gateway.maintenance_branch_calls().is_empty());
    }

    #[test]
    fn run_maintenance_gitea_escalates_on_unproven_gate() {
        // A completed Leap 16.0 executor in live mode escalates:
        // the changelog check reads Note, so the gate run stays
        // NOT-PROVEN — even with a GREEN gate stamp on the entry —
        // and no pool stamp is bound, no filing handed over.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_16_foo();
        gateway.gitea_branch_files = Ok(gitea_tree_files_for(
            &changelog_spec("2.0"),
            &changelog_branch_changes(Some("CVE-2026-12345")),
        ));
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes(Some("CVE-2026-12345")),
        );
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = stamped_leap_16_entry("foo");
        let tree = entry
            .gate_stamp
            .as_ref()
            .expect("stamped entry")
            .tree
            .clone();
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("not proven"),
                    "escalation names the unproven gate: {reason}"
                );
                assert!(
                    reason.contains("changelog-validate"),
                    "escalation names the unproven changelog check: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        // No pool stamp is bound: the gate run stayed NOT-PROVEN,
        // so the worker escalated before the pool-gate bind.
        assert!(
            queue
                .pool_stamp(&crate::gates::pool_stamp_key(&tree, "slfo-1.2"))
                .is_none(),
            "no pool stamp without a proven gate"
        );
    }

    #[test]
    fn run_maintenance_gitea_arm_never_resolves_changelog_target() {
        // The Gitea arm has no OBS target snapshot, so it never
        // calls the server-side resolution: the gate records with
        // no target and the changelog check reads as a note, not
        // proven. A worker that resolved a target for the Gitea
        // arm anyway would fail this pin on the empty call record.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_16_foo();
        gateway.gitea_branch_files = Ok(gitea_tree_files_for(
            &changelog_spec("2.0"),
            &changelog_branch_changes(Some("CVE-2026-12345")),
        ));
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes(Some("CVE-2026-12345")),
        );
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = stamped_leap_16_entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("not proven"),
                    "escalation names the unproven gate: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        assert!(
            gateway.resolve_changelog_target_server_calls().is_empty(),
            "the Gitea arm never resolves an OBS changelog target"
        );
    }

    #[test]
    fn run_maintenance_gitea_auth_rejected_on_changelog_read() {
        // A 401 on the Gitea-arm changelog reads aborts the run
        // with the Gitea forge: the reads keep the failure kind
        // instead of stringifying it into an Unknown outcome, and
        // the remediation names the Gitea token, never OBS.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_16_foo();
        gateway.gitea_file = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
            WorkerOutcome::AuthRejected { reason, forge } => {
                assert_eq!(forge, AuthForge::Gitea);
                assert!(reason.contains("gate run failed"), "{reason}");
            }
            other => panic!("expected AuthRejected, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_gitea_without_candidate_project_escalates_live() {
        // No home project and no acting login: no candidate
        // build project resolves, so a completed live run
        // escalates instead of handing over a filing with an
        // empty source project the submitter would defer on
        // every retry.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_16_foo();
        gateway.acting_login = None;
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "", &dry);
        match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("no candidate build project resolved for foo"),
                    "escalation names the missing candidate project: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_gitea_incomplete_tree_escalates_without_filing() {
        // The worker caller boundary for an incomplete tree:
        // geectl's complete tree read refuses a partial listing,
        // the gate run cannot stamp a cut tree, and the worker
        // escalates with the refusal named — it does not defer
        // (the submitter boundary defers a recorded filing; here
        // no filing exists yet) and never hands a filing over.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_16_foo();
        gateway.gitea_branch_files = Err(GeectlError::new(
            ErrorKind::ServerError,
            "Gitea tree listing for scarabeus_iv/foo@d0c6c7f90b3073d4768ae8eebb4fb2431e467c4 \
             does not match the advertised total: the server advertises 2 entries but 1 \
             were read; refusing a partial listing",
        ));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("gate run failed for foo"),
                    "escalation names the gate run: {reason}"
                );
                assert!(
                    reason.contains("gate tree read failed for foo"),
                    "escalation names the tree read: {reason}"
                );
                assert!(
                    reason.contains("refusing a partial listing"),
                    "escalation carries the incomplete-tree refusal: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        assert!(gateway.file_maintenance_update_calls().is_empty());
    }

    #[test]
    fn run_maintenance_gitea_without_gate_stamp_escalates_without_filing() {
        // No gate stamp and no readable changelog on the branch: the
        // worker records the gate run itself, the run is not proven,
        // and the worker escalates instead of handing a filing to
        // the submitter — the gateway is never called.
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let gateway = gateway_for_leap_16_foo();
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("not proven"),
                    "escalation names the unproven gate: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        assert!(gateway.file_maintenance_update_calls().is_empty());
    }

    #[test]
    fn run_maintenance_gitea_without_gitea_arm_plans_without_target() {
        // No Gitea client wired: the target cannot be built, so in
        // dry-run the outcome is Planned with no payload (and a
        // note), not an escalation — mirroring the OBS arm's
        // payload-not-built shape.
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Planned { payload, .. } => {
                assert!(payload.is_none(), "{payload:?}");
            }
            other => panic!("expected Planned, got {other:?}"),
        }
        // The executor attempted the Gitea branch step and noted
        // the missing arm instead of escalating: the fake's
        // defaults are the real no-arm combination (all three
        // Gitea reads fail closed), so this pins the real path.
        assert_eq!(
            gateway.maintenance_branch_gitea_calls(),
            vec![(
                "foo".to_string(),
                "leap-16.0".to_string(),
                Some("home:scarabeus_iv:branches:foo-2.0".to_string())
            )]
        );
    }

    #[test]
    fn gitea_fix_branch_name_is_package_and_release() {
        assert_eq!(
            gitea_fix_branch_name(
                "foo",
                &Target::Leap {
                    version: "16.0".to_string()
                }
            ),
            "foo-leap-16.0"
        );
        assert_eq!(
            gitea_fix_branch_name(
                "vim",
                &Target::Leap {
                    version: "16.1".to_string()
                }
            ),
            "vim-leap-16.1"
        );
    }

    #[test]
    fn run_maintenance_not_maintained_escalates() {
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_entry("foo"), &mut test_queue()) {
            WorkerOutcome::NotMaintained { reason } => {
                assert!(
                    reason.contains("no maintained instance for foo on leap-15.6"),
                    "{reason}"
                );
            }
            other => panic!("expected NotMaintained, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_sle_base_refuses_before_listing() {
        // Leap 15.6 bash is SLE-base (live: SUSE:SLE-15-SP6:GA):
        // the community incident route refuses naming the SLE
        // update project, before any maintained-instances
        // listing is spent on it.
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
            sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
        });
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_entry("bash"), &mut test_queue()) {
            WorkerOutcome::NotMaintained { reason } => {
                assert!(reason.contains("SLE-base"), "{reason}");
                assert!(reason.contains("SUSE:SLE-15-SP6:Update"), "{reason}");
            }
            other => panic!("expected NotMaintained, got {other:?}"),
        }
        assert_eq!(
            gateway.sle_membership_calls(),
            vec![("openSUSE:Leap:15.6".to_string(), "bash".to_string())]
        );
        assert!(gateway.maintained_instances_calls().is_empty());
    }

    #[test]
    fn run_maintenance_slfo_refuses_before_pool() {
        // Leap 16.0 bash is SLFO (live packagelist verdict):
        // no community pool pull request; the refusal names
        // the feature-request route, before any pool read.
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::Slfo {
            pseudometa_project: "openSUSE:Leap:16.0:Staging".to_string(),
            pseudometa_package: "dashboard".to_string(),
            packagelist_file: "SLFO_Packagelist.group".to_string(),
        });
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_16_entry("bash"), &mut test_queue()) {
            WorkerOutcome::NotMaintained { reason } => {
                assert!(reason.contains("SLFO"), "{reason}");
                assert!(
                    reason.contains("https://code.opensuse.org/leap/features/issues"),
                    "{reason}"
                );
            }
            other => panic!("expected NotMaintained, got {other:?}"),
        }
        assert!(gateway.maintenance_pool_calls().is_empty());
        assert!(gateway.maintained_instances_calls().is_empty());
    }

    #[test]
    fn run_maintenance_unjudgeable_membership_escalates() {
        // A membership read failure is fail-closed: escalate,
        // never default to the community route or spend the
        // listing lookup.
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.sle_membership = Err(GeectlError::new(
            ErrorKind::ServerError,
            "malformed OSRT:Config",
        ));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(reason.contains("SLE/SLFO membership"), "{reason}");
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        assert!(gateway.maintained_instances_calls().is_empty());
    }

    #[test]
    fn run_maintenance_no_instance_for_target_escalates() {
        // The package is maintained, but only on another release
        // (15.5): no instance matches this entry's 15.6 target.
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.maintained_instances = Ok(vec![leap_15_5_instance()]);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        assert!(matches!(
            worker.run(&leap_entry("foo"), &mut test_queue()),
            WorkerOutcome::NotMaintained { .. }
        ));
    }

    #[test]
    fn maintenance_incident_payload_16_0_omits_release_project() {
        // 16.0 has no `:Update` project: the incident
        // omits the release project. This pins the payload layer
        // only — discovery never yields a 16.0 instance (see
        // `run_maintenance_16_0_has_no_known_update_project`), so
        // the omit path is hypothetical until a 16.x release project
        // exists; geectl documents the server stores a
        // filing-time-resolved value when none is filed.
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut e = leap_entry("foo");
        e.target = Target::Leap {
            version: "16.0".to_string(),
        };
        let plan = worker
            .build_plan(
                &e,
                None,
                None,
                Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string()),
            )
            .unwrap();
        let instance = MaintainedInstance {
            source_project: "openSUSE:Leap:16.0:Update".to_string(),
            source_package: "foo".to_string(),
            devel_project: None,
            devel_package: None,
            target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
            target_package: "foo.openSUSE_Leap_16.0_Update".to_string(),
        };
        let mut unresolved = plan.clone();
        unresolved.branch_project = None;
        let err = maintenance_incident_payload_from_plan(&unresolved, &instance).unwrap_err();
        assert!(format!("{err}").contains("GEECTL_OBS_SSH_KEY"), "{err}");
        assert!(format!("{err}").contains("SSH-only"), "{err}");
        let payload = maintenance_incident_payload_from_plan(&plan, &instance).unwrap();
        assert_eq!(payload.target_releaseproject(), None);
        assert_eq!(
            payload.source_packages()[0],
            "foo.openSUSE_Leap_16.0_Update"
        );
        assert_eq!(payload.source_update(), Some(SourceUpdate::Cleanup));
    }

    #[test]
    fn run_maintenance_16_0_routes_to_gitea_arm() {
        // 16.0 has no `:Update` project, so there is no OBS instance
        // to match — it routes to the Gitea arm instead of ending at
        // NotMaintained, even when the listing carries instances for
        // other releases. With no Gitea arm wired the target cannot
        // be built, so the outcome is Planned with no payload (and a
        // note), not an escalation.
        let dry = DryRun::new(true);
        let gateway = gateway_for_leap_foo();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut e = leap_entry("foo");
        e.target = Target::Leap {
            version: "16.0".to_string(),
        };
        match worker.run(&e, &mut test_queue()) {
            WorkerOutcome::Planned { payload, .. } => {
                assert!(payload.is_none(), "{payload:?}");
            }
            other => panic!("expected Planned, got {other:?}"),
        }
        // The Gitea arm reads the pool, not the OBS listing: no
        // listing round-trip is spent on it.
        assert!(gateway.maintained_instances_calls().is_empty());
    }

    #[test]
    fn run_maintenance_15_5_is_not_maintained_without_listing_lookup() {
        // 15.5 has no update project and is not git-maintained, so
        // it is refused before any listing lookup: no NotMaintained
        // verdict is possible from the listing, and no Gitea filing
        // may follow from the missing update project.
        let dry = DryRun::new(true);
        let gateway = gateway_for_leap_foo();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut e = leap_entry("foo");
        e.target = Target::Leap {
            version: "15.5".to_string(),
        };
        match worker.run(&e, &mut test_queue()) {
            WorkerOutcome::NotMaintained { reason } => {
                assert!(reason.contains("leap-15.5"), "{reason}");
            }
            other => panic!("expected NotMaintained, got {other:?}"),
        }
        assert!(gateway.maintained_instances_calls().is_empty());
        // The refusal precedes the SLE/SLFO membership read too:
        // an EOL target never escalates on a membership failure.
        assert!(gateway.sle_membership_calls().is_empty());
    }

    #[test]
    fn dry_run_executor_refuses_not_maintained_leap_plan() {
        // The executor routes by the same helper as the filing, so
        // a NotMaintained plan fails closed instead of planning
        // update steps for a target that can never be filed.
        // `run_maintenance` refuses these before execution, so this
        // pins the executor's own guard.
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        let mut e = leap_entry("foo");
        e.target = Target::Leap {
            version: "15.5".to_string(),
        };
        let plan = worker
            .build_plan(
                &e,
                None,
                None,
                Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string()),
            )
            .unwrap();
        let err = DryRunExecutor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap_err();
        assert!(err.contains("not a maintained Leap release"), "{err}");
    }

    #[test]
    fn run_maintenance_gitea_pool_read_failure_escalates() {
        // A failed Gitea read is not a payload failure: the pool
        // resolution is a network read, so it escalates like the
        // OBS listing path does — even in dry-run, where a Planned
        // outcome would read as green. Only the deterministic
        // missing-arm refusal takes the payload path.
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("scarabeus_iv".to_string());
        gateway.maintenance_pool = Err(GeectlError::new(
            ErrorKind::NetworkError,
            "pool resolution failed: connection refused",
        ));
        gateway.gitea_login = Ok("scarabeus_iv".to_string());
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("maintenance target build failed"),
                    "{reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_gitea_login_auth_failure_rejects_with_gitea_forge() {
        // A bad Gitea token aborts the batch (run-level auth
        // rejection, Gitea forge) instead of escalating one package
        // — and the remediation names the Gitea token, never OBS.
        let dry = DryRun::new(false);
        let mut gateway = gateway_for_leap_16_foo();
        gateway.gitea_login = Err(GeectlError::new(
            ErrorKind::AuthFailed,
            "Gitea authentication failed: check GEECTL_GITEA_TOKEN",
        ));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
            WorkerOutcome::AuthRejected { reason, forge } => {
                assert_eq!(forge, AuthForge::Gitea);
                assert!(reason.contains("GEECTL_GITEA_TOKEN"), "{reason}");
            }
            other => panic!("expected AuthRejected, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_selects_update_project_instance() {
        // The worker selects the instance whose source project is
        // the update project, not the release project — even when
        // that instance branches from another maintainer's home.
        let dry = DryRun::new(true);
        let mut instance_15_6 = leap_15_6_instance();
        instance_15_6.target_project = "home:alice:branches:OBS_Maintained:foo".to_string();
        let mut gateway = FakeObsGateway::new();
        gateway.maintained_instances = Ok(vec![instance_15_6, leap_15_5_instance()]);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Planned { payload, .. } => {
                let payload = payload.expect("payload built in dry-run");
                match &payload {
                    FilingPayload::Maintenance(MaintenanceTarget::Obs(payload)) => {
                        assert_eq!(
                            payload.source_project(),
                            "home:alice:branches:OBS_Maintained:foo"
                        );
                        assert_eq!(
                            payload.source_packages()[0],
                            "foo.openSUSE_Leap_15.6_Update"
                        );
                        assert_eq!(
                            payload.target_releaseproject(),
                            Some("openSUSE:Leap:15.6:Update")
                        );
                    }
                    other => panic!("expected Maintenance payload, got {other:?}"),
                }
            }
            other => panic!("expected Planned, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_dry_run_completed_executor_stays_planned() {
        // CompletedExecutor in dry-run mode (mirrors the Factory
        // test).
        struct CompletedExecutor;
        impl UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    test_verdict(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        // A completed executor in dry-run mode: the worker takes the
        // Completed arm, the gateway files nothing (Ok(None)), and the
        // outcome stays Planned — with the incident payload carried
        // for the plan record. (The would-file lines geectl's filing
        // produces live behind the gateway, so they are not asserted
        // here: geectl's behaviour is tested in geectl.)
        let dry = DryRun::new(true);
        let gateway = gateway_for_leap_foo();
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Planned { payload, .. } => {
                assert!(matches!(payload, Some(FilingPayload::Maintenance(_))));
            }
            other => panic!("expected Planned, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_listing_failure_escalates() {
        // The maintained-instances lookup fails: escalate fail-closed
        // instead of filing without a branch project.
        let dry = DryRun::new(true);
        let mut gateway = FakeObsGateway::new();
        gateway.maintained_instances =
            Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("maintained-instances lookup failed for foo"),
                    "{reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn run_maintenance_no_credentials_escalates_at_listing() {
        // No credentials: the maintained-instances lookup reports the
        // missing credentials, so the run escalates fail-closed there
        // and never reaches filing.
        let dry = DryRun::new(true);
        let mut gateway = gateway_for_leap_foo();
        gateway.maintained_instances = Err(GeectlError::new(
            ErrorKind::MissingCredentials,
            "listing maintained instances requires OBS credentials (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY)",
        ));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("maintained-instances lookup failed for foo"),
                    "{reason}"
                );
                assert!(reason.contains("GEECTL_OBS_USERNAME"), "{reason}");
                assert!(reason.contains("GEECTL_OBS_SSH_KEY"), "{reason}");
                assert!(!reason.contains("OSC_USERNAME"), "{reason}");
                assert!(!reason.contains("OSC_PASSWORD"), "{reason}");
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }
    fn test_verdict() -> OcrVerdict {
        OcrVerdict::go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("grader names the OCR run")
    }

    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
            ))
        }

        fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
            // Fake confirmer: this stub spawns no container,
            // so no orphan stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }

    /// Can the branch files and changelog snapshots the Leap
    /// 15.6 gate reads: the branch tree (the OBS-maintained branch
    /// project, dotted source package), the branch spec/changes at
    /// the old version with the backport entry on top, and the
    /// update project's spec/changes. Mirrors the canning in
    /// `run_maintenance_live_ready_to_file_carries_verdict`.
    fn can_leap_branch_files(gateway: &mut FakeObsGateway) {
        gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no listing canned"));
        let branch_spec = changelog_spec("1.9");
        let branch_changes = changelog_branch_changes_backport();
        gateway.source_files_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
            ),
            gate_tree_files_for(&branch_spec, &branch_changes),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec,
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes,
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_leap_base_listing(gateway);
    }

    /// The shared fixed timestamp for the collect round-trips:
    /// `run()` and `collect()` each rebuild the plan, and the
    /// plan entry is dated at build time, so a clock crossing a
    /// second between the two builds makes the rebuilt filing
    /// differ from the attested one in `changes_entry` alone.
    /// Noon on 2026-12-06 is the branch fixtures' entry instant,
    /// so the plan entry and the branch entry agree verbatim.
    fn pin_collect_round_trip_clock() -> crate::observer::PinnedToday {
        crate::observer::PinnedToday::pin_at((2026, 12, 6))
    }

    fn collect_completion(
        filing: PendingFiling,
        verdict: OcrVerdict,
        tree: String,
        branch_project: String,
    ) -> CompletionFile {
        CompletionFile {
            run_id: "run-1".to_string(),
            package: "foo".to_string(),
            steps: CompletedSteps::all(),
            gate_stamp_tree: tree,
            identity: crate::queue::StampIdentity {
                source_revs: filing.identity.source_revs.clone(),
                gitea_head_sha: filing.identity.gitea_head_sha.clone(),
            }
            .into(),
            branch_project,
            pending_filing: Some(filing),
            verdict: Some(verdict),
            tokens_input: None,
            tokens_cache_read: None,
            tokens_cache_write: None,
            tokens_out: None,
            started_at: 1000,
            finished_at: 2000,
            model: None,
            rpmcrab_metrics: Some(crate::test_support::clean_rpmcrab_metrics()),
            rpmcrab_tool: Some("rpmcrab 0.4.7".to_string()),
            log_tail: vec![],
        }
    }

    #[test]
    fn collect_rejects_incomplete_steps() {
        let gateway = gateway_for_foo("1.9", false);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut completion = collect_completion(
            PendingFiling {
                kind: "submit".to_string(),
                source_project: "home:scarabeus_iv:branches:foo".to_string(),
                source_packages: vec!["foo".to_string()],
                target_project: "devel:languages:python".to_string(),
                target_releaseproject: None,
                description: "update foo".to_string(),
                changes_entry: "- update to 2.0".to_string(),
                cves: vec![],
                tree: "tree-abc".to_string(),
                identity: Default::default(),
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            },
            test_verdict(),
            "tree-abc".to_string(),
            "home:scarabeus_iv:branches:foo".to_string(),
        );
        completion.steps.bump = false;
        match worker.collect(&entry("foo"), &mut test_queue(), &completion) {
            WorkerOutcome::Escalated { reason, .. } => {
                // The reason is never interpolated into the message:
                // it can carry the branch project (home:{username}),
                // and CodeQL flags username-to-log flows
                // (rust/cleartext-logging) since the message prints
                // to stderr on failure. The username is a public
                // identifier, not a secret; the contains() check
                // already proves the point.
                assert!(
                    reason.contains("all six steps"),
                    "collect must escalate on incomplete steps"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn collect_rejects_missing_filing() {
        let gateway = gateway_for_foo("1.9", false);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut completion = collect_completion(
            PendingFiling {
                kind: "submit".to_string(),
                source_project: "home:scarabeus_iv:branches:foo".to_string(),
                source_packages: vec!["foo".to_string()],
                target_project: "devel:languages:python".to_string(),
                target_releaseproject: None,
                description: "update foo".to_string(),
                changes_entry: "- update to 2.0".to_string(),
                cves: vec![],
                tree: "tree-abc".to_string(),
                identity: Default::default(),
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            },
            test_verdict(),
            "tree-abc".to_string(),
            "home:scarabeus_iv:branches:foo".to_string(),
        );
        completion.pending_filing = None;
        match worker.collect(&entry("foo"), &mut test_queue(), &completion) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("no pending filing"),
                    "collect must escalate without a pending filing"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn collect_rejects_missing_verdict() {
        let gateway = gateway_for_foo("1.9", false);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut completion = collect_completion(
            PendingFiling {
                kind: "submit".to_string(),
                source_project: "home:scarabeus_iv:branches:foo".to_string(),
                source_packages: vec!["foo".to_string()],
                target_project: "devel:languages:python".to_string(),
                target_releaseproject: None,
                description: "update foo".to_string(),
                changes_entry: "- update to 2.0".to_string(),
                cves: vec![],
                tree: "tree-abc".to_string(),
                identity: Default::default(),
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            },
            test_verdict(),
            "tree-abc".to_string(),
            "home:scarabeus_iv:branches:foo".to_string(),
        );
        completion.verdict = None;
        match worker.collect(&entry("foo"), &mut test_queue(), &completion) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("no OCR verdict"),
                    "collect must escalate without an OCR verdict"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn collect_rejects_verdict_on_another_tree() {
        let gateway = gateway_for_foo("1.9", false);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let completion = collect_completion(
            PendingFiling {
                kind: "submit".to_string(),
                source_project: "home:scarabeus_iv:branches:foo".to_string(),
                source_packages: vec!["foo".to_string()],
                target_project: "devel:languages:python".to_string(),
                target_releaseproject: None,
                description: "update foo".to_string(),
                changes_entry: "- update to 2.0".to_string(),
                cves: vec![],
                tree: "tree-abc".to_string(),
                identity: Default::default(),
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            },
            // test_verdict grades tree "abc123", not the
            // completion's "tree-abc".
            test_verdict(),
            "tree-abc".to_string(),
            "home:scarabeus_iv:branches:foo".to_string(),
        );
        match worker.collect(&entry("foo"), &mut test_queue(), &completion) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("verdict grades tree"),
                    "collect must escalate when the verdict grades another tree"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    /// A completion carrying a NO-GO verdict on tree "tree-abc"
    /// for the "foo" filing, for the collect NO-GO tests: the
    /// filing is the one the rejects tests use.
    fn no_go_completion() -> CompletionFile {
        let verdict = OcrVerdict::no_go(
            "tree-abc".to_string(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
            vec![OcrFinding {
                file: "foo.spec".to_string(),
                line: 3,
                evidence: "the spec still says 1.9".to_string(),
                grade: OcrGrade::Low,
            }],
        )
        .unwrap();
        collect_completion(
            PendingFiling {
                kind: "submit".to_string(),
                source_project: "home:scarabeus_iv:branches:foo".to_string(),
                source_packages: vec!["foo".to_string()],
                target_project: "devel:languages:python".to_string(),
                target_releaseproject: None,
                description: "update foo".to_string(),
                changes_entry: "- update to 2.0".to_string(),
                cves: vec![],
                tree: "tree-abc".to_string(),
                identity: Default::default(),
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            },
            verdict,
            "tree-abc".to_string(),
            "home:scarabeus_iv:branches:foo".to_string(),
        )
    }

    #[test]
    fn collect_rejects_no_go_verdict() {
        let gateway = gateway_for_foo("1.9", false);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut entry = entry("foo");
        entry.testing_graduation_streak = 2;
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let completion = no_go_completion();
        match worker.collect(&entry, &mut queue, &completion) {
            WorkerOutcome::Escalated { reason, handoff } => {
                assert!(
                    reason.contains("OCR NO-GO"),
                    "collect must escalate on an OCR NO-GO"
                );
                assert_eq!(reason, "OCR NO-GO on tree tree-abc");
                // The verdict is the handoff unknown: the
                // `ocr-review` step with the tree as the
                // question, so the fingerprint is
                // `ocr-review:<tree>` and the re-spawned agent
                // receives the verdict as context.
                let record = handoff.expect("a NO-GO escalation carries a handoff record");
                assert_eq!(record.kind, HandoffKind::Llm);
                assert_eq!(record.step, "ocr-review");
                assert_eq!(record.fingerprint, "ocr-review:tree-abc");
                assert_eq!(record.unknown, "tree-abc");
                assert_eq!(record.attempt, 1);
                assert!(
                    record.evidence.contains("foo.spec:3"),
                    "the handoff evidence must carry the low finding: {}",
                    record.evidence
                );
                assert!(
                    record.evidence.contains("the spec still says 1.9"),
                    "the handoff evidence must carry the finding text: {}",
                    record.evidence
                );
                assert!(
                    record.evidence.contains("ocr-run-1"),
                    "the handoff evidence must name the grader: {}",
                    record.evidence
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        // The verdict is recorded on the entry, and the NO-GO
        // breaks the graduation streak.
        let stored = queue.find("foo").unwrap();
        assert_eq!(
            stored.ocr_verdict.as_ref().unwrap().kind(),
            OcrVerdictKind::NoGo
        );
        assert_eq!(stored.testing_graduation_streak, 0);
    }

    #[test]
    fn collect_no_go_on_same_tree_bumps_attempt() {
        let gateway = gateway_for_foo("1.9", false);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let completion = no_go_completion();
        let first = match worker.collect(&entry, &mut queue, &completion) {
            WorkerOutcome::Escalated {
                handoff: Some(record),
                ..
            } => record,
            other => panic!("expected Escalated with a handoff, got {other:?}"),
        };
        assert_eq!(first.attempt, 1, "first NO-GO on a tree is attempt 1");
        assert_eq!(first.fingerprint, "ocr-review:tree-abc");
        // A second NO-GO on the same tree is the same unknown
        // again: the attempt bumps, so the per-fingerprint
        // re-spawn cap trips instead of the fix loop running
        // forever on one tree.
        let mut again = entry.clone();
        again.handoff = Some(first);
        let second = match worker.collect(&again, &mut queue, &completion) {
            WorkerOutcome::Escalated {
                handoff: Some(record),
                ..
            } => record,
            other => panic!("expected Escalated with a handoff, got {other:?}"),
        };
        assert_eq!(
            second.attempt, 2,
            "second NO-GO on the same tree is attempt 2"
        );
        assert_eq!(second.fingerprint, "ocr-review:tree-abc");
    }

    #[test]
    fn collect_round_trips_a_completed_run() {
        let _clock = pin_collect_round_trip_clock();
        let mut gateway = gateway_for_leap_foo();
        can_leap_branch_files(&mut gateway);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let metrics = Metrics::new();
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
        // A Leap 15.6 entry: the maintenance arm's plan entry is a
        // backport line, not an update line, so the changelog
        // validator passes it. The Factory arm is covered by
        // `collect_round_trips_a_completed_factory_run`: its plan
        // entry carries the version move as its detail line.
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        // Prove the filing first through the normal path: the
        // executor completes, the worker records the gate and
        // hands back the filing the submitter would file.
        let run_outcome = worker.run(&entry, &mut queue);
        let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
            panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
        };
        // The completion attests exactly that filing, on the
        // gate tree it carries, with a GO on that tree.
        let verdict = OcrVerdict::go(
            filing.tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .unwrap();
        let completion = collect_completion(
            (*filing).clone(),
            verdict,
            filing.tree.clone(),
            filing.source_project.clone(),
        );
        // The spawn record the collect reads for the dwell: the
        // local entry is what collect sees (run wrote the queue's
        // copy, not this one).
        let mut spawn =
            SpawnRecord::new_muse("run-1", "/srv/handover/run-1.json", "/srv/work/run-1");
        spawn.started_at = (now_unix() - 5).to_string();
        entry.spawn_record = Some(spawn);
        match worker.collect(&entry, &mut queue, &completion) {
            WorkerOutcome::ReadyToFile {
                filing: collected, ..
            } => assert_eq!(*collected, *filing),
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
        // Collect alone records nothing: the run timings record
        // once, when the spawn clears in `route_collected_outcome`
        // — the once-per-run sequence is pinned at the pipeline
        // level (`collect_records_one_worker_run_across_capped_cycles`).
        assert!(
            metrics.stage(STAGE_WORKER_RUN).is_none(),
            "collect alone must not record the run"
        );
        assert!(
            metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none(),
            "collect alone must not record the dwell"
        );
        // The live Completed run did spawn: the spawn step
        // recorded once, from `run()`.
        let spawn = metrics.stage(STAGE_SPAWN).expect("spawn recorded");
        assert_eq!(spawn.count, 1);
    }

    #[test]
    fn collect_escalates_when_the_checked_pin_moved() {
        // The agent checked one expanded identity at the
        // freeze and carried it on the completion's filing;
        // by collect the source expanded to another identity
        // while the gate tree key (which drops `_link` and
        // `_service:*`) stood still. The daemon's captured pin
        // names a tree nobody checked: collect escalates on
        // the pin instead of filing it.
        let _clock = pin_collect_round_trip_clock();
        let mut gateway = gateway_for_leap_foo();
        can_leap_branch_files(&mut gateway);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let WorkerOutcome::ReadyToFile { filing, .. } = worker.run(&entry, &mut queue) else {
            panic!("expected run() to reach ReadyToFile");
        };
        assert!(
            !filing.identity.source_revs.is_empty(),
            "the run filing carries the captured pin"
        );
        let verdict = OcrVerdict::go(
            filing.tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .unwrap();
        // The completion's checked identity is not the one
        // the daemon captures now: the expansion moved in the
        // window, the tree key did not.
        let mut checked = (*filing).clone();
        for pin in checked.identity.source_revs.values_mut() {
            *pin = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string();
        }
        let mut completion = collect_completion(
            checked,
            verdict,
            filing.tree.clone(),
            filing.source_project.clone(),
        );
        // The gate stamp judged the identity the daemon still
        // captures; only the freeze pin moved, so the pin leg
        // is the one that escalates.
        completion.identity.source_revs = filing.identity.source_revs.clone();
        match worker.collect(&entry, &mut queue, &completion) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("source_revs"),
                    "collect must escalate on the moved pin: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn collect_escalates_when_stamp_identity_moved_before_freeze() {
        // Retarget between gate stamp and freeze: the stamp
        // judged one expanded identity, the freeze capture and
        // the daemon capture both take the moved identity and
        // agree, and the tree key stands still. Collect must
        // escalate on the stamp identity, never file the moved
        // tree on agreeing freeze/daemon pins.
        let _clock = pin_collect_round_trip_clock();
        let mut gateway = gateway_for_leap_foo();
        can_leap_branch_files(&mut gateway);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let WorkerOutcome::ReadyToFile { filing, .. } = worker.run(&entry, &mut queue) else {
            panic!("expected run() to reach ReadyToFile");
        };
        let verdict = OcrVerdict::go(
            filing.tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .unwrap();
        let mut completion = collect_completion(
            (*filing).clone(),
            verdict,
            filing.tree.clone(),
            filing.source_project.clone(),
        );
        for pin in completion.identity.source_revs.values_mut() {
            *pin = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string();
        }
        match worker.collect(&entry, &mut queue, &completion) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("gate stamp"),
                    "collect must escalate on the moved stamp identity: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn collect_escalates_without_stamp_identity() {
        // Legacy completion: no stamp identity, unknown
        // provenance. The freeze pin agreeing with the daemon
        // capture proves nothing about the gate-time expansion.
        let _clock = pin_collect_round_trip_clock();
        let mut gateway = gateway_for_leap_foo();
        can_leap_branch_files(&mut gateway);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let WorkerOutcome::ReadyToFile { filing, .. } = worker.run(&entry, &mut queue) else {
            panic!("expected run() to reach ReadyToFile");
        };
        let verdict = OcrVerdict::go(
            filing.tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .unwrap();
        let mut completion = collect_completion(
            (*filing).clone(),
            verdict,
            filing.tree.clone(),
            filing.source_project.clone(),
        );
        completion.identity.source_revs.clear();
        match worker.collect(&entry, &mut queue, &completion) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("gate stamp"),
                    "collect must escalate on missing stamp identity: {reason}"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn run_planned_records_no_spawn() {
        // A Planned execution never spawns a machine, so the
        // spawn step records nothing — the same rule as a
        // Completed execution in dry-run, which downgrades to
        // Planned without a spawn.
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.maintained_instances = Ok(vec![leap_15_6_instance()]);
        can_leap_branch_files(&mut gateway);
        let dry = DryRun::new(true);
        let executor = DryRunExecutor;
        let metrics = Metrics::new();
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        match worker.run(&entry, &mut queue) {
            WorkerOutcome::Planned { .. } => {}
            other => panic!("expected Planned, got {other:?}"),
        }
        assert!(
            metrics.stage(STAGE_SPAWN).is_none(),
            "a Planned run must not record a spawn"
        );
    }

    pub(crate) fn factory_gateway() -> FakeObsGateway {
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.source_files = Ok(gate_tree_files_for(
            &changelog_spec("2.0"),
            &changelog_branch_changes_from_plan(),
        ));
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes_from_plan(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_devel_base_listing(&mut gateway);
        gateway
    }

    #[test]
    fn collect_round_trips_a_completed_factory_run() {
        let _clock = pin_collect_round_trip_clock();
        let gateway = factory_gateway();
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        // A Factory entry: the plan entry carries the version move
        // as its detail line, so the branch entry (the plan entry
        // verbatim) passes entry-needs-detail AND matches the plan
        // entry exactly - the gate stamps, and collect routes the
        // attested run to ReadyToFile.
        let entry = entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let run_outcome = worker.run(&entry, &mut queue);
        let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
            panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
        };
        assert!(
            filing.changes_entry.contains("Sun Dec 6 12:00:00 UTC 2026"),
            "the filing carries the shared fixed timestamp: {}",
            filing.changes_entry
        );
        let verdict = OcrVerdict::go(
            filing.tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .unwrap();
        let completion = collect_completion(
            (*filing).clone(),
            verdict,
            filing.tree.clone(),
            filing.source_project.clone(),
        );
        match worker.collect(&entry, &mut queue, &completion) {
            WorkerOutcome::ReadyToFile {
                filing: collected, ..
            } => assert_eq!(*collected, *filing),
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
    }

    #[test]
    fn collect_go_with_nits_files() {
        let _clock = pin_collect_round_trip_clock();
        let mut gateway = gateway_for_foo("1.9", false);
        gateway.source_files = Ok(gate_tree_files_for(
            &changelog_spec("2.0"),
            &changelog_branch_changes_from_plan(),
        ));
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("2.0"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes_from_plan(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
        can_devel_base_listing(&mut gateway);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
            .with_daemon_grader(&crate::test_support::NITS_GRADER);
        let entry = entry("foo");
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let run_outcome = worker.run(&entry, &mut queue);
        let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
            panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
        };
        // A daemon GO carrying only nits is still a GO: collect
        // files it with the daemon verdict attached (the waiver,
        // if one is needed, is the submitter's `ocr_nits_waived`
        // check — collect does not hold a GO for its nits). The
        // worker's attested nits verdict is not what files.
        assert!(
            filing.changes_entry.contains("Sun Dec 6 12:00:00 UTC 2026"),
            "the filing carries the shared fixed timestamp: {}",
            filing.changes_entry
        );
        let verdict = OcrVerdict::go_with_nits(
            filing.tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
            vec![OcrFinding {
                file: "foo.spec".to_string(),
                line: 3,
                evidence: "trailing whitespace".to_string(),
                grade: OcrGrade::Nit,
            }],
        )
        .unwrap();
        let completion = collect_completion(
            (*filing).clone(),
            verdict,
            filing.tree.clone(),
            filing.source_project.clone(),
        );
        match worker.collect(&entry, &mut queue, &completion) {
            WorkerOutcome::ReadyToFile {
                filing: collected,
                ocr_verdict,
                ..
            } => {
                assert_eq!(*collected, *filing);
                assert_eq!(ocr_verdict.kind(), OcrVerdictKind::Go);
                assert_eq!(ocr_verdict.findings().len(), 1);
                assert_eq!(ocr_verdict.findings()[0].grade, OcrGrade::Nit);
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
    }

    #[test]
    fn collect_rejects_a_tampered_filing() {
        let mut gateway = gateway_for_leap_foo();
        can_leap_branch_files(&mut gateway);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        let mut queue = test_queue();
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let run_outcome = worker.run(&entry, &mut queue);
        let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
            panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
        };
        let verdict = OcrVerdict::go(
            filing.tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .unwrap();
        let mut tampered = filing.clone();
        tampered.description = "a different description".to_string();
        let completion = collect_completion(
            *tampered,
            verdict,
            filing.tree.clone(),
            filing.source_project.clone(),
        );
        match worker.collect(&entry, &mut queue, &completion) {
            WorkerOutcome::Escalated { reason, .. } => {
                assert!(
                    reason.contains("disagrees with the rebuilt filing on description"),
                    "collect must escalate when the rebuilt filing disagrees on description"
                );
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    fn muse_completion() -> MuseCompletion {
        MuseCompletion {
            run_id: "muse-run-1".to_string(),
            package: "foo".to_string(),
            steps: CompletedSteps::all(),
            gate_stamp_tree: "abc123".to_string(),
            identity: Default::default(),
            branch_project: "home:scarabeus_iv".to_string(),
            pending_filing: None,
            verdict: None,
            tokens_input: None,
            tokens_cache_read: None,
            tokens_cache_write: None,
            tokens_out: None,
            started_at: 1_797_069_509,
            finished_at: 1_797_069_600,
            model: None,
            rpmcrab_metrics: None,
            rpmcrab_tool: None,
            log_tail: vec!["done".to_string()],
        }
    }

    fn muse_completion_json() -> serde_json::Value {
        serde_json::json!({
            "run_id": "muse-run-1",
            "package": "foo",
            "steps": {"branch": true, "bump": true, "spec_cleaner": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
            "gate_stamp_tree": "abc123",
            "gate_stamp_source_revs": {},
            "gate_stamp_gitea_head_sha": null,
            "branch_project": "home:scarabeus_iv",
            "pending_filing": null,
            "verdict": null,
            "tokens_input": null,
            "tokens_cache_read": null,
            "tokens_cache_write": null,
            "tokens_out": null,
            "started_at": 1797069509,
            "finished_at": 1797069600,
            "model": null,
            "rpmcrab_metrics": null,
            "rpmcrab_tool": null,
            "log_tail": ["done"]
        })
    }

    #[test]
    fn check_branch_project_escalates_a_mismatch_and_passes_a_match() {
        // The one branch-project check: a completion from another
        // branch project than the plan escalates with the plan
        // value in the reason, and a matching one passes. Both
        // collect arms read this, so an arm that re-spelled the
        // comparison breaks the shared behaviour here.
        let gateway = gateway_for_foo("1.9", false);
        let dry = DryRun::new(false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let entry = entry("foo");
        let completion = muse_completion();
        assert!(
            worker
                .check_branch_project(&entry, &completion, Some("home:scarabeus_iv"))
                .is_none()
        );
        assert!(
            worker
                .check_branch_project(&entry, &completion, None)
                .is_some()
        );
        match worker.check_branch_project(&entry, &completion, Some("home:other:branches:foo")) {
            Some(WorkerOutcome::Escalated { reason, handoff }) => {
                assert_eq!(
                    reason,
                    "completion branch_project home:scarabeus_iv does not match the plan's home:other:branches:foo"
                );
                assert!(handoff.is_some());
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn muse_proof_failure_and_merge_agree_across_cases() {
        // The one proof gate: proven ⟺ merge is ReadyToFile or
        // Escalated-with-verdict; every failure kind maps to the
        // merge outcome the audit names, and the reasons are the
        // shared helpers' output — a re-spelled gate or reason in
        // either reader breaks this. The proven cases use a
        // delegate-graded verdict: the grader binding is the
        // check that the verdict came from the review agent for
        // this run, so a GO graded by anyone else escalates
        // (pinned below).
        let go = OcrVerdict::go(
            "abc123".to_string(),
            muse_delegate_grader(&muse_completion().run_id),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("GO builds");
        let completion = muse_completion();
        // Proven GO on the exact tree.
        assert_eq!(muse_completion_proof_failure(&completion, Some(&go)), None);
        assert!(muse_completion_proven(&completion, Some(&go)));
        match merge_muse_verdict(&completion, Some(&go)) {
            MuseVerdictMerge::ReadyToFile { verdict } => assert_eq!(verdict, go),
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
        // NO-GO on the exact tree: proven, but escalates with the verdict.
        let no_go = OcrVerdict::no_go(
            "abc123".to_string(),
            muse_delegate_grader(&completion.run_id),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
            vec![OcrFinding {
                file: "src/foo.rs".to_string(),
                line: 12,
                evidence: "drops the check".to_string(),
                grade: OcrGrade::Low,
            }],
        )
        .expect("NO-GO with a low builds");
        assert_eq!(
            muse_completion_proof_failure(&completion, Some(&no_go)),
            None
        );
        assert!(muse_completion_proven(&completion, Some(&no_go)));
        match merge_muse_verdict(&completion, Some(&no_go)) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert_eq!(reason, no_go_reason(&no_go));
                assert_eq!(verdict, Some(no_go.clone()));
            }
            other => panic!("expected Escalated with verdict, got {other:?}"),
        }
        // Proven GO, but the grader is not the delegate for
        // this run: the merge escalates without a verdict — a
        // worker forging a GO with a free-form grader cannot
        // file on it.
        let unbound = OcrVerdict::go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("GO builds");
        assert_eq!(
            muse_completion_proof_failure(&completion, Some(&unbound)),
            None
        );
        assert!(muse_completion_proven(&completion, Some(&unbound)));
        match merge_muse_verdict(&completion, Some(&unbound)) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert_eq!(
                    reason,
                    "verdict grader ocr-run-1 is not the OCR delegate for this run"
                );
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        // Own verdict.
        let mut own = muse_completion();
        own.verdict = Some(go.clone());
        assert_eq!(
            muse_completion_proof_failure(&own, Some(&go)),
            Some(MuseProofFailure::OwnVerdict)
        );
        assert!(!muse_completion_proven(&own, Some(&go)));
        match merge_muse_verdict(&own, Some(&go)) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert_eq!(reason, "completion carries its own verdict");
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        // Unattested steps.
        let mut partial = muse_completion();
        partial.steps.branch = false;
        assert_eq!(
            muse_completion_proof_failure(&partial, Some(&go)),
            Some(MuseProofFailure::UnattestedSteps)
        );
        assert!(!muse_completion_proven(&partial, Some(&go)));
        match merge_muse_verdict(&partial, Some(&go)) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert_eq!(reason, "completion does not attest all six steps");
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        // Missing sidecar: parked.
        assert_eq!(
            muse_completion_proof_failure(&completion, None),
            Some(MuseProofFailure::MissingSidecar)
        );
        assert!(!muse_completion_proven(&completion, None));
        assert_eq!(
            merge_muse_verdict(&completion, None),
            MuseVerdictMerge::Parked
        );
        // Tree mismatch.
        let other_tree = OcrVerdict::go(
            "def456".to_string(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("GO builds");
        assert_eq!(
            muse_completion_proof_failure(&completion, Some(&other_tree)),
            Some(MuseProofFailure::TreeMismatch)
        );
        assert!(!muse_completion_proven(&completion, Some(&other_tree)));
        match merge_muse_verdict(&completion, Some(&other_tree)) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert_eq!(
                    reason,
                    tree_mismatch_reason(&other_tree, &completion.gate_stamp_tree)
                );
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn muse_completion_shape_parses_and_round_trips() {
        let value = muse_completion_json();
        let completion: MuseCompletion =
            serde_json::from_value(value.clone()).expect("Muse-shaped completion parses");
        assert_eq!(completion, muse_completion());
        let back: serde_json::Value =
            serde_json::to_value(&completion).expect("completion serializes");
        assert_eq!(back, value);
    }

    #[test]
    fn stable_merge_escalation_reason_strips_worker_controlled_values() {
        // The handoff fingerprint is step + reason: a merge reason
        // embedding the worker's grader or tree is a fresh
        // fingerprint every cycle, so the per-fingerprint respawn
        // cap never trips. The two worker-controlled reasons map
        // to fixed classes; the fixed-phrase reasons pass through.
        assert_eq!(
            stable_merge_escalation_reason(
                "verdict grader ocr-run-1 is not the expected grader for this run"
            ),
            "verdict grader is not the expected grader for this run"
        );
        // The Muse wording keeps its own class, so in-flight
        // Muse retry fingerprints keep matching.
        assert_eq!(
            stable_merge_escalation_reason(
                "verdict grader ocr-run-1 is not the OCR delegate for this run"
            ),
            "verdict grader is not the OCR delegate for this run"
        );
        assert_eq!(
            stable_merge_escalation_reason(
                "verdict grades tree abc123 but the completion's gate_stamp_tree is def456"
            ),
            "verdict grades a different tree than the completion"
        );
        assert_eq!(
            stable_merge_escalation_reason("completion carries its own verdict"),
            "completion carries its own verdict"
        );
        assert_eq!(
            stable_merge_escalation_reason("completion does not attest all six steps"),
            "completion does not attest all six steps"
        );
    }

    #[test]
    fn merge_escalation_reasons_keep_their_stable_fingerprints() {
        // The fingerprint contract, end to end: every reason the
        // merge can escalate without a verdict maps to the same
        // stable class it always had, so an upgrade that rewords
        // a reason breaks this test instead of silently changing
        // the fingerprint in-flight runs retry against. The
        // classes are the pre-existing ones — the Muse grader
        // class keeps the `the OCR delegate` wording, the
        // generic one `the expected grader` — and the mapping
        // is exact: a label the merge does not know passes
        // through unchanged rather than reclassifying. The NO-GO
        // reason is deliberately absent here: it carries a
        // verdict, so it never reaches this mapping — its
        // fingerprint is the tree-based ocr-review one.
        let completion = muse_completion();
        let go = OcrVerdict::go(
            "abc123".to_string(),
            muse_delegate_grader(&completion.run_id),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("GO builds");
        let stable_for = |merge: MuseVerdictMerge| -> String {
            match merge {
                MuseVerdictMerge::Escalated {
                    reason,
                    verdict: None,
                } => stable_merge_escalation_reason(&reason),
                other => panic!("expected Escalated without verdict, got {other:?}"),
            }
        };
        // Own verdict.
        let mut own = completion.clone();
        own.verdict = Some(go.clone());
        assert_eq!(
            stable_for(merge_muse_verdict(&own, Some(&go))),
            "completion carries its own verdict"
        );
        // Unattested steps.
        let mut partial = completion.clone();
        partial.steps.branch = false;
        assert_eq!(
            stable_for(merge_muse_verdict(&partial, Some(&go))),
            "completion does not attest all six steps"
        );
        // Tree mismatch.
        let other_tree = OcrVerdict::go(
            "def456".to_string(),
            muse_delegate_grader(&completion.run_id),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("GO builds");
        assert_eq!(
            stable_for(merge_muse_verdict(&completion, Some(&other_tree))),
            "verdict grades a different tree than the completion"
        );
        // Muse grader mismatch: the pre-existing class.
        let unbound = OcrVerdict::go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("GO builds");
        assert_eq!(
            stable_for(merge_muse_verdict(&completion, Some(&unbound))),
            "verdict grader is not the OCR delegate for this run"
        );
        // External grader mismatch: the generic class.
        let external_unbound = OcrVerdict::go(
            "abc123".to_string(),
            "someone-else:run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("GO builds");
        assert_eq!(
            stable_for(merge_handover_verdict(
                &completion,
                Some(&external_unbound),
                "skill-changes-review:muse-run-1",
                "the expected grader",
            )),
            "verdict grader is not the expected grader for this run"
        );
        // The pipeline-produced fixed phrases keep their classes.
        assert_eq!(
            stable_merge_escalation_reason(
                "handover file carries no expected grader for the external run"
            ),
            "handover file carries no expected grader for the external run"
        );
        assert_eq!(
            stable_merge_escalation_reason("handover file names a grader for another run"),
            "handover file names a grader for another run"
        );
        assert_eq!(
            stable_merge_escalation_reason("backend opencode has no handover grader binding"),
            "backend has no handover grader binding"
        );
        // A label the merge does not know passes through
        // unchanged: the enumeration above is the guard, not a
        // silent reclassification.
        assert_eq!(
            stable_merge_escalation_reason(
                "verdict grader ocr-run-1 is not the Muse delegate for this run"
            ),
            "verdict grader ocr-run-1 is not the Muse delegate for this run"
        );
    }

    #[test]
    fn muse_completion_old_tokens_in_name_fails_the_read() {
        // The `tokens_in` field name is an unknown field, so a
        // completion carrying it fails the read instead of
        // silently dropping
        // the metered input tokens.
        let mut value = muse_completion_json();
        let tokens = value
            .as_object_mut()
            .expect("completion JSON is an object")
            .remove("tokens_input")
            .expect("tokens_input present");
        value
            .as_object_mut()
            .expect("completion JSON is an object")
            .insert("tokens_in".to_string(), tokens);
        let err = serde_json::from_value::<MuseCompletion>(value).unwrap_err();
        assert!(
            err.to_string().contains("unknown field `tokens_in`"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn muse_completion_mistyped_optional_field_fails_the_read() {
        // Without deny_unknown_fields a typo in an optional field
        // silently drops it to None; the shared shape fails the
        // read instead — a mistyped `tokens_cache_read` must not
        // read as unreported cache.
        let mut value = muse_completion_json();
        let tokens = value
            .as_object_mut()
            .expect("completion JSON is an object")
            .remove("tokens_cache_read")
            .expect("tokens_cache_read present");
        value
            .as_object_mut()
            .expect("completion JSON is an object")
            .insert("tokens_cache_reed".to_string(), tokens);
        let err = serde_json::from_value::<MuseCompletion>(value).unwrap_err();
        assert!(
            err.to_string()
                .contains("unknown field `tokens_cache_reed`"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn muse_completion_validates_through_the_shared_validate_for() {
        // validate_for takes the shared shape: a Muse completion
        // validates against its spawn and entry like an opencode
        // one, with no second validation spelling.
        let spawn = SpawnRecord::new_muse("muse-run-1", "/tmp/handover.json", "/tmp/work");
        muse_completion()
            .validate_for(&spawn, &entry("foo"))
            .expect("Muse completion validates");
        let mut wrong_run = muse_completion();
        wrong_run.run_id = "other-run".to_string();
        assert!(wrong_run.validate_for(&spawn, &entry("foo")).is_err());
    }

    #[test]
    fn external_completion_accepts_metered_tokens_and_model() {
        // An external watcher meters its own usage: a completion
        // carrying real token counts and a model validates, and
        // the same completion still fails the Muse validation —
        // the metered/unmetered line is the backend's, not the
        // shape's.
        let spawn = SpawnRecord::new_external("muse-run-1", "/tmp/handover.json", "/tmp/work");
        let mut completion = muse_completion();
        completion.gate_stamp_tree = "a".repeat(64);
        completion.tokens_input = Some(1_000);
        completion.tokens_cache_read = Some(500);
        completion.tokens_cache_write = Some(100);
        completion.tokens_out = Some(200);
        completion.model = Some("opencode-model".to_string());
        validate_external_completion(&completion, &spawn, &entry("foo"))
            .expect("external completion with metered usage validates");
        let muse_spawn = SpawnRecord::new_muse("muse-run-1", "/tmp/handover.json", "/tmp/work");
        assert!(validate_muse_completion(&completion, &muse_spawn, &entry("foo")).is_err());
        // Tokens without a model cannot be priced, for either
        // backend: the shared rule refuses them.
        completion.model = None;
        assert!(validate_external_completion(&completion, &spawn, &entry("foo")).is_err());
    }

    #[test]
    fn muse_completion_missing_verdict_sidecar_is_not_proven() {
        assert!(!muse_completion_proven(&muse_completion(), None));
    }

    #[test]
    fn muse_completion_matching_sidecar_is_proven() {
        assert!(muse_completion_proven(
            &muse_completion(),
            Some(&test_verdict())
        ));
    }

    #[test]
    fn muse_completion_tree_mismatch_is_not_proven() {
        let sidecar = OcrVerdict::go(
            "different-tree".to_string(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("grader names the OCR run");
        assert!(!muse_completion_proven(&muse_completion(), Some(&sidecar)));
    }

    #[test]
    fn muse_completion_worker_verdict_is_not_proven() {
        let mut completion = muse_completion();
        completion.verdict = Some(test_verdict());
        assert!(!muse_completion_proven(&completion, Some(&test_verdict())));
    }

    #[test]
    fn muse_completion_unattested_step_is_not_proven() {
        let mut completion = muse_completion();
        completion.steps.rpmcrab = false;
        assert!(!muse_completion_proven(&completion, Some(&test_verdict())));
    }

    #[test]
    fn muse_completion_nogo_sidecar_is_proven_but_refuses() {
        // Proven means complete and consistent, not fileable: a
        // NO-GO sidecar with a matching tree proves the run and
        // refuses the filing — collect routes it to Escalated.
        let sidecar = OcrVerdict::no_go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
            vec![test_finding()],
        )
        .expect("NO-GO carries a low");
        assert!(muse_completion_proven(&muse_completion(), Some(&sidecar)));
        assert_eq!(sidecar.kind(), OcrVerdictKind::NoGo);
    }

    fn muse_test_workdir() -> std::path::PathBuf {
        crate::test_support::test_tmp_fixture_dir("freshcrab-muse-m4").unwrap()
    }

    fn skill_tree() -> String {
        format!("abcdef012345{}", "ab".repeat(26))
    }

    #[test]
    fn skill_verdict_changes_pass_parses_and_maps_to_go() {
        let parsed = parse_skill_verdict(
            "PASS — tree abcdef012345 — clean: no blockers found\n",
            "verdict.txt",
        )
        .expect("changes-review PASS parses");
        assert_eq!(parsed.kind(), SkillVerdictKind::Pass);
        assert_eq!(parsed.source(), SkillVerdictSource::ChangesReview);
        assert_eq!(parsed.named_key(), "abcdef012345");
        assert!(parsed.findings().is_empty());
        let verdict = parsed
            .to_ocr_verdict(&skill_tree(), "2026-12-14T18:00:00Z")
            .expect("PASS maps to Go");
        assert_eq!(verdict.kind(), OcrVerdictKind::Go);
        assert!(verdict.findings().is_empty());
        assert_eq!(verdict.grader(), "skill-changes-review");
        assert_eq!(verdict.tree(), skill_tree().as_str());
    }

    #[test]
    fn skill_verdict_changes_block_carries_findings_to_nogo() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\n1. foo.spec:42 Version does not match the tarball; fix the Version line.\n2. The .changes entry claims a fix the diff does not make; rewrite the entry.\n3. The diff hunk in +++ b/foo.spec shows the rename; keep the old name.\n",
            "verdict.txt",
        )
        .expect("changes-review BLOCK parses");
        assert_eq!(parsed.kind(), SkillVerdictKind::Block);
        assert_eq!(parsed.findings().len(), 3);
        assert_eq!(parsed.findings()[0].file, "foo.spec");
        assert_eq!(parsed.findings()[0].line, 42);
        assert_eq!(parsed.findings()[0].grade, OcrGrade::Low);
        assert_eq!(parsed.findings()[1].file, "verdict.txt");
        assert_eq!(parsed.findings()[1].line, 3);
        assert_eq!(parsed.findings()[2].file, "verdict.txt");
        assert_eq!(parsed.findings()[2].line, 4);
        let verdict = parsed
            .to_ocr_verdict(&skill_tree(), "2026-12-14T18:00:00Z")
            .expect("BLOCK maps to NoGo");
        assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
        assert_eq!(verdict.findings().len(), 3);
        assert_eq!(verdict.grader(), "skill-changes-review");
    }

    #[test]
    fn skill_verdict_incoming_fixable_maps_to_nogo() {
        let tree = skill_tree();
        let text = format!(
            "FIXABLE sr#123 key {tree}\nThe update to 3.1.0 is fine; two packaging points remain.\n\n- `foo.changes`: name the dropped `foo-fix-build.patch` and say it was merged upstream in 3.1.0.\n- foo.spec:12 ship `LICENSE` with `%license` instead of `%doc`.\n\nIt will be accepted, and the maintainer will make both changes in a follow-up.\n"
        );
        let parsed = parse_skill_verdict(&text, "verdict.txt").expect("incoming FIXABLE parses");
        assert_eq!(parsed.kind(), SkillVerdictKind::Fixable);
        assert_eq!(parsed.source(), SkillVerdictSource::IncomingReview);
        assert_eq!(parsed.named_key(), tree.as_str());
        assert_eq!(parsed.findings().len(), 2);
        assert_eq!(parsed.findings()[0].file, "verdict.txt");
        assert_eq!(parsed.findings()[0].line, 4);
        assert_eq!(parsed.findings()[1].file, "foo.spec");
        assert_eq!(parsed.findings()[1].line, 12);
        let verdict = parsed
            .to_ocr_verdict(&tree, "2026-12-14T18:00:00Z")
            .expect("FIXABLE maps to NoGo");
        assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
        assert_eq!(verdict.grader(), "skill-incoming-review");
    }

    #[test]
    fn skill_verdict_incoming_pass_maps_to_go() {
        let tree = skill_tree();
        let text = format!(
            "PASS sr#123 key {tree}\nThe update to 2.4.1 looks good.\n\nIt will be accepted as is.\n"
        );
        let parsed = parse_skill_verdict(&text, "verdict.txt").expect("incoming PASS parses");
        assert_eq!(parsed.kind(), SkillVerdictKind::Pass);
        assert_eq!(parsed.source(), SkillVerdictSource::IncomingReview);
        assert!(parsed.findings().is_empty());
        let verdict = parsed
            .to_ocr_verdict(&tree, "2026-12-14T18:00:00Z")
            .expect("PASS maps to Go");
        assert_eq!(verdict.kind(), OcrVerdictKind::Go);
        assert_eq!(verdict.grader(), "skill-incoming-review");
    }

    #[test]
    fn skill_verdict_wrong_tree_refused() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\n1. foo.spec:42 Fix the Version line.\n",
            "verdict.txt",
        )
        .expect("BLOCK parses");
        let other = "ff".repeat(32);
        let err = parsed
            .to_ocr_verdict(&other, "2026-12-14T18:00:00Z")
            .expect_err("another tree refused");
        assert!(err.contains("names tree"), "{err}");
    }

    #[test]
    fn skill_verdict_pass_with_findings_refused() {
        let parsed = parse_skill_verdict(
            "PASS — tree abcdef012345 — clean\n1. foo.spec:42 Something is wrong.\n",
            "verdict.txt",
        )
        .expect("PASS with a blocker parses");
        let err = parsed
            .to_ocr_verdict(&skill_tree(), "2026-12-14T18:00:00Z")
            .expect_err("PASS with findings refused");
        assert!(err.contains("PASS"), "{err}");
    }

    #[test]
    fn skill_verdict_block_without_findings_refused() {
        let parsed = parse_skill_verdict("BLOCK — tree abcdef012345\n", "verdict.txt")
            .expect("BLOCK without findings parses");
        assert!(parsed.findings().is_empty());
        let err = parsed
            .to_ocr_verdict(&skill_tree(), "2026-12-14T18:00:00Z")
            .expect_err("BLOCK without findings refused");
        assert!(err.contains("no findings"), "{err}");
    }

    #[test]
    fn skill_verdict_no_key_refused() {
        let err = parse_skill_verdict("BLOCK something without a key\n", "verdict.txt")
            .expect_err("no key refused");
        assert!(err.contains("no tree key"), "{err}");
        // An uppercase prefix names no gate tree key: the key
        // is lowercase hex and the bind is case-sensitive.
        let err = parse_skill_verdict("BLOCK — tree ABCDEF012345\n", "verdict.txt")
            .expect_err("uppercase key refused");
        assert!(err.contains("no tree key"), "{err}");
    }

    #[test]
    fn skill_verdict_unknown_kind_refused() {
        let err = parse_skill_verdict("MAYBE — tree abcdef012345\n", "verdict.txt")
            .expect_err("unknown kind refused");
        assert!(err.contains("no verdict"), "{err}");
    }

    #[test]
    fn skill_verdict_fixable_without_findings_refused() {
        let tree = skill_tree();
        let text = format!(
            "FIXABLE sr#123 key {tree}\nThe update looks fine; one wording point remains.\n\nIt will be accepted once the wording is fixed.\n"
        );
        let parsed = parse_skill_verdict(&text, "verdict.txt").expect("prose-only FIXABLE parses");
        assert!(parsed.findings().is_empty());
        let err = parsed
            .to_ocr_verdict(&tree, "2026-12-14T18:00:00Z")
            .expect_err("FIXABLE without findings refused");
        assert!(err.contains("no findings"), "{err}");
    }

    #[test]
    fn skill_verdict_intro_prose_is_not_carried() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\nThe change has one problem.\n\n1. foo.spec:42 Fix the Version line.\n",
            "verdict.txt",
        )
        .expect("BLOCK with intro prose parses");
        assert_eq!(parsed.findings().len(), 1);
        assert_eq!(parsed.findings()[0].file, "foo.spec");
        assert_eq!(parsed.findings()[0].line, 42);
    }

    #[test]
    fn skill_verdict_backtick_path_locates() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\n1. See `foo.spec`:42 for the wrong Version.\n",
            "verdict.txt",
        )
        .expect("BLOCK with a backticked path parses");
        assert_eq!(parsed.findings().len(), 1);
        assert_eq!(parsed.findings()[0].file, "foo.spec");
        assert_eq!(parsed.findings()[0].line, 42);
    }

    #[test]
    fn skill_verdict_url_is_not_located() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\n1. See https://src.opensuse.org/foo.spec:42 for the upstream file.\n",
            "verdict.txt",
        )
        .expect("BLOCK with a URL parses");
        assert_eq!(parsed.findings().len(), 1);
        assert_eq!(parsed.findings()[0].file, "verdict.txt");
        assert_eq!(parsed.findings()[0].line, 2);
    }

    #[test]
    fn skill_verdict_short_key_refused() {
        let err = parse_skill_verdict(
            "BLOCK — tree abcdef01234\n1. foo.spec:42 Fix the Version line.\n",
            "verdict.txt",
        )
        .expect_err("an 11-hex key refused");
        assert!(err.contains("no tree key"), "{err}");
    }

    #[test]
    fn skill_verdict_evidence_is_capped() {
        let long = "word ".repeat(500);
        let text = format!("BLOCK — tree abcdef012345\n1. foo.spec:42 {long}\n");
        let parsed =
            parse_skill_verdict(&text, "verdict.txt").expect("BLOCK with long evidence parses");
        assert_eq!(parsed.findings().len(), 1);
        let evidence = &parsed.findings()[0].evidence;
        assert!(evidence.ends_with("…[truncated]"), "{evidence}");
        assert_eq!(
            evidence.chars().count(),
            SKILL_FINDING_EVIDENCE_CAP + "…[truncated]".chars().count()
        );
    }

    #[test]
    fn skill_verdict_star_bullet_is_an_item() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\n* foo.spec:42 Fix the Version line.\n",
            "verdict.txt",
        )
        .expect("BLOCK with a star bullet parses");
        assert_eq!(parsed.findings().len(), 1);
        assert_eq!(parsed.findings()[0].file, "foo.spec");
        assert_eq!(parsed.findings()[0].line, 42);
    }

    #[test]
    fn skill_verdict_paren_numbering_is_an_item() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\n1) foo.spec:42 Fix the Version line.\n",
            "verdict.txt",
        )
        .expect("BLOCK with paren numbering parses");
        assert_eq!(parsed.findings().len(), 1);
        assert_eq!(parsed.findings()[0].file, "foo.spec");
        assert_eq!(parsed.findings()[0].line, 42);
    }

    #[test]
    fn skill_verdict_wrapped_item_joins() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\n1. foo.spec:42 Version does not match\nthe tarball; fix the Version line.\n",
            "verdict.txt",
        )
        .expect("BLOCK with a wrapped item parses");
        assert_eq!(parsed.findings().len(), 1);
        assert_eq!(parsed.findings()[0].file, "foo.spec");
        assert_eq!(parsed.findings()[0].line, 42);
        assert!(
            parsed.findings()[0]
                .evidence
                .contains("does not match the tarball")
        );
    }

    #[test]
    fn skill_verdict_hunk_line_stays_in_its_item() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\n1. foo.spec:42 Version is wrong; fix it.\n- Version: 1.0\n+ Version: 2.0\n",
            "verdict.txt",
        )
        .expect("BLOCK with a hunk parses");
        assert_eq!(parsed.findings().len(), 1);
        assert_eq!(parsed.findings()[0].file, "foo.spec");
        assert_eq!(parsed.findings()[0].line, 42);
        assert!(parsed.findings()[0].evidence.contains("Version: 2.0"));
    }

    #[test]
    fn skill_verdict_date_token_is_not_located() {
        let parsed = parse_skill_verdict(
            "BLOCK — tree abcdef012345\n1. On 10/12:30 the build broke; foo.spec:42 is the cause.\n",
            "verdict.txt",
        )
        .expect("BLOCK with a date token parses");
        assert_eq!(parsed.findings().len(), 1);
        assert_eq!(parsed.findings()[0].file, "foo.spec");
        assert_eq!(parsed.findings()[0].line, 42);
    }

    fn muse_go_verdict_json() -> &'static str {
        r#"{"verdict": "Go", "findings": [], "tree": "abc123", "grader": "muse-ocr-delegate:muse-run-1", "model": null, "at": "2026-12-13T08:00:00Z"}"#
    }

    fn muse_nogo_verdict_json() -> &'static str {
        r#"{"verdict": "NoGo", "findings": [{"file": "foo.spec", "line": 42, "evidence": "version downgrade", "grade": "Low"}], "tree": "abc123", "grader": "muse-ocr-delegate:muse-run-1", "model": null, "at": "2026-12-13T08:00:00Z"}"#
    }

    fn muse_nogo_sidecar() -> OcrVerdict {
        OcrVerdict::no_go(
            "abc123".to_string(),
            "muse-ocr-delegate:muse-run-1".to_string(),
            None,
            "2026-12-13T08:00:00Z".to_string(),
            vec![test_finding()],
        )
        .expect("NO-GO carries a low")
    }

    fn write_muse_run_files(
        dir: &std::path::Path,
        completion: &MuseCompletion,
        verdict_json: Option<&str>,
    ) {
        let completion_json = serde_json::to_string(completion).expect("completion serializes");
        std::fs::write(dir.join("completion.json"), completion_json).unwrap();
        if let Some(verdict) = verdict_json {
            std::fs::write(dir.join("verdict.json"), verdict).unwrap();
        }
    }

    #[test]
    fn muse_delegate_verdict_merges_from_files() {
        // The delegate's output shape, read back through the
        // real readers: a verdict.json in OcrVerdictShape form
        // merges with the completion into a fileable pair.
        let dir = muse_test_workdir();
        write_muse_run_files(&dir, &muse_completion(), Some(muse_go_verdict_json()));
        let completion = MuseCompletion::read_from(&dir).expect("completion reads");
        assert_eq!(completion, muse_completion());
        let sidecar = read_verdict_sidecar(&dir)
            .expect("sidecar reads")
            .expect("sidecar present");
        assert_eq!(sidecar.tree(), "abc123");
        assert_eq!(sidecar.grader(), "muse-ocr-delegate:muse-run-1");
        match merge_muse_verdict(&completion, Some(&sidecar)) {
            MuseVerdictMerge::ReadyToFile { verdict } => {
                assert_eq!(verdict, sidecar);
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn muse_verdict_sidecar_absent_parks() {
        let dir = muse_test_workdir();
        write_muse_run_files(&dir, &muse_completion(), None);
        let completion = MuseCompletion::read_from(&dir).expect("completion reads");
        assert_eq!(
            read_verdict_sidecar(&dir).expect("absent is not an error"),
            None
        );
        assert_eq!(
            merge_muse_verdict(&completion, None),
            MuseVerdictMerge::Parked
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn muse_verdict_sidecar_contradictory_fails_closed() {
        // A GO carrying a low is contradictory: the validated
        // constructors refuse it at the read, never later.
        let dir = muse_test_workdir();
        write_muse_run_files(
            &dir,
            &muse_completion(),
            Some(
                r#"{"verdict": "Go", "findings": [{"file": "foo.spec", "line": 42, "evidence": "x", "grade": "Low"}], "tree": "abc123", "grader": "muse-ocr-delegate:muse-run-1", "model": null, "at": "2026-12-13T08:00:00Z"}"#,
            ),
        );
        let err = read_verdict_sidecar(&dir).unwrap_err();
        assert!(
            err.contains("GO verdict carries no lows"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn muse_verdict_sidecar_symlink_refused() {
        let dir = muse_test_workdir();
        let outside = muse_test_workdir();
        std::fs::write(outside.join("verdict.json"), muse_go_verdict_json()).unwrap();
        std::os::unix::fs::symlink(outside.join("verdict.json"), dir.join("verdict.json")).unwrap();
        let err = read_verdict_sidecar(&dir).unwrap_err();
        assert!(
            err.contains("not a regular file"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn muse_completion_read_rejects_oversized() {
        let dir = muse_test_workdir();
        std::fs::write(dir.join("completion.json"), "x".repeat(1_048_577)).unwrap();
        let err = MuseCompletion::read_from(&dir).unwrap_err();
        assert!(err.contains("over the"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn muse_merge_nogo_escalates_with_verdict_attached() {
        let sidecar = muse_nogo_sidecar();
        match merge_muse_verdict(&muse_completion(), Some(&sidecar)) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert!(
                    reason.contains("OCR NO-GO on tree abc123"),
                    "unexpected reason: {reason}"
                );
                assert_eq!(verdict, Some(sidecar.clone()));
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        // The attached verdict builds the ocr-review handoff:
        // the fingerprint names the tree, the evidence carries
        // the low finding, so the re-spawned agent receives it.
        let handoff = ocr_no_go_handoff(&entry("foo"), &sidecar, "home:scarabeus_iv");
        assert_eq!(handoff.fingerprint, "ocr-review:abc123");
        assert_eq!(handoff.step, "ocr-review");
        assert!(
            handoff.evidence.contains("- Update to 2.0."),
            "evidence: {}",
            handoff.evidence
        );
    }

    #[test]
    fn muse_merge_nogo_verdict_json_merges_from_files() {
        let dir = muse_test_workdir();
        write_muse_run_files(&dir, &muse_completion(), Some(muse_nogo_verdict_json()));
        let completion = MuseCompletion::read_from(&dir).expect("completion reads");
        let sidecar = read_verdict_sidecar(&dir)
            .expect("sidecar reads")
            .expect("sidecar present");
        match merge_muse_verdict(&completion, Some(&sidecar)) {
            MuseVerdictMerge::Escalated { verdict, .. } => {
                assert_eq!(verdict, Some(sidecar));
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn muse_merge_tree_mismatch_escalates_without_verdict() {
        let sidecar = OcrVerdict::go(
            "different-tree".to_string(),
            "muse-ocr-delegate:muse-run-1".to_string(),
            None,
            "2026-12-13T08:00:00Z".to_string(),
        )
        .expect("grader names the OCR run");
        match merge_muse_verdict(&muse_completion(), Some(&sidecar)) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert!(
                    reason.contains("verdict grades tree different-tree"),
                    "unexpected reason: {reason}"
                );
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn muse_merge_worker_verdict_escalates() {
        let mut completion = muse_completion();
        completion.verdict = Some(test_verdict());
        match merge_muse_verdict(&completion, Some(&test_verdict())) {
            MuseVerdictMerge::Escalated { verdict, .. } => {
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn muse_merge_unattested_steps_escalate() {
        let mut completion = muse_completion();
        completion.steps.rpmcrab = false;
        match merge_muse_verdict(&completion, Some(&test_verdict())) {
            MuseVerdictMerge::Escalated { verdict, .. } => {
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    const MUSE_GATE_TREE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A Muse completion that passes `validate_for`: the fixture
    /// tree is a real 64-hex gate key, the branch project a valid
    /// OBS name.
    fn muse_valid_completion() -> MuseCompletion {
        let mut completion = muse_completion();
        completion.gate_stamp_tree = MUSE_GATE_TREE.to_string();
        completion
    }

    fn muse_spawn() -> SpawnRecord {
        SpawnRecord::new_muse(
            "muse-run-1",
            "/srv/handover/muse-run-1.json",
            "/srv/work/muse-run-1",
        )
    }

    #[test]
    fn validate_muse_completion_accepts_a_well_formed_pair() {
        assert!(
            validate_muse_completion(&muse_valid_completion(), &muse_spawn(), &entry("foo"))
                .is_ok()
        );
    }

    #[test]
    fn validate_muse_completion_rejects_a_wrong_run_id() {
        let completion = muse_valid_completion();
        let mut spawn = muse_spawn();
        spawn.run_id = "muse-run-2".to_string();
        let err = validate_muse_completion(&completion, &spawn, &entry("foo")).unwrap_err();
        assert!(err.contains("run id"), "{err}");
    }

    #[test]
    fn validate_muse_completion_rejects_a_wrong_package() {
        let err = validate_muse_completion(&muse_valid_completion(), &muse_spawn(), &entry("bar"))
            .unwrap_err();
        assert!(err.contains("package"), "{err}");
    }

    #[test]
    fn validate_muse_completion_rejects_an_empty_model() {
        // A reported model is rejected whatever it says — like
        // the tokens check, which rejects any `Some(_)` value:
        // an empty string is still a reported model, not an
        // absent one.
        for model in ["", "   "] {
            let mut completion = muse_valid_completion();
            completion.model = Some(model.to_string());
            let err =
                validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
            assert!(err.contains("model"), "{err}");
        }
    }

    #[test]
    fn validate_muse_completion_rejects_a_misshapen_tree() {
        for tree in [
            "abc123",
            &MUSE_GATE_TREE[..63],
            &MUSE_GATE_TREE.to_uppercase(),
            &format!("g{}", &MUSE_GATE_TREE[1..]),
        ] {
            let mut completion = muse_valid_completion();
            completion.gate_stamp_tree = tree.to_string();
            let err =
                validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
            assert!(err.contains("gate_stamp_tree"), "{tree}: {err}");
        }
    }

    #[test]
    fn validate_muse_completion_rejects_a_misshapen_branch_project() {
        for project in [
            "",
            "foo/bar",
            "home:scarabeus_iv; rm -rf /",
            "home:scarabeus_iv has space",
            "-leading-dash",
            "trailing\"quote",
        ] {
            let mut completion = muse_valid_completion();
            completion.branch_project = project.to_string();
            let err =
                validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
            assert!(err.contains("branch_project"), "{project}: {err}");
        }
    }

    #[test]
    fn validate_muse_completion_rejects_reported_tokens_and_model() {
        let mut completion = muse_valid_completion();
        completion.tokens_input = Some(1000);
        let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
        assert!(err.contains("metered tokens"), "{err}");
        let mut completion = muse_valid_completion();
        completion.model = Some("some-model".to_string());
        let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
        assert!(err.contains("model"), "{err}");
    }

    #[test]
    fn validate_muse_completion_rejects_bad_timestamps_and_tail() {
        let mut completion = muse_valid_completion();
        completion.finished_at = completion.started_at - 1;
        let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
        assert!(err.contains("finished_at"), "{err}");
        let mut completion = muse_valid_completion();
        completion.log_tail = vec!["x".to_string(); 101];
        let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
        assert!(err.contains("log_tail"), "{err}");
    }

    #[test]
    fn muse_completion_rejects_unknown_field() {
        let mut value = muse_completion_json();
        value["surprise"] = serde_json::json!(true);
        let parsed: Result<MuseCompletion, _> = serde_json::from_value(value);
        assert!(
            parsed.is_err(),
            "unknown field must fail the read: {parsed:?}"
        );
    }

    #[test]
    fn muse_merge_unbound_grader_escalates() {
        // A GO on the completion's exact tree, graded by a
        // free-form grader instead of the delegate for this run:
        // the binding fails and the run escalates without a
        // verdict — a worker forging a GO cannot file on it.
        let sidecar = OcrVerdict::go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-13T08:00:00Z".to_string(),
        )
        .expect("grader names the OCR run");
        match merge_muse_verdict(&muse_completion(), Some(&sidecar)) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert!(reason.contains("grader"), "unexpected reason: {reason}");
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn muse_merge_cross_run_grader_escalates() {
        // The grader names another run's delegate: the verdict
        // was copied across runs, so it escalates.
        let sidecar = OcrVerdict::go(
            "abc123".to_string(),
            "muse-ocr-delegate:other-run".to_string(),
            None,
            "2026-12-13T08:00:00Z".to_string(),
        )
        .expect("grader names the OCR run");
        match merge_muse_verdict(&muse_completion(), Some(&sidecar)) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert!(reason.contains("grader"), "unexpected reason: {reason}");
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn external_merge_accepts_the_configured_grader() {
        // A GO on the completion's exact tree, graded by the
        // review agent the handover file names: the merge binds
        // it and the run is ready to file. Any other grader —
        // including the Muse delegate's — escalates.
        let sidecar = OcrVerdict::go(
            "abc123".to_string(),
            "skill-changes-review:muse-run-1".to_string(),
            Some("review-model".to_string()),
            "2026-12-13T08:00:00Z".to_string(),
        )
        .expect("grader names the review agent");
        match merge_handover_verdict(
            &muse_completion(),
            Some(&sidecar),
            "skill-changes-review:muse-run-1",
            "the expected grader",
        ) {
            MuseVerdictMerge::ReadyToFile { verdict } => {
                assert_eq!(verdict.grader(), "skill-changes-review:muse-run-1");
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        }
        match merge_handover_verdict(
            &muse_completion(),
            Some(&sidecar),
            "muse-ocr-delegate:muse-run-1",
            "the expected grader",
        ) {
            MuseVerdictMerge::Escalated { reason, verdict } => {
                assert!(reason.contains("grader"), "unexpected reason: {reason}");
                assert_eq!(verdict, None);
            }
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    #[test]
    fn muse_completion_read_opt_absent_is_none() {
        let dir = muse_test_workdir();
        assert_eq!(MuseCompletion::read_from_opt(&dir).unwrap(), None);
        let err = MuseCompletion::read_from(&dir).unwrap_err();
        assert!(err.contains("No such file"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn muse_completion_read_opt_present_parses() {
        let dir = muse_test_workdir();
        write_muse_run_files(&dir, &muse_completion(), None);
        assert_eq!(
            MuseCompletion::read_from_opt(&dir).unwrap(),
            Some(muse_completion())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn muse_completion_to_completion_file_carries_the_pair() {
        let verdict = OcrVerdict::go(
            "abc123".to_string(),
            "muse-ocr-delegate:muse-run-1".to_string(),
            None,
            "2026-12-13T08:00:00Z".to_string(),
        )
        .expect("grader names the OCR run");
        let converted = muse_completion().to_completion_file(verdict.clone());
        assert_eq!(converted.run_id, "muse-run-1");
        assert_eq!(converted.package, "foo");
        assert_eq!(converted.steps, CompletedSteps::all());
        assert_eq!(converted.gate_stamp_tree, "abc123");
        assert_eq!(converted.branch_project, "home:scarabeus_iv");
        assert_eq!(converted.verdict, Some(verdict.clone()));
        assert_eq!(converted.tokens_input, None);
        assert_eq!(converted.tokens_cache_read, None);
        assert_eq!(converted.tokens_cache_write, None);
        assert_eq!(converted.tokens_out, None);
        assert_eq!(converted.model, None);
        // The converter enforces the Muse invariant: a completion
        // carrying fabricated metering still converts to nulls —
        // the wired path validates first, but the converter must
        // not depend on it.
        let mut metered = muse_completion();
        metered.tokens_input = Some(1000);
        metered.tokens_cache_read = Some(200);
        metered.tokens_cache_write = Some(300);
        metered.tokens_out = Some(400);
        metered.model = Some("some-model".to_string());
        let converted = metered.to_completion_file(verdict.clone());
        assert_eq!(converted.verdict, Some(verdict));
        assert_eq!(converted.tokens_input, None);
        assert_eq!(converted.tokens_cache_read, None);
        assert_eq!(converted.tokens_cache_write, None);
        assert_eq!(converted.tokens_out, None);
        assert_eq!(converted.model, None);
    }

    #[test]
    fn external_completion_to_completion_file_metered_keeps_the_metering() {
        // The mirror of the Muse invariant: an external
        // completion's metered tokens and model survive the
        // conversion, so the collect spend commit sees them.
        let verdict = OcrVerdict::go(
            "abc123".to_string(),
            "skill-changes-review:muse-run-1".to_string(),
            Some("review-model".to_string()),
            "2026-12-13T08:00:00Z".to_string(),
        )
        .expect("grader names the review agent");
        let mut metered = muse_completion();
        metered.tokens_input = Some(1000);
        metered.tokens_cache_read = Some(200);
        metered.tokens_cache_write = Some(300);
        metered.tokens_out = Some(400);
        metered.model = Some("opencode-model".to_string());
        let converted = metered.to_completion_file_metered(verdict.clone());
        assert_eq!(converted.verdict, Some(verdict));
        assert_eq!(converted.tokens_input, Some(1000));
        assert_eq!(converted.tokens_cache_read, Some(200));
        assert_eq!(converted.tokens_cache_write, Some(300));
        assert_eq!(converted.tokens_out, Some(400));
        assert_eq!(converted.model, Some("opencode-model".to_string()));
    }

    #[test]
    fn branch_project_shape_accepts_obs_names_and_refuses_the_rest() {
        assert!(valid_branch_project("home:scarabeus_iv"));
        assert!(valid_branch_project("openSUSE:Factory"));
        assert!(valid_branch_project("home:user:branches:foo-1.2+3"));
        assert!(!valid_branch_project(""));
        assert!(!valid_branch_project("foo/bar"));
        assert!(!valid_branch_project("home:scarabeus_iv; rm -rf /"));
        assert!(!valid_branch_project("has space"));
        assert!(!valid_branch_project("-leading-dash"));
        assert!(!valid_branch_project("trailing\"quote"));
    }

    #[test]
    fn gate_stamp_tree_shape_accepts_64_hex_only() {
        assert!(valid_gate_stamp_tree(MUSE_GATE_TREE));
        assert!(!valid_gate_stamp_tree("abc123"));
        assert!(!valid_gate_stamp_tree(&MUSE_GATE_TREE[..63]));
        assert!(!valid_gate_stamp_tree(&MUSE_GATE_TREE.to_uppercase()));
        assert!(!valid_gate_stamp_tree(&format!(
            "g{}",
            &MUSE_GATE_TREE[1..]
        )));
    }

    fn test_finding() -> OcrFinding {
        OcrFinding {
            file: "foo.spec".to_string(),
            line: 12,
            evidence: "- Update to 2.0.".to_string(),
            grade: OcrGrade::Low,
        }
    }

    #[test]
    fn ocr_verdict_go_carries_no_findings() {
        // The `go` constructor takes no findings, so a clean GO
        // carries none; nits ride on `go_with_nits` instead.
        let verdict = test_verdict();
        assert_eq!(verdict.kind(), OcrVerdictKind::Go);
        assert!(verdict.findings().is_empty());
    }

    #[test]
    fn bounded_ocr_cleans_metadata_before_display_and_persistence() {
        let mut verdict = no_go_completion().verdict.unwrap();
        verdict.grader = "\u{1b}\u{2028}".into();
        verdict.at = "noon\r\n".into();
        verdict.model = Some("model\u{2029}".into());
        verdict.tree = "bad\tkey".into();
        verdict.findings[0].file = "foo\u{0}.spec".into();
        for summary in [
            OcrSummary::bounded(&verdict, false),
            OcrSummary::blocked(&verdict),
        ] {
            let v = summary.verdict;
            assert!(v.validate().is_ok());
            assert_eq!(v.findings()[0].file, "foo.spec");
            for value in [v.grader(), v.tree(), v.at(), v.model().unwrap_or("")] {
                assert!(
                    !value
                        .chars()
                        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
                );
            }
        }
        verdict.findings[0].file = "private/sample.spec".into();
        let summary = OcrSummary::bounded(&verdict, false);
        assert_eq!(summary.verdict.findings()[0].file, "[withheld]");
        assert_eq!(summary.verdict.findings()[0].evidence, "[withheld]");
    }

    #[test]
    fn bounded_ocr_handles_an_incomplete_no_go_without_panicking() {
        // Exercise the display boundary independently of the sidecar validator.
        let mut verdict = test_verdict();
        verdict.verdict = OcrVerdictKind::NoGo;
        verdict.findings.clear();
        assert!(verdict.validate().is_err());
        let summary = OcrSummary::bounded(&verdict, true);
        assert!(summary.verdict.findings().is_empty());
        assert_eq!(summary.verdict.kind(), OcrVerdictKind::NoGo);
    }

    #[test]
    fn ocr_verdict_no_go_carries_findings() {
        let verdict = OcrVerdict::no_go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
            vec![test_finding()],
        )
        .expect("a Low builds a NO-GO");
        assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
        assert_eq!(verdict.findings().len(), 1);
        assert_eq!(verdict.findings()[0].grade, OcrGrade::Low);
        assert_eq!(verdict.findings()[0].file, "foo.spec");
    }

    #[test]
    fn ocr_verdict_serde_round_trip() {
        // The verdict crosses the executor return; the shape must
        // survive JSON.
        let verdict = OcrVerdict::no_go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![test_finding()],
        )
        .expect("a Low builds a NO-GO");
        let text = serde_json::to_string(&verdict).expect("verdict serializes");
        let back: OcrVerdict = serde_json::from_str(&text).expect("verdict deserializes");
        assert_eq!(back, verdict);
        let go = test_verdict();
        let text = serde_json::to_string(&go).expect("go verdict serializes");
        let back: OcrVerdict = serde_json::from_str(&text).expect("go verdict deserializes");
        assert_eq!(back, go);
    }

    fn test_nit() -> OcrFinding {
        OcrFinding {
            file: "foo.spec".to_string(),
            line: 20,
            evidence: "trailing whitespace".to_string(),
            grade: OcrGrade::Nit,
        }
    }

    #[test]
    fn ocr_verdict_go_with_nits_permits_nits_only() {
        let verdict = OcrVerdict::go_with_nits(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![test_nit(), test_nit()],
        )
        .expect("nits-only GO builds");
        assert_eq!(verdict.kind(), OcrVerdictKind::Go);
        assert_eq!(verdict.findings().len(), 2);
    }

    #[test]
    fn ocr_verdict_go_with_nits_rejects_a_low() {
        let err = OcrVerdict::go_with_nits(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![test_finding()],
        )
        .expect_err("a Low on GO is refused");
        assert!(err.contains("no lows"), "{err}");
    }

    #[test]
    fn ocr_verdict_empty_grader_is_rejected() {
        // A verdict that cannot name its grader cannot gate
        // a filing — the grader identity is what the independence
        // rule compares.
        assert!(
            OcrVerdict::go_with_nits(
                "abc123".to_string(),
                String::new(),
                None,
                "2026-12-09T17:30:00Z".to_string(),
                vec![OcrFinding {
                    file: "foo.spec".to_string(),
                    line: 1,
                    evidence: "nit".to_string(),
                    grade: OcrGrade::Nit,
                }],
            )
            .is_err()
        );
        let mut shape = serde_json::to_value(test_verdict()).expect("verdict serializes");
        shape["grader"] = serde_json::json!("   ");
        assert!(serde_json::from_value::<OcrVerdict>(shape).is_err());
    }

    #[test]
    fn ocr_verdict_no_go_empty_is_rejected() {
        let err = OcrVerdict::no_go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            Vec::new(),
        )
        .expect_err("an empty NO-GO is refused");
        assert!(err.contains("at least one low"), "{err}");
    }

    #[test]
    fn ocr_verdict_no_go_nits_only_is_rejected() {
        let err = OcrVerdict::no_go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![test_nit()],
        )
        .expect_err("a nits-only NO-GO is refused");
        assert!(err.contains("at least one low"), "{err}");
    }

    #[test]
    fn ocr_verdict_no_go_with_low_and_nit_builds() {
        let verdict = OcrVerdict::no_go(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![test_finding(), test_nit()],
        )
        .expect("a Low with a riding nit builds");
        assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
        assert_eq!(verdict.findings().len(), 2);
    }

    #[test]
    fn ocr_verdict_contradictions_fail_deserialization() {
        // A contradictory verdict fails to load instead of failing
        // later: the queue file is hand-editable, so deserialization
        // is a real input surface.
        let go_with_low = serde_json::json!({
            "verdict": "Go",
            "findings": [test_finding()],
            "tree": "abc123",
            "grader": "ocr-run-1",
            "model": null,
            "at": "2026-12-09T17:30:00Z",
        });
        let err = serde_json::from_value::<OcrVerdict>(go_with_low)
            .expect_err("GO with a Low fails to load");
        assert!(err.to_string().contains("no lows"), "{err}");
        let empty_no_go = serde_json::json!({
            "verdict": "NoGo",
            "findings": [],
            "tree": "abc123",
            "grader": "ocr-run-1",
            "model": null,
            "at": "2026-12-09T17:30:00Z",
        });
        let err = serde_json::from_value::<OcrVerdict>(empty_no_go)
            .expect_err("empty NO-GO fails to load");
        assert!(err.to_string().contains("at least one low"), "{err}");
        let nits_no_go = serde_json::json!({
            "verdict": "NoGo",
            "findings": [test_nit()],
            "tree": "abc123",
            "grader": "ocr-run-1",
            "model": null,
            "at": "2026-12-09T17:30:00Z",
        });
        let err = serde_json::from_value::<OcrVerdict>(nits_no_go)
            .expect_err("nits-only NO-GO fails to load");
        assert!(err.to_string().contains("at least one low"), "{err}");
        // A GO with nits round-trips: it is a valid verdict.
        let go_nits = OcrVerdict::go_with_nits(
            "abc123".to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![test_nit()],
        )
        .expect("nits-only GO builds");
        let text = serde_json::to_string(&go_nits).expect("GO with nits serializes");
        let back: OcrVerdict = serde_json::from_str(&text).expect("GO with nits deserializes");
        assert_eq!(back, go_nits);
    }

    #[test]
    fn executor_return_carries_verdict_with_completed_steps() {
        // The executor reports the OCR verdict with
        // its CompletedSteps through the executor return. A fake
        // executor returning a GO verdict surfaces it intact.
        struct VerdictExecutor {
            verdict: OcrVerdict,
        }
        impl UpdateExecutor for VerdictExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&HandoffDecision>,
            ) -> Result<Execution, String> {
                Ok(Execution::Completed(
                    CompletedSteps::all(),
                    self.verdict.clone(),
                    CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let gateway = gateway_for_foo("1.9", false);
        let plan = factory_plan_with_instance("");
        let executor = VerdictExecutor {
            verdict: test_verdict(),
        };
        match executor.execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None) {
            Ok(Execution::Completed(steps, verdict, _)) => {
                assert_eq!(steps, CompletedSteps::all());
                assert_eq!(verdict, test_verdict());
            }
            other => panic!("expected Completed with a verdict, got {other:?}"),
        }
    }

    fn cycle_pkg(name: &str, deps: &[&str]) -> geectl::obs::PackageDeps {
        geectl::obs::PackageDeps {
            name: name.to_string(),
            source: None,
            dependencies: deps.iter().map(|dep| dep.to_string()).collect(),
            subpackages: Vec::new(),
        }
    }

    /// The build-cycle verdict through the shared evidence
    /// read, in the shape the leg tests pin.
    fn build_cycle_gate_outcome(
        gateway: &dyn ObsGateway,
        plan: &UpdatePlan,
        maintenance_target: Option<&MaintenanceTarget>,
        branch_package: &str,
        allowlist: &[Vec<String>],
    ) -> Result<CheckOutcome, GeectlError> {
        match candidate_graph_evidence(gateway, plan, maintenance_target, branch_package)? {
            CandidateGraphEvidenceOutcome::Read(evidence) => Ok(build_cycle_gate_verdict(
                &evidence,
                &plan.package,
                allowlist,
            )),
            CandidateGraphEvidenceOutcome::Unknown(unknown) => Ok(unknown),
        }
    }

    #[test]
    fn build_cycle_gate_fails_a_closing_submission() {
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                None,
            ),
            Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Factory".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![cycle_pkg("foo", &["bar"])]),
        );
        let outcome =
            build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
                .unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    }

    #[test]
    fn build_cycle_gate_passes_an_allowlisted_intentional_cycle() {
        // The operator config names the whole foo-bar cycle:
        // closing it passes. Naming foo alone never masks bar.
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                None,
            ),
            Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Factory".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![cycle_pkg("foo", &["bar"])]),
        );
        let whole = vec![vec!["bar".to_string(), "foo".to_string()]];
        let outcome = build_cycle_gate_outcome(
            &gateway,
            &factory_plan_with_instance(""),
            None,
            "foo",
            &whole,
        )
        .unwrap();
        assert_eq!(outcome, CheckOutcome::Pass);
        let partial = vec![vec!["foo".to_string()]];
        let outcome = build_cycle_gate_outcome(
            &gateway,
            &factory_plan_with_instance(""),
            None,
            "foo",
            &partial,
        )
        .unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    }

    #[test]
    fn build_cycle_gate_falls_back_past_a_repository_without_the_entry() {
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Factory".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(Vec::new()),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Tumbleweed".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![cycle_pkg("foo", &[])]),
        );
        let outcome =
            build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
                .unwrap();
        assert_eq!(outcome, CheckOutcome::Pass);
    }

    #[test]
    fn build_cycle_gate_propagates_auth_failure_and_defaults_pass() {
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                None,
            ),
            Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected")),
        );
        assert!(
            build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
                .is_err()
        );
        // Unpinned fake evidence passes: an acyclic default graph
        // and a dependency-free candidate entry.
        let gateway = FakeObsGateway::new();
        let outcome =
            build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
                .unwrap();
        assert_eq!(outcome, CheckOutcome::Pass);
    }

    #[test]
    fn build_cycle_gate_fails_a_renamed_candidate_self_dependency() {
        // The candidate entry is the renamed devel package; its
        // self-dep token is that name, judged via the alias.
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Factory".to_string(),
                "x86_64".to_string(),
                Some("python-foo".to_string()),
            ),
            Ok(vec![cycle_pkg("python-foo", &["python-foo"])]),
        );
        let outcome = build_cycle_gate_outcome(
            &gateway,
            &factory_plan_with_instance(""),
            None,
            "python-foo",
            &[],
        )
        .unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    }

    #[test]
    fn build_cycle_gate_judges_the_maintenance_base_graph() {
        // OBS maintenance: the Update graph alone is acyclic for
        // foo; the base Leap graph carries bar -> foo, so the
        // candidate dep on bar closes a cycle there.
        let mut plan = factory_plan_with_instance("");
        plan.target = Target::Leap {
            version: "15.6".to_string(),
        };
        let target = MaintenanceTarget::Gitea {
            owner: "pool".to_string(),
            repo: "foo".to_string(),
            options: PrCreateOptions::new("me:foo-leap", "slfo-1.2", "foo").unwrap(),
        };
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Leap:15.6".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                None,
            ),
            Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Leap_15.6_Update".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![cycle_pkg("foo", &["bar"])]),
        );
        let outcome = build_cycle_gate_outcome(&gateway, &plan, Some(&target), "foo", &[]).unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    }

    #[test]
    fn build_cycle_gate_partial_target_graphs_still_judge_the_readable_one() {
        // OBS maintenance judges the Update graph and the base
        // Leap graph: one graph unread is partial evidence,
        // never the end of the read. The readable graph's
        // cycle fails the leg whichever graph failed, a
        // readable acyclic graph beside an unread one reads
        // Unknown naming the unread graph (never Pass), and
        // an auth failure on the second graph propagates
        // past the first graph's non-auth failure.
        let mut plan = factory_plan_with_instance("");
        plan.target = Target::Leap {
            version: "15.6".to_string(),
        };
        let target = MaintenanceTarget::Gitea {
            owner: "pool".to_string(),
            repo: "foo".to_string(),
            options: PrCreateOptions::new("me:foo-leap", "slfo-1.2", "foo").unwrap(),
        };
        let gateway_with = |unread: &str, readable: &str, candidate_deps: &[&str]| {
            let mut gateway = FakeObsGateway::new();
            gateway.build_dependencies_by_key.insert(
                (
                    unread.to_string(),
                    "standard".to_string(),
                    "x86_64".to_string(),
                    None,
                ),
                Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "graph unavailable".to_string(),
                )),
            );
            gateway.build_dependencies_by_key.insert(
                (
                    readable.to_string(),
                    "standard".to_string(),
                    "x86_64".to_string(),
                    None,
                ),
                Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
            );
            gateway.build_dependencies_by_key.insert(
                (
                    "home:scarabeus_iv".to_string(),
                    "openSUSE_Leap_15.6_Update".to_string(),
                    "x86_64".to_string(),
                    Some("foo".to_string()),
                ),
                Ok(vec![cycle_pkg("foo", candidate_deps)]),
            );
            gateway
        };
        for (unread, readable) in [
            ("openSUSE:Leap:15.6:Update", "openSUSE:Leap:15.6"),
            ("openSUSE:Leap:15.6", "openSUSE:Leap:15.6:Update"),
        ] {
            let gateway = gateway_with(unread, readable, &["bar"]);
            let outcome =
                build_cycle_gate_outcome(&gateway, &plan, Some(&target), "foo", &[]).unwrap();
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{unread} unread, {readable} readable: {outcome:?}"
            );
            let gateway = gateway_with(unread, readable, &[]);
            let outcome =
                build_cycle_gate_outcome(&gateway, &plan, Some(&target), "foo", &[]).unwrap();
            let CheckOutcome::Unknown { reason } = &outcome else {
                panic!("{unread} unread, acyclic readable: {outcome:?}");
            };
            assert!(reason.contains(unread), "{reason}");
            assert!(reason.contains("graph unavailable"), "{reason}");
        }
        // Auth on the second graph propagates past the first
        // graph's non-auth failure.
        let mut gateway = gateway_with("openSUSE:Leap:15.6:Update", "openSUSE:Leap:15.6", &["bar"]);
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Leap:15.6".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                None,
            ),
            Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected")),
        );
        let err = build_cycle_gate_outcome(&gateway, &plan, Some(&target), "foo", &[]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
    }

    #[test]
    fn build_cycle_gate_propagates_candidate_auth_failure() {
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Factory".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected")),
        );
        assert!(
            build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
                .is_err()
        );
    }

    #[test]
    fn build_cycle_gate_reads_the_dotted_obs_maintenance_entry() {
        // OBS maintenance arm: the candidate entry is the dotted
        // source package, judged as an alias of the submitted
        // package — its self-dependency fails.
        let mut plan = factory_plan_with_instance("");
        plan.target = Target::Leap {
            version: "15.6".to_string(),
        };
        let payload = geectl::obs::MaintenanceIncidentPayload::new(
            "home:scarabeus_iv",
            &["foo.openSUSE_Leap_15.6_Update"],
            "openSUSE:Maintenance",
            "foo update",
        )
        .unwrap();
        let target = MaintenanceTarget::Obs(payload);
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Leap_15.6_Update".to_string(),
                "x86_64".to_string(),
                Some("foo.openSUSE_Leap_15.6_Update".to_string()),
            ),
            Ok(vec![cycle_pkg(
                "foo.openSUSE_Leap_15.6_Update",
                &["foo.openSUSE_Leap_15.6_Update"],
            )]),
        );
        let outcome = build_cycle_gate_outcome(
            &gateway,
            &plan,
            Some(&target),
            "foo.openSUSE_Leap_15.6_Update",
            &[],
        )
        .unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    }

    #[test]
    fn build_cycle_gate_reads_the_plan_package_on_the_gitea_arm() {
        // Gitea arm: the candidate entry is keyed by the plan
        // package, not the (renamed) devel branch package.
        let mut plan = factory_plan_with_instance("");
        plan.target = Target::Leap {
            version: "16.0".to_string(),
        };
        let target = MaintenanceTarget::Gitea {
            owner: "pool".to_string(),
            repo: "foo".to_string(),
            options: PrCreateOptions::new("me:foo-leap", "slfo-1.2", "foo").unwrap(),
        };
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Leap_16.0".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![cycle_pkg("foo", &["foo"])]),
        );
        let outcome =
            build_cycle_gate_outcome(&gateway, &plan, Some(&target), "python-foo", &[]).unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    }

    fn rdeps_pkg(name: &str, subpackages: &[&str]) -> geectl::obs::PackageDeps {
        geectl::obs::PackageDeps {
            name: name.to_string(),
            source: None,
            dependencies: Vec::new(),
            subpackages: subpackages.iter().map(|sub| sub.to_string()).collect(),
        }
    }

    fn rdeps_gateway(
        target_subpackages: &[&str],
        candidate_subpackages: &[&str],
    ) -> FakeObsGateway {
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                None,
            ),
            Ok(vec![rdeps_pkg("foo", target_subpackages)]),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Factory".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![rdeps_pkg("foo", candidate_subpackages)]),
        );
        gateway
    }

    #[test]
    fn rdeps_gate_fails_a_dropped_name_with_dependents() {
        let mut gateway = rdeps_gateway(&["foo", "libfoo1"], &["foo"]);
        gateway.rdeps_by_key.insert(
            (
                vec!["openSUSE:Factory".to_string()],
                "foo".to_string(),
                vec![vec!["libfoo1".to_string()]],
            ),
            Ok(CheckOutcome::Fail {
                reason:
                    "rdeps: bar (standard/x86_64) still build-require libfoo1 in openSUSE:Factory"
                        .to_string(),
            }),
        );
        let CandidateGraphEvidenceOutcome::Read(evidence) =
            candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo")
                .unwrap()
        else {
            panic!("expected read evidence");
        };
        let outcome = rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap();
        match outcome {
            CheckOutcome::Fail { reason } => assert!(reason.contains("bar"), "{reason}"),
            other => panic!("expected Fail, got {other:?}"),
        }
        assert_eq!(
            gateway.rdeps_calls.borrow().as_slice(),
            [(
                vec!["openSUSE:Factory".to_string()],
                "foo".to_string(),
                vec![vec!["libfoo1".to_string()]]
            )]
        );
    }

    #[test]
    fn rdeps_gate_no_drop_passes_with_no_query() {
        let gateway = rdeps_gateway(&["foo", "libfoo1"], &["foo", "libfoo1", "libfoo2"]);
        let CandidateGraphEvidenceOutcome::Read(evidence) =
            candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo")
                .unwrap()
        else {
            panic!("expected read evidence");
        };
        assert_eq!(
            rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap(),
            CheckOutcome::Pass
        );
        assert!(gateway.rdeps_calls.borrow().is_empty());
    }

    #[test]
    fn rdeps_gate_unread_candidate_is_unknown_never_pass() {
        // The candidate entry lists no subpackages: its provided
        // names are unread, so the leg is Unknown and no
        // whatdependson query runs over an unproven drop set.
        let gateway = rdeps_gateway(&["foo", "libfoo1"], &[]);
        let CandidateGraphEvidenceOutcome::Read(evidence) =
            candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo")
                .unwrap()
        else {
            panic!("expected read evidence");
        };
        assert!(matches!(
            rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap(),
            CheckOutcome::Unknown { .. }
        ));
        assert!(gateway.rdeps_calls.borrow().is_empty());
        // No candidate entry in any repository: the shared
        // evidence read itself is Unknown for both legs.
        let mut gateway = FakeObsGateway::new();
        for repository in ["openSUSE_Factory", "openSUSE_Tumbleweed", "standard"] {
            gateway.build_dependencies_by_key.insert(
                (
                    "home:scarabeus_iv".to_string(),
                    repository.to_string(),
                    "x86_64".to_string(),
                    Some("foo".to_string()),
                ),
                Ok(Vec::new()),
            );
        }
        let unknown =
            match candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo")
                .unwrap()
            {
                CandidateGraphEvidenceOutcome::Unknown(unknown) => unknown,
                CandidateGraphEvidenceOutcome::Read(_) => panic!("expected Unknown evidence"),
            };
        assert!(
            matches!(unknown, CheckOutcome::Unknown { .. }),
            "{unknown:?}"
        );
    }

    #[test]
    fn rdeps_gate_empty_target_graph_is_unknown_never_pass() {
        // A successful target read naming no packages is
        // missing evidence, not a package new to the target:
        // both legs sharing the evidence read Unknown and no
        // whatdependson query runs over an unproven drop set.
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                None,
            ),
            Ok(Vec::new()),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Factory".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![rdeps_pkg("foo", &["foo"])]),
        );
        let CandidateGraphEvidenceOutcome::Read(evidence) =
            candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo")
                .unwrap()
        else {
            panic!("expected read evidence");
        };
        assert!(matches!(
            rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap(),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            build_cycle_gate_verdict(&evidence, "foo", &[]),
            CheckOutcome::Unknown { .. }
        ));
        assert!(gateway.rdeps_calls.borrow().is_empty());
    }

    #[test]
    fn rdeps_gate_ambiguous_provider_is_unknown_never_fail() {
        // libfoo1 is provided by foo and by bar in the target
        // graph: the candidate omitting it is not a proven
        // drop, so the leg reads Unknown and no whatdependson
        // query runs over the unproven attribution.
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                None,
            ),
            Ok(vec![
                rdeps_pkg("foo", &["foo", "libfoo1"]),
                rdeps_pkg("bar", &["bar", "libfoo1"]),
            ]),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Factory".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![rdeps_pkg("foo", &["foo"])]),
        );
        let CandidateGraphEvidenceOutcome::Read(evidence) =
            candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo")
                .unwrap()
        else {
            panic!("expected read evidence");
        };
        match rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap() {
            CheckOutcome::Unknown { reason } => {
                assert!(reason.contains("libfoo1"), "{reason}");
                assert!(reason.contains("bar"), "{reason}");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
        assert!(gateway.rdeps_calls.borrow().is_empty());
    }

    #[test]
    fn rdeps_gate_propagates_auth_failure() {
        let mut gateway = rdeps_gateway(&["foo", "libfoo1"], &["foo"]);
        gateway.rdeps_by_key.insert(
            (
                vec!["openSUSE:Factory".to_string()],
                "foo".to_string(),
                vec![vec!["libfoo1".to_string()]],
            ),
            Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected")),
        );
        let CandidateGraphEvidenceOutcome::Read(evidence) =
            candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo")
                .unwrap()
        else {
            panic!("expected read evidence");
        };
        assert!(rdeps_gate_outcome(&gateway, "foo", &evidence).is_err());
    }

    #[test]
    fn duplicated_binaries_leg_judges_candidate_against_published_rows() {
        use crate::duplicated_binaries::{CandidateBinaries, CandidateBinary, PublishedBinaryRow};
        use crate::test_support::FakeObsGateway;
        let plan = factory_plan_with_instance("");
        let mut gateway = FakeObsGateway::new();
        gateway.candidate_binaries = Ok(CandidateBinaries {
            binaries: vec![CandidateBinary {
                name: "libfoo1".to_string(),
                arch: "x86_64".to_string(),
            }],
            complete: true,
        });
        // Own previous build: Pass.
        gateway.published_binary_rows = Ok((
            vec![PublishedBinaryRow {
                name: "libfoo1".to_string(),
                arch: "x86_64".to_string(),
                source: Some("foo".to_string()),
            }],
            true,
        ));
        let outcome =
            Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None)
                .unwrap();
        assert_eq!(outcome, CheckOutcome::Pass);
        assert_eq!(
            gateway.published_binary_calls.borrow().as_slice(),
            [(
                "openSUSE:Factory".to_string(),
                "standard".to_string(),
                "libfoo1".to_string()
            )]
        );
        // Another source produces the same binary: Fail, named.
        gateway.published_binary_rows = Ok((
            vec![PublishedBinaryRow {
                name: "libfoo1".to_string(),
                arch: "x86_64".to_string(),
                source: Some("bar".to_string()),
            }],
            true,
        ));
        let outcome =
            Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None)
                .unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        // A failed published search is a partial listing: Unknown
        // naming the target project, the binary, and the error.
        gateway.published_binary_rows = Err(GeectlError::new(
            ErrorKind::ServerError,
            "search unavailable".to_string(),
        ));
        let outcome =
            Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None)
                .unwrap();
        let CheckOutcome::Unknown { reason } = &outcome else {
            panic!("{outcome:?}");
        };
        assert!(reason.contains("openSUSE:Factory"), "{reason}");
        assert!(reason.contains("libfoo1"), "{reason}");
        assert!(reason.contains("search unavailable"), "{reason}");
        // A failed candidate read is Unknown naming the candidate
        // project, build package, and error.
        let mut gateway = FakeObsGateway::new();
        gateway.candidate_binaries = Err(GeectlError::new(
            ErrorKind::ServerError,
            "results unavailable".to_string(),
        ));
        let outcome =
            Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None)
                .unwrap();
        let CheckOutcome::Unknown { reason } = &outcome else {
            panic!("{outcome:?}");
        };
        assert!(reason.contains("home:scarabeus_iv"), "{reason}");
        assert!(reason.contains("foo"), "{reason}");
        assert!(reason.contains("results unavailable"), "{reason}");
        // The production-shaped default — a published listing
        // whose completeness cannot be proven — reads Unknown
        // through the leg, never Pass; only an explicit complete
        // fixture passes.
        let gateway = FakeObsGateway::new();
        let outcome =
            Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None)
                .unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "default incomplete listing must not pass: {outcome:?}"
        );
        let mut gateway = FakeObsGateway::new();
        gateway.complete_gate_listings();
        gateway.candidate_binaries = Ok(CandidateBinaries {
            binaries: vec![CandidateBinary {
                name: "libfoo1".to_string(),
                arch: "x86_64".to_string(),
            }],
            complete: true,
        });
        let outcome =
            Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None)
                .unwrap();
        assert_eq!(outcome, CheckOutcome::Pass);
        // An unproven-complete listing is partial: own row only
        // still reads Unknown, never Pass.
        gateway.published_binary_rows = Ok((
            vec![PublishedBinaryRow {
                name: "libfoo1".to_string(),
                arch: "x86_64".to_string(),
                source: Some("foo".to_string()),
            }],
            false,
        ));
        let outcome =
            Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None)
                .unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        // A renamed devel name in the target repository is a
        // foreign source, not own: the duplicate is proven.
        let mut renamed = factory_plan_with_instance("");
        renamed.devel_package = Some("foo-renamed".to_string());
        gateway.published_binary_rows = Ok((
            vec![PublishedBinaryRow {
                name: "libfoo1".to_string(),
                arch: "x86_64".to_string(),
                source: Some("foo-renamed".to_string()),
            }],
            true,
        ));
        let outcome =
            Worker::duplicated_binaries_leg(&gateway, &renamed, "home:scarabeus_iv", "foo", None)
                .unwrap();
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        // Auth failure on the published search propagates.
        gateway.published_binary_rows = Err(GeectlError::new(
            ErrorKind::AuthFailed,
            "auth rejected".to_string(),
        ));
        let err =
            Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None)
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        // Maintenance wiring: a Leap 15.6 incident judges the
        // Update project in its specified repository; a Factory
        // submission judges Factory in the devel subset.
        let mut leap = factory_plan_with_instance("");
        leap.target = Target::Leap {
            version: "15.6".to_string(),
        };
        assert_eq!(
            Worker::duplicated_binaries_target(&leap, true),
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                ValidationContext::Maintenance,
                Some("openSUSE_Leap_15.6_Update".to_string())
            )
        );
        assert_eq!(
            Worker::duplicated_binaries_target(&plan, false),
            (
                "openSUSE:Factory".to_string(),
                ValidationContext::Devel,
                None
            )
        );
        // Candidate enumeration receives the judged discipline
        // and the candidate project/package unswapped.
        assert!(gateway.candidate_binaries_calls.borrow().iter().all(
            |(project, package, context, specified)| {
                project == "home:scarabeus_iv"
                    && package == "foo"
                    && *context == ValidationContext::Devel
                    && specified.is_none()
            }
        ));
        // The leg itself with a maintenance target judges the
        // Update project in the specified repository. The
        // complete listing is explicit: the default fake mirrors
        // the production adapter's unproven completeness.
        let mut gateway = FakeObsGateway::new();
        gateway.complete_gate_listings();
        gateway.candidate_binaries = Ok(CandidateBinaries {
            binaries: vec![CandidateBinary {
                name: "libfoo1".to_string(),
                arch: "x86_64".to_string(),
            }],
            complete: true,
        });
        let target = MaintenanceTarget::Gitea {
            owner: "pool".to_string(),
            repo: "foo".to_string(),
            options: geectl::gitea::PrCreateOptions::new("head", "base", "title").unwrap(),
        };
        let outcome = Worker::duplicated_binaries_leg(
            &gateway,
            &leap,
            "home:scarabeus_iv",
            "foo",
            Some(&target),
        )
        .unwrap();
        assert_eq!(outcome, CheckOutcome::Pass);
        assert_eq!(
            *gateway.candidate_binaries_calls.borrow(),
            vec![(
                "home:scarabeus_iv".to_string(),
                "foo".to_string(),
                ValidationContext::Maintenance,
                Some("openSUSE_Leap_15.6_Update".to_string())
            )]
        );
        assert_eq!(
            *gateway.published_binary_calls.borrow(),
            vec![(
                "openSUSE:Leap:15.6:Update".to_string(),
                "standard".to_string(),
                "libfoo1".to_string()
            )]
        );
    }

    #[test]
    fn duplicated_binaries_search_continues_past_a_failed_name() {
        use crate::duplicated_binaries::{CandidateBinary, PublishedBinaryRow};
        let candidate = CandidateBinaries {
            binaries: ["aaa", "zzz"]
                .iter()
                .map(|name| CandidateBinary {
                    name: name.to_string(),
                    arch: "x86_64".to_string(),
                })
                .collect(),
            complete: true,
        };
        let row = |name: &str, source: &str| PublishedBinaryRow {
            name: name.to_string(),
            arch: "x86_64".to_string(),
            source: Some(source.to_string()),
        };
        // A failed search never drops the other name's
        // evidence: the proven duplicate fails the leg
        // whichever name sorts first, and both searches run.
        for (failed, colliding) in [("aaa", "zzz"), ("zzz", "aaa")] {
            let calls = std::cell::RefCell::new(Vec::new());
            let outcome = duplicated_binaries_search_outcome(
                &["foo".to_string()],
                &candidate,
                "openSUSE:Factory",
                |name| {
                    calls.borrow_mut().push(name.to_string());
                    if name == failed {
                        Err(GeectlError::new(
                            ErrorKind::ServerError,
                            "search unavailable".to_string(),
                        ))
                    } else {
                        Ok((vec![row(colliding, "bar")], true))
                    }
                },
            )
            .unwrap();
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{failed} failed, {colliding} collides: {outcome:?}"
            );
            assert_eq!(*calls.borrow(), ["aaa", "zzz"]);
        }
        // No duplicate beside the failure: Unknown carrying
        // the failed search, both searches still run.
        let calls = std::cell::RefCell::new(Vec::new());
        let outcome = duplicated_binaries_search_outcome(
            &["foo".to_string()],
            &candidate,
            "openSUSE:Factory",
            |name| {
                calls.borrow_mut().push(name.to_string());
                if name == "aaa" {
                    Err(GeectlError::new(
                        ErrorKind::ServerError,
                        "search unavailable".to_string(),
                    ))
                } else {
                    Ok((vec![row("zzz", "foo")], true))
                }
            },
        )
        .unwrap();
        let CheckOutcome::Unknown { reason } = &outcome else {
            panic!("{outcome:?}");
        };
        assert!(reason.contains("aaa"), "{reason}");
        assert!(reason.contains("search unavailable"), "{reason}");
        assert_eq!(*calls.borrow(), ["aaa", "zzz"]);
        // An auth failure on a later search propagates past
        // an earlier non-auth failure.
        let calls = std::cell::RefCell::new(Vec::new());
        let err = duplicated_binaries_search_outcome(
            &["foo".to_string()],
            &candidate,
            "openSUSE:Factory",
            |name| {
                calls.borrow_mut().push(name.to_string());
                if name == "aaa" {
                    Err(GeectlError::new(
                        ErrorKind::ServerError,
                        "search unavailable".to_string(),
                    ))
                } else {
                    Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected"))
                }
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(*calls.borrow(), ["aaa", "zzz"]);
        // Every search failed: Unknown naming every failure.
        let outcome = duplicated_binaries_search_outcome(
            &["foo".to_string()],
            &candidate,
            "openSUSE:Factory",
            |_name| {
                Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "search unavailable".to_string(),
                ))
            },
        )
        .unwrap();
        let CheckOutcome::Unknown { reason } = &outcome else {
            panic!("{outcome:?}");
        };
        assert!(reason.contains("aaa"), "{reason}");
        assert!(reason.contains("zzz"), "{reason}");
    }

    #[test]
    fn dry_run_executor_reports_each_step_in_order() {
        // The shipped executor reports per step through the
        // reporter: branch (with the branch project), bump, build,
        // validate — the step vocabulary the handoff uses, in
        // pipeline order. The gate-stamp tree and pending filing
        // stay empty here: the gate runs after execution, the
        // submitter owns the filing.
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("1.9", false);
        let plan = factory_plan_with_instance("");
        let mut reported: Vec<(String, HandoffProgress)> = Vec::new();
        match DryRunExecutor.execute(
            &plan,
            &gateway,
            &dry,
            &mut |step, progress| {
                reported.push((step.to_string(), progress));
                Ok(())
            },
            None,
            None,
        ) {
            Ok(Execution::Planned) => {}
            other => panic!("expected Planned, got {other:?}"),
        }
        let steps: Vec<&str> = reported.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(steps, ["branch", "bump", "build", "validate"]);
        assert_eq!(
            reported[0].1.branch_project.as_deref(),
            Some("home:scarabeus_iv")
        );
        assert!(
            reported
                .iter()
                .skip(1)
                .all(|(_, p)| p == &HandoffProgress::default())
        );
    }

    #[test]
    fn dry_run_executor_report_failure_fails_execution() {
        // A failed report fails the execution: a worker that
        // cannot report progress must not keep mutating.
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("1.9", false);
        let err = DryRunExecutor
            .execute(
                &factory_plan_with_instance(""),
                &gateway,
                &dry,
                &mut |_, _| Err("lock gone".to_string()),
                None,
                None,
            )
            .unwrap_err();
        assert!(err.contains("lock gone"), "{err}");
    }

    #[test]
    fn run_threads_the_entry_handoff_to_the_executor() {
        // A re-dispatched entry carries its parked handoff
        // record (and the decision answering it) into the
        // executor, so the re-spawned agent resumes from the
        // unknown instead of starting cold. The NO-GO case:
        // the record's unknown is the OCR verdict, fingerprint
        // `ocr-review:<tree>`.
        struct CapturingExecutor {
            seen: std::rc::Rc<
                std::cell::RefCell<(Option<HandoffRecord>, Option<crate::queue::HandoffDecision>)>,
            >,
        }
        impl UpdateExecutor for CapturingExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                handoff: Option<&HandoffRecord>,
                handoff_decision: Option<&crate::queue::HandoffDecision>,
            ) -> Result<Execution, String> {
                *self.seen.borrow_mut() = (handoff.cloned(), handoff_decision.cloned());
                Ok(Execution::Planned)
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let seen = std::rc::Rc::new(std::cell::RefCell::new((None, None)));
        let executor = CapturingExecutor { seen: seen.clone() };
        let dry = DryRun::new(false);
        let gateway = gateway_for_foo("1.9", false);
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut e = entry("foo");
        let record = HandoffRecord::new(
            HandoffKind::Llm,
            OCR_REVIEW_STEP,
            HandoffProgress::default(),
            vec![],
            "tree-abc",
            "OCR NO-GO: low finding on the final diff",
            1,
            "dispatcher",
            Some(3000),
        );
        assert_eq!(record.fingerprint, "ocr-review:tree-abc");
        let decision =
            crate::queue::HandoffDecision::new(&record.fingerprint, "retry", "human", None, None);
        e.handoff = Some(record.clone());
        e.handoff_decision = Some(decision.clone());
        let _outcome = worker.run(&e, &mut test_queue());
        assert_eq!(seen.borrow().0, Some(record));
        assert_eq!(seen.borrow().1, Some(decision));
    }

    #[test]
    fn crash_reclaim_then_redispatch_delivers_the_parked_handoff() {
        // The crash path end to end — the handoff an earlier
        // stop parked survives the reclaim reset AND reaches the
        // executor on re-dispatch, so the re-spawned agent
        // resumes from the unknown. The queue-side test only
        // pins the reset half (it passes without the delivery);
        // this test pins the thread-through, and fails if either
        // half drops the record.
        struct CapturingExecutor {
            seen: std::rc::Rc<
                std::cell::RefCell<(Option<HandoffRecord>, Option<crate::queue::HandoffDecision>)>,
            >,
        }
        impl UpdateExecutor for CapturingExecutor {
            fn execute(
                &self,
                _plan: &UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
                handoff: Option<&HandoffRecord>,
                handoff_decision: Option<&crate::queue::HandoffDecision>,
            ) -> Result<Execution, String> {
                *self.seen.borrow_mut() = (handoff.cloned(), handoff_decision.cloned());
                Ok(Execution::Planned)
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = DryRun::new(false);
        let mut q = test_queue();
        q.add(entry("foo"), DedupChecks::none(), &dry).unwrap();
        let record = HandoffRecord::new(
            HandoffKind::Llm,
            "build",
            HandoffProgress::default(),
            vec!["ran the OBS build".to_string()],
            "is this build failure mechanical?",
            "build log line 42",
            1,
            "dispatcher",
            Some(3000),
        );
        q.record_stuck_handoff("foo", record.clone(), &dry).unwrap();
        // Simulate a crash mid-dispatch: the entry was marked
        // in_progress and the run never saved its outcome.
        q.set_status("foo", "in_progress", &dry).unwrap();
        assert_eq!(q.reset_stale_in_progress(&dry).unwrap(), 1);
        let reclaimed = q.find("foo").unwrap().clone();
        assert_eq!(reclaimed.status, "pending");
        assert_eq!(reclaimed.handoff, Some(record.clone()));
        // Re-dispatch the reclaimed entry: the executor must
        // receive the parked record, with no decision parked.
        let seen = std::rc::Rc::new(std::cell::RefCell::new((None, None)));
        let executor = CapturingExecutor { seen: seen.clone() };
        let gateway = gateway_for_foo("1.9", false);
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let _outcome = worker.run(&reclaimed, &mut q);
        assert_eq!(seen.borrow().0, Some(record));
        assert_eq!(seen.borrow().1, None);
    }

    #[test]
    fn run_dry_run_reports_progress_per_step() {
        // The worker wires the executor's reports to the entry's
        // lock: dry on the live test store logs the would-do,
        // one per step boundary reached. (Dry on the shadow
        // heartbeats the preview lock.)
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&entry("foo"), &mut test_queue()) {
            WorkerOutcome::Planned { .. } => {}
            other => panic!("expected Planned, got {other:?}"),
        }
        let heartbeats = dry
            .plan()
            .iter()
            .filter(|l| l.contains("would: heartbeat foo"))
            .count();
        assert_eq!(heartbeats, 4);
    }

    #[test]
    fn run_maintenance_dry_run_reports_progress_per_step() {
        // The Leap arm reports the same four steps through the
        // same wiring: branch (with the maintenance branch
        // project), bump, build, validate.
        let dry = DryRun::new(true);
        let gateway = gateway_for_leap_16_foo();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
            WorkerOutcome::Planned { .. } => {}
            other => panic!("expected Planned, got {other:?}"),
        }
        let heartbeats = dry
            .plan()
            .iter()
            .filter(|l| l.contains("would: heartbeat foo"))
            .count();
        assert_eq!(heartbeats, 4);
    }

    fn test_filing(changes_entry: &str) -> PendingFiling {
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:scarabeus_iv:branches:foo".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: "Update foo to 2.0.".to_string(),
            changes_entry: changes_entry.to_string(),
            cves: vec![],
            tree: "abc123".to_string(),
            identity: Default::default(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        }
    }

    #[test]
    fn pending_filing_mismatch_ignores_changes_entry() {
        // The plan carries the generated template entry while the
        // agent carries the real entry it generated from upstream,
        // so the two are expected to differ — the validator already
        // judged the branch entry, and a body difference here
        // proves nothing about the filing. Every other field
        // still compares.
        let template = "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to version 2.0.\n- Update foo from 1.9 to 2.0.\n";
        let generated = "-------------------------------------------------------------------\nWed Dec 2 07:00:05 UTC 2026 - bob@example.com\n\n- Update to 2.0.\n  * No user-visible changes.\n";
        let expected = test_filing(template);
        assert_eq!(
            pending_filing_mismatch(&expected, &test_filing(generated)),
            None
        );
    }

    #[test]
    fn pending_filing_mismatch_binds_the_checked_pin() {
        // The completion's pin is the identity the agent
        // checked at the freeze; the daemon's rebuilt pin is
        // captured at collect. The gate tree key drops `_link`
        // and `_service:*`, so a link retarget, a service
        // rerun, or a fork head move between the freeze and
        // collect leaves the tree equal while the captured pin
        // names a tree nobody checked. The pins compare like
        // every other field, on both arms, and a completion
        // carrying no pin binds nothing.
        let entry = "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n";
        let mut expected = test_filing(entry);
        expected.identity.source_revs.insert(
            "foo".to_string(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        );
        let mut moved = test_filing(entry);
        moved.identity.source_revs.insert(
            "foo".to_string(),
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string(),
        );
        assert_eq!(
            pending_filing_mismatch(&expected, &moved),
            Some("source_revs")
        );
        assert_eq!(
            pending_filing_mismatch(&expected, &test_filing(entry)),
            Some("source_revs"),
            "a completion with no pin binds nothing"
        );
        let mut expected = test_filing(entry);
        expected.identity.gitea_head_sha =
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
        let mut moved = test_filing(entry);
        moved.identity.gitea_head_sha =
            Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string());
        assert_eq!(
            pending_filing_mismatch(&expected, &moved),
            Some("gitea_head_sha")
        );
        assert_eq!(
            pending_filing_mismatch(&expected, &test_filing(entry)),
            Some("gitea_head_sha")
        );
        // Pin case proves nothing: every later leg compares
        // digests case-insensitively, so an agent carrying an
        // uppercase pin agrees with the daemon capture instead
        // of escalating on spelling.
        let mut expected = test_filing(entry);
        expected.identity.source_revs.insert(
            "foo".to_string(),
            "abcdefabcdefabcdefabcdefabcdefab".to_string(),
        );
        let mut upper = test_filing(entry);
        upper.identity.source_revs.insert(
            "foo".to_string(),
            "ABCDEFABCDEFABCDEFABCDEFABCDEFAB".to_string(),
        );
        assert_eq!(pending_filing_mismatch(&expected, &upper), None);
        let mut expected = test_filing(entry);
        expected.identity.gitea_head_sha =
            Some("abcdefabcdefabcdefabcdefabcdefabcdefabcd".to_string());
        let mut upper = test_filing(entry);
        upper.identity.gitea_head_sha =
            Some("ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD".to_string());
        assert_eq!(pending_filing_mismatch(&expected, &upper), None);
    }

    #[test]
    fn pending_filing_mismatch_catches_forged_streak_fields() {
        // The streak travels with the retry, so a
        // forged rule/count must fail the same check that catches
        // a forged retry_after.
        let entry = "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n";
        let expected = test_filing(entry);
        let mut forged = test_filing(entry);
        forged.validator_refusal_rule = Some("version-downgrade".to_string());
        forged.validator_refusal_count = 2;
        assert_eq!(
            pending_filing_mismatch(&expected, &forged),
            Some("validator_refusal_rule")
        );
        let mut forged = test_filing(entry);
        forged.validator_refusal_count = 1;
        assert_eq!(
            pending_filing_mismatch(&expected, &forged),
            Some("validator_refusal_count")
        );
    }
}
