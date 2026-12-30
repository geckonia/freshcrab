use super::*;

/// The packager identity used for `.changes` entries (see
/// `worker/brief.md`).
pub const CHANGELOG_AUTHOR: &str = "Tomáš Chvátal <tomas.chvatal@gmail.com>";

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
    /// Leap plan: a maintenance filing has no devel project and no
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
    /// The SLE OBS incident this plan files, when the entry
    /// package is SLE-base and the full proof chain judged
    /// proven — including a proven maintenance target. `None`
    /// for Factory and community Leap plans, and for every
    /// production SLE-base entry today: no proven maintenance
    /// target source exists, so the worker escalates before a
    /// plan is built instead of stamping one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sle_incident: Option<SleIncidentPlan>,
}

/// One SLE 12/15 OBS incident plan: the coordinates the proof
/// chain judged, carried on the plan so the branch step, the
/// payload builder and the filing all name the same instance.
/// Every field is proven input, never derived at filing time:
/// `update_project` is the server-recorded `OBS:UpdateProject`
/// of `sle_project`, the source pair is the one maintained
/// instance on that update project, the target pair is that
/// instance's branch target, and `proven_maintenance_target`
/// is the incident target from a proven source (explicit
/// input; no production source proves one today).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SleIncidentPlan {
    pub sle_project: String,
    pub update_project: String,
    pub source_project: String,
    pub source_package: String,
    pub target_project: String,
    pub target_package: String,
    pub proven_maintenance_target: String,
}

/// The SLE incident plan a consumer may act on, or why a
/// present one must not be acted on. A stamped `sle_incident`
/// is not proof on its own: it stands only beside a
/// git-maintained (Gitea-route) Leap target — the entry an
/// SLE-base package arrives on — naming a proven-shape SLE
/// 12/15 update project. Beside a Factory or end-of-life
/// Leap target, or with any other update-project shape, it
/// fails closed: the executor, dry-run branch, payload
/// builder, and evidence readers refuse or read nothing
/// rather than branching, stamping, or filing as SLE on the
/// plan field alone. Production builds no such plan today
/// (the maintenance target is unproven), so this guards the
/// retained arm's boundary, not a live path.
pub(crate) fn judged_sle_incident(plan: &UpdatePlan) -> Result<Option<&SleIncidentPlan>, String> {
    let Some(sle) = &plan.sle_incident else {
        return Ok(None);
    };
    if !matches!(plan.target.maintenance_route(), MaintenanceRoute::Gitea)
        || !is_sle_update_project(&sle.update_project)
    {
        return Err(format!(
            "SLE incident plan for {} does not match entry target {} with update project {}: no SLE incident branches, stamps, or files beside a target with no Gitea maintenance route or an unproven SLE update shape",
            plan.package, plan.target, sle.update_project
        ));
    }
    Ok(Some(sle))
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
/// a maintenance target for Leap (a Gitea pull request). The
/// dispatcher treats both the same (a filed id marks the entry
/// done); only the worker builds them — the submitter files
/// them.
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
    /// Unknown, so the run stays UNJUDGED however clean the
    /// daemon legs read, and a forged GREEN claim recomputes
    /// RED or UNJUDGED on daemon evidence. The reported verdict is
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
pub(crate) type GraderExtraFiles = Result<GraderStagedFiles, String>;

/// Why recording a gate run did not hand over a filing: a
/// daemon read/gate failure the caller escalates as a gate
/// failure, or the daemon grader's NO-GO verdict — already
/// recorded on the entry by the gate recorder — which the
/// caller escalates with the `ocr-review` handoff, exactly
/// like a worker NO-GO in collect. A NO-GO is never folded
/// into a gate error string: the verdict, its findings and
/// the streak reset are the record.
pub(crate) enum GateRecordFailure {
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
/// [`Execution::Completed`]): branch, bump, OBS build,
/// rpmcrab, and the adversarial audit — the step list the
/// [`UpdateExecutor`] trait promises. The claim decides only
/// the attested skill-scripts leg (branch+bump steps): the
/// adversarial leg is the daemon-run grader's bound verdict
/// and the spec-notices leg is the daemon's own rpmcrab run
/// over the built RPMs; every other leg is
/// daemon-computed from the exact tree, so an unattested or
/// forged step neither proves nor blocks them.
#[derive(Debug, Clone, Copy, Default, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletedSteps {
    /// The branch step ran (branched the package).
    pub branch: bool,
    /// The bump step ran (version bump + sources + services).
    pub bump: bool,
    /// Legacy `steps.spec_cleaner` from a worker launched
    /// under the previous brief: accepted and discarded on
    /// read, never evidence and never serialized back.
    #[serde(default, skip_serializing)]
    pub spec_cleaner: Option<bool>,
    // No spec-cleaner attestation: cleaning is a daemon step
    // in an isolated container, never a worker step, so a
    // completion attesting it would be a false claim. The
    // gate leg reads the daemon step's verdict alone.
    /// The OBS build ran (`%prep` + the build itself).
    pub obs_build: bool,
    /// The rpmcrab step ran (spec notices).
    pub rpmcrab: bool,
    /// The adversarial-audit step ran.
    pub adversarial_audit: bool,
}

/// Equality over the five real steps only: the legacy
/// `spec_cleaner` field is discarded evidence, so a
/// previous-brief completion attests exactly like a current
/// one at collect and proof.
impl PartialEq for CompletedSteps {
    fn eq(&self, other: &Self) -> bool {
        self.branch == other.branch
            && self.bump == other.bump
            && self.obs_build == other.obs_build
            && self.rpmcrab == other.rpmcrab
            && self.adversarial_audit == other.adversarial_audit
    }
}

impl CompletedSteps {
    /// Every step attested: the claim a live executor reports only
    /// when it ran each step, and the test executors' premise.
    pub fn all() -> Self {
        Self {
            branch: true,
            bump: true,
            spec_cleaner: None,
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
    pub(crate) verdict: OcrVerdictKind,
    /// Graded lows and nits; zero lows on GO, at least one low on NO-GO.
    pub(crate) findings: Vec<OcrFinding>,
    /// The gate-stamp tree key the verdict judged.
    pub(crate) tree: String,
    /// The grader identity (OCR run id / reviewer).
    pub(crate) grader: String,
    /// The model that graded, when the grader is a model.
    pub(crate) model: Option<String>,
    /// Timestamp of the verdict (RFC 3339).
    pub(crate) at: String,
    /// Who stands behind the verdict. A grader-reported verdict
    /// is `attested`: the daemon recorded the claim, it did not
    /// run the grader. Legacy records and verdict files carry
    /// `unknown` until the daemon stamps them at record time; a
    /// verdict file claiming `proven` is capped to `attested`
    /// when recorded (see `Queue::record_ocr_verdict`).
    #[serde(default)]
    pub(crate) provenance: EvidenceProvenance,
    /// The daemon grader evidence this verdict judged, present
    /// only on a verdict the daemon itself ran and recorded
    /// through `Queue::record_daemon_ocr_verdict`: the tree,
    /// evidence digest, grader identity, tool and model. A
    /// worker-written verdict carrying this field is a forged
    /// claim — the attested recording path strips it and caps
    /// provenance, so it never files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) daemon_evidence: Option<crate::grader::DaemonGraderEvidence>,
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

pub(crate) fn display_control(c: char) -> bool {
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
pub(crate) const SKILL_FINDING_EVIDENCE_CAP: usize = 2000;

/// A parsed skill review verdict file: the kind, the tree key it
/// names, and the findings it carries, already in sidecar form.
/// The formats are read from the pinned skill version
/// (Dockerfile `PACKAGING_SKILL_TAG`; a pin bump must re-check
/// the first-line shapes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillVerdict {
    pub(crate) kind: SkillVerdictKind,
    /// The tree key the verdict names: the full 64-hex key
    /// (incoming-review `key <sha256>`) or the 12-or-more-hex
    /// prefix (changes-review `tree <key12>`).
    pub(crate) named_key: String,
    pub(crate) source: SkillVerdictSource,
    /// The blockers, one finding each: a blocker naming a
    /// `file:line` is located there; any other blocker is
    /// located in the verdict file itself, at the line where its
    /// list item starts, so the fix loop can find it without
    /// inventing a code location. Every finding is a Low: a
    /// blocker is what blocks filing.
    pub(crate) findings: Vec<OcrFinding>,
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
pub(crate) fn parse_skill_verdict_kind(first: &str) -> Result<SkillVerdictKind, String> {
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
pub(crate) fn parse_skill_verdict_key(first: &str) -> Result<(String, SkillVerdictSource), String> {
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
pub(crate) fn skill_verdict_findings(body: &[(u32, &str)], source_file: &str) -> Vec<OcrFinding> {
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
pub(crate) fn split_skill_verdict_items(body: &[(u32, &str)]) -> Vec<(u32, String)> {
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
pub(crate) fn is_bullet_start(line: &str) -> bool {
    line.starts_with("- ") || line.starts_with("* ")
}

/// Whether a line starts a numbered item: `<digits>. ` or
/// `<digits>) `.
pub(crate) fn is_numbered_item_start(line: &str) -> bool {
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
pub(crate) fn locate_skill_finding(item: &str) -> Option<(String, u32)> {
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
pub(crate) fn cap_skill_finding_evidence(item: &str) -> String {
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

/// Why a Muse completion is unproven: the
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
    /// The completion does not attest all five steps.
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

/// Whether text carries an OCR NO-GO excerpt, in any spelling
/// a journal entry or worker handoff might carry it: case,
/// underscore, space, and unicode-hyphen variants, and the bare
/// NO-GO form without the OCR prefix. The text is normalized
/// (lowercased, hyphen variants and underscores folded to `-`,
/// whitespace collapsed) before the substring check, so no
/// variant spelling crosses a served surface verbatim.
pub(crate) fn carries_no_go_excerpt(text: &str) -> bool {
    let mut normalized = String::with_capacity(text.len());
    let mut last_space = false;
    for ch in text.chars() {
        let ch = match ch {
            '\u{00ad}' | '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}'
            | '\u{2015}' | '\u{2212}' | '\u{ff0d}' | '\u{fe63}' | '\u{fe58}' | '_' => '-',
            _ => ch,
        };
        if ch.is_whitespace() {
            if !last_space {
                normalized.push(' ');
            }
            last_space = true;
        } else {
            normalized.extend(ch.to_lowercase());
            last_space = false;
        }
    }
    // A spaced hyphen ("NO - GO", "NO -GO", "NO- GO") is the
    // same spelling. Joining can collapse ordinary text
    // ("say no - go ahead") to the generic reason; that is
    // the fail-closed direction. "no - good" joins to
    // "no-good" and stays verbatim via the bound below.
    let normalized = normalized.replace(" -", "-").replace("- ", "-");
    // Bounded on both sides, so ordinary text ("no good
    // build") does not collapse.
    let bounded = |needle: &str| {
        normalized.match_indices(needle).any(|(at, _)| {
            let before = normalized[..at].chars().next_back();
            let after = normalized[at + needle.len()..].chars().next();
            before.is_none_or(|ch| !ch.is_alphanumeric())
                && after.is_none_or(|ch| !ch.is_alphanumeric())
        })
    };
    bounded("no-go") || bounded("no go") || bounded("nogo")
}

/// Older journal entries and unflushed notifications embed the findings verbatim.
pub(crate) fn public_escalation_reason(reason: &str) -> &str {
    if carries_no_go_excerpt(reason) {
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
                reason: "completion does not attest all five steps".to_string(),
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
/// The unattested-steps reason maps to its pre-existing
/// six-step class: cleaning left the attested set (it is a
/// daemon step), so the reason now says five, but in-flight
/// retry fingerprints keep matching the old class.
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
    if reason == "completion does not attest all five steps" {
        return "completion does not attest all six steps".to_string();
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
pub(crate) struct OcrVerdictShape {
    pub(crate) verdict: OcrVerdictKind,
    pub(crate) findings: Vec<OcrFinding>,
    pub(crate) tree: String,
    pub(crate) grader: String,
    pub(crate) model: Option<String>,
    pub(crate) at: String,
    #[serde(default)]
    pub(crate) provenance: EvidenceProvenance,
    #[serde(default)]
    pub(crate) daemon_evidence: Option<crate::grader::DaemonGraderEvidence>,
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
pub(crate) fn ocr_no_go_evidence(verdict: &OcrVerdict) -> String {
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

/// Executes the update steps for a plan (branch, bump,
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
    /// Branching is the first step, and it differs by arm: a
    /// Factory plan branches from its devel project; an SLE
    /// incident plan branches with the gateway's
    /// `maintenance_branch` into the maintained instance's
    /// target project; a community Leap plan branches with the
    /// gateway's `maintenance_branch_gitea`, which forks the
    /// pool repo and sets up the OBS package behind it — never
    /// a plain branch, and never from a devel project, which a
    /// maintenance plan does not have. Land it in
    /// `plan.branch_project`: pass the target project in the
    /// branch options, or verify the result's `target_project`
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

/// The release project a maintenance plan's baseline builds
/// in: the proven SLE update project on the SLE incident arm,
/// the Leap project itself on the Gitea arm, `None` for a
/// target with no maintenance route. The candidate's specified
/// repository derives from it ([`specified_repository`]) and
/// builds against its `standard` repository.
pub(crate) fn maintenance_release_project(plan: &UpdatePlan) -> Option<String> {
    match judged_sle_incident(plan) {
        Ok(Some(sle)) => Some(sle.update_project.clone()),
        Ok(None) => match plan.target.maintenance_route() {
            MaintenanceRoute::Gitea => Some(plan.target.obs_project()),
            MaintenanceRoute::NotMaintained => None,
        },
        // A present but unjudged SLE plan names no baseline:
        // evidence reads fail closed, never on its fields.
        Err(_) => None,
    }
}

/// The candidate graph evidence the `build-cycle` and `rdeps`
/// gate legs judge, read once for both: the target projects'
/// solver-resolved build dependency graphs (`standard` on the
/// judged arch) and the candidate entry's resolved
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
/// no candidate evidence: Unknown. The judged arch is
/// `x86_64` where a non-empty `standard`/`x86_64` target
/// graph is readable — that graph stands even beside an
/// unread sibling graph, and even when the `x86_64` candidate
/// entry cannot be read or lists the build package twice, so
/// those failures stay Unknown. Only when no non-empty
/// `x86_64` graph is readable is the same evidence read on
/// `aarch64` instead, target graph and candidate entry on one
/// arch, never pooled; a partial `aarch64` read (a readable
/// non-empty graph beside an unread one) judges under the
/// same partial discipline. Other repositories and
/// architectures are not graph-judged and no claim is made
/// over them (see `crate::build_cycle` for the bound and why);
/// the `rdeps` leg's `whatdependson` reads then cover every
/// repository cell on a judged arch of the target projects.
pub(crate) struct CandidateGraphEvidence {
    /// The target projects whose graph was read, aligned
    /// with `graphs`.
    pub(crate) target_projects: Vec<String>,
    pub(crate) graphs: Vec<Vec<PackageDeps>>,
    pub(crate) entry: PackageDeps,
    pub(crate) build_package: String,
    /// Why each unread target graph could not be read:
    /// partial evidence the legs judge beside the readable
    /// graphs, never a silent narrower graph set.
    pub(crate) unread_graphs: Vec<String>,
}

/// The candidate graph evidence read: the evidence both legs
/// judge, or the Unknown outcome both legs record when the
/// read named no evidence. `readable_graph` on the Unknown
/// arm records whether a non-empty target graph was read on
/// that arch: the arch fallback is eligible only when none
/// was, so a candidate-entry failure beside a readable graph
/// is never masked by the other arch. An auth failure is
/// neither: it propagates as the outer error and aborts the
/// run.
pub(crate) enum CandidateGraphEvidenceOutcome {
    Read(CandidateGraphEvidence),
    Unknown {
        outcome: CheckOutcome,
        readable_graph: bool,
    },
}

pub(crate) fn candidate_graph_evidence(
    gateway: &dyn ObsGateway,
    plan: &UpdatePlan,
    maintenance_target: Option<&MaintenanceTarget>,
    branch_package: &str,
) -> Result<CandidateGraphEvidenceOutcome, GeectlError> {
    // The judged graph cell is standard/x86_64 where the
    // instance carries it. An instance with no x86_64 cell
    // (an aarch64-only local OBS) can never answer that read,
    // so the same evidence is then read on aarch64: target
    // graph and candidate entry on one arch, never pooled.
    // The primary outcome is kept when aarch64 answers no
    // better, so the primary cell Unknown reason is the one
    // reported.
    let primary =
        candidate_graph_evidence_arch(gateway, plan, maintenance_target, branch_package, "x86_64")?;
    // A readable non-empty primary graph stands even beside
    // an unread one, and even when the candidate entry read
    // failed or named the build package twice: partial
    // evidence and candidate failures judge as before, never
    // swapped for another arch. Only a primary with no
    // readable non-empty graph at all falls back.
    let primary_readable = match &primary {
        CandidateGraphEvidenceOutcome::Read(evidence) => {
            evidence.graphs.iter().any(|graph| !graph.is_empty())
        }
        CandidateGraphEvidenceOutcome::Unknown { readable_graph, .. } => *readable_graph,
    };
    if primary_readable {
        return Ok(primary);
    }
    let fallback = candidate_graph_evidence_arch(
        gateway,
        plan,
        maintenance_target,
        branch_package,
        "aarch64",
    )?;
    // The fallback answers better on the same test as the
    // primary: any readable non-empty graph, unread sibling
    // graphs riding along under the partial discipline — a
    // proven Fail dominates them, anything else reads
    // Unknown naming them, never Pass.
    let fallback_readable = matches!(
        &fallback,
        CandidateGraphEvidenceOutcome::Read(evidence)
            if evidence.graphs.iter().any(|graph| !graph.is_empty())
    );
    Ok(if fallback_readable { fallback } else { primary })
}

pub(crate) fn candidate_graph_evidence_arch(
    gateway: &dyn ObsGateway,
    plan: &UpdatePlan,
    maintenance_target: Option<&MaintenanceTarget>,
    branch_package: &str,
    arch: &str,
) -> Result<CandidateGraphEvidenceOutcome, GeectlError> {
    let Some(branch_project) = plan.branch_project.as_deref() else {
        return Ok(CandidateGraphEvidenceOutcome::Unknown {
            outcome: CheckOutcome::Unknown {
                reason: format!(
                    "no candidate project names graph evidence for {}",
                    plan.package
                ),
            },
            readable_graph: false,
        });
    };
    // The judged graphs: the target project, plus — for an
    // SLE incident filing, whose release project is the
    // `:Update` project — the SLE GA project under it, so a
    // cycle or a dropped name through GA members is judged,
    // not read as external leaves. Each graph judges
    // separately; Fail dominates, then Unknown.
    let (target_projects, candidate_repositories): (Vec<String>, Vec<String>) =
        match maintenance_target {
            Some(_) => {
                let Some(release_project) = maintenance_release_project(plan) else {
                    return Ok(CandidateGraphEvidenceOutcome::Unknown {
                        outcome: CheckOutcome::Unknown {
                            reason: format!(
                                "no release project names the target graph for {}",
                                plan.package
                            ),
                        },
                        readable_graph: false,
                    });
                };
                let specified = specified_repository(&release_project);
                let mut projects = vec![release_project.clone()];
                if let Ok(Some(sle)) = judged_sle_incident(plan) {
                    projects.push(sle.sle_project.clone());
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
        match gateway.build_dependencies(target_project, "standard", arch, None) {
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
        match gateway.build_dependencies(branch_project, repository, arch, Some(&build_package)) {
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
                    let readable_graph = graphs.iter().any(|graph| !graph.is_empty());
                    let mut reasons = unread_graphs;
                    reasons.push(format!(
                        "candidate build dependencies in {branch_project}/{repository} list {build_package} {} times",
                        duplicates + 1
                    ));
                    return Ok(CandidateGraphEvidenceOutcome::Unknown {
                        outcome: CheckOutcome::Unknown {
                            reason: reasons.join("; "),
                        },
                        readable_graph,
                    });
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
    let readable_graph = graphs.iter().any(|graph| !graph.is_empty());
    let mut reasons = unread_graphs;
    reasons.push(format!(
        "daemon candidate build-dependency read failed for {}: {}",
        plan.package,
        last_error.map(|e| e.to_string()).unwrap_or_default()
    ));
    Ok(CandidateGraphEvidenceOutcome::Unknown {
        outcome: CheckOutcome::Unknown {
            reason: reasons.join("; "),
        },
        readable_graph,
    })
}

/// One graph leg's outcome beside unread target graphs: a
/// proven Fail on a readable graph dominates the unread
/// graph; anything else the readable graphs judge reads
/// Unknown naming the unread graph, never Pass over a
/// narrower graph set than the filing targets.
pub(crate) fn partial_graph_outcome(
    outcome: CheckOutcome,
    unread_graphs: &[String],
) -> CheckOutcome {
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
pub(crate) fn build_cycle_gate_verdict(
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
pub(crate) fn rdeps_gate_outcome(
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
/// against: Factory for a devel filing, plus
/// `openSUSE:Factory:ARM` when the candidate matrix carries
/// a credited settled aarch64 cell — Factory's own
/// `standard` surface is x86_64/i586, so a credited
/// `Factory_ARM` aarch64 surface judged against it alone
/// shares no architecture with the previous build and
/// dead-legs beside a judged x86_64 repository; the ARM
/// project's `standard` is the shipped aarch64 surface.
/// For maintenance the release project and, on the SLE
/// incident arm, the SLE GA project it updates — absence
/// from the update project alone proves nothing, the
/// shipped package lives in the GA project until an update
/// supersedes it. Empty when the target has no maintenance
/// route: no previous evidence exists to judge.
pub(crate) fn soname_previous_projects(
    plan: &UpdatePlan,
    maintenance: bool,
    candidate_matrix: Option<&BuildMatrix>,
    build_package: &str,
) -> Vec<String> {
    if !maintenance {
        let mut projects = vec![plan.target.obs_project()];
        if plan.target == Target::Factory
            && candidate_matrix
                .is_some_and(|matrix| credited_settled_aarch64(matrix, build_package))
        {
            projects.push("openSUSE:Factory:ARM".to_string());
        }
        return projects;
    }
    match judged_sle_incident(plan) {
        Ok(Some(sle)) => vec![sle.update_project.clone(), sle.sle_project.clone()],
        Ok(None) => match plan.target.maintenance_route() {
            MaintenanceRoute::Gitea => vec![plan.target.obs_project()],
            MaintenanceRoute::NotMaintained => Vec::new(),
        },
        Err(_) => Vec::new(),
    }
}

/// Whether the candidate matrix carries a credited settled
/// aarch64 cell for `build_package`: a judged main-package
/// cell (the shared devel derivation) on a Factory-arm
/// repository of the candidate project, settled succeeded.
/// An unsettled, vanished or Leap-arm aarch64 cell earns no
/// previous ARM surface — the leg dead-legs or vanishes it
/// on its own discipline, and no shipped surface is read
/// for evidence that cannot judge.
fn credited_settled_aarch64(matrix: &BuildMatrix, build_package: &str) -> bool {
    judged_main_cells(ValidationContext::Devel, matrix, build_package, None)
        .iter()
        .any(|cell| {
            cell.arch == "aarch64"
                && cell.disposition == JudgedCellDisposition::SettledSucceeded
                && repository_arm(&matrix.project, &cell.repository) == Some(RepositoryArm::Factory)
        })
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
/// any unread one is Unread. A credited repository whose
/// candidate arches share no architecture with that
/// previous surface carries no comparison of its own: its
/// no-common-arch outcome is dropped when at least one
/// credited repository does share an arch and judges, and
/// stands Unknown only when none share — a candidate-only
/// arch beside a judged common arch dead-legs nothing, on
/// the symbol leg the same. Every other Unknown (unsettled
/// cells, a partial surface, an unread side, a bound)
/// stands beside a judged repository as before. An auth
/// failure on any read propagates, a later project's
/// included: it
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
pub(crate) fn soname_and_symbol_legs(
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
    // A credited repository sharing no architecture with
    // the previous surface has no comparison of its own:
    // its no-common-arch outcome is dropped when another
    // credited repository shares an arch and judges, and
    // stands Unknown only when none share. A new package
    // and an unread or empty previous surface share
    // nothing by construction, so their outcomes stand.
    let previous_arches: BTreeSet<&str> = match &previous {
        PreviousAbi::Surface(surface) => {
            surface.iter().map(|binary| binary.arch.as_str()).collect()
        }
        _ => BTreeSet::new(),
    };
    let any_shared_arch = judgeable.iter().any(|(_, surface)| {
        surface
            .iter()
            .any(|binary| previous_arches.contains(binary.arch.as_str()))
    });
    for ((repository, surface), overlap) in judgeable.iter().zip(&overlaps) {
        let no_common_arch = any_shared_arch
            && matches!(&previous, PreviousAbi::Surface(surface) if !surface.is_empty())
            && !surface
                .iter()
                .any(|binary| previous_arches.contains(binary.arch.as_str()));
        if !no_common_arch {
            outcomes.push(soname_abi_outcome(&previous, Some(surface), removal_allow));
        }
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
        // The symbol leg drops the same repository's
        // no-common-arch outcome on the same terms; a
        // bound or unread-previous Unknown is no
        // no-common-arch outcome and stands.
        if !(no_common_arch
            && !plan_bound_exceeded
            && matches!(previous_symbols, PreviousSymbols::Surface(_)))
        {
            symbol_outcomes.push(symbol_outcome);
        }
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
pub(crate) fn bounded_arches<'a>(arches: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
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
pub(crate) fn retained_soname_keys(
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
pub(crate) fn filtered_symbol_binaries(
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
pub(crate) type SymbolDownloadKey = (bool, String, String, String, String, Vec<String>);

/// One planned download's identity. The project and
/// repository are part of it: credited spellings are two
/// physical repositories and shipped projects are distinct
/// builds, so the same filename across them can carry
/// different bytes and symbol sets and must download (and
/// judge) separately; only a re-read of the same
/// project/repository shares a key and downloads once.
pub(crate) fn symbol_download_key(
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
pub(crate) struct SymbolDownloads {
    pub(crate) previous_cache: BTreeMap<SymbolDownloadKey, std::rc::Rc<SymbolSurface>>,
    pub(crate) candidate_cache: BTreeMap<SymbolDownloadKey, std::rc::Rc<SymbolSurface>>,
    pub(crate) spent_bytes: usize,
    pub(crate) spent_extracted: u64,
    pub(crate) cached_symbols: usize,
    pub(crate) cached_symbol_bytes: usize,
    pub(crate) cached_entries: usize,
    pub(crate) cached_reasons: usize,
    pub(crate) cached_key_sonames: usize,
    pub(crate) cached_key_bytes: usize,
    /// Retained cached symbols across both caches; a field
    /// so tests can prove the bound at small scale.
    pub(crate) cache_symbol_bound: usize,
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
    pub(crate) fn cache_fragment(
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
    pub(crate) fn surface(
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
pub(crate) fn gate_target_project(
    changelog_project: Option<&str>,
    gitea_arm: bool,
    target: &Target,
) -> Option<String> {
    match changelog_project {
        Some(project) => Some(project.to_string()),
        None if gitea_arm => Some(target.obs_project()),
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
pub(crate) fn ownership_gate_outcome(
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
pub(crate) fn specified_repository_definition(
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
pub(crate) fn repository_definition_matches(actual: &Repository, expected: &Repository) -> bool {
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
pub(crate) fn ensure_specified_repository(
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
/// steps (branch, bump, build, rpmcrab, audit) and returns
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
        // A present SLE incident plan beside a target with no
        // Gitea maintenance route (Factory, end-of-life Leap)
        // or an unproven update shape fails closed here,
        // before any branch step reads it.
        let sle_incident = judged_sle_incident(plan)?;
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
            // its branch is the maintenance branch (the SLE
            // instance target, or the pool fix branch), never a
            // devel project.
            Target::Leap { .. } => {
                // The branch step routes like the filing: an SLE
                // incident plan branches through the gateway's
                // `maintenance_branch` into the instance target
                // project; a community Leap plan routes by
                // release (`Target::maintenance_route`). A
                // NotMaintained target never reaches here through
                // `run_maintenance` (it refuses first), so fail
                // closed rather than branching a release with no
                // maintenance.
                let route = plan.target.maintenance_route();
                if let Some(sle) = sle_incident {
                    match &plan.branch_project {
                        Some(branch_project) if *branch_project == sle.target_project => {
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
                        _ => {
                            return Err(format!(
                                "no branch project matching the SLE maintained instance resolved for {} on {}: no maintenance branch can be requested",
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
                    // propagates.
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
                // its architectures: the SLE maintenance branch
                // creates it server-side, the Gitea branch
                // copies no repositories at all. Verify, and
                // add it when absent; a same-named repository
                // with another definition fails closed.
                if let (Some(branch_project), Some(release_project)) = (
                    plan.branch_project.as_deref(),
                    maintenance_release_project(plan),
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
            "daemon would clean the {} spec in its isolated spec-cleaner container at collect",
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
