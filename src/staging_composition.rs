//! Audit-first planning for staging workflow compositions:
//! freeze/rebase, adi staging creation, cleanup-rings and
//! check-local-links judgement, and select grouping.
//!
//! A plan authorizes nothing. It judges a typed snapshot
//! through named gates and returns Ready, Blocked, or
//! Escalate with named reasons and the planned steps. A
//! human executes a Ready plan; accept, decline, and merge
//! stay human decisions outside this module. An unread
//! field is `None` and escalates: it never reads as empty,
//! passing, or free. A pre-sort hint from a model is data
//! the grouping gates validate, never authority: a hint
//! that splits a dependency closure or busts the resource
//! budget escalates instead of being followed or repaired.
//!
//! Rules encoded here are the composition shapes named by
//! the staging workflow itself (frozenlinks plus bootstrap
//! copy; project create, meta, frozenlinks, required
//! checks, register) and the snapshot fields the staging
//! read reports. Where a rule would need a threshold or a
//! check list this module does not have, it escalates for
//! a human to supply one rather than inventing it. A step
//! whose single typed operation has no geectl leaf yet is
//! named as a missing leaf and blocks the plan: the
//! composition is planned, never worked around.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{valid_bare_package_name, valid_project_name};
use crate::releaser::{GateVerdict, GateVerdictKind};

const MAX_ITEMS: usize = 4096;
const MAX_NAME_CHARS: usize = 256;

/// One staging composition leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompositionLeaf {
    FreezeRebase,
    AdiCreation,
    CleanupRings,
    CheckLocalLinks,
    SelectGrouping,
}

impl CompositionLeaf {
    pub fn label(self) -> &'static str {
        match self {
            Self::FreezeRebase => "freeze-rebase",
            Self::AdiCreation => "adi-creation",
            Self::CleanupRings => "cleanup-rings",
            Self::CheckLocalLinks => "check-local-links",
            Self::SelectGrouping => "select-grouping",
        }
    }
}

/// What a staging project is in the workflow skeleton.
/// The caller states it; names alone do not prove a kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StagingKind {
    Bootstrap,
    Ring,
    Special,
    Adi,
}

/// The staging lock as read. Unknown is a failed read,
/// never a free lock.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum LockState {
    Free,
    HeldByUs { user: String },
    HeldByOther { user: String, reason: String },
    ManualHold { user: String },
    Unknown { detail: String },
}

/// A fact the snapshot may not have read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TriState {
    Yes,
    No,
    Unknown,
}

/// One staging project as read. `None` means not read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingSnapshot {
    pub name: String,
    pub kind: StagingKind,
    pub state: Option<String>,
    pub staged_requests: Option<Vec<u64>>,
    pub untracked_requests: Option<Vec<u64>>,
    pub obsolete_requests: Option<Vec<u64>>,
    pub building_cells: Option<usize>,
    pub broken_packages: Option<usize>,
    pub missing_checks: Option<Vec<String>>,
    pub failed_checks: Option<Vec<String>>,
}

impl StagingSnapshot {
    /// Carry a geectl staging read into the snapshot shape.
    /// Fields the read did not ask for stay `None`.
    pub fn from_geectl(project: &geectl::obs::StagingProject, kind: StagingKind) -> Self {
        let ids = |rows: &Option<Vec<geectl::obs::StagedRequest>>| {
            rows.as_ref()
                .map(|rows| rows.iter().map(|row| row.id).collect())
        };
        Self {
            name: project.name.clone(),
            kind,
            state: project.state.clone(),
            staged_requests: ids(&project.staged_requests),
            untracked_requests: ids(&project.untracked_requests),
            obsolete_requests: ids(&project.obsolete_requests),
            building_cells: project.building_repositories.as_ref().map(Vec::len),
            broken_packages: project.broken_packages.as_ref().map(Vec::len),
            missing_checks: project
                .missing_checks
                .as_ref()
                .map(|checks| checks.iter().map(|check| check.name.clone()).collect()),
            failed_checks: project.checks.as_ref().map(|checks| {
                checks
                    .iter()
                    .filter(|check| {
                        check.required == Some(true) && check.state.as_deref() == Some("failure")
                    })
                    .map(|check| check.name.clone())
                    .collect()
            }),
        }
    }
}

/// Whether one planned step has its typed geectl leaf.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum LeafAvailability {
    Existing { leaf: String },
    Missing { leaf: String },
}

/// One planned step, in execution order. Planning a step
/// performs none of it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum PlannedStep {
    TakeStagingLock {
        workflow_project: String,
    },
    ReleaseStagingLock {
        workflow_project: String,
    },
    SetFrozenLinks {
        project: String,
    },
    BootstrapCopy {
        from_project: String,
        to_project: String,
        packages: Vec<String>,
    },
    CreateProject {
        project: String,
    },
    SetProjectMeta {
        project: String,
    },
    SetRequiredChecks {
        project: String,
        checks: Vec<String>,
    },
    RegisterStaging {
        workflow_project: String,
        staging: String,
    },
    DeleteProject {
        project: String,
    },
    StageRequest {
        workflow_project: String,
        staging: String,
        request: u64,
    },
    RepairLocalLink {
        project: String,
        package: String,
    },
}

impl PlannedStep {
    /// The single typed operation this step needs, and
    /// whether geectl carries it today.
    pub fn leaf(&self) -> LeafAvailability {
        let existing = |leaf: &str| LeafAvailability::Existing {
            leaf: leaf.to_string(),
        };
        let missing = |leaf: &str| LeafAvailability::Missing {
            leaf: leaf.to_string(),
        };
        match self {
            Self::TakeStagingLock { .. } => existing("geectl obs set_staging_lock"),
            Self::ReleaseStagingLock { .. } => existing("geectl obs clear_staging_lock"),
            // No frozenlinks leaf: setting the frozen link
            // set of a staging project is one typed
            // operation the composition proves it needs.
            Self::SetFrozenLinks { .. } => {
                missing("geectl obs set_frozen_links(project, frozen link set)")
            }
            Self::BootstrapCopy { .. } => existing("geectl obs copy_package"),
            Self::CreateProject { .. } => existing("geectl obs create_project"),
            Self::SetProjectMeta { .. } => existing("geectl obs set_project_meta"),
            // No required-checks leaf: recording which
            // checks a staging requires is one typed
            // operation, distinct from reading their state.
            Self::SetRequiredChecks { .. } => {
                missing("geectl obs set_staging_required_checks(project, checks)")
            }
            Self::RegisterStaging { .. } => existing("geectl obs register_staging_project"),
            Self::DeleteProject { .. } => existing("geectl obs delete_project"),
            Self::StageRequest { .. } => existing("geectl obs stage_request"),
            Self::RepairLocalLink { .. } => existing("geectl obs repair_link"),
        }
    }
}

/// Why a plan is not Ready, named so a human can act on
/// the exact reason instead of re-deriving it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanReason {
    pub code: String,
    pub detail: String,
}

fn reason(code: &str, detail: impl Into<String>) -> PlanReason {
    PlanReason {
        code: code.to_string(),
        detail: detail.into(),
    }
}

/// The judgement on one composition. Ready means every
/// gate passed and every step has its typed leaf, so a
/// human can execute the steps as planned. Blocked is a
/// judged no. Escalate is unjudged: a human must supply
/// or decide what the gates could not.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum Judgement {
    Ready {
        steps: Vec<PlannedStep>,
    },
    Blocked {
        reasons: Vec<PlanReason>,
        steps: Vec<PlannedStep>,
    },
    Escalate {
        reasons: Vec<PlanReason>,
        steps: Vec<PlannedStep>,
    },
}

impl Judgement {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ready { .. } => "ready",
            Self::Blocked { .. } => "blocked",
            Self::Escalate { .. } => "escalate",
        }
    }
    pub fn steps(&self) -> &[PlannedStep] {
        match self {
            Self::Ready { steps } | Self::Blocked { steps, .. } | Self::Escalate { steps, .. } => {
                steps
            }
        }
    }
    pub fn reasons(&self) -> &[PlanReason] {
        match self {
            Self::Ready { .. } => &[],
            Self::Blocked { reasons, .. } | Self::Escalate { reasons, .. } => reasons,
        }
    }
}

/// One select group: requests validated together, with
/// the resource cost the grouping gate accounted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectGroup {
    pub requests: Vec<u64>,
    pub packages: Vec<String>,
    pub build_minutes: u64,
}

/// A judged composition plan with its gate verdicts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositionPlan {
    pub leaf: CompositionLeaf,
    pub judgement: Judgement,
    pub gates: Vec<GateVerdict>,
    /// Select groups; empty for the other leaves.
    pub groups: Vec<SelectGroup>,
}

fn gate(name: &str, verdict: GateVerdictKind, detail: impl Into<String>) -> GateVerdict {
    GateVerdict {
        gate: name.to_string(),
        verdict,
        detail: detail.into(),
    }
}

fn valid_name(value: &str) -> bool {
    value.chars().count() <= MAX_NAME_CHARS && valid_project_name(value)
}

fn valid_package(value: &str) -> bool {
    value.chars().count() <= MAX_NAME_CHARS && valid_bare_package_name(value)
}

/// Collect gate outcomes, then settle the judgement:
/// any unjudged gate escalates, else any failed gate
/// blocks, else Ready. A missing leaf fails its gate.
struct PlanBuilder {
    leaf: CompositionLeaf,
    gates: Vec<GateVerdict>,
    blocked: Vec<PlanReason>,
    escalate: Vec<PlanReason>,
    steps: Vec<PlannedStep>,
    groups: Vec<SelectGroup>,
}

impl PlanBuilder {
    fn new(leaf: CompositionLeaf) -> Self {
        Self {
            leaf,
            gates: Vec::new(),
            blocked: Vec::new(),
            escalate: Vec::new(),
            steps: Vec::new(),
            groups: Vec::new(),
        }
    }
    fn pass(&mut self, name: &str, detail: impl Into<String>) {
        self.gates.push(gate(name, GateVerdictKind::Pass, detail));
    }
    fn fail(&mut self, name: &str, code: &str, detail: impl Into<String>) {
        let detail = detail.into();
        self.gates
            .push(gate(name, GateVerdictKind::Fail, detail.clone()));
        self.blocked.push(reason(code, detail));
    }
    fn unjudged(&mut self, name: &str, code: &str, detail: impl Into<String>) {
        let detail = detail.into();
        self.gates
            .push(gate(name, GateVerdictKind::Unjudged, detail.clone()));
        self.escalate.push(reason(code, detail));
    }
    fn names(&mut self, values: &[&str]) {
        if values.iter().all(|value| valid_name(value)) {
            self.pass(
                "input-shape",
                "every named project and package is well-formed",
            );
        } else {
            self.unjudged(
                "input-shape",
                "invalid-input",
                "a project or package name is empty, oversized, or carries whitespace/control",
            );
        }
    }
    fn lock(&mut self, lock: &LockState) {
        match lock {
            LockState::Free => self.pass("staging-lock", "the staging lock is free"),
            LockState::HeldByUs { user } => self.pass(
                "staging-lock",
                format!("the staging lock is held by {user} for this work"),
            ),
            LockState::HeldByOther { user, reason } => self.fail(
                "staging-lock",
                "lock-held",
                format!("the staging lock is held by {user} ({reason})"),
            ),
            LockState::ManualHold { user } => self.fail(
                "staging-lock",
                "manual-hold",
                format!("{user} holds a manual staging hold; it is never interrupted"),
            ),
            LockState::Unknown { detail } => self.unjudged(
                "staging-lock",
                "lock-unknown",
                format!("the staging lock was not read: {detail}"),
            ),
        }
    }
    fn finish(mut self) -> CompositionPlan {
        // Leaf availability is judged last, over the steps
        // the composition actually planned.
        let missing: Vec<String> = self
            .steps
            .iter()
            .filter_map(|step| match step.leaf() {
                LeafAvailability::Missing { leaf } => Some(leaf),
                LeafAvailability::Existing { .. } => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if missing.is_empty() {
            self.pass("leaf-availability", "every planned step has its typed leaf");
        } else {
            self.fail(
                "leaf-availability",
                "missing-geectl-leaf",
                format!(
                    "planned steps wait on missing leaves: {}",
                    missing.join(", ")
                ),
            );
        }
        self.pass(
            "human-authority",
            "the plan executes nothing; a human runs a Ready plan and owns accept/decline/merge",
        );
        let judgement = if !self.escalate.is_empty() {
            // Blocked reasons stand beside the escalate
            // reasons: neither set hides the other.
            let mut reasons = self.escalate;
            reasons.extend(self.blocked);
            Judgement::Escalate {
                reasons,
                steps: self.steps,
            }
        } else if !self.blocked.is_empty() {
            Judgement::Blocked {
                reasons: self.blocked,
                steps: self.steps,
            }
        } else {
            Judgement::Ready { steps: self.steps }
        };
        CompositionPlan {
            leaf: self.leaf,
            judgement,
            gates: self.gates,
            groups: self.groups,
        }
    }
}

/// Freeze a staging project, or rebase a frozen one onto
/// the current workflow state: frozenlinks plus the
/// bootstrap copy, under the staging lock.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreezeRebaseInput {
    pub workflow_project: String,
    pub staging: StagingSnapshot,
    pub lock: LockState,
    pub rebase: bool,
    pub frozen: TriState,
    /// Bootstrap packages to copy; `None` was not read.
    pub bootstrap_packages: Option<Vec<String>>,
    pub bootstrap_source: Option<String>,
}

pub fn plan_freeze_rebase(input: &FreezeRebaseInput) -> CompositionPlan {
    let mut plan = PlanBuilder::new(CompositionLeaf::FreezeRebase);
    plan.names(&[&input.workflow_project, &input.staging.name]);
    plan.lock(&input.lock);
    match (input.rebase, input.frozen) {
        (_, TriState::Unknown) => plan.unjudged(
            "frozen-state",
            "frozen-unknown",
            "whether the staging links are frozen was not read",
        ),
        (false, TriState::Yes) => plan.fail(
            "frozen-state",
            "already-frozen",
            "the staging project is already frozen; freeze is not repeated",
        ),
        (true, TriState::No) => plan.fail(
            "frozen-state",
            "not-frozen",
            "rebase judges a frozen staging project; this one is not frozen",
        ),
        (false, TriState::No) => plan.pass("frozen-state", "the staging project is unfrozen"),
        (true, TriState::Yes) => plan.pass("frozen-state", "the staging project is frozen"),
    }
    match (&input.bootstrap_packages, &input.bootstrap_source) {
        (None, _) | (_, None) => plan.unjudged(
            "bootstrap-set",
            "bootstrap-unknown",
            "the bootstrap package set or its source project was not read",
        ),
        (Some(packages), Some(source)) if packages.is_empty() || !valid_name(source) => {
            plan.unjudged(
                "bootstrap-set",
                "bootstrap-unknown",
                "the bootstrap package set is empty or its source is malformed; a human names the set",
            )
        }
        (Some(packages), Some(_)) => {
            let unique: BTreeSet<&String> = packages.iter().collect();
            if unique.len() != packages.len() || packages.len() > MAX_ITEMS {
                plan.unjudged(
                    "bootstrap-set",
                    "bootstrap-unknown",
                    "the bootstrap package set carries duplicates or is oversized",
                );
            } else {
                plan.pass(
                    "bootstrap-set",
                    format!("{} bootstrap packages named from a stated source", packages.len()),
                );
            }
        }
    }
    match (input.staging.building_cells, input.staging.broken_packages) {
        (Some(0), Some(0)) => plan.pass("build-state", "no cell is building and none is broken"),
        (Some(building), Some(broken)) => plan.fail(
            "build-state",
            "build-in-flight",
            format!("{building} cells building and {broken} packages broken; freezing waits"),
        ),
        _ => plan.unjudged(
            "build-state",
            "build-state-unknown",
            "building or broken state was not read",
        ),
    }
    if matches!(input.lock, LockState::Free) {
        plan.steps.push(PlannedStep::TakeStagingLock {
            workflow_project: input.workflow_project.clone(),
        });
    }
    plan.steps.push(PlannedStep::SetFrozenLinks {
        project: input.staging.name.clone(),
    });
    if let (Some(packages), Some(source)) = (&input.bootstrap_packages, &input.bootstrap_source)
        && !packages.is_empty()
    {
        plan.steps.push(PlannedStep::BootstrapCopy {
            from_project: source.clone(),
            to_project: input.staging.name.clone(),
            packages: packages.clone(),
        });
    }
    if matches!(input.lock, LockState::Free) {
        plan.steps.push(PlannedStep::ReleaseStagingLock {
            workflow_project: input.workflow_project.clone(),
        });
    }
    plan.finish()
}

/// Create an adi staging project: project create, meta,
/// frozenlinks, required checks, then register. The meta
/// template and required checks are supplied facts; this
/// module invents neither.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdiCreationInput {
    pub workflow_project: String,
    pub adi_project: String,
    pub lock: LockState,
    /// Projects already in the workflow; `None` unread.
    pub existing_projects: Option<Vec<String>>,
    pub meta_template: Option<String>,
    pub required_checks: Option<Vec<String>>,
}

pub fn plan_adi_creation(input: &AdiCreationInput) -> CompositionPlan {
    let mut plan = PlanBuilder::new(CompositionLeaf::AdiCreation);
    plan.names(&[&input.workflow_project, &input.adi_project]);
    plan.lock(&input.lock);
    let prefix = format!("{}:Staging:adi:", input.workflow_project);
    match input.adi_project.strip_prefix(&prefix) {
        Some(suffix) if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) => plan
            .pass(
                "adi-name",
                "the project names an adi staging of the workflow",
            ),
        _ => plan.unjudged(
            "adi-name",
            "adi-name-unjudged",
            format!(
                "{} is not a {}<number> adi project; a human names the project",
                input.adi_project, prefix
            ),
        ),
    }
    match &input.existing_projects {
        None => plan.unjudged(
            "project-absence",
            "existing-unknown",
            "the workflow project list was not read",
        ),
        Some(existing) if existing.iter().any(|name| name == &input.adi_project) => plan.fail(
            "project-absence",
            "already-exists",
            format!(
                "{} already exists; creation is not repeated",
                input.adi_project
            ),
        ),
        Some(_) => plan.pass("project-absence", "the adi project does not exist yet"),
    }
    match &input.meta_template {
        Some(template) if !template.trim().is_empty() => {
            plan.pass("project-meta", "a meta template is supplied")
        }
        _ => plan.unjudged(
            "project-meta",
            "meta-unknown",
            "no meta template is supplied; a human supplies the project meta",
        ),
    }
    match &input.required_checks {
        Some(checks) if !checks.is_empty() && checks.iter().all(|c| valid_package(c)) => plan.pass(
            "required-checks",
            format!("{} required checks are supplied", checks.len()),
        ),
        _ => plan.unjudged(
            "required-checks",
            "checks-unknown",
            "no required check list is supplied; a human names the checks",
        ),
    }
    if matches!(input.lock, LockState::Free) {
        plan.steps.push(PlannedStep::TakeStagingLock {
            workflow_project: input.workflow_project.clone(),
        });
    }
    plan.steps.push(PlannedStep::CreateProject {
        project: input.adi_project.clone(),
    });
    plan.steps.push(PlannedStep::SetProjectMeta {
        project: input.adi_project.clone(),
    });
    plan.steps.push(PlannedStep::SetFrozenLinks {
        project: input.adi_project.clone(),
    });
    if let Some(checks) = &input.required_checks
        && !checks.is_empty()
    {
        plan.steps.push(PlannedStep::SetRequiredChecks {
            project: input.adi_project.clone(),
            checks: checks.clone(),
        });
    }
    plan.steps.push(PlannedStep::RegisterStaging {
        workflow_project: input.workflow_project.clone(),
        staging: input.adi_project.clone(),
    });
    if matches!(input.lock, LockState::Free) {
        plan.steps.push(PlannedStep::ReleaseStagingLock {
            workflow_project: input.workflow_project.clone(),
        });
    }
    plan.finish()
}

/// Judge which ring projects cleanup may remove. Only a
/// ring read as acceptable, empty, and settled is a
/// cleanup candidate; bootstrap, special, and adi
/// projects are never cleanup candidates here.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupRingsInput {
    pub workflow_project: String,
    pub lock: LockState,
    /// Ring projects as read; `None` was not read.
    pub rings: Option<Vec<StagingSnapshot>>,
}

pub fn plan_cleanup_rings(input: &CleanupRingsInput) -> CompositionPlan {
    let mut plan = PlanBuilder::new(CompositionLeaf::CleanupRings);
    plan.names(&[&input.workflow_project]);
    plan.lock(&input.lock);
    let Some(rings) = &input.rings else {
        plan.unjudged(
            "ring-inventory",
            "rings-unknown",
            "the ring project list was not read",
        );
        return plan.finish();
    };
    if rings.len() > MAX_ITEMS {
        plan.unjudged(
            "ring-inventory",
            "rings-unknown",
            "the ring list is oversized",
        );
        return plan.finish();
    }
    let mut names = BTreeSet::new();
    let mut candidates = Vec::new();
    for ring in rings {
        if !valid_name(&ring.name) || !names.insert(ring.name.clone()) {
            plan.unjudged(
                "ring-inventory",
                "rings-unknown",
                format!("ring name {:?} is malformed or duplicated", ring.name),
            );
            continue;
        }
        match ring.kind {
            StagingKind::Bootstrap => plan.fail(
                "ring-kind",
                "bootstrap-ring",
                format!("{} is the bootstrap ring and is never cleaned up", ring.name),
            ),
            StagingKind::Special | StagingKind::Adi => plan.unjudged(
                "ring-kind",
                "non-ring-project",
                format!("{} is not a ring project; a human judges its cleanup", ring.name),
            ),
            StagingKind::Ring => match (
                ring.state.as_deref(),
                &ring.staged_requests,
                &ring.untracked_requests,
                &ring.obsolete_requests,
                ring.building_cells,
                ring.broken_packages,
            ) {
                (Some("acceptable"), Some(staged), Some(untracked), Some(obsolete), Some(0), Some(0))
                    if staged.is_empty() && untracked.is_empty() && obsolete.is_empty() =>
                {
                    candidates.push(ring.name.clone())
                }
                (Some(_), Some(staged), Some(untracked), Some(obsolete), Some(building), Some(broken)) => {
                    plan.fail(
                        "ring-settled",
                        "ring-not-settled",
                        format!(
                            "{} still holds {} staged, {} untracked, {} obsolete requests, {} building cells, {} broken packages",
                            ring.name,
                            staged.len(),
                            untracked.len(),
                            obsolete.len(),
                            building,
                            broken
                        ),
                    )
                }
                _ => plan.unjudged(
                    "ring-settled",
                    "ring-state-unknown",
                    format!("{} was not fully read; cleanup does not guess", ring.name),
                ),
            },
        }
    }
    if plan.escalate.is_empty() && plan.blocked.is_empty() {
        plan.pass(
            "ring-settled",
            format!(
                "{} ring projects are acceptable, empty, and settled",
                candidates.len()
            ),
        );
    }
    for name in candidates {
        plan.steps
            .push(PlannedStep::DeleteProject { project: name });
    }
    plan.finish()
}

/// One package link inside a staging project, as read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalLink {
    pub package: String,
    /// Project the link points at; `None` was not read.
    pub target_project: Option<String>,
    pub target_package: Option<String>,
    /// Whether the link revision is pinned.
    pub pinned: TriState,
}

/// Judge the local links of a staging project: a local
/// link points inside the same staging project at a
/// pinned revision. Anything else is named, never
/// silently repaired by the judgement.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckLocalLinksInput {
    pub staging: StagingSnapshot,
    /// Links as read; `None` was not read.
    pub links: Option<Vec<LocalLink>>,
}

pub fn plan_check_local_links(input: &CheckLocalLinksInput) -> CompositionPlan {
    let mut plan = PlanBuilder::new(CompositionLeaf::CheckLocalLinks);
    plan.names(&[&input.staging.name]);
    let Some(links) = &input.links else {
        plan.unjudged(
            "link-inventory",
            "links-unknown",
            "the staging link list was not read",
        );
        return plan.finish();
    };
    if links.len() > MAX_ITEMS {
        plan.unjudged(
            "link-inventory",
            "links-unknown",
            "the link list is oversized",
        );
        return plan.finish();
    }
    let mut seen = BTreeSet::new();
    for link in links {
        if !valid_package(&link.package) || !seen.insert(link.package.clone()) {
            plan.unjudged(
                "link-inventory",
                "links-unknown",
                format!("link package {:?} is malformed or duplicated", link.package),
            );
            continue;
        }
        match (&link.target_project, &link.target_package, link.pinned) {
            (Some(project), Some(_), TriState::Yes) if project == &input.staging.name => {}
            (Some(project), Some(_), TriState::Yes) => {
                plan.fail(
                    "link-locality",
                    "link-not-local",
                    format!(
                        "{} links to {project}, outside {}",
                        link.package, input.staging.name
                    ),
                );
                plan.steps.push(PlannedStep::RepairLocalLink {
                    project: input.staging.name.clone(),
                    package: link.package.clone(),
                });
            }
            (Some(_), Some(_), TriState::No) => {
                plan.fail(
                    "link-pinned",
                    "link-unpinned",
                    format!("{} is a local link at an unpinned revision", link.package),
                );
                plan.steps.push(PlannedStep::RepairLocalLink {
                    project: input.staging.name.clone(),
                    package: link.package.clone(),
                });
            }
            _ => plan.unjudged(
                "link-locality",
                "link-unknown",
                format!("the target or pinning of {} was not read", link.package),
            ),
        }
    }
    if plan.escalate.is_empty() && plan.blocked.is_empty() {
        plan.pass(
            "link-locality",
            format!("{} links are local and pinned", links.len()),
        );
    }
    plan.finish()
}

/// One candidate request for select grouping. Resource
/// cost and dependencies are read facts; a pre-sort hint
/// is untrusted data the gates validate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectCandidate {
    pub request: u64,
    pub package: String,
    /// Packages that must validate together with this one.
    pub depends_on: Vec<String>,
    /// Estimated build cost; `None` was not read.
    pub build_minutes: Option<u64>,
    /// Model pre-sort group hint; never authority.
    pub pre_sort_group: Option<String>,
}

/// The resource bound one staging group may consume, so
/// grouping does not waste build capacity or starve it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceBudget {
    pub max_build_minutes: u64,
    pub max_packages: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectGroupingInput {
    pub workflow_project: String,
    pub staging: String,
    pub lock: LockState,
    pub candidates: Vec<SelectCandidate>,
    /// Packages already staged, satisfying dependencies.
    pub already_staged: Option<Vec<String>>,
    pub budget: Option<ResourceBudget>,
}

/// Group candidates for select: dependency closures stay
/// together, each group fits the resource budget, and a
/// closure that alone busts the budget escalates rather
/// than being split. Groups are packed deterministically.
pub fn plan_select_grouping(input: &SelectGroupingInput) -> CompositionPlan {
    let mut plan = PlanBuilder::new(CompositionLeaf::SelectGrouping);
    plan.names(&[&input.workflow_project, &input.staging]);
    plan.lock(&input.lock);
    let Some(budget) = input.budget else {
        plan.unjudged(
            "resource-budget",
            "budget-unknown",
            "no resource budget is supplied; grouping does not invent one",
        );
        return plan.finish();
    };
    if budget.max_build_minutes == 0 || budget.max_packages == 0 {
        plan.unjudged(
            "resource-budget",
            "budget-unknown",
            "the resource budget is zero; a human states a usable bound",
        );
        return plan.finish();
    }
    let Some(already_staged) = &input.already_staged else {
        plan.unjudged(
            "dependency-closure",
            "staged-unknown",
            "the already-staged package set was not read",
        );
        return plan.finish();
    };
    if input.candidates.is_empty() || input.candidates.len() > MAX_ITEMS {
        plan.unjudged(
            "candidate-set",
            "candidates-unknown",
            "the candidate set is empty or oversized",
        );
        return plan.finish();
    }
    let mut by_package: BTreeMap<&str, &SelectCandidate> = BTreeMap::new();
    let mut requests = BTreeSet::new();
    for candidate in &input.candidates {
        if !valid_package(&candidate.package) || candidate.request == 0 {
            plan.unjudged(
                "candidate-set",
                "candidates-unknown",
                format!("candidate {:?} is malformed", candidate.package),
            );
        }
        if by_package.insert(&candidate.package, candidate).is_some() {
            plan.fail(
                "candidate-set",
                "duplicate-package",
                format!(
                    "{} is a candidate twice; one staging validates one version",
                    candidate.package
                ),
            );
        }
        if !requests.insert(candidate.request) {
            plan.fail(
                "candidate-set",
                "duplicate-request",
                format!("request {} is a candidate twice", candidate.request),
            );
        }
        if candidate.build_minutes.is_none() {
            plan.unjudged(
                "resource-cost",
                "cost-unknown",
                format!("the build cost of {} was not read", candidate.package),
            );
        }
    }
    let staged: BTreeSet<&str> = already_staged.iter().map(String::as_str).collect();
    for candidate in &input.candidates {
        for dependency in &candidate.depends_on {
            if !by_package.contains_key(dependency.as_str())
                && !staged.contains(dependency.as_str())
            {
                plan.unjudged(
                    "dependency-closure",
                    "dependency-missing",
                    format!(
                        "{} depends on {dependency}, which is neither a candidate nor already staged",
                        candidate.package
                    ),
                );
            }
        }
    }
    if !plan.escalate.is_empty() || !plan.blocked.is_empty() {
        return plan.finish();
    }
    // Dependency closures as connected components: what
    // must validate together is never split by packing.
    let packages: Vec<&str> = by_package.keys().copied().collect();
    let index: BTreeMap<&str, usize> = packages
        .iter()
        .enumerate()
        .map(|(position, package)| (*package, position))
        .collect();
    let mut parent: Vec<usize> = (0..packages.len()).collect();
    fn root(parent: &mut [usize], mut node: usize) -> usize {
        while parent[node] != node {
            parent[node] = parent[parent[node]];
            node = parent[node];
        }
        node
    }
    for candidate in &input.candidates {
        for dependency in &candidate.depends_on {
            if let Some(&other) = index.get(dependency.as_str()) {
                let (a, b) = (
                    root(&mut parent, index[candidate.package.as_str()]),
                    root(&mut parent, other),
                );
                if a != b {
                    parent[a.max(b)] = a.min(b);
                }
            }
        }
    }
    let mut components: BTreeMap<usize, Vec<&SelectCandidate>> = BTreeMap::new();
    for (position, package) in packages.iter().enumerate() {
        let component = root(&mut parent, position);
        components
            .entry(component)
            .or_default()
            .push(by_package[package]);
    }
    let component_cost = |members: &[&SelectCandidate]| -> u64 {
        members.iter().filter_map(|m| m.build_minutes).sum()
    };
    for members in components.values() {
        let cost = component_cost(members);
        if cost > budget.max_build_minutes || members.len() > budget.max_packages {
            plan.unjudged(
                "resource-budget",
                "closure-over-budget",
                format!(
                    "the closure {} costs {cost} build minutes over {} packages and busts the budget alone; it is not split",
                    members.iter().map(|m| m.package.as_str()).collect::<Vec<_>>().join(", "),
                    members.len()
                ),
            );
        }
    }
    if !plan.escalate.is_empty() {
        return plan.finish();
    }
    plan.pass(
        "dependency-closure",
        format!("{} dependency closures stay together", components.len()),
    );
    // A pre-sort hint is validated, never followed blind:
    // hinted groups must keep closures whole and fit.
    let hinted = input
        .candidates
        .iter()
        .filter(|c| c.pre_sort_group.is_some())
        .count();
    let mut groups: Vec<Vec<&SelectCandidate>> = Vec::new();
    if hinted == input.candidates.len() {
        let mut by_hint: BTreeMap<&str, Vec<&SelectCandidate>> = BTreeMap::new();
        for candidate in &input.candidates {
            by_hint
                .entry(candidate.pre_sort_group.as_deref().unwrap_or_default())
                .or_default()
                .push(candidate);
        }
        for members in components.values() {
            let hints: BTreeSet<&str> = members
                .iter()
                .filter_map(|m| m.pre_sort_group.as_deref())
                .collect();
            if hints.len() > 1 {
                plan.unjudged(
                    "pre-sort-hint",
                    "hint-splits-closure",
                    "the pre-sort hint splits a dependency closure; the hint is data, not authority",
                );
            }
        }
        for (hint, members) in &by_hint {
            let cost = component_cost(members);
            if cost > budget.max_build_minutes || members.len() > budget.max_packages {
                plan.unjudged(
                    "pre-sort-hint",
                    "hint-over-budget",
                    format!(
                        "pre-sort group {hint} costs {cost} build minutes and busts the budget"
                    ),
                );
            }
        }
        if !plan.escalate.is_empty() {
            return plan.finish();
        }
        plan.pass(
            "pre-sort-hint",
            "the pre-sort hint keeps closures whole and fits the budget",
        );
        groups = by_hint.into_values().collect();
    } else if hinted > 0 {
        plan.unjudged(
            "pre-sort-hint",
            "hint-partial",
            "only some candidates carry a pre-sort hint; a human completes or drops it",
        );
        return plan.finish();
    } else {
        // Deterministic first-fit packing, heaviest closure
        // first, so the same snapshot groups the same way.
        let mut closures: Vec<Vec<&SelectCandidate>> = components.into_values().collect();
        closures.sort_by(|a, b| {
            component_cost(b)
                .cmp(&component_cost(a))
                .then_with(|| a[0].package.cmp(&b[0].package))
        });
        for closure in closures {
            let cost = component_cost(&closure);
            let slot = groups.iter_mut().find(|group| {
                component_cost(group) + cost <= budget.max_build_minutes
                    && group.len() + closure.len() <= budget.max_packages
            });
            match slot {
                Some(group) => group.extend(closure),
                None => groups.push(closure),
            }
        }
        plan.pass(
            "pre-sort-hint",
            "no pre-sort hint; grouping is judged from closures and cost",
        );
    }
    plan.pass(
        "resource-budget",
        format!(
            "{} groups fit {} build minutes and {} packages each",
            groups.len(),
            budget.max_build_minutes,
            budget.max_packages
        ),
    );
    for group in groups {
        let mut members = group;
        members.sort_by(|a, b| a.package.cmp(&b.package));
        plan.groups.push(SelectGroup {
            requests: members.iter().map(|m| m.request).collect(),
            packages: members.iter().map(|m| m.package.clone()).collect(),
            build_minutes: component_cost(&members),
        });
        for member in members {
            plan.steps.push(PlannedStep::StageRequest {
                workflow_project: input.workflow_project.clone(),
                staging: input.staging.clone(),
                request: member.request,
            });
        }
    }
    plan.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(name: &str, kind: StagingKind) -> StagingSnapshot {
        StagingSnapshot {
            name: name.to_string(),
            kind,
            state: Some("acceptable".to_string()),
            staged_requests: Some(Vec::new()),
            untracked_requests: Some(Vec::new()),
            obsolete_requests: Some(Vec::new()),
            building_cells: Some(0),
            broken_packages: Some(0),
            missing_checks: Some(Vec::new()),
            failed_checks: Some(Vec::new()),
        }
    }

    fn codes(plan: &CompositionPlan) -> Vec<&str> {
        plan.judgement
            .reasons()
            .iter()
            .map(|r| r.code.as_str())
            .collect()
    }

    #[test]
    fn freeze_plan_names_the_missing_frozenlinks_leaf() {
        let plan = plan_freeze_rebase(&FreezeRebaseInput {
            workflow_project: "openSUSE:Factory".to_string(),
            staging: snapshot("openSUSE:Factory:Staging:A", StagingKind::Ring),
            lock: LockState::Free,
            rebase: false,
            frozen: TriState::No,
            bootstrap_packages: Some(vec!["gcc".to_string()]),
            bootstrap_source: Some("openSUSE:Factory".to_string()),
        });
        assert_eq!(plan.judgement.label(), "blocked");
        assert_eq!(codes(&plan), ["missing-geectl-leaf"]);
        assert!(plan.judgement.steps().iter().any(|step| matches!(
            step.leaf(),
            LeafAvailability::Missing { leaf } if leaf.contains("set_frozen_links")
        )));
    }

    #[test]
    fn freeze_escalates_on_unread_frozen_state_and_blocks_on_hold() {
        let mut input = FreezeRebaseInput {
            workflow_project: "openSUSE:Factory".to_string(),
            staging: snapshot("openSUSE:Factory:Staging:A", StagingKind::Ring),
            lock: LockState::ManualHold {
                user: "alice".to_string(),
            },
            rebase: true,
            frozen: TriState::Unknown,
            bootstrap_packages: None,
            bootstrap_source: None,
        };
        let plan = plan_freeze_rebase(&input);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"frozen-unknown"));
        assert!(codes(&plan).contains(&"manual-hold"));
        input.frozen = TriState::Yes;
        input.bootstrap_packages = Some(vec!["gcc".to_string()]);
        input.bootstrap_source = Some("openSUSE:Factory".to_string());
        let plan = plan_freeze_rebase(&input);
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"manual-hold"));
    }

    #[test]
    fn adi_plan_orders_the_composition_and_names_missing_leaves() {
        let plan = plan_adi_creation(&AdiCreationInput {
            workflow_project: "openSUSE:Factory".to_string(),
            adi_project: "openSUSE:Factory:Staging:adi:12".to_string(),
            lock: LockState::Free,
            existing_projects: Some(vec!["openSUSE:Factory:Staging:A".to_string()]),
            meta_template: Some("<project/>".to_string()),
            required_checks: Some(vec!["openqa".to_string()]),
        });
        assert_eq!(plan.judgement.label(), "blocked");
        assert_eq!(codes(&plan), ["missing-geectl-leaf"]);
        let kinds: Vec<String> = plan
            .judgement
            .steps()
            .iter()
            .map(|step| {
                format!("{step:?}")
                    .split([' ', '{'])
                    .next()
                    .unwrap_or_default()
                    .to_string()
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "TakeStagingLock",
                "CreateProject",
                "SetProjectMeta",
                "SetFrozenLinks",
                "SetRequiredChecks",
                "RegisterStaging",
                "ReleaseStagingLock"
            ]
        );
    }

    #[test]
    fn adi_escalates_without_supplied_meta_or_checks() {
        let plan = plan_adi_creation(&AdiCreationInput {
            workflow_project: "openSUSE:Factory".to_string(),
            adi_project: "openSUSE:Factory:Staging:adi:12".to_string(),
            lock: LockState::Free,
            existing_projects: Some(Vec::new()),
            meta_template: None,
            required_checks: None,
        });
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"meta-unknown"));
        assert!(codes(&plan).contains(&"checks-unknown"));
    }

    #[test]
    fn cleanup_ready_only_for_settled_empty_rings() {
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(vec![snapshot(
                "openSUSE:Factory:Staging:B",
                StagingKind::Ring,
            )]),
        });
        assert_eq!(plan.judgement.label(), "ready");
        assert_eq!(plan.judgement.steps().len(), 1);
    }

    #[test]
    fn cleanup_blocks_busy_ring_and_never_touches_bootstrap() {
        let mut busy = snapshot("openSUSE:Factory:Staging:B", StagingKind::Ring);
        busy.staged_requests = Some(vec![42]);
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(vec![
                busy,
                snapshot("openSUSE:Factory:Ring0", StagingKind::Bootstrap),
            ]),
        });
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"ring-not-settled"));
        assert!(codes(&plan).contains(&"bootstrap-ring"));
        assert!(plan.judgement.steps().is_empty());
    }

    #[test]
    fn cleanup_escalates_on_unread_ring() {
        let mut unread = snapshot("openSUSE:Factory:Staging:B", StagingKind::Ring);
        unread.staged_requests = None;
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(vec![unread]),
        });
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"ring-state-unknown"));
    }

    #[test]
    fn local_links_ready_when_local_and_pinned() {
        let plan = plan_check_local_links(&CheckLocalLinksInput {
            staging: snapshot("openSUSE:Factory:Staging:A", StagingKind::Ring),
            links: Some(vec![LocalLink {
                package: "foo".to_string(),
                target_project: Some("openSUSE:Factory:Staging:A".to_string()),
                target_package: Some("foo".to_string()),
                pinned: TriState::Yes,
            }]),
        });
        assert_eq!(plan.judgement.label(), "ready");
        assert!(plan.judgement.steps().is_empty());
    }

    #[test]
    fn local_links_block_external_and_escalate_unread() {
        let plan = plan_check_local_links(&CheckLocalLinksInput {
            staging: snapshot("openSUSE:Factory:Staging:A", StagingKind::Ring),
            links: Some(vec![
                LocalLink {
                    package: "foo".to_string(),
                    target_project: Some("openSUSE:Factory".to_string()),
                    target_package: Some("foo".to_string()),
                    pinned: TriState::Yes,
                },
                LocalLink {
                    package: "bar".to_string(),
                    target_project: None,
                    target_package: None,
                    pinned: TriState::Unknown,
                },
            ]),
        });
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"link-not-local"));
        assert!(codes(&plan).contains(&"link-unknown"));
    }

    fn candidate(request: u64, package: &str, deps: &[&str], minutes: u64) -> SelectCandidate {
        SelectCandidate {
            request,
            package: package.to_string(),
            depends_on: deps.iter().map(|dep| dep.to_string()).collect(),
            build_minutes: Some(minutes),
            pre_sort_group: None,
        }
    }

    fn select_input(candidates: Vec<SelectCandidate>) -> SelectGroupingInput {
        SelectGroupingInput {
            workflow_project: "openSUSE:Factory".to_string(),
            staging: "openSUSE:Factory:Staging:A".to_string(),
            lock: LockState::Free,
            candidates,
            already_staged: Some(Vec::new()),
            budget: Some(ResourceBudget {
                max_build_minutes: 100,
                max_packages: 10,
            }),
        }
    }

    #[test]
    fn select_keeps_closures_together_within_budget() {
        let plan = plan_select_grouping(&select_input(vec![
            candidate(1, "libfoo", &[], 60),
            candidate(2, "foo", &["libfoo"], 30),
            candidate(3, "bar", &[], 60),
        ]));
        assert_eq!(plan.judgement.label(), "ready");
        assert_eq!(plan.groups.len(), 2);
        let closure = plan
            .groups
            .iter()
            .find(|group| group.packages.contains(&"foo".to_string()))
            .expect("closure group");
        assert_eq!(closure.packages, ["foo", "libfoo"]);
        assert_eq!(closure.build_minutes, 90);
        assert_eq!(plan.judgement.steps().len(), 3);
    }

    #[test]
    fn select_escalates_when_closure_busts_budget_alone() {
        let plan = plan_select_grouping(&select_input(vec![
            candidate(1, "libfoo", &[], 80),
            candidate(2, "foo", &["libfoo"], 80),
        ]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"closure-over-budget"));
        assert!(plan.groups.is_empty());
    }

    #[test]
    fn select_escalates_on_missing_dependency_and_unknown_cost() {
        let mut unknown_cost = candidate(2, "bar", &[], 10);
        unknown_cost.build_minutes = None;
        let plan = plan_select_grouping(&select_input(vec![
            candidate(1, "foo", &["libmissing"], 10),
            unknown_cost,
        ]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"dependency-missing"));
        assert!(codes(&plan).contains(&"cost-unknown"));
    }

    #[test]
    fn select_hint_is_validated_never_authority() {
        let mut a = candidate(1, "libfoo", &[], 10);
        a.pre_sort_group = Some("one".to_string());
        let mut b = candidate(2, "foo", &["libfoo"], 10);
        b.pre_sort_group = Some("two".to_string());
        let plan = plan_select_grouping(&select_input(vec![a, b]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"hint-splits-closure"));
    }

    #[test]
    fn select_accepts_a_hint_that_passes_the_gates() {
        let mut a = candidate(1, "libfoo", &[], 10);
        a.pre_sort_group = Some("one".to_string());
        let mut b = candidate(2, "foo", &["libfoo"], 10);
        b.pre_sort_group = Some("one".to_string());
        let plan = plan_select_grouping(&select_input(vec![a, b]));
        assert_eq!(plan.judgement.label(), "ready");
        assert_eq!(plan.groups.len(), 1);
    }

    #[test]
    fn whole_path_fake_fixture_all_leaves_judge() {
        // One fake workflow snapshot through every leaf:
        // the planner surface composes without a forge.
        let staging = snapshot("openSUSE:Factory:Staging:A", StagingKind::Ring);
        let plans = [
            plan_freeze_rebase(&FreezeRebaseInput {
                workflow_project: "openSUSE:Factory".to_string(),
                staging: staging.clone(),
                lock: LockState::Free,
                rebase: false,
                frozen: TriState::No,
                bootstrap_packages: Some(vec!["gcc".to_string()]),
                bootstrap_source: Some("openSUSE:Factory".to_string()),
            }),
            plan_cleanup_rings(&CleanupRingsInput {
                workflow_project: "openSUSE:Factory".to_string(),
                lock: LockState::Free,
                rings: Some(vec![staging.clone()]),
            }),
            plan_check_local_links(&CheckLocalLinksInput {
                staging,
                links: Some(Vec::new()),
            }),
            plan_select_grouping(&select_input(vec![candidate(1, "foo", &[], 10)])),
        ];
        assert_eq!(plans[0].leaf.label(), "freeze-rebase");
        assert_eq!(plans[1].judgement.label(), "ready");
        assert_eq!(plans[2].judgement.label(), "ready");
        assert_eq!(plans[3].judgement.label(), "ready");
        for plan in &plans {
            assert!(plan.gates.iter().any(|gate| gate.gate == "human-authority"));
            let json = serde_json::to_string(plan).expect("plan serializes");
            let back: CompositionPlan = serde_json::from_str(&json).expect("plan round-trips");
            assert_eq!(&back, plan);
        }
    }
}
