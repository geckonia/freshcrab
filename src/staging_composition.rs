//! Audit-first planning for staging workflow compositions:
//! freeze/rebase, adi staging creation, cleanup-rings and
//! check-local-links judgement, and select grouping.
//!
//! A plan authorizes nothing. It judges a typed snapshot
//! through named gates and returns Ready, Blocked, or
//! Escalate with named reasons and the planned steps. A
//! human executes a Ready plan; accept, decline, and merge
//! stay human decisions outside this module. Every leaf
//! gates the fields it relies on: an unread relied-on field
//! is `None` and escalates, never reading as empty,
//! passing, or free, and an empty judged set escalates
//! like an unread one. The staging target must name a
//! staging project of the workflow: the workflow project
//! itself is never a staging target, whatever kind the
//! caller states. A Ready plan that mutates wraps its
//! steps in the staging lock when the lock reads free, so
//! execution never races a holder appearing after the
//! snapshot. A pre-sort hint from a model is data the
//! grouping gates validate, never authority: a hint that
//! splits a dependency closure or busts the resource
//! budget escalates instead of being followed or repaired.
//!
//! Rules encoded here are the composition shapes named by
//! the staging workflow itself (frozenlinks plus bootstrap
//! copy; project create, meta, frozenlinks, required
//! checks, register) and the snapshot fields the staging
//! read reports. Where a rule would need a threshold, a
//! check list, or a frozen link set this module does not
//! have, it escalates for a human to supply one rather
//! than inventing it. A step whose single typed operation
//! has no geectl leaf yet is named as a missing leaf and
//! blocks the plan: the composition is planned with its
//! full step payloads, never worked around.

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
/// The caller states it; the name must agree with it
/// before any leaf judges the project as that kind.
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
    /// Required checks that have not reported.
    pub missing_checks: Option<Vec<String>>,
    /// Required checks that reported failure.
    pub failed_checks: Option<Vec<String>>,
    /// Checks whose required flag or state was not stated
    /// well enough to judge them passing or failing.
    pub unknown_checks: Option<Vec<String>>,
    /// Reviews the staging still waits for.
    pub missing_reviews: Option<usize>,
}

impl StagingSnapshot {
    /// Carry a geectl staging read into the snapshot shape.
    /// Fields the read did not ask for stay `None`. A check
    /// is failed only when it is stated required and stated
    /// failed; a required or unstated check in any other
    /// unstated state is unknown, never passing.
    pub fn from_geectl(project: &geectl::obs::StagingProject, kind: StagingKind) -> Self {
        let ids = |rows: &Option<Vec<geectl::obs::StagedRequest>>| {
            rows.as_ref()
                .map(|rows| rows.iter().map(|row| row.id).collect())
        };
        let checks = |want: fn(&geectl::obs::StagingCheck) -> bool| {
            project.checks.as_ref().map(|checks| {
                checks
                    .iter()
                    .filter(|check| want(check))
                    .map(|check| check.name.clone())
                    .collect()
            })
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
            failed_checks: checks(|check| {
                check.required == Some(true) && check.state.as_deref() == Some("failure")
            }),
            unknown_checks: checks(|check| {
                check.required != Some(false)
                    && check.state.as_deref() != Some("success")
                    && !(check.required == Some(true) && check.state.as_deref() == Some("failure"))
            }),
            missing_reviews: project.missing_reviews.as_ref().map(Vec::len),
        }
    }
}

/// One frozen link: the package, where it links, and the
/// source revision the freeze pins it at. The frozenlinks
/// document names the package in its linked project, so
/// `package` and `target_package` are one name; a set
/// where they differ cannot be written and escalates.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenLink {
    pub package: String,
    pub target_project: String,
    pub target_package: String,
    pub srcmd5: String,
    pub vrev: Option<String>,
}

/// Carry a planned frozen link into the geectl leaf type.
/// The frozenlinks document names the package in its
/// linked project, so `package` and `target_package` must
/// be one name: an unequal link cannot be written, and
/// the conversion refuses it naming both names instead of
/// silently dropping the local package name.
impl TryFrom<&FrozenLink> for geectl::obs::FrozenLink {
    type Error = String;

    fn try_from(link: &FrozenLink) -> Result<Self, Self::Error> {
        if link.package != link.target_package {
            return Err(format!(
                "frozen link package {} does not name its target package {}; the frozenlinks document carries one package name",
                link.package, link.target_package
            ));
        }
        Ok(geectl::obs::FrozenLink {
            project: link.target_project.clone(),
            package: link.target_package.clone(),
            srcmd5: link.srcmd5.clone(),
            vrev: link.vrev.clone(),
        })
    }
}

/// Whether one planned step has its typed geectl leaf.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum LeafAvailability {
    Existing { leaf: String },
    Missing { leaf: String },
}

/// One planned step, in execution order, carrying the
/// payload its leaf needs. Planning a step performs
/// none of it.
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
        frozen_links: Vec<FrozenLink>,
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
        meta_template: String,
    },
    SetRequiredChecks {
        project: String,
        repository: String,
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
    /// Move a link inside its staging project and pin it
    /// at the stated revision: the desired end state.
    RepairLocalLink {
        project: String,
        package: String,
        target_project: String,
        target_package: String,
        revision: String,
    },
}

impl PlannedStep {
    /// The single typed operation this step needs, and
    /// whether geectl carries it today.
    pub fn leaf(&self) -> LeafAvailability {
        let existing = |leaf: &str| LeafAvailability::Existing {
            leaf: leaf.to_string(),
        };
        match self {
            Self::TakeStagingLock { .. } => existing("geectl obs set_staging_lock"),
            Self::ReleaseStagingLock { .. } => existing("geectl obs clear_staging_lock"),
            Self::SetFrozenLinks { .. } => {
                existing("geectl obs set_frozen_links(project, frozen link set)")
            }
            Self::BootstrapCopy { .. } => existing("geectl obs copy_package"),
            Self::CreateProject { .. } => existing("geectl obs create_project"),
            Self::SetProjectMeta { .. } => existing("geectl obs set_project_meta"),
            Self::SetRequiredChecks { .. } => {
                existing("geectl obs set_staging_required_checks(project, repository, checks)")
            }
            Self::RegisterStaging { .. } => existing("geectl obs register_staging_project"),
            Self::DeleteProject { .. } => existing("geectl obs delete_project"),
            Self::StageRequest { .. } => existing("geectl obs stage_request"),
            Self::RepairLocalLink { .. } => existing(
                "geectl obs set_local_link(project, package, target project/package, pinned revision)",
            ),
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

/// A required-check name the geectl leaf records: the
/// leaf's own judgement mirrored, so a Ready plan never
/// names a check the leaf refuses. Non-blank, bounded,
/// and free of control characters; a slash or whitespace
/// inside the name is the caller's name.
fn valid_required_check(value: &str) -> bool {
    !value.trim().is_empty()
        && value.chars().count() <= 4096
        && !value.chars().any(char::is_control)
}

/// A pinned link revision the geectl `set_local_link`
/// leaf accepts, normalized the way the leaf writes it:
/// parsed by the leaf's own revision shape
/// (`geectl::obs::RevisionSpec`), a revision number or an
/// md5, never a git SHA. None when the stated revision
/// cannot pin a repair.
fn pinned_revision(value: &str) -> Option<String> {
    match geectl::obs::RevisionSpec::parse(value) {
        Ok(geectl::obs::RevisionSpec::Sha(_)) | Err(_) => None,
        Ok(spec) => Some(spec.to_string()),
    }
}

/// A free-form label the snapshot states: a hint group, a
/// lock holder. Non-empty, bounded, and free of control
/// characters.
fn valid_label(value: &str) -> bool {
    !value.trim().is_empty()
        && value.chars().count() <= MAX_NAME_CHARS
        && !value.chars().any(char::is_control)
}

/// The suffix of `{workflow}:Staging:<suffix>`, when the
/// project names a staging project of the workflow.
fn staging_suffix<'a>(workflow: &str, project: &'a str) -> Option<&'a str> {
    project
        .strip_prefix(workflow)?
        .strip_prefix(":Staging:")
        .filter(|suffix| !suffix.is_empty())
}

/// A ring or special staging name: one segment under the
/// workflow staging namespace, never the adi namespace.
fn ring_shape(workflow: &str, project: &str) -> bool {
    staging_suffix(workflow, project)
        .is_some_and(|suffix| !suffix.contains(':') && suffix != "adi" && valid_package(suffix))
}

/// An adi staging name: `{workflow}:Staging:adi:<number>`.
fn adi_shape(workflow: &str, project: &str) -> bool {
    staging_suffix(workflow, project)
        .and_then(|suffix| suffix.strip_prefix("adi:"))
        .is_some_and(|number| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()))
}

/// Any staging project of the workflow, ring, special,
/// or adi. The workflow project itself never matches.
fn staging_shape(workflow: &str, project: &str) -> bool {
    ring_shape(workflow, project) || adi_shape(workflow, project)
}

/// A bootstrap ring name: `{workflow}:Ring<number>`.
fn bootstrap_shape(workflow: &str, project: &str) -> bool {
    project
        .strip_prefix(workflow)
        .and_then(|rest| rest.strip_prefix(":Ring"))
        .is_some_and(|number| !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()))
}

/// Whether the stated kind and the name agree as a
/// staging project of the workflow. Bootstrap projects
/// are workflow infrastructure, never a staging target.
fn relation_ok(workflow: &str, snapshot: &StagingSnapshot) -> bool {
    match snapshot.kind {
        StagingKind::Ring | StagingKind::Special => ring_shape(workflow, &snapshot.name),
        StagingKind::Adi => adi_shape(workflow, &snapshot.name),
        StagingKind::Bootstrap => false,
    }
}

/// Whether a supplied name list is well-formed: bounded,
/// every name valid, no duplicates.
fn name_list_ok(values: &[String], valid: fn(&str) -> bool) -> bool {
    values.len() <= MAX_ITEMS
        && values.iter().all(|value| valid(value))
        && values.iter().collect::<BTreeSet<_>>().len() == values.len()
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
    /// Workflow project whose lock wraps the steps when
    /// the lock read free and the plan mutates.
    lock_wrap: Option<String>,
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
            lock_wrap: None,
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
    /// The staging target must name a staging project of
    /// the workflow, of the kind the caller states. A
    /// mislabelled snapshot escalates here instead of
    /// planning steps against the workflow project.
    fn relation(&mut self, workflow: &str, snapshot: &StagingSnapshot) -> bool {
        if relation_ok(workflow, snapshot) {
            self.pass(
                "staging-relation",
                format!("{} names a staging project of {workflow}", snapshot.name),
            );
            true
        } else {
            self.unjudged(
                "staging-relation",
                "not-staging-project",
                format!(
                    "{} does not name a staging project of {workflow} of the stated kind; a human names the staging project",
                    snapshot.name
                ),
            );
            false
        }
    }
    fn lock(&mut self, workflow: &str, lock: &LockState) {
        match lock {
            LockState::Free => {
                self.lock_wrap = Some(workflow.to_string());
                self.pass("staging-lock", "the staging lock is free");
            }
            LockState::HeldByUs { user } if valid_label(user) => self.pass(
                "staging-lock",
                format!("the staging lock is held by {user} for this work"),
            ),
            LockState::HeldByUs { .. } => self.unjudged(
                "staging-lock",
                "lock-unknown",
                "the staging lock holder was not read",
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
    /// Required-check state the leaf relies on: unread
    /// escalates, unreported or unstated escalates, failed
    /// blocks. Malformed or duplicated check names are
    /// an unread state, never a passing one.
    fn checks(&mut self, snapshot: &StagingSnapshot) {
        let (Some(missing), Some(failed), Some(unknown)) = (
            &snapshot.missing_checks,
            &snapshot.failed_checks,
            &snapshot.unknown_checks,
        ) else {
            self.unjudged(
                "staging-checks",
                "checks-unread",
                format!("required-check state of {} was not read", snapshot.name),
            );
            return;
        };
        let all: Vec<&String> = missing.iter().chain(failed).chain(unknown).collect();
        if all.len() > MAX_ITEMS
            || !all.iter().all(|name| valid_required_check(name))
            || all.iter().collect::<BTreeSet<_>>().len() != all.len()
        {
            self.unjudged(
                "staging-checks",
                "checks-unread",
                format!(
                    "required-check state of {} is malformed or duplicated",
                    snapshot.name
                ),
            );
            return;
        }
        if !failed.is_empty() {
            self.fail(
                "staging-checks",
                "checks-failed",
                format!(
                    "required checks of {} failed: {}",
                    snapshot.name,
                    failed.join(", ")
                ),
            );
        }
        if !missing.is_empty() {
            self.unjudged(
                "staging-checks",
                "checks-missing",
                format!(
                    "required checks of {} have not reported: {}",
                    snapshot.name,
                    missing.join(", ")
                ),
            );
        }
        if !unknown.is_empty() {
            self.unjudged(
                "staging-checks",
                "checks-unknown",
                format!(
                    "required-check state of {} was not stated for: {}",
                    snapshot.name,
                    unknown.join(", ")
                ),
            );
        }
        if failed.is_empty() && missing.is_empty() && unknown.is_empty() {
            self.pass(
                "staging-checks",
                format!("required checks of {} are read and passing", snapshot.name),
            );
        }
    }
    /// The supplied frozen link set, judged as data: it
    /// is never invented, and a malformed set escalates.
    /// True when the set may be planned as a step payload.
    fn frozen_links(&mut self, workflow: &str, frozen_links: &Option<Vec<FrozenLink>>) -> bool {
        let Some(links) = frozen_links else {
            self.unjudged(
                "frozen-links",
                "frozen-links-unknown",
                "the frozen link set was not read; a human supplies it",
            );
            return false;
        };
        let packages: Vec<&String> = links.iter().map(|link| &link.package).collect();
        let well_formed = !links.is_empty()
            && links.len() <= MAX_ITEMS
            && packages.iter().collect::<BTreeSet<_>>().len() == links.len()
            && links.iter().all(|link| {
                valid_package(&link.package)
                    && link.package == link.target_package
                    && link.srcmd5.len() == 32
                    && link.srcmd5.bytes().all(|b| b.is_ascii_hexdigit())
                    && link.vrev.as_deref().is_none_or(|vrev| {
                        !vrev.is_empty()
                            && vrev.bytes().all(|b| b.is_ascii_digit())
                            && vrev.parse::<u64>().is_ok_and(|n| n > 0)
                    })
                    && (link.target_project == workflow
                        || staging_shape(workflow, &link.target_project)
                        || bootstrap_shape(workflow, &link.target_project))
            });
        if well_formed {
            self.pass(
                "frozen-links",
                format!("{} frozen links are supplied", links.len()),
            );
            true
        } else {
            self.unjudged(
                "frozen-links",
                "frozen-links-unknown",
                "the frozen link set is empty, oversized, duplicated, or malformed; a human supplies it",
            );
            false
        }
    }
    fn finish(mut self) -> CompositionPlan {
        // A mutating plan under a free lock takes and
        // releases the lock around its steps, so executing
        // it never races a holder appearing after the
        // snapshot. A plan with no steps mutates nothing
        // and takes no lock.
        if let Some(workflow) = self.lock_wrap.take()
            && !self.steps.is_empty()
        {
            self.steps.insert(
                0,
                PlannedStep::TakeStagingLock {
                    workflow_project: workflow.clone(),
                },
            );
            self.steps.push(PlannedStep::ReleaseStagingLock {
                workflow_project: workflow,
            });
        }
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
    /// The frozen link set to set; `None` was not read.
    pub frozen_links: Option<Vec<FrozenLink>>,
    /// Bootstrap packages to copy; `None` was not read.
    pub bootstrap_packages: Option<Vec<String>>,
    pub bootstrap_source: Option<String>,
}

pub fn plan_freeze_rebase(input: &FreezeRebaseInput) -> CompositionPlan {
    let mut plan = PlanBuilder::new(CompositionLeaf::FreezeRebase);
    plan.names(&[&input.workflow_project, &input.staging.name]);
    let related = plan.relation(&input.workflow_project, &input.staging);
    plan.lock(&input.workflow_project, &input.lock);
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
    let frozen_ok = plan.frozen_links(&input.workflow_project, &input.frozen_links);
    let bootstrap_ok = match (&input.bootstrap_packages, &input.bootstrap_source) {
        (Some(packages), Some(source))
            if !packages.is_empty()
                && name_list_ok(packages, valid_package)
                && source != &input.staging.name
                && (source == &input.workflow_project
                    || staging_shape(&input.workflow_project, source)
                    || bootstrap_shape(&input.workflow_project, source)) =>
        {
            plan.pass(
                "bootstrap-set",
                format!("{} bootstrap packages named from {source}", packages.len()),
            );
            true
        }
        _ => {
            plan.unjudged(
                "bootstrap-set",
                "bootstrap-unknown",
                "the bootstrap package set or its source was not read, is empty, duplicated, oversized, or malformed; a human names the set",
            );
            false
        }
    };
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
    plan.checks(&input.staging);
    if related {
        if frozen_ok && let Some(links) = &input.frozen_links {
            plan.steps.push(PlannedStep::SetFrozenLinks {
                project: input.staging.name.clone(),
                frozen_links: links.clone(),
            });
        }
        if bootstrap_ok
            && let (Some(packages), Some(source)) =
                (&input.bootstrap_packages, &input.bootstrap_source)
        {
            plan.steps.push(PlannedStep::BootstrapCopy {
                from_project: source.clone(),
                to_project: input.staging.name.clone(),
                packages: packages.clone(),
            });
        }
    }
    plan.finish()
}

/// Create an adi staging project: project create, meta,
/// frozenlinks, required checks, then register. The meta
/// template, frozen link set, and required checks are
/// supplied facts; this module invents none of them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdiCreationInput {
    pub workflow_project: String,
    pub adi_project: String,
    pub lock: LockState,
    /// Projects already in the workflow; `None` unread.
    pub existing_projects: Option<Vec<String>>,
    pub meta_template: Option<String>,
    pub frozen_links: Option<Vec<FrozenLink>>,
    pub required_checks: Option<Vec<String>>,
    /// The staging's main repository the checks record on;
    /// `None` was not read.
    pub required_checks_repository: Option<String>,
}

pub fn plan_adi_creation(input: &AdiCreationInput) -> CompositionPlan {
    let mut plan = PlanBuilder::new(CompositionLeaf::AdiCreation);
    plan.names(&[&input.workflow_project, &input.adi_project]);
    plan.lock(&input.workflow_project, &input.lock);
    let related = adi_shape(&input.workflow_project, &input.adi_project);
    if related {
        plan.pass(
            "adi-name",
            "the project names an adi staging of the workflow",
        );
    } else {
        plan.unjudged(
            "adi-name",
            "adi-name-unjudged",
            format!(
                "{} is not a {}:Staging:adi:<number> adi project; a human names the project",
                input.adi_project, input.workflow_project
            ),
        );
    }
    match &input.existing_projects {
        Some(existing) if name_list_ok(existing, valid_name) => {
            if existing.iter().any(|name| name == &input.adi_project) {
                plan.fail(
                    "project-absence",
                    "already-exists",
                    format!(
                        "{} already exists; creation is not repeated",
                        input.adi_project
                    ),
                );
            } else {
                plan.pass("project-absence", "the adi project does not exist yet");
            }
        }
        _ => plan.unjudged(
            "project-absence",
            "existing-unknown",
            "the workflow project list was not read, or is oversized, duplicated, or malformed",
        ),
    }
    let meta_ok = match &input.meta_template {
        Some(template) if !template.trim().is_empty() => {
            plan.pass("project-meta", "a meta template is supplied");
            true
        }
        _ => {
            plan.unjudged(
                "project-meta",
                "meta-unknown",
                "no meta template is supplied; a human supplies the project meta",
            );
            false
        }
    };
    let frozen_ok = plan.frozen_links(&input.workflow_project, &input.frozen_links);
    let checks_shape_ok = matches!(
        &input.required_checks,
        Some(checks) if !checks.is_empty() && name_list_ok(checks, valid_required_check)
    );
    let repository_ok = matches!(
        &input.required_checks_repository,
        Some(repository) if valid_package(repository)
    );
    let checks_ok = if checks_shape_ok && repository_ok {
        let count = input.required_checks.as_ref().map_or(0, Vec::len);
        plan.pass(
            "required-checks",
            format!("{count} required checks are supplied"),
        );
        true
    } else {
        // Name the exact missing or malformed fact: the
        // check list, the repository, or both, so a human
        // is sent to fix the input that is actually wrong.
        let mut missing: Vec<&str> = Vec::new();
        if input.required_checks.is_none() {
            missing.push("no required check list is supplied");
        } else if !checks_shape_ok {
            missing.push("the required check list is empty, duplicated, oversized, or malformed");
        }
        if input.required_checks_repository.is_none() {
            missing.push("the required-check repository was not read");
        } else if !repository_ok {
            missing.push("the required-check repository is malformed");
        }
        plan.unjudged(
            "required-checks",
            "checks-unknown",
            format!(
                "{}; a human names the checks and their repository",
                missing.join("; ")
            ),
        );
        false
    };
    if related {
        plan.steps.push(PlannedStep::CreateProject {
            project: input.adi_project.clone(),
        });
        if meta_ok && let Some(template) = &input.meta_template {
            plan.steps.push(PlannedStep::SetProjectMeta {
                project: input.adi_project.clone(),
                meta_template: template.clone(),
            });
        }
        if frozen_ok && let Some(links) = &input.frozen_links {
            plan.steps.push(PlannedStep::SetFrozenLinks {
                project: input.adi_project.clone(),
                frozen_links: links.clone(),
            });
        }
        if checks_ok
            && let (Some(checks), Some(repository)) =
                (&input.required_checks, &input.required_checks_repository)
        {
            plan.steps.push(PlannedStep::SetRequiredChecks {
                project: input.adi_project.clone(),
                repository: repository.clone(),
                checks: checks.clone(),
            });
        }
        plan.steps.push(PlannedStep::RegisterStaging {
            workflow_project: input.workflow_project.clone(),
            staging: input.adi_project.clone(),
        });
    }
    plan.finish()
}

/// Judge which ring projects cleanup may remove. Only a
/// ring of the workflow read as acceptable, empty,
/// settled, and check-clean is a cleanup candidate;
/// bootstrap, special, and adi projects are never
/// cleanup candidates here.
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
    plan.lock(&input.workflow_project, &input.lock);
    let Some(rings) = &input.rings else {
        plan.unjudged(
            "ring-inventory",
            "rings-unknown",
            "the ring project list was not read",
        );
        return plan.finish();
    };
    if rings.is_empty() || rings.len() > MAX_ITEMS {
        plan.unjudged(
            "ring-inventory",
            "rings-unknown",
            "the ring list is empty or oversized; a human names the rings",
        );
        return plan.finish();
    }
    let mut names = BTreeSet::new();
    let mut candidates = Vec::new();
    let mut related_rings = 0usize;
    let mut relation_failed = false;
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
                format!(
                    "{} is the bootstrap ring and is never cleaned up",
                    ring.name
                ),
            ),
            StagingKind::Special | StagingKind::Adi => plan.unjudged(
                "ring-kind",
                "non-ring-project",
                format!(
                    "{} is not a ring project; a human judges its cleanup",
                    ring.name
                ),
            ),
            StagingKind::Ring if !ring_shape(&input.workflow_project, &ring.name) => {
                relation_failed = true;
                plan.unjudged(
                    "staging-relation",
                    "not-staging-project",
                    format!(
                        "{} does not name a ring staging project of {}; a human names the ring",
                        ring.name, input.workflow_project
                    ),
                )
            }
            StagingKind::Ring => {
                related_rings += 1;
                match (
                    ring.state.as_deref(),
                    &ring.staged_requests,
                    &ring.untracked_requests,
                    &ring.obsolete_requests,
                    ring.building_cells,
                    ring.broken_packages,
                    &ring.missing_checks,
                    &ring.failed_checks,
                    &ring.unknown_checks,
                    ring.missing_reviews,
                ) {
                    (
                        Some(state),
                        Some(staged),
                        Some(untracked),
                        Some(obsolete),
                        Some(building),
                        Some(broken),
                        Some(missing),
                        Some(failed),
                        Some(unknown),
                        Some(reviews),
                    ) if name_list_ok(missing, valid_required_check)
                        && name_list_ok(failed, valid_required_check)
                        && name_list_ok(unknown, valid_required_check) =>
                    {
                        if state == "acceptable"
                            && staged.is_empty()
                            && untracked.is_empty()
                            && obsolete.is_empty()
                            && building == 0
                            && broken == 0
                            && missing.is_empty()
                            && failed.is_empty()
                            && unknown.is_empty()
                            && reviews == 0
                        {
                            candidates.push(ring.name.clone());
                        } else {
                            plan.fail(
                            "ring-settled",
                            "ring-not-settled",
                            format!(
                                "{} is {state} and still holds {} staged, {} untracked, {} obsolete requests, {} building cells, {} broken packages, {} missing, {} failed, {} unknown checks, {} missing reviews",
                                ring.name,
                                staged.len(),
                                untracked.len(),
                                obsolete.len(),
                                building,
                                broken,
                                missing.len(),
                                failed.len(),
                                unknown.len(),
                                reviews
                            ),
                        );
                        }
                    }
                    _ => plan.unjudged(
                        "ring-settled",
                        "ring-state-unknown",
                        format!("{} was not fully read; cleanup does not guess", ring.name),
                    ),
                }
            }
        }
    }
    if !relation_failed && related_rings > 0 {
        plan.pass(
            "staging-relation",
            format!(
                "{related_rings} ring projects name staging projects of {}",
                input.workflow_project
            ),
        );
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
    /// Whether this link is expected to point inside the
    /// staging project. Only expected-local links are
    /// judged; an unstated expectation escalates.
    pub expected_local: TriState,
    /// Project the link points at; `None` was not read.
    pub target_project: Option<String>,
    pub target_package: Option<String>,
    /// Whether the link revision is pinned.
    pub pinned: TriState,
    /// The revision the link currently resolves at;
    /// `None` was not read. A repair pins at this revision.
    pub revision: Option<String>,
}

/// Judge the local links of a staging project: an
/// expected-local link points inside the same staging
/// project at a pinned revision. Anything else is named
/// with the repair end state, never silently repaired
/// by the judgement.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckLocalLinksInput {
    pub workflow_project: String,
    pub staging: StagingSnapshot,
    pub lock: LockState,
    /// Links as read; `None` was not read.
    pub links: Option<Vec<LocalLink>>,
}

pub fn plan_check_local_links(input: &CheckLocalLinksInput) -> CompositionPlan {
    let mut plan = PlanBuilder::new(CompositionLeaf::CheckLocalLinks);
    plan.names(&[&input.workflow_project, &input.staging.name]);
    let related = plan.relation(&input.workflow_project, &input.staging);
    plan.lock(&input.workflow_project, &input.lock);
    plan.checks(&input.staging);
    let Some(links) = &input.links else {
        plan.unjudged(
            "link-inventory",
            "links-unknown",
            "the staging link list was not read",
        );
        return plan.finish();
    };
    if links.is_empty() || links.len() > MAX_ITEMS {
        plan.unjudged(
            "link-inventory",
            "links-unknown",
            "the link list is empty or oversized; a human names the links",
        );
        return plan.finish();
    }
    let mut seen = BTreeSet::new();
    let mut judged = 0usize;
    let mut not_expected = 0usize;
    for link in links {
        if !valid_package(&link.package) || !seen.insert(link.package.clone()) {
            plan.unjudged(
                "link-inventory",
                "links-unknown",
                format!("link package {:?} is malformed or duplicated", link.package),
            );
            continue;
        }
        match link.expected_local {
            TriState::Unknown => {
                plan.unjudged(
                    "link-locality",
                    "link-expectation-unknown",
                    format!(
                        "whether {} is expected to link inside {} was not stated",
                        link.package, input.staging.name
                    ),
                );
                continue;
            }
            TriState::No => {
                not_expected += 1;
                continue;
            }
            TriState::Yes => judged += 1,
        }
        let (Some(target_project), Some(target_package)) =
            (&link.target_project, &link.target_package)
        else {
            plan.unjudged(
                "link-locality",
                "link-unknown",
                format!("the link target of {} was not read", link.package),
            );
            continue;
        };
        if !valid_name(target_project) || !valid_package(target_package) {
            plan.unjudged(
                "link-locality",
                "link-unknown",
                format!("the link target of {} is malformed", link.package),
            );
            continue;
        }
        if link.pinned == TriState::Unknown {
            plan.unjudged(
                "link-pinned",
                "link-unknown",
                format!("whether {} is pinned was not read", link.package),
            );
            continue;
        }
        let local = target_project == &input.staging.name;
        if local && link.pinned == TriState::Yes {
            continue;
        }
        let detail = match (local, link.pinned) {
            (false, TriState::Yes) => format!(
                "{} links to {target_project}, outside {}",
                link.package, input.staging.name
            ),
            (true, TriState::No) => format!(
                "{} links inside {} at an unpinned revision",
                link.package, input.staging.name
            ),
            _ => format!(
                "{} links to {target_project}, outside {}, at an unpinned revision",
                link.package, input.staging.name
            ),
        };
        plan.fail(
            if local {
                "link-pinned"
            } else {
                "link-locality"
            },
            if local {
                "link-unpinned"
            } else {
                "link-not-local"
            },
            detail,
        );
        match link.revision.as_deref().and_then(pinned_revision) {
            Some(revision) if related => {
                plan.steps.push(PlannedStep::RepairLocalLink {
                    project: input.staging.name.clone(),
                    package: link.package.clone(),
                    target_project: input.staging.name.clone(),
                    target_package: target_package.clone(),
                    revision,
                });
            }
            _ if related => plan.unjudged(
                "link-pinned",
                "link-revision-unknown",
                format!(
                    "the revision {} resolves at was not read, or is not a pinned revision number or md5; a repair cannot pin it",
                    link.package
                ),
            ),
            _ => {}
        }
    }
    if plan.escalate.is_empty() && plan.blocked.is_empty() {
        plan.pass(
            "link-locality",
            format!(
                "{judged} expected-local links are local and pinned; {not_expected} links are not expected local"
            ),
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

/// Checked build-minute sum: an overflowing closure is
/// over any budget, never a wrapped small cost.
fn checked_cost<'a>(mut members: impl Iterator<Item = &'a SelectCandidate>) -> Option<u64> {
    members.try_fold(0u64, |sum, member| sum.checked_add(member.build_minutes?))
}

/// Group candidates for select: dependency closures stay
/// together, each group fits the resource budget, and a
/// closure that alone busts the budget escalates rather
/// than being split. Groups are packed deterministically.
pub fn plan_select_grouping(input: &SelectGroupingInput) -> CompositionPlan {
    let mut plan = PlanBuilder::new(CompositionLeaf::SelectGrouping);
    plan.names(&[&input.workflow_project, &input.staging]);
    if staging_shape(&input.workflow_project, &input.staging) {
        plan.pass(
            "staging-relation",
            format!(
                "{} names a staging project of {}",
                input.staging, input.workflow_project
            ),
        );
    } else {
        plan.unjudged(
            "staging-relation",
            "not-staging-project",
            format!(
                "{} does not name a staging project of {}; a human names the staging project",
                input.staging, input.workflow_project
            ),
        );
        plan.lock(&input.workflow_project, &input.lock);
        return plan.finish();
    }
    plan.lock(&input.workflow_project, &input.lock);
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
    if !name_list_ok(already_staged, valid_package) {
        plan.unjudged(
            "dependency-closure",
            "staged-unknown",
            "the already-staged package set is oversized, duplicated, or malformed",
        );
        return plan.finish();
    }
    if input.candidates.is_empty() || input.candidates.len() > MAX_ITEMS {
        plan.unjudged(
            "candidate-set",
            "candidates-unknown",
            "the candidate set is empty or oversized",
        );
        return plan.finish();
    }
    let staged: BTreeSet<&str> = already_staged.iter().map(String::as_str).collect();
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
        if staged.contains(candidate.package.as_str()) {
            plan.fail(
                "candidate-set",
                "already-staged",
                format!(
                    "{} is already staged; it is not staged again",
                    candidate.package
                ),
            );
        }
        if candidate.build_minutes.is_none() {
            plan.unjudged(
                "resource-cost",
                "cost-unknown",
                format!("the build cost of {} was not read", candidate.package),
            );
        }
        if !name_list_ok(&candidate.depends_on, valid_package) {
            plan.unjudged(
                "dependency-closure",
                "dependency-unknown",
                format!(
                    "the dependencies of {} are oversized, duplicated, or malformed",
                    candidate.package
                ),
            );
        }
        if candidate
            .depends_on
            .iter()
            .any(|dep| dep == &candidate.package)
        {
            plan.unjudged(
                "dependency-closure",
                "dependency-unknown",
                format!("{} depends on itself", candidate.package),
            );
        }
        if let Some(hint) = &candidate.pre_sort_group
            && !valid_label(hint)
        {
            plan.unjudged(
                "pre-sort-hint",
                "hint-unknown",
                format!("the pre-sort hint for {} is malformed", candidate.package),
            );
        }
    }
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
    for members in components.values() {
        match checked_cost(members.iter().copied()) {
            Some(cost) if cost <= budget.max_build_minutes && members.len() <= budget.max_packages => {}
            Some(cost) => plan.unjudged(
                "resource-budget",
                "closure-over-budget",
                format!(
                    "the closure {} costs {cost} build minutes over {} packages and busts the budget alone; it is not split",
                    members
                        .iter()
                        .map(|m| m.package.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    members.len()
                ),
            ),
            None => plan.unjudged(
                "resource-budget",
                "closure-over-budget",
                format!(
                    "the closure {} costs more build minutes than the budget can state and busts it alone; it is not split",
                    members
                        .iter()
                        .map(|m| m.package.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ),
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
    let mut groups: Vec<(Vec<&SelectCandidate>, u64)> = Vec::new();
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
            match checked_cost(members.iter().copied()) {
                Some(cost)
                    if cost <= budget.max_build_minutes
                        && members.len() <= budget.max_packages =>
                {
                    groups.push((members.clone(), cost));
                }
                Some(cost) => plan.unjudged(
                    "pre-sort-hint",
                    "hint-over-budget",
                    format!(
                        "pre-sort group {hint} costs {cost} build minutes over {} packages and busts the budget",
                        members.len()
                    ),
                ),
                None => plan.unjudged(
                    "pre-sort-hint",
                    "hint-over-budget",
                    format!(
                        "pre-sort group {hint} costs more build minutes than the budget can state and busts it"
                    ),
                ),
            }
        }
        if !plan.escalate.is_empty() {
            return plan.finish();
        }
        plan.pass(
            "pre-sort-hint",
            "the pre-sort hint keeps closures whole and fits the budget",
        );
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
        // Every closure cost was checked against the budget
        // above, so each one is stated here.
        let mut closures: Vec<(Vec<&SelectCandidate>, u64)> = components
            .into_values()
            .map(|members| {
                let cost = checked_cost(members.iter().copied()).unwrap_or(u64::MAX);
                (members, cost)
            })
            .collect();
        closures.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.0[0].package.cmp(&b.0[0].package))
        });
        for (closure, cost) in closures {
            let slot = groups.iter_mut().find(|(group, group_cost)| {
                group_cost
                    .checked_add(cost)
                    .is_some_and(|total| total <= budget.max_build_minutes)
                    && group.len() + closure.len() <= budget.max_packages
            });
            match slot {
                Some((group, group_cost)) => {
                    *group_cost = group_cost.saturating_add(cost);
                    group.extend(closure);
                }
                None => groups.push((closure, cost)),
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
    for (group, cost) in groups {
        let mut members = group;
        members.sort_by(|a, b| a.package.cmp(&b.package));
        plan.groups.push(SelectGroup {
            requests: members.iter().map(|m| m.request).collect(),
            packages: members.iter().map(|m| m.package.clone()).collect(),
            build_minutes: cost,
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
            unknown_checks: Some(Vec::new()),
            missing_reviews: Some(0),
        }
    }

    fn frozen_link_set() -> Vec<FrozenLink> {
        vec![FrozenLink {
            package: "gcc".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            target_package: "gcc".to_string(),
            srcmd5: "0123456789abcdef0123456789abcdef".to_string(),
            vrev: Some("3".to_string()),
        }]
    }

    fn freeze_input() -> FreezeRebaseInput {
        FreezeRebaseInput {
            workflow_project: "openSUSE:Factory".to_string(),
            staging: snapshot("openSUSE:Factory:Staging:A", StagingKind::Ring),
            lock: LockState::Free,
            rebase: false,
            frozen: TriState::No,
            frozen_links: Some(frozen_link_set()),
            bootstrap_packages: Some(vec!["gcc".to_string()]),
            bootstrap_source: Some("openSUSE:Factory".to_string()),
        }
    }

    fn adi_input() -> AdiCreationInput {
        AdiCreationInput {
            workflow_project: "openSUSE:Factory".to_string(),
            adi_project: "openSUSE:Factory:Staging:adi:12".to_string(),
            lock: LockState::Free,
            existing_projects: Some(vec!["openSUSE:Factory:Staging:A".to_string()]),
            meta_template: Some("<project/>".to_string()),
            frozen_links: Some(frozen_link_set()),
            required_checks: Some(vec!["openqa".to_string()]),
            required_checks_repository: Some("standard".to_string()),
        }
    }

    fn local_link(package: &str) -> LocalLink {
        LocalLink {
            package: package.to_string(),
            expected_local: TriState::Yes,
            target_project: Some("openSUSE:Factory:Staging:A".to_string()),
            target_package: Some(package.to_string()),
            pinned: TriState::Yes,
            revision: Some("7".to_string()),
        }
    }

    fn links_input(links: Vec<LocalLink>) -> CheckLocalLinksInput {
        CheckLocalLinksInput {
            workflow_project: "openSUSE:Factory".to_string(),
            staging: snapshot("openSUSE:Factory:Staging:A", StagingKind::Ring),
            lock: LockState::Free,
            links: Some(links),
        }
    }

    fn codes(plan: &CompositionPlan) -> Vec<&str> {
        plan.judgement
            .reasons()
            .iter()
            .map(|r| r.code.as_str())
            .collect()
    }

    fn step_kinds(plan: &CompositionPlan) -> Vec<String> {
        plan.judgement
            .steps()
            .iter()
            .map(|step| {
                format!("{step:?}")
                    .split([' ', '{'])
                    .next()
                    .unwrap_or_default()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn freeze_plan_is_ready_over_the_frozenlinks_leaf() {
        let plan = plan_freeze_rebase(&freeze_input());
        assert_eq!(plan.judgement.label(), "ready");
        assert!(codes(&plan).is_empty());
        assert_eq!(
            step_kinds(&plan),
            [
                "TakeStagingLock",
                "SetFrozenLinks",
                "BootstrapCopy",
                "ReleaseStagingLock"
            ]
        );
        assert!(plan.judgement.steps().iter().any(|step| matches!(
            step,
            PlannedStep::SetFrozenLinks { frozen_links, .. }
                if frozen_links == &frozen_link_set()
        )));
    }

    #[test]
    fn freeze_escalates_on_unread_frozen_state_and_blocks_on_hold() {
        let mut input = freeze_input();
        input.lock = LockState::ManualHold {
            user: "alice".to_string(),
        };
        input.rebase = true;
        input.frozen = TriState::Unknown;
        input.frozen_links = None;
        input.bootstrap_packages = None;
        input.bootstrap_source = None;
        let plan = plan_freeze_rebase(&input);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"frozen-unknown"));
        assert!(codes(&plan).contains(&"frozen-links-unknown"));
        assert!(codes(&plan).contains(&"bootstrap-unknown"));
        assert!(codes(&plan).contains(&"manual-hold"));
        input.frozen = TriState::Yes;
        input.frozen_links = Some(frozen_link_set());
        input.bootstrap_packages = Some(vec!["gcc".to_string()]);
        input.bootstrap_source = Some("openSUSE:Factory".to_string());
        let plan = plan_freeze_rebase(&input);
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"manual-hold"));
    }

    #[test]
    fn adi_plan_orders_the_composition_and_is_ready() {
        let plan = plan_adi_creation(&adi_input());
        assert_eq!(plan.judgement.label(), "ready");
        assert!(codes(&plan).is_empty());
        assert_eq!(
            step_kinds(&plan),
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
        assert!(plan.judgement.steps().iter().any(|step| matches!(
            step,
            PlannedStep::SetProjectMeta { meta_template, .. } if meta_template == "<project/>"
        )));
        assert!(plan.judgement.steps().iter().any(|step| matches!(
            step,
            PlannedStep::SetFrozenLinks { frozen_links, .. }
                if frozen_links == &frozen_link_set()
        )));
        let leaves: Vec<String> = plan
            .judgement
            .steps()
            .iter()
            .map(|step| match step.leaf() {
                LeafAvailability::Existing { leaf } => leaf,
                LeafAvailability::Missing { leaf } => panic!("missing leaf {leaf}"),
            })
            .collect();
        assert!(leaves.iter().any(|leaf| leaf.contains("set_frozen_links")));
        assert!(
            leaves
                .iter()
                .any(|leaf| leaf.contains("set_staging_required_checks"))
        );
        // The frozen payload converts to the geectl leaf type.
        let converted = geectl::obs::FrozenLink::try_from(&frozen_link_set()[0]).unwrap();
        assert_eq!(converted.project, "openSUSE:Factory");
        assert_eq!(converted.package, "gcc");
        assert_eq!(
            converted.srcmd5, "0123456789abcdef0123456789abcdef",
            "the conversion carries the frozen srcmd5"
        );
        assert_eq!(converted.vrev.as_deref(), Some("3"));
        // A link whose local package name differs from its
        // target package cannot be written: the conversion
        // refuses it naming both names instead of dropping
        // the local name.
        let mut unequal = frozen_link_set()[0].clone();
        unequal.package = "gcc13".to_string();
        let err = geectl::obs::FrozenLink::try_from(&unequal).unwrap_err();
        assert!(err.contains("gcc13"), "{err}");
        assert!(err.contains("gcc"), "{err}");
    }

    #[test]
    fn adi_escalates_without_supplied_meta_checks_or_frozen_links() {
        let mut input = adi_input();
        input.meta_template = None;
        input.frozen_links = None;
        input.required_checks = None;
        let plan = plan_adi_creation(&input);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"meta-unknown"));
        assert!(codes(&plan).contains(&"frozen-links-unknown"));
        assert!(codes(&plan).contains(&"checks-unknown"));
    }

    #[test]
    fn frozen_link_set_malformed_shapes_escalate() {
        // Each malformed branch of the frozen-links gate:
        // a local name differing from the target package, a
        // malformed srcmd5, and a malformed or zero vrev.
        for mutate in [
            |link: &mut FrozenLink| link.package = "gcc13".to_string(),
            |link: &mut FrozenLink| link.srcmd5 = "42".to_string(),
            |link: &mut FrozenLink| link.srcmd5 = "z".repeat(32),
            |link: &mut FrozenLink| link.vrev = Some("x".to_string()),
            |link: &mut FrozenLink| link.vrev = Some("0".to_string()),
        ] {
            let mut input = freeze_input();
            let mut links = frozen_link_set();
            mutate(&mut links[0]);
            input.frozen_links = Some(links);
            let plan = plan_freeze_rebase(&input);
            assert_eq!(plan.judgement.label(), "escalate");
            assert!(codes(&plan).contains(&"frozen-links-unknown"));
            assert!(
                !step_kinds(&plan)
                    .iter()
                    .any(|kind| kind == "SetFrozenLinks"),
                "{:?}",
                step_kinds(&plan)
            );
        }
    }

    #[test]
    fn adi_checks_gate_names_the_repository_fact() {
        // The repository is its own supplied fact: missing
        // or malformed, the escalate detail names the
        // repository, not only the check list.
        for repository in [None, Some("bad name".to_string())] {
            let mut input = adi_input();
            input.required_checks_repository = repository;
            let plan = plan_adi_creation(&input);
            assert_eq!(plan.judgement.label(), "escalate");
            assert!(codes(&plan).contains(&"checks-unknown"));
            let detail = plan
                .judgement
                .reasons()
                .iter()
                .find(|r| r.code == "checks-unknown")
                .map(|r| r.detail.as_str())
                .unwrap_or_default();
            assert!(detail.contains("repository"), "{detail}");
            assert!(
                !step_kinds(&plan)
                    .iter()
                    .any(|kind| kind == "SetRequiredChecks"),
                "{:?}",
                step_kinds(&plan)
            );
        }
        // A check name with a slash, whitespace, or more
        // than 128 characters is the caller's name: the
        // leaf records it, so the plan stays Ready. Blank,
        // control-carrying, and oversized names escalate.
        let mut input = adi_input();
        input.required_checks = Some(vec!["openqa/test suite".to_string(), "x".repeat(200)]);
        let plan = plan_adi_creation(&input);
        assert_eq!(plan.judgement.label(), "ready");
        for checks in [
            vec!["  ".to_string()],
            vec!["open\u{7}qa".to_string()],
            vec!["x".repeat(4097)],
        ] {
            let mut input = adi_input();
            input.required_checks = Some(checks);
            let plan = plan_adi_creation(&input);
            assert_eq!(plan.judgement.label(), "escalate");
            assert!(codes(&plan).contains(&"checks-unknown"));
        }
    }

    #[test]
    fn adi_escalates_on_bad_name_and_blocks_on_existing_project() {
        let mut input = adi_input();
        input.adi_project = "openSUSE:Factory".to_string();
        let plan = plan_adi_creation(&input);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"adi-name-unjudged"));
        assert!(plan.judgement.steps().is_empty());
        let mut input = adi_input();
        input.existing_projects = Some(vec!["openSUSE:Factory:Staging:adi:12".to_string()]);
        let plan = plan_adi_creation(&input);
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"already-exists"));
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
        assert_eq!(
            step_kinds(&plan),
            ["TakeStagingLock", "DeleteProject", "ReleaseStagingLock"]
        );
    }

    #[test]
    fn cleanup_ready_under_our_lock_without_taking_it() {
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::HeldByUs {
                user: "alice".to_string(),
            },
            rings: Some(vec![snapshot(
                "openSUSE:Factory:Staging:B",
                StagingKind::Ring,
            )]),
        });
        assert_eq!(plan.judgement.label(), "ready");
        assert_eq!(step_kinds(&plan), ["DeleteProject"]);
    }

    #[test]
    fn cleanup_blocks_busy_ring_and_never_touches_bootstrap() {
        let mut busy = snapshot("openSUSE:Factory:Staging:B", StagingKind::Ring);
        busy.state = Some("testing".to_string());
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
        let detail = plan
            .judgement
            .reasons()
            .iter()
            .find(|r| r.code == "ring-not-settled")
            .map(|r| r.detail.as_str())
            .unwrap_or_default();
        assert!(detail.contains("is testing"), "{detail}");
    }

    #[test]
    fn cleanup_escalates_on_unread_ring_and_non_ring_kinds() {
        let mut unread = snapshot("openSUSE:Factory:Staging:B", StagingKind::Ring);
        unread.staged_requests = None;
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(vec![unread]),
        });
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"ring-state-unknown"));
        for (name, kind) in [
            ("openSUSE:Factory:Staging:gcc", StagingKind::Special),
            ("openSUSE:Factory:Staging:adi:3", StagingKind::Adi),
        ] {
            let plan = plan_cleanup_rings(&CleanupRingsInput {
                workflow_project: "openSUSE:Factory".to_string(),
                lock: LockState::Free,
                rings: Some(vec![snapshot(name, kind)]),
            });
            assert_eq!(plan.judgement.label(), "escalate", "{name}");
            assert!(codes(&plan).contains(&"non-ring-project"), "{name}");
            assert!(plan.judgement.steps().is_empty(), "{name}");
        }
    }

    #[test]
    fn relation_gate_rejects_the_workflow_project_on_every_leaf() {
        let mut freeze = freeze_input();
        freeze.staging = snapshot("openSUSE:Factory", StagingKind::Ring);
        let plan = plan_freeze_rebase(&freeze);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"not-staging-project"));
        assert!(plan.judgement.steps().is_empty());

        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(vec![snapshot("openSUSE:Factory", StagingKind::Ring)]),
        });
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"not-staging-project"));
        assert!(plan.judgement.steps().is_empty());

        let mut links = links_input(vec![local_link("foo")]);
        links.staging = snapshot("openSUSE:Factory", StagingKind::Ring);
        let plan = plan_check_local_links(&links);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"not-staging-project"));

        let mut select = select_input(vec![candidate(1, "foo", &[], 10)]);
        select.staging = "openSUSE:Factory".to_string();
        let plan = plan_select_grouping(&select);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"not-staging-project"));
        assert!(plan.judgement.steps().is_empty());
        assert!(plan.groups.is_empty());

        // A staging project of another workflow is not a
        // staging project of this one, and a kind that
        // disagrees with the name escalates the same way.
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(vec![snapshot("openSUSE:Leap:Staging:B", StagingKind::Ring)]),
        });
        assert!(codes(&plan).contains(&"not-staging-project"));
        let mut freeze = freeze_input();
        freeze.staging = snapshot("openSUSE:Factory:Staging:adi:3", StagingKind::Ring);
        let plan = plan_freeze_rebase(&freeze);
        assert!(codes(&plan).contains(&"not-staging-project"));
    }

    #[test]
    fn unread_missing_and_failed_checks_never_read_as_passing() {
        let mut ring = snapshot("openSUSE:Factory:Staging:B", StagingKind::Ring);
        ring.missing_checks = None;
        ring.failed_checks = None;
        ring.unknown_checks = None;
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(vec![ring]),
        });
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(plan.judgement.steps().is_empty());

        let mut ring = snapshot("openSUSE:Factory:Staging:B", StagingKind::Ring);
        ring.failed_checks = Some(vec!["openqa".to_string()]);
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(vec![ring]),
        });
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"ring-not-settled"));
        assert!(plan.judgement.steps().is_empty());

        let mut freeze = freeze_input();
        freeze.staging.missing_checks = None;
        let plan = plan_freeze_rebase(&freeze);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"checks-unread"));

        let mut freeze = freeze_input();
        freeze.staging.failed_checks = Some(vec!["openqa".to_string()]);
        let plan = plan_freeze_rebase(&freeze);
        assert!(codes(&plan).contains(&"checks-failed"));

        let mut freeze = freeze_input();
        freeze.staging.missing_checks = Some(vec!["openqa".to_string()]);
        let plan = plan_freeze_rebase(&freeze);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"checks-missing"));

        let mut links = links_input(vec![local_link("foo")]);
        links.staging.unknown_checks = Some(vec!["openqa".to_string()]);
        let plan = plan_check_local_links(&links);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"checks-unknown"));
    }

    #[test]
    fn required_check_names_with_slash_and_space_keep_their_state() {
        // A check name the adi leaf records (`openqa/test
        // suite`) keeps its read state in planning and in
        // ring status: failed blocks as failed, missing and
        // unknown escalate as themselves, never as unread.
        let mut freeze = freeze_input();
        freeze.staging.failed_checks = Some(vec!["openqa/test suite".to_string()]);
        let plan = plan_freeze_rebase(&freeze);
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"checks-failed"));
        assert!(!codes(&plan).contains(&"checks-unread"));

        let mut freeze = freeze_input();
        freeze.staging.missing_checks = Some(vec!["openqa/test suite".to_string()]);
        let plan = plan_freeze_rebase(&freeze);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"checks-missing"));
        assert!(!codes(&plan).contains(&"checks-unread"));

        let mut links = links_input(vec![local_link("foo")]);
        links.staging.unknown_checks = Some(vec!["openqa/test suite".to_string()]);
        let plan = plan_check_local_links(&links);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"checks-unknown"));
        assert!(!codes(&plan).contains(&"checks-unread"));

        let mut ring = snapshot("openSUSE:Factory:Staging:B", StagingKind::Ring);
        ring.failed_checks = Some(vec!["openqa/test suite".to_string()]);
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(vec![ring]),
        });
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"ring-not-settled"));
        assert!(!codes(&plan).contains(&"ring-state-unknown"));

        // A blank check name is still malformed, not a
        // failure the plan can name.
        let mut freeze = freeze_input();
        freeze.staging.failed_checks = Some(vec!["  ".to_string()]);
        let plan = plan_freeze_rebase(&freeze);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"checks-unread"));
    }

    #[test]
    fn from_geectl_carries_reviews_and_unstated_checks_as_unknown() {
        let check =
            |name: &str, state: Option<&str>, required: Option<bool>| geectl::obs::StagingCheck {
                name: name.to_string(),
                state: state.map(str::to_string),
                url: None,
                required,
                short_description: None,
            };
        let project = geectl::obs::StagingProject {
            name: "openSUSE:Factory:Staging:A".to_string(),
            state: Some("acceptable".to_string()),
            staged_requests: Some(Vec::new()),
            untracked_requests: Some(Vec::new()),
            obsolete_requests: Some(Vec::new()),
            missing_reviews: Some(vec![geectl::obs::MissingReview {
                package: "foo".to_string(),
                request: Some(1),
                state: Some("new".to_string()),
                creator: None,
                by_group: Some("factory-staging".to_string()),
                by_user: None,
                by_package: None,
                by_project: None,
            }]),
            building_repositories: Some(Vec::new()),
            broken_packages: Some(Vec::new()),
            missing_checks: Some(Vec::new()),
            checks: Some(vec![
                check("passed", Some("success"), Some(true)),
                check("failed", Some("failure"), Some(true)),
                check("unstated-required", Some("failure"), None),
                check("unstated-state", None, Some(true)),
                check("optional-failed", Some("failure"), Some(false)),
            ]),
        };
        let carried = StagingSnapshot::from_geectl(&project, StagingKind::Ring);
        assert_eq!(carried.failed_checks, Some(vec!["failed".to_string()]));
        assert_eq!(
            carried.unknown_checks,
            Some(vec![
                "unstated-required".to_string(),
                "unstated-state".to_string()
            ])
        );
        assert_eq!(carried.missing_reviews, Some(1));
    }

    #[test]
    fn local_links_ready_when_local_and_pinned() {
        let plan = plan_check_local_links(&links_input(vec![local_link("foo")]));
        assert_eq!(plan.judgement.label(), "ready");
        assert!(plan.judgement.steps().is_empty());
    }

    #[test]
    fn local_links_block_external_and_plan_the_repair_leaf() {
        let mut external = local_link("foo");
        external.target_project = Some("openSUSE:Factory".to_string());
        let plan = plan_check_local_links(&links_input(vec![external]));
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"link-not-local"));
        assert!(!codes(&plan).contains(&"missing-geectl-leaf"));
        assert_eq!(
            step_kinds(&plan),
            ["TakeStagingLock", "RepairLocalLink", "ReleaseStagingLock"]
        );
        assert!(plan.judgement.steps().iter().any(|step| matches!(
            step,
            PlannedStep::RepairLocalLink {
                target_project,
                target_package,
                revision,
                ..
            } if target_project == "openSUSE:Factory:Staging:A"
                && target_package == "foo"
                && revision == "7"
        )));
        assert!(plan.judgement.steps().iter().any(|step| matches!(
            step.leaf(),
            LeafAvailability::Existing { leaf } if leaf.contains("set_local_link")
        )));
    }

    #[test]
    fn local_link_repair_revision_must_pin() {
        // A revision the leaf cannot pin escalates instead
        // of planning an unexecutable repair: a version
        // string, zero, a label, a git SHA, and an empty
        // revision all refuse.
        for revision in [
            "7.1",
            "0",
            "latest",
            "0123456789abcdef0123456789abcdef01234567",
            "",
        ] {
            let mut external = local_link("foo");
            external.target_project = Some("openSUSE:Factory".to_string());
            external.revision = Some(revision.to_string());
            let plan = plan_check_local_links(&links_input(vec![external]));
            assert_eq!(plan.judgement.label(), "escalate", "{revision}");
            assert!(
                codes(&plan).contains(&"link-revision-unknown"),
                "{revision}: {:?}",
                codes(&plan)
            );
            assert!(
                !step_kinds(&plan)
                    .iter()
                    .any(|kind| kind == "RepairLocalLink"),
                "{revision}: {:?}",
                step_kinds(&plan)
            );
        }
        // A pinnable revision plans normalized the way the
        // leaf writes it: leading zeros drop, an uppercase
        // md5 lowercases.
        for (revision, normalized) in [
            ("007", "7"),
            (
                "0123456789ABCDEF0123456789ABCDEF",
                "0123456789abcdef0123456789abcdef",
            ),
        ] {
            let mut external = local_link("foo");
            external.target_project = Some("openSUSE:Factory".to_string());
            external.revision = Some(revision.to_string());
            let plan = plan_check_local_links(&links_input(vec![external]));
            assert_eq!(plan.judgement.label(), "blocked", "{revision}");
            assert!(plan.judgement.steps().iter().any(|step| matches!(
                step,
                PlannedStep::RepairLocalLink { revision, .. } if revision == normalized
            )));
        }
    }

    #[test]
    fn local_links_block_unpinned_and_escalate_unread() {
        let mut unpinned = local_link("foo");
        unpinned.pinned = TriState::No;
        let plan = plan_check_local_links(&links_input(vec![unpinned]));
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"link-unpinned"));
        let detail = plan
            .judgement
            .reasons()
            .iter()
            .find(|r| r.code == "link-unpinned")
            .map(|r| r.detail.as_str())
            .unwrap_or_default();
        assert!(detail.contains("links inside"), "{detail}");

        // External and unpinned states both facts and
        // never calls the link local.
        let mut external = local_link("foo");
        external.target_project = Some("openSUSE:Factory".to_string());
        external.pinned = TriState::No;
        let plan = plan_check_local_links(&links_input(vec![external]));
        let detail = plan
            .judgement
            .reasons()
            .iter()
            .find(|r| r.code == "link-not-local")
            .map(|r| r.detail.as_str())
            .unwrap_or_default();
        assert!(detail.contains("outside"), "{detail}");
        assert!(detail.contains("unpinned"), "{detail}");
        assert!(!detail.contains("is a local link"), "{detail}");

        let mut unread = local_link("bar");
        unread.target_project = None;
        unread.target_package = None;
        unread.pinned = TriState::Unknown;
        let plan = plan_check_local_links(&links_input(vec![unread]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"link-unknown"));
    }

    #[test]
    fn local_links_judge_only_expected_local_links() {
        let mut external = local_link("foo");
        external.expected_local = TriState::No;
        external.target_project = Some("openSUSE:Factory".to_string());
        external.pinned = TriState::No;
        let plan = plan_check_local_links(&links_input(vec![external]));
        assert_eq!(plan.judgement.label(), "ready");

        let mut unstated = local_link("foo");
        unstated.expected_local = TriState::Unknown;
        let plan = plan_check_local_links(&links_input(vec![unstated]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"link-expectation-unknown"));
    }

    #[test]
    fn malformed_secondary_names_escalate() {
        let mut freeze = freeze_input();
        freeze.bootstrap_packages = Some(vec!["bad name".to_string()]);
        let plan = plan_freeze_rebase(&freeze);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"bootstrap-unknown"));

        let mut freeze = freeze_input();
        freeze.bootstrap_source = Some("devel:evil".to_string());
        let plan = plan_freeze_rebase(&freeze);
        assert!(codes(&plan).contains(&"bootstrap-unknown"));

        let mut adi = adi_input();
        adi.required_checks = Some(vec!["openqa".to_string(), "openqa".to_string()]);
        let plan = plan_adi_creation(&adi);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"checks-unknown"));

        let mut adi = adi_input();
        adi.existing_projects = Some(vec!["bad name".to_string()]);
        let plan = plan_adi_creation(&adi);
        assert!(codes(&plan).contains(&"existing-unknown"));

        let mut link = local_link("foo");
        link.target_package = Some(String::new());
        let plan = plan_check_local_links(&links_input(vec![link]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"link-unknown"));

        let mut select = select_input(vec![candidate(1, "foo", &["bad name"], 10)]);
        select.already_staged = Some(vec!["bad name".to_string()]);
        let plan = plan_select_grouping(&select);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"staged-unknown"));

        let plan =
            plan_select_grouping(&select_input(vec![candidate(1, "foo", &["bad name"], 10)]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"dependency-unknown"));

        let plan = plan_select_grouping(&select_input(vec![candidate(1, "foo", &["foo"], 10)]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"dependency-unknown"));
    }

    #[test]
    fn empty_judged_sets_escalate_on_every_leaf() {
        let plan = plan_cleanup_rings(&CleanupRingsInput {
            workflow_project: "openSUSE:Factory".to_string(),
            lock: LockState::Free,
            rings: Some(Vec::new()),
        });
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"rings-unknown"));

        let plan = plan_check_local_links(&links_input(Vec::new()));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"links-unknown"));

        let plan = plan_select_grouping(&select_input(Vec::new()));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"candidates-unknown"));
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
            .find(|group| group.packages.iter().any(|package| package == "foo"))
            .expect("closure group");
        assert_eq!(closure.packages, ["foo", "libfoo"]);
        assert_eq!(closure.build_minutes, 90);
        assert_eq!(
            step_kinds(&plan),
            [
                "TakeStagingLock",
                "StageRequest",
                "StageRequest",
                "StageRequest",
                "ReleaseStagingLock"
            ]
        );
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
    fn select_build_minute_sums_never_wrap() {
        let half = 1u64 << 63;
        let mut input = select_input(vec![
            candidate(1, "libfoo", &[], half),
            candidate(2, "foo", &["libfoo"], half),
        ]);
        input.budget = Some(ResourceBudget {
            max_build_minutes: u64::MAX,
            max_packages: 10,
        });
        let plan = plan_select_grouping(&input);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"closure-over-budget"));
        assert!(plan.groups.is_empty());

        // Unlinked, each closure fits alone; packing must
        // not wrap their sum into one group either.
        let mut input = select_input(vec![
            candidate(1, "foo", &[], half),
            candidate(2, "bar", &[], half),
        ]);
        input.budget = Some(ResourceBudget {
            max_build_minutes: u64::MAX,
            max_packages: 10,
        });
        let plan = plan_select_grouping(&input);
        assert_eq!(plan.judgement.label(), "ready");
        assert_eq!(plan.groups.len(), 2);
        assert!(plan.groups.iter().all(|group| group.build_minutes == half));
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
    fn select_blocks_duplicates_and_already_staged_candidates() {
        let plan = plan_select_grouping(&select_input(vec![
            candidate(1, "foo", &[], 10),
            candidate(1, "foo", &[], 10),
        ]));
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"duplicate-package"));
        assert!(codes(&plan).contains(&"duplicate-request"));

        let mut input = select_input(vec![candidate(1, "foo", &["libfoo"], 10)]);
        input.already_staged = Some(vec!["libfoo".to_string()]);
        let plan = plan_select_grouping(&input);
        assert_eq!(plan.judgement.label(), "ready");

        input.already_staged = Some(vec!["foo".to_string(), "libfoo".to_string()]);
        let plan = plan_select_grouping(&input);
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"already-staged"));
    }

    #[test]
    fn select_escalates_without_a_usable_budget_or_lock() {
        let mut input = select_input(vec![candidate(1, "foo", &[], 10)]);
        input.budget = None;
        let plan = plan_select_grouping(&input);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"budget-unknown"));

        input.budget = Some(ResourceBudget {
            max_build_minutes: 0,
            max_packages: 10,
        });
        let plan = plan_select_grouping(&input);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"budget-unknown"));

        let mut input = select_input(vec![candidate(1, "foo", &[], 10)]);
        input.lock = LockState::Unknown {
            detail: "read failed".to_string(),
        };
        let plan = plan_select_grouping(&input);
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"lock-unknown"));

        input.lock = LockState::HeldByOther {
            user: "bob".to_string(),
            reason: "select".to_string(),
        };
        let plan = plan_select_grouping(&input);
        assert_eq!(plan.judgement.label(), "blocked");
        assert!(codes(&plan).contains(&"lock-held"));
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
    fn select_escalates_on_partial_or_over_budget_hints() {
        let mut a = candidate(1, "foo", &[], 10);
        a.pre_sort_group = Some("one".to_string());
        let plan = plan_select_grouping(&select_input(vec![a, candidate(2, "bar", &[], 10)]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"hint-partial"));

        let mut a = candidate(1, "foo", &[], 80);
        a.pre_sort_group = Some("one".to_string());
        let mut b = candidate(2, "bar", &[], 80);
        b.pre_sort_group = Some("one".to_string());
        let plan = plan_select_grouping(&select_input(vec![a, b]));
        assert_eq!(plan.judgement.label(), "escalate");
        assert!(codes(&plan).contains(&"hint-over-budget"));
    }

    #[test]
    fn whole_path_fake_fixture_all_leaves_judge() {
        // One fake workflow snapshot through every leaf:
        // the planner surface composes without a forge.
        let staging = snapshot("openSUSE:Factory:Staging:A", StagingKind::Ring);
        let plans = [
            plan_freeze_rebase(&FreezeRebaseInput {
                staging: staging.clone(),
                ..freeze_input()
            }),
            plan_adi_creation(&adi_input()),
            plan_cleanup_rings(&CleanupRingsInput {
                workflow_project: "openSUSE:Factory".to_string(),
                lock: LockState::Free,
                rings: Some(vec![staging.clone()]),
            }),
            plan_check_local_links(&CheckLocalLinksInput {
                staging,
                ..links_input(vec![local_link("foo")])
            }),
            plan_select_grouping(&select_input(vec![candidate(1, "foo", &[], 10)])),
        ];
        assert_eq!(plans[0].leaf.label(), "freeze-rebase");
        assert_eq!(plans[0].judgement.label(), "ready");
        assert_eq!(plans[1].leaf.label(), "adi-creation");
        assert_eq!(plans[1].judgement.label(), "ready");
        assert_eq!(plans[2].judgement.label(), "ready");
        assert_eq!(plans[3].judgement.label(), "ready");
        assert_eq!(plans[4].judgement.label(), "ready");
        for plan in &plans {
            assert!(plan.gates.iter().any(|gate| gate.gate == "human-authority"));
            assert!(
                plan.gates
                    .iter()
                    .any(|gate| gate.gate == "staging-relation" || gate.gate == "adi-name")
            );
            let json = serde_json::to_string(plan).expect("plan serializes");
            let back: CompositionPlan = serde_json::from_str(&json).expect("plan round-trips");
            assert_eq!(&back, plan);
        }
    }
}
