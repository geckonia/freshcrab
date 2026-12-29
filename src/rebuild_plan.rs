//! Leaf rebuild-on-dependency-change planner and
//! persistence-gated trigger.
//!
//! A package whose build dependencies changed since its last
//! successful build is stale. OBS marks the whole result cell
//! dirty (marked for re-scheduling, state may already be
//! stale), so a dirty cell carrying a `succeeded` package
//! status is the stale evidence this planner reads. A leaf
//! package — nothing in the same cell build-requires it, proven
//! through geectl's `whatdependson` leaf — is the safe rebuild
//! unit: rebuilding it cascades to nothing in that cell
//! (dependents in other cells or projects are not judged).
//!
//! The plan is capped and fail-closed: foreign or unsettled
//! cells, conflicting duplicate cells, and unread dependent
//! evidence never produce a candidate, and every exclusion is
//! counted in the plan instead of silently dropped.
//!
//! Triggering is persistence-gated: OBS already marks dirty
//! cells for re-scheduling and a dirty cell carries no
//! dirty-since timestamp, so one snapshot proves nothing
//! about duration. A candidate is only trigger-eligible
//! after the same stale leaf is observed in planner output
//! at least [`REBUILD_PERSISTENCE_THRESHOLD_SECS`] apart,
//! recorded in the observation store. The clock is injected
//! into the observation logic (the CLI reads the real clock
//! once per run; there is no operator-facing time override),
//! so the seven-day gate is proven in tests with faked time
//! instead of waited out. Execution is capped per project,
//! dry-run by default, and stops at the first failure.

use crate::credential_policy::SshObsClient;
use crate::dry_run::DryRun;
use crate::live_gate::MayAct;
use geectl::error::GeectlError;
use geectl::obs::{BuildResult, ResultsQuery};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Most leaf rebuilds one project plan lists. The cap bounds
/// the plan (and any future trigger batch) per project.
pub const MAX_LEAF_REBUILDS_PER_PROJECT: usize = 32;

/// Most stale candidates whose dependents are read per
/// project. Bounds the `whatdependson` fan-out; candidates
/// past the scan cap are counted truncated, never assumed
/// leaves.
pub const MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT: usize = 128;

/// How long the same stale leaf must persist in planner
/// output before it is trigger-eligible: seven days.
pub const REBUILD_PERSISTENCE_THRESHOLD_SECS: u64 = 7 * 24 * 60 * 60;

/// Most leaf rebuilds one trigger run fires per project.
/// Bounds the blast radius of a scheduler that left many
/// leaves stale at once; the rest stay eligible for the
/// next run and are counted truncated.
pub const MAX_REBUILD_TRIGGERS_PER_PROJECT: usize = 8;

/// One planned leaf rebuild: a stale succeeded package with no
/// dependents in its cell.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LeafRebuildCandidate {
    /// The swept project.
    pub project: String,
    /// The repository carrying the stale cell.
    pub repository: String,
    /// The architecture carrying the stale cell.
    pub arch: String,
    /// The stale leaf package (multibuild flavor kept).
    pub package: String,
}

/// The dry-run leaf rebuild plan for one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeafRebuildPlan {
    /// The swept project.
    pub project: String,
    /// Always true: the planner triggers nothing.
    pub dry_run: bool,
    /// The cap applied to `candidates`.
    pub cap: usize,
    /// Proven stale leaves, sorted by repository, arch, then
    /// package, at most `cap` entries.
    pub candidates: Vec<LeafRebuildCandidate>,
    /// Stale candidates not listed because the plan cap or the
    /// dependent-check scan cap cut them.
    pub truncated: usize,
    /// Stale candidates excluded because dependents exist in
    /// the cell: not leaves, rebuilding would cascade.
    pub non_leaf: usize,
    /// Cells or statuses that carried no usable evidence:
    /// foreign project, unsettled repository state, or
    /// conflicting duplicate cells for one package.
    pub unproven: usize,
}

/// The stale candidates in one project's build-results matrix,
/// before leaf proof: dirty cells in a settled repository
/// state carrying a `succeeded` status. Every other shape is
/// excluded and, where the evidence is unusable rather than
/// merely not stale, counted unproven. Conflicting duplicates
/// (one package cell both stale-succeeded and anything else)
/// fail closed: excluded and counted unproven.
fn stale_candidates(project: &str, cells: &[BuildResult]) -> (Vec<LeafRebuildCandidate>, usize) {
    // (repository, arch, package) -> stale-succeeded sighting
    // and conflicting sighting. Conflict is order-independent:
    // any sighting of the identity that is not itself
    // stale-succeeded in a settled cell — another status, a
    // clean cell, or an unsettled repository state in the same
    // project — poisons the identity, before or after the
    // stale sighting. Foreign-project cells are not evidence
    // about this project and never poison it.
    let mut seen: BTreeMap<(String, String, String), (bool, bool)> = BTreeMap::new();
    let mut unproven = 0usize;
    for cell in cells {
        if cell.project != project {
            unproven += cell.statuses.len();
            continue;
        }
        let settled = crate::scope::repository_is_settled_evidence(&cell.code);
        for status in &cell.statuses {
            if status.package.is_empty() {
                unproven += 1;
                continue;
            }
            let key = (
                cell.repository.clone(),
                cell.arch.clone(),
                status.package.clone(),
            );
            let entry = seen.entry(key).or_insert((false, false));
            if settled && cell.dirty && status.code == "succeeded" {
                entry.0 = true;
            } else {
                if !settled {
                    unproven += 1;
                }
                entry.1 = true;
            }
        }
    }
    let mut candidates = Vec::new();
    for ((repository, arch, package), (stale, conflict)) in seen {
        if stale && conflict {
            unproven += 1;
        } else if stale {
            candidates.push(LeafRebuildCandidate {
                project: project.to_string(),
                repository,
                arch,
                package,
            });
        }
    }
    (candidates, unproven)
}

/// Plan leaf rebuilds for one project from its build-results
/// matrix, proving leaf status through `dependents` (the
/// reverse-dependency names in the candidate's cell). An empty
/// dependent list proves a leaf; a non-empty list excludes
/// the candidate as non-leaf; an error fails the whole plan —
/// unread evidence never reads as a leaf. At most
/// [`MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT`] candidates are
/// checked and at most `cap` (clamped to
/// [`MAX_LEAF_REBUILDS_PER_PROJECT`]) are listed; the rest are
/// counted truncated.
pub fn plan_leaf_rebuilds(
    project: &str,
    cells: &[BuildResult],
    cap: usize,
    dependents: impl Fn(&LeafRebuildCandidate) -> Result<Vec<String>, GeectlError>,
) -> Result<LeafRebuildPlan, GeectlError> {
    let cap = cap.min(MAX_LEAF_REBUILDS_PER_PROJECT);
    let (stale, unproven) = stale_candidates(project, cells);
    let mut plan = LeafRebuildPlan {
        project: project.to_string(),
        dry_run: true,
        cap,
        candidates: Vec::new(),
        truncated: 0,
        non_leaf: 0,
        unproven,
    };
    for (index, candidate) in stale.into_iter().enumerate() {
        if plan.candidates.len() >= cap || index >= MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT {
            plan.truncated += 1;
            continue;
        }
        if dependents(&candidate)?.is_empty() {
            plan.candidates.push(candidate);
        } else {
            plan.non_leaf += 1;
        }
    }
    Ok(plan)
}

/// The base package of a status name: multibuild flavors
/// travel as `pkg:flavor` and dependents are read for `pkg`.
fn base_package(name: &str) -> &str {
    name.split(':').next().unwrap_or(name)
}

/// Read one project's build results and plan its leaf
/// rebuilds, dry-run only. Credentials are required by the
/// client type (SSH-only policy at construction); every read
/// is a read — results matrix and `whatdependson` — and any
/// read failure fails the plan whole instead of planning on
/// partial evidence.
pub fn sweep_leaf_rebuild_plan(
    obs: &SshObsClient,
    project: &str,
) -> Result<LeafRebuildPlan, GeectlError> {
    let results = crate::error::guarded_geectl(|| {
        obs.results(
            project,
            &ResultsQuery {
                multibuild: true,
                locallink: true,
                ..Default::default()
            },
        )
    })?;
    plan_leaf_rebuilds(
        project,
        &results.results,
        MAX_LEAF_REBUILDS_PER_PROJECT,
        |candidate| {
            let deps = crate::error::guarded_geectl(|| {
                obs.whatdependson(
                    project,
                    &candidate.repository,
                    &candidate.arch,
                    base_package(&candidate.package),
                )
            })?;
            // A self build-requirement is not a dependent leaf
            // blocker: the package rebuilds from itself.
            let base = base_package(&candidate.package);
            Ok(deps
                .into_iter()
                .filter(|dep| dep.name != base && dep.source.as_deref() != Some(base))
                .map(|dep| dep.name)
                .collect())
        },
    )
}

/// One stale leaf sighting history: when the planner first
/// and last listed this exact candidate, and in how many
/// distinct observation runs. Identity is the whole
/// candidate (project, repository, arch, package): the same
/// package in another cell is a different leaf with its own
/// clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebuildObservation {
    /// The stale leaf identity.
    #[serde(flatten)]
    pub candidate: LeafRebuildCandidate,
    /// First planner sighting, epoch seconds.
    pub first_seen_unix: u64,
    /// Latest planner sighting, epoch seconds.
    pub last_seen_unix: u64,
    /// Distinct observation runs that listed the candidate.
    pub observations: u64,
}

/// A stale leaf that has persisted past the threshold and
/// is still listed by the current plan: trigger-eligible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersistentLeaf {
    /// The stale leaf identity.
    #[serde(flatten)]
    pub candidate: LeafRebuildCandidate,
    /// First planner sighting, epoch seconds.
    pub first_seen_unix: u64,
    /// Latest planner sighting, epoch seconds.
    pub last_seen_unix: u64,
    /// `last_seen_unix - first_seen_unix` at eligibility.
    pub age_secs: u64,
    /// Distinct observation runs that listed the candidate.
    pub observations: u64,
}

/// The persisted observation store: every stale leaf sighting
/// not yet resolved or triggered, sorted by candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebuildObservationStore {
    /// Store format version; anything but the current
    /// version refuses instead of guessing.
    pub version: u32,
    /// Sightings, sorted by candidate, one per identity.
    pub observations: Vec<RebuildObservation>,
}

const REBUILD_OBSERVATION_STORE_VERSION: u32 = 1;

/// Most sightings the store holds. The planner caps
/// candidates per project, so this bounds years of
/// incomplete-evidence retention across many projects;
/// past it the run refuses instead of growing without
/// bound, and the operator prunes the state file.
pub const MAX_REBUILD_OBSERVATIONS: usize = 8192;

impl Default for RebuildObservationStore {
    fn default() -> Self {
        RebuildObservationStore {
            version: REBUILD_OBSERVATION_STORE_VERSION,
            observations: Vec::new(),
        }
    }
}

fn valid_candidate(candidate: &LeafRebuildCandidate) -> bool {
    [
        &candidate.project,
        &candidate.repository,
        &candidate.arch,
        &candidate.package,
    ]
    .iter()
    .all(|field| {
        !field.is_empty() && field.trim() == field.as_str() && !field.chars().any(char::is_control)
    })
}

impl RebuildObservationStore {
    /// Fail-closed shape check for a loaded or about-to-save
    /// store: current version, sorted unique identities,
    /// sane timestamps. A store that fails is never repaired
    /// by guessing; the run refuses and triggers nothing.
    pub fn validate(&self) -> Result<(), String> {
        if self.observations.len() > MAX_REBUILD_OBSERVATIONS {
            return Err(format!(
                "rebuild observation store holds {} sightings, past the {} cap",
                self.observations.len(),
                MAX_REBUILD_OBSERVATIONS
            ));
        }
        if self.version != REBUILD_OBSERVATION_STORE_VERSION {
            return Err(format!(
                "rebuild observation store version {} is not supported (expected {})",
                self.version, REBUILD_OBSERVATION_STORE_VERSION
            ));
        }
        let mut previous: Option<&LeafRebuildCandidate> = None;
        for observation in &self.observations {
            if !valid_candidate(&observation.candidate) {
                return Err(format!(
                    "rebuild observation store carries an invalid candidate: {:?}",
                    observation.candidate
                ));
            }
            if observation.first_seen_unix == 0
                || observation.last_seen_unix < observation.first_seen_unix
                || observation.observations == 0
            {
                return Err(format!(
                    "rebuild observation store carries an invalid sighting for {} {} {}: first {} last {} observations {}",
                    observation.candidate.project,
                    observation.candidate.repository,
                    observation.candidate.package,
                    observation.first_seen_unix,
                    observation.last_seen_unix,
                    observation.observations
                ));
            }
            if previous.is_some_and(|prev| prev >= &observation.candidate) {
                return Err(
                    "rebuild observation store is not sorted by unique candidate".to_string(),
                );
            }
            previous = Some(&observation.candidate);
        }
        Ok(())
    }

    /// Record one project plan at `now_unix` (injected clock:
    /// the CLI passes the real epoch, tests fake it) and
    /// return the leaves now trigger-eligible: still listed
    /// by this plan and first seen at least
    /// [`REBUILD_PERSISTENCE_THRESHOLD_SECS`] ago.
    ///
    /// Fail-closed, with no mutation on refusal: an unreadable
    /// clock (`now_unix == 0`), a clock that moved backwards
    /// past a stored sighting for this project, a candidate
    /// from another project, or a duplicate/invalid candidate
    /// all refuse the whole observation. Absent candidates
    /// for this project are forgotten (the leaf resolved)
    /// only on complete evidence — a plan that truncated or
    /// counted unproven cells cannot prove absence, so those
    /// sightings keep their clock but are not eligible until
    /// listed again. Re-observing at the same timestamp does
    /// not inflate the observation count.
    pub fn observe_plan(
        &mut self,
        plan: &LeafRebuildPlan,
        now_unix: u64,
    ) -> Result<Vec<PersistentLeaf>, String> {
        self.validate()?;
        if now_unix == 0 {
            return Err("rebuild observation clock is unreadable (epoch 0)".to_string());
        }
        let mut present: BTreeSet<&LeafRebuildCandidate> = BTreeSet::new();
        for candidate in &plan.candidates {
            if candidate.project != plan.project || !valid_candidate(candidate) {
                return Err(format!(
                    "rebuild plan for {} carries an invalid candidate: {candidate:?}",
                    plan.project
                ));
            }
            if !present.insert(candidate) {
                return Err(format!(
                    "rebuild plan for {} lists a candidate twice: {candidate:?}",
                    plan.project
                ));
            }
        }
        if let Some(backwards) = self
            .observations
            .iter()
            .find(|o| o.candidate.project == plan.project && o.last_seen_unix > now_unix)
        {
            return Err(format!(
                "rebuild observation clock moved backwards for {}: stored last sighting {} is after now {now_unix}",
                plan.project, backwards.last_seen_unix
            ));
        }
        let complete = plan.truncated == 0 && plan.unproven == 0;
        let mut next: Vec<RebuildObservation> = Vec::new();
        for observation in &self.observations {
            if observation.candidate.project != plan.project {
                next.push(observation.clone());
            } else if present.contains(&observation.candidate) {
                let mut updated = observation.clone();
                if now_unix > updated.last_seen_unix {
                    updated.last_seen_unix = now_unix;
                    updated.observations = updated.observations.saturating_add(1);
                }
                next.push(updated);
            } else if !complete {
                next.push(observation.clone());
            }
            // Complete evidence and absent: resolved, forgotten.
        }
        for candidate in &plan.candidates {
            if !self.observations.iter().any(|o| &o.candidate == candidate) {
                next.push(RebuildObservation {
                    candidate: candidate.clone(),
                    first_seen_unix: now_unix,
                    last_seen_unix: now_unix,
                    observations: 1,
                });
            }
        }
        if next.len() > MAX_REBUILD_OBSERVATIONS {
            return Err(format!(
                "rebuild observation store would hold {} sightings, past the {} cap",
                next.len(),
                MAX_REBUILD_OBSERVATIONS
            ));
        }
        next.sort_by(|a, b| a.candidate.cmp(&b.candidate));
        let eligible = next
            .iter()
            .filter(|o| {
                present.contains(&o.candidate)
                    && now_unix - o.first_seen_unix >= REBUILD_PERSISTENCE_THRESHOLD_SECS
            })
            .map(|o| PersistentLeaf {
                candidate: o.candidate.clone(),
                first_seen_unix: o.first_seen_unix,
                last_seen_unix: o.last_seen_unix,
                age_secs: now_unix - o.first_seen_unix,
                observations: o.observations,
            })
            .collect();
        self.observations = next;
        Ok(eligible)
    }

    /// Forget triggered leaves so a later run does not
    /// re-trigger a rebuild already fired; if the leaf is
    /// still stale afterwards it starts a fresh clock.
    pub fn forget(&mut self, candidates: &[LeafRebuildCandidate]) {
        self.observations
            .retain(|o| !candidates.contains(&o.candidate));
    }
}

/// One failed trigger: execution stopped here, later
/// eligible leaves were not attempted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FailedRebuildTrigger {
    /// The leaf whose rebuild trigger failed.
    #[serde(flatten)]
    pub candidate: LeafRebuildCandidate,
    /// The trigger error, verbatim.
    pub error: String,
}

/// The outcome of one project's trigger execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RebuildTriggerReport {
    /// The swept project.
    pub project: String,
    /// True when nothing was triggered (would-trigger only).
    pub dry_run: bool,
    /// The trigger cap applied.
    pub cap: usize,
    /// The persistence threshold applied, seconds.
    pub threshold_secs: u64,
    /// Leaves proven persistent and still stale.
    pub eligible: Vec<PersistentLeaf>,
    /// Leaves whose rebuild was triggered (live only).
    pub triggered: Vec<LeafRebuildCandidate>,
    /// Leaves that would be triggered (dry-run only).
    pub would_trigger: Vec<LeafRebuildCandidate>,
    /// Eligible leaves past the cap, left for the next run.
    pub truncated: usize,
    /// The first trigger failure, when execution stopped.
    pub failed: Option<FailedRebuildTrigger>,
    /// The post-trigger forget-save failure, when triggered
    /// leaves could not be forgotten on disk: the report
    /// still surfaces what fired, and a later live run may
    /// re-trigger those leaves until the store is repaired.
    pub persist_error: Option<String>,
}

/// Execute one project's eligible leaves through `trigger`,
/// capped at `cap` (clamped to
/// [`MAX_REBUILD_TRIGGERS_PER_PROJECT`]). Dry-run never calls
/// `trigger` and lists the would-trigger set instead. Live
/// execution is sequential and stops at the first failure:
/// the failure is reported, later leaves are not attempted,
/// and leaves past the cap are counted truncated either way.
/// Duplicate eligible identities trigger once.
pub fn execute_persistent_rebuilds(
    project: &str,
    eligible: Vec<PersistentLeaf>,
    cap: usize,
    dry_run: bool,
    mut trigger: impl FnMut(&LeafRebuildCandidate) -> Result<(), GeectlError>,
) -> RebuildTriggerReport {
    let cap = cap.min(MAX_REBUILD_TRIGGERS_PER_PROJECT);
    let mut seen: BTreeSet<LeafRebuildCandidate> = BTreeSet::new();
    let eligible: Vec<PersistentLeaf> = eligible
        .into_iter()
        .filter(|leaf| seen.insert(leaf.candidate.clone()))
        .collect();
    let mut report = RebuildTriggerReport {
        project: project.to_string(),
        dry_run,
        cap,
        threshold_secs: REBUILD_PERSISTENCE_THRESHOLD_SECS,
        truncated: eligible.len().saturating_sub(cap),
        eligible,
        triggered: Vec::new(),
        would_trigger: Vec::new(),
        failed: None,
        persist_error: None,
    };
    for leaf in report.eligible.iter().take(cap) {
        if dry_run {
            report.would_trigger.push(leaf.candidate.clone());
            continue;
        }
        match trigger(&leaf.candidate) {
            Ok(()) => report.triggered.push(leaf.candidate.clone()),
            Err(e) => {
                report.failed = Some(FailedRebuildTrigger {
                    candidate: leaf.candidate.clone(),
                    error: e.to_string(),
                });
                break;
            }
        }
    }
    report
}

/// Load the observation store at `path`. A verified-absent
/// file is an empty store (first run); anything present but
/// unreadable, unparsable, or invalid refuses — corrupt
/// persistence evidence never reads as no persistence.
pub fn load_rebuild_observation_store(path: &Path) -> Result<RebuildObservationStore, String> {
    match crate::atomic::verified_state_file_presence(path) {
        Ok(crate::atomic::FilePresence::VerifiedAbsent) => Ok(RebuildObservationStore::default()),
        Ok(crate::atomic::FilePresence::Regular) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                format!(
                    "cannot read rebuild observation store {}: {e}",
                    path.display()
                )
            })?;
            let store: RebuildObservationStore = serde_json::from_str(&text).map_err(|e| {
                format!(
                    "rebuild observation store {} is corrupt: {e}",
                    path.display()
                )
            })?;
            store.validate().map_err(|e| {
                format!("rebuild observation store {} refuses: {e}", path.display())
            })?;
            Ok(store)
        }
        Err(_) => Err(format!(
            "rebuild observation store {} is present but not a readable regular file",
            path.display()
        )),
    }
}

/// Save the observation store atomically (private mode,
/// fsync, rename), validating first.
pub fn save_rebuild_observation_store(
    path: &Path,
    store: &RebuildObservationStore,
) -> Result<(), String> {
    store.validate()?;
    let text = serde_json::to_string_pretty(store)
        .map_err(|e| format!("cannot serialize rebuild observation store: {e}"))?;
    crate::atomic::atomic_write_private(path, &text)
}

/// The state path a run actually reads and writes: dry-run
/// state lands in the shadow fork beside the live store,
/// like every other operator state in this crate.
fn effective_state_path(state_path: &Path, dry_run: bool) -> PathBuf {
    if dry_run {
        crate::dry_run::shadow_path(state_path)
    } else {
        state_path.to_path_buf()
    }
}

/// Sweep each project, record the observations at the real
/// clock (read once for the whole run), persist the store,
/// then trigger the persistence-proven leaves, capped per
/// project. Dry-run triggers nothing and writes only the
/// shadow store (seeded from the live store when the shadow
/// does not exist yet, so the preview judges the real
/// sighting history). Live triggering additionally needs
/// the caller's [`MayAct`] token live: `report_only` and
/// testing keep triggering dry despite `--live`, like
/// cleanup enforcement — sightings still record in the
/// resolved namespace (the live store under `--live`), so
/// the persistence clock accumulates under the brake, but
/// nothing fires. Fail-closed throughout: a state path in
/// the shadow namespace, any sweep, observation, or store
/// failure refuses the whole run before any trigger fires;
/// the store is saved before triggering so a trigger
/// failure keeps the sighting history for the next run,
/// and triggered leaves are forgotten and re-saved per
/// project before the next project triggers.
pub fn trigger_persistent_rebuilds(
    obs: &SshObsClient,
    projects: &[String],
    state_path: &Path,
    dry_run: &DryRun,
    may_act: MayAct,
) -> Result<Vec<RebuildTriggerReport>, String> {
    trigger_persistent_rebuilds_with(
        projects,
        state_path,
        dry_run,
        may_act,
        crate::queue::now_unix(),
        |project| {
            sweep_leaf_rebuild_plan(obs, project)
                .map_err(|e| format!("hygiene rebuild plan failed for {project}: {e}"))
        },
        |candidate, dry| {
            obs.rebuild_package(
                &candidate.project,
                &candidate.repository,
                &candidate.arch,
                &candidate.package,
                &geectl::obs::DryRun::new(dry),
            )
        },
        save_rebuild_observation_store,
    )
}

/// [`trigger_persistent_rebuilds`] with the clock, sweep,
/// trigger, and save injected, so the gate, seeding, and
/// post-trigger persistence behaviour is proven in tests
/// without OBS or a waited-out week.
// One argument per run input and injected seam (clock,
// sweep, trigger, save); the MayAct token is the one mode
// decision beside the dry-run namespace.
#[allow(clippy::too_many_arguments)]
fn trigger_persistent_rebuilds_with(
    projects: &[String],
    state_path: &Path,
    dry_run: &DryRun,
    may_act: MayAct,
    now_unix: u64,
    mut sweep: impl FnMut(&str) -> Result<LeafRebuildPlan, String>,
    mut trigger: impl FnMut(&LeafRebuildCandidate, bool) -> Result<(), GeectlError>,
    mut save: impl FnMut(&Path, &RebuildObservationStore) -> Result<(), String>,
) -> Result<Vec<RebuildTriggerReport>, String> {
    // The state path names the live store in both modes: a
    // `.dry-run` path is the shadow namespace, and a live
    // run pointed at it would trigger on sightings a dry
    // preview accumulated. Refused like every sibling store.
    crate::dry_run::validate_live_path(state_path, "rebuild observation store")?;
    let effective = effective_state_path(state_path, dry_run.enabled());
    let _lock = crate::atomic::guard_lock(&effective)?;
    if dry_run.enabled() {
        // Seed the shadow from the live store under the
        // guard lock already held, through the shared
        // seeding path: a present-but-non-regular live store
        // (dangling symlink, FIFO, directory) refuses
        // instead of previewing empty over state a live run
        // would refuse, and an existing shadow is kept. A
        // corrupt regular live store seeds verbatim and
        // refuses on the load below.
        crate::dry_run::seed_shadow_file(state_path, &effective, false)?;
    }
    let mut store = load_rebuild_observation_store(&effective)?;
    if now_unix == 0 {
        return Err("rebuild observation clock is unreadable (epoch 0)".to_string());
    }
    let mut unique_projects: Vec<&String> = Vec::new();
    for project in projects {
        if !unique_projects.contains(&project) {
            unique_projects.push(project);
        }
    }
    let mut eligible_by_project: Vec<(&String, Vec<PersistentLeaf>)> = Vec::new();
    for project in &unique_projects {
        let plan = sweep(project)?;
        let eligible = store.observe_plan(&plan, now_unix)?;
        eligible_by_project.push((project, eligible));
    }
    save(&effective, &store)?;
    // Triggering is dry unless the token is live and the
    // namespace is the live store: a shadow namespace never
    // fires, whatever token a caller resolved elsewhere.
    let act_dry = dry_run.enabled() || !may_act.may_trigger_rebuilds();
    let mut reports = Vec::new();
    for (project, eligible) in eligible_by_project {
        let mut report = execute_persistent_rebuilds(
            project,
            eligible,
            MAX_REBUILD_TRIGGERS_PER_PROJECT,
            act_dry,
            |candidate| trigger(candidate, act_dry),
        );
        if !report.triggered.is_empty() {
            // Forget this project's triggered leaves and
            // persist before any later project triggers, so
            // a crash or failure between projects cannot
            // re-fire leaves already triggered. A failed
            // forget-save still surfaces the report — what
            // fired is never lost — names the re-trigger
            // risk, and stops the run: firing more leaves
            // that cannot be forgotten only widens it.
            store.forget(&report.triggered);
            if let Err(e) = save(&effective, &store) {
                report.persist_error = Some(format!(
                    "triggered {} rebuild(s) but cannot save the observation store: {e}; \
                     triggered leaves remain eligible in the on-disk store and a later \
                     live run may re-trigger them until the store is repaired",
                    report.triggered.len()
                ));
                reports.push(report);
                break;
            }
        }
        let failed = report.failed.is_some();
        reports.push(report);
        if failed {
            // Stop the whole run at the first failure: later
            // projects are not attempted and their eligible
            // leaves keep their sightings for the next run.
            break;
        }
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::error::ErrorKind;
    use geectl::obs::PackageBuildStatus;

    fn cell(
        project: &str,
        repository: &str,
        code: &str,
        dirty: bool,
        statuses: &[(&str, &str)],
    ) -> BuildResult {
        BuildResult {
            project: project.to_string(),
            repository: repository.to_string(),
            arch: "x86_64".to_string(),
            code: code.to_string(),
            state: code.to_string(),
            dirty,
            details: None,
            statuses: statuses
                .iter()
                .map(|(package, code)| PackageBuildStatus {
                    package: package.to_string(),
                    code: code.to_string(),
                    details: None,
                })
                .collect(),
        }
    }

    fn no_dependents(_: &LeafRebuildCandidate) -> Result<Vec<String>, GeectlError> {
        Ok(Vec::new())
    }

    #[test]
    fn dirty_succeeded_leaf_is_planned_clean_and_failed_are_not() {
        let cells = vec![
            cell(
                "devel:foo",
                "standard",
                "published",
                true,
                &[("leaf", "succeeded"), ("broken", "failed")],
            ),
            cell(
                "devel:foo",
                "other",
                "published",
                false,
                &[("fresh", "succeeded")],
            ),
        ];
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
        assert!(plan.dry_run);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].package, "leaf");
        assert_eq!(plan.truncated, 0);
        assert_eq!(plan.non_leaf, 0);
        assert_eq!(plan.unproven, 0);
    }

    #[test]
    fn non_leaf_and_unread_dependents_never_plan() {
        let cells = vec![cell(
            "devel:foo",
            "standard",
            "published",
            true,
            &[("lib", "succeeded")],
        )];
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, |_| {
            Ok(vec!["consumer".to_string()])
        })
        .unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.non_leaf, 1);
        // Unread dependent evidence fails the plan whole.
        let err = plan_leaf_rebuilds("devel:foo", &cells, 32, |_| {
            Err(GeectlError::new(
                ErrorKind::InternalError,
                "unread".to_string(),
            ))
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InternalError);
    }

    #[test]
    fn foreign_unsettled_and_conflicting_cells_are_unproven() {
        let cells = vec![
            cell(
                "other:project",
                "standard",
                "published",
                true,
                &[("foreign", "succeeded")],
            ),
            cell(
                "devel:foo",
                "standard",
                "scheduling",
                true,
                &[("waiting", "succeeded")],
            ),
            // Same package cell stale-succeeded and clean:
            // conflicting evidence, excluded.
            cell(
                "devel:foo",
                "standard",
                "published",
                true,
                &[("dup", "succeeded")],
            ),
            cell(
                "devel:foo",
                "standard",
                "published",
                false,
                &[("dup", "succeeded")],
            ),
        ];
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.unproven, 3);
    }

    #[test]
    fn plan_cap_and_scan_cap_truncate_with_counts() {
        let statuses: Vec<(String, String)> = (0..40)
            .map(|i| (format!("pkg{i:02}"), "succeeded".to_string()))
            .collect();
        let refs: Vec<(&str, &str)> = statuses
            .iter()
            .map(|(p, c)| (p.as_str(), c.as_str()))
            .collect();
        let cells = vec![cell("devel:foo", "standard", "published", true, &refs)];
        // Cap above the maximum clamps to the maximum.
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 1000, no_dependents).unwrap();
        assert_eq!(plan.cap, MAX_LEAF_REBUILDS_PER_PROJECT);
        assert_eq!(plan.candidates.len(), MAX_LEAF_REBUILDS_PER_PROJECT);
        assert_eq!(plan.truncated, 40 - MAX_LEAF_REBUILDS_PER_PROJECT);
        // A zero cap plans nothing and truncates everything.
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 0, no_dependents).unwrap();
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.truncated, 40);
    }

    #[test]
    fn conflicting_duplicate_poisons_in_either_order() {
        for code in ["failed", "succeeded", "building", "disabled"] {
            for dirty_first in [true, false] {
                let stale = cell(
                    "devel:foo",
                    "standard",
                    "published",
                    true,
                    &[("dup", "succeeded")],
                );
                let other = cell(
                    "devel:foo",
                    "standard",
                    "published",
                    false,
                    &[("dup", code)],
                );
                let cells = if dirty_first {
                    vec![stale, other]
                } else {
                    vec![other, stale]
                };
                let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
                assert!(
                    plan.candidates.is_empty(),
                    "{code} dirty_first={dirty_first}"
                );
                assert_eq!(plan.unproven, 1, "{code} dirty_first={dirty_first}");
            }
        }
        // An unsettled same-project duplicate poisons too, in
        // either order; a foreign duplicate never does.
        let stale = cell(
            "devel:foo",
            "standard",
            "published",
            true,
            &[("dup", "succeeded")],
        );
        let unsettled = cell(
            "devel:foo",
            "standard",
            "scheduling",
            true,
            &[("dup", "succeeded")],
        );
        for cells in [
            vec![stale.clone(), unsettled.clone()],
            vec![unsettled, stale.clone()],
        ] {
            let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
            assert!(plan.candidates.is_empty());
        }
        let foreign = cell(
            "other:project",
            "standard",
            "published",
            false,
            &[("dup", "failed")],
        );
        let plan = plan_leaf_rebuilds("devel:foo", &[foreign, stale], 32, no_dependents).unwrap();
        assert_eq!(plan.candidates.len(), 1);
    }

    #[test]
    fn dependent_check_scan_cap_bounds_fan_out() {
        let statuses: Vec<(String, String)> = (0..200)
            .map(|i| (format!("pkg{i:03}"), "succeeded".to_string()))
            .collect();
        let refs: Vec<(&str, &str)> = statuses
            .iter()
            .map(|(p, c)| (p.as_str(), c.as_str()))
            .collect();
        let cells = vec![cell("devel:foo", "standard", "published", true, &refs)];
        let checks = std::cell::Cell::new(0usize);
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, |_| {
            checks.set(checks.get() + 1);
            Ok(vec!["consumer".to_string()])
        })
        .unwrap();
        assert_eq!(checks.get(), MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT);
        assert_eq!(plan.non_leaf, MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT);
        assert_eq!(plan.truncated, 200 - MAX_LEAF_DEPENDENT_CHECKS_PER_PROJECT);
    }

    #[test]
    fn multibuild_flavor_is_kept_and_base_strips_flavor() {
        assert_eq!(base_package("foo:flavor"), "foo");
        let cells = vec![cell(
            "devel:foo",
            "standard",
            "published",
            true,
            &[("foo:flavor", "succeeded")],
        )];
        let plan = plan_leaf_rebuilds("devel:foo", &cells, 32, no_dependents).unwrap();
        assert_eq!(plan.candidates[0].package, "foo:flavor");
    }

    fn plan_with(project: &str, packages: &[&str]) -> LeafRebuildPlan {
        LeafRebuildPlan {
            project: project.to_string(),
            dry_run: true,
            cap: MAX_LEAF_REBUILDS_PER_PROJECT,
            candidates: packages
                .iter()
                .map(|package| LeafRebuildCandidate {
                    project: project.to_string(),
                    repository: "standard".to_string(),
                    arch: "x86_64".to_string(),
                    package: package.to_string(),
                })
                .collect(),
            truncated: 0,
            non_leaf: 0,
            unproven: 0,
        }
    }

    #[test]
    fn fake_time_proves_persistence_at_exactly_seven_days() {
        // The injected clock fakes the seven days: no waiting,
        // and no eligibility one second early.
        let t0 = 1_700_000_000;
        let mut store = RebuildObservationStore::default();
        let plan = plan_with("devel:foo", &["leaf"]);
        assert!(store.observe_plan(&plan, t0).unwrap().is_empty());
        assert!(
            store
                .observe_plan(&plan, t0 + REBUILD_PERSISTENCE_THRESHOLD_SECS - 1)
                .unwrap()
                .is_empty()
        );
        let eligible = store
            .observe_plan(&plan, t0 + REBUILD_PERSISTENCE_THRESHOLD_SECS)
            .unwrap();
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].candidate.package, "leaf");
        assert_eq!(eligible[0].first_seen_unix, t0);
        assert_eq!(eligible[0].age_secs, REBUILD_PERSISTENCE_THRESHOLD_SECS);
        assert_eq!(eligible[0].observations, 3);
        // Same-timestamp re-observation does not inflate counts.
        let eligible = store
            .observe_plan(&plan, t0 + REBUILD_PERSISTENCE_THRESHOLD_SECS)
            .unwrap();
        assert_eq!(eligible[0].observations, 3);
    }

    #[test]
    fn resolved_leaf_forgets_its_clock_incomplete_plan_keeps_it() {
        let t0 = 1_700_000_000;
        let later = t0 + REBUILD_PERSISTENCE_THRESHOLD_SECS;
        let mut store = RebuildObservationStore::default();
        store
            .observe_plan(&plan_with("devel:foo", &["leaf"]), t0)
            .unwrap();
        // Complete evidence without the leaf: resolved.
        store
            .observe_plan(&plan_with("devel:foo", &[]), t0 + 60)
            .unwrap();
        assert!(store.observations.is_empty());
        // Reappearing later starts a fresh clock, not eligible.
        assert!(
            store
                .observe_plan(&plan_with("devel:foo", &["leaf"]), later)
                .unwrap()
                .is_empty()
        );
        // Incomplete evidence (truncated) cannot prove absence:
        // the sighting survives and eligibility lands when the
        // leaf is listed again past the threshold.
        let mut incomplete = plan_with("devel:foo", &[]);
        incomplete.truncated = 1;
        store.observe_plan(&incomplete, later + 60).unwrap();
        assert_eq!(store.observations.len(), 1);
        let eligible = store
            .observe_plan(
                &plan_with("devel:foo", &["leaf"]),
                later + REBUILD_PERSISTENCE_THRESHOLD_SECS,
            )
            .unwrap();
        assert_eq!(eligible.len(), 1);
        // Another project's plan never touches this clock.
        store
            .observe_plan(
                &plan_with("devel:bar", &[]),
                later + REBUILD_PERSISTENCE_THRESHOLD_SECS,
            )
            .unwrap();
        assert_eq!(store.observations.len(), 1);
    }

    #[test]
    fn observation_refusals_mutate_nothing() {
        let t0 = 1_700_000_000;
        let mut store = RebuildObservationStore::default();
        store
            .observe_plan(&plan_with("devel:foo", &["leaf"]), t0)
            .unwrap();
        let before = store.clone();
        // Unreadable and backwards clocks refuse.
        assert!(
            store
                .observe_plan(&plan_with("devel:foo", &["leaf"]), 0)
                .is_err()
        );
        assert!(
            store
                .observe_plan(&plan_with("devel:foo", &["leaf"]), t0 - 1)
                .is_err()
        );
        // Foreign and duplicate candidates refuse.
        let mut foreign = plan_with("devel:foo", &["leaf"]);
        foreign.candidates[0].project = "devel:bar".to_string();
        assert!(store.observe_plan(&foreign, t0 + 1).is_err());
        let duplicate = plan_with("devel:foo", &["leaf", "leaf"]);
        assert!(store.observe_plan(&duplicate, t0 + 1).is_err());
        assert_eq!(store, before);
    }

    #[test]
    fn trigger_execution_is_capped_dry_run_and_stops_on_failure() {
        let t0 = 1_700_000_000;
        let packages: Vec<String> = (0..12).map(|i| format!("pkg{i:02}")).collect();
        let refs: Vec<&str> = packages.iter().map(String::as_str).collect();
        let mut store = RebuildObservationStore::default();
        store
            .observe_plan(&plan_with("devel:foo", &refs), t0)
            .unwrap();
        let eligible = store
            .observe_plan(
                &plan_with("devel:foo", &refs),
                t0 + REBUILD_PERSISTENCE_THRESHOLD_SECS,
            )
            .unwrap();
        assert_eq!(eligible.len(), 12);
        // Dry-run: trigger closure never called, cap applied.
        let calls = std::cell::Cell::new(0usize);
        let report = execute_persistent_rebuilds("devel:foo", eligible.clone(), 1000, true, |_| {
            calls.set(calls.get() + 1);
            Ok(())
        });
        assert_eq!(calls.get(), 0);
        assert_eq!(report.cap, MAX_REBUILD_TRIGGERS_PER_PROJECT);
        assert_eq!(report.would_trigger.len(), MAX_REBUILD_TRIGGERS_PER_PROJECT);
        assert_eq!(report.truncated, 12 - MAX_REBUILD_TRIGGERS_PER_PROJECT);
        assert!(report.triggered.is_empty());
        // Live: sequential, stops at the first failure.
        let report = execute_persistent_rebuilds("devel:foo", eligible, 8, false, |c| {
            if c.package == "pkg02" {
                Err(GeectlError::new(
                    ErrorKind::InternalError,
                    "boom".to_string(),
                ))
            } else {
                Ok(())
            }
        });
        assert_eq!(report.triggered.len(), 2);
        assert_eq!(report.failed.as_ref().unwrap().candidate.package, "pkg02");
        assert!(report.failed.as_ref().unwrap().error.contains("boom"));
    }

    #[test]
    fn observation_store_round_trips_and_corruption_refuses() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("rebuild-observations.json");
        // Absent is an empty store; saved sightings reload.
        assert_eq!(
            load_rebuild_observation_store(&path).unwrap(),
            RebuildObservationStore::default()
        );
        let mut store = RebuildObservationStore::default();
        store
            .observe_plan(&plan_with("devel:foo", &["leaf"]), 1_700_000_000)
            .unwrap();
        save_rebuild_observation_store(&path, &store).unwrap();
        assert_eq!(load_rebuild_observation_store(&path).unwrap(), store);
        // Corrupt bytes and an unknown version refuse, never
        // read as empty persistence evidence.
        std::fs::write(&path, "{not json").unwrap();
        assert!(load_rebuild_observation_store(&path).is_err());
        std::fs::write(&path, r#"{"version":99,"observations":[]}"#).unwrap();
        assert!(load_rebuild_observation_store(&path).is_err());
        // Dry-run state is the shadow fork, never the live path.
        assert_eq!(
            effective_state_path(&path, true),
            dir.path().join("rebuild-observations.json.dry-run")
        );
        assert_eq!(effective_state_path(&path, false), path);
    }

    fn gate_token(report_only: bool, dry: bool, testing: bool) -> (DryRun, MayAct) {
        let config = crate::config::Config {
            report_only,
            ..crate::config::Config::default()
        };
        let dry_run = DryRun::new(dry);
        let may_act = MayAct::resolve(&config, &dry_run, testing);
        (dry_run, may_act)
    }

    fn aged_store(path: &Path, projects: &[&str], t0: u64) {
        let mut store = RebuildObservationStore::default();
        for project in projects {
            store
                .observe_plan(&plan_with(project, &["leaf"]), t0)
                .unwrap();
        }
        save_rebuild_observation_store(path, &store).unwrap();
    }

    #[test]
    fn report_only_and_testing_keep_triggering_dry_despite_live() {
        // The enforce sibling's brake, for rebuilds: --live
        // under report_only (the default) or testing lists
        // would-trigger leaves and fires nothing, while the
        // sighting still records in the live store so the
        // persistence clock accumulates under the brake.
        let t0 = 1_700_000_000;
        let now = t0 + REBUILD_PERSISTENCE_THRESHOLD_SECS;
        for (report_only, testing) in [(true, false), (false, true)] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("rebuild-observations.json");
            aged_store(&path, &["devel:foo"], t0);
            let (dry_run, may_act) = gate_token(report_only, false, testing);
            let calls = std::cell::Cell::new(0usize);
            let reports = trigger_persistent_rebuilds_with(
                &["devel:foo".to_string()],
                &path,
                &dry_run,
                may_act,
                now,
                |project| Ok(plan_with(project, &["leaf"])),
                |_, _| {
                    calls.set(calls.get() + 1);
                    Ok(())
                },
                save_rebuild_observation_store,
            )
            .unwrap();
            assert_eq!(
                calls.get(),
                0,
                "report_only={report_only} testing={testing}"
            );
            assert_eq!(reports.len(), 1);
            assert!(reports[0].dry_run);
            assert_eq!(reports[0].would_trigger.len(), 1);
            assert!(reports[0].triggered.is_empty());
            assert!(reports[0].persist_error.is_none());
            // Recorded live, not forgotten, no shadow fork.
            assert_eq!(
                load_rebuild_observation_store(&path)
                    .unwrap()
                    .observations
                    .len(),
                1
            );
            assert!(!effective_state_path(&path, true).exists());
        }
    }

    #[test]
    fn shadow_state_path_refuses_in_both_modes_before_any_sweep() {
        // A live run pointed at x.dry-run would trigger on
        // preview sightings; a dry run pointed there would
        // alias the namespaces. Both refuse up front.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("rebuild-observations.json.dry-run");
        for dry in [true, false] {
            let (dry_run, may_act) = gate_token(false, dry, false);
            let sweeps = std::cell::Cell::new(0usize);
            let err = trigger_persistent_rebuilds_with(
                &["devel:foo".to_string()],
                &path,
                &dry_run,
                may_act,
                1_700_000_000,
                |project| {
                    sweeps.set(sweeps.get() + 1);
                    Ok(plan_with(project, &["leaf"]))
                },
                |_, _| Ok(()),
                save_rebuild_observation_store,
            )
            .unwrap_err();
            assert!(err.contains(".dry-run"), "{err}");
            assert_eq!(sweeps.get(), 0);
        }
    }

    #[test]
    fn dry_run_seeding_refuses_non_regular_live_and_seeds_regular() {
        let t0 = 1_700_000_000;
        let now = t0 + REBUILD_PERSISTENCE_THRESHOLD_SECS;
        // Dangling symlink and directory live stores refuse
        // instead of previewing empty; no shadow is created.
        for kind in ["dangling", "directory"] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("rebuild-observations.json");
            if kind == "dangling" {
                std::os::unix::fs::symlink(dir.path().join("missing"), &path).unwrap();
            } else {
                std::fs::create_dir(&path).unwrap();
            }
            let (dry_run, may_act) = gate_token(false, true, false);
            let sweeps = std::cell::Cell::new(0usize);
            let err = trigger_persistent_rebuilds_with(
                &["devel:foo".to_string()],
                &path,
                &dry_run,
                may_act,
                now,
                |project| {
                    sweeps.set(sweeps.get() + 1);
                    Ok(plan_with(project, &["leaf"]))
                },
                |_, _| Ok(()),
                save_rebuild_observation_store,
            )
            .unwrap_err();
            assert!(!err.is_empty(), "{kind}");
            assert_eq!(sweeps.get(), 0, "{kind}");
            assert!(!effective_state_path(&path, true).exists(), "{kind}");
        }
        // Corrupt regular live store seeds verbatim and
        // refuses on load, before any sweep.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("rebuild-observations.json");
        std::fs::write(&path, "{not json").unwrap();
        let (dry_run, may_act) = gate_token(false, true, false);
        let err = trigger_persistent_rebuilds_with(
            &["devel:foo".to_string()],
            &path,
            &dry_run,
            may_act,
            now,
            |project| Ok(plan_with(project, &["leaf"])),
            |_, _| Ok(()),
            save_rebuild_observation_store,
        )
        .unwrap_err();
        assert!(err.contains("corrupt"), "{err}");
        // Regular aged live store seeds the shadow: the
        // preview judges the real sighting history, the
        // live file is untouched, nothing fires.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("rebuild-observations.json");
        aged_store(&path, &["devel:foo"], t0);
        let live_before = std::fs::read(&path).unwrap();
        let (dry_run, may_act) = gate_token(false, true, false);
        let calls = std::cell::Cell::new(0usize);
        let reports = trigger_persistent_rebuilds_with(
            &["devel:foo".to_string()],
            &path,
            &dry_run,
            may_act,
            now,
            |project| Ok(plan_with(project, &["leaf"])),
            |_, _| {
                calls.set(calls.get() + 1);
                Ok(())
            },
            save_rebuild_observation_store,
        )
        .unwrap();
        assert_eq!(calls.get(), 0);
        assert_eq!(reports[0].would_trigger.len(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), live_before);
        let shadow = effective_state_path(&path, true);
        assert_eq!(
            load_rebuild_observation_store(&shadow)
                .unwrap()
                .observations
                .len(),
            1
        );
    }

    #[test]
    fn post_trigger_persist_failure_surfaces_report_and_stops() {
        // The forget-save after a project's triggers fails:
        // the report still surfaces what fired with the
        // persist error and re-trigger risk, later projects
        // are not attempted, and the on-disk store still
        // holds the leaves (the risk is named, not hidden).
        let t0 = 1_700_000_000;
        let now = t0 + REBUILD_PERSISTENCE_THRESHOLD_SECS;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("rebuild-observations.json");
        aged_store(&path, &["devel:foo", "devel:bar"], t0);
        let (dry_run, may_act) = gate_token(false, false, false);
        let saves = std::cell::Cell::new(0usize);
        let fired = std::cell::RefCell::new(Vec::new());
        let reports = trigger_persistent_rebuilds_with(
            &["devel:foo".to_string(), "devel:bar".to_string()],
            &path,
            &dry_run,
            may_act,
            now,
            |project| Ok(plan_with(project, &["leaf"])),
            |candidate, dry| {
                assert!(!dry);
                fired.borrow_mut().push(candidate.project.clone());
                Ok(())
            },
            |path, store| {
                saves.set(saves.get() + 1);
                if saves.get() == 1 {
                    save_rebuild_observation_store(path, store)
                } else {
                    Err("disk full".to_string())
                }
            },
        )
        .unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].triggered.len(), 1);
        let persist_error = reports[0].persist_error.as_deref().unwrap();
        assert!(persist_error.contains("cannot save"), "{persist_error}");
        assert!(persist_error.contains("may re-trigger"), "{persist_error}");
        assert_eq!(fired.borrow().as_slice(), ["devel:foo"]);
        assert_eq!(
            load_rebuild_observation_store(&path)
                .unwrap()
                .observations
                .len(),
            2
        );
        // Success path: each project's triggered leaves are
        // forgotten and persisted, so nothing re-fires.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("rebuild-observations.json");
        aged_store(&path, &["devel:foo", "devel:bar"], t0);
        let (dry_run, may_act) = gate_token(false, false, false);
        let reports = trigger_persistent_rebuilds_with(
            &["devel:foo".to_string(), "devel:bar".to_string()],
            &path,
            &dry_run,
            may_act,
            now,
            |project| Ok(plan_with(project, &["leaf"])),
            |_, _| Ok(()),
            save_rebuild_observation_store,
        )
        .unwrap();
        assert_eq!(reports.len(), 2);
        assert!(
            reports
                .iter()
                .all(|r| r.triggered.len() == 1 && r.persist_error.is_none())
        );
        assert!(
            load_rebuild_observation_store(&path)
                .unwrap()
                .observations
                .is_empty()
        );
    }
}
