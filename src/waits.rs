//! Bounded waits (from `obs-wait.py` and `build-wait.sh`):
//! judge a devel-package build into a verdict with a next-check
//! time, so the dispatcher waits
//! instead of blocking, and never files on a failed build.
//!
//! The verdicts mirror obs-wait's exit codes. The judge reads
//! the geectl build-results matrix for the package, filtered to
//! the gate scope (`crate::scope`), and judges every in-scope
//! cell by parity with the previous version: a cell already
//! broken there (for example a toolchain Leap cannot satisfy
//! yet, broken at the previous version too) does not block; a
//! cell that built in the previous version and is broken in the
//! candidate is a regression that must be determined before
//! filing; a broken candidate cell with no settled
//! previous-version evidence is undetermined and fails closed.
//! Maintenance incidents judge stricter
//! ([`judge_maintenance`]): a 100% 1:1 old/new comparison
//! across every arch, cell and multibuild flavor of the
//! specified repository, exact same settled build status,
//! zero regression — the devel subset sampling never applies
//! there, and equality of unsettled cells is no evidence.
//! A package with no judged cells — none in scope, or only
//! skipped cells (disabled-off or broken/excluded-repository
//! cells and excluded/disabled/locked statuses, which this
//! devel judge skips alone; on the candidate side a skipped
//! duplicate beside a retained cell of the same identity
//! conflicts Unknown under the shared duplicate discipline,
//! while on the previous side it vanishes so it never
//! erases a proven baseline) — reads NoAnswer:
//! nothing judged builds it there, so there is nothing to
//! wait on. The
//! maintenance judge skips no repository state: a
//! broken/excluded/disabled repository cell is unsettled
//! evidence there and defers Pending.
//! QUEUED-STUCK needs time evidence the matrix does not carry
//! (no commit or job timestamps), so it escalates from a previous
//! Pending wait: a build still only-scheduled after 30 minutes of
//! waiting reads QUEUED-STUCK and rechecks in an hour, never
//! sooner. BLOCKED-UPSTREAM reads blocked-only cells with the rest
//! green; the matrix carries no link-origin data, so the verdict
//! means "blocked with everything else green", not a proven
//! origin block — the distinction only changes the recheck delay.

use crate::notify::strip_newlines;
use crate::scope::{
    CellBuildState, CellParity, DuplicateRelation, MaintenanceSide, Scope, ValidationContext,
    cell_carries_no_evidence, cell_is_settled_evidence, cell_key, cell_parity,
    dedupe_duplicate_cells, flavor_suffix, maintenance_repository_key,
    repository_is_settled_evidence,
};
#[cfg(test)]
use geectl::obs::BuildResult;
use geectl::obs::BuildResults;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// How long a build that only finished scheduling has been
/// waiting before it reads QUEUED-STUCK.
pub const QUEUED_STUCK_SECS: u64 = 1800;

/// The recheck delay for a build still in flight.
pub const PENDING_DELAY_SECS: u64 = 600;

/// The recheck delay for a settled failure, a stuck queue, or a
/// blocked upstream: an hour, never the poll interval.
pub const SETTLED_DELAY_SECS: u64 = 3600;

/// The build verdicts, mirroring obs-wait's exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuildWaitVerdict {
    Green,
    Pending,
    Failed,
    NoAnswer,
    QueuedStuck,
    BlockedUpstream,
}

impl BuildWaitVerdict {
    /// The verdict as the operator reads it in the log and the
    /// waiting outcome's reason.
    pub fn as_str(&self) -> &'static str {
        match self {
            BuildWaitVerdict::Green => "green",
            BuildWaitVerdict::Pending => "pending",
            BuildWaitVerdict::Failed => "failed",
            BuildWaitVerdict::NoAnswer => "no-answer",
            BuildWaitVerdict::QueuedStuck => "queued-stuck",
            BuildWaitVerdict::BlockedUpstream => "blocked-upstream",
        }
    }
}

/// One entry's wait state, persisted on the queue entry: the last
/// verdict, when to check again, and why. `recorded_at` is the
/// epoch second the verdict was recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitState {
    pub verdict: BuildWaitVerdict,
    pub next_check_at: u64,
    pub reason: String,
    pub recorded_at: u64,
}

/// The recheck delay for a verdict: 0 means no wait (green, or
/// nothing to wait on).
pub fn next_check_delay(verdict: BuildWaitVerdict) -> u64 {
    match verdict {
        BuildWaitVerdict::Green | BuildWaitVerdict::NoAnswer => 0,
        BuildWaitVerdict::Pending => PENDING_DELAY_SECS,
        BuildWaitVerdict::Failed
        | BuildWaitVerdict::QueuedStuck
        | BuildWaitVerdict::BlockedUpstream => SETTLED_DELAY_SECS,
    }
}

/// A build-results matrix together with the project it was
/// read for. Project identity is part of cell identity: a
/// cell naming any other project is foreign evidence and
/// earns no credit, however its repository is spelled, and
/// `standard` reads as the Tumbleweed arm only in a Factory
/// project or in `openSUSE:Tumbleweed` itself; a home, devel
/// or subproject `standard` is its own repository. Every
/// judge takes this carrier so no call site
/// can hand a matrix in without naming its project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildMatrix {
    pub project: String,
    pub results: BuildResults,
}

impl BuildMatrix {
    pub fn new(project: impl Into<String>, results: BuildResults) -> Self {
        Self {
            project: project.into(),
            results,
        }
    }
}

/// One in-scope build cell extracted from a matrix: the main
/// package or one multibuild flavor (`flavor` is `""` or
/// `":flavor"`).
struct JudgeCell<'a> {
    project: &'a str,
    repository: &'a str,
    arch: &'a str,
    flavor: &'a str,
    code: std::borrow::Cow<'a, str>,
    detail: Option<&'a String>,
    state: CellBuildState,
    dirty: bool,
    settled_repository: bool,
    skipped: bool,
}

/// Which side of a parity comparison a matrix is read for.
/// The skipped-duplicate conflict is candidate-side
/// discipline: a candidate green must not earn credit
/// beside a skipped duplicate of the same identity. The
/// previous side is a baseline, not credit: a skipped
/// duplicate there vanishes, so it never erases a proven
/// previous green (the vanished-arch guard and the
/// regression read stand) or a proven previous broken
/// (parity stands). Retained conflicting duplicates read
/// Unknown on both sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JudgeCellsSide {
    Candidate,
    Previous,
}

/// The package's in-scope candidate cells in one matrix
/// ([`judge_cells_for`] with [`JudgeCellsSide::Candidate`]).
fn judge_cells<'a>(matrix: &'a BuildMatrix, package: &str) -> Vec<JudgeCell<'a>> {
    judge_cells_for(JudgeCellsSide::Candidate, matrix, package)
}

/// The package's in-scope cells in one matrix, multibuild
/// flavors included as their own cells. A disabled repo/arch
/// is off and a broken or excluded repository cell is OBS-side
/// state, not this package's build: this devel judge skips
/// both, as it skips an excluded/disabled/locked package
/// status ([`cell_carries_no_evidence`]), under the shared
/// duplicate discipline ([`dedupe_duplicate_cells`], the same
/// one the review classify reads) on the candidate side: a
/// skipped cell alone vanishes, so a matrix whose only cells
/// are off or skipped has no judged cells and reads
/// NoAnswer, and a skipped duplicate beside a retained cell
/// of the same identity is contradictory evidence — a
/// succeeded cell beside an excluded one for one repo/arch —
/// that conflicts Unknown, never settled on the surviving
/// half. On the previous
/// side ([`JudgeCellsSide::Previous`]) a skipped cell
/// vanishes beside retained evidence too. A dirty cell
/// carries the previous build's statuses, so its code is
/// never settled evidence: a dirty green or broken code reads
/// Building/Unknown, not a verdict for either version. The
/// same holds for a repository that is neither settled
/// (published, unpublished, building or publishing,
/// [`repository_is_settled_evidence`]) nor off/skipped above
/// (unknown, locked, empty, unrecognized): its
/// package statuses may be stale, so a succeeded or failed
/// code there reads Building and the wait defers Pending —
/// never Green, and the cell is retained, so it does not
/// vanish into NoAnswer. Duplicate cells collapse by identity
/// ([`dedupe_judge_cells`]): conflicting duplicates read
/// Unknown.
fn judge_cells_for<'a>(
    side: JudgeCellsSide,
    matrix: &'a BuildMatrix,
    package: &str,
) -> Vec<JudgeCell<'a>> {
    let scope = Scope::default();
    let mut cells = Vec::new();
    for cell in &matrix.results.results {
        if cell.project != matrix.project {
            continue;
        }
        if !scope.judged(&cell.project, &cell.repository, &cell.arch) {
            continue;
        }
        for status in &cell.statuses {
            let Some(flavor) = flavor_suffix(&status.package, package) else {
                continue;
            };
            let settled_repository = repository_is_settled_evidence(&cell.code);
            let state = match status.code.as_str() {
                "succeeded" if !cell.dirty && settled_repository => CellBuildState::Green,
                "failed" | "unresolvable" | "broken" if !cell.dirty && settled_repository => {
                    CellBuildState::Broken
                }
                "failed" | "unresolvable" | "broken" if cell.dirty => CellBuildState::Unknown,
                _ => CellBuildState::Building,
            };
            cells.push(JudgeCell {
                project: &cell.project,
                repository: &cell.repository,
                arch: &cell.arch,
                flavor,
                code: std::borrow::Cow::Borrowed(&status.code),
                detail: status.details.as_ref(),
                state,
                dirty: cell.dirty,
                settled_repository,
                skipped: cell_carries_no_evidence(&cell.code, &status.code),
            });
        }
    }
    if side == JudgeCellsSide::Previous {
        // Baseline side: skipped cells vanish outright, so
        // a skipped duplicate never conflicts a proven
        // previous green or broken into Unknown.
        cells.retain(|cell| !cell.skipped);
    }
    dedupe_judge_cells(cells)
}

/// Collapse duplicate candidate cells by cell identity
/// under the shared duplicate discipline
/// ([`dedupe_duplicate_cells`]): identical duplicates are
/// one cell, building-code duplicates agree with each other
/// and canonicalize to the `building` code so a
/// scheduled/building pair never reads queued-stuck (or a
/// blocked/building pair blocked-upstream) on whichever code
/// came first, and conflicting duplicates — a different
/// code, state, dirty flag, or repository settledness for
/// the same cell, or a skipped duplicate beside a retained
/// cell — read as one canonical Unknown cell (unknown code
/// and state, not dirty, settled repository) in either
/// order. Retained conflicting duplicates read Unknown on
/// the previous-version side too (its skipped duplicates
/// vanish before the dedupe, [`judge_cells_for`]); the
/// candidate side and the review classify share this rule
/// so parity, the settled-state read and the review signal
/// cannot drift. A third duplicate never flips the cell
/// back.
fn dedupe_judge_cells(cells: Vec<JudgeCell<'_>>) -> Vec<JudgeCell<'_>> {
    dedupe_duplicate_cells(
        cells,
        |cell| cell_key(cell.project, cell.repository, cell.arch, cell.flavor),
        |cell| cell.skipped,
        |existing, cell| {
            let building = |code: &str| geectl::obs::is_pending_code(code);
            if existing.state != cell.state
                || existing.dirty != cell.dirty
                || existing.settled_repository != cell.settled_repository
            {
                DuplicateRelation::Conflict
            } else if existing.code == cell.code {
                DuplicateRelation::Equivalent
            } else if building(&existing.code) && building(&cell.code) {
                DuplicateRelation::BuildingSynonyms
            } else {
                DuplicateRelation::Conflict
            }
        },
        |cell| {
            // Building synonyms: the canonical building code,
            // no detail either side can claim.
            cell.code = std::borrow::Cow::Borrowed("building");
            cell.detail = None;
        },
        |cell| {
            cell.code = std::borrow::Cow::Borrowed("unknown");
            cell.detail = None;
            cell.state = CellBuildState::Unknown;
            cell.dirty = false;
            cell.settled_repository = true;
        },
    )
}

/// The settled build state of one package in one matrix, for
/// judges that read build evidence without a previous-version
/// comparison (the daemon gate's build legs): the same
/// evidence discipline as the parity and 1:1 judges, never a
/// raw scan of the matrix. `Succeeded` is an in-scope settled
/// succeeded cell for the package (multibuild flavors count);
/// `Failed` is an in-scope settled failed/unresolvable/broken
/// cell with none succeeded; anything else — foreign-project
/// cells, another package's statuses, dirty cells, a
/// repository outside the settled allowlist (broken, locked,
/// excluded, disabled, unknown), an out-of-scope repository
/// or arch — is `Unsettled`, no evidence either way. A mixed
/// matrix reads `Succeeded`: parity (devel) and the 1:1
/// comparison (maintenance) remain the filing authority over
/// the broken cells, so a pre-existing broken cell is not
/// re-judged stricter here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettledBuildState {
    Succeeded,
    Failed,
    Unsettled,
}

/// Extract [`SettledBuildState`] for `package` from `matrix`
/// under `context`: the devel arm reads the judged subset
/// ([`judge_cells`]: Factory/Leap 16 scope, skipped cells
/// alone vanishing and skipped duplicates beside retained
/// cells conflicting Unknown); the maintenance arm
/// reads every arch and flavor of the specified repository
/// only ([`maintenance_cells`], exact-shape candidate side),
/// so a success in any other repository — the devel subset
/// included — earns no maintenance credit. A maintenance
/// matrix with no specified repository named reads
/// `Unsettled`: the specified repository is the evidence
/// identity, and without it no cell can be credited.
pub fn settled_build_state(
    matrix: &BuildMatrix,
    package: &str,
    context: ValidationContext,
    specified_repository: Option<&str>,
) -> SettledBuildState {
    let (succeeded, failed) = match context {
        ValidationContext::Devel => {
            let cells = judge_cells(matrix, package);
            (
                cells.iter().any(|cell| cell.state == CellBuildState::Green),
                cells
                    .iter()
                    .any(|cell| cell.state == CellBuildState::Broken),
            )
        }
        ValidationContext::Maintenance => {
            let Some(repository) = specified_repository else {
                return SettledBuildState::Unsettled;
            };
            let cells = maintenance_cells(
                MaintenanceSide::Candidate,
                matrix,
                package,
                Some(repository),
            );
            (
                cells
                    .values()
                    .any(|cell| cell.settled && cell.code == "succeeded"),
                cells.values().any(|cell| {
                    cell.settled
                        && matches!(cell.code.as_str(), "failed" | "unresolvable" | "broken")
                }),
            )
        }
    };
    if succeeded {
        SettledBuildState::Succeeded
    } else if failed {
        SettledBuildState::Failed
    } else {
        SettledBuildState::Unsettled
    }
}

/// Judge a candidate build with no previous-version matrix: a
/// broken cell is undetermined and fails closed. Callers with a
/// previous-version matrix use [`judge_build_parity`].
#[cfg(test)]
pub fn judge_build(
    results: &BuildMatrix,
    package: &str,
    previous: Option<&WaitState>,
    now: u64,
) -> (BuildWaitVerdict, String) {
    judge_build_parity(results, None, package, previous, now)
}

/// Judge the candidate build-results matrix for `package` by
/// parity with the previous version's matrix (`previous_results`,
/// each carrying the project it was read for; foreign-project
/// cells earn no credit on either side,
/// the devel/target project build of the version being replaced;
/// `None` when no previous-version evidence was read). Every
/// in-scope cell counts, Leap included: broken in both versions
/// is parity and moves, broken only in the candidate is a
/// regression, a previously-green cell with no judged candidate
/// cell (absent, excluded, disabled, locked) is a regression
/// too — the survivors never Green over a vanished arch; only
/// an excluded flavor in a settled, non-dirty repository cell
/// is subset vocabulary; a skipped duplicate beside a proven
/// previous cell vanishes on the previous side, so it never
/// disarms that guard — and broken with
/// no settled previous evidence is undetermined. Regression and undetermined both settle Failed
/// with an hourly recheck: determination is required before
/// filing, never a silent pass and never an unbounded wait.
/// `previous` is the entry's recorded wait state for the
/// QUEUED-STUCK escalation. Returns the verdict and the reason
/// for the log and the waiting outcome.
pub fn judge_build_parity(
    results: &BuildMatrix,
    previous_results: Option<&BuildMatrix>,
    package: &str,
    previous: Option<&WaitState>,
    now: u64,
) -> (BuildWaitVerdict, String) {
    // The package name rides into every reason below, and the
    // codes ride into the fall-through: strip both at the source,
    // so no reason the judge returns carries a raw forge field.
    // The strip is display-only: matching keeps the original
    // name, so a control-char difference never miscounts cells
    // as NoAnswer.
    let display_package = strip_newlines(package);
    let cells = judge_cells(results, package);
    // Previous-version state per cell identity. Conflicting
    // duplicate cells are unknown evidence, never a coin flip.
    let mut previous_states: HashMap<(String, String, String), CellBuildState> = HashMap::new();
    if let Some(previous_results) = previous_results {
        for cell in judge_cells_for(JudgeCellsSide::Previous, previous_results, package) {
            let key = cell_key(cell.project, cell.repository, cell.arch, cell.flavor);
            match previous_states.get(&key) {
                Some(existing) if *existing != cell.state => {
                    previous_states.insert(key, CellBuildState::Unknown);
                }
                _ => {
                    previous_states.insert(key, cell.state);
                }
            }
        }
    }
    // A previously-green cell with no judged candidate cell is
    // a regression, not an absence: the cell vanished (absent,
    // excluded, disabled, or in a repository this judge skips)
    // where the previous version built. Judging only the
    // candidate cells that remain would Green on the survivors
    // and file a package that lost an arch. Determination is
    // required, like a broken regression cell. Sorted keys so
    // the reason names the same cell every run.
    let mut candidate_keys: std::collections::BTreeSet<(String, String, String)> = cells
        .iter()
        .map(|cell| cell_key(cell.project, cell.repository, cell.arch, cell.flavor))
        .collect();
    // An explicitly excluded flavor cell is present in the
    // subset vocabulary — the flavor carries no build in that
    // repository by design — so it is not a vanished cell. Only
    // excluded carries that vocabulary: a locked flavor is
    // unsettled and a disabled one is regression vocabulary, so
    // a previously-green flavor in either state vanished. The
    // main package has no such vocabulary either: excluded
    // where it built before is the regression above. The
    // exemption requires settled repository evidence
    // ([`repository_is_settled_evidence`]) in a non-dirty
    // cell: an excluded flavor in a disabled-off, broken or
    // excluded repository, in a repository outside the
    // settled allowlist (unknown, locked, pending, empty,
    // unrecognized), or in a dirty cell — whose statuses are
    // the previous build's — is skipped, unsettled or stale
    // evidence, not subset vocabulary.
    for cell in &results.results.results {
        if cell.project != results.project
            || !Scope::default().judged(&cell.project, &cell.repository, &cell.arch)
            || !repository_is_settled_evidence(&cell.code)
            || cell.dirty
        {
            continue;
        }
        for status in &cell.statuses {
            let Some(flavor) = flavor_suffix(&status.package, package) else {
                continue;
            };
            if !flavor.is_empty() && status.code == "excluded" {
                candidate_keys.insert(cell_key(
                    &cell.project,
                    &cell.repository,
                    &cell.arch,
                    flavor,
                ));
            }
        }
    }
    let mut vanished: Vec<&(String, String, String)> = previous_states
        .iter()
        .filter(|(key, state)| **state == CellBuildState::Green && !candidate_keys.contains(*key))
        .map(|(key, _)| key)
        .collect();
    vanished.sort();
    if let Some((repository, arch, flavor)) = vanished.first() {
        return (
            BuildWaitVerdict::Failed,
            format!(
                "build regression for {display_package}: {}/{}{} vanished (previous version built there); determination required",
                strip_newlines(repository),
                strip_newlines(arch),
                strip_newlines(flavor)
            ),
        );
    }
    if cells.is_empty() {
        return (
            BuildWaitVerdict::NoAnswer,
            format!("no build cells for {display_package} in scope"),
        );
    }
    let parity: Vec<CellParity> = cells
        .iter()
        .map(|cell| {
            cell_parity(
                cell.state,
                previous_states
                    .get(&cell_key(
                        cell.project,
                        cell.repository,
                        cell.arch,
                        cell.flavor,
                    ))
                    .copied(),
            )
        })
        .collect();
    // A regression or an undetermined broken cell settles the
    // verdict: the dispatcher never files on either. The detail
    // is forge text (a build-log excerpt): strip it before it
    // persists in the wait reason.
    for (cell, outcome) in cells.iter().zip(&parity) {
        let why = cell
            .detail
            .map(|detail| format!(": {}", strip_newlines(detail)))
            .unwrap_or_default();
        let where_cell = format!(
            "{}/{}{}",
            strip_newlines(cell.repository),
            strip_newlines(cell.arch),
            strip_newlines(cell.flavor)
        );
        match outcome {
            CellParity::Regression => {
                return (
                    BuildWaitVerdict::Failed,
                    format!(
                        "build regression for {display_package}: {where_cell} {} (previous version built there); determination required{why}",
                        strip_newlines(&cell.code)
                    ),
                );
            }
            CellParity::Undetermined => {
                return (
                    BuildWaitVerdict::Failed,
                    format!(
                        "build parity undetermined for {display_package}: {where_cell} {} with no settled previous-version evidence; determination required{why}",
                        strip_newlines(&cell.code)
                    ),
                );
            }
            _ => {}
        }
    }
    if parity.iter().all(|outcome| *outcome == CellParity::Pass) {
        let parity_cells: Vec<String> = cells
            .iter()
            .filter(|cell| cell.state == CellBuildState::Broken)
            .map(|cell| {
                format!(
                    "{}/{}{} {}",
                    strip_newlines(cell.repository),
                    strip_newlines(cell.arch),
                    strip_newlines(cell.flavor),
                    strip_newlines(&cell.code)
                )
            })
            .collect();
        if parity_cells.is_empty() {
            return (
                BuildWaitVerdict::Green,
                format!("build green for {display_package}"),
            );
        }
        return (
            BuildWaitVerdict::Green,
            format!(
                "build parity for {display_package}: already broken in previous version: {}",
                parity_cells.join(", ")
            ),
        );
    }
    // Still waiting: the non-pass cells. A settled code in a
    // dirty cell or an unsettled repository still waits — the
    // cell has not settled.
    let waiting: Vec<&JudgeCell> = cells
        .iter()
        .zip(&parity)
        .filter(|(_, outcome)| **outcome != CellParity::Pass)
        .map(|(cell, _)| cell)
        .collect();
    if !waiting.is_empty()
        && waiting.iter().all(|cell| cell.code == "scheduled")
        && let Some(previous) = previous
    {
        // QUEUED-STUCK is sticky: a build still only-scheduled
        // stays stuck — it already waited 30 minutes to get
        // here, so re-judging it Pending would flap the recheck
        // between an hour and ten minutes.
        if previous.verdict == BuildWaitVerdict::QueuedStuck
            || (previous.verdict == BuildWaitVerdict::Pending
                && now.saturating_sub(previous.recorded_at) >= QUEUED_STUCK_SECS)
        {
            return (
                BuildWaitVerdict::QueuedStuck,
                format!("only scheduled cells left for {display_package} for 30+ minutes"),
            );
        }
    }
    if !waiting.is_empty() && waiting.iter().all(|cell| cell.code == "blocked") {
        return (
            BuildWaitVerdict::BlockedUpstream,
            format!("only blocked cells left for {display_package}"),
        );
    }
    let codes: Vec<String> = waiting
        .iter()
        .map(|cell| strip_newlines(&cell.code))
        .collect();
    if waiting.iter().all(|cell| {
        matches!(
            cell.code.as_ref(),
            "succeeded" | "failed" | "unresolvable" | "broken"
        )
    }) {
        // Every waiting cell already reports a settled code: the
        // build is not in flight, it has not settled. Such a cell
        // waits only because it is dirty (still carrying the
        // previous build's statuses), its repository is unsettled
        // (its statuses may be stale), or both — name the actual
        // cause: "build in flight: succeeded" reads contradictory,
        // and a dirty claim directs determination at cells that
        // may not exist.
        let cause = match (
            waiting.iter().any(|cell| cell.dirty),
            waiting.iter().any(|cell| !cell.settled_repository),
        ) {
            (true, true) => "dirty cells and unsettled repositories",
            (true, false) => "dirty cells",
            (false, true) => "unsettled repositories",
            (false, false) => "unsettled cells",
        };
        let mut settled_codes: Vec<String> = Vec::new();
        for code in &codes {
            if !settled_codes.contains(code) {
                settled_codes.push(code.clone());
            }
        }
        return (
            BuildWaitVerdict::Pending,
            format!(
                "build not settled for {display_package}: {} codes in {cause}",
                settled_codes.join(", ")
            ),
        );
    }
    (
        BuildWaitVerdict::Pending,
        format!(
            "build in flight for {display_package}: {}",
            codes.join(", ")
        ),
    )
}

/// One cell of a maintenance 1:1 comparison: the raw package
/// build code and whether the cell is settled evidence
/// ([`cell_is_settled_evidence`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct MaintenanceCell {
    code: String,
    settled: bool,
}

/// The package's cells in one matrix for the maintenance 1:1
/// comparison: every arch and every multibuild flavor, no
/// subset. Matching and keying are exact-shape per side
/// ([`maintenance_repository_key`]): with a specified
/// repository the candidate counts only that exact name and
/// the previous side only the release project's `standard`,
/// so an alias spelling — a repository whose definition was
/// never verified — earns no credit alone or completing the
/// set; `None` compares every repository by exact name (the
/// fail-closed shape when the specified repository is
/// unknown). Foreign-project cells earn no credit. Cells key
/// by that repository key, arch and flavor suffix, so the
/// candidate branch project's specified repository
/// (`openSUSE_Leap_16.0`, `openSUSE_Leap_15.6_Update`) and the
/// release project's `standard` are one cell, and the dotted
/// branch package's flavor keys as the plain package's.
/// Conflicting duplicate cells read as an unsettled unknown
/// code, never a coin flip.
fn maintenance_cells(
    side: MaintenanceSide,
    matrix: &BuildMatrix,
    package: &str,
    repository: Option<&str>,
) -> std::collections::BTreeMap<(String, String, String), MaintenanceCell> {
    let mut cells: std::collections::BTreeMap<(String, String, String), MaintenanceCell> =
        std::collections::BTreeMap::new();
    for cell in &matrix.results.results {
        if cell.project != matrix.project {
            continue;
        }
        let Some(repository_key) =
            maintenance_repository_key(side, &cell.project, &cell.repository, repository)
        else {
            continue;
        };
        for status in &cell.statuses {
            let Some(flavor) = flavor_suffix(&status.package, package) else {
                continue;
            };
            let key = (
                repository_key.clone(),
                cell.arch.clone(),
                flavor.to_string(),
            );
            let value = MaintenanceCell {
                code: status.code.clone(),
                settled: cell_is_settled_evidence(&cell.code, &status.code, cell.dirty),
            };
            match cells.get(&key) {
                Some(existing) if *existing != value => {
                    cells.insert(
                        key,
                        MaintenanceCell {
                            code: "unknown".to_string(),
                            settled: false,
                        },
                    );
                }
                _ => {
                    cells.insert(key, value);
                }
            }
        }
    }
    cells
}

/// How one judged main-package cell stands as surface
/// evidence for a judge that reads built binaries (the
/// soname-abi leg): the shared disposition every such
/// consumer reads, derived once per [`ValidationContext`]
/// from the same cells the build judges judge — never a
/// per-consumer scan of the matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JudgedCellDisposition {
    /// Settled succeeded: the cell's binaries are the
    /// candidate build's and may be read and judged.
    SettledSucceeded,
    /// Settled, but not succeeded (failed, unresolvable,
    /// broken, excluded, disabled): final for this build.
    /// The build judges own the status (parity or exact
    /// 1:1); the cell's retained binaries are stale and
    /// earn no surface credit, and the cell does not
    /// dead-leg beside settled-succeeded evidence.
    SettledNotSucceeded,
    /// Not settled (building, dirty, locked, unknown, an
    /// unsettled repository, conflicting duplicates): the
    /// cell's future surface is unknown, so it dead-legs
    /// its repository beside settled evidence.
    Unsettled,
}

/// One judged main-package cell: its repository as spelled
/// in the matrix (the specified repository name in the
/// maintenance context), its arch, and its disposition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JudgedMainCell {
    pub repository: String,
    pub arch: String,
    pub disposition: JudgedCellDisposition,
}

/// The judged main-package cells of `package` in `matrix`
/// under `context`, the one derivation shared by the build
/// judges and the binary-surface judge:
///
/// * `Devel` — [`judge_cells`]: the judged subset
///   (Factory/Leap 16 arms, x86_64/aarch64), off and
///   broken/excluded-repository cells skipped,
///   excluded/disabled/locked statuses skipped, conflicting
///   duplicates Unknown. A skipped cell alone and an
///   out-of-scope cell are absent here and vanish beside
///   settled evidence, exactly as they vanish for the parity
///   judge; a skipped duplicate beside a retained cell of
///   the same identity conflicts that cell Unknown, so it
///   reads Unsettled here and dead-legs its repository.
/// * `Maintenance` — [`maintenance_cells`] on the candidate
///   side: every arch of the specified repository, no
///   subset and no repository-state skip, exact-shape
///   matching. Without a specified repository there are no
///   judged cells: the specified repository is the
///   evidence identity.
///
/// Multibuild flavor cells are not main-package cells and
/// are absent: flavor binaries list under the flavor
/// package, never the main package's listing, and flavor
/// status is the build judges' evidence, not a gate on the
/// main surface.
pub(crate) fn judged_main_cells(
    context: ValidationContext,
    matrix: &BuildMatrix,
    package: &str,
    specified_repository: Option<&str>,
) -> Vec<JudgedMainCell> {
    match context {
        ValidationContext::Devel => judge_cells(matrix, package)
            .into_iter()
            .filter(|cell| cell.flavor.is_empty())
            .map(|cell| JudgedMainCell {
                repository: cell.repository.to_string(),
                arch: cell.arch.to_string(),
                disposition: match cell.state {
                    CellBuildState::Green => JudgedCellDisposition::SettledSucceeded,
                    CellBuildState::Broken => JudgedCellDisposition::SettledNotSucceeded,
                    CellBuildState::Building | CellBuildState::Unknown => {
                        JudgedCellDisposition::Unsettled
                    }
                },
            })
            .collect(),
        ValidationContext::Maintenance => {
            let Some(repository) = specified_repository else {
                return Vec::new();
            };
            maintenance_cells(
                MaintenanceSide::Candidate,
                matrix,
                package,
                Some(repository),
            )
            .into_iter()
            .filter(|((_, _, flavor), _)| flavor.is_empty())
            .map(|((_, arch, _), cell)| JudgedMainCell {
                repository: repository.to_string(),
                arch,
                disposition: if !cell.settled {
                    JudgedCellDisposition::Unsettled
                } else if cell.code == "succeeded" {
                    JudgedCellDisposition::SettledSucceeded
                } else {
                    JudgedCellDisposition::SettledNotSucceeded
                },
            })
            .collect()
        }
    }
}

/// Judge a maintenance candidate by 100% 1:1 comparison with
/// the previous version: every arch, cell and multibuild
/// flavor of the specified repository (`repository`, or every
/// repository when unknown), exact same settled build status,
/// zero regression. A cell built in the previous version that
/// is broken, unresolvable, missing or extra in the candidate
/// blocks filing until determined; a settled status change in
/// either direction blocks the same way — there is no
/// parity-by-pre-existing-breakage shortcut beyond exact
/// settled equality, and a flavor is a cell like any other.
/// A cell unsettled on either side (dirty, pending, locked,
/// unknown, unrecognized, or in a repository outside the
/// settled allowlist — including a broken, excluded or
/// disabled repository: maintenance skips no repository
/// state, unlike the devel judge) defers as Pending until it
/// settles: equality
/// of unsettled cells is no evidence, and a difference while
/// unsettled is not yet a regression. An empty side is
/// undetermined and fails closed: no 1:1 comparison is
/// possible. `candidate_package` and `previous_package` differ
/// when the branch package carries the repository suffix
/// (`foo.openSUSE_Leap_15.6_Update` against `foo`); their
/// flavors share one identity either way.
pub fn judge_maintenance(
    candidate: &BuildMatrix,
    previous: Option<&BuildMatrix>,
    candidate_package: &str,
    previous_package: &str,
    repository: Option<&str>,
) -> (BuildWaitVerdict, String) {
    let display_package = strip_newlines(candidate_package);
    let Some(previous) = previous else {
        return (
            BuildWaitVerdict::Failed,
            format!(
                "maintenance 1:1 undetermined for {display_package}: no previous-version build evidence; determination required"
            ),
        );
    };
    let candidate_cells = maintenance_cells(
        MaintenanceSide::Candidate,
        candidate,
        candidate_package,
        repository,
    );
    let previous_cells = maintenance_cells(
        MaintenanceSide::Previous,
        previous,
        previous_package,
        repository,
    );
    if candidate_cells.is_empty() || previous_cells.is_empty() {
        return (
            BuildWaitVerdict::Failed,
            format!(
                "maintenance 1:1 undetermined for {display_package}: {} cells candidate, {} cells previous version; determination required",
                candidate_cells.len(),
                previous_cells.len()
            ),
        );
    }
    let where_cell = |key: &(String, String, String)| {
        format!(
            "{}/{}{}",
            strip_newlines(&key.0),
            strip_newlines(&key.1),
            strip_newlines(&key.2)
        )
    };
    let mut pending: Vec<String> = Vec::new();
    // Every previous cell must exist in the candidate with the
    // exact same settled status.
    for (key, old) in &previous_cells {
        match candidate_cells.get(key) {
            None if !old.settled => pending.push(where_cell(key)),
            None => {
                return (
                    BuildWaitVerdict::Failed,
                    format!(
                        "maintenance regression for {display_package}: {} {} in previous version, missing in candidate; determination required",
                        where_cell(key),
                        strip_newlines(&old.code)
                    ),
                );
            }
            Some(new) if !old.settled || !new.settled => {
                pending.push(where_cell(key));
            }
            Some(new) if new.code != old.code => {
                return (
                    BuildWaitVerdict::Failed,
                    format!(
                        "maintenance regression for {display_package}: {} {} in previous version, {} in candidate; determination required",
                        where_cell(key),
                        strip_newlines(&old.code),
                        strip_newlines(&new.code)
                    ),
                );
            }
            Some(_) => {}
        }
    }
    // No extra candidate cells: 1:1 means the same set.
    for (key, new) in &candidate_cells {
        if !previous_cells.contains_key(key) {
            if !new.settled {
                pending.push(where_cell(key));
                continue;
            }
            return (
                BuildWaitVerdict::Failed,
                format!(
                    "maintenance regression for {display_package}: {} in candidate with no previous-version cell; determination required",
                    where_cell(key)
                ),
            );
        }
    }
    if !pending.is_empty() {
        return (
            BuildWaitVerdict::Pending,
            format!(
                "maintenance 1:1 not settled for {display_package}: {}",
                pending.join(", ")
            ),
        );
    }
    (
        BuildWaitVerdict::Green,
        format!(
            "maintenance 1:1 identical build status for {display_package}: {} cells",
            previous_cells.len()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::obs::PackageBuildStatus;

    fn cell(
        project: &str,
        repo: &str,
        arch: &str,
        code: &str,
        dirty: bool,
        statuses: Vec<PackageBuildStatus>,
    ) -> BuildResult {
        BuildResult {
            project: project.to_string(),
            repository: repo.to_string(),
            arch: arch.to_string(),
            code: code.to_string(),
            state: code.to_string(),
            dirty,
            details: None,
            statuses,
        }
    }

    fn status(package: &str, code: &str) -> PackageBuildStatus {
        PackageBuildStatus {
            package: package.to_string(),
            code: code.to_string(),
            details: None,
        }
    }

    /// Wrap single-project fixture cells as the matrix read
    /// for their project. Mixed-project fixtures name the
    /// requested project explicitly with [`matrix_for`].
    fn results(cells: Vec<BuildResult>) -> BuildMatrix {
        let project = cells
            .first()
            .map(|cell| cell.project.clone())
            .unwrap_or_default();
        matrix_for(&project, cells)
    }

    fn matrix_for(project: &str, cells: Vec<BuildResult>) -> BuildMatrix {
        BuildMatrix::new(
            project,
            BuildResults {
                state: None,
                results: cells,
            },
        )
    }

    #[test]
    fn green_when_all_succeeded_and_settled() {
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
    }

    fn parity_matrix(factory: &str, leap: &str) -> BuildMatrix {
        results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", factory)],
            ),
            cell(
                "devel:foo",
                "16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", leap)],
            ),
        ])
    }

    #[test]
    fn conflicting_candidate_duplicates_read_unknown_not_green() {
        // The same cell succeeded and failed in one matrix:
        // contradictory evidence reads Unknown and waits, never
        // Green on the succeeded duplicate — with a broken,
        // green, or absent previous version alike. Identical
        // duplicates are one cell and still Green.
        let dup = |codes: &[&str]| {
            results(
                codes
                    .iter()
                    .map(|code| {
                        cell(
                            "devel:foo",
                            "openSUSE_Factory",
                            "x86_64",
                            "published",
                            false,
                            vec![status("foo", code)],
                        )
                    })
                    .collect(),
            )
        };
        for previous_code in [Some("failed"), Some("succeeded"), None] {
            let candidate = dup(&["succeeded", "failed"]);
            let previous = previous_code.map(|code| dup(&[code]));
            let (verdict, reason) =
                judge_build_parity(&candidate, previous.as_ref(), "foo", None, 1000);
            assert_eq!(
                verdict,
                BuildWaitVerdict::Pending,
                "previous {previous_code:?}: {reason}"
            );
            assert!(reason.contains("unknown"), "{reason}");
            assert_eq!(
                settled_build_state(
                    &candidate,
                    "foo",
                    crate::scope::ValidationContext::Devel,
                    None
                ),
                SettledBuildState::Unsettled,
                "previous {previous_code:?}"
            );
        }
        // A third duplicate never flips the cell back.
        let candidate = dup(&["succeeded", "failed", "succeeded"]);
        assert_eq!(
            judge_build_parity(&candidate, None, "foo", None, 1000).0,
            BuildWaitVerdict::Pending
        );
        // Identical duplicates collapse to one green cell.
        let candidate = dup(&["succeeded", "succeeded"]);
        assert_eq!(
            judge_build_parity(&candidate, None, "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
        assert_eq!(
            settled_build_state(
                &candidate,
                "foo",
                crate::scope::ValidationContext::Devel,
                None
            ),
            SettledBuildState::Succeeded
        );
    }

    #[test]
    fn building_code_synonym_duplicates_agree_and_canonicalize() {
        // Building-code duplicates agree with each other, as in
        // the review-queue classify dedupe: scheduled beside
        // building is one building cell, never Unknown, and the
        // surviving code is the canonical building code in
        // either order — a scheduled/building pair must not read
        // queued-stuck or blocked-upstream on the first code.
        let dup = |codes: &[&str]| {
            results(
                codes
                    .iter()
                    .map(|code| {
                        cell(
                            "devel:foo",
                            "openSUSE_Factory",
                            "x86_64",
                            "published",
                            false,
                            vec![status("foo", code)],
                        )
                    })
                    .collect(),
            )
        };
        let previous = WaitState {
            verdict: BuildWaitVerdict::Pending,
            next_check_at: 0,
            reason: "waiting".to_string(),
            recorded_at: 0,
        };
        for codes in [
            ["scheduled", "building"],
            ["building", "scheduled"],
            ["blocked", "building"],
            ["building", "blocked"],
        ] {
            let candidate = dup(&codes);
            let (verdict, reason) =
                judge_build_parity(&candidate, None, "foo", Some(&previous), 100_000);
            assert_eq!(verdict, BuildWaitVerdict::Pending, "{codes:?}: {reason}");
            assert!(reason.contains("building"), "{codes:?}: {reason}");
            assert!(!reason.contains("unknown"), "{codes:?}: {reason}");
            let cells = judge_cells(&candidate, "foo");
            assert_eq!(cells.len(), 1, "{codes:?}");
            assert_eq!(cells[0].code.as_ref(), "building", "{codes:?}");
            assert_eq!(cells[0].state, CellBuildState::Building, "{codes:?}");
        }
        // Identical scheduled duplicates keep their code: the
        // queued-stuck read still applies to a cell that only
        // ever reported scheduled.
        let candidate = dup(&["scheduled", "scheduled"]);
        let cells = judge_cells(&candidate, "foo");
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0].code.as_ref(), "scheduled");
    }

    #[test]
    fn conflicting_duplicates_canonicalize_dirty_in_either_order() {
        // The conflict cell is canonical — unknown code/state,
        // not dirty, settled repository — whichever duplicate
        // came first, matching the review-queue dedupe.
        let dup = |first_dirty: bool| {
            results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    first_dirty,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    !first_dirty,
                    vec![status("foo", "failed")],
                ),
            ])
        };
        for first_dirty in [true, false] {
            let candidate = dup(first_dirty);
            let cells = judge_cells(&candidate, "foo");
            assert_eq!(cells.len(), 1, "first_dirty {first_dirty}");
            assert_eq!(
                cells[0].code.as_ref(),
                "unknown",
                "first_dirty {first_dirty}"
            );
            assert_eq!(cells[0].state, CellBuildState::Unknown);
            assert!(!cells[0].dirty, "first_dirty {first_dirty}");
            assert!(cells[0].settled_repository, "first_dirty {first_dirty}");
        }
    }

    #[test]
    fn previously_green_cell_vanishing_is_a_regression() {
        // aarch64 built at the previous version and is excluded
        // in the candidate: parity must not Green on the
        // remaining x86_64 cell alone.
        let previous = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        let candidate = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "excluded")],
            ),
        ]);
        let (verdict, reason) = judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("vanished"), "{reason}");
        // Absent entirely reads the same, and so does every cell
        // vanishing: no judged candidate cell is NoAnswer only
        // when nothing built before either.
        let absent = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "succeeded")],
        )]);
        assert_eq!(
            judge_build_parity(&absent, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Failed
        );
        let empty = results(vec![]);
        assert_eq!(
            judge_build_parity(&empty, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Failed
        );
        // A previously-broken cell vanishing is not this
        // regression: parity moves on pre-existing breakage.
        let previous_broken = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
        ]);
        assert_eq!(
            judge_build_parity(&absent, Some(&previous_broken), "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
    }

    #[test]
    fn leap_already_unresolvable_in_previous_version_moves() {
        // Leap cannot resolve the toolchain at the previous
        // version either, so parity moves.
        let candidate = parity_matrix("succeeded", "unresolvable");
        let previous = parity_matrix("succeeded", "unresolvable");
        let (verdict, reason) = judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Green);
        assert!(
            reason.contains("already broken in previous version"),
            "{reason}"
        );
    }

    #[test]
    fn leap_newly_unresolvable_where_previous_built_determines() {
        // Leap built at the previous version and is
        // unresolvable in the candidate: filing waits for
        // determination.
        let candidate = parity_matrix("succeeded", "unresolvable");
        let previous = parity_matrix("succeeded", "succeeded");
        let (verdict, reason) = judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("build regression"), "{reason}");
        assert!(reason.contains("16.0/x86_64"), "{reason}");
    }

    #[test]
    fn broken_without_previous_evidence_is_undetermined() {
        let candidate = parity_matrix("succeeded", "unresolvable");
        // No previous matrix at all.
        let (verdict, reason) = judge_build(&candidate, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("parity undetermined"), "{reason}");
        // Previous matrix with no Leap cell.
        let previous = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "succeeded")],
        )]);
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Failed
        );
        // Previous Leap cell still building: unsettled evidence.
        let previous = parity_matrix("succeeded", "building");
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Failed
        );
    }

    #[test]
    fn factory_regression_blocks_and_identical_broken_moves() {
        let candidate = parity_matrix("failed", "succeeded");
        let previous = parity_matrix("succeeded", "succeeded");
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Failed
        );
        // Identical broken in both versions on every cell moves.
        let candidate = parity_matrix("failed", "unresolvable");
        let previous = parity_matrix("failed", "unresolvable");
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
        // Candidate fixing a previously broken cell moves.
        let candidate = parity_matrix("succeeded", "succeeded");
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
    }

    #[test]
    fn building_repository_terminal_cells_are_parity_evidence() {
        // A busy devel repository reads `building` while
        // unrelated packages are scheduled, and `publishing`
        // while binaries publish; a non-dirty terminal package
        // status there is settled evidence. Leap unresolvable
        // in both versions moves instead of waiting on the
        // repository aggregate state. A dirty cell there is
        // stale and defers.
        for repository_code in ["building", "publishing"] {
            let matrix = results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "devel:foo",
                    "16.1",
                    "aarch64",
                    repository_code,
                    false,
                    vec![status("foo", "unresolvable")],
                ),
            ]);
            assert_eq!(
                judge_build_parity(&matrix, Some(&matrix), "foo", None, 1000).0,
                BuildWaitVerdict::Green,
                "repository {repository_code:?}"
            );
            let dirty = results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "devel:foo",
                    "16.1",
                    "aarch64",
                    repository_code,
                    true,
                    vec![status("foo", "unresolvable")],
                ),
            ]);
            assert_eq!(
                judge_build_parity(&dirty, Some(&matrix), "foo", None, 1000).0,
                BuildWaitVerdict::Pending,
                "dirty repository {repository_code:?}"
            );
        }
    }

    #[test]
    fn parity_matches_across_repository_spellings() {
        // The same arm spelled differently on each side is the
        // same cell: candidate Tumbleweed/Leap-prefixed against
        // previous Factory/bare-Leap, and standard in
        // openSUSE:Factory against Tumbleweed.
        let candidate = results(vec![
            cell(
                "home:alice:branches:foo",
                "openSUSE_Tumbleweed",
                "x86_64",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", "unresolvable")],
            ),
        ]);
        let previous = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
            cell(
                "devel:foo",
                "16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", "unresolvable")],
            ),
        ]);
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
        // Regression across spellings reads regression, not
        // undetermined.
        let previous_green = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        let (verdict, reason) =
            judge_build_parity(&candidate, Some(&previous_green), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("build regression"), "{reason}");
        // standard in openSUSE:Factory is the Tumbleweed arm.
        let candidate = results(vec![cell(
            "home:alice:branches:foo",
            "openSUSE_Tumbleweed",
            "x86_64",
            "published",
            false,
            vec![status("foo", "failed")],
        )]);
        let previous = results(vec![cell(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            "published",
            false,
            vec![status("foo", "succeeded")],
        )]);
        let (verdict, reason) = judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("build regression"), "{reason}");
    }

    #[test]
    fn failed_when_any_package_code_failed() {
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "failed")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("failed"));
    }

    #[test]
    fn judge_reason_strips_package_codes_and_detail() {
        // A package name carrying a newline reads stripped in the
        // NoAnswer reason, never as two lines.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("other", "succeeded")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo\nbar", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::NoAnswer);
        assert_eq!(reason, "no build cells for foobar in scope");
        // A failed code's detail is forge text (a build-log
        // excerpt): its newlines are stripped from the reason.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![PackageBuildStatus {
                package: "foo".to_string(),
                code: "failed".to_string(),
                details: Some("first line\nforged second line".to_string()),
            }],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(!reason.contains('\n'));
        assert!(reason.contains("first lineforged second line"));
        // A code in the fall-through join is stripped too.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "building\nforged")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Pending);
        assert!(!reason.contains('\n'));
        assert!(reason.contains("buildingforged"));
    }

    #[test]
    fn judge_matches_the_original_package_name_not_the_stripped_one() {
        // A control char in the package name must not miscount
        // cells as NoAnswer: matching keeps the original name,
        // and only the reason strings strip it.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo\nbar", "succeeded")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo\nbar", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Green);
        assert_eq!(reason, "build green for foobar");
        // The counterfactual: strip-before-match would read the
        // same matrix as NoAnswer, and the dispatcher would
        // proceed past a build it had not judged.
    }

    #[test]
    fn dirty_succeeded_cells_read_not_settled_not_in_flight() {
        // A succeeded code in a dirty cell still waits, but the
        // build is not in flight: the fall-through must not report
        // "build in flight: succeeded".
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            true,
            vec![status("foo", "succeeded")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Pending);
        assert_eq!(
            reason,
            "build not settled for foo: succeeded codes in dirty cells"
        );
    }

    #[test]
    fn unsettled_reason_names_dirty_unsettled_repository_or_both() {
        // A settled package code waits only because its cell has
        // not settled: dirty, an unsettled repository, or both.
        // The reason names the actual cause, never dirty cells
        // that do not exist.
        let previous = results(vec![cell(
            "devel:foo",
            "openSUSE_Tumbleweed",
            "x86_64",
            "published",
            false,
            vec![status("foo", "succeeded")],
        )]);
        // Unsettled repository, not dirty.
        let candidate = results(vec![cell(
            "home:alice:branches:foo",
            "openSUSE_Tumbleweed",
            "x86_64",
            "unknown",
            false,
            vec![status("foo", "succeeded")],
        )]);
        let (verdict, reason) = judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Pending);
        assert_eq!(
            reason,
            "build not settled for foo: succeeded codes in unsettled repositories"
        );
        assert!(!reason.contains("dirty"), "{reason}");
        // Dirty, settled repository.
        let candidate = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            true,
            vec![status("foo", "succeeded")],
        )]);
        let (verdict, reason) = judge_build(&candidate, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Pending);
        assert_eq!(
            reason,
            "build not settled for foo: succeeded codes in dirty cells"
        );
        // Both causes in one cell, and split across two cells.
        for candidate in [
            results(vec![cell(
                "home:alice:branches:foo",
                "openSUSE_Tumbleweed",
                "x86_64",
                "unknown",
                true,
                vec![status("foo", "succeeded")],
            )]),
            results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    true,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "devel:foo",
                    "16.0",
                    "x86_64",
                    "locked",
                    false,
                    vec![status("foo", "succeeded")],
                ),
            ]),
        ] {
            let (verdict, reason) = judge_build(&candidate, "foo", None, 1000);
            assert_eq!(verdict, BuildWaitVerdict::Pending);
            assert_eq!(
                reason,
                "build not settled for foo: succeeded codes in dirty cells and unsettled repositories"
            );
        }
        // The same naming for a settled failure code: it is not
        // in flight, its cell has not settled.
        for (repository_code, dirty, expected) in [
            (
                "published",
                true,
                "build not settled for foo: failed codes in dirty cells",
            ),
            (
                "unknown",
                false,
                "build not settled for foo: failed codes in unsettled repositories",
            ),
        ] {
            let candidate = results(vec![cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                repository_code,
                dirty,
                vec![status("foo", "failed")],
            )]);
            let (verdict, reason) = judge_build(&candidate, "foo", None, 1000);
            assert_eq!(verdict, BuildWaitVerdict::Pending);
            assert_eq!(reason, expected);
        }
    }

    #[test]
    fn no_answer_when_no_cells_for_the_package() {
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("other", "succeeded")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::NoAnswer
        );
    }

    #[test]
    fn pending_while_building_then_stuck_after_thirty_minutes() {
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "scheduled",
                false,
                vec![status("foo", "scheduled")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Pending
        );
        let previous = WaitState {
            verdict: BuildWaitVerdict::Pending,
            next_check_at: 1600,
            reason: "build in flight".to_string(),
            recorded_at: 1000,
        };
        assert_eq!(
            judge_build(&matrix, "foo", Some(&previous), 1000 + QUEUED_STUCK_SECS).0,
            BuildWaitVerdict::QueuedStuck
        );
        // Inside the 30-minute window it stays Pending.
        assert_eq!(
            judge_build(
                &matrix,
                "foo",
                Some(&previous),
                1000 + QUEUED_STUCK_SECS - 1
            )
            .0,
            BuildWaitVerdict::Pending
        );
    }

    #[test]
    fn queued_stuck_stays_stuck_while_still_scheduled() {
        // The recheck after an hour must not flap back to Pending:
        // a still-scheduled QueuedStuck stays QueuedStuck, so the
        // hourly recheck holds.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "scheduled",
            false,
            vec![status("foo", "scheduled")],
        )]);
        let previous = WaitState {
            verdict: BuildWaitVerdict::QueuedStuck,
            next_check_at: 4600,
            reason: "only scheduled cells left for foo for 30+ minutes".to_string(),
            recorded_at: 1000,
        };
        assert_eq!(
            judge_build(&matrix, "foo", Some(&previous), 4600).0,
            BuildWaitVerdict::QueuedStuck
        );
        // But stickiness is only while still only-scheduled: once
        // a cell is building, it reads Pending again.
        let building = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "building",
            false,
            vec![status("foo", "building")],
        )]);
        assert_eq!(
            judge_build(&building, "foo", Some(&previous), 4600).0,
            BuildWaitVerdict::Pending
        );
    }

    #[test]
    fn blocked_only_reads_blocked_upstream() {
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "blocked",
                false,
                vec![status("foo", "blocked")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::BlockedUpstream
        );
    }

    #[test]
    fn locked_only_reads_no_answer() {
        // A `locked` package code carries no build: a locked-only
        // matrix has no cells to judge, so it reads NoAnswer —
        // never a ten-minute Pending for a package that is not
        // building anywhere.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "locked")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::NoAnswer
        );
        // And a locked cell beside a green one earns no verdict
        // either way: the build still reads green.
        let mixed = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "locked")],
            ),
        ]);
        assert_eq!(
            judge_build(&mixed, "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
    }

    #[test]
    fn skipped_duplicate_beside_settled_cell_defers_pending() {
        // A skipped duplicate (excluded/disabled/locked
        // package code, or an off/broken/excluded repository
        // cell) beside a retained cell of the same identity —
        // under any spelling of the arm, in either order — is
        // contradictory evidence: the parity judge defers
        // Pending, never Green on the surviving half and never
        // a vanished-cell regression against a green previous
        // version, and the settled-state read is Unsettled.
        let previous = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        for (repository_code, package_code) in [
            ("published", "excluded"),
            ("published", "disabled"),
            ("published", "locked"),
            ("broken", "succeeded"),
            ("excluded", "succeeded"),
            ("disabled", "succeeded"),
        ] {
            let settled = cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            );
            let duplicate = cell(
                "devel:foo",
                "openSUSE_Tumbleweed",
                "x86_64",
                repository_code,
                false,
                vec![status("foo", package_code)],
            );
            let other_arch = cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            );
            for cells in [
                vec![settled.clone(), duplicate.clone(), other_arch.clone()],
                vec![duplicate, settled, other_arch],
            ] {
                let matrix = results(cells);
                assert_eq!(
                    judge_build_parity(&matrix, Some(&previous), "foo", None, 1000).0,
                    BuildWaitVerdict::Pending,
                    "{repository_code}/{package_code} duplicate"
                );
                assert_eq!(
                    settled_build_state(&matrix, "foo", ValidationContext::Devel, None),
                    SettledBuildState::Succeeded,
                    "{repository_code}/{package_code}: the other arch still settles"
                );
                let judged = judged_main_cells(ValidationContext::Devel, &matrix, "foo", None);
                assert!(
                    judged.iter().any(|cell| {
                        cell.arch == "x86_64"
                            && cell.disposition == JudgedCellDisposition::Unsettled
                    }),
                    "{repository_code}/{package_code}: {judged:?}"
                );
            }
        }
    }

    #[test]
    fn previous_skipped_duplicate_does_not_defeat_vanished_guard() {
        // The skipped-duplicate conflict is candidate-side
        // discipline: a candidate green must not earn credit
        // beside a skipped duplicate. On the previous side
        // the skipped duplicate vanishes, so a proven
        // previous green still arms the vanished-arch guard
        // and the regression read, and a proven previous
        // broken still proves parity — a skipped duplicate
        // never erases the baseline it duplicates.
        for (repository_code, package_code) in [
            ("published", "excluded"),
            ("published", "disabled"),
            ("published", "locked"),
            ("broken", "succeeded"),
            ("excluded", "succeeded"),
            ("disabled", "succeeded"),
        ] {
            let green = cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            );
            let duplicate = cell(
                "devel:foo",
                "openSUSE_Tumbleweed",
                "x86_64",
                repository_code,
                false,
                vec![status("foo", package_code)],
            );
            let other_arch = cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            );
            // Candidate loses x86_64: vanished regression,
            // never Green on the surviving arch.
            let candidate = results(vec![other_arch.clone()]);
            for cells in [
                vec![green.clone(), duplicate.clone(), other_arch.clone()],
                vec![duplicate.clone(), green.clone(), other_arch.clone()],
            ] {
                let previous = results(cells);
                let (verdict, reason) =
                    judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
                assert_eq!(
                    verdict,
                    BuildWaitVerdict::Failed,
                    "{repository_code}/{package_code} previous duplicate: {reason}"
                );
                assert!(reason.contains("vanished"), "{reason}");
            }
            // Candidate breaks x86_64: regression against the
            // proven previous green, not undetermined.
            let candidate = results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "failed")],
                ),
                other_arch.clone(),
            ]);
            let previous = results(vec![green, duplicate, other_arch]);
            let (verdict, reason) =
                judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
            assert_eq!(verdict, BuildWaitVerdict::Failed, "{reason}");
            assert!(
                reason.contains("previous version built there"),
                "{repository_code}/{package_code}: {reason}"
            );
        }
        // Previous broken beside a skipped duplicate is
        // still proven parity for a broken candidate.
        let candidate = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        let previous = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Tumbleweed",
                "x86_64",
                "published",
                false,
                vec![status("foo", "excluded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
        // A skipped previous cell alone creates no baseline:
        // a broken candidate against it is undetermined.
        let previous = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "excluded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        let (verdict, reason) = judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed, "{reason}");
        assert!(reason.contains("undetermined"), "{reason}");
        // Flavor identity alike: a proven previous flavor
        // green beside a skipped flavor duplicate still
        // arms the vanished guard when the candidate flavor
        // is absent.
        let candidate = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "succeeded")],
        )]);
        let previous = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![
                    status("foo", "succeeded"),
                    status("foo:flavor", "succeeded"),
                ],
            ),
            cell(
                "devel:foo",
                "openSUSE_Tumbleweed",
                "x86_64",
                "published",
                false,
                vec![status("foo:flavor", "excluded")],
            ),
        ]);
        let (verdict, reason) = judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed, "{reason}");
        assert!(reason.contains("vanished"), "{reason}");
    }

    #[test]
    fn broken_and_excluded_cells_never_block() {
        // A broken or excluded repository cell is OBS-side state
        // (e.g. unresolvable preinstalls in the repository), not
        // this package's build: it carries no evidence either way
        // and never blocks filing — whatever package code it
        // reports, succeeded, failed, or scheduled. The healthy
        // cells judge the build alone.
        for cell_code in ["broken", "excluded"] {
            for package_code in ["succeeded", "failed", "scheduled", "blocked"] {
                let matrix = results(vec![
                    cell(
                        "devel:foo",
                        "openSUSE_Factory",
                        "x86_64",
                        "published",
                        false,
                        vec![status("foo", "succeeded")],
                    ),
                    cell(
                        "devel:foo",
                        "openSUSE_Factory_ARM",
                        "aarch64",
                        cell_code,
                        true,
                        vec![status("foo", package_code)],
                    ),
                ]);
                assert_eq!(
                    judge_build(&matrix, "foo", None, 1000).0,
                    BuildWaitVerdict::Green,
                    "{cell_code} cell with {package_code} package must not block"
                );
            }
        }
        // A matrix of only broken/excluded cells has no cells to
        // judge: NoAnswer, never Pending or Failed.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "broken",
            false,
            vec![status("foo", "failed")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::NoAnswer
        );
        // A broken package code in a healthy repository is the
        // package's own failure and still settles Failed.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "broken")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Failed
        );
    }

    #[test]
    fn package_blocked_in_published_repo_reads_blocked_upstream() {
        // The scheduled/blocked checks read the package codes,
        // not the repository codes: a package blocked in a
        // published repository is BlockedUpstream (one-hour
        // recheck), not a ten-minute Pending.
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "blocked")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::BlockedUpstream
        );
    }

    #[test]
    fn package_scheduled_in_published_repo_escalates_to_queued_stuck() {
        // Same cell-vs-package shape for the scheduled leg: a
        // package scheduled in a published repository escalates
        // to QueuedStuck after 30 minutes of waiting, and the
        // stickiness engages — the repository code never said
        // scheduled, only the package did.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "scheduled")],
        )]);
        let previous = WaitState {
            verdict: BuildWaitVerdict::Pending,
            next_check_at: 1600,
            reason: "build in flight".to_string(),
            recorded_at: 1000,
        };
        assert_eq!(
            judge_build(&matrix, "foo", Some(&previous), 1000 + QUEUED_STUCK_SECS).0,
            BuildWaitVerdict::QueuedStuck
        );
        // Inside the window it stays Pending.
        assert_eq!(
            judge_build(
                &matrix,
                "foo",
                Some(&previous),
                1000 + QUEUED_STUCK_SECS - 1
            )
            .0,
            BuildWaitVerdict::Pending
        );
    }

    #[test]
    fn out_of_scope_cells_never_block() {
        // A failed i586 cell is outside the default scope (x86_64
        // and aarch64 only), so the build reads green.
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "i586",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
    }

    #[test]
    fn dirty_cell_is_not_settled() {
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            true,
            vec![status("foo", "succeeded")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Pending
        );
    }

    /// The previous-version matrix in production shape: the
    /// update project builds in `standard`.
    fn maintenance_matrix(cells: Vec<(&str, &str)>) -> BuildMatrix {
        results(
            cells
                .into_iter()
                .map(|(arch, code)| {
                    cell(
                        "openSUSE:Leap:15.6:Update",
                        "standard",
                        arch,
                        "published",
                        false,
                        vec![status("foo", code)],
                    )
                })
                .collect(),
        )
    }

    /// The candidate matrix in production shape: the
    /// maintenance branch project carries the specified
    /// repository, the branch package its suffix.
    fn maintenance_candidate_matrix(cells: Vec<(&str, &str)>) -> BuildMatrix {
        results(
            cells
                .into_iter()
                .map(|(arch, code)| {
                    cell(
                        "home:alice:branches:OBS_Maintained:foo",
                        "openSUSE_Leap_15.6_Update",
                        arch,
                        "published",
                        false,
                        vec![status("foo.openSUSE_Leap_15.6_Update", code)],
                    )
                })
                .collect(),
        )
    }

    #[test]
    fn maintenance_1to1_exact_status_moves_any_change_blocks() {
        let repo = Some("openSUSE_Leap_15.6_Update");
        let candidate_package = "foo.openSUSE_Leap_15.6_Update";
        let previous = maintenance_matrix(vec![
            ("x86_64", "succeeded"),
            ("aarch64", "succeeded"),
            ("ppc64le", "succeeded"),
            ("s390x", "failed"),
        ]);
        // Exact 1:1, including the pre-existing s390x failure
        // at the exact same status, moves.
        let candidate = maintenance_candidate_matrix(vec![
            ("x86_64", "succeeded"),
            ("aarch64", "succeeded"),
            ("ppc64le", "succeeded"),
            ("s390x", "failed"),
        ]);
        assert_eq!(
            judge_maintenance(&candidate, Some(&previous), candidate_package, "foo", repo).0,
            BuildWaitVerdict::Green
        );
        // One arch outside any devel subset breaking blocks,
        // even with the sampled archs green.
        let candidate = maintenance_candidate_matrix(vec![
            ("x86_64", "succeeded"),
            ("aarch64", "succeeded"),
            ("ppc64le", "unresolvable"),
            ("s390x", "failed"),
        ]);
        let (verdict, reason) =
            judge_maintenance(&candidate, Some(&previous), candidate_package, "foo", repo);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("ppc64le"), "{reason}");
        // A status change on the pre-existing failure blocks
        // too: exact equality, no parity shortcut.
        let candidate = maintenance_candidate_matrix(vec![
            ("x86_64", "succeeded"),
            ("aarch64", "succeeded"),
            ("ppc64le", "succeeded"),
            ("s390x", "unresolvable"),
        ]);
        assert_eq!(
            judge_maintenance(&candidate, Some(&previous), candidate_package, "foo", repo).0,
            BuildWaitVerdict::Failed
        );
        // Missing candidate cell blocks; no previous evidence
        // blocks undetermined.
        let candidate = maintenance_candidate_matrix(vec![
            ("x86_64", "succeeded"),
            ("aarch64", "succeeded"),
            ("ppc64le", "succeeded"),
        ]);
        assert_eq!(
            judge_maintenance(&candidate, Some(&previous), candidate_package, "foo", repo).0,
            BuildWaitVerdict::Failed
        );
        assert_eq!(
            judge_maintenance(&candidate, None, candidate_package, "foo", repo).0,
            BuildWaitVerdict::Failed
        );
        // Still building defers Pending, never Green.
        let candidate = maintenance_candidate_matrix(vec![
            ("x86_64", "building"),
            ("aarch64", "succeeded"),
            ("ppc64le", "succeeded"),
            ("s390x", "failed"),
        ]);
        assert_eq!(
            judge_maintenance(&candidate, Some(&previous), candidate_package, "foo", repo).0,
            BuildWaitVerdict::Pending
        );
    }

    fn flavor_matrix(
        project: &str,
        repository: &str,
        repository_code: &str,
        dirty: bool,
        statuses: Vec<(&str, &str)>,
    ) -> BuildMatrix {
        results(vec![cell(
            project,
            repository,
            "x86_64",
            repository_code,
            dirty,
            statuses
                .into_iter()
                .map(|(package, code)| status(package, code))
                .collect(),
        )])
    }

    #[test]
    fn maintenance_flavor_cells_judge_1to1() {
        let repo = Some("openSUSE_Leap_15.6_Update");
        let previous = flavor_matrix(
            "openSUSE:Leap:15.6:Update",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        );
        // A flavor regression blocks even with the main package
        // identical.
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Leap_15.6_Update",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "failed")],
        );
        let (verdict, reason) = judge_maintenance(&candidate, Some(&previous), "foo", "foo", repo);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains(":flavor"), "{reason}");
        // A missing flavor cell blocks; an extra flavor cell
        // blocks.
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Leap_15.6_Update",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(&candidate, Some(&previous), "foo", "foo", repo).0,
            BuildWaitVerdict::Failed
        );
        let previous_main = flavor_matrix(
            "openSUSE:Leap:15.6:Update",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(&previous, Some(&previous_main), "foo", "foo", repo).0,
            BuildWaitVerdict::Failed
        );
        // Exact flavor equality moves, including a flavor failed
        // in both versions and a flavor excluded in both.
        for flavor_code in ["succeeded", "failed", "excluded"] {
            let previous = flavor_matrix(
                "openSUSE:Leap:15.6:Update",
                "standard",
                "published",
                false,
                vec![("foo", "succeeded"), ("foo:flavor", flavor_code)],
            );
            let candidate = flavor_matrix(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                "published",
                false,
                vec![("foo", "succeeded"), ("foo:flavor", flavor_code)],
            );
            assert_eq!(
                judge_maintenance(&candidate, Some(&previous), "foo", "foo", repo).0,
                BuildWaitVerdict::Green,
                "{flavor_code}"
            );
        }
        // The dotted branch package's flavor is the same flavor
        // identity as the plain package's.
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Leap_15.6_Update",
            "published",
            false,
            vec![
                ("foo.openSUSE_Leap_15.6_Update", "succeeded"),
                ("foo.openSUSE_Leap_15.6_Update:flavor", "failed"),
            ],
        );
        assert_eq!(
            judge_maintenance(
                &candidate,
                Some(&previous),
                "foo.openSUSE_Leap_15.6_Update",
                "foo",
                repo
            )
            .0,
            BuildWaitVerdict::Failed
        );
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Leap_15.6_Update",
            "published",
            false,
            vec![
                ("foo.openSUSE_Leap_15.6_Update", "succeeded"),
                ("foo.openSUSE_Leap_15.6_Update:flavor", "succeeded"),
                // Another package and its flavor are not this
                // package's cells.
                ("bar", "failed"),
                ("bar:flavor", "failed"),
                ("foo2:flavor", "failed"),
            ],
        );
        assert_eq!(
            judge_maintenance(
                &candidate,
                Some(&previous),
                "foo.openSUSE_Leap_15.6_Update",
                "foo",
                repo
            )
            .0,
            BuildWaitVerdict::Green
        );
    }

    #[test]
    fn maintenance_unsettled_equality_defers_pending() {
        let repo = Some("openSUSE_Leap_15.6_Update");
        // Equality of unsettled codes is no evidence: unknown,
        // in-flight, locked and unrecognized codes defer on
        // either side, never Green and never Failed on the
        // difference while unsettled.
        for code in [
            "unknown",
            "dispatching",
            "locked",
            "scheduling",
            "scheduled",
            "blocked",
            "building",
            "signing",
            "finished",
            "frobnicate",
        ] {
            let candidate = flavor_matrix(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                "published",
                false,
                vec![("foo", code)],
            );
            let previous = flavor_matrix(
                "openSUSE:Leap:15.6:Update",
                "standard",
                "published",
                false,
                vec![("foo", code)],
            );
            assert_eq!(
                judge_maintenance(&candidate, Some(&previous), "foo", "foo", repo).0,
                BuildWaitVerdict::Pending,
                "{code} == {code}"
            );
            let previous_settled = flavor_matrix(
                "openSUSE:Leap:15.6:Update",
                "standard",
                "published",
                false,
                vec![("foo", "succeeded")],
            );
            assert_eq!(
                judge_maintenance(&candidate, Some(&previous_settled), "foo", "foo", repo).0,
                BuildWaitVerdict::Pending,
                "candidate {code} vs settled"
            );
            let candidate_settled = flavor_matrix(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                "published",
                false,
                vec![("foo", "succeeded")],
            );
            assert_eq!(
                judge_maintenance(&candidate_settled, Some(&previous), "foo", "foo", repo).0,
                BuildWaitVerdict::Pending,
                "settled vs previous {code}"
            );
        }
        // A repository cell outside the settled allowlist
        // carries no settled evidence, whatever package code
        // it reports.
        let settled = flavor_matrix(
            "openSUSE:Leap:15.6:Update",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        for repository_code in ["broken", "excluded", "dispatching"] {
            let matrix = flavor_matrix(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                repository_code,
                false,
                vec![("foo", "succeeded")],
            );
            assert_eq!(
                judge_maintenance(&matrix, Some(&settled), "foo", "foo", repo).0,
                BuildWaitVerdict::Pending,
                "candidate repository {repository_code}"
            );
            let previous = flavor_matrix(
                "openSUSE:Leap:15.6:Update",
                "standard",
                repository_code,
                false,
                vec![("foo", "succeeded")],
            );
            let candidate_settled = flavor_matrix(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                "published",
                false,
                vec![("foo", "succeeded")],
            );
            assert_eq!(
                judge_maintenance(&candidate_settled, Some(&previous), "foo", "foo", repo).0,
                BuildWaitVerdict::Pending,
                "previous repository {repository_code}"
            );
        }
        // A dirty cell defers even at identical codes.
        let dirty = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Leap_15.6_Update",
            "published",
            true,
            vec![("foo", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(&dirty, Some(&settled), "foo", "foo", repo).0,
            BuildWaitVerdict::Pending
        );
        // Conflicting duplicates are unsettled, never a coin
        // flip.
        let conflicting = results(vec![
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                "x86_64",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
        ]);
        assert_eq!(
            judge_maintenance(&conflicting, Some(&settled), "foo", "foo", repo).0,
            BuildWaitVerdict::Pending
        );
    }

    #[test]
    fn maintenance_unsettled_repository_codes_defer_pending() {
        let repo = Some("openSUSE_Leap_15.6_Update");
        // A stale succeeded in a repository whose state is not
        // known is no evidence: unknown, locked, dispatching,
        // disabled, empty and unrecognized repository codes
        // defer against a published baseline, in either
        // direction, and equality of two such cells defers too.
        let settled = flavor_matrix(
            "openSUSE:Leap:15.6:Update",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        for repository_code in [
            "unknown",
            "locked",
            "dispatching",
            "disabled",
            "frobnicate",
            "",
        ] {
            let matrix = flavor_matrix(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                repository_code,
                false,
                vec![("foo", "succeeded")],
            );
            assert_eq!(
                judge_maintenance(&matrix, Some(&settled), "foo", "foo", repo).0,
                BuildWaitVerdict::Pending,
                "candidate repository {repository_code:?}"
            );
            let previous = flavor_matrix(
                "openSUSE:Leap:15.6:Update",
                "standard",
                repository_code,
                false,
                vec![("foo", "succeeded")],
            );
            let candidate_settled = flavor_matrix(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                "published",
                false,
                vec![("foo", "succeeded")],
            );
            assert_eq!(
                judge_maintenance(&candidate_settled, Some(&previous), "foo", "foo", repo).0,
                BuildWaitVerdict::Pending,
                "previous repository {repository_code:?}"
            );
            assert_eq!(
                judge_maintenance(&matrix, Some(&previous), "foo", "foo", repo).0,
                BuildWaitVerdict::Pending,
                "repository {repository_code:?} on both sides"
            );
        }
        // Published, unpublished, building and publishing are
        // the settled repository states: the same settled
        // package status across them is an exact 1:1 match,
        // and a dirty cell in a building repository defers.
        for repository_code in ["unpublished", "building", "publishing"] {
            let matrix = flavor_matrix(
                "home:alice:branches:foo",
                "openSUSE_Leap_15.6_Update",
                repository_code,
                false,
                vec![("foo", "succeeded")],
            );
            assert_eq!(
                judge_maintenance(&matrix, Some(&settled), "foo", "foo", repo).0,
                BuildWaitVerdict::Green,
                "candidate repository {repository_code:?}"
            );
        }
        let dirty = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Leap_15.6_Update",
            "building",
            true,
            vec![("foo", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(&dirty, Some(&settled), "foo", "foo", repo).0,
            BuildWaitVerdict::Pending
        );
    }

    #[test]
    fn devel_unsettled_repository_defers_not_green() {
        // A stale succeeded in an unknown, locked,
        // dispatching, empty or unrecognized repository is
        // unsettled evidence: the wait defers Pending against
        // a green previous version, never Green, and never
        // NoAnswer (NoAnswer proceeds past a build nobody
        // judged).
        let previous = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "succeeded")],
        )]);
        for repository_code in ["unknown", "locked", "dispatching", "frobnicate", ""] {
            let candidate = results(vec![cell(
                "home:alice:branches:foo",
                "openSUSE_Tumbleweed",
                "x86_64",
                repository_code,
                false,
                vec![status("foo", "succeeded")],
            )]);
            assert_eq!(
                judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
                BuildWaitVerdict::Pending,
                "candidate repository {repository_code:?}"
            );
            // A failed code in such a repository is unsettled
            // too: defer, not a settled regression.
            let candidate = results(vec![cell(
                "home:alice:branches:foo",
                "openSUSE_Tumbleweed",
                "x86_64",
                repository_code,
                false,
                vec![status("foo", "failed")],
            )]);
            assert_eq!(
                judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
                BuildWaitVerdict::Pending,
                "failed in candidate repository {repository_code:?}"
            );
        }
        // An in-flight repository with an in-flight package is
        // the ordinary wait: Pending.
        let candidate = results(vec![cell(
            "home:alice:branches:foo",
            "openSUSE_Tumbleweed",
            "x86_64",
            "building",
            false,
            vec![status("foo", "building")],
        )]);
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Pending
        );
        // A disabled repository is off: no cells to judge.
        let candidate = results(vec![cell(
            "home:alice:branches:foo",
            "openSUSE_Tumbleweed",
            "x86_64",
            "disabled",
            false,
            vec![status("foo", "succeeded")],
        )]);
        assert_eq!(
            judge_build(&candidate, "foo", None, 1000).0,
            BuildWaitVerdict::NoAnswer
        );
    }

    #[test]
    fn maintenance_repository_spellings_are_one_cell() {
        // Production spellings are one cell identity: the
        // candidate branch project's specified repository
        // against the Leap release project's `standard`,
        // flavors included.
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Leap_16.0",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        );
        let previous = flavor_matrix(
            "openSUSE:Leap:16.0",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(
                &candidate,
                Some(&previous),
                "foo",
                "foo",
                Some("openSUSE_Leap_16.0")
            )
            .0,
            BuildWaitVerdict::Green
        );
        // A flavor regression across the spellings still blocks.
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Leap_16.0",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "failed")],
        );
        assert_eq!(
            judge_maintenance(
                &candidate,
                Some(&previous),
                "foo",
                "foo",
                Some("openSUSE_Leap_16.0")
            )
            .0,
            BuildWaitVerdict::Failed
        );
        // Another repository's cells stay out of the specified
        // comparison.
        let candidate = results(vec![
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_16.0",
                "x86_64",
                "published",
                false,
                vec![
                    status("foo", "succeeded"),
                    status("foo:flavor", "succeeded"),
                ],
            ),
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_16.1",
                "x86_64",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
        ]);
        assert_eq!(
            judge_maintenance(
                &candidate,
                Some(&previous),
                "foo",
                "foo",
                Some("openSUSE_Leap_16.0")
            )
            .0,
            BuildWaitVerdict::Green
        );
    }

    #[test]
    fn devel_parity_flavor_cells_judge() {
        let previous = flavor_matrix(
            "devel:foo",
            "openSUSE_Factory",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        );
        // A flavor broken only in the candidate is a regression.
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Tumbleweed",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "failed")],
        );
        let (verdict, reason) = judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("build regression"), "{reason}");
        // The same flavor broken in both versions is parity.
        let previous_broken = flavor_matrix(
            "devel:foo",
            "openSUSE_Factory",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "failed")],
        );
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous_broken), "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
        // No previous flavor cell: undetermined, never parity by
        // the main package's evidence.
        let previous_main = flavor_matrix(
            "devel:foo",
            "openSUSE_Factory",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        let (verdict, reason) =
            judge_build_parity(&candidate, Some(&previous_main), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("parity undetermined"), "{reason}");
        // An excluded flavor carries no build in the devel
        // subset vocabulary, like an excluded main package.
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Tumbleweed",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "excluded")],
        );
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
        // Only excluded is subset vocabulary: a previously-green
        // flavor now locked (unsettled) or disabled (regression
        // vocabulary) vanished — the survivors never Green.
        for flavor_code in ["locked", "disabled"] {
            let candidate = flavor_matrix(
                "home:alice:branches:foo",
                "openSUSE_Tumbleweed",
                "published",
                false,
                vec![("foo", "succeeded"), ("foo:flavor", flavor_code)],
            );
            let (verdict, reason) =
                judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
            assert_eq!(verdict, BuildWaitVerdict::Failed, "{flavor_code}: {reason}");
            assert!(reason.contains("vanished"), "{flavor_code}: {reason}");
        }
        // The excluded-flavor exemption reads the same repository
        // filters as the judged cells: an excluded flavor in a
        // broken, excluded or disabled-off repository is skipped
        // evidence, not subset vocabulary, so the previously
        // green flavor vanished there.
        for repository_code in ["broken", "excluded", "disabled"] {
            let candidate = results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    repository_code,
                    false,
                    vec![status("foo:flavor", "excluded")],
                ),
            ]);
            let (verdict, reason) =
                judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
            assert_eq!(
                verdict,
                BuildWaitVerdict::Failed,
                "{repository_code}: {reason}"
            );
            assert!(reason.contains("vanished"), "{repository_code}: {reason}");
        }
        // A dirty cell carries the previous build's statuses: an
        // excluded flavor there is stale evidence, not subset
        // vocabulary for the candidate.
        let candidate = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                true,
                vec![status("foo:flavor", "excluded")],
            ),
        ]);
        let (verdict, reason) = judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed, "dirty: {reason}");
        assert!(reason.contains("vanished"), "dirty: {reason}");
        // The exemption requires settled repository evidence
        // (`repository_is_settled_evidence`): an excluded flavor
        // in a repository outside the settled allowlist that
        // this judge neither skips nor reads as off (unknown,
        // locked, pending, empty, unrecognized) is unsettled
        // evidence, not subset vocabulary, so the previously
        // green flavor vanished there — the survivors never
        // Green over it.
        for repository_code in [
            "unknown",
            "locked",
            "dispatching",
            "scheduling",
            "scheduled",
            "frobnicate",
            "",
        ] {
            let candidate = results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    repository_code,
                    false,
                    vec![status("foo:flavor", "excluded")],
                ),
            ]);
            let (verdict, reason) =
                judge_build_parity(&candidate, Some(&previous), "foo", None, 1000);
            assert_eq!(
                verdict,
                BuildWaitVerdict::Failed,
                "unsettled repository {repository_code:?}: {reason}"
            );
            assert!(
                reason.contains("vanished"),
                "unsettled repository {repository_code:?}: {reason}"
            );
        }
        // Every settled repository code carries the exemption:
        // building/publishing are aggregate activity, and a
        // non-dirty excluded flavor there is subset vocabulary
        // like in a published or unpublished repository.
        for repository_code in ["unpublished", "building", "publishing"] {
            let candidate = results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    repository_code,
                    false,
                    vec![status("foo:flavor", "excluded")],
                ),
            ]);
            assert_eq!(
                judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
                BuildWaitVerdict::Green,
                "settled repository {repository_code}"
            );
        }
        // Dirty shapes: the dirty flag unsettles the exemption
        // whatever cell shape carries it — main and flavor in
        // one dirty cell, a dirty excluded flavor in a settled
        // aggregate repository, and a dirty excluded flavor in
        // an unsettled repository. The statuses are the
        // previous build's, never subset vocabulary for the
        // candidate.
        let dirty_candidates = [
            results(vec![cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                true,
                vec![status("foo", "succeeded"), status("foo:flavor", "excluded")],
            )]),
            results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "building",
                    true,
                    vec![status("foo:flavor", "excluded")],
                ),
            ]),
            results(vec![
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "devel:foo",
                    "openSUSE_Factory",
                    "x86_64",
                    "unknown",
                    true,
                    vec![status("foo:flavor", "excluded")],
                ),
            ]),
        ];
        for (shape, candidate) in dirty_candidates.iter().enumerate() {
            let (verdict, reason) =
                judge_build_parity(candidate, Some(&previous), "foo", None, 1000);
            assert_eq!(
                verdict,
                BuildWaitVerdict::Failed,
                "dirty shape {shape}: {reason}"
            );
            assert!(reason.contains("vanished"), "dirty shape {shape}: {reason}");
        }
    }

    #[test]
    fn maintenance_home_standard_is_not_the_tumbleweed_cell() {
        // standard is the Tumbleweed arm only inside a Factory
        // project or openSUSE:Tumbleweed itself. In a home
        // project it is its own repository, and maintenance
        // matching is exact-shape per side: a home `standard`
        // is not the specified Tumbleweed repository, and a
        // Factory project's `standard` is not the Tumbleweed
        // release baseline. Neither side counts a cell.
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        let previous = flavor_matrix(
            "openSUSE:Factory",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        let (verdict, reason) = judge_maintenance(
            &candidate,
            Some(&previous),
            "foo",
            "foo",
            Some("openSUSE_Tumbleweed"),
        );
        assert_eq!(verdict, BuildWaitVerdict::Failed, "{reason}");
        assert!(
            reason.contains("0 cells candidate, 0 cells previous version"),
            "{reason}"
        );
        let candidate = results(vec![
            cell(
                "home:alice:branches:foo",
                "standard",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "home:alice:branches:foo",
                "openSUSE_Tumbleweed",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        assert_eq!(
            judge_maintenance(&candidate, Some(&previous), "foo", "foo", None).0,
            BuildWaitVerdict::Failed,
            "home standard plus Tumbleweed is two cells, not one"
        );
    }

    #[test]
    fn foreign_project_cells_earn_no_parity_or_maintenance_credit() {
        // A foreign green cell in the candidate matrix does not
        // cover the candidate's own broken cell, and a foreign
        // green cell in the previous matrix is no settled
        // previous-version evidence.
        let candidate = matrix_for(
            "home:alice:branches:foo",
            vec![
                cell(
                    "home:alice:branches:foo",
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "failed")],
                ),
                cell(
                    "openSUSE:Factory",
                    "standard",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "succeeded")],
                ),
            ],
        );
        let previous = matrix_for(
            "devel:foo",
            vec![cell(
                "home:mallory",
                "openSUSE_Tumbleweed",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            )],
        );
        assert_eq!(
            judge_build_parity(&candidate, Some(&previous), "foo", None, 1000).0,
            BuildWaitVerdict::Failed,
            "foreign previous green cannot determine the regression"
        );
        // Maintenance: the foreign cell neither fills a missing
        // candidate cell nor counts as an extra one.
        let candidate = matrix_for(
            "home:alice:branches:foo",
            vec![cell(
                "openSUSE:Leap:16.0",
                "16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            )],
        );
        let previous = flavor_matrix(
            "openSUSE:Leap:16.0",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(
                &candidate,
                Some(&previous),
                "foo",
                "foo",
                Some("openSUSE_Leap_16.0")
            )
            .0,
            BuildWaitVerdict::Failed,
            "foreign candidate cell is missing candidate evidence"
        );
    }

    #[test]
    fn maintenance_production_repository_shapes() {
        // Gitea arm, production shape: the candidate branch
        // project carries the specified repository
        // (openSUSE_Leap_16.0, added by the worker route), the
        // Leap release project builds in `standard`. Exact 1:1
        // is Green; a foreign-project cell and another
        // repository's cell earn no credit and are no extra.
        let candidate = matrix_for(
            "home:alice:branches:foo-2.0",
            vec![
                cell(
                    "home:alice:branches:foo-2.0",
                    "openSUSE_Leap_16.0",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "succeeded")],
                ),
                cell(
                    "home:alice:branches:foo-2.0",
                    "openSUSE_Leap_16.1",
                    "x86_64",
                    "published",
                    false,
                    vec![status("foo", "failed")],
                ),
                cell(
                    "home:mallory:branches:foo-2.0",
                    "openSUSE_Leap_16.0",
                    "aarch64",
                    "published",
                    false,
                    vec![status("foo", "failed")],
                ),
            ],
        );
        let previous = flavor_matrix(
            "openSUSE:Leap:16.0",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(
                &candidate,
                Some(&previous),
                "foo",
                "foo",
                Some("openSUSE_Leap_16.0")
            )
            .0,
            BuildWaitVerdict::Green,
            "candidate specified repository against release standard"
        );
        // The same candidate with only a `standard` repository
        // is not specified-repository evidence: the worker
        // route must add the specified repository, and the
        // judge fails closed with the baseline counted.
        let candidate_standard = flavor_matrix(
            "home:alice:branches:foo-2.0",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        let (verdict, reason) = judge_maintenance(
            &candidate_standard,
            Some(&previous),
            "foo",
            "foo",
            Some("openSUSE_Leap_16.0"),
        );
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(
            reason.contains("0 cells candidate, 1 cells previous version"),
            "{reason}"
        );
        // OBS arm, production shape: the maintenance branch
        // candidate carries openSUSE_Leap_15.6_Update, the
        // update project builds in `standard`.
        let candidate = flavor_matrix(
            "home:alice:branches:OBS_Maintained:foo",
            "openSUSE_Leap_15.6_Update",
            "published",
            false,
            vec![("foo.openSUSE_Leap_15.6_Update", "succeeded")],
        );
        let previous = flavor_matrix(
            "openSUSE:Leap:15.6:Update",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(
                &candidate,
                Some(&previous),
                "foo.openSUSE_Leap_15.6_Update",
                "foo",
                Some("openSUSE_Leap_15.6_Update")
            )
            .0,
            BuildWaitVerdict::Green,
            "OBS candidate specified repository against update standard"
        );
    }

    #[test]
    fn maintenance_alias_repository_cells_are_not_evidence() {
        // The filing-time verification proves the exact
        // specified repository's definition against the release
        // project's `standard`. An alias spelling of either arm
        // is a repository whose definition was never verified:
        // it earns no maintenance credit on either side, alone
        // or completing the 1:1 set. Canonical alias identity
        // stays the devel parity and classify model.
        // Candidate alias-only, both arms and the Leap 15.6
        // update variants: no candidate cell counts.
        for (specified, candidate_repository, release_project) in [
            ("openSUSE_Leap_16.0", "16.0", "openSUSE:Leap:16.0"),
            ("openSUSE_Leap_16.1", "16.1", "openSUSE:Leap:16.1"),
            (
                "openSUSE_Leap_16.0",
                "OPENSUSE_LEAP_16.0",
                "openSUSE:Leap:16.0",
            ),
            (
                "openSUSE_Leap_15.6_Update",
                "opensuse_leap_15.6_update",
                "openSUSE:Leap:15.6:Update",
            ),
            (
                "openSUSE_Leap_15.6_Update",
                "15.6_Update",
                "openSUSE:Leap:15.6:Update",
            ),
            (
                "openSUSE_Leap_15.6_Update",
                "openSUSE_Leap_15.6",
                "openSUSE:Leap:15.6:Update",
            ),
            (
                "openSUSE_Tumbleweed",
                "openSUSE_Factory",
                "openSUSE:Tumbleweed",
            ),
            (
                "openSUSE_Factory",
                "openSUSE_Tumbleweed",
                "openSUSE:Factory",
            ),
        ] {
            let candidate = flavor_matrix(
                "home:alice:branches:foo",
                candidate_repository,
                "published",
                false,
                vec![("foo", "succeeded")],
            );
            let previous = flavor_matrix(
                release_project,
                "standard",
                "published",
                false,
                vec![("foo", "succeeded")],
            );
            let (verdict, reason) =
                judge_maintenance(&candidate, Some(&previous), "foo", "foo", Some(specified));
            assert_eq!(
                verdict,
                BuildWaitVerdict::Failed,
                "candidate {candidate_repository} for {specified}: {reason}"
            );
            assert!(
                reason.contains("0 cells candidate, 1 cells previous version"),
                "candidate {candidate_repository} for {specified}: {reason}"
            );
        }
        // Baseline alias-only: the candidate carries the exact
        // specified repository, the previous side an alias, the
        // exact name inside the release project, or a
        // case-variant `standard`. No previous cell counts.
        for (specified, release_project, previous_repository) in [
            ("openSUSE_Leap_16.0", "openSUSE:Leap:16.0", "16.0"),
            ("openSUSE_Leap_16.1", "openSUSE:Leap:16.1", "16.1"),
            (
                "openSUSE_Leap_16.0",
                "openSUSE:Leap:16.0",
                "openSUSE_Leap_16.0",
            ),
            (
                "openSUSE_Leap_15.6_Update",
                "openSUSE:Leap:15.6:Update",
                "Standard",
            ),
            (
                "openSUSE_Leap_15.6_Update",
                "openSUSE:Leap:15.6:Update",
                "openSUSE_Leap_15.6_Update",
            ),
            ("openSUSE_Tumbleweed", "openSUSE:Factory", "standard"),
            (
                "openSUSE_Tumbleweed",
                "openSUSE:Tumbleweed",
                "openSUSE_Factory",
            ),
        ] {
            let candidate = flavor_matrix(
                "home:alice:branches:foo",
                specified,
                "published",
                false,
                vec![("foo", "succeeded")],
            );
            let previous = flavor_matrix(
                release_project,
                previous_repository,
                "published",
                false,
                vec![("foo", "succeeded")],
            );
            let (verdict, reason) =
                judge_maintenance(&candidate, Some(&previous), "foo", "foo", Some(specified));
            assert_eq!(
                verdict,
                BuildWaitVerdict::Failed,
                "previous {previous_repository} in {release_project} for {specified}: {reason}"
            );
            assert!(
                reason.contains("1 cells candidate, 0 cells previous version"),
                "previous {previous_repository} in {release_project} for {specified}: {reason}"
            );
        }
        // An alias completing the candidate set, by arch or by
        // flavor, leaves the specified cell missing.
        let previous = results(vec![
            cell(
                "openSUSE:Leap:16.0",
                "standard",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "openSUSE:Leap:16.0",
                "standard",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        let candidate = results(vec![
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "home:alice:branches:foo",
                "16.0",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        let (verdict, reason) = judge_maintenance(
            &candidate,
            Some(&previous),
            "foo",
            "foo",
            Some("openSUSE_Leap_16.0"),
        );
        assert_eq!(verdict, BuildWaitVerdict::Failed, "{reason}");
        assert!(reason.contains("aarch64"), "{reason}");
        let previous = flavor_matrix(
            "openSUSE:Leap:16.0",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        );
        let candidate = results(vec![
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "home:alice:branches:foo",
                "16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo:flavor", "succeeded")],
            ),
        ]);
        let (verdict, reason) = judge_maintenance(
            &candidate,
            Some(&previous),
            "foo",
            "foo",
            Some("openSUSE_Leap_16.0"),
        );
        assert_eq!(verdict, BuildWaitVerdict::Failed, "{reason}");
        assert!(reason.contains(":flavor"), "{reason}");
        // An alias completing the baseline set leaves the
        // candidate cell extra: the exact name inside the
        // release project is not its `standard`.
        let previous = results(vec![
            cell(
                "openSUSE:Leap:16.0",
                "standard",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "openSUSE:Leap:16.0",
                "openSUSE_Leap_16.0",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        let candidate = results(vec![
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_16.0",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        let (verdict, reason) = judge_maintenance(
            &candidate,
            Some(&previous),
            "foo",
            "foo",
            Some("openSUSE_Leap_16.0"),
        );
        assert_eq!(verdict, BuildWaitVerdict::Failed, "{reason}");
        assert!(reason.contains("aarch64"), "{reason}");
        // An alias beside a failed specified cell neither masks
        // it nor conflicts with it: the regression reads.
        let previous = flavor_matrix(
            "openSUSE:Leap:16.0",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        let candidate = results(vec![
            cell(
                "home:alice:branches:foo",
                "openSUSE_Leap_16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
            cell(
                "home:alice:branches:foo",
                "16.0",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        let (verdict, reason) = judge_maintenance(
            &candidate,
            Some(&previous),
            "foo",
            "foo",
            Some("openSUSE_Leap_16.0"),
        );
        assert_eq!(verdict, BuildWaitVerdict::Failed, "{reason}");
        assert!(reason.contains("maintenance regression"), "{reason}");
        // A candidate `standard` is never the specified
        // repository: not in the release project itself (that
        // is the baseline evidence) and not in a project whose
        // name folds to the specified spelling.
        let previous = flavor_matrix(
            "openSUSE:Leap:15.6:Update",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        for candidate_project in ["openSUSE:Leap:15.6:Update", "openSUSE_Leap_15.6_Update"] {
            let candidate = flavor_matrix(
                candidate_project,
                "standard",
                "published",
                false,
                vec![("foo", "succeeded")],
            );
            let (verdict, reason) = judge_maintenance(
                &candidate,
                Some(&previous),
                "foo",
                "foo",
                Some("openSUSE_Leap_15.6_Update"),
            );
            assert_eq!(
                verdict,
                BuildWaitVerdict::Failed,
                "candidate standard in {candidate_project}: {reason}"
            );
            assert!(
                reason.contains("0 cells candidate, 1 cells previous version"),
                "candidate standard in {candidate_project}: {reason}"
            );
        }
        // With no specified repository the comparison is exact
        // per repository: an alias does not key as the
        // specified name, and the production pair (candidate
        // specified name, release `standard`) is one cell.
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "16.0",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        let previous = flavor_matrix(
            "openSUSE:Leap:16.0",
            "openSUSE_Leap_16.0",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(&candidate, Some(&previous), "foo", "foo", None).0,
            BuildWaitVerdict::Failed,
            "alias keys apart from the specified name"
        );
        let candidate = flavor_matrix(
            "home:alice:branches:foo",
            "openSUSE_Leap_16.0",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        let previous = flavor_matrix(
            "openSUSE:Leap:16.0",
            "standard",
            "published",
            false,
            vec![("foo", "succeeded")],
        );
        assert_eq!(
            judge_maintenance(&candidate, Some(&previous), "foo", "foo", None).0,
            BuildWaitVerdict::Green,
            "production pair is one cell"
        );
    }

    #[test]
    fn delays_are_bounded() {
        assert_eq!(next_check_delay(BuildWaitVerdict::Green), 0);
        assert_eq!(next_check_delay(BuildWaitVerdict::NoAnswer), 0);
        assert_eq!(next_check_delay(BuildWaitVerdict::Pending), 600);
        assert_eq!(next_check_delay(BuildWaitVerdict::Failed), 3600);
        assert_eq!(next_check_delay(BuildWaitVerdict::QueuedStuck), 3600);
        assert_eq!(next_check_delay(BuildWaitVerdict::BlockedUpstream), 3600);
    }
}
