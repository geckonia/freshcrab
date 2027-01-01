//! The build-status and diff signal readers: OBS build cells
//! judged by parity against the target project, and the diff
//! scope (files, version bump, CVE ids, trivial-only) parsed
//! from the pull-request diff text. The parent module owns the
//! signal snapshot types and the refresh that records their
//! output; tests stay in the parent.

use super::{BuildCell, BuildSignal, DiffSignal, PullRequestSource};
use crate::gates::{is_changes_file, is_rpmlintrc_file, is_spec_file, is_text_file};
use crate::ident::split_repository;
use crate::scope::{
    CellBuildState, CellParity, DuplicateRelation, canonical_repository, cell_carries_no_evidence,
    cell_key, cell_parity, dedupe_duplicate_cells, flavor_suffix, repository_in_scope,
};
use crate::sources::ForgeKind;
use geectl::error::GeectlError;
use geectl::obs::CveId;
use geectl::pull_request::PullRequest;
use std::collections::HashSet;

/// The build-status signal for an OBS pull request: the build of
/// the request's current sources (the source package in its source
/// project), on Tumbleweed and Leap 16, x86_64 and aarch64, plus
/// the target (devel) package's build in the target project. A
/// failure the devel project already has is not the submitter's.
/// A read failure is `unknown`, never green.
pub(super) fn build_signal(source: &dyn PullRequestSource, pr: &PullRequest) -> BuildSignal {
    let (source_project, source_package) =
        match split_repository(ForgeKind::Obs, &pr.source.repository) {
            Some((project, package)) => (project, package),
            None => {
                return BuildSignal::unknown(Some(
                    "source names no project/package to build".to_string(),
                ));
            }
        };
    // The target (devel) cells are the previous version: read
    // them first so the candidate is judged by parity against
    // them. A failed target read leaves previous evidence
    // unknown, so a broken candidate cell reads undetermined
    // (`unknown`), never parity by assumption.
    let (target_cells, target_status, target_reason) =
        match split_repository(ForgeKind::Obs, &pr.target.repository) {
            Some((target_project, target_package)) => {
                match build_cells_for(source, target_project, target_package) {
                    Ok(cells) => {
                        // The target status is the raw
                        // aggregate: a failure devel already has
                        // reads any_failed here. Parity against
                        // these cells judges the candidate below;
                        // it never rewrites the target's own
                        // status to all_green.
                        let status = classify_build_raw(&cells);
                        (cells, status, None)
                    }
                    Err(e) => {
                        crate::error::note_geectl_auth_rejection(&e);
                        (Vec::new(), "unknown".to_string(), Some(e.to_string()))
                    }
                }
            }
            None => (
                Vec::new(),
                "unknown".to_string(),
                Some("target names no project/package to build".to_string()),
            ),
        };
    let (status, cells, reason) = if crate::error::auth_rejection_noted() && target_reason.is_some()
    {
        (
            "unknown".to_string(),
            Vec::new(),
            Some(crate::error::auth_guard_error().to_string()),
        )
    } else {
        match build_cells_for(source, source_project, source_package) {
            Ok(cells) => {
                let status = classify_build_parity(&cells, &target_cells);
                (status, cells, None)
            }
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                ("unknown".to_string(), Vec::new(), Some(e.to_string()))
            }
        }
    };
    BuildSignal {
        status,
        cells,
        target_status,
        target_reason,
        reason,
    }
}

/// The build status of one package in one project, restricted to
/// the judged scope (Tumbleweed/Factory and Leap 16 arms, every
/// spelling) and the x86_64 and
/// aarch64 architectures. Returns the aggregate status and the
/// per-cell codes behind it. The build is the package's current
/// status in the project: the read surface does not tie
/// a build to the request's exact source revision, so an older
/// green build cannot be told from a current one here — that needs
/// the build-test flow, not this read.
pub(super) fn build_cells_for(
    source: &dyn PullRequestSource,
    project: &str,
    package: &str,
) -> Result<Vec<BuildCell>, GeectlError> {
    let matrix = source.build_results(project, package)?;
    let mut cells: Vec<BuildCell> = Vec::new();
    for cell in &matrix.results {
        // Foreign-project cells earn no credit: the matrix was
        // read for `project`, and a cell naming another
        // project is not this project's build, however its
        // repository is spelled.
        if cell.project != project {
            continue;
        }
        if !repository_in_scope(&cell.project, &cell.repository) {
            continue;
        }
        if cell.arch != "x86_64" && cell.arch != "aarch64" {
            continue;
        }
        for status in &cell.statuses {
            if let Some(flavor) = flavor_suffix(&status.package, package) {
                cells.push(BuildCell {
                    project: cell.project.clone(),
                    repository: cell.repository.clone(),
                    arch: cell.arch.clone(),
                    flavor: flavor.to_string(),
                    code: status.code.clone(),
                    dirty: cell.dirty,
                    repository_code: cell.code.clone(),
                });
            }
        }
    }
    Ok(cells)
}

/// The aggregate build status over the candidate cells, judged
/// by parity with the previous version's cells: a cell broken in
/// both versions is parity and does not block, a cell green in
/// the previous version and broken in the candidate is a
/// regression (`any_failed`, determination required), and a
/// broken candidate cell with no settled previous evidence is
/// undetermined (`unknown`), never parity by assumption. Leap
/// cells count exactly like Tumbleweed cells, and a multibuild
/// flavor cell judges against the previous version's same
/// flavor. All green needs a settled pass (green or
/// parity-broken) of the main package on Tumbleweed and on
/// Leap 16, on BOTH required arches: a dirty cell is stale
/// evidence, not a pass, and a cell in a repository outside
/// the settled allowlist earns no credit either. A
/// candidate cell with an unknown outcome — an unknown or
/// unrecognized package code, main or flavor — blocks
/// all_green and reads unknown. Skipped cells
/// (excluded/disabled/locked package codes and
/// off/broken/excluded repository cells) carry no evidence
/// alone and do not block, but a skipped duplicate beside a
/// retained cell of the same identity is contradictory
/// evidence and conflicts unknown, under the shared
/// duplicate discipline the bounded-wait judge reads on the
/// candidate side ([`dedupe_candidate_cells`]); on the
/// previous side a skipped duplicate vanishes, so it never
/// erases a proven baseline.
#[cfg(test)]
pub(super) fn classify_build(cells: &[BuildCell]) -> String {
    classify_build_parity(cells, &[])
}

fn cell_state(cell: &BuildCell) -> CellBuildState {
    if crate::scope::repository_carries_no_evidence(&cell.repository_code) {
        return CellBuildState::Unknown;
    }
    // A settled package code in a repository outside the
    // settled allowlist may be stale: no green credit
    // and no failure, Unknown. An in-flight package code is a
    // build in flight whatever the repository state.
    let settled_repository = crate::scope::repository_is_settled_evidence(&cell.repository_code);
    match build_code_kind(&cell.code) {
        BuildCodeKind::Green if !cell.dirty && settled_repository => CellBuildState::Green,
        BuildCodeKind::Failed if !cell.dirty && settled_repository => CellBuildState::Broken,
        BuildCodeKind::Building => CellBuildState::Building,
        _ => CellBuildState::Unknown,
    }
}

/// The raw aggregate over one package's cells, with no parity
/// baseline: a settled broken cell is any_failed, exactly as
/// `target_status` documents. The candidate judgement is
/// [`classify_build_parity`]; the two never share a verdict by
/// feeding a package its own cells as the previous version.
pub(super) fn classify_build_raw(cells: &[BuildCell]) -> String {
    classify_build_cells(cells, None)
}

pub(super) fn classify_build_parity(cells: &[BuildCell], previous: &[BuildCell]) -> String {
    classify_build_cells(cells, Some(previous))
}

/// Collapse duplicate candidate cells by cell identity
/// under the shared duplicate discipline
/// ([`dedupe_duplicate_cells`], the same one the
/// bounded-wait judge reads): identical duplicates are one
/// cell, building-code duplicates agree with each other and
/// canonicalize to the `building` code, and conflicting
/// duplicates read as one canonical unknown cell (unknown
/// code, not dirty, published repository) in either order —
/// a green duplicate must not earn arm credit beside a
/// broken or unknown one. A skipped cell
/// ([`cell_carries_no_evidence`]: excluded/disabled/locked
/// package code, or an off/broken/excluded repository cell)
/// alone vanishes, and a skipped duplicate beside a
/// retained cell of the same identity conflicts Unknown the
/// same way, so classify never reads all_green where the
/// parity judge defers Pending on the same matrix.
/// Retained conflicting duplicates read unknown on the
/// previous-version side too, but its skipped duplicates
/// vanish there ([`classify_build_cells`]): the conflict
/// is candidate-side discipline, in both parity and raw
/// modes. A third duplicate never flips the cell back.
pub(super) fn dedupe_candidate_cells(cells: &[BuildCell]) -> Vec<BuildCell> {
    dedupe_duplicate_cells(
        cells.to_vec(),
        |cell| cell_key(&cell.project, &cell.repository, &cell.arch, &cell.flavor),
        |cell| cell_carries_no_evidence(&cell.repository_code, &cell.code),
        |existing, cell| {
            let settled = |cell: &BuildCell| {
                crate::scope::repository_is_settled_evidence(&cell.repository_code)
            };
            let building =
                |cell: &BuildCell| matches!(build_code_kind(&cell.code), BuildCodeKind::Building);
            if cell_state(existing) != cell_state(cell)
                || existing.dirty != cell.dirty
                || settled(existing) != settled(cell)
            {
                DuplicateRelation::Conflict
            } else if existing.code == cell.code {
                DuplicateRelation::Equivalent
            } else if building(existing) && building(cell) {
                DuplicateRelation::BuildingSynonyms
            } else {
                DuplicateRelation::Conflict
            }
        },
        |cell| {
            // Building synonyms: the canonical building code,
            // as in the bounded-wait dedupe.
            cell.code = "building".to_string();
        },
        |cell| {
            cell.code = "unknown".to_string();
            cell.dirty = false;
            cell.repository_code = "published".to_string();
        },
    )
}

fn classify_build_cells(cells: &[BuildCell], previous: Option<&[BuildCell]>) -> String {
    let mut previous_states: std::collections::HashMap<(String, String, String), CellBuildState> =
        std::collections::HashMap::new();
    for cell in previous.unwrap_or(&[]) {
        // Baseline side: a skipped cell vanishes, beside
        // retained evidence too, so a skipped duplicate
        // never erases a proven previous green or broken
        // into unknown — the skipped-duplicate conflict is
        // candidate-side discipline, as in the bounded-wait
        // judge.
        if cell_carries_no_evidence(&cell.repository_code, &cell.code) {
            continue;
        }
        let key = cell_key(&cell.project, &cell.repository, &cell.arch, &cell.flavor);
        let state = cell_state(cell);
        match previous_states.get(&key) {
            Some(existing) if *existing != state => {
                previous_states.insert(key, CellBuildState::Unknown);
            }
            _ => {
                previous_states.insert(key, state);
            }
        }
    }
    let mut tw_x86 = false;
    let mut tw_aarch64 = false;
    let mut leap_x86 = false;
    let mut leap_aarch64 = false;
    let mut any_building = false;
    let mut any_undetermined = false;
    let mut any_unknown = false;
    let cells = dedupe_candidate_cells(cells);
    for cell in &cells {
        // Raw mode has no baseline: a settled broken cell is a
        // failure outright, never parity and never undetermined.
        let outcome = match previous {
            Some(_) => cell_parity(
                cell_state(cell),
                previous_states
                    .get(&cell_key(
                        &cell.project,
                        &cell.repository,
                        &cell.arch,
                        &cell.flavor,
                    ))
                    .copied(),
            ),
            None => match cell_state(cell) {
                CellBuildState::Green => CellParity::Pass,
                CellBuildState::Broken => CellParity::Regression,
                CellBuildState::Building => CellParity::Building,
                CellBuildState::Unknown => CellParity::Unknown,
            },
        };
        match outcome {
            CellParity::Regression => return "any_failed".to_string(),
            CellParity::Undetermined => any_undetermined = true,
            CellParity::Building => any_building = true,
            CellParity::Pass => {
                // Pass credit by canonical arm identity, main
                // package only: every Factory spelling earns
                // the Tumbleweed credit, every Leap spelling
                // the Leap credit, and a flavor pass never
                // substitutes for the main package's cell. A
                // suffixed Factory repository earns neither: it
                // is judged, but it is not the Tumbleweed arm.
                if !cell.flavor.is_empty() {
                    continue;
                }
                match canonical_repository(&cell.project, &cell.repository).as_deref() {
                    Some("opensuse_tumbleweed") => {
                        if cell.arch == "x86_64" {
                            tw_x86 = true;
                        } else if cell.arch == "aarch64" {
                            tw_aarch64 = true;
                        }
                    }
                    Some(repo) if repo.starts_with("16.") => {
                        if cell.arch == "x86_64" {
                            leap_x86 = true;
                        } else if cell.arch == "aarch64" {
                            leap_aarch64 = true;
                        }
                    }
                    _ => {}
                }
            }
            CellParity::Unknown => {
                // An unknown candidate outcome blocks all_green:
                // unknown or unrecognized evidence, main or
                // flavor, is unsettled, never silently dropped.
                // Skipped cells never reach this loop alone —
                // the dedupe drops them — and a skipped
                // duplicate beside retained evidence arrives
                // here as the canonical unknown conflict cell.
                any_unknown = true;
            }
        }
    }
    if any_building {
        return "building".to_string();
    }
    if !any_undetermined && !any_unknown && tw_x86 && tw_aarch64 && leap_x86 && leap_aarch64 {
        return "all_green".to_string();
    }
    "unknown".to_string()
}

enum BuildCodeKind {
    Green,
    Failed,
    Building,
    NoEvidence,
}

/// The kind of one OBS package build code. The in-progress set
/// is geectl's waiting set (`geectl::obs::is_pending_code`): a
/// `scheduling` cell still carries the previous build's statuses
/// and a `finished` cell is built but not yet published, so both are
/// a build in flight. `finishing` is not an OBS code — it appears in
/// no authoritative enumeration — so it earns no signal. `disabled`,
/// `excluded`, and `locked` carry no evidence either way: the package
/// is not built in that cell, which is neither green nor failed.
fn build_code_kind(code: &str) -> BuildCodeKind {
    if geectl::obs::is_pending_code(code) {
        return BuildCodeKind::Building;
    }
    match code {
        "succeeded" => BuildCodeKind::Green,
        "failed" | "unresolvable" | "broken" => BuildCodeKind::Failed,
        _ => BuildCodeKind::NoEvidence,
    }
}

/// The CVE ids named in `text`, normalized and deduplicated.
/// Uses geectl's `CveId::parse` as the validator, so the format
/// is geectl's, not a copy of it here. A single pass over the
/// bytes, ASCII-casefolded in place: the text is never lowercased
/// (a non-ASCII letter such as Turkish İ expands under
/// `to_lowercase`, so byte offsets from the lowercased copy can
/// exceed the original and slice it out of bounds — this scan
/// only ever indexes the original bytes). Inputs are capped:
/// only the first `MAX_CVE_SCAN_BYTES` bytes are scanned and at
/// most `MAX_CVE_IDS` ids are collected, so an attacker-controlled
/// title or diff cannot grow the snapshot without bound.
const MAX_CVE_SCAN_BYTES: usize = 1_000_000;
pub(super) const MAX_CVE_IDS: usize = 1_000;

/// The most diff lines `parse_diff` reads, and the most files it
/// tracks: a diff is attacker-controlled text, so an unbounded
/// parse would let one submission grow the snapshot without bound.
/// Past the line cap the parse stops (the diff is not a version
/// bump — the uninspected tail may hold anything); past the file
/// cap new files are no longer recorded.
pub(super) const MAX_DIFF_LINES: usize = 200_000;
pub(super) const MAX_DIFF_FILES: usize = 10_000;

pub(super) fn cve_ids_in(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let bytes = text.as_bytes();
    let limit = bytes.len().min(MAX_CVE_SCAN_BYTES);
    let mut i = 0;
    while i + 4 <= limit {
        // ASCII-casefold "cve-" in place: only the four letters
        // are compared, so the offsets are the original's.
        if bytes[i].eq_ignore_ascii_case(&b'c')
            && bytes[i + 1].eq_ignore_ascii_case(&b'v')
            && bytes[i + 2].eq_ignore_ascii_case(&b'e')
            && bytes[i + 3] == b'-'
        {
            let start = i;
            let mut end = start;
            while end < limit && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
                end += 1;
            }
            let mut candidate = &text[start..end];
            // A token may carry a dash suffix
            // (`CVE-2026-12345-fixed`): retry the longest
            // dash-truncated prefix that parses, so the embedded
            // CVE is not missed entirely.
            while !candidate.is_empty() {
                if let Ok(parsed) = CveId::parse(candidate) {
                    let id = parsed.to_string();
                    if seen.insert(id.clone()) {
                        found.push(id);
                    }
                    break;
                }
                match candidate.rfind('-') {
                    Some(idx) => candidate = &candidate[..idx],
                    None => break,
                }
            }
            if found.len() >= MAX_CVE_IDS {
                break;
            }
            i = end.max(start + 1);
        } else {
            i += 1;
        }
    }
    found
}

/// Record `path` in a capped file list: deduped by `seen`,
/// stored while under the cap, and past the cap the parse is
/// marked truncated — a path seen but not stored must never
/// read as a complete manifest.
fn record_capped(
    seen: &mut HashSet<String>,
    list: &mut Vec<String>,
    path: &str,
    truncated: &mut bool,
) {
    if seen.insert(path.to_string()) {
        if list.len() < MAX_DIFF_FILES {
            list.push(path.to_string());
        } else {
            *truncated = true;
        }
    }
}

/// Parse a diff into the diff-scope signal. The diff is
/// caller-consumed text (geectl returns it unparsed); the parsing
/// here is freshcrab's own read of the text, not an OBS or Gitea
/// API call. Two formats arrive: git-style (Gitea; `diff --git`,
/// `a/`/`b/` prefixes) and OBS plain text (sectioned:
/// `changes files:`, `spec files:`, `other changes:`, with bare
/// `---`/`+++` lines and `++++++ new ... file:` markers). Under
/// `other changes:` a `++++++` marker decides what follows: an
/// archive (or an `old -> new` tarball change) means tarball
/// contents to skip, while a plain file (`_patchinfo`, a service
/// file) is a package file to parse — the section label alone
/// cannot tell them apart. `version_bump_only` is a heuristic:
/// every file is a spec or a changelog, every changed spec line
/// is a version or release line (or a changelog entry line), and
/// the changelog only gains lines.
pub(super) fn parse_diff(text: &str) -> DiffSignal {
    let mut files: Vec<String> = Vec::new();
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut new_files: Vec<String> = Vec::new();
    let mut seen_new_files: HashSet<String> = HashSet::new();
    let mut current: Option<String> = None;
    // True once a `diff --git` header set `current`: the `---`/`+++`
    // lines then carry `a/`/`b/` prefixes to strip. OBS plain-text
    // diffs have no `diff --git` lines and bare paths.
    let mut current_git_style = false;
    // Set by a `++++++ new ... file:` marker or `--- /dev/null`:
    // the next file header is a new file.
    let mut pending_new = false;
    // True while the hunks after a `++++++` marker are tarball
    // contents: an archive (or an `old -> new` tarball change)
    // names tarball contents to skip; a plain file names a package
    // file to parse. Reset by every section header, so a new
    // section starts with package files.
    let mut in_tarball_contents = false;
    // True when the diff changed tarball contents the parser
    // skipped uninspected: the change is not just a version bump,
    // and the skipped files are recorded here instead of silently
    // dropped.
    let mut tarball_changed = false;
    // True inside a spec `%changelog` section (per file): only
    // there is a `- ` bullet a changelog entry line.
    let mut in_changelog = false;
    let mut spec_changed = false;
    let mut patches_changed = false;
    let mut changelog_changed = false;
    // True when the diff adds a version: a `Version:` tag or a
    // `%define` / `%global` whose macro name is exactly `version`.
    // A bump must add one; a Release-only change is not a bump.
    let mut version_changed = false;
    let mut new_version: Option<String> = None;
    let mut cve_ids: Vec<String> = Vec::new();
    let mut seen_cves: HashSet<String> = HashSet::new();
    // (file, added, content, changelog line) for the changed
    // lines, so the version-bump check runs after the whole diff
    // is read.
    let mut changed: Vec<(String, bool, String, bool)> = Vec::new();
    // A diff is attacker-controlled text: cap what is parsed, so
    // a huge diff cannot grow the snapshot without bound. Past
    // the cap the parse stops and the diff is not a version bump
    // (the uninspected tail may hold anything).
    let mut lines_seen = 0usize;
    let mut truncated = false;
    // Diff-text check state (see `DiffSignal::text_checks`):
    // streaming, per file, reset at every file and hunk
    // boundary — state a hunk does not show is unknown, never
    // assumed, so a check fires only on positive evidence
    // inside one hunk.
    let mut deleted_files: Vec<String> = Vec::new();
    let mut seen_deleted_files: HashSet<String> = HashSet::new();
    let mut if_depth = 0usize;
    let mut in_check = false;
    let mut pending_if_zero = false;
    // Per spec file: a %check dropped in one spec is never
    // cleared by a header or reason in another.
    let mut check_weakened_files: HashSet<String> = HashSet::new();
    let mut check_dropped_files: HashSet<String> = HashSet::new();
    let mut check_header_added_files: HashSet<String> = HashSet::new();
    // File-level twin of the hunk-local set above: a `%check`
    // header added in any hunk is evidence the section was
    // re-added, and a later unrelated hunk must not erase it.
    let mut check_header_added_ever_files: HashSet<String> = HashSet::new();
    // Weakening tokens inside a suite the same diff added,
    // and reason comments added inside %check, per file.
    let mut new_suite_weakened_files: HashSet<String> = HashSet::new();
    let mut check_reason_files: HashSet<String> = HashSet::new();
    let mut renamed_files: Vec<(String, String)> = Vec::new();
    let mut pending_rename_from: Option<String> = None;
    let mut set_badness = false;
    let mut patch_source_in_conditional = false;

    for line in text.lines() {
        lines_seen += 1;
        if lines_seen > MAX_DIFF_LINES {
            truncated = true;
            break;
        }
        // OBS section headers reset the tarball-contents state: a
        // new section starts with package files. A bare `other
        // changes:` line can only be a section header: hunk lines
        // carry a `+`, `-`, ` `, or `@@` prefix.
        match line {
            "changes files:" | "spec files:" | "dsc files:" | "old:" | "new:"
            | "other changes:" => {
                in_tarball_contents = false;
            }
            _ => {}
        }
        // A `++++++` marker names what follows: an archive (or an
        // `old -> new` tarball change) means tarball contents to
        // skip; a plain file means a package file to parse, and a
        // ` (new)` suffix (or a `new ... file:` marker) marks it
        // new.
        if let Some(marker) = line.strip_prefix("++++++ ") {
            if is_tarball_marker(marker) {
                in_tarball_contents = true;
                tarball_changed = true;
            } else {
                in_tarball_contents = false;
                if let Some((old, new)) = marker.split_once(" -> ") {
                    if renamed_files.len() < MAX_DIFF_FILES {
                        renamed_files.push((old.to_string(), new.to_string()));
                    } else {
                        truncated = true;
                    }
                    record_capped(&mut seen_files, &mut files, old, &mut truncated);
                    record_capped(
                        &mut seen_deleted_files,
                        &mut deleted_files,
                        old,
                        &mut truncated,
                    );
                    record_capped(&mut seen_new_files, &mut new_files, new, &mut truncated);
                } else if let Some(deleted) = marker.strip_suffix(" (deleted)") {
                    record_capped(&mut seen_files, &mut files, deleted, &mut truncated);
                    record_capped(
                        &mut seen_deleted_files,
                        &mut deleted_files,
                        deleted,
                        &mut truncated,
                    );
                } else if marker.ends_with(" (new)") || marker.starts_with("new ") {
                    pending_new = true;
                }
            }
            continue;
        }
        if in_tarball_contents {
            continue;
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let path = rest
                .rsplit_once(" b/")
                .map(|(_, path)| path)
                .unwrap_or(rest);
            current = Some(path.to_string());
            current_git_style = true;
            in_changelog = false;
            pending_new = false;
            if_depth = 0;
            in_check = false;
            pending_if_zero = false;
            record_capped(&mut seen_files, &mut files, path, &mut truncated);
            continue;
        }
        if let Some(rest) = line.strip_prefix("rename from ") {
            pending_rename_from = Some(rest.to_string());
            record_capped(&mut seen_files, &mut files, rest, &mut truncated);
            record_capped(
                &mut seen_deleted_files,
                &mut deleted_files,
                rest,
                &mut truncated,
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix("rename to ") {
            if let Some(old) = pending_rename_from.take() {
                if renamed_files.len() < MAX_DIFF_FILES {
                    renamed_files.push((old, rest.to_string()));
                } else {
                    truncated = true;
                }
            }
            record_capped(&mut seen_new_files, &mut new_files, rest, &mut truncated);
            continue;
        }
        if let Some(rest) = line.strip_prefix("copy from ") {
            record_capped(&mut seen_files, &mut files, rest, &mut truncated);
            continue;
        }
        if let Some(rest) = line.strip_prefix("copy to ") {
            record_capped(&mut seen_new_files, &mut new_files, rest, &mut truncated);
            continue;
        }
        if line.starts_with("deleted file mode") {
            if let Some(path) = &current {
                record_capped(
                    &mut seen_deleted_files,
                    &mut deleted_files,
                    path,
                    &mut truncated,
                );
            }
            continue;
        }
        if line.starts_with("new file mode") {
            if let Some(path) = &current {
                record_capped(&mut seen_new_files, &mut new_files, path, &mut truncated);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let path = header_path(rest, if current_git_style { Some("a/") } else { None });
            if path == "/dev/null" {
                pending_new = true;
            } else {
                current = Some(path.clone());
                in_changelog = false;
                if_depth = 0;
                in_check = false;
                pending_if_zero = false;
                record_capped(&mut seen_files, &mut files, &path, &mut truncated);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            let path = header_path(rest, if current_git_style { Some("b/") } else { None });
            if path == "/dev/null" {
                if let Some(deleted) = &current {
                    record_capped(
                        &mut seen_deleted_files,
                        &mut deleted_files,
                        deleted,
                        &mut truncated,
                    );
                }
            } else {
                current = Some(path.clone());
                in_changelog = false;
                if_depth = 0;
                in_check = false;
                pending_if_zero = false;
                record_capped(&mut seen_files, &mut files, &path, &mut truncated);
                if pending_new {
                    record_capped(&mut seen_new_files, &mut new_files, &path, &mut truncated);
                    pending_new = false;
                }
            }
            // `+++ /dev/null`: a deleted file; `current` stays
            // from the `---` line.
            continue;
        }
        if line.starts_with("@@ ") {
            check_header_added_files.clear();
            // A new hunk: conditional/section state between
            // hunks is unshown, so it resets to unknown.
            if_depth = 0;
            in_check = false;
            pending_if_zero = false;
            continue;
        }
        let Some(path) = &current else {
            continue;
        };
        // Context lines carry the spec section state.
        if let Some(context) = line.strip_prefix(' ') {
            if let Some(is_changelog) = section_header(context) {
                in_changelog = is_changelog;
                in_check = is_check_header(context);
                if pending_if_zero && in_check {
                    check_weakened_files.insert(path.clone());
                }
                pending_if_zero = false;
            }
            if is_spec_file(path) {
                if is_conditional_open(context) {
                    if_depth += 1;
                } else if is_conditional_close(context) {
                    if_depth = if_depth.saturating_sub(1);
                    pending_if_zero = false;
                } else if is_conditional_else(context) {
                    pending_if_zero = false;
                }
            }
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            if line.starts_with("+++") {
                continue;
            }
            if let Some(is_changelog) = section_header(added) {
                in_changelog = is_changelog;
                in_check = is_check_header(added);
                if in_check {
                    check_header_added_files.insert(path.clone());
                    check_header_added_ever_files.insert(path.clone());
                    if pending_if_zero {
                        check_weakened_files.insert(path.clone());
                    }
                }
                pending_if_zero = false;
            }
            if is_spec_file(path) {
                if is_conditional_open(added) {
                    if is_if_zero(added) {
                        if in_check {
                            check_weakened_files.insert(path.clone());
                        } else {
                            pending_if_zero = true;
                        }
                    }
                    if_depth += 1;
                } else if is_conditional_close(added) {
                    if_depth = if_depth.saturating_sub(1);
                    pending_if_zero = false;
                } else if is_conditional_else(added) {
                    pending_if_zero = false;
                } else if if_depth > 0 && is_patch_source_declaration(added) {
                    patch_source_in_conditional = true;
                }
                if in_check
                    && added.trim_start().starts_with('#')
                    && added.split_whitespace().count() >= 5
                {
                    check_reason_files.insert(path.clone());
                }
                if in_check && check_line_weakens(added) {
                    if check_header_added_files.contains(path) {
                        new_suite_weakened_files.insert(path.clone());
                    } else {
                        check_weakened_files.insert(path.clone());
                    }
                }
            }
            if is_rpmlintrc_file(path) && added.trim_start().starts_with("setBadness(") {
                set_badness = true;
            }
            let is_changelog_line = is_changes_file(path) || in_changelog;
            changed.push((path.clone(), true, added.to_string(), is_changelog_line));
        } else if let Some(removed) = line.strip_prefix('-') {
            if line.starts_with("---") {
                continue;
            }
            if let Some(is_changelog) = section_header(removed) {
                in_changelog = is_changelog;
                if is_spec_file(path) && is_check_header(removed) {
                    check_dropped_files.insert(path.clone());
                }
            }
            let is_changelog_line = is_changes_file(path) || in_changelog;
            changed.push((path.clone(), false, removed.to_string(), is_changelog_line));
        }
    }

    for (path, added, content, _) in &changed {
        if is_spec_file(path) {
            spec_changed = true;
            if *added && let Some(version) = version_line(content) {
                new_version = Some(worst_new_version(new_version, version));
            }
            if *added && is_version_definition(content) {
                version_changed = true;
            }
        } else if is_changes_file(path) {
            changelog_changed = true;
        }
        if path.ends_with(".patch") || path.ends_with(".diff") {
            patches_changed = true;
        }
        // Each `cve_ids_in` call caps at MAX_CVE_IDS, but the
        // call runs per added line: without a total cap the list
        // grows with the diff. Stop collecting at the cap instead.
        if *added && cve_ids.len() < MAX_CVE_IDS {
            for found in cve_ids_in(content) {
                if seen_cves.insert(found.clone()) {
                    cve_ids.push(found);
                    if cve_ids.len() >= MAX_CVE_IDS {
                        break;
                    }
                }
            }
        }
    }
    cve_ids.sort();

    // A bump touches the spec (the Version: line) and the changelog
    // (a new entry); a changelog-only change is not a bump. A bump
    // must add a Version: (a Release-only change is not one), must
    // not change tarball contents the parser skipped, and must not
    // have been truncated at the parse cap (the uninspected tail
    // may hold anything).
    let version_bump_only = !files.is_empty()
        && deleted_files.is_empty()
        && spec_changed
        && version_changed
        && !tarball_changed
        && !truncated
        && files.iter().all(|f| is_text_file(f))
        && changed.iter().all(|(path, added, content, is_changelog)| {
            if is_changes_file(path) {
                // A bump only adds changelog entries.
                *added
            } else {
                // .spec: only version, release, and changelog lines.
                is_version_line(content, *is_changelog)
            }
        });

    // Trivial-only: the diff touches nothing but the changelog,
    // and only adds to it. A changelog-only diff changes wording
    // and format only, by construction — but only when the whole
    // diff was inspected (a truncated diff may hide anything in
    // its tail), no CVE is named (a changelog entry naming a CVE
    // it does not fix is a content claim, not wording), and every
    // changed changelog line is an addition: a deletion removes
    // content, it does not reword it — and a removed line naming
    // a CVE is never scanned (CVEs are collected from added
    // lines only). The `files` check covers spec and patch
    // changes; a new `.changes` file is not trivial-only either
    // (its content is new, not a wording tweak of existing
    // entries).
    let trivial_only = changelog_changed
        && deleted_files.is_empty()
        && !files.is_empty()
        && files.iter().all(|f| is_changes_file(f))
        && !new_files.iter().any(|f| is_changes_file(f))
        && changed
            .iter()
            .filter(|(path, _, _, _)| is_changes_file(path))
            .all(|(_, added, _, _)| *added)
        && cve_ids.is_empty()
        && !tarball_changed
        && !truncated;

    // The bounded diff-text checks, in fixed order. Each
    // fires only on positive evidence in the inspected diff;
    // the two absence checks (a patch the changelog never
    // names, a changelog claim no hunk matches) stay silent
    // on a truncated diff, whose uninspected tail may hold
    // the naming entry or the claimed patch.
    let added_changelog: Vec<&str> = changed
        .iter()
        .filter(|(path, added, _, is_changelog)| *added && (is_changes_file(path) || *is_changelog))
        .map(|(_, _, content, _)| content.as_str())
        .collect();
    // Naming evidence: the added changelog entry, plus added
    // spec changelog bullets (the %changelog header may sit
    // outside the hunk). Token-exact, shared with the claim
    // check: `data.patch` never names `a.patch`.
    let naming_lines: Vec<&str> = added_changelog
        .iter()
        .copied()
        .chain(changed.iter().filter_map(|(path, added, content, _)| {
            (*added && is_spec_file(path) && content.trim_start().starts_with("- "))
                .then_some(content.as_str())
        }))
        .collect();
    // Index once: each naming line is tokenized a single time,
    // and the claim check below reads the same index plus the
    // changed-file basenames instead of rescanning per patch.
    let named_patches: HashSet<&str> = naming_lines
        .iter()
        .flat_map(|line| patch_tokens(line))
        .collect();
    let changed_basenames: HashSet<&str> = files
        .iter()
        .chain(new_files.iter())
        .chain(deleted_files.iter())
        .map(|path| basename(path))
        .collect();
    let renamed_named: HashSet<&str> = renamed_files
        .iter()
        .filter(|(old, new)| {
            named_patches.contains(basename(old)) || named_patches.contains(basename(new))
        })
        .flat_map(|(old, new)| [old.as_str(), new.as_str()])
        .collect();
    let patch_named = |name: &str| named_patches.contains(name);
    // A first submission (new spec or new .changes) does not
    // enumerate its patches in the initial entry.
    let first_submission = new_files
        .iter()
        .any(|path| is_spec_file(path) || is_changes_file(path));
    let mut text_checks: Vec<String> = Vec::new();
    if !truncated
        && !first_submission
        && new_files
            .iter()
            .chain(deleted_files.iter())
            .filter(|path| is_patch_file(path))
            .any(|path| !patch_named(basename(path)) && !renamed_named.contains(path.as_str()))
    {
        text_checks.push("patch-not-in-changes".to_string());
    }
    if changed.iter().any(|(path, added, content, _)| {
        !*added && is_changes_file(path) && !content.trim().is_empty()
    }) {
        text_checks.push("changes-not-insertion-only".to_string());
    }
    if set_badness {
        text_checks.push("set-badness".to_string());
    }
    // The reason: a substantive comment added inside
    // %check in that file, plus an added changelog bullet
    // naming the suite or the act. Either alone is not the
    // documented exception.
    let changelog_reason = added_changelog.iter().any(|line| {
        line.trim_start().starts_with("- ")
            && line
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '%')
                .any(|word| {
                    [
                        "check", "%check", "test", "tests", "disable", "disabled", "skip",
                        "exclude", "drop", "dropped",
                    ]
                    .iter()
                    .any(|term| word.eq_ignore_ascii_case(term))
                })
    });
    let check_weakened = check_weakened_files
        .iter()
        .chain(check_dropped_files.iter())
        .any(|file| {
            let readded_masked =
                check_dropped_files.contains(file) && new_suite_weakened_files.contains(file);
            if !check_weakened_files.contains(file)
                && check_header_added_ever_files.contains(file)
                && !readded_masked
            {
                return false;
            }
            !(check_reason_files.contains(file) && changelog_reason)
        });
    if check_weakened {
        text_checks.push("check-weakened".to_string());
    }
    if patch_source_in_conditional {
        text_checks.push("patch-source-in-conditional".to_string());
    }
    if !truncated
        && added_changelog
            .iter()
            .filter(|line| line.trim_start().starts_with("- "))
            .any(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                words.iter().enumerate().any(|(idx, word)| {
                    // `patch_tokens` carries the URL exclusion:
                    // a changelog URL ending in `.patch` is not
                    // a claim about a local patch file.
                    let Some(name) = patch_tokens(word).next() else {
                        return false;
                    };
                    !changed_basenames.contains(name)
                        && words[idx.saturating_sub(5)..idx].iter().any(|prior| {
                            let prior = prior
                                .trim_matches(|c: char| !c.is_ascii_alphabetic())
                                .to_ascii_lowercase();
                            [
                                "add",
                                "adds",
                                "added",
                                "adding",
                                "drop",
                                "drops",
                                "dropped",
                                "dropping",
                                "remove",
                                "removes",
                                "removed",
                                "removing",
                                "refresh",
                                "refreshes",
                                "refreshed",
                                "refreshing",
                                "update",
                                "updates",
                                "updated",
                                "updating",
                                "rebase",
                                "rebases",
                                "rebased",
                                "rebasing",
                                "rename",
                                "renames",
                                "renamed",
                                "renaming",
                            ]
                            .contains(&prior.as_str())
                        })
                })
            })
    {
        text_checks.push("changelog-claim-unmatched".to_string());
    }

    DiffSignal {
        files,
        spec_changed,
        version_bump_only,
        patches_changed,
        new_files,
        changelog_changed,
        new_version,
        cve_ids,
        tarball_changed,
        truncated,
        trivial_only,
        text_checks,
        reason: truncated
            .then_some("diff truncated at the parse cap; uninspected tail".to_string()),
    }
}

/// The basename of a diff path.
fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// True for a patch file name (`.patch` / `.diff`).
fn is_patch_file(path: &str) -> bool {
    path.ends_with(".patch") || path.ends_with(".diff")
}

/// The patch file names a line names as whole tokens:
/// whitespace-split, punctuation-trimmed, basename-exact.
/// URL tokens name no package patch.
fn patch_tokens(line: &str) -> impl Iterator<Item = &str> {
    line.split_whitespace().filter_map(|word| {
        if word.contains("://") {
            return None;
        }
        // Scheme-less host path (`example.org/fix.patch`) is
        // a URL in shorthand, not a local patch claim; a local
        // path's first segment carries no dot.
        if let Some((host, _)) = word.split_once('/')
            && host.contains('.')
            && host != "."
            && host != ".."
        {
            return None;
        }
        let name = basename(word.trim_matches(|c: char| {
            matches!(
                c,
                ':' | ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '`' | '.'
            )
        }));
        is_patch_file(name).then_some(name)
    })
}

/// True for a `%check` section header line.
fn is_check_header(content: &str) -> bool {
    let trimmed = content.trim_start();
    trimmed.eq_ignore_ascii_case("%check")
        || (trimmed
            .get(..6)
            .is_some_and(|head| head.eq_ignore_ascii_case("%check"))
            && trimmed[6..].starts_with([' ', '\t']))
}

/// True for a conditional opener, judged by the shared
/// spec directive reader (glued `%if0%{?suse_version}`
/// included).
fn is_conditional_open(content: &str) -> bool {
    let directive = content.split_whitespace().next().unwrap_or("");
    crate::version::spec_if_directive(directive)
}

/// True for `%endif` as a whole directive.
fn is_conditional_close(content: &str) -> bool {
    content
        .split_whitespace()
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("%endif"))
}

/// True for `%else` / `%elif*` as a whole directive.
fn is_conditional_else(content: &str) -> bool {
    content.split_whitespace().next().is_some_and(|word| {
        word.eq_ignore_ascii_case("%else")
            || ["%elif", "%elifarch", "%elifos", "%elifnarch", "%elifnos"]
                .iter()
                .any(|directive| {
                    word.get(..directive.len())
                        .is_some_and(|head| head.eq_ignore_ascii_case(directive))
                        && word[directive.len()..]
                            .chars()
                            .next()
                            .is_none_or(|c| !c.is_ascii_alphabetic())
                })
    })
}

/// True for `%if 0` / `%if0` — the wrap that disables what
/// follows. `%if 0%{?suse_version}` is a version guard, not
/// a disable, and never matches.
fn is_if_zero(content: &str) -> bool {
    let trimmed = content.trim_start();
    let Some(rest) = trimmed
        .get(..3)
        .filter(|head| head.eq_ignore_ascii_case("%if"))
        .map(|_| &trimmed[3..])
    else {
        return false;
    };
    let rest = rest.split('#').next().unwrap_or("").trim();
    !rest.is_empty() && rest.bytes().all(|byte| byte == b'0')
}

/// True for a `Patch:` / `PatchN:` / `Source:` / `SourceN:`
/// declaration line.
fn is_patch_source_declaration(content: &str) -> bool {
    let trimmed = content.trim_start();
    for tag in ["Patch", "Source"] {
        if let Some(rest) = trimmed
            .get(..tag.len())
            .filter(|head| head.eq_ignore_ascii_case(tag))
            .map(|_| &trimmed[tag.len()..])
        {
            let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            if rest.starts_with(':') {
                return true;
            }
        }
    }
    false
}

/// True for an added `%check` line that masks or narrows
/// the suite, judged on shell tokens per command segment:
/// `|| true` / `|| :` as a segment, `--exclude` / `--skip`
/// as whole options (never `--exclude-dir`), or `-k not`.
/// Comment text, inline comments, and echo/printf segments
/// mention flags; they do not run them.
fn check_line_weakens(content: &str) -> bool {
    let trimmed = content.trim_start();
    if trimmed.starts_with('#') {
        return false;
    }
    let code = match content.find(" #") {
        Some(idx) if content[..idx].matches('"').count().is_multiple_of(2) => &content[..idx],
        _ => content,
    };
    for segment in code.split([';', '&']) {
        let segment = segment.trim();
        if segment.starts_with("echo ") || segment.starts_with("printf ") {
            continue;
        }
        let command = segment
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_start_matches('(');
        if [
            "grep", "egrep", "fgrep", "rsync", "find", "cp", "mv", "rm", "ls", "cat", "sed", "awk",
            "tar", "install", "mkdir", "chmod", "ln",
        ]
        .contains(&command)
        {
            continue;
        }
        for token in segment.split_whitespace() {
            let token = token.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ';'));
            if token == "--exclude"
                || token == "--skip"
                || token.starts_with("--exclude=")
                || token.starts_with("--skip=")
            {
                return true;
            }
        }
        if ["-k not ", "-k 'not ", "-k \"not "]
            .iter()
            .any(|token| segment.contains(token))
            || segment.trim_end().ends_with("-k not")
        {
            return true;
        }
    }
    code.split("||").skip(1).any(|segment| {
        let segment = segment.trim();
        segment == "true"
            || segment.starts_with("true ")
            || segment.starts_with("true;")
            || segment == ":"
            || segment.starts_with(": ")
            || segment.starts_with(":;")
    })
}

/// True for a `++++++` marker naming tarball contents. OBS's
/// diff generator (`BSSrcServer::Srcdiff::srcdiff`, the `doarchive`
/// regex) tardiffs exactly `.tar`, `.tgz`, `.tar.gz`,
/// `.tar.bz2`, `.tbz`, `.tar.xz`, `.tar.zst`, `.tar.zstd`,
/// `.gem`, `.obscpio`, `.livebuild`, `.zip`; everything else gets
/// a plain filediff — including bare `.gz`/`.bz2`/`.xz`/`.zst`
/// (decompressed and diffed) and `.tbz2`/`.txz`/`.tzst`/`.7z`/`.rar`.
/// A `old -> new` rename marker is a tardiff only when the new
/// side is an archive; a renamed plain file gets a plain filediff.
fn is_tarball_marker(marker: &str) -> bool {
    // A rename names tarball contents only when the new side is
    // an archive.
    let name = match marker.split_once(" -> ") {
        Some((_, new)) => new,
        None => marker,
    };
    // A new archive is still an archive. No lowercasing: OBS's
    // regex is case-sensitive, so an uppercase extension is a
    // plain filediff there too.
    let name = name
        .strip_suffix(" (new)")
        .or_else(|| name.strip_suffix(" (deleted)"))
        .unwrap_or(name);
    name.ends_with(".tar")
        || name.ends_with(".tgz")
        || name.ends_with(".tar.gz")
        || name.ends_with(".tar.bz2")
        || name.ends_with(".tbz")
        || name.ends_with(".tar.xz")
        || name.ends_with(".tar.zst")
        || name.ends_with(".tar.zstd")
        || name.ends_with(".gem")
        || name.ends_with(".obscpio")
        || name.ends_with(".livebuild")
        || name.ends_with(".zip")
}

/// The file path from a `---`/`+++` header line: strip a trailing
/// tab + revision/timestamp, and the `a/`/`b/` prefix of a
/// git-style diff (OBS plain-text diffs carry bare paths).
fn header_path(raw: &str, prefix: Option<&str>) -> String {
    let path = raw.split('\t').next().unwrap_or(raw).trim_end();
    match prefix {
        Some(prefix) => path.strip_prefix(prefix).unwrap_or(path).to_string(),
        None => path.to_string(),
    }
}

/// A spec section header line (`%description`, `%changelog`,
/// ...): `Some(true)` for `%changelog`, `Some(false)` for any
/// other section, `None` when the line is not a section header.
/// Section headers reset the `%changelog` tracking in
/// `parse_diff`, so a `%description` bullet is not read as a
/// changelog entry. The section list is the shared spec
/// grammar in `crate::version`, the same one the preamble
/// readers stop at.
fn section_header(content: &str) -> Option<bool> {
    crate::version::spec_section_header(content)
}

/// The `Version:` of an added spec line, when the line sets it.
/// A trailing comment is not part of the version. A value that
/// names the `version` macro (`%{version}`) is not a version on
/// its own — the macro definition carries it — so it yields None
/// here; the bump classifier still sees the line as setting the
/// version through `is_version_definition`.
pub(super) fn version_line(content: &str) -> Option<String> {
    let version = crate::version::spec_version_line(content)?;
    if crate::version::is_version_macro_reference(&version) {
        return None;
    }
    Some(version)
}

/// The worst of the versions a diff adds, for the snapshot's
/// single `new_version`: a pre-release outranks a leading-v
/// version, which outranks a clean one — the shipped
/// ruleset's escalate rules (`pre-release-version` before
/// `leading-v-version`, both before `clean-bump`) in rank
/// form, markers included. A multi-action diff whose first
/// action bumps cleanly and whose second bumps to a
/// pre-release must surface the pre-release, or the clean
/// first version masks the escalate rule and the request
/// auto-posts as a clean bump. Equal ranks keep the first
/// version seen, so a clean multi-spec bump reads as before.
fn worst_new_version(current: Option<String>, candidate: String) -> String {
    fn rank(version: &str) -> u8 {
        if ["~rc", "~beta", "~alpha", "~pre"]
            .iter()
            .any(|marker| version.contains(marker))
        {
            2
        } else if version.starts_with('v') {
            1
        } else {
            0
        }
    }
    match current {
        Some(current) if rank(&current) >= rank(&candidate) => current,
        _ => candidate,
    }
}

/// True for an added spec line that sets the version: a `Version:`
/// tag, or a `%define` / `%global` whose macro name is exactly
/// `version`. The `Version:` side reads through the shared
/// extractor (a macro reference still counts as setting the
/// version — the tag changed, even if the value lives in the
/// macro); the macro side reads through the shared matcher.
fn is_version_definition(content: &str) -> bool {
    crate::version::spec_version_line(content).is_some()
        || crate::version::is_spec_version_macro(content)
}

/// True for a changed spec line a version bump may touch: a
/// `Version:` or `Release:` tag, a version macro definition, or a
/// changelog entry line (`* date ...` header or `- ...` bullet).
/// Anything else (a dependency, a patch line, a build flag) makes
/// the change more than a bump. The `- ` bullet only counts inside
/// a changelog: a `%description` bullet is not one. The `* date`
/// header is distinctive enough (it needs a weekday) to count on
/// its own, even when the `%changelog` header sits outside the
/// hunk.
fn is_version_line(content: &str, is_changelog: bool) -> bool {
    let trimmed = content.trim_start();
    // A blank separator line carries no change.
    if trimmed.is_empty() {
        return true;
    }
    // The shared casefolded tag readers, so this half of the
    // classifier agrees with `is_version_definition` on
    // `version:` / `release:` tags.
    if crate::version::spec_version_line(content).is_some()
        || crate::version::spec_release_line(content).is_some()
    {
        return true;
    }
    if crate::version::is_spec_version_macro(content) {
        return true;
    }
    if is_changelog_header(trimmed) {
        return true;
    }
    if is_changelog && trimmed.starts_with("- ") {
        return true;
    }
    false
}

/// True for a `%changelog` entry header: `* <weekday> <month>
/// <day> <year> ...`. The weekday pins it to a changelog header
/// rather than any other `*` line in the spec.
fn is_changelog_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("* ") else {
        return false;
    };
    let mut words = rest.split_whitespace();
    matches!(
        words.next(),
        Some("Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun")
    )
}
