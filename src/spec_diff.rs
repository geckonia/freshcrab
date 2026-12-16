//! Revision-bound spec and changelog diffs for the operator UI (#742).
//!
//! An operator inspecting a held filing needs the actual `.spec`
//! and `.changes` edits, bound to the exact revisions the gate
//! judged — never to today's moving devel head. The worker
//! captures the comparison at the gate boundary
//! (`record_gate_for_completed`), where both the pinned devel
//! baseline bytes and the validated branch bytes are in hand, and
//! persists one versioned display record per queue entry. The
//! dashboard renders it from the published snapshot alone: no
//! forge, provider, Podman or worktree reads in request handlers.
//!
//! The record stores hunks only, never full sources. Only text
//! `.spec`/`.changes` files from the two pinned snapshots enter
//! it — that is the non-public-material policy, enforced here at
//! capture and again by the render path, which shows exactly the
//! stored record (the same record in HTML and in raw JSON, so
//! neither view can leak more than the other).
//!
//! Bounds (issue #742): 256 KiB combined input, 2,000 lines per
//! side, 64 KiB rendered patch per comparison. A file that would
//! break a bound is skipped with its reason, the record is
//! marked truncated, and the rest still displays — a skipped
//! file is explained, never reported as an empty clean diff.
//! Retain at most the current comparison per item: recording a
//! new comparison replaces the old one, and a refresh or a red
//! gate run clears it (see `Queue::record_spec_diff`).

use std::collections::BTreeMap;

use geectl::changelog::PackageSnapshot;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The record schema version: bump when the serialized shape
/// changes, so old queue fixtures stay readable and the render
/// path can refuse a record it does not understand.
pub const SPEC_DIFF_VERSION: u32 = 1;

/// The combined input bound per comparison (old + new bytes over
/// every compared file), in bytes.
pub const MAX_COMBINED_INPUT_BYTES: usize = 256 * 1024;
/// The line bound per side per file.
pub const MAX_LINES_PER_SIDE: usize = 2_000;
/// The rendered-patch bound per comparison, in bytes.
pub const MAX_RENDERED_PATCH_BYTES: usize = 64 * 1024;
/// Unified-diff context lines around each change group.
pub const DIFF_CONTEXT_LINES: usize = 3;

/// One versioned display record: the comparison the gate
/// captured for one entry, bound to the gated tree and the
/// upstream version it was captured for. `serde(default)` on the
/// queue field means old queue fixtures load with `None` — a
/// missing record is unknown, never success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecDiffRecord {
    /// The schema version (`SPEC_DIFF_VERSION`).
    pub version: u32,
    /// The entry package this comparison was captured for.
    pub package: String,
    /// The entry instance this comparison was captured for.
    pub instance: String,
    /// The devel project the baseline was read from.
    pub baseline_project: String,
    /// The devel package the baseline was read from.
    pub baseline_package: String,
    /// The content-bound identity of the captured baseline bytes
    /// (see `baseline_revision`): the pin that makes this a
    /// comparison against the baseline as read at gate time, not
    /// against today's devel head. No gateway read exposes the
    /// OBS srcmd5 of a package, so the identity is derived from
    /// the captured bytes themselves — any drift in the baseline
    /// means a different identity.
    pub baseline_revision: String,
    /// The gate-stamp tree key the branch bytes were validated
    /// under.
    pub gated_tree: String,
    /// The entry upstream version the comparison was captured for.
    pub upstream_version: String,
    /// Whether the comparison is displayable, or why not.
    pub status: SpecDiffStatus,
    /// The per-file comparisons, in path order. Empty when the
    /// status is unavailable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<SpecDiffFile>,
    /// True when a bound cut the comparison short: a skipped file
    /// or dropped hunks. A truncated record is partial, never
    /// silently complete.
    pub truncated: bool,
}

/// Whether a captured comparison is displayable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpecDiffStatus {
    /// The files below are the comparison.
    Ready,
    /// No comparison could be captured, with the reason. The UI
    /// shows the reason — missing evidence is unknown, never
    /// success.
    Unavailable { reason: String },
}

/// One file in a comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecDiffFile {
    /// The new path (the baseline path for a removed file).
    pub path: String,
    /// The old path when the file was renamed, else absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    /// What happened to the file.
    pub status: SpecDiffFileStatus,
    /// The hunks, in order. Empty for unchanged, renamed and
    /// skipped files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hunks: Vec<DiffHunk>,
}

/// What happened to one file in a comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpecDiffFileStatus {
    /// Present only on the branch side.
    Added,
    /// Present only on the baseline side.
    Removed,
    /// Present on both sides with different bytes.
    Modified,
    /// Present on both sides with identical bytes.
    Unchanged,
    /// Same bytes under a different path.
    Renamed,
    /// Not compared, with the reason (too large, too many lines,
    /// not valid UTF-8, over the combined input bound).
    Skipped { reason: String },
}

/// One unified-diff hunk: git-style 1-based old/new line
/// numbers, so later OCR anchors can name a line. A start of 0
/// means the hunk has no lines on that side (a pure addition at
/// the start of the file, or a pure deletion).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub lines: Vec<DiffLine>,
}

/// One line in a hunk: the line text without its terminator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub text: String,
}

/// The kind of one diff line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Addition,
    Deletion,
}

/// The content-bound identity of a snapshot's bytes: sha256
/// over `<sha256-of-content>  <name>\n` per file, names sorted —
/// the gate tree key's shape (`Queue::gate_tree_key`), with
/// the per-file hash taken over the captured content instead of
/// the server's source md5 (the snapshot carries contents, not
/// md5s). Two baselines with the same bytes have the same
/// identity; any byte drift means a different identity.
pub fn baseline_revision(files: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (name, content) in files {
        let mut file_hasher = Sha256::new();
        file_hasher.update(content.as_bytes());
        let digest: String = file_hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        hasher.update(format!("{digest}  {name}\n").as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Capture the comparison between the pinned devel baseline and
/// the validated branch bytes, for one entry. `baseline` is None
/// when the target snapshot could not be read (a new package with
/// no target); `local` is None when the branch carries no
/// `.changes` file. Either None records an explicit unavailable
/// reason instead of an empty clean diff — the caller records
/// the result even then, so the UI can say why there is no diff.
///
/// Only `.spec`/`.changes` text files enter the record: the
/// snapshots carry exactly those, and the pairing below never
/// admits another path. Full sources are never stored — only
/// hunks, bounded by `MAX_RENDERED_PATCH_BYTES`.
#[allow(clippy::too_many_arguments)]
pub fn capture(
    baseline: Option<&PackageSnapshot>,
    baseline_project: &str,
    baseline_package: &str,
    local: Option<&PackageSnapshot>,
    gated_tree: &str,
    package: &str,
    instance: &str,
    upstream_version: &str,
) -> SpecDiffRecord {
    let mut record = SpecDiffRecord {
        version: SPEC_DIFF_VERSION,
        package: package.to_string(),
        instance: instance.to_string(),
        baseline_project: baseline_project.to_string(),
        baseline_package: baseline_package.to_string(),
        baseline_revision: String::new(),
        gated_tree: gated_tree.to_string(),
        upstream_version: upstream_version.to_string(),
        status: SpecDiffStatus::Ready,
        files: Vec::new(),
        truncated: false,
    };
    let Some(local) = local else {
        record.status = SpecDiffStatus::Unavailable {
            reason: "no branch snapshot: the branch carries no .changes file".to_string(),
        };
        return record;
    };
    let Some(baseline) = baseline else {
        record.status = SpecDiffStatus::Unavailable {
            reason: format!(
                "no devel baseline snapshot for {baseline_project}/{baseline_package}: \
                 a new package has no target to compare against"
            ),
        };
        return record;
    };
    record.baseline_revision = baseline_revision(&baseline.files);
    let (files, truncated) = diff_snapshots(&baseline.files, &local.files);
    record.files = files;
    record.truncated = truncated;
    record
}

/// Whether a stored record is still the current comparison for
/// an entry: the gated tree must still be the entry's stamp,
/// the entry must still be on the upstream version the record
/// was captured for, and a pending filing must still name the
/// same tree. Any move — a retry that re-gated a new tree, a
/// refresh to a newer version, a replaced filing — makes the
/// record stale, and the render path hides its hunks. This is
/// the recheck after retries, supersession and restart: the
/// record survives a restart (it is persisted on the entry), but
/// it only displays while every identity still matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecDiffCurrency {
    Current,
    Stale { reason: String },
}

pub fn currency(
    record: &SpecDiffRecord,
    gate_tree: Option<&str>,
    upstream_version: &str,
    filing_tree: Option<&str>,
) -> SpecDiffCurrency {
    match record.status {
        SpecDiffStatus::Unavailable { ref reason } => {
            return SpecDiffCurrency::Stale {
                reason: format!("no comparison captured: {reason}"),
            };
        }
        SpecDiffStatus::Ready => {}
    }
    if gate_tree != Some(record.gated_tree.as_str()) {
        return SpecDiffCurrency::Stale {
            reason: "the gated tree moved since the comparison was captured".to_string(),
        };
    }
    if upstream_version != record.upstream_version {
        return SpecDiffCurrency::Stale {
            reason: "the entry was refreshed to a newer upstream version".to_string(),
        };
    }
    if let Some(filing_tree) = filing_tree {
        if filing_tree != record.gated_tree {
            return SpecDiffCurrency::Stale {
                reason: "the pending filing names a different tree".to_string(),
            };
        }
    }
    SpecDiffCurrency::Current
}

/// Compare two snapshots file by file. Pairs by exact name
/// first, then pairs remaining old-only and new-only files with
/// identical bytes as renames, and lists the rest as added or
/// removed. Files are processed in path order against the
/// combined input bound, so the result is deterministic for the
/// same pair of snapshots.
fn diff_snapshots(
    old: &BTreeMap<String, String>,
    new: &BTreeMap<String, String>,
) -> (Vec<SpecDiffFile>, bool) {
    let mut files: Vec<SpecDiffFile> = Vec::new();
    let mut truncated = false;
    let mut budget: usize = MAX_COMBINED_INPUT_BYTES;
    // The rendered-patch bound is per comparison, shared across
    // every file in it — not per file.
    let mut render_budget: usize = MAX_RENDERED_PATCH_BYTES;
    // Exact-name pairs first, in path order.
    let mut old_only: Vec<&String> = Vec::new();
    let mut new_only: Vec<&String> = Vec::new();
    for name in old.keys() {
        if !new.contains_key(name) {
            old_only.push(name);
        }
    }
    for name in new.keys() {
        if !old.contains_key(name) {
            new_only.push(name);
        }
    }
    for name in old.keys() {
        let Some(new_content) = new.get(name) else {
            continue;
        };
        let old_content = &old[name];
        let (file, spent, cut) = diff_file(
            Some(old_content.as_bytes()),
            Some(new_content.as_bytes()),
            name,
            None,
            budget,
            &mut render_budget,
        );
        budget = budget.saturating_sub(spent);
        truncated |= cut;
        files.push(file);
    }
    // Content-identical cross-pairs are renames: the same bytes
    // under a different path (a renamed package changes both
    // file stems). Pair in path order, so the pairing is
    // deterministic.
    let mut renamed_old: Vec<&String> = Vec::new();
    let mut renamed_new: Vec<&String> = Vec::new();
    let mut remaining_old: Vec<&String> = Vec::new();
    for name in old_only {
        let old_content = &old[name];
        let mut paired = false;
        for new_name in new_only.iter() {
            if renamed_new.contains(new_name) {
                continue;
            }
            if old_content.as_bytes() == new[*new_name].as_bytes() {
                renamed_old.push(name);
                renamed_new.push(new_name);
                paired = true;
                break;
            }
        }
        if !paired {
            remaining_old.push(name);
        }
    }
    for (old_name, new_name) in renamed_old.iter().zip(renamed_new.iter()) {
        let (file, spent, cut) = diff_file(
            Some(old[*old_name].as_bytes()),
            Some(new[*new_name].as_bytes()),
            new_name,
            Some(old_name),
            budget,
            &mut render_budget,
        );
        budget = budget.saturating_sub(spent);
        truncated |= cut;
        files.push(file);
    }
    // Whatever is left is a genuine removal or addition.
    for name in remaining_old {
        let (file, spent, cut) = diff_file(
            Some(old[name].as_bytes()),
            None,
            name,
            None,
            budget,
            &mut render_budget,
        );
        budget = budget.saturating_sub(spent);
        truncated |= cut;
        files.push(file);
    }
    for name in new_only {
        if renamed_new.contains(&name) {
            continue;
        }
        let (file, spent, cut) = diff_file(
            None,
            Some(new[name].as_bytes()),
            name,
            None,
            budget,
            &mut render_budget,
        );
        budget = budget.saturating_sub(spent);
        truncated |= cut;
        files.push(file);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    (files, truncated)
}

/// Compare one file pair. Returns the file record, the input
/// bytes charged against the combined budget, and whether a
/// bound cut the comparison short. `old_path` is Some only for
/// a rename pairing (identical bytes under a different path).
/// A file that does not fit in the remaining budget is skipped
/// with its reason and charges nothing.
fn diff_file(
    old: Option<&[u8]>,
    new: Option<&[u8]>,
    path: &str,
    old_path: Option<&str>,
    budget: usize,
    render_budget: &mut usize,
) -> (SpecDiffFile, usize, bool) {
    let skipped = |reason: &str| SpecDiffFile {
        path: path.to_string(),
        old_path: old_path.map(str::to_string),
        status: SpecDiffFileStatus::Skipped {
            reason: reason.to_string(),
        },
        hunks: Vec::new(),
    };
    let (Some(old_bytes), Some(new_bytes)) = (old, new) else {
        // Added or removed: the present side alone charges.
        let present = old.or(new).expect("one side is present");
        if present.len() > budget {
            return (skipped("exceeds the 256 KiB combined input bound"), 0, true);
        }
        // A present side that is not valid UTF-8 is skipped
        // like a pair: binary content is never diffed.
        let Ok(text) = std::str::from_utf8(present) else {
            return (
                skipped("not valid UTF-8: binary or undecodable content is never diffed"),
                present.len(),
                true,
            );
        };
        let present_lines: Vec<String> = text.lines().map(str::to_string).collect();
        let (status, hunks) = match (old, new) {
            (None, Some(_)) => (SpecDiffFileStatus::Added, diff_lines(&[], &present_lines)),
            (Some(_), None) => (SpecDiffFileStatus::Removed, diff_lines(&present_lines, &[])),
            _ => unreachable!("one side is present, the other absent"),
        };
        let (hunks, truncated) = truncate_hunks(hunks, render_budget);
        return (
            SpecDiffFile {
                path: path.to_string(),
                old_path: old_path.map(str::to_string),
                status,
                hunks,
            },
            present.len(),
            truncated,
        );
    };
    let spent = old_bytes.len() + new_bytes.len();
    if spent > budget {
        return (skipped("exceeds the 256 KiB combined input bound"), 0, true);
    }
    if old_bytes == new_bytes {
        let status = if old_path.is_some() {
            SpecDiffFileStatus::Renamed
        } else {
            SpecDiffFileStatus::Unchanged
        };
        return (
            SpecDiffFile {
                path: path.to_string(),
                old_path: old_path.map(str::to_string),
                status,
                hunks: Vec::new(),
            },
            spent,
            false,
        );
    }
    let (Ok(old_text), Ok(new_text)) = (
        std::str::from_utf8(old_bytes),
        std::str::from_utf8(new_bytes),
    ) else {
        return (
            skipped("not valid UTF-8: binary or undecodable content is never diffed"),
            spent,
            true,
        );
    };
    let old_lines: Vec<String> = old_text.lines().map(str::to_string).collect();
    let new_lines: Vec<String> = new_text.lines().map(str::to_string).collect();
    if old_lines.len() > MAX_LINES_PER_SIDE || new_lines.len() > MAX_LINES_PER_SIDE {
        return (
            skipped("exceeds the 2,000-line bound per side"),
            spent,
            true,
        );
    }
    let hunks = diff_lines(&old_lines, &new_lines);
    let (hunks, truncated) = truncate_hunks(hunks, render_budget);
    (
        SpecDiffFile {
            path: path.to_string(),
            old_path: old_path.map(str::to_string),
            status: SpecDiffFileStatus::Modified,
            hunks,
        },
        spent,
        truncated,
    )
}

/// The unified-diff hunks between two line lists, with
/// `DIFF_CONTEXT_LINES` lines of context. Pure: no bounds, no
/// I/O — the caller truncates the rendered result.
fn diff_lines(old: &[String], new: &[String]) -> Vec<DiffHunk> {
    let old_refs: Vec<&str> = old.iter().map(String::as_str).collect();
    let new_refs: Vec<&str> = new.iter().map(String::as_str).collect();
    let ops = edit_script(&old_refs, &new_refs);
    group_hunks(&ops, &old_refs, &new_refs)
}

/// One edit operation on a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

/// The minimal edit script between two line lists, from a
/// longest-common-subsequence table. Common prefix and suffix
/// are stripped first, so the table only covers the changed
/// middle — the usual case for a version bump is a handful of
/// lines, and the table stays small. The table is bounded by
/// `MAX_LINES_PER_SIDE` per side (at most 2001 x 2001 u16
/// entries, ~8 MiB transient, only when both sides are at the
/// bound).
fn edit_script(old: &[&str], new: &[&str]) -> Vec<Op> {
    let mut prefix = 0;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < old.len() - prefix
        && suffix < new.len() - prefix
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let mid_old = &old[prefix..old.len() - suffix];
    let mid_new = &new[prefix..new.len() - suffix];
    let mut ops: Vec<Op> = Vec::with_capacity(prefix + suffix + mid_old.len() + mid_new.len());
    for index in 0..prefix {
        ops.push(Op::Equal(index, index));
    }
    ops.extend(lcs_script(mid_old, mid_new, prefix, prefix));
    for index in 0..suffix {
        ops.push(Op::Equal(
            old.len() - suffix + index,
            new.len() - suffix + index,
        ));
    }
    ops
}

/// The LCS edit script for the changed middle, via a full
/// dynamic-programming table of u16 lengths (the LCS length
/// cannot exceed the shorter side, at most 2,000).
fn lcs_script(old: &[&str], new: &[&str], old_base: usize, new_base: usize) -> Vec<Op> {
    let rows = old.len() + 1;
    let cols = new.len() + 1;
    let mut table = vec![0u16; rows * cols];
    for i in 1..rows {
        for j in 1..cols {
            table[i * cols + j] = if old[i - 1] == new[j - 1] {
                table[(i - 1) * cols + (j - 1)] + 1
            } else {
                table[(i - 1) * cols + j].max(table[i * cols + (j - 1)])
            };
        }
    }
    let mut ops = Vec::with_capacity(old.len() + new.len());
    let (mut i, mut j) = (old.len(), new.len());
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && old[i - 1] == new[j - 1] {
            ops.push(Op::Equal(old_base + i - 1, new_base + j - 1));
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || table[i * cols + (j - 1)] >= table[(i - 1) * cols + j]) {
            ops.push(Op::Insert(new_base + j - 1));
            j -= 1;
        } else {
            ops.push(Op::Delete(old_base + i - 1));
            i -= 1;
        }
    }
    ops.reverse();
    ops
}

/// Group an edit script into unified-diff hunks with
/// `DIFF_CONTEXT_LINES` lines of context. Change groups whose
/// context windows overlap or touch merge into one hunk.
fn group_hunks(ops: &[Op], old: &[&str], new: &[&str]) -> Vec<DiffHunk> {
    struct Resolved {
        kind: DiffLineKind,
        text: String,
        old: Option<usize>,
        new: Option<usize>,
    }
    let mut resolved: Vec<Resolved> = Vec::with_capacity(ops.len());
    for op in ops {
        match *op {
            Op::Equal(i, j) => resolved.push(Resolved {
                kind: DiffLineKind::Context,
                text: old[i].to_string(),
                old: Some(i),
                new: Some(j),
            }),
            Op::Delete(i) => resolved.push(Resolved {
                kind: DiffLineKind::Deletion,
                text: old[i].to_string(),
                old: Some(i),
                new: None,
            }),
            Op::Insert(j) => resolved.push(Resolved {
                kind: DiffLineKind::Addition,
                text: new[j].to_string(),
                old: None,
                new: Some(j),
            }),
        }
    }
    let changes: Vec<usize> = resolved
        .iter()
        .enumerate()
        .filter(|(_, r)| r.kind != DiffLineKind::Context)
        .map(|(i, _)| i)
        .collect();
    if changes.is_empty() {
        return Vec::new();
    }
    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut start = changes[0];
    let mut end = changes[0];
    for &c in &changes[1..] {
        if c <= end + 2 * DIFF_CONTEXT_LINES + 1 {
            end = c;
        } else {
            groups.push((start, end));
            start = c;
            end = c;
        }
    }
    groups.push((start, end));
    let mut hunks = Vec::with_capacity(groups.len());
    for (first_change, last_change) in groups {
        let from = first_change.saturating_sub(DIFF_CONTEXT_LINES);
        let to = (last_change + DIFF_CONTEXT_LINES + 1).min(resolved.len());
        let lines: Vec<DiffLine> = resolved[from..to]
            .iter()
            .map(|r| DiffLine {
                kind: r.kind,
                text: r.text.clone(),
            })
            .collect();
        // 1-based starts: the old/new line number of the first
        // line in the hunk, or the count of lines before the hunk
        // when the hunk has no lines on that side (0 for a pure
        // addition at the start of the file).
        let old_start = resolved[from..to]
            .iter()
            .filter_map(|r| r.old)
            .next()
            .map(|i| i + 1)
            .unwrap_or_else(|| resolved[..from].iter().filter(|r| r.old.is_some()).count());
        let new_start = resolved[from..to]
            .iter()
            .filter_map(|r| r.new)
            .next()
            .map(|i| i + 1)
            .unwrap_or_else(|| resolved[..from].iter().filter(|r| r.new.is_some()).count());
        let old_lines = resolved[from..to]
            .iter()
            .filter(|r| r.old.is_some())
            .count();
        let new_lines = resolved[from..to]
            .iter()
            .filter(|r| r.new.is_some())
            .count();
        hunks.push(DiffHunk {
            old_start,
            old_lines,
            new_start,
            new_lines,
            lines,
        });
    }
    hunks
}

/// The rendered size of a hunk as the UI prints it: the `@@`
/// header plus one marker byte and a newline per line.
fn rendered_hunk_bytes(hunk: &DiffHunk) -> usize {
    let header = 48;
    header
        + hunk
            .lines
            .iter()
            .map(|line| line.text.len() + 2)
            .sum::<usize>()
}

/// Truncate hunks against the remaining rendered-patch budget
/// (per comparison, shared across files). Whole hunks are kept
/// while they fit; a hunk that does not fit whole is cut to the
/// lines that fit, with its counts recomputed; the rest is
/// dropped. Returns the kept hunks and whether anything was cut.
fn truncate_hunks(hunks: Vec<DiffHunk>, budget: &mut usize) -> (Vec<DiffHunk>, bool) {
    let mut kept: Vec<DiffHunk> = Vec::new();
    let mut truncated = false;
    for hunk in hunks {
        let size = rendered_hunk_bytes(&hunk);
        if size <= *budget {
            *budget -= size;
            kept.push(hunk);
            continue;
        }
        truncated = true;
        // Keep the lines that fit, header included.
        let mut kept_hunk = DiffHunk {
            old_start: hunk.old_start,
            old_lines: 0,
            new_start: hunk.new_start,
            new_lines: 0,
            lines: Vec::new(),
        };
        let mut remaining = budget.saturating_sub(48);
        for line in hunk.lines {
            let cost = line.text.len() + 2;
            if cost > remaining {
                break;
            }
            remaining -= cost;
            match line.kind {
                DiffLineKind::Context => {
                    kept_hunk.old_lines += 1;
                    kept_hunk.new_lines += 1;
                }
                DiffLineKind::Addition => kept_hunk.new_lines += 1,
                DiffLineKind::Deletion => kept_hunk.old_lines += 1,
            }
            kept_hunk.lines.push(line);
        }
        *budget = budget.saturating_sub(rendered_hunk_bytes(&kept_hunk));
        if !kept_hunk.lines.is_empty() {
            kept.push(kept_hunk);
        }
        // Nothing after a cut hunk fits: the budget is spent.
        break;
    }
    (kept, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(files: &[(&str, &str)]) -> PackageSnapshot {
        PackageSnapshot {
            files: files
                .iter()
                .map(|(name, content)| (name.to_string(), content.to_string()))
                .collect(),
        }
    }

    fn record_for(baseline: &PackageSnapshot, local: &PackageSnapshot) -> SpecDiffRecord {
        capture(
            Some(baseline),
            "openSUSE:Factory",
            "foo",
            Some(local),
            "tree-abc",
            "foo",
            "default",
            "2.0",
        )
    }

    #[test]
    fn unchanged_files_report_unchanged_not_clean() {
        let baseline = snapshot(&[("foo.spec", "Name: foo\n"), ("foo.changes", "entry\n")]);
        let local = snapshot(&[("foo.spec", "Name: foo\n"), ("foo.changes", "entry\n")]);
        let record = record_for(&baseline, &local);
        assert_eq!(record.status, SpecDiffStatus::Ready);
        assert!(!record.truncated);
        assert_eq!(record.files.len(), 2);
        for file in &record.files {
            assert_eq!(file.status, SpecDiffFileStatus::Unchanged);
            assert!(file.hunks.is_empty());
        }
    }

    #[test]
    fn modified_file_carries_git_style_hunks() {
        let baseline = snapshot(&[("foo.spec", "a\nb\nc\nd\ne\nf\ng\n")]);
        let local = snapshot(&[("foo.spec", "a\nb\nCHANGED\nd\ne\nf\ng\n")]);
        let record = record_for(&baseline, &local);
        assert_eq!(record.files.len(), 1);
        let file = &record.files[0];
        assert_eq!(file.status, SpecDiffFileStatus::Modified);
        assert_eq!(file.hunks.len(), 1);
        let hunk = &file.hunks[0];
        // Seven hunk lines (delete + insert for the one changed
        // line) spanning six old and six new lines.
        assert_eq!((hunk.old_start, hunk.old_lines), (1, 6));
        assert_eq!((hunk.new_start, hunk.new_lines), (1, 6));
        let kinds: Vec<DiffLineKind> = hunk.lines.iter().map(|l| l.kind).collect();
        assert_eq!(
            kinds,
            [
                DiffLineKind::Context,
                DiffLineKind::Context,
                DiffLineKind::Deletion,
                DiffLineKind::Addition,
                DiffLineKind::Context,
                DiffLineKind::Context,
                DiffLineKind::Context,
            ]
        );
        assert_eq!(hunk.lines[2].text, "c");
        assert_eq!(hunk.lines[3].text, "CHANGED");
    }

    #[test]
    fn added_and_removed_files() {
        let baseline = snapshot(&[("foo.spec", "a\n")]);
        let local = snapshot(&[("foo.spec", "a\n"), ("foo.changes", "new\n")]);
        let record = record_for(&baseline, &local);
        let changes = record
            .files
            .iter()
            .find(|f| f.path == "foo.changes")
            .expect("added file listed");
        assert_eq!(changes.status, SpecDiffFileStatus::Added);
        assert_eq!(changes.hunks.len(), 1);
        assert_eq!(
            (changes.hunks[0].old_start, changes.hunks[0].old_lines),
            (0, 0)
        );
        assert_eq!(
            (changes.hunks[0].new_start, changes.hunks[0].new_lines),
            (1, 1)
        );

        let baseline = snapshot(&[("foo.spec", "a\n"), ("foo.changes", "old\n")]);
        let local = snapshot(&[("foo.spec", "a\n")]);
        let record = record_for(&baseline, &local);
        let changes = record
            .files
            .iter()
            .find(|f| f.path == "foo.changes")
            .expect("removed file listed");
        assert_eq!(changes.status, SpecDiffFileStatus::Removed);
        assert_eq!(
            (changes.hunks[0].old_start, changes.hunks[0].old_lines),
            (1, 1)
        );
        assert_eq!(
            (changes.hunks[0].new_start, changes.hunks[0].new_lines),
            (0, 0)
        );
    }

    #[test]
    fn renamed_files_pair_by_identical_bytes() {
        let baseline = snapshot(&[("foo.spec", "same\n")]);
        let local = snapshot(&[("bar.spec", "same\n")]);
        let record = record_for(&baseline, &local);
        assert_eq!(record.files.len(), 1);
        let file = &record.files[0];
        assert_eq!(file.status, SpecDiffFileStatus::Renamed);
        assert_eq!(file.path, "bar.spec");
        assert_eq!(file.old_path.as_deref(), Some("foo.spec"));
        assert!(file.hunks.is_empty());
    }

    #[test]
    fn invalid_utf8_is_skipped_with_a_reason() {
        let mut baseline_files: BTreeMap<String, String> = BTreeMap::new();
        baseline_files.insert("foo.spec".to_string(), "a\n".to_string());
        let baseline = PackageSnapshot {
            files: baseline_files,
        };
        // Build the local snapshot from raw bytes through the
        // byte-level diff: the snapshot type holds Strings, so
        // invalid UTF-8 reaches the differ only as bytes.
        let old = "a\n".as_bytes();
        let new = b"a\n\xff\xfe\n";
        let (file, _, _) = diff_file(Some(old), Some(new), "foo.spec", None, 1024, &mut 65536);
        assert_eq!(
            file.status,
            SpecDiffFileStatus::Skipped {
                reason: "not valid UTF-8: binary or undecodable content is never diffed"
                    .to_string()
            }
        );
        let _ = baseline;
    }

    #[test]
    fn oversized_and_many_lined_files_are_skipped_with_reasons() {
        let big = "x".repeat(MAX_COMBINED_INPUT_BYTES + 1);
        let (file, spent, truncated) = diff_file(
            Some(b"a\n"),
            Some(big.as_bytes()),
            "foo.spec",
            None,
            MAX_COMBINED_INPUT_BYTES,
            &mut 65536,
        );
        assert!(matches!(file.status, SpecDiffFileStatus::Skipped { .. }));
        assert_eq!(spent, 0);
        assert!(truncated);

        let many = (0..MAX_LINES_PER_SIDE + 1)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let (file, _, truncated) = diff_file(
            Some(b"a\n"),
            Some(many.as_bytes()),
            "foo.spec",
            None,
            MAX_COMBINED_INPUT_BYTES,
            &mut 65536,
        );
        assert!(matches!(file.status, SpecDiffFileStatus::Skipped { .. }));
        assert!(truncated);
    }

    #[test]
    fn baseline_revision_is_stable_and_content_bound() {
        let a = snapshot(&[("foo.spec", "a\n"), ("foo.changes", "b\n")]);
        let b = snapshot(&[("foo.spec", "a\n"), ("foo.changes", "b\n")]);
        let c = snapshot(&[("foo.spec", "a\n"), ("foo.changes", "c\n")]);
        assert_eq!(baseline_revision(&a.files), baseline_revision(&b.files));
        assert_ne!(baseline_revision(&a.files), baseline_revision(&c.files));
    }

    #[test]
    fn currency_fails_on_tree_version_and_filing_moves() {
        let baseline = snapshot(&[("foo.spec", "a\n")]);
        let local = snapshot(&[("foo.spec", "b\n")]);
        let record = record_for(&baseline, &local);
        assert_eq!(
            currency(&record, Some("tree-abc"), "2.0", None),
            SpecDiffCurrency::Current
        );
        assert!(matches!(
            currency(&record, Some("tree-other"), "2.0", None),
            SpecDiffCurrency::Stale { .. }
        ));
        assert!(matches!(
            currency(&record, None, "2.0", None),
            SpecDiffCurrency::Stale { .. }
        ));
        assert!(matches!(
            currency(&record, Some("tree-abc"), "2.1", None),
            SpecDiffCurrency::Stale { .. }
        ));
        assert!(matches!(
            currency(&record, Some("tree-abc"), "2.0", Some("tree-other")),
            SpecDiffCurrency::Stale { .. }
        ));
        assert_eq!(
            currency(&record, Some("tree-abc"), "2.0", Some("tree-abc")),
            SpecDiffCurrency::Current
        );
    }

    #[test]
    fn missing_baseline_is_unavailable_not_clean() {
        let local = snapshot(&[("foo.spec", "b\n")]);
        let record = capture(
            None,
            "openSUSE:Factory",
            "foo",
            Some(&local),
            "tree-abc",
            "foo",
            "default",
            "2.0",
        );
        assert!(matches!(record.status, SpecDiffStatus::Unavailable { .. }));
        assert!(record.files.is_empty());
        assert!(matches!(
            currency(&record, Some("tree-abc"), "2.0", None),
            SpecDiffCurrency::Stale { .. }
        ));
    }

    #[test]
    fn distant_changes_split_into_two_hunks() {
        let old_text: Vec<String> = (0..20).map(|i| format!("line {i}")).collect();
        let mut new_text = old_text.clone();
        new_text[1] = "CHANGED-1".to_string();
        new_text[18] = "CHANGED-18".to_string();
        let hunks = diff_lines(&old_text, &new_text);
        assert_eq!(hunks.len(), 2);
        assert_eq!((hunks[0].old_start, hunks[0].old_lines), (1, 5));
        assert_eq!((hunks[1].old_start, hunks[1].old_lines), (16, 5));
    }

    #[test]
    fn record_round_trips_through_json() {
        let baseline = snapshot(&[("foo.spec", "a\nb\n")]);
        let local = snapshot(&[("foo.spec", "a\nCHANGED\n")]);
        let record = record_for(&baseline, &local);
        let json = serde_json::to_string(&record).expect("serializes");
        let back: SpecDiffRecord = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(record, back);
    }
}
