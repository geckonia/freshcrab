//! The Muse backend handover.
//!
//! The daemon writes one JSON handover file per dispatched item
//! and parks the entry; a Muse-side watcher claims the file and
//! spawns the worker subagent. The handover file is the contract
//! across that boundary: its field names are the schema (design
//! `design-muse-handover-2026-12-12.md` §3), and the watcher
//! reads it read-only except for the claim rename and state
//! transitions. A handover file is written atomically, so the
//! watcher never reads a half-written one.

use crate::atomic::{atomic_write, atomic_write_if_unchanged, hash_bytes};
use crate::config::{AgentBackend, AgentSettings};
use crate::dry_run::DryRun;
use crate::live_executor::{read_workdir_file, WorkdirReadError, MAX_COMPLETION_FILE_BYTES};
use crate::obs_gateway::ObsGateway;
use crate::queue::{
    now_unix, HandoffDecision, HandoffProgress, HandoffRecord, SpawnRecord, UpdateKind,
};
use crate::target::Target;
use crate::worker::{Execution, UpdateExecutor, UpdatePlan};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The handover state the daemon writes: awaiting pickup by the
/// watcher. The watcher writes the rest (`claimed`, `working`,
/// `completed`, `collected`, `failed`); the daemon writes
/// `revoked` on reclaim (Muse design §2).
pub const HANDOVER_STATE_REQUESTED: &str = "requested";

/// The handover state the watcher writes when the completion and
/// the verdict sidecar are both present: the run finished, so
/// reclaim must leave it parked for collect.
/// Collect reads it as the attestation that both files are
/// present — a sidecar present while the run is still `working`
/// is not trusted for filing.
pub const HANDOVER_STATE_COMPLETED: &str = "completed";

/// The handover state the daemon writes on collect: the run
/// was collected, so reclaim and the watcher leave it parked.
pub const HANDOVER_STATE_COLLECTED: &str = "collected";

/// The handover state the daemon writes on reclaim: the run
/// is revoked, so the watcher closes the worker on sight instead
/// of spawning or collecting it.
pub const HANDOVER_STATE_REVOKED: &str = "revoked";

/// The handover state the watcher writes on a terminal stop
/// without a completion file: collect takes the crash path.
pub const HANDOVER_STATE_FAILED: &str = "failed";

/// The brief the daemon renders into the handover file.
/// `include_str!` bakes the repo's brief in: the daemon needs
/// no repo checkout at runtime to hand an item over.
const WORKER_BRIEF_MD: &str = include_str!("../worker/brief.md");

/// The heartbeat identity the worker reports with (Muse design
/// §3): the package and instance the handover belongs to, so
/// the heartbeat lands on the right entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverHeartbeat {
    pub package: String,
    pub instance: String,
}

/// One handover item: the exact JSON the daemon writes to
/// `<data-dir>/handover/<run_id>.json` and the watcher reads.
/// Field names are the schema (Muse design §3); a missing or
/// mistyped field fails the reader fail-closed, so the shape is
/// pinned by the schema test below, not by convention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverFile {
    pub run_id: String,
    pub backend: AgentBackend,
    pub package: String,
    pub instance: String,
    pub factory_version: String,
    pub upstream_version: String,
    pub target: Target,
    pub kind: UpdateKind,
    pub brief_text: String,
    pub plan: UpdatePlan,
    #[serde(default)]
    pub handoff: Option<HandoffRecord>,
    #[serde(default)]
    pub handoff_decision: Option<HandoffDecision>,
    pub workdir: String,
    #[serde(default)]
    pub worktree: Option<String>,
    pub completion_path: String,
    pub verdict_path: String,
    pub log_path: String,
    pub heartbeat: HandoverHeartbeat,
    pub max_run_secs: u64,
    #[serde(default)]
    pub observer_reservation: Option<String>,
    pub state: String,
    pub created_at: String,
    #[serde(default)]
    pub revoked: Option<String>,
}

/// Split a handover path into the parent directory and file
/// name the bounded reader needs (`read_workdir_file` takes the
/// two separately): the one place that derivation lives, shared
/// by `HandoverFile::read_from` and `read_bounded_handover` so
/// the two readers cannot drift on what counts as a usable path.
/// The failure travels as plain text; each caller wraps it in
/// its own error shape.
fn handover_parent_and_name(path: &Path) -> Result<(&Path, &str), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("handover file {} has no parent directory", path.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("handover file {} has no file name", path.display()))?;
    Ok((parent, name))
}

impl HandoverFile {
    /// Read and parse the handover file at `path`:
    /// the same bounded, symlink-safe read the completion
    /// uses — the file is watcher-written, so a missing,
    /// unparsable, over-cap, or non-regular file fails here. The
    /// failure keeps its kind (`WorkdirReadError`): absence is
    /// `NotFound`, anything else is `Other`, so the caller
    /// classifies it structurally — collect parks only on
    /// absence (see `read_live`); mark propagates any failure.
    pub fn read_from(path: &Path) -> Result<Self, WorkdirReadError> {
        let (parent, name) = handover_parent_and_name(path).map_err(WorkdirReadError::Other)?;
        let text = read_workdir_file(parent, name, "handover file")?;
        serde_json::from_str(&text).map_err(|e| {
            WorkdirReadError::Other(format!(
                "cannot parse handover file {}: {e}",
                path.display()
            ))
        })
    }

    /// Read the handover file at its live path:
    /// the watcher claims by renaming
    /// `<run_id>.json` to `<run_id>.claimed.json`, so the
    /// daemon's recorded path is gone after claim and reading it
    /// directly strands every claimed run parked. Read the
    /// claimed variant first, falling back to the recorded path
    /// when it is absent — a read attempt, not an `exists()`
    /// probe, so a permission-denied read is an error, not a
    /// silent fall-through to a gone path. A rename landing
    /// between the two reads parks one cycle — the next cycle
    /// reads the claimed variant — instead of stranding the run.
    /// Only absence of both variants is `NotFound`; any other
    /// read or parse failure is `Other`. No second attempt at
    /// the claimed path, unlike `read_live_handover`: a
    /// both-miss here parks one cycle and the next cycle reads
    /// the claimed variant, so the race costs a cycle, never a
    /// run — while `read_live_handover`'s callers treat
    /// `NotFound` as gone, so the re-attempt there closes the
    /// window instead of parking.
    pub fn read_live(path: &Path) -> Result<Self, HandoverReadError> {
        let claimed = claimed_handover_path(path);
        match Self::read_from(&claimed) {
            Ok(file) => Ok(file),
            Err(WorkdirReadError::NotFound(_)) => match Self::read_from(path) {
                Ok(file) => Ok(file),
                Err(WorkdirReadError::NotFound(_)) => Err(HandoverReadError::NotFound),
                Err(e) => Err(HandoverReadError::Other(e.to_string())),
            },
            Err(e) => Err(HandoverReadError::Other(e.to_string())),
        }
    }
}

/// Format epoch seconds as RFC 3339 UTC (`2026-12-12T09:58:29Z`).
/// Hand-rolled (no chrono in the tree): Howard Hinnant's
/// civil-from-days algorithm, pinned by known vectors below.
pub fn rfc3339_from_unix(secs: u64) -> String {
    let days = secs / 86_400;
    let secs_of_day = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs_of_day / 3_600,
        (secs_of_day % 3_600) / 60,
        secs_of_day % 60
    )
}

fn civil_from_days(days: u64) -> (u64, u32, u32) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u64, m as u32, d as u32)
}

/// A fresh run id: a v4 UUID from `/dev/urandom`. The time+pid
/// fallback keeps the spawn working where urandom is
/// unreadable — never block a spawn on id generation.
pub fn new_run_id() -> String {
    new_run_id_with_prefix("muse")
}

/// A fresh run id with a fallback prefix: the UUID path is the
/// same for every backend; only the time+pid fallback (urandom
/// unreadable) carries the prefix, so a fallback id still names
/// the backend that spawned it.
pub fn new_run_id_with_prefix(prefix: &str) -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    let urandom = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes));
    if urandom.is_err() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        return format!("{prefix}-{nanos}-{}-{n}", std::process::id());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        hex(&bytes[0..4]),
        hex(&bytes[4..6]),
        hex(&bytes[6..8]),
        hex(&bytes[8..10]),
        hex(&bytes[10..16])
    )
}

/// The Muse variant appendix in `worker/brief.md`: the variant
/// sections the renderer splices into the base brief.
/// The brief file is the single source of truth —
/// the renderer extracts, it never hardcodes the variant text.
const MUSE_VARIANT_HEADING: &str = "## Muse variant";
/// The subsection headings inside the variant appendix.
const MUSE_TOOLS_HEADING: &str = "### Tools via SSH";
const MUSE_STEP_7_HEADING: &str = "### Step 7 (Muse)";
const MUSE_COMPLETION_HEADING: &str = "### Completion file (Muse)";

/// Extract one subsection from the variant appendix: the text
/// after `heading` up to the next `### ` heading or the end of
/// the appendix. `None` when the heading is absent or the
/// subsection is empty.
fn variant_subsection<'a>(appendix: &'a str, heading: &str) -> Option<&'a str> {
    let start = appendix.find(heading)? + heading.len();
    let rest = &appendix[start..];
    let end = rest
        .find("\n### ")
        .map(|i| start + i)
        .unwrap_or(appendix.len());
    let section = appendix[start..end].trim_matches('\n');
    // An empty subsection is a missing one: splicing an empty
    // string would hand the worker a brief with a hole in it
    // instead of failing closed.
    if section.trim().is_empty() {
        return None;
    }
    Some(section)
}

/// The end of the `## ` section starting at `start`: the next
/// `## ` heading or the end of the text.
fn section_end(text: &str, start: usize) -> usize {
    text[start..]
        .find("\n## ")
        .map(|i| start + i)
        .unwrap_or(text.len())
}

/// Drop the Muse variant appendix from a brief: the opencode
/// renderer passes the brief through verbatim, and the appendix
/// is the Muse renderer's source, never content the opencode
/// worker sees (worker/brief.md). A brief without the appendix
/// is returned unchanged.
pub fn strip_muse_variant_appendix(brief_md: &str) -> String {
    let Some(pos) = brief_md.find(MUSE_VARIANT_HEADING) else {
        return brief_md.to_string();
    };
    let end = section_end(brief_md, pos);
    let mut out = brief_md[..pos].to_string();
    out.push_str(&brief_md[end..]);
    out
}

/// Render the Muse brief from the repo brief: the same 7 steps,
/// with the variant appendix spliced in — the SSH tools section
/// in place of "Tools in the container", the Muse step 7 in place
/// of step 7, and the Muse completion section in place of
/// "Completion file" — plus an assignment block naming the
/// concrete item. The appendix itself is dropped from the output:
/// it is the source, not content. A brief that already carries
/// the Muse sections is left alone, so re-rendering a rendered
/// brief changes nothing but the assignment block. A brief with
/// no appendix and no Muse sections fails closed instead of
/// handing the worker a brief that tells it to file or to run a
/// grader it cannot run.
pub fn render_muse_brief(
    brief_md: &str,
    plan: &UpdatePlan,
    run_id: &str,
    data_dir: &Path,
) -> Result<String, String> {
    let mut brief = brief_md.to_string();
    // The guard needs the top-level heading: the appendix's own
    // "### Tools via SSH" contains "## Tools via SSH" as a
    // substring, so a bare contains() would mistake the raw
    // brief for an already-rendered one.
    if !brief.contains("\n## Tools via SSH\n") {
        let appendix_start = brief
            .find(MUSE_VARIANT_HEADING)
            .ok_or_else(|| "brief has no Muse variant appendix to render from".to_string())?;
        let appendix_end = section_end(&brief, appendix_start);
        let appendix = brief[appendix_start..appendix_end].to_string();
        let tools = variant_subsection(&appendix, MUSE_TOOLS_HEADING)
            .ok_or_else(|| "Muse variant appendix has no Tools via SSH subsection".to_string())?;
        let step_7 = variant_subsection(&appendix, MUSE_STEP_7_HEADING)
            .ok_or_else(|| "Muse variant appendix has no Step 7 subsection".to_string())?;
        let completion = variant_subsection(&appendix, MUSE_COMPLETION_HEADING)
            .ok_or_else(|| "Muse variant appendix has no Completion file subsection".to_string())?;
        // Tools: replace "## Tools in the container" with the
        // variant tools, promoted to a top-level section.
        let tools_start = brief
            .find("## Tools in the container")
            .ok_or_else(|| "brief has no Tools section to replace".to_string())?;
        let tools_end = section_end(&brief, tools_start);
        // The worktree lives under the daemon's data dir, beside
        // the handover dir — never a hardcoded host path: the
        // worker clones fresh into it on the configured worker host.
        let worktree = data_dir
            .join("worktrees")
            .join(format!("freshcrab-muse-{run_id}"));
        let tools = format!("## Tools via SSH\n\n{tools}")
            .replace("<data-dir>", &data_dir.to_string_lossy())
            .replace("<run_id>", run_id)
            .replace("<worktree>", &worktree.to_string_lossy());
        brief.replace_range(tools_start..tools_end, &tools);
        // Step 7: replace from the "7. " line to the next section,
        // whatever shape step 7 has in the base brief.
        let steps_start = brief
            .find("## Steps (in order)")
            .ok_or_else(|| "brief has no Steps section".to_string())?;
        // Bound the step-7 search to the Steps section: the
        // appendix's own step 7 ("7. **Hand the filing over...")
        // sits after it, and an unscoped search would splice into
        // the appendix instead of failing closed when the base
        // step 7 is absent or misshaped.
        let steps_end = section_end(&brief, steps_start);
        let step_start = brief[steps_start..steps_end]
            .find("\n7. ")
            .map(|i| steps_start + i + 1)
            .ok_or_else(|| "brief step 7 has an unknown shape".to_string())?;
        let step_end = section_end(&brief, step_start);
        brief.replace_range(step_start..step_end, step_7.trim_matches('\n'));
        // Completion file: replace the whole section.
        // Anchored to a top-level heading: the appendix's own
        // "### Completion file (Muse)" contains "## Completion
        // file" as a substring, so a bare find() would splice
        // into the appendix when the base section is absent.
        // (Same class as the "\n## Tools via SSH\n" guard above.)
        let completion_start = brief
            .find("\n## Completion file\n")
            .map(|i| i + 1)
            .ok_or_else(|| "brief has no Completion file section to replace".to_string())?;
        let completion_end = section_end(&brief, completion_start);
        let completion = format!("## Completion file\n\n{completion}");
        brief.replace_range(completion_start..completion_end, &completion);
        // Drop the appendix itself: it was the source.
        let appendix_start = brief
            .find(MUSE_VARIANT_HEADING)
            .ok_or_else(|| "brief lost its Muse variant appendix during render".to_string())?;
        let appendix_end = section_end(&brief, appendix_start);
        brief.replace_range(appendix_start..appendix_end, "");
    }
    // Assignment block: the concrete item, up front.
    let assignment = format!(
        "## Assignment\n\n- Package: {} (instance {})\n- Factory version: {} → upstream {}\n- Devel project: {}\n- Branch project: {}\n- Target: {}\n- Run id: {}\n\n",
        plan.package,
        plan.instance,
        plan.factory_version,
        plan.upstream_version,
        plan.devel_project.as_deref().unwrap_or("<unresolved>"),
        plan.branch_project.as_deref().unwrap_or("<unresolved>"),
        plan.target,
        run_id,
    );
    Ok(format!("{assignment}{brief}"))
}

/// The watcher spawn template: the wrapper
/// the watcher passes to the worker subagent, with the rendered
/// brief embedded. Loaded from `worker/muse-spawn-template.md`
/// so the text is reviewed as a file, not buried in a cron body.
const SPAWN_TEMPLATE_MD: &str = include_str!("../worker/muse-spawn-template.md");

/// Placeholders the spawn template may use. The renderer fills
/// every one; an unknown placeholder is a template bug, not a
/// missing field.
const SPAWN_PLACEHOLDERS: [&str; 15] = [
    "run_id",
    "package",
    "instance",
    "factory_version",
    "upstream_version",
    "target",
    "kind",
    "brief_text",
    "workdir",
    "completion_path",
    "verdict_path",
    "log_path",
    "max_run_secs",
    "handover_path",
    "data_dir",
];

/// The watcher OCR-delegate template: the
/// wrapper the watcher passes to the OCR delegate subagent, with
/// the run's paths and the completion's tree embedded. Loaded
/// from `worker/muse-ocr-delegate-template.md` so the text is
/// reviewed as a file, not buried in a cron body.
const DELEGATE_TEMPLATE_MD: &str = include_str!("../worker/muse-ocr-delegate-template.md");

/// Placeholders the OCR-delegate template may use. The renderer
/// fills every one; an unknown placeholder is a template bug,
/// not a missing field.
const DELEGATE_PLACEHOLDERS: [&str; 9] = [
    "run_id",
    "package",
    "branch_project",
    "gate_stamp_tree",
    "workdir",
    "completion_path",
    "verdict_path",
    "handover_path",
    "data_dir",
];

/// The values the watcher fills into the OCR delegate template:
/// the run's identity and paths from the
/// handover file, plus the tree and branch project from the
/// completion file the worker wrote.
pub struct OcrDelegateBrief {
    pub run_id: String,
    pub package: String,
    pub branch_project: String,
    pub gate_stamp_tree: String,
    pub workdir: String,
    pub completion_path: String,
    pub verdict_path: String,
    pub handover_path: String,
    pub data_dir: String,
}

/// Render the watcher spawn brief for one handover item: fill
/// every `{{placeholder}}` from the item plus the handover path
/// and data dir the watcher knows. Single pass over the template,
/// so a field value containing marker-like text is never
/// reinterpreted; `brief_text` is substituted last, after the
/// unfilled-marker check, so prose in the brief can never be
/// mistaken for a placeholder. An unknown or unterminated
/// placeholder fails closed instead of spawning a worker with a
/// half-filled brief.
pub fn render_spawn_brief(
    item: &HandoverFile,
    handover_path: &Path,
    data_dir: &Path,
) -> Result<String, String> {
    render_spawn_brief_template(SPAWN_TEMPLATE_MD, item, handover_path, data_dir)
}

/// Render one `{{placeholder}}` template in a single pass:
/// literal text and substituted values are
/// pushed verbatim, never rescanned, so a value containing
/// marker-like text passes through untouched. `deferred` names
/// the one placeholder whose occurrences are recorded by
/// position and filled only after the check, so prose in it can
/// never be mistaken for a placeholder (the spawn brief's
/// `brief_text`; the delegate template has none). An unknown or
/// unterminated placeholder fails closed instead of spawning
/// with a half-filled brief.
fn render_template(
    template: &str,
    values: &[(&str, String)],
    deferred: Option<(&str, &str)>,
    placeholders: &[&str],
    run_id: &str,
) -> Result<String, String> {
    // One scan: literal text and substituted values are pushed
    // verbatim, never rescanned, so a value containing
    // marker-like text passes through untouched. Deferred slots
    // are recorded by position and filled only after the check,
    // so the deferred value is spliced at template positions
    // alone — never into a value that happens to contain the
    // marker. `literal` tracks the template's own text, so the
    // sweep below sees no substituted value at all.
    let mut rendered = String::with_capacity(template.len());
    let mut literal = String::with_capacity(template.len());
    let mut deferred_slots: Vec<usize> = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(format!(
                "template has an unterminated placeholder for {run_id}"
            ));
        };
        let name = &after_open[..end];
        rendered.push_str(&rest[..start]);
        literal.push_str(&rest[..start]);
        if let Some((deferred_name, _)) = deferred {
            if name == deferred_name {
                deferred_slots.push(rendered.len());
                rendered.push_str(&format!("{{{{{deferred_name}}}}}"));
                rest = &after_open[end + 2..];
                continue;
            }
        }
        if let Some((_, value)) = values.iter().find(|(n, _)| *n == name) {
            rendered.push_str(value);
        } else {
            return Err(format!(
                "template placeholder {{{{{name}}}}} is not in the allowlist for {run_id}"
            ));
        }
        rest = &after_open[end + 2..];
    }
    rendered.push_str(rest);
    literal.push_str(rest);
    // The sweep runs on the template's own text only, before the
    // deferred value is inserted: a substituted value containing
    // marker-like text is verbatim data, not an unfilled marker,
    // and deferred prose can never trip it because it is not in
    // yet. It can never fire through this path: the single pass
    // above consumes every `{{` in the template — known names
    // are substituted, the deferred name is slotted, anything
    // else fails closed — so `literal` can never hold a known
    // marker. The sweep stays as defense-in-depth against a
    // future renderer change. Pinned by
    // `render_spawn_brief_sweep_never_fires_via_template`.
    check_no_unfilled_markers(&literal, placeholders, deferred.map(|(n, _)| n), run_id)?;
    let mut out = rendered;
    if let Some((deferred_name, deferred_value)) = deferred {
        let marker = format!("{{{{{deferred_name}}}}}");
        for slot in deferred_slots.iter().rev() {
            out.replace_range(*slot..*slot + marker.len(), deferred_value);
        }
    }
    Ok(out)
}

/// The template-parameterised render, so tests can drive the
/// fail-closed paths without touching the shipped template.
fn render_spawn_brief_template(
    template: &str,
    item: &HandoverFile,
    handover_path: &Path,
    data_dir: &Path,
) -> Result<String, String> {
    let values: [(&str, String); 14] = [
        ("run_id", item.run_id.clone()),
        ("package", item.package.clone()),
        ("instance", item.instance.clone()),
        ("factory_version", item.factory_version.clone()),
        ("upstream_version", item.upstream_version.clone()),
        ("target", item.target.to_string()),
        ("kind", item.kind.as_str().to_string()),
        ("workdir", item.workdir.clone()),
        ("completion_path", item.completion_path.clone()),
        ("verdict_path", item.verdict_path.clone()),
        ("log_path", item.log_path.clone()),
        ("max_run_secs", item.max_run_secs.to_string()),
        (
            "handover_path",
            handover_path.to_string_lossy().into_owned(),
        ),
        ("data_dir", data_dir.to_string_lossy().into_owned()),
    ];
    render_template(
        template,
        &values,
        Some(("brief_text", &item.brief_text)),
        &SPAWN_PLACEHOLDERS,
        &item.run_id,
    )
}

/// Render the OCR delegate brief for one completed Muse run:
/// fill every `{{placeholder}}` from the
/// brief values — the run's identity and paths, plus the tree
/// and branch project from the completion the worker wrote.
pub fn render_ocr_delegate_brief(brief: &OcrDelegateBrief) -> Result<String, String> {
    render_ocr_delegate_brief_template(DELEGATE_TEMPLATE_MD, brief)
}

/// The template-parameterised render, so tests can drive the
/// fail-closed paths without touching the shipped template.
fn render_ocr_delegate_brief_template(
    template: &str,
    brief: &OcrDelegateBrief,
) -> Result<String, String> {
    let values: [(&str, String); 9] = [
        ("run_id", brief.run_id.clone()),
        ("package", brief.package.clone()),
        ("branch_project", brief.branch_project.clone()),
        ("gate_stamp_tree", brief.gate_stamp_tree.clone()),
        ("workdir", brief.workdir.clone()),
        ("completion_path", brief.completion_path.clone()),
        ("verdict_path", brief.verdict_path.clone()),
        ("handover_path", brief.handover_path.clone()),
        ("data_dir", brief.data_dir.clone()),
    ];
    render_template(
        template,
        &values,
        None,
        &DELEGATE_PLACEHOLDERS,
        &brief.run_id,
    )
}

/// The unfilled-marker sweep: any known placeholder still
/// present — other than the deferred one, which the caller
/// inserts next — is a renderer bug, not a field the template
/// forgot. Fail closed with the placeholder and the run, never
/// spawn with a half-filled brief.
fn check_no_unfilled_markers(
    rendered: &str,
    placeholders: &[&str],
    deferred: Option<&str>,
    run_id: &str,
) -> Result<(), String> {
    for name in placeholders {
        if Some(*name) == deferred {
            continue;
        }
        let marker = format!("{{{{{name}}}}}");
        if rendered.contains(&marker) {
            return Err(format!(
                "template placeholder {marker} has no value for {run_id}"
            ));
        }
    }
    Ok(())
}

/// Remove an orphaned handover file after a failure, live
/// only: a dry run writes nothing, so the file stays for
/// inspection. Best-effort: a missing file is already gone, any
/// other failure is logged and the original error still
/// propagates. `context` names the failure in the log line — the
/// call sites differ only in what failed before the removal
/// ("after dispatch error (...)", "after outcome save failure
/// (...)"). The one orphan-removal discipline: the dispatcher
/// and the outcome-save rollback both read it instead of spelling
/// the remove + NotFound swallow + log per site.
pub(crate) fn remove_orphan_handover_file(path: &str, dry_run: &DryRun, context: &str) {
    if !dry_run.live() {
        return;
    }
    if let Err(remove_err) = std::fs::remove_file(path) {
        if remove_err.kind() != std::io::ErrorKind::NotFound {
            eprintln!("failed to remove orphan handover file {path} {context}: {remove_err}");
        }
    }
}

/// The Muse-backend executor: renders the
/// brief + context into `<data-dir>/handover/<run_id>.json`,
/// writes the spawn record (via the `Started` return), and
/// returns `Started`; dry-run logs `Planned`; live without a
/// configured backend refuses. No worker exists yet — the
/// watcher claims the file and spawns one.
pub struct MuseExecutor {
    /// The daemon's data dir: the handover dir lives under it.
    data_dir: PathBuf,
    /// The `agent:` section, when configured. `None` means the
    /// live executor is not configured and live mode refuses.
    agent: Option<AgentSettings>,
}

impl MuseExecutor {
    pub fn new(data_dir: PathBuf, agent: Option<AgentSettings>) -> Self {
        Self { data_dir, agent }
    }

    /// The handover dir: `<data-dir>/handover`.
    pub fn handover_dir(&self) -> PathBuf {
        self.data_dir.join("handover")
    }
}

impl UpdateExecutor for MuseExecutor {
    fn execute(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        dry_run: &DryRun,
        report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        handoff: Option<&HandoffRecord>,
        handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String> {
        // The Muse handover needs no OBS reads: the plan already
        // carries the versions, the target, and the branch project.
        let _ = gateway;
        if !dry_run.live() {
            dry_run.note(&format!(
                "would hand {} {} -> {} to the Muse backend (handover file under {})",
                plan.package,
                plan.factory_version,
                plan.upstream_version,
                self.handover_dir().display()
            ));
            report(
                "handover",
                HandoffProgress {
                    branch_project: plan.branch_project.clone(),
                    ..HandoffProgress::default()
                },
            )?;
            return Ok(Execution::Planned);
        }
        let Some(agent) = &self.agent else {
            return Err(
                "live Muse executor is not configured yet (no agent: section); \
                 refusing to hand over an unexecuted plan"
                    .to_string(),
            );
        };
        let run_id = new_run_id();
        let brief_text = render_muse_brief(WORKER_BRIEF_MD, plan, &run_id, &self.data_dir)?;
        // Report before writing: a failed report fails the
        // execution, and no handover file must outlive an entry
        // the daemon no longer believes is held — a file written
        // first would sit `requested` with no entry behind it
        // and the watcher would spawn a worker for nothing.
        report(
            "handover",
            HandoffProgress {
                branch_project: plan.branch_project.clone(),
                ..HandoffProgress::default()
            },
        )?;
        let handover_dir = self.handover_dir();
        let workdir = handover_dir.join("work").join(&run_id);
        std::fs::create_dir_all(&workdir)
            .map_err(|e| format!("cannot create handover workdir {}: {e}", workdir.display()))?;
        let handover_path = handover_dir.join(format!("{run_id}.json"));
        let file = HandoverFile {
            run_id: run_id.clone(),
            backend: AgentBackend::Muse,
            package: plan.package.clone(),
            instance: plan.instance.clone(),
            factory_version: plan.factory_version.clone(),
            upstream_version: plan.upstream_version.clone(),
            target: plan.target.clone(),
            kind: plan.kind,
            brief_text,
            plan: plan.clone(),
            handoff: handoff.cloned(),
            handoff_decision: handoff_decision.cloned(),
            workdir: workdir.to_string_lossy().into_owned(),
            worktree: None,
            completion_path: workdir
                .join("completion.json")
                .to_string_lossy()
                .into_owned(),
            verdict_path: workdir.join("verdict.json").to_string_lossy().into_owned(),
            log_path: workdir.join("agent-log.txt").to_string_lossy().into_owned(),
            heartbeat: HandoverHeartbeat {
                package: plan.package.clone(),
                instance: plan.instance.clone(),
            },
            max_run_secs: agent.max_run_secs,
            // The observer reservation is not visible to the
            // executor (the dispatcher reserves it before the
            // worker runs); the dispatcher wires it through when
            // it constructs the executor. Until then the field is
            // null and the watcher treats a null reservation as
            // unreserved.
            observer_reservation: None,
            state: HANDOVER_STATE_REQUESTED.to_string(),
            created_at: rfc3339_from_unix(now_unix()),
            revoked: None,
        };
        let text = serde_json::to_string_pretty(&file)
            .map_err(|e| format!("cannot serialize handover file for {run_id}: {e}"))?;
        atomic_write(&handover_path, &text)?;
        Ok(Execution::Started {
            spawn: SpawnRecord::new_muse(
                &run_id,
                &handover_path.to_string_lossy(),
                &workdir.to_string_lossy(),
            ),
        })
    }
}

/// What writing `revoked` into a handover file does: the
/// worker may be alive, so the file carries the revoke for the
/// watcher; a file the watcher never claimed names no worker,
/// so it is removed instead; a file already gone needs nothing;
/// a file whose run already finished stays parked for collect,
/// never revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    Revoked,
    Removed,
    Gone,
    Completed,
}

/// The claimed variant of a handover path: the watcher claims
/// by renaming `<run_id>.json` to `<run_id>.claimed.json`.
fn claimed_handover_path(path: &Path) -> PathBuf {
    path.with_extension("claimed.json")
}

/// The failure of a live handover read:
/// `NotFound` when neither the claimed variant nor the
/// recorded path exists — the run has no handover file to read —
/// and `Other` for any other read or parse failure, which the
/// caller treats as corruption, not absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoverReadError {
    NotFound,
    Other(String),
}

/// One bounded, symlink-safe read of a handover file, in the
/// shape `read_live_handover` reports: the path travels with the
/// error, and absence keeps the `NotFound` kind so the caller
/// tells a gone run from a corrupt one.
fn read_bounded_handover(path: &Path) -> Result<String, (PathBuf, std::io::Error)> {
    let map_err = |e: WorkdirReadError| -> (PathBuf, std::io::Error) {
        let kind = match e {
            WorkdirReadError::NotFound(_) => std::io::ErrorKind::NotFound,
            WorkdirReadError::Other(_) => std::io::ErrorKind::Other,
        };
        (path.to_path_buf(), std::io::Error::new(kind, e.to_string()))
    };
    let (parent, name) = match handover_parent_and_name(path) {
        Ok(pair) => pair,
        Err(msg) => return Err((path.to_path_buf(), std::io::Error::other(msg))),
    };
    read_workdir_file(parent, name, "handover file").map_err(map_err)
}

/// Read the live handover file at `path`: the watcher claims by
/// renaming `<run_id>.json` to `<run_id>.claimed.json`, so the
/// daemon's recorded path names a file that moved. Resolution is
/// by read attempts, not existence checks: a claimed file that
/// vanished between the check and the read falls back to the
/// recorded path, and any failure other than `NotFound` (a
/// claimed file that exists but cannot be read) propagates
/// instead of silently reading a superseded recorded file.
/// The reads go through the bounded, symlink-safe reader, like
/// `HandoverFile::read_from` — an unbounded read would let a
/// watcher-written file of any size (or a symlink out of the
/// handover dir) into the daemon. A claim landing between the
/// first two attempts is caught by a second attempt at the
/// claimed path: without it, both reads miss with `NotFound` and
/// a live run reads as gone. The claim is a single one-way
/// rename, so one re-attempt closes the window. Returns the path
/// actually read alongside its text; the failing path travels
/// with the error so the caller names it.
fn read_live_handover(path: &Path) -> Result<(PathBuf, String), (PathBuf, std::io::Error)> {
    let claimed = claimed_handover_path(path);
    match read_bounded_handover(&claimed) {
        Ok(text) => Ok((claimed, text)),
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            match read_bounded_handover(path) {
                Ok(text) => Ok((path.to_path_buf(), text)),
                Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    // The claim may have landed between the two
                    // reads: try the claimed path once more
                    // before reporting the run gone.
                    read_bounded_handover(&claimed).map(|text| (claimed, text))
                }
                Err((failed, e)) => Err((failed, e)),
            }
        }
        Err((failed, e)) => Err((failed, e)),
    }
}

/// Write `revoked` into the handover file at `path`: the
/// reclaim signal to the watcher, which closes the worker on
/// sight. The write is atomic (the same `atomic_write` the
/// writer uses), preserves every other field, and sets the state
/// to `revoked` alongside the reason. A file still `requested`
/// at its recorded path was never claimed, so no worker exists
/// to close: it is removed instead, like the orphan cleanup
/// before it. A file already gone is already gone.
/// A file whose run already finished (`completed` state, or its
/// completion file present) is left in place, never revoked:
/// there is no worker left to close, and collect is a separate
/// step — only the routed tail marks a finished run collected.
/// The guard lives here, not only at the call site: reclaim can
/// reach a finished run when the run finishes after reclaim's
/// filter ran, or when reclaim reaches a run that finished long
/// before. A malformed file errors: it stays for human triage,
/// never silently deleted.
/// The completed guard is re-checked on a fresh read immediately
/// before any mutation, so a completion or claim landing after
/// the first read is observed instead of clobbered — and the
/// revoke write is conditional on the file still being the one
/// just read, so a completion landing between the fresh read and
/// the write refuses instead of overwriting it. The check and
/// the rename are still two separate operations, so a transition
/// landing in that last instant is not caught — the guard only
/// narrows the window to one read plus one rename.
const REVOKE_RECHECK_ATTEMPTS: usize = 3;

/// The outcome of re-checking the revoke target on a fresh read
/// immediately before mutating it: the file finished since the
/// first read, vanished, or is still revocable with the fresh
/// live path, file, and the raw text and mtime the guarded write
/// compares against — the write serializes the fresh file, never
/// the stale first read.
#[derive(Debug)]
enum RecheckedRevoke {
    Park,
    Gone,
    Proceed(RecheckedFile),
}

/// A handover file as it stands at re-check time: the parsed
/// file plus the raw text it was parsed from and its mtime, so
/// the guarded write refuses when either moved.
#[derive(Debug)]
struct RecheckedFile {
    live: PathBuf,
    file: Box<HandoverFile>,
    text: String,
    mtime: Option<std::time::SystemTime>,
}

/// Re-read the live handover file and re-run the completed guard
/// on the fresh read: a completion landing between the first read
/// and the revoke mutation must park the file, not be clobbered
/// to revoked, and a claim landing in the same window must be
/// observed — a claimed file is revoked, never removed as
/// unclaimed. A vanished file is already gone; any other read or
/// parse failure errors, so the file stays for human triage.
fn recheck_revoke_target(path: &Path) -> Result<RecheckedRevoke, String> {
    let (live, text) = match read_live_handover(path) {
        Ok(found) => found,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RecheckedRevoke::Gone);
        }
        Err((_, e)) => return Err(e.to_string()),
    };
    let file: HandoverFile = serde_json::from_str(&text)
        .map_err(|e| format!("cannot parse handover file {}: {e}", live.display()))?;
    if file.state == HANDOVER_STATE_COMPLETED || completion_file_present(&file, &live) {
        return Ok(RecheckedRevoke::Park);
    }
    let mtime = std::fs::metadata(&live).and_then(|m| m.modified()).ok();
    Ok(RecheckedRevoke::Proceed(RecheckedFile {
        live,
        file: Box::new(file),
        text,
        mtime,
    }))
}

pub fn revoke_handover_file(path: &Path, reason: &str) -> Result<RevokeOutcome, String> {
    let (live, text) = match read_live_handover(path) {
        Ok(found) => found,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RevokeOutcome::Gone);
        }
        Err((_, e)) => {
            // The bounded reader's error already names the file
            // and the failure; re-adding the prefix would double it.
            return Err(e.to_string());
        }
    };
    let file: HandoverFile = serde_json::from_str(&text)
        .map_err(|e| format!("cannot parse handover file {}: {e}", live.display()))?;
    if file.state == HANDOVER_STATE_COMPLETED || completion_file_present(&file, &live) {
        return Ok(RevokeOutcome::Completed);
    }
    // The guard above was checked on the first read; re-check it
    // on a fresh read before mutating anything, and retry the
    // whole re-check when the file moves under us — a claim
    // landing between the re-check and the removal is observed on
    // the next pass instead of removing a claimed file, and a
    // completion landing between the re-check and the write is
    // refused by the guarded write instead of being clobbered.
    for _ in 0..REVOKE_RECHECK_ATTEMPTS {
        match recheck_revoke_target(path)? {
            RecheckedRevoke::Park => return Ok(RevokeOutcome::Completed),
            RecheckedRevoke::Gone => return Ok(RevokeOutcome::Gone),
            RecheckedRevoke::Proceed(fresh) => {
                if fresh.live.as_path() == path && fresh.file.state == HANDOVER_STATE_REQUESTED {
                    match std::fs::remove_file(&fresh.live) {
                        Ok(()) => return Ok(RevokeOutcome::Removed),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(format!(
                                "cannot remove unclaimed handover file {}: {e}",
                                fresh.live.display()
                            ));
                        }
                    }
                }
                let mut file = *fresh.file;
                file.revoked = Some(reason.to_string());
                file.state = HANDOVER_STATE_REVOKED.to_string();
                let new_text = serde_json::to_string_pretty(&file).map_err(|e| {
                    format!(
                        "cannot serialize handover file {}: {e}",
                        fresh.live.display()
                    )
                })?;
                let written = atomic_write_if_unchanged(
                    &fresh.live,
                    &new_text,
                    fresh.mtime,
                    Some(hash_bytes(fresh.text.as_bytes())),
                    MAX_COMPLETION_FILE_BYTES,
                )?;
                if written {
                    return Ok(RevokeOutcome::Revoked);
                }
            }
        }
    }
    Err(format!(
        "handover file {} kept changing while revoking; left for human triage",
        path.display()
    ))
}

/// What marking a handover file `collected` does: the run
/// was collected, so the watcher archives the file; a file
/// already gone needs nothing; a file no longer `completed` is
/// left in place — the watcher moved it, and the mark must not
/// clobber the terminal state it moved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkCollectedOutcome {
    Marked,
    Gone,
    NotCompleted,
}

/// Write `collected` into the handover file at `path`: the
/// daemon's own collect mark (design §2), written once the
/// outcome was routed, so the watcher archives the file and a
/// later cycle never collects the run twice. The read goes
/// through the live reader, not the path probe — a claimed
/// directory or FIFO is corruption, and the reader surfaces it
/// as an error instead of routing around it to the recorded
/// path and reporting the run gone. The read is bounded and
/// symlink-safe — an unbounded `read_to_string` would let a
/// watcher-written file of any size (or a symlink out of the
/// handover dir) into the daemon — and the write is atomic (the
/// same `atomic_write` the writer uses) and preserves every
/// other field. The transition runs out of `completed` as read:
/// a watcher failed/revoked transition that landed before the
/// read is left in place, not clobbered to collected, so the
/// terminal state stands for the watcher — but the check and the
/// write are not atomic, so a transition landing between the read
/// and the write is still clobbered. A file already gone is
/// already gone: the inner NotFound maps to Gone, like
/// `read_live` does, instead of erroring on a file that vanished
/// in between. A malformed file errors: it stays for human
/// triage, never silently deleted. Only the routed tail calls
/// this: crash-pathed runs keep their terminal state, and a
/// cap-stopped run stays parked, unmarked.
pub fn mark_handover_collected(path: &Path) -> Result<MarkCollectedOutcome, String> {
    let (live, text) = match read_live_handover(path) {
        Ok(found) => found,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(MarkCollectedOutcome::Gone);
        }
        Err((_, e)) => return Err(e.to_string()),
    };
    let mut file: HandoverFile = serde_json::from_str(&text)
        .map_err(|e| format!("cannot parse handover file {}: {e}", live.display()))?;
    if file.state != HANDOVER_STATE_COMPLETED {
        return Ok(MarkCollectedOutcome::NotCompleted);
    }
    file.state = HANDOVER_STATE_COLLECTED.to_string();
    let text = serde_json::to_string_pretty(&file)
        .map_err(|e| format!("cannot serialize handover file {}: {e}", live.display()))?;
    atomic_write(&live, &text)?;
    Ok(MarkCollectedOutcome::Marked)
}

/// Whether the completion file the handover file names exists:
/// an empty `completion_path` proves nothing — resolving it
/// against the handover dir yields the dir itself, which always
/// exists — so it reads as absent, never as present. Only a
/// regular file counts, and the metadata is not followed: a
/// symlink at the path proves nothing either, matching the
/// collect reader's regular-file check (`read_workdir_file`).
fn completion_file_present(file: &HandoverFile, live: &Path) -> bool {
    if file.completion_path.is_empty() {
        return false;
    }
    let completion = Path::new(&file.completion_path);
    let completion = if completion.is_absolute() {
        completion.to_path_buf()
    } else {
        match live.parent() {
            Some(parent) => parent.join(completion),
            None => completion.to_path_buf(),
        }
    };
    std::fs::symlink_metadata(&completion).is_ok_and(|m| m.is_file())
}

/// True when the Muse run behind the handover file at `path`
/// finished: the watcher marked it `completed`, or its
/// completion file exists — the watcher marks `completed`
/// only when the verdict sidecar is present too, so a
/// finished run awaiting its delegate still shows the
/// completion file). Any unreadable or malformed file reads as
/// unfinished: reclaim proceeds as before, never parked on a
/// file it cannot prove finished.
pub fn handover_completion_present(path: &Path) -> bool {
    let Ok((live, text)) = read_live_handover(path) else {
        return false;
    };
    let Ok(file) = serde_json::from_str::<HandoverFile>(&text) else {
        return false;
    };
    if file.state == HANDOVER_STATE_COMPLETED {
        return true;
    }
    completion_file_present(&file, &live)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::UpdateKind;
    use crate::target::Target;
    use crate::test_support::FakeObsGateway;

    fn muse_agent() -> AgentSettings {
        AgentSettings {
            command: "opencode".to_string(),
            model: String::new(),
            container_image: String::new(),
            workdir_root: String::new(),
            max_run_secs: 6 * 60 * 60,
            backend: AgentBackend::Muse,
            agent: None,
        }
    }

    fn factory_plan() -> UpdatePlan {
        UpdatePlan {
            package: "foo".to_string(),
            instance: "default".to_string(),
            factory_version: "1.9".to_string(),
            upstream_version: "2.0".to_string(),
            source: "repology".to_string(),
            devel_project: Some("devel:languages:python".to_string()),
            devel_package: Some("foo".to_string()),
            branch_project: Some("home:scarabeus_iv".to_string()),
            kind: UpdateKind::Routine,
            target: Target::Factory,
            changes_entry: "- Update to version 2.0.".to_string(),
            description: "Update foo to 2.0.".to_string(),
            cves: Vec::new(),
            cve_regression_test: None,
        }
    }

    #[test]
    fn orphan_handover_removal_is_live_only() {
        // The dry-run contract (see `DryRun`): a dry run writes
        // nothing — the orphan cleanup removes the handover file
        // live and leaves it for inspection in dry-run mode. A
        // missing file is already gone, never an error: the
        // removal swallows NotFound.
        let dry_path = format!(
            "{}/freshcrab-handover-orphan-dry-{}",
            std::env::temp_dir().display(),
            std::process::id()
        );
        let live_path = format!(
            "{}/freshcrab-handover-orphan-live-{}",
            std::env::temp_dir().display(),
            std::process::id()
        );
        std::fs::write(&dry_path, "{}").unwrap();
        std::fs::write(&live_path, "{}").unwrap();
        remove_orphan_handover_file(&dry_path, &DryRun::new(true), "after dispatch error");
        assert!(
            std::path::Path::new(&dry_path).exists(),
            "a dry run keeps the orphan handover file"
        );
        remove_orphan_handover_file(&live_path, &DryRun::new(false), "after dispatch error");
        assert!(
            !std::path::Path::new(&live_path).exists(),
            "a live run removes the orphan handover file"
        );
        // A missing file is already gone: no panic, no log.
        remove_orphan_handover_file(&live_path, &DryRun::new(false), "after dispatch error");
        let _ = std::fs::remove_file(&dry_path);
    }

    #[test]
    fn rfc3339_vectors() {
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339_from_unix(1_797_069_509), "2026-12-12T09:58:29Z");
    }

    #[test]
    fn new_run_id_is_a_v4_uuid() {
        let id = new_run_id();
        // 8-4-4-4-12 hex, version 4.
        let parts: Vec<&str> = id.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert!(parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit())));
        assert_eq!(&parts[2][..1], "4");
        assert_ne!(new_run_id(), id);
    }

    #[test]
    fn render_replaces_tools_and_old_step_7() {
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        assert!(!brief.contains("## Tools in the container"));
        assert!(brief.contains("## Tools via SSH"));
        assert!(!brief.contains("7. **File the SR.**"));
        assert!(brief.contains("Hand the filing over — you never file in this run"));
        assert!(brief.contains("never write `verdict.json`"));
        assert!(brief.contains("- Package: foo (instance default)"));
        assert!(brief.contains("/srv/freshcrab"));
        assert!(brief.contains("/srv/freshcrab/worktrees/freshcrab-muse-run-1"));
        // Steps 1-6 survive verbatim.
        assert!(brief.contains("1. **Branch from the devel project.**"));
        assert!(brief.contains("6. **Adversarial audit.**"));
        // The appendix is the source, never content: it is dropped.
        assert!(!brief.contains("## Muse variant"));
        // The Muse step 7 never tells the worker to run the grader.
        assert!(!brief.contains("ocr review --format json"));
        // The Muse completion section pins the null verdict/tokens.
        assert!(brief.contains("always `null`"));
    }

    fn spawn_fixture() -> HandoverFile {
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        HandoverFile {
            run_id: "run-1".to_string(),
            backend: AgentBackend::Muse,
            package: "foo".to_string(),
            instance: "default".to_string(),
            // Mirrors factory_plan(): the item's versions are the
            // plan's versions, not independent values.
            factory_version: "1.9".to_string(),
            upstream_version: "2.0".to_string(),
            target: Target::Factory,
            kind: UpdateKind::Routine,
            brief_text: brief,
            plan: factory_plan(),
            handoff: None,
            handoff_decision: None,
            workdir: "/srv/freshcrab/handover/work/run-1".to_string(),
            worktree: None,
            completion_path: "/srv/freshcrab/handover/work/run-1/completion.json".to_string(),
            verdict_path: "/srv/freshcrab/handover/work/run-1/verdict.json".to_string(),
            log_path: "/srv/freshcrab/handover/work/run-1/agent-log.txt".to_string(),
            heartbeat: HandoverHeartbeat {
                package: "foo".to_string(),
                instance: "default".to_string(),
            },
            max_run_secs: 21_600,
            observer_reservation: None,
            state: HANDOVER_STATE_REQUESTED.to_string(),
            created_at: "2026-12-12T09:58:29Z".to_string(),
            revoked: None,
        }
    }

    #[test]
    fn render_spawn_brief_fills_every_placeholder() {
        let item = spawn_fixture();
        let brief = render_spawn_brief(
            &item,
            Path::new("/srv/freshcrab/handover/run-1.json"),
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        assert!(brief.contains("run-1"));
        assert!(brief.contains("Package: foo (instance default)"));
        assert!(brief.contains("/srv/freshcrab/handover/run-1.json"));
        assert!(brief.contains("/srv/freshcrab/handover/work/run-1/completion.json"));
        assert!(brief.contains("never write `verdict.json`"));
        assert!(brief.contains("Hand the filing over"));
        assert!(brief.contains("Maximum run time: 21600 seconds"));
        assert!(brief.contains("kind routine"));
        assert!(brief.contains("Factory 1.9 → upstream 2.0"));
        // Wrapper-specific phrasing: the outer template, covered
        // independently of the embedded brief.
        assert!(brief.contains("Muse live-operation worker — run run-1"));
        assert!(brief.contains("## Handover"));
        assert!(brief.contains("## Venue"));
        assert!(brief.contains("## Completion"));
        assert!(brief.contains("A separate submitter agent run files the submit request"));
        assert!(brief.contains("say so in the final report instead of going silent"));
        for name in SPAWN_PLACEHOLDERS {
            assert!(
                !brief.contains(&format!("{{{{{name}}}}}")),
                "placeholder {name} left unfilled"
            );
        }
    }

    #[test]
    fn render_spawn_brief_is_single_pass() {
        // A field value containing marker-like text passes through
        // verbatim: the single pass never rescans substituted
        // values, and the unfilled sweep never sees them. Brief
        // prose with marker-like text is verbatim too.
        let mut item = spawn_fixture();
        item.package = "pkg-{{target}}".to_string();
        item.brief_text = "Do the thing. Note {{run_id}} here is prose, not a marker.".to_string();
        let brief = render_spawn_brief(
            &item,
            Path::new("/srv/freshcrab/handover/run-1.json"),
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        assert!(brief.contains("pkg-{{target}}"));
        assert!(brief.contains("Note {{run_id}} here is prose, not a marker."));
        // The wrapper's own placeholders still filled.
        assert!(brief.contains("target factory"));
        assert!(!brief.contains("{{package}}"));
    }

    #[test]
    fn render_spawn_brief_rejects_unknown_placeholders() {
        let item = spawn_fixture();
        let handover = Path::new("/srv/freshcrab/handover/run-1.json");
        let data_dir = Path::new("/srv/freshcrab");
        let err =
            render_spawn_brief_template("run {{run_id}} typo {{typo}}", &item, handover, data_dir)
                .unwrap_err();
        assert!(err.contains("{{typo}}"), "{err}");
        assert!(err.contains("allowlist"), "{err}");
        // A spaced marker is not a known placeholder either.
        let err =
            render_spawn_brief_template("run {{ run_id }}", &item, handover, data_dir).unwrap_err();
        assert!(err.contains("allowlist"), "{err}");
        // An empty marker is not a known placeholder either.
        let err =
            render_spawn_brief_template("run {{}} here", &item, handover, data_dir).unwrap_err();
        assert!(err.contains("{{}}"), "{err}");
        assert!(err.contains("allowlist"), "{err}");
        // An unterminated marker fails closed too.
        let err =
            render_spawn_brief_template("run {{run_id", &item, handover, data_dir).unwrap_err();
        assert!(err.contains("unterminated"), "{err}");
    }

    #[test]
    fn render_spawn_brief_unfilled_marker_fails_closed() {
        let err = check_no_unfilled_markers(
            "run {{run_id}} left",
            &SPAWN_PLACEHOLDERS,
            Some("brief_text"),
            "run-1",
        )
        .unwrap_err();
        assert!(err.contains("{{run_id}}"), "{err}");
        assert!(err.contains("run-1"), "{err}");
        // The brief slot is exempt: it is filled after the check.
        assert!(check_no_unfilled_markers(
            "brief {{brief_text}} here",
            &SPAWN_PLACEHOLDERS,
            Some("brief_text"),
            "run-1",
        )
        .is_ok());
        assert!(check_no_unfilled_markers(
            "nothing to fill",
            &SPAWN_PLACEHOLDERS,
            Some("brief_text"),
            "run-1",
        )
        .is_ok());
    }

    #[test]
    fn render_spawn_brief_sweep_never_fires_via_template() {
        // The unfilled-marker sweep in
        // `render_spawn_brief_template` can never fire through
        // the template path. The single pass consumes every `{{`
        // in the template — known names are substituted,
        // `brief_text` is slotted for later, and anything else
        // (unknown, empty, spaced) or an unterminated marker
        // fails closed before the sweep runs — so the sweep's
        // input, the template's own literal text, can never hold
        // a known marker. The sweep stays as defense-in-depth
        // for a future renderer change; this test pins that it
        // never trips on the all-placeholders template, and the
        // sibling tests cover the other shapes (unknown, empty,
        // spaced, and unterminated markers, marker-like values).
        let mut item = spawn_fixture();
        item.brief_text = "Do the thing.".to_string();
        let template = SPAWN_PLACEHOLDERS
            .iter()
            .map(|name| format!("{{{{{name}}}}}"))
            .collect::<Vec<_>>()
            .join(" ");
        let rendered = render_spawn_brief_template(
            &template,
            &item,
            Path::new("/srv/freshcrab/handover/run-1.json"),
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        for name in SPAWN_PLACEHOLDERS {
            assert!(
                !rendered.contains(&format!("{{{{{name}}}}}")),
                "placeholder {name} left unfilled"
            );
        }
        // A substituted value carrying marker-like text still
        // renders: the sweep sees the template's literal text
        // only, never a value.
        item.package = "pkg-{{run_id}}".to_string();
        let rendered = render_spawn_brief_template(
            &template,
            &item,
            Path::new("/srv/freshcrab/handover/run-1.json"),
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        assert!(rendered.contains("pkg-{{run_id}}"));
    }

    #[test]
    fn render_spawn_brief_kind_is_lowercase() {
        let mut item = spawn_fixture();
        item.kind = UpdateKind::Security;
        let brief = render_spawn_brief(
            &item,
            Path::new("/srv/freshcrab/handover/run-1.json"),
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        assert!(brief.contains("kind security"));
        assert!(!brief.contains("kind Security"));
        item.kind = UpdateKind::Hotfix;
        let brief = render_spawn_brief(
            &item,
            Path::new("/srv/freshcrab/handover/run-1.json"),
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        assert!(brief.contains("kind hotfix"));
    }

    fn delegate_fixture() -> OcrDelegateBrief {
        OcrDelegateBrief {
            run_id: "muse-run-1".to_string(),
            package: "foo".to_string(),
            branch_project: "home:scarabeus_iv".to_string(),
            gate_stamp_tree: "abc123".to_string(),
            workdir: "/srv/freshcrab/handover/work/muse-run-1".to_string(),
            completion_path: "/srv/freshcrab/handover/work/muse-run-1/completion.json".to_string(),
            verdict_path: "/srv/freshcrab/handover/work/muse-run-1/verdict.json".to_string(),
            handover_path: "/srv/freshcrab/handover/muse-run-1.claimed.json".to_string(),
            data_dir: "/srv/freshcrab".to_string(),
        }
    }

    #[test]
    fn render_ocr_delegate_brief_fills_every_placeholder() {
        let brief = render_ocr_delegate_brief(&delegate_fixture()).unwrap();
        assert!(brief.contains("muse-run-1"));
        assert!(brief.contains("home:scarabeus_iv"));
        assert!(brief.contains("abc123"));
        assert!(brief.contains("/srv/freshcrab/handover/work/muse-run-1/verdict.json"));
        assert!(brief.contains("muse-ocr-delegate:muse-run-1"));
        assert!(brief.contains("OcrVerdictShape"));
        // The brief names both checkout trees and the diff operands,
        // so a literal-following delegate grades the right trees.
        // The diff operands are quoted: the paths come from the
        // worker-written completion file, so each must stay one argument.
        assert!(brief.contains(
            "diff -ruN \"/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/<devel project, : as %3A>/foo\" \"/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/<branch project, : as %3A>/foo\""
        ));
        assert!(brief.contains(
            "/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/<branch project, : as %3A>/foo/"
        ));
        // The temp-dir creation is quoted too: an unterminated
        // quote breaks the delegate's first step outright.
        assert!(
            brief.contains("mkdir -p \"/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/\"")
        );
        // The verdict claim is atomic: a second delegate's link
        // fails instead of overwriting the first verdict.
        assert!(brief.contains("ln <temp> /srv/freshcrab/handover/work/muse-run-1/verdict.json"));
        assert!(brief.contains("the first verdict stands"));
        assert!(!brief.contains("`mv` it into place"));
        // The temp name is unique per delegate, and a failed
        // link reports the cause it observed, not a guess.
        assert!(brief.contains("mktemp <verdict-dir>/verdict.XXXXXX"));
        assert!(brief.contains(
            "check whether a verdict is now present at /srv/freshcrab/handover/work/muse-run-1/verdict.json"
        ));
        assert!(brief.contains("report the link error instead"));
        for name in DELEGATE_PLACEHOLDERS {
            assert!(
                !brief.contains(&format!("{{{{{name}}}}}")),
                "placeholder {name} left unfilled"
            );
        }
    }

    #[test]
    fn render_ocr_delegate_brief_rejects_unknown_placeholders() {
        let brief = delegate_fixture();
        let err =
            render_ocr_delegate_brief_template("run {{run_id}} typo {{typo}}", &brief).unwrap_err();
        assert!(err.contains("{{typo}}"), "{err}");
        assert!(err.contains("allowlist"), "{err}");
        let err = render_ocr_delegate_brief_template("run {{run_id", &brief).unwrap_err();
        assert!(err.contains("unterminated"), "{err}");
    }

    #[test]
    fn render_handles_post_489_step_7() {
        let post_489 = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **Grade the final diff and hand the filing over — you never\n   file in this run.** A separate submitter agent run files the SR.\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\nMuse tools.\n\n### Step 7 (Muse)\n\n7. **Hand the filing over — you never file in this run.** Muse step 7.\n\n### Completion file (Muse)\n\nMuse completion.\n";
        let brief =
            render_muse_brief(post_489, &factory_plan(), "run-1", Path::new("/srv")).unwrap();
        assert!(brief.contains("Hand the filing over — you never file in this run"));
        assert!(!brief.contains("Grade the final diff and hand the filing over"));
        assert!(brief.contains("## Tools via SSH"));
        assert!(brief.contains("Muse completion."));
        assert!(!brief.contains("## Muse variant"));
    }

    #[test]
    fn render_refuses_a_step_7_found_only_in_the_appendix() {
        // The appendix's own step 7 carries a "7. " line: without
        // the Steps-section bound, the search would splice into
        // the appendix instead of failing closed when the base
        // step 7 is absent.
        let no_base_step_7 = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\nMuse tools.\n\n### Step 7 (Muse)\n\n7. **Hand the filing over — you never file in this run.** Muse step 7.\n\n### Completion file (Muse)\n\nMuse completion.\n";
        let err = render_muse_brief(no_base_step_7, &factory_plan(), "run-1", Path::new("/srv"))
            .unwrap_err();
        assert!(err.contains("step 7"), "{err}");
    }

    #[test]
    fn render_refuses_empty_variant_subsections() {
        // An empty Step 7 (Muse) subsection splices as Ok today;
        // it must fail closed like a missing one.
        let empty_step_7 = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\nMuse tools.\n\n### Step 7 (Muse)\n\n### Completion file (Muse)\n\nMuse completion.\n";
        let err = render_muse_brief(empty_step_7, &factory_plan(), "run-1", Path::new("/srv"))
            .unwrap_err();
        assert!(err.contains("no Step 7 subsection"), "{err}");
        // Same for an empty Tools subsection.
        let empty_tools = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\n### Step 7 (Muse)\n\n7. **Hand the filing over — you never file in this run.** Muse step 7.\n\n### Completion file (Muse)\n\nMuse completion.\n";
        let err = render_muse_brief(empty_tools, &factory_plan(), "run-1", Path::new("/srv"))
            .unwrap_err();
        assert!(err.contains("no Tools via SSH subsection"), "{err}");
    }

    #[test]
    fn render_refuses_a_brief_without_a_base_completion_section() {
        // The appendix's own "### Completion file (Muse)" contains
        // "## Completion file" as a substring: without the anchor,
        // the lookup would splice into the appendix instead of
        // failing closed when the base section is absent.
        let no_base_completion = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Muse variant\n\n### Tools via SSH\n\nMuse tools.\n\n### Step 7 (Muse)\n\n7. **Hand the filing over — you never file in this run.** Muse step 7.\n\n### Completion file (Muse)\n\nMuse completion.\n";
        let err = render_muse_brief(
            no_base_completion,
            &factory_plan(),
            "run-1",
            Path::new("/srv"),
        )
        .unwrap_err();
        assert!(err.contains("no Completion file section"), "{err}");
    }

    #[test]
    fn render_refuses_a_brief_without_the_variant_appendix() {
        let no_appendix = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Completion file\n\nWrite `completion.json`.\n";
        let err = render_muse_brief(no_appendix, &factory_plan(), "run-1", Path::new("/srv"))
            .unwrap_err();
        assert!(err.contains("Muse variant appendix"), "{err}");
    }

    #[test]
    fn strip_muse_variant_appendix_drops_the_appendix_only() {
        let with_appendix = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Muse variant (Muse backend only)\n\n### Tools via SSH\n\nWork natively.\n\n## Steps (in order)\n\n1. **Branch.**\n";
        let stripped = strip_muse_variant_appendix(with_appendix);
        assert!(!stripped.contains("Muse variant"));
        assert!(!stripped.contains("Tools via SSH"));
        assert!(stripped.contains("## Tools in the container"));
        assert!(stripped.contains("## Steps (in order)"));
        let plain = "## Tools in the container\n\n- `geectl` — the OBS client.\n";
        assert_eq!(strip_muse_variant_appendix(plain).as_str(), plain);
    }

    #[test]
    fn render_is_idempotent_on_a_rendered_brief() {
        let once = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        let twice = render_muse_brief(&once, &factory_plan(), "run-1", Path::new("/srv/freshcrab"))
            .unwrap();
        assert_eq!(twice.matches("## Tools via SSH").count(), 1);
        assert!(!twice.contains("## Muse variant"));
        assert!(!twice.contains("## Tools in the container"));
    }

    #[test]
    fn render_refuses_an_unknown_brief_shape() {
        let weird = "# Brief\n\nNo tools section, no step 7.\n";
        assert!(render_muse_brief(weird, &factory_plan(), "run-1", Path::new("/srv")).is_err());
    }

    #[test]
    fn execute_writes_a_valid_handover_and_parks() {
        let dir = tempfile::TempDir::new().unwrap();
        let executor = MuseExecutor::new(dir.path().to_path_buf(), Some(muse_agent()));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap();
        let spawn = match execution {
            Execution::Started { spawn } => spawn,
            other => panic!("expected Started, got {other:?}"),
        };
        assert_eq!(spawn.backend, AgentBackend::Muse);
        assert_eq!(spawn.container_id, None);
        let handover_path = spawn.handover_path.clone().unwrap();
        let text = std::fs::read_to_string(&handover_path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["run_id"], spawn.run_id);
        assert_eq!(value["backend"], "muse");
        assert_eq!(value["package"], "foo");
        assert_eq!(value["instance"], "default");
        assert_eq!(value["state"], "requested");
        assert_eq!(value["worktree"], serde_json::Value::Null);
        assert_eq!(value["revoked"], serde_json::Value::Null);
        assert_eq!(value["handoff"], serde_json::Value::Null);
        assert_eq!(value["max_run_secs"], 21600);
        assert_eq!(value["target"], serde_json::json!("factory"));
        assert_eq!(value["kind"], "routine");
        assert_eq!(value["plan"]["package"], "foo");
        assert!(value["brief_text"]
            .as_str()
            .unwrap()
            .contains("## Tools via SSH"));
        assert!(value["created_at"].as_str().unwrap().ends_with('Z'));
        // The file deserializes through the schema, not just JSON.
        let back: HandoverFile = serde_json::from_str(&text).unwrap();
        assert_eq!(back.run_id, spawn.run_id);
        assert_eq!(
            back.completion_path,
            format!("{}/completion.json", back.workdir)
        );
        // The workdir exists for the worker's completion + verdict.
        assert!(Path::new(&back.workdir).is_dir());
    }

    #[test]
    fn handover_read_from_round_trips_the_written_file() {
        // The collect path reads the handover the daemon wrote:
        // the read must return the same run id and state.
        let dir = tempfile::TempDir::new().unwrap();
        let executor = MuseExecutor::new(dir.path().to_path_buf(), Some(muse_agent()));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap();
        let spawn = match execution {
            Execution::Started { spawn } => spawn,
            other => panic!("expected Started, got {other:?}"),
        };
        let handover_path = spawn.handover_path.clone().unwrap();
        let back = HandoverFile::read_from(Path::new(&handover_path)).unwrap();
        assert_eq!(back.run_id, spawn.run_id);
        assert_eq!(back.state, HANDOVER_STATE_REQUESTED);
        assert_eq!(back.package, "foo");
    }

    #[test]
    fn handover_read_from_refuses_a_missing_or_malformed_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let missing = dir.path().join("handover").join("nope.json");
        let err = HandoverFile::read_from(&missing).unwrap_err();
        assert!(
            err.to_string().contains("cannot read handover file"),
            "{err}"
        );
        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, "{\"run_id\": 1}").unwrap();
        let err = HandoverFile::read_from(&bad).unwrap_err();
        assert!(
            err.to_string().contains("cannot parse handover file"),
            "{err}"
        );
    }

    #[test]
    fn handover_path_split_is_shared_by_both_readers() {
        // Both readers derive the parent/name split through
        // handover_parent_and_name, so a path with no parent,
        // no file name, or a non-UTF-8 file name fails the same
        // way on either reader.
        use std::os::unix::ffi::OsStrExt;
        let non_utf8 = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff.json"));
        for path in [
            PathBuf::from("x.json"),
            PathBuf::from("/"),
            PathBuf::from("foo/.."),
            non_utf8.clone(),
        ] {
            let from_err = HandoverFile::read_from(&path).unwrap_err();
            let (_, bounded_err) = read_bounded_handover(&path).unwrap_err();
            assert_eq!(from_err.to_string(), bounded_err.to_string(), "{path:?}");
        }
        // The non-UTF-8 name fails at the to_str() step, before
        // any file read: the error names the missing file name.
        let err = HandoverFile::read_from(&non_utf8).unwrap_err();
        assert!(err.to_string().contains("has no file name"), "{err}");
    }

    #[test]
    fn execute_dry_run_plans_and_writes_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let executor = MuseExecutor::new(dir.path().to_path_buf(), Some(muse_agent()));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(true);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap();
        assert_eq!(execution, Execution::Planned);
        assert!(!dir.path().join("handover").exists());
    }

    #[test]
    fn execute_live_without_backend_refuses() {
        let dir = tempfile::TempDir::new().unwrap();
        let executor = MuseExecutor::new(dir.path().to_path_buf(), None);
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let err = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap_err();
        assert!(err.contains("not configured"), "{err}");
        assert!(!dir.path().join("handover").exists());
    }

    #[test]
    fn execute_live_reports_a_failed_heartbeat() {
        // A report failure fails the execution: the lock may have
        // been reclaimed mid-run, and no handover file must
        // outlive an entry the daemon no longer believes is held.
        let dir = tempfile::TempDir::new().unwrap();
        let executor = MuseExecutor::new(dir.path().to_path_buf(), Some(muse_agent()));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let err = executor
            .execute(
                &plan,
                &gateway,
                &dry,
                &mut |_, _| Err("lock gone".to_string()),
                None,
                None,
            )
            .unwrap_err();
        assert!(err.contains("lock gone"), "{err}");
        assert!(!dir.path().join("handover").exists());
    }

    fn write_handover_file(dir: &std::path::Path, name: &str, state: &str) -> std::path::PathBuf {
        let mut file = spawn_fixture();
        file.state = state.to_string();
        let workdir = dir.join("work").join("run-1");
        std::fs::create_dir_all(&workdir).unwrap();
        file.workdir = workdir.to_string_lossy().into_owned();
        file.completion_path = workdir
            .join("completion.json")
            .to_string_lossy()
            .into_owned();
        file.verdict_path = workdir.join("verdict.json").to_string_lossy().into_owned();
        file.log_path = workdir.join("agent-log.txt").to_string_lossy().into_owned();
        let path = dir.join(name);
        std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        path
    }

    fn read_handover_file(path: &std::path::Path) -> HandoverFile {
        let text = std::fs::read_to_string(path).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn revoke_writes_revoked_into_claimed_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let claimed = dir.path().join("run-1.claimed.json");
        // The watcher claims by rename, not copy: after the
        // claim the recorded path is gone (nit 2).
        std::fs::rename(&recorded, &claimed).unwrap();
        let outcome = revoke_handover_file(&recorded, "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Revoked);
        let revoked = read_handover_file(&claimed);
        assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
        assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
        assert!(!recorded.exists());
    }

    #[test]
    fn revoke_removes_unclaimed_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let outcome = revoke_handover_file(&recorded, "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
    }

    #[test]
    fn revoke_on_gone_file_is_gone() {
        let dir = tempfile::TempDir::new().unwrap();
        let outcome =
            revoke_handover_file(&dir.path().join("run-1.json"), "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Gone);
    }

    #[test]
    fn revoke_errors_on_malformed_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("run-1.json");
        std::fs::write(&path, "{not json").unwrap();
        let err = revoke_handover_file(&path, "reclaimed stale lock").unwrap_err();
        assert!(err.contains("cannot parse handover file"), "{err}");
        assert!(path.exists());
    }

    #[test]
    #[cfg(unix)]
    fn revoke_errors_when_claimed_is_unreadable() {
        // Resolution is by read attempts: only `NotFound`
        // falls back to the recorded path. A claimed path
        // that exists but cannot be read errors instead of
        // silently revoking the superseded recorded file.
        // The claimed path is a symlink loop: a probe-based
        // resolution stats it, fails, and falls through to
        // the recorded file (removing it), while read attempts
        // surface the loop as an error — so this test fails on
        // the pre-fix code and passes on the fix. A directory
        // at the claimed path would not discriminate: the old
        // code errored on it too.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        std::os::unix::fs::symlink("run-1.claimed.json", dir.path().join("run-1.claimed.json"))
            .unwrap();
        let err = revoke_handover_file(&recorded, "reclaimed stale lock").unwrap_err();
        assert!(err.contains("is not a regular file"), "{err}");
        let untouched = read_handover_file(&recorded);
        assert_eq!(untouched.state, HANDOVER_STATE_REQUESTED);
        assert_eq!(untouched.revoked, None);
    }

    #[test]
    fn revoke_revokes_non_requested_file_at_recorded_path() {
        // A recorded-path file past `requested` was claimed and
        // written back, or the watcher left it: a worker may
        // exist, so it is revoked, never removed.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let outcome = revoke_handover_file(&recorded, "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Revoked);
        let revoked = read_handover_file(&recorded);
        assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
        assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn mark_collected_marks_from_completed_only() {
        // The collect mark is the daemon's own terminal write:
        // it transitions out of `completed` only. A watcher
        // failed/revoked transition landing between collect's
        // read and this write must not be clobbered to
        // collected — the terminal state stands for the watcher.
        let dir = tempfile::TempDir::new().unwrap();
        let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert_eq!(
            mark_handover_collected(&completed).unwrap(),
            MarkCollectedOutcome::Marked
        );
        assert_eq!(
            read_handover_file(&completed).state,
            HANDOVER_STATE_COLLECTED
        );
        for state in [
            HANDOVER_STATE_FAILED,
            HANDOVER_STATE_REVOKED,
            HANDOVER_STATE_REQUESTED,
        ] {
            let path = write_handover_file(dir.path(), "run-2.json", state);
            assert_eq!(
                mark_handover_collected(&path).unwrap(),
                MarkCollectedOutcome::NotCompleted
            );
            assert_eq!(read_handover_file(&path).state, state);
        }
    }

    #[test]
    fn mark_collected_refuses_an_over_cap_file() {
        // The mark reads through the bounded reader: a handover
        // file over the cap errors instead of reading unbounded.
        use crate::live_executor::MAX_COMPLETION_FILE_BYTES;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("run-1.json");
        std::fs::write(&path, " ".repeat((MAX_COMPLETION_FILE_BYTES + 1) as usize)).unwrap();
        let err = mark_handover_collected(&path).unwrap_err();
        assert!(err.contains("over the"), "{err}");
    }

    #[test]
    fn mark_collected_on_gone_file_is_gone() {
        // The mark reads by attempt, not by probe: a file that
        // vanished between the probe and the read maps its inner
        // NotFound to Gone instead of erroring, like `read_live`
        // does — the collect already routed, so a vanished file
        // must not fail the bookkeeping.
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("run-1.json");
        assert_eq!(
            mark_handover_collected(&path).unwrap(),
            MarkCollectedOutcome::Gone
        );
    }

    #[test]
    fn revoke_leaves_completed_file_parked() {
        // A run that finished between reclaim's filter and the
        // revoke write stays parked for collect: revoking it
        // would drop the run collect is about to finish.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        let outcome = revoke_handover_file(&recorded, "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Completed);
        let parked = read_handover_file(&recorded);
        assert_eq!(parked.revoked, None);
        assert_eq!(parked.state, HANDOVER_STATE_COMPLETED);
    }

    #[test]
    fn revoke_leaves_completed_claimed_file_parked() {
        // The same guard on the claimed variant: the watcher
        // claimed the run, it finished, reclaim's filter raced it.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let claimed = dir.path().join("run-1.claimed.json");
        std::fs::rename(&recorded, &claimed).unwrap();
        let mut file = read_handover_file(&claimed);
        file.state = HANDOVER_STATE_COMPLETED.to_string();
        std::fs::write(&claimed, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        let outcome = revoke_handover_file(&recorded, "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Completed);
        let parked = read_handover_file(&claimed);
        assert_eq!(parked.revoked, None);
        assert_eq!(parked.state, HANDOVER_STATE_COMPLETED);
    }

    #[test]
    fn revoke_leaves_run_with_completion_file_parked() {
        // The completion file alone proves the run finished:
        // the watcher marks `completed` only once the verdict
        // sidecar lands too, so a run awaiting its delegate
        // still shows a completion file with a pre-completed state.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let outcome = revoke_handover_file(&recorded, "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Completed);
        let parked = read_handover_file(&recorded);
        assert_eq!(parked.revoked, None);
        assert_eq!(parked.state, HANDOVER_STATE_REQUESTED);
    }

    #[test]
    fn recheck_parks_a_completed_file() {
        // The re-check reads the file as it stands at write
        // time: a run that finished after the first read parks
        // instead of being revoked.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert!(matches!(
            recheck_revoke_target(&recorded).unwrap(),
            RecheckedRevoke::Park
        ));
    }

    #[test]
    fn recheck_parks_a_run_with_a_completion_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        assert!(matches!(
            recheck_revoke_target(&recorded).unwrap(),
            RecheckedRevoke::Park
        ));
    }

    #[test]
    fn recheck_reports_a_vanished_file_as_gone() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("run-1.json");
        assert!(matches!(
            recheck_revoke_target(&path).unwrap(),
            RecheckedRevoke::Gone
        ));
    }

    #[test]
    fn recheck_returns_the_fresh_file_for_a_live_run() {
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        match recheck_revoke_target(&recorded).unwrap() {
            RecheckedRevoke::Proceed(fresh) => {
                assert_eq!(fresh.live, recorded);
                assert_eq!(fresh.file.state, HANDOVER_STATE_REQUESTED);
            }
            RecheckedRevoke::Park => panic!("expected Proceed, got Park"),
            RecheckedRevoke::Gone => panic!("expected Proceed, got Gone"),
        }
    }

    #[test]
    fn revoke_refuses_an_over_cap_file() {
        // The revoke read goes through the bounded reader: a
        // handover file over the cap errors instead of reading
        // unbounded.
        use crate::live_executor::MAX_COMPLETION_FILE_BYTES;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("run-1.json");
        std::fs::write(&path, " ".repeat((MAX_COMPLETION_FILE_BYTES + 1) as usize)).unwrap();
        let err = revoke_handover_file(&path, "reclaimed stale lock").unwrap_err();
        assert!(err.contains("over the"), "{err}");
        assert!(path.exists());
    }

    #[test]
    fn completion_file_present_ignores_a_directory() {
        // A directory at the completion path is not a
        // completion file: the run has not finished, so revoke
        // proceeds instead of parking it.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        std::fs::create_dir(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
        )
        .unwrap();
        assert!(!handover_completion_present(&recorded));
        let outcome = revoke_handover_file(&recorded, "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
    }

    #[test]
    #[cfg(unix)]
    fn completion_file_present_ignores_a_symlink() {
        // A symlink at the completion path proves nothing: the
        // metadata is not followed, so a link to a real file
        // still reads as absent and revoke proceeds.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let target = dir
            .path()
            .join("work")
            .join("run-1")
            .join("real-completion.json");
        std::fs::write(&target, "{}").unwrap();
        std::os::unix::fs::symlink(
            &target,
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
        )
        .unwrap();
        assert!(!handover_completion_present(&recorded));
        let outcome = revoke_handover_file(&recorded, "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
    }

    #[test]
    fn mark_collected_errors_on_a_claimed_directory() {
        // A directory at the claimed path is corruption, not an
        // absent run: the mark surfaces it instead of routing
        // around it to the recorded path.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        std::fs::create_dir(dir.path().join("run-1.claimed.json")).unwrap();
        let err = mark_handover_collected(&recorded).unwrap_err();
        assert!(err.contains("is not a regular file"), "{err}");
        assert_eq!(
            read_handover_file(&recorded).state,
            HANDOVER_STATE_COMPLETED
        );
    }

    #[test]
    fn completion_present_reads_completion_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        assert!(!handover_completion_present(&recorded));
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        assert!(handover_completion_present(&recorded));
    }

    #[test]
    fn completion_present_reads_completed_state() {
        // The watcher marks `completed` only when the completion
        // is present, so the state alone proves the run finished
        // even if the completion file moved.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert!(handover_completion_present(&recorded));
    }

    #[test]
    fn completion_present_resolves_claimed_file() {
        // The watcher claims by rename: after any claim the
        // recorded path is gone, so the check must resolve the
        // claimed variant (Low 1).
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let claimed = dir.path().join("run-1.claimed.json");
        std::fs::rename(&recorded, &claimed).unwrap();
        assert!(!handover_completion_present(&recorded));
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        assert!(handover_completion_present(&recorded));
    }

    #[test]
    fn completion_present_is_false_for_gone_or_malformed() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(!handover_completion_present(&dir.path().join("run-1.json")));
        let path = dir.path().join("run-1.json");
        std::fs::write(&path, "{not json").unwrap();
        assert!(!handover_completion_present(&path));
    }

    #[test]
    fn completion_present_is_false_for_empty_completion_path() {
        // An empty path resolves against the handover dir to
        // the dir itself, which always exists: without the
        // guard the run reads as finished with no completion
        // file at all.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let mut file = read_handover_file(&recorded);
        file.completion_path = String::new();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert!(!handover_completion_present(&recorded));
        // A completion file at the usual location changes
        // nothing: the empty path names no file.
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        assert!(!handover_completion_present(&recorded));
    }

    #[test]
    fn completion_present_reads_completed_state_with_empty_path() {
        // The state alone proves the run finished even when
        // the path is empty: the watcher marks `completed`
        // only after the completion landed.
        let dir = tempfile::TempDir::new().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        let mut file = read_handover_file(&recorded);
        file.completion_path = String::new();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert!(handover_completion_present(&recorded));
    }
}
