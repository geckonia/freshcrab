//! The Muse backend handover.
//!
//! The daemon writes one JSON handover file per dispatched item
//! and parks the entry; a Muse-side watcher claims the file and
//! spawns the worker subagent. The handover file is the contract
//! across that boundary: its field names are the schema, and
//! the watcher reads it read-only except for the claim rename
//! and state
//! transitions. A handover file is written atomically, so the
//! watcher never reads a half-written one.
//!
//! The revoke protocol (see `revoke_handover_file`): the daemon
//! publishes `revoked` once and never rewrites it; after
//! publishing it defers to whatever terminal state the watcher
//! wrote since, and the watcher marks a `revoked` run with a
//! completion file `completed` instead of dropping it.

use crate::atomic::{
    atomic_write_if_unchanged_private, atomic_write_private, atomic_write_private_exclusive,
    hash_bytes, is_symlink_loop,
};
use crate::config::{AgentBackend, AgentSettings};
use crate::digest::is_stamp_key;
use crate::dry_run::DryRun;
use crate::ident::identity_reference;
pub use crate::live_executor::WorkdirReadError;
use crate::live_executor::{MAX_COMPLETION_FILE_BYTES, read_workdir_file};
use crate::obs_gateway::ObsGateway;
use crate::queue::{
    HandoffDecision, HandoffProgress, HandoffRecord, Queue, SpawnRecord, UpdateKind, now_unix,
};
use crate::target::Target;
use crate::worker::{
    Execution, SkillVerdictSource, UpdateExecutor, UpdatePlan, judged_sle_incident,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The handover state the daemon writes: awaiting pickup by the
/// watcher. The watcher writes `completed` and `failed`; the
/// daemon writes `collected` on collect and `revoked` on reclaim.
/// `claimed` is not a state: the watcher claims
/// by renaming the file to `<run_id>.claimed.json`.
pub const HANDOVER_STATE_REQUESTED: &str = "requested";

/// The handover state the watcher writes when the completion and
/// the verdict sidecar are both present: the run finished, so
/// reclaim must leave it parked for collect.
/// Collect reads it as the attestation that both files are
/// present — a sidecar present while the run is still in progress
/// is not trusted for filing.
pub const HANDOVER_STATE_COMPLETED: &str = "completed";

/// The handover state the daemon writes on collect: the run
/// was collected and its file archived under `done/`, so
/// reclaim and the watcher leave it parked.
pub const HANDOVER_STATE_COLLECTED: &str = "collected";

/// The handover state the daemon writes on reclaim: the run
/// is revoked, so the watcher closes the worker on sight instead
/// of spawning or collecting it. The watcher-side half of the
/// revoke protocol: a run whose completion file is present when
/// the watcher sees `revoked` finished before the revoke landed,
/// so the watcher marks the pair `completed` instead of dropping
/// it — the work is done, and closing the worker is a no-op on
/// a finished worker.
pub const HANDOVER_STATE_REVOKED: &str = "revoked";

/// The handover state the watcher writes on a terminal stop
/// without a completion file: collect takes the crash path.
pub const HANDOVER_STATE_FAILED: &str = "failed";

/// The brief the daemon renders into the handover file.
/// `include_str!` bakes the repo's brief in: the daemon needs
/// no repo checkout at runtime to hand an item over.
const WORKER_BRIEF_MD: &str = include_str!("../worker/brief.md");

/// The heartbeat identity the worker reports with: the package
/// and instance the handover belongs to, so
/// the heartbeat lands on the right entry. The instance is the
/// entry identity — the raw entry label, never the resolved
/// alias: the heartbeat CLI matches --instance exactly against
/// the entry's label, so an alias here would report against an
/// entry that does not exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverHeartbeat {
    pub package: String,
    pub instance: String,
}

/// One handover item: the exact JSON the daemon writes to
/// `<data-dir>/handover/<run_id>.json` and the watcher reads.
/// Field names are the schema; a missing or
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
    /// The grader string the verdict sidecar must carry
    /// (`{identity}:{run_id}`): `muse-ocr-delegate:{run_id}`
    /// for the Muse backend, `{grader_prefix}:{run_id}` for
    /// the external backend, where the prefix is the
    /// operator-configured review-agent identity. The watcher
    /// hands this string to the review agent, and collect
    /// refuses a sidecar whose grader differs. Defaulted for
    /// handover files written before this field existed: a
    /// Muse file with an empty value falls back to the pinned
    /// delegate string at collect, an external file with an
    /// empty value fails closed (it could only come from a
    /// writer that never set it).
    #[serde(default)]
    pub expected_grader: String,
    /// The daemon's config path, absolute: the watcher runs
    /// in another container, so it can run the heartbeat CLI
    /// against the same config
    /// (`freshcrab --config <config_path> --queue <queue_path>
    /// --live heartbeat ...`) only when the path does not
    /// depend on the daemon's cwd. The executor absolutizes it
    /// at write time. Defaulted for handover files written
    /// before this field existed.
    #[serde(default)]
    pub config_path: String,
    /// The daemon's queue path, absolute, as above.
    /// Defaulted for handover files written before this field
    /// existed.
    #[serde(default)]
    pub queue_path: String,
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

/// Read and parse a handover-shaped JSON file at `path`:
/// bounded, symlink-safe read plus parse, labelled `label`
/// (`handover file` / `review handover file`) in both the
/// reader and the parse error. The one `read_from` body both
/// handover types share.
fn read_handover_from<T: serde::de::DeserializeOwned>(
    path: &Path,
    label: &str,
) -> Result<T, WorkdirReadError> {
    let (parent, name) = handover_parent_and_name(path).map_err(WorkdirReadError::Other)?;
    let text = read_workdir_file(parent, name, label)?;
    serde_json::from_str(&text).map_err(|e| {
        WorkdirReadError::Other(format!("cannot parse {label} {}: {e}", path.display()))
    })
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
        read_handover_from(path, "handover file")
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

/// The review handover's `kind` discriminator: a review
/// handover and an update handover share `<data-dir>/handover`,
/// so the watcher tells them apart by this field, never by file
/// name.
pub const REVIEW_HANDOVER_KIND: &str = "review";

/// One review handover: the exact JSON the daemon writes to
/// `<data-dir>/handover/review-<instance>-<handle>-<stamp-key>.json`
/// and the watcher reads. Field names are the schema (see
/// `docs/handover-watcher.md`); a missing or mistyped field fails
/// the reader fail-closed, so the shape is pinned by the schema
/// test below, not by convention. The review agent reviews the
/// submission the handle names at the content the stamp key pins,
/// and stages its verdict through `record-verdict` with the
/// expected grader — it never accepts, declines, or comments. The
/// file carries no workdir, completion, or verdict path: the
/// review agent writes no completion file and no sidecar — the
/// staged grade is the result, and the daemon reviewer stage
/// records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewHandoverFile {
    /// `review`: the discriminator against update handovers.
    pub kind: String,
    /// The pull-request handle: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`.
    pub handle: String,
    /// The instance the handle lives on: the geectl config alias.
    pub instance: String,
    /// The target package the submission updates, for the
    /// watcher's per-package session. Empty when the target
    /// could not be read.
    pub package: String,
    /// The sha256 key the verdict binds to (see `obs_stamp_key`):
    /// the current stamp key at dispatch time.
    pub stamp_key: String,
    /// The grader string the staged verdict must carry
    /// (`skill-incoming-review`): the watcher hands this string
    /// to the review agent, which writes it verbatim.
    pub expected_grader: String,
    /// The daemon's config path, absolute: the review agent runs
    /// `record-verdict` against the same config.
    pub config_path: String,
    /// The daemon's queue path, absolute, as above.
    pub queue_path: String,
    /// `requested` when the daemon writes it; the watcher writes
    /// the rest (`claimed` by rename, `completed`, `failed`).
    pub state: String,
    /// When the daemon wrote the file (RFC 3339 UTC).
    pub created_at: String,
}

/// True when `file` is a handover for this review: the kind,
/// instance, handle, and expected grader all name this review.
/// The handle reads the forge's identity rule
/// (`identity_reference`): a case-variant folding-forge
/// handle is the same pull request, an OBS handle is exact.
/// The dispatch checks this before trusting a handover file's
/// state or replacing it — a file at a computed path is not
/// proof it belongs to the review the path names: a foreign
/// file (another kind, instance, handle, or grader) defers
/// instead of being read as this review's terminal state or
/// replaced with a fresh request. The superseded-file reap uses
/// the same check before removing a file.
pub fn review_handover_belongs_to_review(
    file: &ReviewHandoverFile,
    instance: &str,
    reference: &str,
) -> bool {
    review_handover_belongs_to_identity(file, instance, &identity_reference(reference))
}

/// `review_handover_belongs_to_review` against a reference
/// identity folded once (`identity_reference(reference)`), so
/// a cleanup scan over candidate files never re-folds the
/// invariant reference per file.
fn review_handover_belongs_to_identity(
    file: &ReviewHandoverFile,
    instance: &str,
    identity: &str,
) -> bool {
    file.kind == REVIEW_HANDOVER_KIND
        && file.instance == instance
        && identity_reference(&file.handle) == identity
        && file.expected_grader == SkillVerdictSource::IncomingReview.grader()
}

/// Sanitize one review-handover file-name segment into an
/// injective encoding: alphanumerics, `.`, and `_` stay; `-`
/// becomes `--`; any other byte becomes `-` followed by its two
/// lowercase hex digits. Distinct inputs always name distinct
/// segments — two instance aliases such as `a/b` and `a-b` no
/// longer collide — so the file name still dedupes by existence
/// without ever merging two records into one file. The encoding
/// is byte-wise, so non-ASCII input encodes losslessly too.
fn sanitize_review_handover_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || b == b'.' || b == b'_' {
            out.push(b as char);
        } else if b == b'-' {
            out.push_str("--");
        } else {
            out.push_str(&format!("-{b:02x}"));
        }
    }
    out
}

/// Decode one sanitized segment back to its input: the
/// inverse of `sanitize_review_handover_segment` (`--` is a
/// dash, `-xx` is the byte `xx`, anything else is itself).
/// `None` when the segment is not a sanitized encoding.
fn decode_review_handover_segment(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' {
            match bytes.get(i + 1) {
                Some(b'-') => {
                    out.push(b'-');
                    i += 2;
                }
                Some(_) => {
                    let hex = segment.get(i + 1..i + 3)?;
                    out.push(u8::from_str_radix(hex, 16).ok()?);
                    i += 3;
                }
                None => return None,
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The candidate name prefix for `instance`, built once per
/// cleanup scan, not per directory entry.
fn review_handover_candidate_prefix(instance: &str) -> String {
    format!("review-{}-", sanitize_review_handover_segment(instance))
}

/// The stamp key `name` carries when it is a review handover
/// candidate for (`instance`, `identity`): the instance
/// segment is exact (an alias is exact), the reference
/// segment decodes and compares under the forge identity
/// rule — a file written under an older casing of a
/// folding-forge handle is still this review's file, where
/// stripping an exact sanitized prefix skipped it. A claimed
/// file (`<name>.claimed.json`) is never a candidate. The
/// content check (`review_handover_belongs_to_identity`)
/// remains the authority before anything is removed; this
/// only selects which files to read.
fn review_handover_candidate_key<'a>(
    name: &'a str,
    prefix: &str,
    identity: &str,
) -> Option<&'a str> {
    let rest = name.strip_prefix(prefix)?.strip_suffix(".json")?;
    if rest.ends_with(".claimed") {
        return None;
    }
    let (segment, key) = rest.rsplit_once('-')?;
    if !is_stamp_key(key) {
        return None;
    }
    let reference = decode_review_handover_segment(segment)?;
    (identity_reference(&reference) == identity).then_some(key)
}

/// The review handover file name for (`instance`, `reference`,
/// `stamp_key`): deterministic, so the dispatch dedupes by
/// existence — a file already there names an outstanding handover
/// for the same (record, stamp key). The full stamp key rides the
/// name: a moved head names a new file. The instance and
/// reference segments use the injective encoding in
/// `sanitize_review_handover_segment`, so distinct aliases and
/// handles encode distinctly; the `-` separators cannot merge
/// with an encoded dash for the inputs this function receives
/// (`obs:`/`gitea:` handles and instance aliases never start
/// with `-`).
/// Refuses a malformed key instead of naming a file for content
/// the key cannot pin.
pub fn review_handover_file_name(
    instance: &str,
    reference: &str,
    stamp_key: &str,
) -> Result<String, String> {
    if !is_stamp_key(stamp_key) {
        return Err(format!(
            "invalid stamp key for review handover {reference} ({instance}): expected 64 lowercase hex characters"
        ));
    }
    Ok(format!(
        "review-{}-{}-{}.json",
        sanitize_review_handover_segment(instance),
        // The reference segment names the forge identity, not
        // the spelling the record happened to carry: a
        // case-variant folding-forge handle is the same pull
        // request and names the same file, so dispatch dedupes
        // by existence across casings. An exact forge keeps
        // its case past the canonical prefix.
        sanitize_review_handover_segment(&identity_reference(reference)),
        stamp_key
    ))
}

/// The review handover path under `dir`.
pub fn review_handover_path(
    dir: &Path,
    instance: &str,
    reference: &str,
    stamp_key: &str,
) -> Result<PathBuf, String> {
    Ok(dir.join(review_handover_file_name(instance, reference, stamp_key)?))
}

/// Write a review handover file under `dir` for (`instance`,
/// `reference`) at `stamp_key`, carrying `package` and the
/// daemon's config and queue paths: the `requested` file the
/// watcher claims. The write is atomic, so the watcher never
/// reads a half-written file. The expected grader is the
/// incoming-review agent identity, fixed here — the handover file
/// is the one place that names it, like the update handover's
/// `expected_grader`. The config and queue paths are absolutized
/// at write time: the watcher runs in another working directory,
/// whose cwd is not the daemon's, so a relative path (the CLI
/// defaults are `config.yaml` / `queue.json`) would be
/// unresolvable there — the same rule the update handover's
/// executor applies. Returns the path written.
pub fn write_review_handover(
    dir: &Path,
    instance: &str,
    reference: &str,
    package: &str,
    stamp_key: &str,
    config_path: &str,
    queue_path: &str,
) -> Result<PathBuf, String> {
    let name = review_handover_file_name(instance, reference, stamp_key)?;
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create handover dir {}: {e}", dir.display()))?;
    // The handover file carries the daemon's config and queue
    // paths for a watcher in another working directory, whose
    // cwd is not the daemon's: a relative path (the CLI defaults
    // are `config.yaml` / `queue.json`) would be unresolvable
    // there, so both are absolutized here, at write time — the
    // same rule the update handover's executor applies. A
    // `current_dir()` failure refuses the handover instead of
    // handing over a file the watcher cannot use.
    // Empty paths are refused before resolving: an empty string
    // must never become the working directory, and the absolute
    // check below would not catch it — the resolved empty path
    // is the cwd itself, which is absolute.
    if config_path.is_empty() {
        return Err(format!(
            "cannot resolve absolute config path for review handover of {reference} ({instance}): the config path is empty"
        ));
    }
    if queue_path.is_empty() {
        return Err(format!(
            "cannot resolve absolute queue path for review handover of {reference} ({instance}): the queue path is empty"
        ));
    }
    let config_path = crate::absolute_path(config_path);
    if !config_path.is_absolute() {
        return Err(format!(
            "cannot resolve absolute config path for review handover of {reference} ({instance}): the current directory is gone"
        ));
    }
    let queue_path = crate::absolute_path(queue_path);
    if !queue_path.is_absolute() {
        return Err(format!(
            "cannot resolve absolute queue path for review handover of {reference} ({instance}): the current directory is gone"
        ));
    }
    let config_path = config_path.to_string_lossy().into_owned();
    let queue_path = queue_path.to_string_lossy().into_owned();
    let file = ReviewHandoverFile {
        kind: REVIEW_HANDOVER_KIND.to_string(),
        handle: reference.to_string(),
        instance: instance.to_string(),
        package: package.to_string(),
        stamp_key: stamp_key.to_string(),
        expected_grader: SkillVerdictSource::IncomingReview.grader().to_string(),
        config_path,
        queue_path,
        state: HANDOVER_STATE_REQUESTED.to_string(),
        created_at: rfc3339_from_unix(now_unix()),
    };
    let text = serde_json::to_string_pretty(&file).map_err(|e| {
        format!("cannot serialize review handover for {reference} ({instance}): {e}")
    })?;
    let path = dir.join(name);
    atomic_write_private(&path, &text)?;
    Ok(path)
}

/// Reap superseded review handover files for (`instance`,
/// `reference`): when the head moves, dispatch writes a new file
/// for the new key and the old-key file stays outstanding — the
/// watcher would waste a review on superseded content (its grade
/// is refused as stale at record time), and one orphaned file
/// accumulates per moved head. Remove the unclaimed files for
/// other keys in a terminal-or-outstanding state (`requested`,
/// `completed`, `failed`) when dispatching for the new key. A
/// claimed file is mid-review and stays: removing it would not
/// stop the review (the watcher already holds the content), and
/// its completion write would recreate it. A file in any other
/// state, an unparsable file, or a name that is not a review
/// handover for this record is left alone. Returns how many
/// files were removed; a removal failure is logged and the
/// dispatch continues.
pub fn reap_superseded_review_handovers(
    dir: &Path,
    instance: &str,
    reference: &str,
    stamp_key: &str,
) -> usize {
    let identity = identity_reference(reference);
    let prefix = review_handover_candidate_prefix(instance);
    // The current key's own file, under its canonical name:
    // a same-key file under any other name is a superseded
    // spelling of it (written before the name read the forge
    // identity) and reaps like an old-key file, or it stays
    // claimable beside the fresh dispatch.
    let current_name = review_handover_file_name(instance, reference, stamp_key).ok();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return 0,
    };
    let mut reaped = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(key) = review_handover_candidate_key(&name, &prefix, &identity) else {
            continue;
        };
        if key == stamp_key && current_name.as_deref() == Some(name.as_str()) {
            continue;
        }
        let path = entry.path();
        let file = match ReviewHandoverFile::read_from(&path) {
            Ok(file) => file,
            Err(e) => {
                eprintln!(
                    "review queue: superseded review handover {} unreadable, leaving it: {e}",
                    path.display()
                );
                continue;
            }
        };
        // A file whose content does not belong to this review
        // is not a superseded handover for it, whatever its
        // name says: leave it, like an unparsable one.
        if !review_handover_belongs_to_identity(&file, instance, &identity) {
            eprintln!(
                "review queue: superseded review handover {} does not belong to this review, leaving it",
                path.display()
            );
            continue;
        }
        let state = file.state;
        if state != HANDOVER_STATE_REQUESTED
            && state != HANDOVER_STATE_COMPLETED
            && state != HANDOVER_STATE_FAILED
        {
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {
                eprintln!(
                    "review queue: removed superseded review handover {} (stamp key {})",
                    path.display(),
                    key
                );
                reaped += 1;
            }
            Err(e) => {
                eprintln!(
                    "review queue: cannot remove superseded review handover {}: {e}",
                    path.display()
                );
            }
        }
    }
    reaped
}

/// Retire the unclaimed review handover requests for
/// (`instance`, `reference`) when the review can no longer
/// land: the submission closed, the record went terminal, a
/// verdict was recorded for the current key, or the record
/// parked after classification (escalated). A `requested`
/// file published while the review was live is still
/// claimable after that — the watcher would waste a review
/// on work whose grade is refused as stale, or recorded onto
/// a record parked for a human decision — and the dispatch
/// never revisits a closed, terminal, verdict-recorded, or
/// parked record to reap it (the only reap runs during new
/// dispatch and targets superseded keys). Remove only
/// `requested` files:
/// a claimed file is mid-review and stays (removing it
/// would not stop the review, and its completion write
/// would recreate it), and `completed`/`failed` files are
/// not claimable — the dispatch's replace path handles them
/// if the submission reopens and dispatches again. A file
/// in any other state, an unparsable file, or a name that is
/// not a review handover for this record is left alone. In
/// dry-run nothing is removed: the would-retire count is
/// returned. Returns how many files were removed (or would
/// be, in dry-run); a removal failure is logged and the
/// retire continues.
pub fn retire_unclaimed_review_handovers(
    dir: &Path,
    instance: &str,
    reference: &str,
    dry_run: bool,
) -> usize {
    let identity = identity_reference(reference);
    let prefix = review_handover_candidate_prefix(instance);
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return 0,
    };
    let mut retired = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(key) = review_handover_candidate_key(&name, &prefix, &identity) else {
            continue;
        };
        let path = entry.path();
        let file = match ReviewHandoverFile::read_from(&path) {
            Ok(file) => file,
            Err(e) => {
                eprintln!(
                    "review queue: unclaimed review handover {} unreadable, leaving it: {e}",
                    path.display()
                );
                continue;
            }
        };
        // A file whose content does not belong to this review
        // is not a closed handover for it, whatever its name
        // says: leave it, like an unparsable one.
        if !review_handover_belongs_to_identity(&file, instance, &identity) {
            eprintln!(
                "review queue: unclaimed review handover {} does not belong to this review, leaving it",
                path.display()
            );
            continue;
        }
        // Only an unclaimed request is retired: a `completed`
        // or `failed` file is not claimable, and a file in any
        // other state is left for its own path.
        if file.state != HANDOVER_STATE_REQUESTED {
            continue;
        }
        if dry_run {
            eprintln!(
                "review queue: would retire unclaimed review handover {} (stamp key {})",
                path.display(),
                key
            );
            retired += 1;
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {
                eprintln!(
                    "review queue: retired unclaimed review handover {} (stamp key {})",
                    path.display(),
                    key
                );
                retired += 1;
            }
            Err(e) => {
                eprintln!(
                    "review queue: cannot retire unclaimed review handover {}: {e}",
                    path.display()
                );
            }
        }
    }
    retired
}

impl ReviewHandoverFile {
    /// Read and parse the review handover file at `path`: the
    /// same bounded, symlink-safe read the update handover uses
    /// — the file is watcher-written, so a missing, unparsable,
    /// over-cap, or non-regular file fails here.
    pub fn read_from(path: &Path) -> Result<Self, WorkdirReadError> {
        read_handover_from(path, "review handover file")
    }

    /// Read the live review handover at its path: the watcher
    /// claims by renaming `<name>.json` to
    /// `<name>.claimed.json`, so the daemon's recorded path is
    /// gone after claim and reading it directly strands every
    /// claimed handover. Read the claimed variant first, falling
    /// back to the recorded path when it is absent — a read
    /// attempt, not an `exists()` probe, so a permission-denied
    /// read is an error, not a silent fall-through to a gone
    /// path. Only absence of both variants is `NotFound`; any
    /// other read or parse failure is `Other`. Both missing is
    /// reported only after a second attempt at the claimed path:
    /// a claim landing between the first two attempts is caught
    /// by that re-attempt, and without it both reads miss with
    /// `NotFound` and dispatch publishes another request for a
    /// handover the watcher already claimed. The claim is a
    /// single one-way rename, so the re-attempt narrows the
    /// window to a rename landing after the final claimed-path
    /// read — it does not close it: a rename landing there
    /// still misses both names, and dispatch publishes another
    /// request for the same key, so two reviews of the same
    /// content race and the later grade replaces the earlier
    /// staged one. Returns the path actually read alongside the
    /// file, so the caller can remove a failed claimed file
    /// before re-dispatching.
    pub fn read_live(path: &Path) -> Result<(PathBuf, Self), HandoverReadError> {
        Self::read_live_with_hook(path, &mut || {})
    }

    /// The `read_live` implementation, with a test seam:
    /// `on_first_miss` runs after the claimed path misses and
    /// before the recorded path is read, so a test can land the
    /// claim between the reads and prove the re-attempt finds it
    /// (the `Queue::open_with_retry_hook` seam in queue.rs is
    /// the same shape). Production passes a no-op.
    fn read_live_with_hook(
        path: &Path,
        on_first_miss: &mut dyn FnMut(),
    ) -> Result<(PathBuf, Self), HandoverReadError> {
        let claimed = claimed_handover_path(path);
        match Self::read_from(&claimed) {
            Ok(file) => Ok((claimed, file)),
            Err(WorkdirReadError::NotFound(_)) => {
                on_first_miss();
                match Self::read_from(path) {
                    Ok(file) => Ok((path.to_path_buf(), file)),
                    Err(WorkdirReadError::NotFound(_)) => {
                        // The claim may have landed between the
                        // two reads: try the claimed path once
                        // more before reporting the handover gone.
                        match Self::read_from(&claimed) {
                            Ok(file) => Ok((claimed, file)),
                            Err(WorkdirReadError::NotFound(_)) => Err(HandoverReadError::NotFound),
                            Err(e) => Err(HandoverReadError::Other(e.to_string())),
                        }
                    }
                    Err(e) => Err(HandoverReadError::Other(e.to_string())),
                }
            }
            Err(e) => Err(HandoverReadError::Other(e.to_string())),
        }
    }
}

/// Format epoch seconds as RFC 3339 UTC (`2026-12-12T09:58:29Z`)
/// via the `time` crate. Out-of-range input saturates to the
/// nearest representable instant instead of wrapping.
pub fn rfc3339_from_unix(secs: u64) -> String {
    // Clamp into the RFC 3339 year range 0000..=9999.
    const MIN_SECS: i64 = -62_167_219_200; // 0000-01-01T00:00:00Z
    const MAX_SECS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    let secs = i64::try_from(secs)
        .unwrap_or(i64::MAX)
        .clamp(MIN_SECS, MAX_SECS);
    let dt = time::OffsetDateTime::from_unix_timestamp(secs)
        .expect("clamped timestamp is representable");
    dt.format(&time::format_description::well_known::Rfc3339)
        .expect("RFC 3339 formatting of a UTC timestamp cannot fail")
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

/// Whether `run_id` is safe as one path component and as a
/// container-name component: the one validation every derived
/// orphan identity (container name, handover file, workdir)
/// applies, including ids read back from the queue file. A
/// separator, a dot segment, or a shell/podman metacharacter
/// would let a stored id name another run's file or container,
/// so anything outside `[A-Za-z0-9][A-Za-z0-9._-]*` (bounded
/// length, no `..`) is refused and the record stands
/// unresolved instead of deriving a wrong identity.
pub fn valid_run_id(run_id: &str) -> bool {
    !run_id.is_empty()
        && run_id.len() <= 128
        && !run_id.contains("..")
        && run_id
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && run_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The worker container name derived from a run id, or `None`
/// when the id is not a valid component (see `valid_run_id`):
/// the orphan identity the stop authority kills by, whatever
/// backend is selected now.
pub fn derived_container_name(run_id: &str) -> Option<String> {
    valid_run_id(run_id).then(|| format!("freshcrab-worker-{run_id}"))
}

/// The handover file derived from a run id in an already
/// resolved handover directory, or `None` when the id is not
/// a valid component. The directory names the namespace
/// (`handover` live, `handover.dry-run` shadow), so a caller
/// that resolved its namespace derives inside it instead of
/// re-appending the live name.
pub fn derived_handover_path_in(handover_dir: &Path, run_id: &str) -> Option<PathBuf> {
    valid_run_id(run_id).then(|| handover_dir.join(format!("{run_id}.json")))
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

/// The external-watcher variant appendix in `worker/brief.md`:
/// the same three subsections, container-local — tools on PATH
/// with the `freshcrab` binary available, a step 7 that lets
/// the completion carry metered usage, and a completion section
/// that names the configured grader instead of the OCR delegate.
const EXTERNAL_VARIANT_HEADING: &str = "## External variant";
/// The subsection headings inside the variant appendix.
const EXTERNAL_TOOLS_HEADING: &str = "### Tools on PATH";
const EXTERNAL_STEP_7_HEADING: &str = "### Step 7 (External)";
const EXTERNAL_COMPLETION_HEADING: &str = "### Completion file (External)";

/// Find a heading at the start of a line: the heading text
/// must begin at the start of the text or right after a newline,
/// so an inline mention (`see ## External variant below`) or a
/// deeper heading (`### External variant ...`, whose `## ` prefix
/// starts one character into the line) never matches. The heading
/// is a complete title: the rest of the line must be empty or
/// whitespace followed by exactly its own appendix suffix — each
/// variant heading carries one (`## Muse variant (Muse backend
/// only)`) — so a
/// longer-titled section (`## External variant notes`) or a
/// decoy (`## External variant (notes) extra (draft)`) never
/// matches a search for the shorter title, and the search
/// continues past it.
fn find_heading_line(text: &str, heading: &str) -> Option<usize> {
    let mut from = 0;
    while from <= text.len() {
        let pos = from + text[from..].find(heading)?;
        if (pos == 0 || text.as_bytes()[pos - 1] == b'\n')
            && heading_ends_line(text, heading, pos + heading.len())
        {
            return Some(pos);
        }
        from = pos + heading.len();
    }
    None
}

/// The parenthetical suffix the canonical brief template actually
/// carries for a variant heading (`worker/brief.md`): the Muse
/// appendix carries `(Muse backend only)`, the external appendix
/// carries `(external backend only)`. The title is what identifies
/// a section; the suffix is only that heading's disambiguator, so
/// a heading carrying the other variant's suffix is
/// self-contradictory, not that variant's appendix — the allowlist
/// is per-heading, never shared. Any other heading carries no
/// suffix at all.
fn allowed_heading_suffix(heading: &str) -> Option<&'static str> {
    match heading {
        MUSE_VARIANT_HEADING => Some("(Muse backend only)"),
        EXTERNAL_VARIANT_HEADING => Some("(external backend only)"),
        _ => None,
    }
}

/// The rest of the line after a heading title: empty, or
/// whitespace followed by exactly that heading's own appendix
/// suffix. The separator is required: a suffix glued to the
/// title — `## External variant(external backend only)` — is a
/// different, longer-titled section, not the appendix (trim()
/// alone accepted it, it won before the real appendix and then
/// failed to find Tools). Any other parenthetical — ` (notes)`,
/// ` (notes) extra (draft)`, a second suffix after the first, or
/// the other variant's suffix — is a different, longer-titled
/// section, not this heading: a decoy heading before the real
/// appendix must not be resolved as the appendix, or the
/// renderer splices into the decoy and misses the real
/// subsections (and a Tools decoy moves the deletion boundary).
fn heading_ends_line(text: &str, heading: &str, after: usize) -> bool {
    let rest = text[after..].split('\n').next().unwrap_or("");
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return true;
    }
    allowed_heading_suffix(heading)
        .is_some_and(|suffix| trimmed == suffix && rest.starts_with(char::is_whitespace))
}

/// The splice ranges resolved on the pristine brief must be
/// disjoint: an overlapping pair means the resolved sections
/// are inconsistent, and applying the splices would panic — a
/// later splice reuses a range an earlier one already shortened
/// — or delete the wrong text. Fail closed before mutating
/// anything. An empty range is disjoint only on a replaced
/// span's boundary or outside it: an empty insertion strictly
/// inside a replaced span is rejected -- the splices apply in
/// reverse-start order, so the later replacement would swallow
/// the insertion, while an insertion on the boundary survives it.
fn check_ranges_disjoint(ranges: &[(&str, usize, usize)]) -> Result<(), String> {
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable_by_key(|&(_, start, end)| (start, end));
    for pair in sorted.windows(2) {
        let (a_name, a_start, a_end) = pair[0];
        let (b_name, b_start, b_end) = pair[1];
        if a_start < b_end && b_start < a_end {
            return Err(format!(
                "brief sections overlap: {a_name} {a_start}..{a_end} and {b_name} {b_start}..{b_end}"
            ));
        }
    }
    Ok(())
}

/// Extract one subsection from the variant appendix: the text
/// after `heading` up to the next `### ` heading or the end of
/// the appendix. `None` when the heading is absent or the
/// subsection is empty.
fn variant_subsection<'a>(appendix: &'a str, heading: &str) -> Option<&'a str> {
    let start = find_heading_line(appendix, heading)? + heading.len();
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

/// Drop one variant appendix from a brief: the appendix is a
/// renderer's source, never content another worker sees. A brief
/// without the appendix is returned unchanged.
fn strip_variant_appendix(brief_md: &str, heading: &str) -> String {
    let Some(pos) = find_heading_line(brief_md, heading) else {
        return brief_md.to_string();
    };
    let end = section_end(brief_md, pos);
    let mut out = brief_md[..pos].to_string();
    out.push_str(&brief_md[end..]);
    out
}

/// Drop the Muse variant appendix from a brief: the opencode
/// renderer passes the brief through verbatim, and the appendix
/// is the Muse renderer's source, never content the opencode
/// worker sees (worker/brief.md). A brief without the appendix
/// is returned unchanged.
pub fn strip_muse_variant_appendix(brief_md: &str) -> String {
    strip_variant_appendix(brief_md, MUSE_VARIANT_HEADING)
}

/// Drop the external-watcher variant appendix from a brief:
/// the same rule as the Muse appendix, for the external
/// renderer's source.
pub fn strip_external_variant_appendix(brief_md: &str) -> String {
    strip_variant_appendix(brief_md, EXTERNAL_VARIANT_HEADING)
}

/// Drop both handover variant appendices from a brief: the
/// opencode renderer passes the brief through verbatim, and
/// neither appendix is content the opencode worker sees.
pub fn strip_handover_variant_appendices(brief_md: &str) -> String {
    strip_external_variant_appendix(&strip_muse_variant_appendix(brief_md))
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
/// grader it cannot run. `resolved_alias` is the gateway
/// resolution for the entry (see `ObsGateway::resolve_instance`),
/// never the raw entry label: the brief names the same instance
/// the handover file carries. `queue_path` is the daemon's
/// resolved queue path (see `HandoverFile`): the heartbeat
/// command names it, quoted as one shell argument, never
/// `<data-dir>/queue.json` — the daemon may run a staged queue
/// with a non-default basename. Every path has two tokens: the
/// plain one carries the raw value for literal paths (the clone
/// destination), the `-quoted` one carries the single-quote
/// escaping for shell arguments — one token cannot serve both
/// contexts, an apostrophe in the directory would make them
/// disagree.
/// Escape a path value for a single-quoted shell argument: a
/// `'` ends the quoted span, so it is written as `'\\''`
/// (close, escaped quote, reopen) and the value stays one shell
/// argument. The escaped form is ONLY for shell contexts: a
/// literal path (a clone destination, a field naming a file)
/// takes the raw value, never this — an apostrophe in the
/// directory would make the literal disagree with the command.
/// Every renderer below therefore offers each path twice: the
/// plain token is the raw value, the `-quoted` / `_quoted`
/// token is this escaping, and each use site takes the one
/// matching its context.
fn escape_shell_single_quotes(value: &str) -> String {
    value.replace('\'', "'\\''")
}

/// Substitute the brief's `<name>` tokens in one pass: the scan
/// walks the text once, a known name is replaced by its value
/// verbatim, and substituted text is never rescanned — so a value
/// holding marker-like text (a worktree path containing a literal
/// `<queue-path>`) passes through untouched instead of being
/// expanded again, the failure the chained `.replace()` calls
/// had. Unknown `<...>` text is left alone: the tools section
/// legitimately carries worker-filled placeholders such as
/// `<package>` and `<step>`. A `<` before the next `>` is literal
/// text, not the start of a token: `Use < 2 jobs and clone into
/// <worktree>` substitutes `<worktree>` instead of swallowing the
/// whole span as one unknown token -- the scan resumes at the
/// nested opening delimiter.
fn substitute_brief_tokens_once(text: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        let after_open = &rest[start + 1..];
        // A `<` before the next `>` is literal text, not the start
        // of a token: resume scanning at the nested delimiter so
        // a literal `<` cannot swallow the token after it. Scan
        // once for the next delimiter of either kind: for a run of
        // openers the scan stops at the immediately following `<`,
        // so the run costs one short scan per opener instead of a
        // full scan to the `>` each time (quadratic).
        let Some(delim) = after_open.bytes().position(|b| b == b'<' || b == b'>') else {
            break;
        };
        if after_open.as_bytes()[delim] == b'<' {
            out.push_str(&rest[..=start]);
            rest = after_open;
            continue;
        }
        let name = &after_open[..delim];
        out.push_str(&rest[..start]);
        if let Some((_, value)) = values.iter().find(|(n, _)| *n == name) {
            out.push_str(value);
        } else {
            out.push('<');
            out.push_str(name);
            out.push('>');
        }
        rest = &after_open[delim + 1..];
    }
    out.push_str(rest);
    out
}

pub fn render_muse_brief(
    brief_md: &str,
    plan: &UpdatePlan,
    run_id: &str,
    resolved_alias: &str,
    data_dir: &Path,
    queue_path: &str,
) -> Result<String, String> {
    let mut brief = brief_md.to_string();
    // The guard needs the top-level heading: the appendix's own
    // "### Tools via SSH" contains "## Tools via SSH" as a
    // substring, so a bare contains() would mistake the raw
    // brief for an already-rendered one.
    if !brief.contains("\n## Tools via SSH\n") {
        let appendix_start = find_heading_line(&brief, MUSE_VARIANT_HEADING)
            .ok_or_else(|| "brief has no Muse variant appendix to render from".to_string())?;
        let appendix_end = section_end(&brief, appendix_start);
        let appendix = brief[appendix_start..appendix_end].to_string();
        let tools = variant_subsection(&appendix, MUSE_TOOLS_HEADING)
            .ok_or_else(|| "Muse variant appendix has no Tools via SSH subsection".to_string())?;
        let step_7 = variant_subsection(&appendix, MUSE_STEP_7_HEADING)
            .ok_or_else(|| "Muse variant appendix has no Step 7 subsection".to_string())?;
        let completion = variant_subsection(&appendix, MUSE_COMPLETION_HEADING)
            .ok_or_else(|| "Muse variant appendix has no Completion file subsection".to_string())?;
        // Resolve every section range on the pristine brief,
        // BEFORE interpolating filesystem paths: a path holding
        // heading-like text (a queue named `queue ## Steps
        // (in order).json`) would otherwise match the bare
        // find() and splice into the tools section instead of
        // the real section — the step 7 lookup fails, or the
        // appendix drop deletes the tools section. The splices
        // below run in reverse document order, so no splice
        // shifts a range that is still to be applied.
        // Tools: replace "## Tools in the container" with the
        // variant tools, promoted to a top-level section.
        let tools_start = find_heading_line(&brief, "## Tools in the container")
            .ok_or_else(|| "brief has no Tools section to replace".to_string())?;
        let tools_end = section_end(&brief, tools_start);
        // Step 7: replace from the "7. " line to the next section,
        // whatever shape step 7 has in the base brief.
        let steps_start = find_heading_line(&brief, "## Steps (in order)")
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
        // The external appendix is dropped too, so a Muse brief
        // never carries the other variant's source — its range
        // is resolved here, on the pristine brief, for the same
        // reason. An absent appendix is left alone, as before.
        let external_appendix = find_heading_line(&brief, EXTERNAL_VARIANT_HEADING)
            .map(|start| (start, section_end(&brief, start)));
        // The worktree lives under the daemon's data dir, beside
        // the handover dir — never a hardcoded host path: the
        // worker clones fresh into it on the configured worker host.
        let worktree = muse_worktree_path(data_dir, run_id);
        // Single pass, one token per context: the plain tokens
        // carry the raw paths for literal uses (the clone
        // destination), the `-quoted` tokens carry the
        // single-quote escaping for the heartbeat's shell
        // arguments — a staged queue basename with a space or
        // an apostrophe stays one argument there, and the
        // literal paths stay the paths.
        let data_dir_raw = data_dir.to_string_lossy();
        let data_dir_quoted = escape_shell_single_quotes(&data_dir_raw);
        let worktree_raw = worktree.to_string_lossy();
        let worktree_quoted = escape_shell_single_quotes(&worktree_raw);
        let queue_path_quoted = escape_shell_single_quotes(queue_path);
        let tools = substitute_brief_tokens_once(
            &format!("## Tools via SSH\n\n{tools}"),
            &[
                ("data-dir", data_dir_raw.as_ref()),
                ("data-dir-quoted", data_dir_quoted.as_str()),
                ("run_id", run_id),
                ("worktree", worktree_raw.as_ref()),
                ("worktree-quoted", worktree_quoted.as_str()),
                ("queue-path", queue_path),
                ("queue-path-quoted", queue_path_quoted.as_str()),
            ],
        );
        let completion = format!("## Completion file\n\n{completion}");
        // Splice in reverse document order: the appendices,
        // then completion, step 7, tools. Each splice only
        // touches text at or after its own range, so a range
        // resolved earlier in the document stays valid.
        let mut splices: Vec<(&str, usize, usize, String)> = vec![
            (
                MUSE_VARIANT_HEADING,
                appendix_start,
                appendix_end,
                String::new(),
            ),
            (
                "## Completion file",
                completion_start,
                completion_end,
                completion,
            ),
            (
                "Step 7",
                step_start,
                step_end,
                step_7.trim_matches('\n').to_string(),
            ),
            ("## Tools in the container", tools_start, tools_end, tools),
        ];
        if let Some((start, end)) = external_appendix {
            splices.push((EXTERNAL_VARIANT_HEADING, start, end, String::new()));
        }
        // The ranges were resolved on the pristine brief and
        // must be disjoint before anything is mutated — see
        // check_ranges_disjoint.
        check_ranges_disjoint(
            &splices
                .iter()
                .map(|(name, start, end, _)| (*name, *start, *end))
                .collect::<Vec<_>>(),
        )?;
        splices.sort_by_key(|(_, start, _, _)| std::cmp::Reverse(*start));
        for (_, start, end, replacement) in splices {
            brief.replace_range(start..end, &replacement);
        }
    }
    // Assignment block: the concrete item, up front.
    Ok(format!(
        "{}{brief}",
        assignment_block(plan, resolved_alias, run_id)
    ))
}

/// The assignment block both handover renderers prepend: the
/// concrete item, up front, in one place so the two briefs
/// cannot drift on what the worker is told.
fn assignment_block(plan: &UpdatePlan, resolved_alias: &str, run_id: &str) -> String {
    let mut block = format!(
        "## Assignment\n\n- Package: {} (instance {})\n- Factory version: {} → upstream {}\n- Devel project: {}\n- Branch project: {}\n- Target: {}\n- Run id: {}\n\n",
        plan.package,
        resolved_alias,
        plan.factory_version,
        plan.upstream_version,
        plan.devel_project.as_deref().unwrap_or("<unresolved>"),
        plan.branch_project.as_deref().unwrap_or("<unresolved>"),
        plan.target,
        run_id,
    );
    if let Some(batch) = &plan.batch {
        block.push_str(&batch.brief_section(&plan.package));
        block.push('\n');
    }
    block
}

/// Render the external-watcher's brief from the repo brief: the
/// same 7 steps, with the external variant appendix spliced in —
/// the container-local tools section in place of "Tools in the
/// container", the external step 7 in place of step 7, and the
/// external completion section in place of "Completion file" —
/// plus the assignment block. The tools section names the
/// daemon's config and queue paths, quoted as one shell argument
/// each, so the watcher runs the heartbeat CLI against the same
/// files the daemon holds. Both
/// appendices are dropped from the output: they are the source,
/// not content. The same fail-closed shape as the Muse render:
/// a brief with no appendix and no external sections fails
/// instead of handing the watcher a brief that tells it to file
/// or to run a grader it cannot run. `config_path` and
/// `queue_path` are the daemon's paths (see `HandoverFile`):
/// the watcher container mounts them at those paths. Each path
/// has two tokens, as in the Muse render: the plain one is the
/// raw value, the `-quoted` one the single-quote escaping for
/// shell arguments.
pub fn render_external_brief(
    brief_md: &str,
    plan: &UpdatePlan,
    run_id: &str,
    resolved_alias: &str,
    data_dir: &Path,
    config_path: &str,
    queue_path: &str,
) -> Result<String, String> {
    let mut brief = brief_md.to_string();
    if !brief.contains("\n## Tools on PATH\n") {
        let appendix_start = find_heading_line(&brief, EXTERNAL_VARIANT_HEADING)
            .ok_or_else(|| "brief has no External variant appendix to render from".to_string())?;
        let appendix_end = section_end(&brief, appendix_start);
        let appendix = brief[appendix_start..appendix_end].to_string();
        let tools = variant_subsection(&appendix, EXTERNAL_TOOLS_HEADING).ok_or_else(|| {
            "External variant appendix has no Tools on PATH subsection".to_string()
        })?;
        let step_7 = variant_subsection(&appendix, EXTERNAL_STEP_7_HEADING)
            .ok_or_else(|| "External variant appendix has no Step 7 subsection".to_string())?;
        let completion =
            variant_subsection(&appendix, EXTERNAL_COMPLETION_HEADING).ok_or_else(|| {
                "External variant appendix has no Completion file subsection".to_string()
            })?;
        // Resolve every section range on the pristine brief,
        // BEFORE interpolating filesystem paths — see the Muse
        // render: a path holding heading-like text would
        // otherwise match the bare find() and splice into the
        // tools section instead of the real section.
        // Tools: replace "## Tools in the container" with the
        // variant tools, promoted to a top-level section.
        let tools_start = find_heading_line(&brief, "## Tools in the container")
            .ok_or_else(|| "brief has no Tools section to replace".to_string())?;
        let tools_end = section_end(&brief, tools_start);
        // Step 7: replace from the "7. " line to the next section,
        // whatever shape step 7 has in the base brief — bounded
        // to the Steps section, as in the Muse render.
        let steps_start = find_heading_line(&brief, "## Steps (in order)")
            .ok_or_else(|| "brief has no Steps section".to_string())?;
        let steps_end = section_end(&brief, steps_start);
        let step_start = brief[steps_start..steps_end]
            .find("\n7. ")
            .map(|i| steps_start + i + 1)
            .ok_or_else(|| "brief step 7 has an unknown shape".to_string())?;
        let step_end = section_end(&brief, step_start);
        // Completion file: replace the whole section, anchored
        // to a top-level heading as in the Muse render.
        let completion_start = brief
            .find("\n## Completion file\n")
            .map(|i| i + 1)
            .ok_or_else(|| "brief has no Completion file section to replace".to_string())?;
        let completion_end = section_end(&brief, completion_start);
        // The Muse appendix is dropped too, so an external brief
        // never carries the other variant's source — its range
        // is resolved here, on the pristine brief, for the same
        // reason. An absent appendix is left alone, as before.
        let muse_appendix = find_heading_line(&brief, MUSE_VARIANT_HEADING)
            .map(|start| (start, section_end(&brief, start)));
        // Single pass, one token per context, as in the Muse
        // render: the plain tokens carry the raw paths, the
        // `-quoted` tokens carry the single-quote escaping for
        // the heartbeat's shell arguments.
        let data_dir_raw = data_dir.to_string_lossy();
        let data_dir_quoted = escape_shell_single_quotes(&data_dir_raw);
        let config_path_quoted = escape_shell_single_quotes(config_path);
        let queue_path_quoted = escape_shell_single_quotes(queue_path);
        let tools = substitute_brief_tokens_once(
            &format!("## Tools on PATH\n\n{tools}"),
            &[
                ("data-dir", data_dir_raw.as_ref()),
                ("data-dir-quoted", data_dir_quoted.as_str()),
                ("run_id", run_id),
                ("config-path", config_path),
                ("config-path-quoted", config_path_quoted.as_str()),
                ("queue-path", queue_path),
                ("queue-path-quoted", queue_path_quoted.as_str()),
            ],
        );
        let completion = format!("## Completion file\n\n{completion}");
        // Splice in reverse document order, as in the Muse
        // render: each splice only touches text at or after its
        // own range, so a range resolved earlier in the document
        // stays valid.
        let mut splices: Vec<(&str, usize, usize, String)> = vec![
            (
                EXTERNAL_VARIANT_HEADING,
                appendix_start,
                appendix_end,
                String::new(),
            ),
            (
                "## Completion file",
                completion_start,
                completion_end,
                completion,
            ),
            (
                "Step 7",
                step_start,
                step_end,
                step_7.trim_matches('\n').to_string(),
            ),
            ("## Tools in the container", tools_start, tools_end, tools),
        ];
        if let Some((start, end)) = muse_appendix {
            splices.push((MUSE_VARIANT_HEADING, start, end, String::new()));
        }
        // The ranges were resolved on the pristine brief and
        // must be disjoint before anything is mutated — see
        // check_ranges_disjoint.
        check_ranges_disjoint(
            &splices
                .iter()
                .map(|(name, start, end, _)| (*name, *start, *end))
                .collect::<Vec<_>>(),
        )?;
        splices.sort_by_key(|(_, start, _, _)| std::cmp::Reverse(*start));
        for (_, start, end, replacement) in splices {
            brief.replace_range(start..end, &replacement);
        }
    }
    Ok(format!(
        "{}{brief}",
        assignment_block(plan, resolved_alias, run_id)
    ))
}

/// The watcher spawn template: the wrapper
/// the watcher passes to the worker subagent, with the rendered
/// brief embedded. Loaded from `worker/muse-spawn-template.md`
/// so the text is reviewed as a file, not buried in a cron body.
const SPAWN_TEMPLATE_MD: &str = include_str!("../worker/muse-spawn-template.md");

/// The external-watcher spawn template: the wrapper the
/// watcher passes to the worker, with the rendered brief
/// embedded. Loaded from `worker/external-spawn-template.md`
/// so the text is reviewed as a file, not buried in a cron body.
const EXTERNAL_SPAWN_TEMPLATE_MD: &str = include_str!("../worker/external-spawn-template.md");

/// Placeholders the spawn template may use. The renderer fills
/// every one; an unknown placeholder is a template bug, not a
/// missing field. The last five come from the handover file:
/// the external watcher needs the expected grader and the
/// daemon's config and queue paths to do its work — each path
/// twice, raw for the literal fields and `_quoted` for the
/// heartbeat's single-quoted shell arguments.
const SPAWN_PLACEHOLDERS: [&str; 20] = [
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
    "expected_grader",
    "config_path",
    "queue_path",
    "config_path_quoted",
    "queue_path_quoted",
];

/// The watcher OCR-delegate template: the
/// wrapper the watcher passes to the OCR delegate subagent, with
/// the run's paths and the completion's tree embedded. Loaded
/// from `worker/muse-ocr-delegate-template.md` so the text is
/// reviewed as a file, not buried in a cron body.
const DELEGATE_TEMPLATE_MD: &str = include_str!("../worker/muse-ocr-delegate-template.md");

/// The external-watcher delegate template: the wrapper the
/// watcher passes to its review agent, with the run's paths,
/// the completion's tree, and the expected grader embedded.
/// Loaded from `worker/external-delegate-template.md` so the
/// text is reviewed as a file, not buried in a cron body.
const EXTERNAL_DELEGATE_TEMPLATE_MD: &str = include_str!("../worker/external-delegate-template.md");

/// Placeholders the OCR-delegate template may use. The renderer
/// fills every one; an unknown placeholder is a template bug,
/// not a missing field. `expected_grader` is the grader string
/// the verdict sidecar must carry, from the handover file — both
/// templates write it verbatim instead of spelling the identity
/// themselves, so the handover file is the one place that names
/// it. Each daemon path comes twice: raw for the literal lines,
/// `_quoted` (single-quote escaped) for the shell commands — and
/// so do the branch project and package, which come from the
/// worker-written completion file and are interpolated into the
/// same shell commands (`package-meta`, `checkout`, `diff`).
const DELEGATE_PLACEHOLDERS: [&str; 14] = [
    "run_id",
    "package",
    "package_quoted",
    "branch_project",
    "branch_project_quoted",
    "gate_stamp_tree",
    "workdir",
    "completion_path",
    "verdict_path",
    "verdict_path_quoted",
    "handover_path",
    "data_dir",
    "data_dir_quoted",
    "expected_grader",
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
    /// The grader string the verdict sidecar must carry
    /// (`{identity}:{run_id}`), from the handover file: the
    /// watcher fills it, the delegate writes it verbatim.
    pub expected_grader: String,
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
        if let Some((deferred_name, _)) = deferred
            && name == deferred_name
        {
            deferred_slots.push(rendered.len());
            rendered.push_str(&format!("{{{{{deferred_name}}}}}"));
            rest = &after_open[end + 2..];
            continue;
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
    let values: [(&str, String); 19] = [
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
        ("expected_grader", item.expected_grader.clone()),
        // One token per context: the plain names are the raw
        // paths for the literal "Daemon config/queue" fields;
        // the `_quoted` names are the single-quote escaping
        // for the heartbeat line's shell arguments. One token
        // cannot serve both — an apostrophe in the directory
        // would make the literal disagree with the command.
        ("config_path", item.config_path.clone()),
        ("queue_path", item.queue_path.clone()),
        (
            "config_path_quoted",
            escape_shell_single_quotes(&item.config_path),
        ),
        (
            "queue_path_quoted",
            escape_shell_single_quotes(&item.queue_path),
        ),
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

/// Render the watcher spawn brief for one external handover
/// item: the same fill as the Muse render, over the
/// external-watcher spawn template.
pub fn render_external_spawn_brief(
    item: &HandoverFile,
    handover_path: &Path,
    data_dir: &Path,
) -> Result<String, String> {
    render_spawn_brief_template(EXTERNAL_SPAWN_TEMPLATE_MD, item, handover_path, data_dir)
}

/// Render the external review-agent brief for one completed
/// external run: the same fill as the OCR delegate render, over
/// the external delegate template.
pub fn render_external_delegate_brief(brief: &OcrDelegateBrief) -> Result<String, String> {
    render_ocr_delegate_brief_template(EXTERNAL_DELEGATE_TEMPLATE_MD, brief)
}

/// The template-parameterised render, so tests can drive the
/// fail-closed paths without touching the shipped template.
fn render_ocr_delegate_brief_template(
    template: &str,
    brief: &OcrDelegateBrief,
) -> Result<String, String> {
    let values: [(&str, String); 14] = [
        ("run_id", brief.run_id.clone()),
        ("package", brief.package.clone()),
        ("package_quoted", escape_shell_single_quotes(&brief.package)),
        ("branch_project", brief.branch_project.clone()),
        (
            "branch_project_quoted",
            escape_shell_single_quotes(&brief.branch_project),
        ),
        ("gate_stamp_tree", brief.gate_stamp_tree.clone()),
        ("workdir", brief.workdir.clone()),
        ("completion_path", brief.completion_path.clone()),
        ("verdict_path", brief.verdict_path.clone()),
        ("handover_path", brief.handover_path.clone()),
        ("data_dir", brief.data_dir.clone()),
        ("expected_grader", brief.expected_grader.clone()),
        // One token per context, as in the spawn render: the
        // plain names are the raw values for the literal lines;
        // the `_quoted` names are the single-quote escaping
        // for the shell commands (`mkdir`/`cd`/`diff`, `mv`/`ln`,
        // `package-meta`, `checkout`). Double quotes do not stop
        // `$` or backtick expansion — a literal dollar in the
        // data dir, or a metacharacter in a completion value,
        // would change the command. The branch project and
        // package come from the worker-written completion file,
        // so they get the same `_quoted` treatment as the daemon
        // paths.
        (
            "verdict_path_quoted",
            escape_shell_single_quotes(&brief.verdict_path),
        ),
        (
            "data_dir_quoted",
            escape_shell_single_quotes(&brief.data_dir),
        ),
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

/// The run worktree for a Muse run:
/// `<data-dir>/worktrees/freshcrab-muse-<run_id>`. The one
/// worktree-path formula: the brief renderer names it for the
/// worker, and the spawn-clear cleanup removes its build cache
/// from the same path, so a rename lands once.
pub(crate) fn muse_worktree_path(data_dir: &Path, run_id: &str) -> PathBuf {
    data_dir
        .join("worktrees")
        .join(format!("freshcrab-muse-{run_id}"))
}

/// Remove a finished Muse run's worktree build cache
/// (`<worktree>/target`), live only: a dry run plans, it never
/// deletes. Best-effort: a missing `target/` is already gone,
/// any other failure is logged and the caller carries on — the
/// cleanup is hygiene, never a reason to fail a collect or a
/// spawn clear. The sources stay: only the cargo build cache
/// goes, so a finished run keeps its tree for forensics while
/// the build artifacts stop piling up one `target/` per run.
/// The run id is never reused (see `new_run_id`), so a cleared
/// spawn's worktree is dead — nothing re-enters it to rebuild.
/// This helper deletes whatever the confined walk finds — the
/// decision that the run is finished belongs to the caller (see
/// `run_worktree_cleanup_safe`): only a confirmed-terminal run
/// reaches this call, a still-running one defers to the reclaim
/// sweep instead. The deletion runs on the daemon host: it
/// reaches the worker's actual build dir only when the daemon's
/// data dir is shared with the worker host at the same path (see
/// `docs/handover-watcher.md`); without the shared mount the
/// daemon deletes its own copy and the worker host keeps its
/// own `target/`.
/// A run id naming a path is refused: the worktree component
/// is one literal dirname, and a separator in the id would
/// escape it — the confined walk below passes the run dirname
/// to `openat` as one component, so a separator would resolve
/// as several and follow symlinks in between. The deletion is
/// anchored to the queue data dir and walks held directory
/// fds with `O_NOFOLLOW` opens throughout: the
/// data dir is opened once, then `worktrees`, the run dir and
/// everything below are opened with `O_NOFOLLOW`, so a symlink
/// at any depth refuses the cleanup instead of escaping the
/// data dir, and no path is re-resolved after a check — the fds
/// name the directories the opens saw, whatever the paths name
/// afterwards. On a platform without a confined walk the cleanup
/// is skipped outright and the `target/` stays: canonicalize-
/// then-remove would validate one tree and delete whatever the
/// path names afterwards, so there is no non-Unix removal.
/// Returns true when the target is gone — removed, already
/// missing, dry-run, refused, or skipped where no confined walk
/// exists — so the caller drops the retry; false when the
/// deletion was attempted and failed, so the caller keeps the
/// retry for the next cycle instead of discarding a cleanup
/// that never happened.
pub(crate) fn remove_run_worktree_target(data_dir: &Path, run_id: &str, dry_run: &DryRun) -> bool {
    if !dry_run.live() {
        return true;
    }
    if !is_plain_run_id(run_id) {
        eprintln!(
            "refusing to clean run worktree target for run id {run_id:?}: not a plain run id"
        );
        return true;
    }
    #[cfg(unix)]
    let cleaned = remove_run_worktree_target_confined(data_dir, run_id);
    #[cfg(not(unix))]
    let cleaned = remove_run_worktree_target_skip(data_dir, run_id);
    cleaned
}

/// The deepest `target/` tree the confined removal recurses
/// into: a cargo build cache is a dozen levels deep at most,
/// and the bound keeps a hostile deep tree from exhausting the
/// stack — the cleanup refuses instead of crashing the daemon.
#[cfg(unix)]
const MAX_WORKTREE_TARGET_DEPTH: usize = 64;

/// Open `name` below held directory fd `dir` as a directory
/// without following a symlink: `O_DIRECTORY` refuses
/// non-directories and `O_NOFOLLOW` refuses symlinks, so the
/// returned fd names the directory the path named at open
/// time, whatever the path names afterwards.
#[cfg(unix)]
fn open_subdir_nofollow(
    dir: &rustix::fd::BorrowedFd<'_>,
    name: &std::ffi::CStr,
) -> Result<rustix::fd::OwnedFd, rustix::io::Errno> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// The anchored removal: open the data dir once, then walk
/// down through `worktrees` and the run dir with `O_NOFOLLOW`
/// opens, and remove `target/` entry by entry through the held
/// run-dir fd. A missing component is already gone; any other
/// failure is logged and the cleanup stops — the spawn clear
/// carries on regardless. Returns true when the target is gone,
/// false when the deletion failed so the caller keeps the retry.
#[cfg(unix)]
fn remove_run_worktree_target_confined(data_dir: &Path, run_id: &str) -> bool {
    use rustix::fd::AsFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    let anchor = match std::ffi::CString::new(data_dir.as_os_str().as_bytes()) {
        Ok(path) => path,
        Err(_) => {
            eprintln!(
                "refusing to clean run worktree target for run id {run_id:?}: data dir is not a valid path"
            );
            return false;
        }
    };
    // The anchor is the daemon's own configured data dir: the
    // open resolves it once, and the fd pins the result — the
    // confinement boundary starts at the anchor, so the open
    // carries no `O_NOFOLLOW` (an operator-symlinked data dir
    // is legitimate configuration). Everything below the anchor
    // is refused when symlinked.
    let anchor = match rustix::fs::open(
        anchor.as_c_str(),
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(e) if e == rustix::io::Errno::NOENT => return true,
        Err(e) => {
            eprintln!(
                "failed to open queue data dir {} to clean run worktree target for run id {run_id:?}: {e}",
                data_dir.display()
            );
            return false;
        }
    };
    let worktrees = match open_subdir_nofollow(&anchor.as_fd(), c"worktrees") {
        Ok(fd) => fd,
        Err(e) if e == rustix::io::Errno::NOENT => return true,
        Err(e) => {
            eprintln!(
                "failed to open worktrees dir to clean run worktree target for run id {run_id:?}: {e}"
            );
            return false;
        }
    };
    let run_name = match std::ffi::CString::new(format!("freshcrab-muse-{run_id}")) {
        Ok(name) => name,
        Err(_) => {
            eprintln!(
                "refusing to clean run worktree target for run id {run_id:?}: run id is not a valid path component"
            );
            return false;
        }
    };
    let run_dir = match open_subdir_nofollow(&worktrees.as_fd(), run_name.as_c_str()) {
        Ok(fd) => fd,
        Err(e) if e == rustix::io::Errno::NOENT => return true,
        Err(e) => {
            eprintln!("failed to open run worktree to clean its target for run id {run_id:?}: {e}");
            return false;
        }
    };
    if let Err(e) = remove_tree_entry(&run_dir.as_fd(), c"target", 0) {
        eprintln!("failed to remove run worktree target for run id {run_id:?}: {e}");
        return false;
    }
    true
}

/// Remove the entry `name` below held directory fd `dir`,
/// never following a symlink: a symlink is unlinked as a link,
/// a directory is emptied entry by entry through held fds and
/// then removed, anything else is unlinked. The type comes
/// from `statat` with `SYMLINK_NOFOLLOW`, never from a
/// followed path, and the recursion is depth-bounded (see
/// `MAX_WORKTREE_TARGET_DEPTH`). A missing entry is already
/// gone; a directory that vanished while being emptied counts
/// as gone too.
#[cfg(unix)]
fn remove_tree_entry(
    dir: &rustix::fd::BorrowedFd<'_>,
    name: &std::ffi::CStr,
    depth: usize,
) -> Result<(), String> {
    use rustix::fd::AsFd as _;
    use rustix::fs::AtFlags;
    let stat = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(e) if e == rustix::io::Errno::NOENT => return Ok(()),
        Err(e) => {
            return Err(format!("cannot stat {}: {e}", name.to_string_lossy()));
        }
    };
    let file_type = rustix::fs::FileType::from_raw_mode(stat.st_mode);
    if !file_type.is_dir() {
        // A symlink is unlinked as a link, never followed; a
        // regular file, FIFO or anything else goes the same way.
        return rustix::fs::unlinkat(dir, name, AtFlags::empty())
            .map_err(|e| format!("cannot remove {}: {e}", name.to_string_lossy()));
    }
    if depth >= MAX_WORKTREE_TARGET_DEPTH {
        return Err(format!(
            "refusing to recurse into {}: target tree is deeper than {MAX_WORKTREE_TARGET_DEPTH} levels",
            name.to_string_lossy()
        ));
    }
    let child = open_subdir_nofollow(dir, name)
        .map_err(|e| format!("cannot open {}: {e}", name.to_string_lossy()))?;
    {
        let mut entries = rustix::fs::Dir::read_from(&child)
            .map_err(|e| format!("cannot list {}: {e}", name.to_string_lossy()))?;
        for entry in entries.by_ref() {
            let entry =
                entry.map_err(|e| format!("cannot list {}: {e}", name.to_string_lossy()))?;
            let entry_name = entry.file_name();
            if entry_name.to_bytes() == b"." || entry_name.to_bytes() == b".." {
                continue;
            }
            remove_tree_entry(&child.as_fd(), entry_name, depth + 1)?;
        }
    }
    match rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
        Ok(()) => Ok(()),
        Err(e) if e == rustix::io::Errno::NOENT => Ok(()),
        Err(e) => Err(format!("cannot remove {}: {e}", name.to_string_lossy())),
    }
}

/// The non-Unix no-op for the anchored removal: without
/// `openat` there is no race-free walk, so the cleanup is
/// skipped outright and the `target/` stays — canonicalize-
/// then-remove would validate one tree and delete whatever
/// the path names afterwards. Best-effort hygiene only; the
/// daemon never fails a collect or a spawn clear over it.
#[cfg(not(unix))]
fn remove_run_worktree_target_skip(data_dir: &Path, run_id: &str) -> bool {
    // The paths name the tree that stays: nothing is removed.
    // Log the skip only when a `target/` is actually there to
    // skip — a missing target needs no explanation, and the
    // probe decides logging only, never a deletion. Returns
    // true: the skip is terminal on this platform, so the caller
    // drops the retry rather than re-queueing a cleanup that
    // can never run.
    if muse_worktree_path(data_dir, run_id).join("target").exists() {
        eprintln!(
            "skipping run worktree target cleanup for run id {run_id:?}: no confined walk on this platform"
        );
    }
    true
}

/// The queue's data dir as an absolute path: the one resolver
/// for the handover dir, used for dispatch and for the
/// spawn-clear worktree cleanup alike. A `current_dir()`
/// failure refuses the dispatch instead of the daemon
/// unwinding out of it (see `Queue::data_dir`). The dir is
/// resolved to absolute once, here: a relative queue path with
/// a directory component (`data/queue.json`) would otherwise
/// hand the executor a relative parent, and the workdir,
/// completion, verdict and log paths derived from it — plus the
/// brief rendered from it — would resolve against the watcher's
/// working directory instead of the daemon's. The cleanup
/// resolves the same dir, so it removes the worktree the brief
/// named even when the queue path is relative.
pub(crate) fn handover_data_dir(queue: &Queue) -> Result<std::path::PathBuf, String> {
    absolute_queue_dir(
        queue
            .data_dir()
            .map_err(|e| format!("cannot resolve queue data dir: {e}"))?,
    )
}

/// Resolve a queue-derived directory to an absolute path:
/// the one conversion the data dir and the namespace handover
/// dir share, so a relative queue path and a `current_dir()`
/// failure are handled in one place. A relative dir resolves
/// against the current directory; a failure refuses instead
/// of handing out a path another working directory would
/// resolve elsewhere.
pub(crate) fn absolute_queue_dir(dir: std::path::PathBuf) -> Result<std::path::PathBuf, String> {
    if dir.is_absolute() {
        return Ok(dir);
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(dir))
        .map_err(|e| format!("cannot resolve absolute queue data dir: {e}"))
}

/// The grader string the handover file carries for a run:
/// `{identity}:{run_id}`. The Muse backend pins the identity
/// to the OCR delegate; the external backend takes it from
/// the configured `grader_prefix`. A missing prefix fails
/// here, at dispatch — never a handover file with no grader
/// to bind the sidecar to. Any other backend hands nothing
/// over, so it fails too instead of rendering a brief for a
/// worker that does not exist.
pub fn expected_grader(
    backend: AgentBackend,
    grader_prefix: Option<&str>,
    run_id: &str,
) -> Result<String, String> {
    match backend {
        AgentBackend::Muse => Ok(crate::worker::muse_delegate_grader(run_id)),
        AgentBackend::External => {
            let Some(prefix) = grader_prefix else {
                return Err(
                    "external backend has no grader_prefix configured; refusing to hand over a run no grader is bound to"
                        .to_string(),
                );
            };
            Ok(format!("{prefix}:{run_id}"))
        }
        other => Err(format!(
            "backend {} hands nothing over through a handover file",
            other.as_str()
        )),
    }
}

/// The handover executor: renders the brief + context into
/// `<data-dir>/handover/<run_id>.json`, writes the spawn
/// record (via the `Started` return), and returns `Started`;
/// dry-run logs `Planned`; live without a configured backend
/// refuses. No worker exists yet — the watcher claims the file
/// and spawns one. One executor serves both handover backends
/// (`muse` and `external`): the brief variant, the grader
/// string, and the spawn record follow `backend`, and the
/// config and queue paths go into the handover file so an
/// external watcher can run the heartbeat CLI against the
/// same files.
pub struct HandoverExecutor {
    /// The daemon's data dir: the handover dir lives under it.
    data_dir: PathBuf,
    /// The `agent:` section, when configured. `None` means the
    /// live executor is not configured and live mode refuses.
    agent: Option<AgentSettings>,
    /// The handover backend this executor serves.
    backend: AgentBackend,
    /// The daemon's config path, written into the handover
    /// file for the watcher (see `HandoverFile::config_path`).
    config_path: String,
    /// The daemon's queue path, as above.
    queue_path: String,
    /// The store namespace this executor dispatches for: a
    /// shadow store's handovers land in `handover.dry-run`,
    /// never the live dir a live watcher claims from.
    shadow_store: bool,
}

impl HandoverExecutor {
    pub fn new(
        data_dir: PathBuf,
        agent: Option<AgentSettings>,
        backend: AgentBackend,
        config_path: String,
        queue_path: String,
    ) -> Self {
        Self {
            data_dir,
            agent,
            backend,
            config_path,
            queue_path,
            shadow_store: false,
        }
    }

    /// Dispatch for a shadow store: handovers land in the
    /// shadow fork, like review handovers.
    pub fn with_shadow_store(mut self, shadow_store: bool) -> Self {
        self.shadow_store = shadow_store;
        self
    }

    /// The handover dir for this store's namespace:
    /// `<data-dir>/handover`, or `handover.dry-run` for a
    /// shadow store.
    pub fn handover_dir(&self) -> PathBuf {
        crate::dry_run::shadow_dir_path(&self.data_dir, "handover", self.shadow_store)
    }
}

impl UpdateExecutor for HandoverExecutor {
    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // A handover dispatch spawns no container; the
        // intent names the handover backend so its
        // resolution is the revoke alone. An unconfigured
        // executor refuses live mode and spawns nothing.
        self.agent.as_ref().map(|_| self.backend)
    }

    fn execute(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        dry_run: &DryRun,
        report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        handoff: Option<&HandoffRecord>,
        handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String> {
        // A present SLE incident plan beside a target with no
        // Gitea maintenance route (Factory, end-of-life Leap)
        // or an unproven update shape fails closed here,
        // before the dry-run note, the report, or any file:
        // the handover never carries a plan the branch,
        // payload, and filing legs would refuse.
        judged_sle_incident(plan)
            .map_err(|reason| format!("cannot hand over {}: {reason}", plan.package))?;
        if !dry_run.live() {
            let backend_name = match self.backend {
                AgentBackend::Muse => "Muse",
                AgentBackend::External => "external",
                other => other.as_str(),
            };
            dry_run.note(&format!(
                "would hand {} {} -> {} to the {} backend (handover file under {})",
                plan.package,
                plan.factory_version,
                plan.upstream_version,
                backend_name,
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
            return Err(format!(
                "live {} handover executor is not configured yet (no agent: section); refusing to hand over an unexecuted plan",
                self.backend.as_str()
            ));
        };
        // The handover file and the external brief carry the
        // daemon's config and queue paths for a watcher in
        // another container, whose cwd is not the daemon's: a
        // relative path (the CLI defaults are `config.yaml` /
        // `queue.json`) would be unresolvable there, so both are
        // absolutized here, at write time. Absolutizing the
        // stored paths instead would break the deleted-cwd
        // refusal: a bare queue filename must keep failing
        // `data_dir()` after the cwd is deleted (see
        // `Queue::data_dir`). A `current_dir()` failure refuses
        // the handover instead of handing over a file the
        // watcher cannot use.
        // Empty paths are refused before resolving: an empty
        // string must never become the working directory, and
        // the absolute check below would not catch it — the
        // resolved empty path is the cwd itself, which is
        // absolute.
        if self.config_path.is_empty() {
            return Err(format!(
                "cannot resolve absolute config path for handover of {}: the config path is empty",
                plan.package
            ));
        }
        if self.queue_path.is_empty() {
            return Err(format!(
                "cannot resolve absolute queue path for handover of {}: the queue path is empty",
                plan.package
            ));
        }
        let config_path = crate::absolute_path(&self.config_path);
        if !config_path.is_absolute() {
            return Err(format!(
                "cannot resolve absolute config path for handover of {}: the current directory is gone",
                plan.package
            ));
        }
        let queue_path = crate::absolute_path(&self.queue_path);
        if !queue_path.is_absolute() {
            return Err(format!(
                "cannot resolve absolute queue path for handover of {}: the current directory is gone",
                plan.package
            ));
        }
        let config_path = config_path.to_string_lossy().into_owned();
        let queue_path = queue_path.to_string_lossy().into_owned();
        // Resolve the entry's instance through the gateway
        // before reporting or writing anything: the brief and the
        // handover file name the resolved alias, never the raw
        // entry label — an unlabeled entry files through the
        // filing alias, and the worker must see that alias. A
        // label with no client fails the handover here, so the
        // entry escalates instead of running on another
        // instance's credentials — and nothing is written for a
        // run that never spawns. Resolution is config routing
        // only, not an OBS read: the plan already carries the
        // versions, the target, and the branch project.
        let resolved = gateway.resolve_instance(&plan.instance).map_err(|e| {
            format!(
                "cannot resolve the handover instance for {}: {e}",
                plan.package
            )
        })?;
        // The dispatch intent's pre-assigned run id when the
        // dispatcher recorded one: the durable intent must name
        // the handover file this spawn writes, or a crash after
        // the write orphans it unfindably.
        let run_id = plan.dispatch_run_id.clone().unwrap_or_else(new_run_id);
        if !valid_run_id(&run_id) {
            return Err(format!(
                "dispatch run id {run_id:?} is not a valid path/container component; refusing to hand over"
            ));
        }
        // The brief variant follows the backend: the Muse
        // worker gets the SSH brief, the external watcher the
        // container-local one. A backend that is not a handover
        // backend never reaches this executor (see
        // `executor_for_dispatch`), so anything else fails
        // closed here instead of rendering a brief for it.
        let brief_text = match self.backend {
            AgentBackend::Muse => render_muse_brief(
                WORKER_BRIEF_MD,
                plan,
                &run_id,
                &resolved.alias,
                &self.data_dir,
                &queue_path,
            )?,
            AgentBackend::External => render_external_brief(
                WORKER_BRIEF_MD,
                plan,
                &run_id,
                &resolved.alias,
                &self.data_dir,
                &config_path,
                &queue_path,
            )?,
            other => {
                return Err(format!(
                    "backend {} hands nothing over through a handover file",
                    other.as_str()
                ));
            }
        };
        let expected_grader =
            expected_grader(self.backend, agent.grader_prefix.as_deref(), &run_id)?;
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
        // Exclusive create, never overwrite: a standing
        // handover (requested, claimed, or completed) or workdir
        // at this run id belongs to a prior worker that may
        // still run — replacing it would orphan that worker
        // with no record. The claimed rename is checked too:
        // the watcher claims by renaming to `<run>.claimed.json`.
        std::fs::create_dir_all(handover_dir.join("work")).map_err(|e| {
            format!(
                "cannot create handover work root {}: {e}",
                handover_dir.join("work").display()
            )
        })?;
        let claimed_path = handover_dir.join(format!("{run_id}.claimed.json"));
        if claimed_path.symlink_metadata().is_ok() {
            return Err(format!(
                "handover run {run_id} already claimed ({} stands); refusing to replace it",
                claimed_path.display()
            ));
        }
        std::fs::create_dir(&workdir).map_err(|e| {
            format!(
                "cannot create handover workdir {} exclusively: {e}; a prior run at this id may still be live",
                workdir.display()
            )
        })?;
        let handover_path = handover_dir.join(format!("{run_id}.json"));
        let file = HandoverFile {
            run_id: run_id.clone(),
            backend: self.backend,
            package: plan.package.clone(),
            instance: resolved.alias.clone(),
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
            expected_grader,
            config_path,
            queue_path,
            state: HANDOVER_STATE_REQUESTED.to_string(),
            created_at: rfc3339_from_unix(now_unix()),
            revoked: None,
        };
        let text = serde_json::to_string_pretty(&file)
            .map_err(|e| format!("cannot serialize handover file for {run_id}: {e}"))?;
        if let Err(e) = atomic_write_private_exclusive(&handover_path, &text) {
            // The workdir was created by this attempt alone
            // (exclusive create above), so it goes with the
            // refusal; a standing handover file is untouched.
            let _ = std::fs::remove_dir_all(&workdir);
            return Err(format!(
                "handover run {run_id} already stands at {}; refusing to replace it: {e}",
                handover_path.display()
            ));
        }
        // The spawn record names the backend that owns the run:
        // collect routes on it, and the down-check reads it.
        let spawn = match self.backend {
            AgentBackend::Muse => SpawnRecord::new_muse(
                &run_id,
                &handover_path.to_string_lossy(),
                &workdir.to_string_lossy(),
            ),
            AgentBackend::External => SpawnRecord::new_external(
                &run_id,
                &handover_path.to_string_lossy(),
                &workdir.to_string_lossy(),
            ),
            other => {
                return Err(format!(
                    "backend {} hands nothing over through a handover file",
                    other.as_str()
                ));
            }
        };
        Ok(Execution::Started {
            spawn: spawn.with_build_target(plan, &resolved),
        })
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

/// What writing `revoked` into a handover file does: the
/// worker may be alive, so the file carries the revoke for the
/// watcher; a file the watcher never claimed names no worker,
/// so it is removed instead; a file already gone needs nothing;
/// a file whose run already finished stays parked for collect,
/// never revoked; a file the watcher already terminal-stopped
/// stays parked too, so collect can route its failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    Revoked,
    /// Revoked, but the worker finished and wrote its completion
    /// sidecar before the watcher attested the pair: the revoke
    /// stands, yet the caller must keep the collect path — the
    /// finished work still reaches triage once the watcher marks
    /// the file `completed`.
    RevokedWithCompletion,
    /// Revoked, but something unusable sits at the recorded
    /// completion path — a directory, a symlink, a FIFO — so no
    /// completion can ever attest from it. The revoke stands, yet
    /// the caller must escalate for triage instead of parking the
    /// entry on a sidecar that will never become a completion or
    /// clearing the spawn as if the run never finished: the
    /// anomaly needs human eyes, and the evidence stays on disk.
    RevokedWithUnusableCompletion,
    Removed,
    Gone,
    Completed,
    Failed,
}

/// The claimed variant of a handover path: the watcher claims
/// by renaming `<run_id>.json` to `<run_id>.claimed.json`.
fn claimed_handover_path(path: &Path) -> PathBuf {
    path.with_extension("claimed.json")
}

/// The watcher liveness file for a handover backend:
/// `<handover-dir>/<backend>.alive` — `muse.alive` or
/// `external.alive`. The watcher touches it every cycle
/// (`freshcrab heartbeat --watcher <backend>`, or a plain
/// `touch` of this path); the daemon reads its mtime, never
/// its content, so the file is empty and a concurrent touch
/// cannot tear a read.
pub fn watcher_liveness_path(handover_dir: &Path, backend: AgentBackend) -> PathBuf {
    handover_dir.join(format!("{}.alive", backend.as_str()))
}

/// Touch the watcher liveness file for a backend: create it
/// (and the handover dir) when absent, refresh its mtime when
/// present. The content is meaningless — the mtime is the
/// signal — so the file is left empty. The touch never truncates
/// and never follows a symlink: a symlink or non-regular entry
/// at the marker path is refused outright, so a planted link
/// cannot redirect the signal onto another file, a planted FIFO
/// cannot hang the heartbeat, and a marker another writer is
/// using as its own signal is never erased.
pub fn touch_watcher_liveness(handover_dir: &Path, backend: AgentBackend) -> Result<(), String> {
    // The shadow handover dir is validated as a real
    // directory: a planted `handover.dry-run` symlink onto
    // the live dir must not let a dry heartbeat touch live
    // watcher liveness.
    if crate::dry_run::is_shadow_path(handover_dir) {
        crate::dry_run::ensure_shadow_dir(handover_dir)?;
    } else {
        std::fs::create_dir_all(handover_dir).map_err(|e| {
            format!(
                "cannot create handover dir {} for watcher liveness: {e}",
                handover_dir.display()
            )
        })?;
    }
    let path = watcher_liveness_path(handover_dir, backend);
    touch_liveness_marker(&path)
}

/// Refresh the mtime of one liveness marker without truncating
/// it and without following a symlink. On Unix the open carries
/// `O_NOFOLLOW` and the mtime is set on the opened fd, so a
/// symlink swapped in after the open cannot redirect the write;
/// a newly created file already carries mtime=now, and an
/// existing one gets its mtime refreshed below. The open also
/// carries `O_NONBLOCK` and the fd is fstat-checked before the
/// touch: a FIFO at the marker path would block a plain write
/// open forever, so it is refused as a non-regular entry
/// instead of hanging the heartbeat.
#[cfg(unix)]
fn touch_liveness_marker(path: &Path) -> Result<(), String> {
    use rustix::fs::{Mode, OFlags, Timespec, Timestamps, UTIME_NOW};
    use std::os::unix::ffi::OsStrExt as _;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        format!(
            "cannot touch watcher liveness file {}: path contains a NUL byte",
            path.display()
        )
    })?;
    // CREATE | WRONLY | NOFOLLOW | NONBLOCK, no O_TRUNC:
    // create when absent, open when present without touching its
    // bytes, and fail on a symlink instead of following it.
    // NONBLOCK so a FIFO at the marker path cannot block the
    // open forever: without a reader the open itself refuses it
    // (ENXIO), and with a reader attached the fstat below refuses
    // it (and any other non-regular entry) instead of touching it.
    let file = rustix::fs::open(
        cpath.as_c_str(),
        OFlags::CREATE | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o644),
    )
    .map_err(|e| format!("cannot touch watcher liveness file {}: {e}", path.display()))?;
    let file = std::fs::File::from(file);
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(format!(
            "cannot touch watcher liveness file {}: marker is not a regular file",
            path.display()
        ));
    }
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: UTIME_NOW,
    };
    rustix::fs::futimens(
        &file,
        &Timestamps {
            last_access: now,
            last_modification: now,
        },
    )
    .map_err(|e| {
        format!(
            "cannot refresh watcher liveness file {}: {e}",
            path.display()
        )
    })?;
    Ok(())
}

/// Non-Unix refresh: refuse a symlinked or non-regular marker,
/// then set the mtime of the regular file (or create it when
/// absent). Best-effort against a link swapped in between the
/// check and the open — this platform has no `O_NOFOLLOW`.
#[cfg(not(unix))]
fn touch_liveness_marker(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "cannot touch watcher liveness file {}: refusing a symlinked marker",
            path.display()
        )),
        Ok(meta) if !meta.is_file() => Err(format!(
            "cannot touch watcher liveness file {}: marker is not a regular file",
            path.display()
        )),
        Ok(_) => std::fs::File::open(path)
            .and_then(|f| f.set_modified(std::time::SystemTime::now()))
            .map_err(|e| {
                format!(
                    "cannot refresh watcher liveness file {}: {e}",
                    path.display()
                )
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::File::create(path).map_err(|e| {
                format!("cannot touch watcher liveness file {}: {e}", path.display())
            })?;
            Ok(())
        }
        Err(e) => Err(format!(
            "cannot touch watcher liveness file {}: {e}",
            path.display()
        )),
    }
}

/// Whether the watcher liveness signal for a backend is fresh
/// at `now`: the file exists and its mtime is within
/// `window_secs` of `now`. A missing or unreadable file, or an
/// unreadable mtime, reads as no signal — never as fresh — so
/// a watcher that never adopted the signal is still detected
/// as down by the handover-age rule. The marker is read through
/// the link itself, never through it: a symlink (or a directory,
/// or any other non-regular entry) at the marker path is not a
/// signal. A future mtime within the window is clock skew
/// between the watcher host and the daemon — the watcher touched
/// it more recently than the daemon's clock believes — so it
/// reads as fresh. A far-future mtime (beyond the window) is a
/// bad clock: it would read as fresh forever and suppress the
/// fallback indefinitely, so it reads as no signal.
pub fn watcher_liveness_fresh(
    handover_dir: &Path,
    backend: AgentBackend,
    now: u64,
    window_secs: u64,
) -> bool {
    // A shadow dir aliased onto live by a planted symlink
    // reads no signal: the live marker is not shadow evidence.
    if crate::dry_run::is_shadow_path(handover_dir)
        && crate::dry_run::validate_shadow_dir(handover_dir).is_err()
    {
        return false;
    }
    let Ok(metadata) = std::fs::symlink_metadata(watcher_liveness_path(handover_dir, backend))
    else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    let Ok(modified) = metadata.modified() else {
        return false;
    };
    let Ok(mtime) = modified.duration_since(std::time::SystemTime::UNIX_EPOCH) else {
        return false;
    };
    let mtime = mtime.as_secs();
    if mtime > now.saturating_add(window_secs) {
        return false;
    }
    now.saturating_sub(mtime) < window_secs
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
/// sight. The write is atomic (the same private atomic write the
/// writer uses), preserves every other field, and sets the state
/// to `revoked` alongside the reason. A file still `requested`
/// at its recorded path was never claimed, so no worker exists
/// to close: it is removed instead, like the orphan cleanup
/// before it. A file already gone is already gone.
/// A file whose run already finished (`completed` or `collected`
/// state, the watcher-attested terminal states) is left in
/// place, never revoked: there is no worker left to close, and
/// collect is a separate step — only the routed tail marks a
/// finished run collected. A completion file present with any
/// other state proves nothing on its own: the watcher marks
/// `completed` only once the verdict sidecar lands too, so a
/// sidecar on a `revoked` or `requested` file is unattested,
/// and it may belong to another run entirely — the revoke never
/// reads it. A file the watcher already terminal-stopped
/// (`failed`) is left in place too: the failure is collect's
/// crash path, and revoking it would drop the report. The guard
/// lives here, not only at the call site: reclaim can reach a
/// finished run when the run finishes after reclaim's filter ran,
/// or when reclaim reaches a run that finished long before. A
/// malformed file errors: it stays for human triage, never
/// silently deleted.
///
/// The protocol, not a compensating rewrite: `revoked` is
/// published once and never taken back — the watcher closes the
/// worker on sight of it, and restoring the old bytes cannot
/// undo that close. So the revoke decides terminality before
/// publishing, and after publishing it re-reads the handover
/// and defers to whatever the watcher wrote since: a `completed`
/// or `failed` state the watcher wrote after the revoke stands,
/// and the outcome reports it, so reclaim preserves the spawn
/// for collect. A completion file appearing after the revoke
/// write changes nothing about the revoke: the sidecar is
/// unattested until the watcher marks the pair `completed`, so
/// the outcome reports the revoke with the sidecar named and
/// reclaim parks the entry with its spawn record — the finished
/// run is kept for collect, never filed on an untrusted verdict
/// and never redone. The `revoked` bytes stay as published in
/// that case — the daemon never rewrites history it already
/// showed the watcher.
/// The terminal guard is re-checked on a fresh read immediately
/// before any mutation, so a claim landing after the first read
/// is observed — a claimed file is revoked, never removed as
/// unclaimed — and the revoke write is conditional on the file
/// still being the one just read, so a change landing between
/// the fresh read and the write refuses instead of overwriting
/// it. A completion can still land in the separate sidecar while
/// the handover bytes and mtime stay unchanged, which the hash
/// guard cannot see: the post-write re-read sees it too and
/// still reports the revoke, for the same reason. A completion
/// landing after that last check is caught by the caller's spawn
/// clear instead: the clear re-checks terminality at the funnel
/// (see `run_worktree_cleanup_safe`) and deletes the cache only
/// for a confirmed-terminal run, deferring the rest — so a late
/// completion only delays the cleanup, never races it.
const REVOKE_RECHECK_ATTEMPTS: usize = 3;

/// How long a revoked run's unattested completion may wait for the
/// watcher to attest it before the daemon escalates it for triage:
/// the watcher spawns the delegate grader when the completion
/// appears, so the window covers grading plus the watcher's next
/// mark — an hour, the same scale as the lock staleness bound
/// (`RECLAIM_AFTER_SECS`). Past the window the run is unresolved,
/// not merely slow: the completion will never attest, so parking
/// it longer only strands the entry. The same window bounds the
/// collect path a fresh revoke keeps open: a completion landing
/// just after the revoke probe still reaches collect before the
/// spawn is cleared (see `QueueEntry::revoked_at`).
pub const ATTESTATION_WINDOW_SECS: u64 = 60 * 60;

/// The outcome of re-checking the revoke target on a fresh read
/// immediately before mutating it: the file finished or failed
/// since the first read (parked, with the outcome reclaim
/// reports), vanished, or is still revocable with the fresh live
/// path, file, and the raw text and mtime the guarded write
/// compares against — the write serializes the fresh file, never
/// the stale first read.
#[derive(Debug)]
enum RecheckedRevoke {
    Park(RevokeOutcome),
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

/// Whether a revoke failure can heal on its own: a permanently
/// unreadable file (malformed, over the size cap, not a regular
/// file, or left inconsistent by a removal the daemon could not
/// verify) fails the same way every cycle and pins the entry, so
/// reclaim escalates it for triage; a transient failure (an I/O
/// error, or the file changing under the revoke) is retried next
/// cycle. The distinction is by error source, never by matching
/// on a message: a parse failure is permanent, a guard-read
/// failure is permanent only when the guard names a size or
/// shape refusal, and every other I/O failure is transient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevokeError {
    Permanent(String),
    Transient(String),
}

impl std::fmt::Display for RevokeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for RevokeError {}

impl RevokeError {
    /// The failure's message, without the permanent/transient
    /// classification: the text the caller logs.
    pub fn message(&self) -> &str {
        match self {
            RevokeError::Permanent(message) | RevokeError::Transient(message) => message,
        }
    }

    /// True when the failure is permanent: the file will fail
    /// the same way on the next cycle, so the caller escalates
    /// instead of retrying.
    pub fn is_permanent(&self) -> bool {
        matches!(self, RevokeError::Permanent(_))
    }
}

/// Whether a read or guard failure names a permanently unreadable
/// file: the bounded reader and the guard read refuse an over-cap
/// or non-regular file in those words, and a file in that shape
/// never becomes readable by waiting. Any other I/O failure is
/// transient — a permission or disk error the next cycle may not
/// see. The wording is pinned by the reader's and the guard's
/// tests, so a rewording there must update this match.
fn permanent_read_failure(message: &str) -> bool {
    message.contains("not a regular file") || message.contains("-byte cap")
}

/// The run-id check every revoke read applies before trusting
/// anything the file says: a file naming another run proves
/// nothing about the run being revoked — a stale or replaced file
/// must never park this run for collect, report another run's
/// completion as this run's, or be mutated as if it were this
/// run's. A mismatch is permanent (the file will not become this
/// run's by waiting), so the caller escalates for triage instead
/// of retrying it.
fn check_revoke_run_id(
    file: &HandoverFile,
    expected_run_id: &str,
    live: &Path,
) -> Result<(), RevokeError> {
    if file.run_id == expected_run_id {
        return Ok(());
    }
    Err(RevokeError::Permanent(format!(
        "handover file {} names run {} but the expected run is {}",
        live.display(),
        file.run_id,
        expected_run_id
    )))
}

/// The terminal outcome for a handover file as it stands: only
/// watcher-confirmed terminal state counts — `completed` (or
/// `collected`, which the daemon only writes after `completed`)
/// reports completed, a watcher-stopped run reports failed. A
/// completion file present with any other state proves nothing:
/// the watcher marks `completed` only once the verdict sidecar
/// lands too, so a run awaiting its delegate still shows a
/// completion file with a pre-completed state, and the sidecar
/// may belong to another run entirely — this helper never reads
/// it, so it cannot check its run id. Anything else is still
/// revocable.
fn terminal_revoke_outcome(file: &HandoverFile) -> Option<RevokeOutcome> {
    if file.state == HANDOVER_STATE_COMPLETED || file.state == HANDOVER_STATE_COLLECTED {
        return Some(RevokeOutcome::Completed);
    }
    if file.state == HANDOVER_STATE_FAILED {
        return Some(RevokeOutcome::Failed);
    }
    None
}

/// Re-read the live handover file and re-run the terminal guard
/// on the fresh read: a completion landing between the first read
/// and the revoke mutation no longer parks the file — the sidecar
/// is unattested until the watcher marks the pair `completed`,
/// so the revoke proceeds and the outcome reports the revoke —
/// and a claim landing in the same window must be observed — a
/// claimed file is revoked, never removed as unclaimed. A watcher
/// `failed` landing in the same window parks too: the failure is
/// collect's crash path, not a revoke.
/// A vanished file is already gone; a parse failure is permanent
/// (the file will not un-malform itself), any other read failure
/// is transient, so the file stays for the next cycle.
fn recheck_revoke_target(
    path: &Path,
    expected_run_id: &str,
) -> Result<RecheckedRevoke, RevokeError> {
    let (live, text) = match read_live_handover(path) {
        Ok(found) => found,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RecheckedRevoke::Gone);
        }
        Err((_, e)) => {
            let message = e.to_string();
            return Err(if permanent_read_failure(&message) {
                RevokeError::Permanent(message)
            } else {
                RevokeError::Transient(message)
            });
        }
    };
    let file: HandoverFile = serde_json::from_str(&text).map_err(|e| {
        RevokeError::Permanent(format!(
            "cannot parse handover file {}: {e}",
            live.display()
        ))
    })?;
    check_revoke_run_id(&file, expected_run_id, &live)?;
    if let Some(outcome) = terminal_revoke_outcome(&file) {
        return Ok(RecheckedRevoke::Park(outcome));
    }
    let mtime = std::fs::metadata(&live).and_then(|m| m.modified()).ok();
    Ok(RecheckedRevoke::Proceed(RecheckedFile {
        live,
        file: Box::new(file),
        text,
        mtime,
    }))
}

/// The read-only revoke eligibility of a handover file: the
/// same read and terminal guard `revoke_handover_file` applies
/// before mutating, without the trash sweep or the write — a
/// dry-run takeover check reports a completed, failed, or
/// unreadable handover like the live revoke, while the file
/// stays untouched. Returns the terminal outcome when the file
/// parks for collect (`Completed`, `Failed`) or is already gone,
/// and `None` when the file is revocable.
pub fn inspect_handover_for_revoke(
    path: &Path,
    expected_run_id: &str,
) -> Result<Option<RevokeOutcome>, RevokeError> {
    let (live, text) = match read_live_handover(path) {
        Ok(found) => found,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Some(RevokeOutcome::Gone));
        }
        Err((_, e)) => {
            // The bounded reader's error already names the file
            // and the failure; re-adding the prefix would double it.
            let message = e.to_string();
            return Err(if permanent_read_failure(&message) {
                RevokeError::Permanent(message)
            } else {
                RevokeError::Transient(message)
            });
        }
    };
    let file: HandoverFile = serde_json::from_str(&text).map_err(|e| {
        RevokeError::Permanent(format!(
            "cannot parse handover file {}: {e}",
            live.display()
        ))
    })?;
    check_revoke_run_id(&file, expected_run_id, &live)?;
    Ok(terminal_revoke_outcome(&file))
}

/// The outcome a live revoke would report, computed read-only:
/// the preview twin of `revoke_handover_file` for a shadow
/// namespace, which must reach the same park/clear/escalate
/// decision without touching the retained live handover. A
/// terminal or gone file reports as the revoke does; a still
/// `requested` file at its recorded path would be removed; any
/// other revocable file would be revoked, with the completion
/// sidecar state naming the variant exactly as the post-revoke
/// recheck does. Nothing is written, removed, or swept.
pub fn preview_revoke_outcome(
    path: &Path,
    expected_run_id: &str,
) -> Result<RevokeOutcome, RevokeError> {
    if let Some(outcome) = inspect_handover_for_revoke(path, expected_run_id)? {
        return Ok(outcome);
    }
    let (live, text) = match read_live_handover(path) {
        Ok(found) => found,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RevokeOutcome::Gone);
        }
        Err((_, e)) => {
            let message = e.to_string();
            return Err(if permanent_read_failure(&message) {
                RevokeError::Permanent(message)
            } else {
                RevokeError::Transient(message)
            });
        }
    };
    let file: HandoverFile = serde_json::from_str(&text).map_err(|e| {
        RevokeError::Permanent(format!(
            "cannot parse handover file {}: {e}",
            live.display()
        ))
    })?;
    check_revoke_run_id(&file, expected_run_id, &live)?;
    if let Some(outcome) = terminal_revoke_outcome(&file) {
        return Ok(outcome);
    }
    if live.as_path() == path && file.state == HANDOVER_STATE_REQUESTED {
        return Ok(RevokeOutcome::Removed);
    }
    Ok(match completion_sidecar_state(&live, &file) {
        CompletionSidecar::Present => RevokeOutcome::RevokedWithCompletion,
        CompletionSidecar::Unusable => RevokeOutcome::RevokedWithUnusableCompletion,
        CompletionSidecar::Absent => RevokeOutcome::Revoked,
    })
}

/// Whether the run behind a handover file is confirmed terminal
/// for worktree cleanup: the watcher attested the stop for the
/// run being cleaned — the file at `path` names `run_id` and
/// reads `completed`, `collected`, or `failed` — or the file is
/// gone (never claimed, or removed as unclaimed — no worker can
/// exist). A completion sidecar proves nothing on its own:
/// anything else — `requested`, claimed, or `revoked` — proves
/// only that the daemon published the revoke; the watcher may
/// not have observed it yet and the worker may still be
/// mid-build, so the build cache must stay. A file naming
/// another run proves nothing about this one either: a stale or
/// replaced file must never delete a live run's cache. An
/// unreadable file proves nothing either: fail closed and keep
/// the cache. This is the shared terminality oracle for the
/// spawn-clearing funnel (see `Queue::clear_spawn_for`) and the
/// deferred-cleanup sweep (see
/// `Queue::sweep_pending_target_cleanups`): both decide from the
/// file, never from the revoke call's outcome — a completion
/// landing after the revoke is caught by the clear's own
/// re-check, so a late completion only delays the cleanup,
/// never races it.
pub(crate) fn run_worktree_cleanup_safe(path: &Path, run_id: &str) -> bool {
    let text = match read_live_handover(path) {
        Ok((_, text)) => text,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    let Ok(file) = serde_json::from_str::<HandoverFile>(&text) else {
        return false;
    };
    if file.run_id != run_id {
        return false;
    }
    matches!(
        terminal_revoke_outcome(&file),
        Some(RevokeOutcome::Completed) | Some(RevokeOutcome::Failed)
    )
}

#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_RECEIPT_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// A visible receipt can still be an unsynced rename from an earlier cycle.
fn sync_receipt_dir(receipt: &Path) -> Result<(), RevokeError> {
    let parent = receipt
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(parent)
        .and_then(|dir| {
            #[cfg(test)]
            if FAIL_RECEIPT_SYNC.replace(false) {
                return Err(std::io::Error::other("injected receipt sync failure"));
            }
            dir.sync_all()
        })
        .map_err(|e| {
            RevokeError::Transient(format!("cannot sync handover directory {parent:?}: {e}"))
        })
}

pub(crate) fn remove_cancel_receipt(
    path: &Path,
    matches: impl Fn(&HandoverFile) -> bool,
) -> Result<(), RevokeError> {
    let receipt = path.with_extension("cancelled");
    let text = match read_bounded_handover(&receipt) {
        Ok(text) => text,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return sync_receipt_dir(&receipt);
        }
        Err((_, e)) => return Err(RevokeError::Transient(e.to_string())),
    };
    let file: HandoverFile =
        serde_json::from_str(&text).map_err(|e| RevokeError::Permanent(e.to_string()))?;
    if !matches(&file) || file.state != HANDOVER_STATE_REQUESTED {
        return Err(RevokeError::Permanent(
            "conflicting cancellation receipt".into(),
        ));
    }
    std::fs::remove_file(&receipt).map_err(|e| RevokeError::Transient(e.to_string()))?;
    sync_receipt_dir(&receipt)
}

pub(crate) const OPERATOR_CANCELLATION_REASON: &str = "operator cancellation";

pub(crate) fn cancel_matching_handover(
    path: &Path,
    expected_run_id: &str,
    matches: impl Fn(&HandoverFile) -> bool,
) -> Result<RevokeOutcome, RevokeError> {
    // Moving the request out of the watcher's namespace *is* the receipt.
    // Keep it outside the trash sweep across a crash before the queue save.
    let receipt = path.with_extension("cancelled");
    let fresh = match recheck_revoke_target(path, expected_run_id)? {
        RecheckedRevoke::Gone => {
            let text = read_bounded_handover(&receipt)
                .map_err(|(_, e)| RevokeError::Transient(e.to_string()))?;
            let file: HandoverFile =
                serde_json::from_str(&text).map_err(|e| RevokeError::Permanent(e.to_string()))?;
            if matches(&file) && file.state == HANDOVER_STATE_REQUESTED {
                if !matches!(
                    completion_sidecar_state(path, &file),
                    CompletionSidecar::Absent
                ) {
                    restore_removed_handover(&receipt, path)?;
                    sync_receipt_dir(path)?;
                    return Err(RevokeError::Transient(
                        "restored request for watcher attestation".into(),
                    ));
                }
                sync_receipt_dir(&receipt)?;
                return Ok(RevokeOutcome::Removed);
            }
            return Err(RevokeError::Permanent(
                "unconfirmed cancellation receipt".into(),
            ));
        }
        RecheckedRevoke::Park(outcome) => return Ok(outcome),
        RecheckedRevoke::Proceed(fresh) => fresh,
    };
    if matches(&fresh.file) && fresh.file.state == HANDOVER_STATE_REVOKED {
        return Ok(RevokeOutcome::Revoked);
    }
    if !matches(&fresh.file)
        || fresh.file.state != HANDOVER_STATE_REQUESTED
        || fresh.live == receipt
    {
        return Err(RevokeError::Permanent(
            "handover identity or state changed".into(),
        ));
    }
    // restore_removed_handover can link the request back but fail to
    // unlink its receipt. Never discard a conflicting or unreadable copy.
    match read_bounded_handover(&receipt) {
        Ok(text) if text == fresh.text => {
            std::fs::remove_file(&receipt).map_err(|e| RevokeError::Transient(e.to_string()))?;
            sync_receipt_dir(&receipt)?;
        }
        Ok(_) => {
            return Err(RevokeError::Permanent(
                "conflicting cancellation receipt".into(),
            ));
        }
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err((_, e)) => return Err(RevokeError::Transient(e.to_string())),
    }
    let result = if fresh.live == path {
        remove_unclaimed_handover(fresh, Some(&receipt))?
    } else {
        revoke_fresh_file(path, fresh, expected_run_id, OPERATOR_CANCELLATION_REASON)?
    };
    match result {
        RevokeAttempt::Done(outcome) => Ok(outcome),
        RevokeAttempt::Changed => Err(RevokeError::Transient("handover changed".into())),
    }
}

pub fn revoke_handover_file(
    path: &Path,
    expected_run_id: &str,
    reason: &str,
) -> Result<RevokeOutcome, RevokeError> {
    // A persistently failing unlink leaves one moved-aside file
    // per cycle: sweep the handover dir for stale trash on
    // every revoke, before anything else.
    if let Some(dir) = path.parent() {
        sweep_revoke_trash(dir);
    }
    if let Some(outcome) = inspect_handover_for_revoke(path, expected_run_id)? {
        return Ok(outcome);
    }
    // The guard above was checked on the first read; re-check it
    // on a fresh read before mutating anything, and retry the
    // whole re-check when the file moves under us — a claim
    // landing between the re-check and the removal is observed on
    // the next pass instead of removing a claimed file, and a
    // completion landing between the re-check and the mutation is
    // caught by the post-write re-read, which reports the
    // watcher's outcome instead of restoring pre-revoke bytes.
    for _ in 0..REVOKE_RECHECK_ATTEMPTS {
        match recheck_revoke_target(path, expected_run_id)? {
            RecheckedRevoke::Park(outcome) => return Ok(outcome),
            RecheckedRevoke::Gone => return Ok(RevokeOutcome::Gone),
            RecheckedRevoke::Proceed(fresh) => {
                match revoke_fresh_file(path, fresh, expected_run_id, reason)? {
                    RevokeAttempt::Done(outcome) => return Ok(outcome),
                    RevokeAttempt::Changed => continue,
                }
            }
        }
    }
    Err(RevokeError::Transient(format!(
        "handover file {} kept changing while revoking; retrying next cycle",
        path.display()
    )))
}

/// The outcome of one revoke attempt on a freshly re-checked file: the
/// revoke is done, or the file changed under the attempt and the caller
/// re-checks and retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevokeAttempt {
    Done(RevokeOutcome),
    Changed,
}

/// Classify a guarded-write failure: a guard refusal naming an
/// over-cap or non-regular target is permanent (the file will
/// not become readable by waiting); any other failure — the tmp
/// file, the rename, a transient read — is transient.
fn classify_guard_error(result: Result<bool, String>) -> Result<bool, RevokeError> {
    result.map_err(|message| {
        if permanent_read_failure(&message) {
            RevokeError::Permanent(message)
        } else {
            RevokeError::Transient(message)
        }
    })
}

/// Mutate the freshly re-checked file: remove it when it is still
/// `requested` at its recorded path (no worker exists to close), or
/// write `revoked` into it through the guarded write. The decision
/// the mutation publishes is final: the write arm re-reads the
/// handover after the write lands and reports what the watcher
/// wrote since — `completed` or `failed` stands as the watcher
/// left it, a completion file that appeared since reports the
/// revoke instead: the sidecar is unattested until the watcher
/// marks the pair `completed`, so the outcome is `Revoked` when
/// no sidecar is present and `RevokedWithCompletion` when one
/// is, and reclaim parks the latter with its spawn record rather
/// than filing an untrusted verdict for collect — and nothing is
/// ever restored. A restore would rewrite history the watcher may
/// already have acted on (it closes the worker on sight of
/// `revoked`).
fn revoke_fresh_file(
    path: &Path,
    mut fresh: RecheckedFile,
    expected_run_id: &str,
    reason: &str,
) -> Result<RevokeAttempt, RevokeError> {
    if fresh.live.as_path() == path && fresh.file.state == HANDOVER_STATE_REQUESTED {
        return remove_unclaimed_handover(fresh, None);
    }
    // Mutate through the box, not out of it: the post-write
    // re-read below still borrows the parsed file for its path.
    let new_text = {
        let file = &mut *fresh.file;
        file.revoked = Some(reason.to_string());
        file.state = HANDOVER_STATE_REVOKED.to_string();
        serde_json::to_string_pretty(&*file).map_err(|e| {
            RevokeError::Transient(format!(
                "cannot serialize handover file {}: {e}",
                fresh.live.display()
            ))
        })?
    };
    let written = classify_guard_error(atomic_write_if_unchanged_private(
        &fresh.live,
        &new_text,
        fresh.mtime,
        Some(hash_bytes(fresh.text.as_bytes())),
        Some(MAX_COMPLETION_FILE_BYTES),
    ))?;
    if !written {
        return Ok(RevokeAttempt::Changed);
    }
    recheck_after_revoke(path, expected_run_id)
}

/// True when `run_id` is one plain path component: non-empty,
/// no separator, and neither `.` nor `..`. A `.`/`..` id would
/// widen a `work/<run id>` boundary back to the shared
/// directory it is meant to narrow — `work/..` collapses to
/// the handover dir itself — so it is malformed here even
/// though it names a directory. Both confined lookups that
/// turn a run id into a path component share this guard.
fn is_plain_run_id(run_id: &str) -> bool {
    !run_id.is_empty()
        && run_id != "."
        && run_id != ".."
        && !run_id.contains('/')
        && !run_id.contains('\\')
}

/// Resolve `.` and `..` in a path lexically, without touching
/// the filesystem: `..` drops the previous normal component,
/// and at the root it is a no-op, matching how the kernel
/// resolves the path. A relative path with nothing left to
/// drop keeps the `..`, so an escape above its base stays
/// visible instead of silently collapsing.
fn normalize_path_lexically(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                // Drop only a normal component: `pop` reports
                // success for a trailing `..` too, so popping
                // blind would eat every second leading `..`
                // and hide an escape above the base.
                match out.components().next_back() {
                    Some(Component::Normal(_)) => {
                        out.pop();
                    }
                    Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                    _ => {
                        out.push("..");
                    }
                }
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// What the run-confined metadata lookup found at the recorded
/// completion path: the shared verdict both sidecar probes
/// read, so a path the daemon must not trust never lends its
/// existence — or its age — to the park/escalate decision.
enum ConfinedCompletion {
    /// No file at the confined path: the sidecar is absent.
    Absent,
    /// The recorded path names something that is not this
    /// run's completion — an existing file outside the run's
    /// work directory, a non-regular file, or a path the walk
    /// cannot resolve with anything at it: unusable, never a
    /// sidecar — the caller escalates it for triage instead of
    /// parking on it. A path with nothing at it is absent, not
    /// unusable.
    Unusable,
    /// A regular file inside the run's work directory,
    /// with the metadata the age probe bounds the window from.
    Present(std::fs::Metadata),
}

/// The metadata of the completion file the handover file
/// names, confined to this run's work directory —
/// `work/<expected run id>` below the handover directory
/// holding the live handover file. The handover directory
/// alone is not the boundary: it is shared by every run, so a
/// recorded path naming a sibling run's completion
/// (`work/<other run id>/completion.json`) would stay inside
/// it and lend another run's file and mtime to this run's
/// park/escalate decision. An absolute path outside the run's
/// work directory, or a relative path escaping it via `..`,
/// never names a sidecar for this run — an existing file there
/// is unusable, a missing path is absent — because the
/// watcher-written path is not trusted to stay inside the run.
/// The confinement is by resolution, not by spelling:
/// the anchor is opened once and pinned by its fd, then every
/// component below it is opened without following symlinks,
/// so a symlinked parent escapes nothing and the verdict
/// comes from `fstat` on the opened file, not from the path
/// that named it. The anchor itself carries no `O_NOFOLLOW`:
/// an operator-symlinked handover dir is legitimate
/// configuration, the same as the data-dir anchor in
/// `remove_run_worktree_target_confined` — the boundary starts
/// below it. A missing component reads as absent; any other
/// failure — a symlink at any depth, a non-directory in the
/// way, a refusal to open — reads as unusable. The final open
/// is nonblocking, so a FIFO at the completion path reads as
/// unusable instead of blocking the open forever. An empty
/// recorded path reads as absent, like before: resolving it
/// against the run directory yields the directory itself. A
/// non-UTF-8 or NUL-bearing component reads as unusable. A
/// walk failure that is not a missing component — a symlink
/// at any depth, a non-directory in the way — falls back to
/// the spelled path's existence: nothing there reads as
/// absent, something there as unusable. The fallback never
/// returns a present verdict and never lends metadata, so a
/// symlinked parent still supplies neither existence nor age.
/// On non-Unix the lookup falls back to `symlink_metadata`
/// on the normalized confined path, which cannot see a
/// symlinked parent — the same platform limitation the
/// confined probe had before it was dropped. The per-run
/// binding above it is lexical, so it holds on every
/// platform; only the no-follow walk itself is Unix-only.
fn confined_completion_metadata(
    live: &Path,
    expected_run_id: &str,
    completion_path: &str,
) -> ConfinedCompletion {
    if completion_path.is_empty() {
        return ConfinedCompletion::Absent;
    }
    let Some(run_dir) = live.parent() else {
        return ConfinedCompletion::Absent;
    };
    let run_dir = normalize_path_lexically(run_dir);
    if run_dir.as_os_str().is_empty() {
        // No directory to confine to: the handover file has
        // no parent to hold the completion inside of. A
        // relative live path whose parent normalizes to empty
        // ("." or a bare filename) reads as absent too — the
        // check fails closed, and production paths are
        // absolute.
        return ConfinedCompletion::Absent;
    }
    // The run id is one plain component of the boundary:
    // a separator, `.`, or `..` in it would widen
    // `work/<run id>` the same way the shared handover dir
    // did, so a malformed id reads as unusable — the lookup
    // attributes nothing — instead of lending a file to the
    // decision. Production ids are UUIDs and the fixtures use
    // `run-N`.
    if !is_plain_run_id(expected_run_id) {
        return ConfinedCompletion::Unusable;
    }
    let run_workdir = normalize_path_lexically(&run_dir.join("work").join(expected_run_id));
    let completion = Path::new(completion_path);
    let completion = if completion.is_absolute() {
        completion.to_path_buf()
    } else {
        run_dir.join(completion)
    };
    let completion = normalize_path_lexically(&completion);
    if !completion.starts_with(&run_workdir) {
        // An absolute path outside this run's work directory,
        // or a relative path escaping it via `..` — including
        // a sibling run's completion below `work/` — is never
        // a sidecar for this run — but only unusable when
        // something is actually there. A missing outside path
        // reads as absent, like before: the revoke proceeds
        // instead of escalating on nothing, and no age is lent
        // to a window for a file that does not exist. The stat
        // below only tells existence from absence: an existing
        // outside file is unusable whatever it is, and its
        // metadata is never read.
        return match std::fs::symlink_metadata(&completion) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfinedCompletion::Absent,
            _ => ConfinedCompletion::Unusable,
        };
    }
    let Ok(relative) = completion.strip_prefix(&run_dir) else {
        return ConfinedCompletion::Unusable;
    };
    if relative.as_os_str().is_empty() {
        // The recorded path names the run directory itself.
        return ConfinedCompletion::Absent;
    }
    #[cfg(unix)]
    {
        confined_completion_metadata_unix(&run_dir, relative)
    }
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(&completion) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfinedCompletion::Absent,
            Err(_) => ConfinedCompletion::Unusable,
            Ok(metadata) if metadata.is_file() => ConfinedCompletion::Present(metadata),
            Ok(_) => ConfinedCompletion::Unusable,
        }
    }
}

/// The Unix half of `confined_completion_metadata`: walk
/// `relative` below the handover directory with `openat` —
/// `relative` is `work/<run id>/completion.json`, so the walk
/// opens `work` and the run directory itself without
/// following symlinks before the final component, which it
/// opens without following one either — the same confinement as
/// `confined_regular_file` had before it was dropped, but
/// returning the opened file's metadata instead of a bool,
/// so the age probe bounds the window from the same lookup
/// the presence probe reads. The opens go through rustix, not
/// raw libc: this crate forbids `unsafe` code, and the safe
/// wrapper is what buys `openat` here. A missing component
/// reads as absent; any other failure falls back to the
/// spelled path's existence (see `confined_walk_fallback`),
/// so only something actually there reads as unusable.
/// What the confined walk could not resolve means: the walk
/// fails closed on any component it cannot open without
/// following a symlink, but a failure alone proves nothing
/// about whether a sidecar exists — a symlink at an
/// intermediate component fails the open even when the file
/// below it is missing. The spelled path settles only that:
/// nothing there reads as absent, something there as
/// unusable. It never returns a present verdict and its
/// metadata is never read, so the fallback cannot lend an
/// unrelated file's existence or age to the decision.
#[cfg(unix)]
fn confined_walk_fallback(run_dir: &Path, relative: &Path) -> ConfinedCompletion {
    match std::fs::symlink_metadata(run_dir.join(relative)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfinedCompletion::Absent,
        _ => ConfinedCompletion::Unusable,
    }
}

#[cfg(unix)]
fn confined_completion_metadata_unix(run_dir: &Path, relative: &Path) -> ConfinedCompletion {
    use rustix::fd::AsFd as _;
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Component;
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => parts.push(name),
            Component::CurDir => {}
            _ => return ConfinedCompletion::Unusable,
        }
    }
    let Some((last, parents)) = parts.split_last() else {
        return ConfinedCompletion::Absent;
    };
    let run_dir_c = match std::ffi::CString::new(run_dir.as_os_str().as_bytes()) {
        Ok(path) => path,
        Err(_) => return ConfinedCompletion::Unusable,
    };
    let mut dir = match rustix::fs::open(
        run_dir_c.as_c_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(e) if e == rustix::io::Errno::NOENT => return ConfinedCompletion::Absent,
        Err(_) => return confined_walk_fallback(run_dir, relative),
    };
    for parent in parents {
        let name = match std::ffi::CString::new(parent.as_bytes()) {
            Ok(name) => name,
            Err(_) => return ConfinedCompletion::Unusable,
        };
        match open_subdir_nofollow(&dir.as_fd(), name.as_c_str()) {
            Ok(next) => dir = next,
            Err(e) if e == rustix::io::Errno::NOENT => return ConfinedCompletion::Absent,
            Err(_) => return confined_walk_fallback(run_dir, relative),
        }
    }
    let name = match std::ffi::CString::new(last.as_bytes()) {
        Ok(name) => name,
        Err(_) => return ConfinedCompletion::Unusable,
    };
    // The final open carries `O_NONBLOCK`: a FIFO at the
    // completion path would block forever on open. The
    // intermediates need none — `O_DIRECTORY` already fails
    // them on non-directories.
    let file = match rustix::fs::openat(
        &dir,
        name.as_c_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(file) => file,
        Err(e) if e == rustix::io::Errno::NOENT => return ConfinedCompletion::Absent,
        Err(_) => return confined_walk_fallback(run_dir, relative),
    };
    match std::fs::File::from(file).metadata() {
        Ok(metadata) if metadata.is_file() => ConfinedCompletion::Present(metadata),
        Ok(_) => ConfinedCompletion::Unusable,
        Err(_) => ConfinedCompletion::Unusable,
    }
}

/// What sits at the handover file's recorded completion path:
/// the worker finished and wrote `completion.json`, but the
/// watcher has not marked the pair `completed` yet, so the
/// sidecar is unattested. A bare existence probe is not enough
/// here: `exists()` follows symlinks and returns true for a
/// directory, so either would park the entry forever on a path
/// that can never become a completion. Only a regular file
/// inside the run's work directory counts as a sidecar — a
/// directory, a symlink, a FIFO, a path the daemon cannot stat,
/// or a path escaping the run's work directory to an existing
/// file is unusable instead, and the caller escalates it for
/// triage rather than parking on it. A missing sidecar reads as
/// absent — including a missing file at an escaping path — and
/// a dangling one is unusable: the link itself stats but is not
/// a regular file. The lookup is shared with the age probe and
/// anchored to the live handover file: `live` is the path
/// actually read, so a claimed handover anchors the same
/// handover directory as the recorded one. The run id comes
/// from the file itself, which the caller already checked
/// against the expected run.
enum CompletionSidecar {
    Absent,
    Present,
    Unusable,
}

fn completion_sidecar_state(live: &Path, file: &HandoverFile) -> CompletionSidecar {
    match confined_completion_metadata(live, &file.run_id, &file.completion_path) {
        ConfinedCompletion::Absent => CompletionSidecar::Absent,
        ConfinedCompletion::Unusable => CompletionSidecar::Unusable,
        ConfinedCompletion::Present(_) => CompletionSidecar::Present,
    }
}

/// Seconds since the unattested completion sidecar at the
/// handover file's recorded path was written: the age the
/// bounded attestation window measures from. `None` when no
/// regular-file sidecar exists at the path — a missing, dangling,
/// unusable, or run-escaping sidecar has no age to bound — and
/// when the file names another run than the expected one: a
/// swapped-in file must not lend its sidecar's age to this run's
/// window. The sidecar is confined to the run's work directory
/// below the handover directory holding the live handover file,
/// the same lookup the presence probe reads. A sidecar dated in
/// the future (clock skew) reads as
/// fresh, never expired. Callers must not bound the attestation
/// window on this age alone: a sidecar whose mtime is refreshed
/// reads fresh again, so the wait is capped by the persisted
/// first revocation time — see
/// `Queue::revoked_sidecar_wait_elapsed_secs`.
pub fn unattested_completion_age_secs(path: &Path, expected_run_id: &str, now: u64) -> Option<u64> {
    let Ok((live, text)) = read_live_handover(path) else {
        return None;
    };
    let Ok(file) = serde_json::from_str::<HandoverFile>(&text) else {
        return None;
    };
    if file.run_id != expected_run_id {
        return None;
    }
    // The age comes from the same run-confined lookup as the
    // presence probe: a sidecar outside the run's work
    // directory, or below a symlinked parent, has no age to
    // bound — an unrelated file must not lend its mtime to this
    // run's window, any more than its existence parks the run.
    let ConfinedCompletion::Present(metadata) =
        confined_completion_metadata(&live, expected_run_id, &file.completion_path)
    else {
        return None;
    };
    let mtime = metadata
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    Some(now.saturating_sub(mtime))
}

/// Re-read the handover after the `revoked` write landed and
/// settle the outcome from what the watcher wrote since: a
/// `completed` or `failed` state stands as the watcher left it,
/// a completion file that appeared since reports the revoke, not
/// the completion — the sidecar is unattested until the watcher
/// marks the pair `completed`, so a revoked file carrying one
/// reports `RevokedWithCompletion` and the caller keeps its
/// collect path instead of filing an untrusted verdict for
/// collect — and a `revoked` file without one is a clean revoke
/// either way. The `revoked` bytes stay as published: the daemon
/// never rewrites history it already showed the watcher. A
/// non-terminal state the watcher wrote over the revoked bytes
/// is a change: the caller re-checks and retries. A file that
/// vanished since the write is already gone.
fn recheck_after_revoke(path: &Path, expected_run_id: &str) -> Result<RevokeAttempt, RevokeError> {
    match read_live_handover(path) {
        Ok((live, text)) => {
            let file: HandoverFile = serde_json::from_str(&text).map_err(|e| {
                RevokeError::Permanent(format!(
                    "cannot parse handover file {} after revoking it: {e}",
                    live.display()
                ))
            })?;
            check_revoke_run_id(&file, expected_run_id, &live)?;
            if let Some(outcome) = terminal_revoke_outcome(&file) {
                return Ok(RevokeAttempt::Done(outcome));
            }
            if file.state == HANDOVER_STATE_REVOKED {
                // A completion sidecar on the revoked file means
                // the worker finished but the watcher has not
                // attested the pair yet: the revoke stands, but
                // the caller must keep the collect path — the
                // outcome names the sidecar so the reclaim parks
                // the entry instead of clearing its spawn record
                // for a fresh run. Only a regular file counts: a
                // directory or symlink at the path can never
                // become a completion, so it reports unusable and
                // the caller escalates it for triage instead of
                // parking on it forever.
                let outcome = match completion_sidecar_state(&live, &file) {
                    CompletionSidecar::Present => RevokeOutcome::RevokedWithCompletion,
                    CompletionSidecar::Unusable => RevokeOutcome::RevokedWithUnusableCompletion,
                    CompletionSidecar::Absent => RevokeOutcome::Revoked,
                };
                return Ok(RevokeAttempt::Done(outcome));
            }
            Ok(RevokeAttempt::Changed)
        }
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(RevokeAttempt::Done(RevokeOutcome::Gone))
        }
        Err((_, e)) => {
            let message = e.to_string();
            Err(if permanent_read_failure(&message) {
                RevokeError::Permanent(message)
            } else {
                RevokeError::Transient(message)
            })
        }
    }
}

/// Open a handover file for the removal validation without
/// following symlinks: a symlink at the path proves nothing
/// about the file the fresh read parsed, and a FIFO would block
/// forever on read. The nonblocking flag is for the FIFO case:
/// the open itself must not hang waiting for a writer.
#[cfg(unix)]
fn open_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// The non-Unix open has no no-follow flag: the moved-aside
/// read-back still validates the removed bytes, so a same-path
/// replacement is caught after the move instead of before it.
#[cfg(not(unix))]
fn open_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// The aside path a validated removal moves the handover to
/// before unlinking it: in the same directory (the move stays
/// atomic), unique per attempt, and without a `.json` suffix so
/// no handover scan ever mistakes it for a live file.
fn revoke_trash_path(live: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let stem = live
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("handover");
    live.with_file_name(format!("{stem}.revoke-trash-{pid}-{nanos}"))
}

/// How old a moved-aside handover file must be before the revoke
/// sweep treats it as litter: a revoke attempt renames aside and
/// unlinks within one call, so a file older than this cannot be
/// mid-flight in another revoke.
const REVOKE_TRASH_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

/// The pid and creation nanos baked into a moved-aside name
/// (`{stem}.revoke-trash-{pid}-{nanos}`): `None` when the name
/// is not a revoke-trash name, so the sweep never touches
/// anything else.
fn revoke_trash_stamp(name: &str) -> Option<(u32, u128)> {
    let (_, suffix) = name.rsplit_once(".revoke-trash-")?;
    let (pid, nanos) = suffix.split_once('-')?;
    if pid.is_empty()
        || nanos.is_empty()
        || !pid.bytes().all(|b| b.is_ascii_digit())
        || !nanos.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((pid.parse().ok()?, nanos.parse().ok()?))
}

/// Remove stale moved-aside handover files from `dir`: a
/// persistently failing unlink leaves one `*.revoke-trash-*`
/// file per cycle, and nothing else ever scans those names. A
/// trash file is removed only once it is older than
/// `REVOKE_TRASH_MAX_AGE` — a revoke attempt renames aside and
/// unlinks within one call, so a younger file may still be
/// mid-flight — and only when it is not the sole copy of live
/// bytes: when the live sibling holds different bytes the
/// moved-aside copy is triage evidence for a file the watcher
/// replaced mid-revoke, and it stays; when the sibling is gone
/// the trash goes only when it still holds the `requested`
/// bytes the revoke validated — the move-aside path can crash
/// after moving a replaced file aside and before restoring it,
/// and then the trash holds the watcher's replacement bytes as
/// the only copy, so anything but `requested` stays for triage.
/// Best-effort: an unreadable directory or entry is skipped,
/// and a removal failure is logged loudly and left for the next
/// cycle.
fn sweep_revoke_trash(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some((_pid, nanos)) = revoke_trash_stamp(name) else {
            continue;
        };
        if now_nanos.saturating_sub(nanos) < REVOKE_TRASH_MAX_AGE.as_nanos() {
            continue;
        }
        // Only a regular file is ever a moved-aside handover: a
        // directory or link wearing the name is not ours to
        // remove.
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let trash = entry.path();
        // The live sibling of `{stem}.revoke-trash-...` is
        // `{stem}`: when it holds different bytes the trash is
        // the only copy of the moved-aside file and stays for
        // triage; when it holds the same bytes — the restore
        // already linked it back — the trash is litter. When the
        // sibling is gone the trash is litter only when it still
        // holds the validated `requested` bytes (see the arm
        // below): a crash between the move aside and the restore
        // can leave the replacement bytes there as the only copy.
        let Some((stem, _)) = name.rsplit_once(".revoke-trash-") else {
            continue;
        };
        let Ok(trash_text) = read_bounded_handover(&trash) else {
            continue;
        };
        match read_bounded_handover(&dir.join(stem)) {
            Ok(live_text) => {
                if trash_text != live_text {
                    continue;
                }
            }
            Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
                // The sibling is gone, so the trash is litter
                // only when it still holds the bytes the revoke
                // validated: a `requested` handover. The
                // move-aside path can crash after moving a
                // replaced file aside and before restoring it,
                // and then the trash holds the watcher's
                // replacement bytes as the only copy — anything
                // but `requested` stays for triage.
                let validated = serde_json::from_str::<HandoverFile>(&trash_text)
                    .is_ok_and(|file| file.state == HANDOVER_STATE_REQUESTED);
                if !validated {
                    continue;
                }
            }
            Err(_) => continue,
        }
        if let Err(e) = std::fs::remove_file(&trash) {
            eprintln!(
                "revoke trash file {} could not be removed: {e}; left behind",
                trash.display()
            );
        }
    }
}

/// Why putting a moved handover file back failed: the live
/// path is taken again, or the link itself failed. Either way
/// the moved copy stays where it is for human triage.
enum RestoreMovedError {
    Taken,
    Failed(std::io::Error),
}

/// Put a moved handover file back at its live path without
/// clobbering a file written there since the move: the link
/// lands only while the live path is still absent, and the
/// moved name is unlinked after the link lands.
fn restore_moved_handover(moved: &Path, live: &Path) -> Result<(), RestoreMovedError> {
    // No stat pre-check: a non-NotFound stat error must not read
    // as "path taken" when the path is not taken at all.
    // The link attempt itself is the check — `hard_link` fails
    // with EEXIST exactly when the live path is taken again.
    if let Err(e) = std::fs::hard_link(moved, live) {
        return Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
            RestoreMovedError::Taken
        } else {
            RestoreMovedError::Failed(e)
        });
    }
    if let Err(e) = std::fs::remove_file(moved) {
        // The file is back at its live path; only the moved
        // name litters, so say so loudly instead of escalating
        // a restored file.
        eprintln!(
            "handover file {} put back at {} but the moved-aside copy could not be removed: {e}; the moved-aside copy is left behind",
            moved.display(),
            live.display()
        );
    }
    Ok(())
}

/// Put a moved-aside handover file back at its recorded path:
/// the moved bytes were not the validated ones (the watcher
/// replaced the path before the move), so the file belongs back.
/// The link lands only while the recorded path is still absent:
/// `hard_link` fails when the destination exists, so a file the
/// watcher wrote there since the move stands, and the moved file
/// is left for human triage instead of overwriting it — a rename
/// would clobber it. The trash name is unlinked after the link
/// lands; the file then lives only at its recorded path.
fn restore_removed_handover(trash: &Path, live: &Path) -> Result<RevokeAttempt, RevokeError> {
    match restore_moved_handover(trash, live) {
        Ok(()) => Ok(RevokeAttempt::Changed),
        Err(RestoreMovedError::Taken) => {
            eprintln!(
                "handover file {} replaced while revoking; moved-aside copy {} left for human triage",
                live.display(),
                trash.display()
            );
            Err(RevokeError::Permanent(format!(
                "handover file {} changed while revoking and the recorded path is taken again; moved-aside copy {} left for human triage",
                live.display(),
                trash.display()
            )))
        }
        Err(RestoreMovedError::Failed(e)) => Err(RevokeError::Permanent(format!(
            "cannot put moved-aside handover file {} back at {}: {e}; left for human triage",
            trash.display(),
            live.display()
        ))),
    }
}

/// Remove a freshly re-checked `requested` file at its recorded
/// path: no worker exists to close, so the file goes instead of
/// carrying `revoked`. The removal is validated, not blind: the
/// file is opened without following symlinks and its mtime and
/// content hash are compared against the fresh read, so a claim
/// or watcher rewrite landing between the re-check and the
/// removal is observed instead of deleting the watcher's file.
/// The validated bytes are then moved aside by rename — the one
/// atomic step — and the moved file is read back and compared
/// before it is unlinked, so a replacement landing between the
/// validation and the move is caught after the fact: the moved
/// file is put back when the recorded path is still absent, and
/// left for triage when the path is taken again. A completion
/// file that appeared since the re-check changes nothing: the
/// sidecar is unattested until the watcher marks the pair
/// `completed`, so the outcome reports removed and reclaim
/// requeues a fresh run instead of parking an untrusted verdict
/// for collect — the file stays gone, and the next cycle sees
/// the handover as gone.
fn remove_unclaimed_handover(
    fresh: RecheckedFile,
    receipt: Option<&Path>,
) -> Result<RevokeAttempt, RevokeError> {
    // Validate the opened file against the fresh read: the
    // claim rename moves the recorded path away, and a watcher
    // rewrite replaces its bytes — either must read as a change,
    // never as a removal of the watcher's file.
    let opened = match open_no_follow(&fresh.live) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RevokeAttempt::Changed);
        }
        Err(e) if is_symlink_loop(&e) => {
            // A symlink loop is a non-regular file like the
            // re-check read refuses: permanent, not a transient
            // open failure.
            return Err(RevokeError::Permanent(format!(
                "cannot open handover file {} for removal: not a regular file",
                fresh.live.display()
            )));
        }
        Err(e) => {
            return Err(RevokeError::Transient(format!(
                "cannot open handover file {} for removal: {e}",
                fresh.live.display()
            )));
        }
    };
    let opened_meta = opened.metadata().map_err(|e| {
        RevokeError::Transient(format!(
            "cannot read metadata for handover file {}: {e}",
            fresh.live.display()
        ))
    })?;
    if !opened_meta.is_file() {
        return Err(RevokeError::Permanent(format!(
            "cannot remove handover file {}: not a regular file",
            fresh.live.display()
        )));
    }
    if fresh.mtime != opened_meta.modified().ok() {
        return Ok(RevokeAttempt::Changed);
    }
    let mut bytes = Vec::new();
    {
        use std::io::Read as _;
        opened
            .take(MAX_COMPLETION_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| {
                RevokeError::Transient(format!(
                    "cannot read handover file {} for removal: {e}",
                    fresh.live.display()
                ))
            })?;
    }
    if hash_bytes(&bytes) != hash_bytes(fresh.text.as_bytes()) {
        return Ok(RevokeAttempt::Changed);
    }
    // Move the validated bytes aside by rename — the one atomic
    // step — then read the moved file back before unlinking it:
    // a replacement landing between the validation and the move
    // is caught here, after the fact, and put back. A file that
    // vanished instead retries the loop: the re-check reports
    // it gone.
    let trash = receipt
        .map(Path::to_owned)
        .unwrap_or_else(|| revoke_trash_path(&fresh.live));
    if let Err(e) = std::fs::rename(&fresh.live, &trash) {
        if e.kind() == std::io::ErrorKind::NotFound {
            // The file vanished under the move — the watcher
            // archived it, or a concurrent revoke removed it.
            // Retry the loop: the re-check reads it as gone
            // instead of aborting the revoke as transient.
            return Ok(RevokeAttempt::Changed);
        }
        return Err(RevokeError::Transient(format!(
            "cannot move handover file {} aside for removal: {e}",
            fresh.live.display()
        )));
    }
    match read_bounded_handover(&trash) {
        Ok(trash_text) => {
            if hash_bytes(trash_text.as_bytes()) != hash_bytes(fresh.text.as_bytes()) {
                return restore_removed_handover(&trash, &fresh.live);
            }
            if let Some(receipt) = receipt {
                if !matches!(
                    completion_sidecar_state(&fresh.live, &fresh.file),
                    CompletionSidecar::Absent
                ) {
                    return restore_removed_handover(&trash, &fresh.live);
                }
                sync_receipt_dir(receipt)?;
                return Ok(RevokeAttempt::Done(RevokeOutcome::Removed));
            }
            if let Err(e) = std::fs::remove_file(&trash) {
                return Err(RevokeError::Transient(format!(
                    "cannot remove moved-aside handover file {}: {e}; left for human triage",
                    trash.display()
                )));
            }
            // The sidecar is a separate file: a completion
            // landing between the re-check and this removal
            // leaves a finished run with no handover file at
            // all. The file stays gone — the bytes are never
            // rewritten after a visible removal — and the
            // outcome reports removed, so reclaim requeues a
            // fresh run: the sidecar is unattested (the watcher
            // never marked the pair `completed`), so it cannot
            // park the spawn for a collect that has no file to
            // read.
            Ok(RevokeAttempt::Done(RevokeOutcome::Removed))
        }
        Err((_, e)) => {
            // The moved file cannot be read back: put it back
            // when the recorded path is still absent; when the
            // path is taken again the trash is left for triage.
            eprintln!(
                "cannot read moved-aside handover file {}: {e}; putting it back",
                trash.display()
            );
            restore_removed_handover(&trash, &fresh.live)
        }
    }
}

/// What marking a handover file `collected` does: the run
/// was collected and its file archived under `done/`; a file
/// already gone needs nothing; a file no longer `completed` is
/// left in place — the watcher moved it, and the mark must not
/// clobber the terminal state it moved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkCollectedOutcome {
    Marked,
    Gone,
    NotCompleted,
}

/// The archive path for a collected handover: `done/` beside
/// the live file, under the recorded name — the `.claimed`
/// marker names in-flight work and does not survive into the
/// archive. A file already under `done/` archives to itself.
fn done_handover_path(path: &Path) -> Option<PathBuf> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty())?;
    let name = path.file_name()?.to_str()?;
    let name = match name.strip_suffix(".claimed.json") {
        Some(stem) => format!("{stem}.json"),
        None => name.to_string(),
    };
    if parent.file_name().is_some_and(|dir| dir == "done") {
        return Some(parent.join(name));
    }
    Some(parent.join("done").join(name))
}

/// Sync both directory entries an archive rename moves: the
/// `done/` entry it creates and the live entry it removes.
/// Both syncs run even when the first fails, so a replay only
/// has the failed side left to confirm.
fn sync_archive_dirs(live: &Path, archived: &Path) -> bool {
    let archived_synced = crate::atomic::sync_parent(archived);
    let live_synced = crate::atomic::sync_parent(live);
    archived_synced && live_synced
}

/// Confirm a collected handover already at its archive path:
/// the replay after an archive rename landed but its directory
/// sync failed, or after the pending mark outlived the move.
/// `None` when no archive stands there — the run is gone. An
/// archive naming another run, holding another state, or
/// unreadable errors instead of clearing the mark: the archive
/// is the audit record and a mismatch is triage, not absence.
fn confirm_archived_handover(
    path: &Path,
    run_id: &str,
) -> Option<Result<MarkCollectedOutcome, String>> {
    let archived = done_handover_path(path)?;
    if archived != path {
        let done_dir = archived.parent().expect("archive path has a parent");
        match std::fs::symlink_metadata(done_dir) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Some(Err(format!(
                    "handover archive {} is not a real directory; left for human triage",
                    done_dir.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                return Some(Err(format!(
                    "cannot read handover archive {}: {e}",
                    done_dir.display()
                )));
            }
        }
    }
    let text = match read_bounded_handover(&archived) {
        Ok(text) => text,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err((_, e)) => return Some(Err(e.to_string())),
    };
    let file: HandoverFile = match serde_json::from_str(&text) {
        Ok(file) => file,
        Err(e) => {
            return Some(Err(format!(
                "cannot parse handover file {}: {e}",
                archived.display()
            )));
        }
    };
    if file.run_id != run_id || file.state != HANDOVER_STATE_COLLECTED {
        return Some(Err(format!(
            "archived handover file {} names run {} in state {}, not collected run {run_id}; left for human triage",
            archived.display(),
            file.run_id,
            file.state
        )));
    }
    Some(if sync_archive_dirs(path, &archived) {
        Ok(MarkCollectedOutcome::Marked)
    } else {
        Err("handover directory sync failed".into())
    })
}

/// Move a collected handover at `live` into the `done/`
/// archive beside it, by atomic rename on the same
/// filesystem. The archive dir must be a real directory — a
/// symlink or file standing there refuses and leaves the
/// collected file in place, never archiving through a link
/// out of the handover dir. An archive already standing at
/// the target refuses too: the rename must not clobber the
/// audit record of an earlier collect. The moved file is read
/// back against the collected bytes the caller validated: a
/// watcher transition landing between that validation and
/// the rename is caught after the fact and put back, so the
/// terminal state it moved to stands at the live path instead
/// of being archived as collected.
fn archive_collected_handover(
    live: &Path,
    expected_text: &str,
) -> Result<MarkCollectedOutcome, String> {
    let Some(archived) = done_handover_path(live) else {
        return Err(format!(
            "handover file {} has no archive path; collected file left in place",
            live.display()
        ));
    };
    if archived == live {
        return if crate::atomic::sync_parent(live) {
            Ok(MarkCollectedOutcome::Marked)
        } else {
            Err("handover directory sync failed".into())
        };
    }
    let done_dir = archived.parent().expect("archive path has a parent");
    match std::fs::symlink_metadata(done_dir) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(format!(
                "handover archive {} is not a real directory; collected file {} left in place",
                done_dir.display(),
                live.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(done_dir) {
                Ok(()) => {}
                // A concurrent collect created it first: the
                // re-check below judges what stands there.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    match std::fs::symlink_metadata(done_dir) {
                        Ok(metadata) if metadata.is_dir() => {}
                        _ => {
                            return Err(format!(
                                "handover archive {} is not a real directory; collected file {} left in place",
                                done_dir.display(),
                                live.display()
                            ));
                        }
                    }
                }
                Err(e) => {
                    return Err(format!(
                        "cannot create handover archive {}: {e}; collected file {} left in place",
                        done_dir.display(),
                        live.display()
                    ));
                }
            }
        }
        Err(e) => {
            return Err(format!(
                "cannot read handover archive {}: {e}; collected file {} left in place",
                done_dir.display(),
                live.display()
            ));
        }
    }
    match std::fs::symlink_metadata(&archived) {
        Ok(_) => {
            return Err(format!(
                "archived handover file {} already stands; collected file {} left in place",
                archived.display(),
                live.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot read archived handover file {}: {e}; collected file {} left in place",
                archived.display(),
                live.display()
            ));
        }
    }
    std::fs::rename(live, &archived).map_err(|e| {
        format!(
            "cannot archive collected handover file {} to {}: {e}",
            live.display(),
            archived.display()
        )
    })?;
    let moved_matches = read_bounded_handover(&archived)
        .is_ok_and(|text| hash_bytes(text.as_bytes()) == hash_bytes(expected_text.as_bytes()));
    if !moved_matches {
        return match restore_moved_handover(&archived, live) {
            Ok(()) => Ok(MarkCollectedOutcome::NotCompleted),
            Err(RestoreMovedError::Taken) => Err(format!(
                "handover file {} changed while archiving and the live path is taken again; archived copy {} left for human triage",
                live.display(),
                archived.display()
            )),
            Err(RestoreMovedError::Failed(e)) => Err(format!(
                "cannot put archived handover file {} back at {}: {e}; left for human triage",
                archived.display(),
                live.display()
            )),
        };
    }
    if sync_archive_dirs(live, &archived) {
        Ok(MarkCollectedOutcome::Marked)
    } else {
        Err("handover directory sync failed".into())
    }
}

/// Write `collected` into the handover file at `path` and
/// archive it under `done/`: the daemon's own collect mark,
/// written once the outcome was routed, so the terminal file
/// leaves the claimed scan and a later cycle never collects
/// the run twice. The read goes through the live reader, not
/// the path probe — a claimed directory or FIFO is
/// corruption, and the reader surfaces it as an error instead
/// of routing around it to the recorded path and reporting
/// the run gone. The read is bounded and symlink-safe — an
/// unbounded `read_to_string` would let a watcher-written
/// file of any size (or a symlink out of the handover dir)
/// into the daemon — and the write is atomic and conditional
/// (the guarded write, refusing when the file moved since
/// the read) and preserves every other field. The transition
/// runs out of `completed` as read: a watcher failed/revoked
/// transition that landed before the read is left in place,
/// not clobbered to collected, so the terminal state stands
/// for the watcher — and a transition landing between the
/// read and the write refuses the same way, mapping to
/// `NotCompleted`, instead of clobbering the new terminal
/// state. A file already `collected` at the live path — a
/// replay after the mark landed but the archive or its sync
/// did not — archives on the replay. A live file already
/// gone confirms the archive when one stands for this run,
/// and is otherwise already gone. A malformed file errors:
/// it stays for human triage, never silently deleted. Only
/// the routed tail calls this: crash-pathed runs keep their
/// terminal state, and a cap-stopped run stays parked,
/// unmarked. The mark is bound to `run_id`: a file naming
/// another run is left in place (`NotCompleted`) instead of
/// stamping `collected` onto a run collect never routed —
/// the read here is fresh, so a replacement landing after
/// collect's own read must not be marked.
pub fn mark_handover_collected(path: &Path, run_id: &str) -> Result<MarkCollectedOutcome, String> {
    let (live, text) = match read_live_handover(path) {
        Ok(found) => found,
        Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return match confirm_archived_handover(path, run_id) {
                Some(outcome) => outcome,
                None => Ok(MarkCollectedOutcome::Gone),
            };
        }
        Err((_, e)) => return Err(e.to_string()),
    };
    let mtime = std::fs::metadata(&live).and_then(|m| m.modified()).ok();
    write_collected_mark(&live, &text, mtime, run_id)
}

/// Write `collected` into a handover file read as `text` at
/// `live`, archive it under `done/`, but only while the file
/// still holds that text: the write is conditional on the
/// mtime and content hash the caller read, so a watcher
/// failed/revoked transition landing after the read refuses
/// instead of being clobbered to collected — the caller maps
/// the refusal to `NotCompleted` and leaves the terminal
/// state standing for the watcher. Split from the read so a
/// test can drive the race by sequencing: read, mutate,
/// write. The mark is bound to `run_id`: a file naming
/// another run refuses with `NotCompleted`, like a state
/// move — collect's read verified the run, and this write
/// must not stamp a replacement.
fn write_collected_mark(
    live: &Path,
    text: &str,
    mtime: Option<std::time::SystemTime>,
    run_id: &str,
) -> Result<MarkCollectedOutcome, String> {
    let mut file: HandoverFile = serde_json::from_str(text)
        .map_err(|e| format!("cannot parse handover file {}: {e}", live.display()))?;
    if file.run_id != run_id {
        return Ok(MarkCollectedOutcome::NotCompleted);
    }
    if file.state == HANDOVER_STATE_COLLECTED {
        // A previous mark may be visible even though the
        // archive rename or its directory sync failed: the
        // replay archives the collected file as read.
        return archive_collected_handover(live, text);
    }
    if file.state != HANDOVER_STATE_COMPLETED {
        return Ok(MarkCollectedOutcome::NotCompleted);
    }
    file.state = HANDOVER_STATE_COLLECTED.to_string();
    let new_text = serde_json::to_string_pretty(&file)
        .map_err(|e| format!("cannot serialize handover file {}: {e}", live.display()))?;
    use crate::atomic::GuardedWrite;
    match crate::atomic::atomic_write_guarded_private(
        live,
        &new_text,
        mtime,
        Some(hash_bytes(text.as_bytes())),
        Some(MAX_COMPLETION_FILE_BYTES),
    )? {
        GuardedWrite::Durable => archive_collected_handover(live, &new_text),
        GuardedWrite::Renamed => Err("handover directory sync failed".into()),
        GuardedWrite::Changed => Ok(MarkCollectedOutcome::NotCompleted),
    }
}

/// True when the Muse run behind the handover file at `path`
/// finished with a watcher-attested completion: the watcher
/// marked it `completed` (or `collected`, which the daemon
/// only writes after `completed`). A completion file present
/// with any other state proves nothing: the watcher marks
/// `completed` only once the verdict sidecar lands too, so a
/// run awaiting its delegate still shows a completion file
/// with a pre-completed state, and the sidecar may belong to
/// another run entirely — this helper never reads it. Any
/// unreadable or malformed file reads as unfinished: reclaim
/// proceeds as before, never parked on a file it cannot prove
/// finished. Callers that need the completion bound to one
/// run use `handover_completion_present_for`.
pub fn handover_completion_present(path: &Path) -> bool {
    let Ok((_, text)) = read_live_handover(path) else {
        return false;
    };
    let Ok(file) = serde_json::from_str::<HandoverFile>(&text) else {
        return false;
    };
    file.state == HANDOVER_STATE_COMPLETED || file.state == HANDOVER_STATE_COLLECTED
}

/// True when the Muse run behind the handover file at `path`
/// finished with a watcher-attested completion for `run_id`:
/// the watcher marked it `completed` (or `collected`) and
/// the file names this run. A file naming another run proves
/// nothing about this one: a stale or replaced file must never
/// park a live run for collect. This is the finished predicate
/// for the spawn filters (`QueueEntry::muse_spawn_finished`):
/// reclaim, content-silence escalation, and stale takeover
/// all leave an attested-finished run parked for collect.
pub fn handover_completion_present_for(path: &Path, run_id: &str) -> bool {
    let Ok((_, text)) = read_live_handover(path) else {
        return false;
    };
    let Ok(file) = serde_json::from_str::<HandoverFile>(&text) else {
        return false;
    };
    file.run_id == run_id
        && (file.state == HANDOVER_STATE_COMPLETED || file.state == HANDOVER_STATE_COLLECTED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::{Queue, UpdateKind};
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
            grader_prefix: None,
            muse_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
            external_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
            egress_allowlist: Vec::new(),
        }
    }

    fn external_agent() -> AgentSettings {
        AgentSettings {
            command: "opencode".to_string(),
            model: String::new(),
            container_image: String::new(),
            workdir_root: String::new(),
            max_run_secs: 6 * 60 * 60,
            backend: AgentBackend::External,
            agent: None,
            grader_prefix: Some("skill-changes-review".to_string()),
            muse_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
            external_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
            egress_allowlist: Vec::new(),
        }
    }

    #[test]
    fn watcher_liveness_touch_creates_a_fresh_signal() {
        // The touch is the signal: absent reads as no watcher,
        // present reads as alive, and the path names the backend.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        assert!(!watcher_liveness_fresh(
            &handover_dir,
            AgentBackend::Muse,
            crate::queue::now_unix(),
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
        touch_watcher_liveness(&handover_dir, AgentBackend::Muse).expect("touch liveness");
        assert_eq!(
            watcher_liveness_path(&handover_dir, AgentBackend::Muse),
            handover_dir.join("muse.alive")
        );
        assert!(watcher_liveness_fresh(
            &handover_dir,
            AgentBackend::Muse,
            crate::queue::now_unix(),
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
    }

    #[test]
    fn watcher_liveness_stale_after_the_window() {
        // A touch older than the window is no signal: the
        // watcher stopped reporting.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
        let now = crate::queue::now_unix();
        let stale = std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(now - crate::config::DEFAULT_CLAIM_WINDOW_SECS - 1);
        std::fs::File::open(handover_dir.join("external.alive"))
            .unwrap()
            .set_modified(stale)
            .unwrap();
        assert!(!watcher_liveness_fresh(
            &handover_dir,
            AgentBackend::External,
            now,
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
    }

    #[test]
    fn watcher_liveness_is_per_backend() {
        // One backend's touch never clears another's: a live
        // Muse watcher says nothing about the external watcher.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        touch_watcher_liveness(&handover_dir, AgentBackend::Muse).expect("touch liveness");
        assert!(!watcher_liveness_fresh(
            &handover_dir,
            AgentBackend::External,
            crate::queue::now_unix(),
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
    }

    #[test]
    fn watcher_liveness_touch_does_not_truncate() {
        // The marker's content is meaningless, but the touch must
        // not erase it: a marker another writer is using as its
        // own signal is never truncated away by a touch.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
        let path = handover_dir.join("external.alive");
        std::fs::write(&path, b"keep me").unwrap();
        touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
        assert_eq!(std::fs::read(&path).unwrap(), b"keep me");
        assert!(watcher_liveness_fresh(
            &handover_dir,
            AgentBackend::External,
            crate::queue::now_unix(),
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
    }

    #[test]
    #[cfg(unix)]
    fn watcher_liveness_touch_refuses_a_symlink() {
        // A symlink at the marker path is refused outright: a
        // planted link must not redirect the signal onto another
        // file, and the link's target must stay untouched.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        std::fs::create_dir_all(&handover_dir).unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"victim").unwrap();
        std::os::unix::fs::symlink(&victim, handover_dir.join("external.alive")).unwrap();
        assert!(touch_watcher_liveness(&handover_dir, AgentBackend::External).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        assert!(!watcher_liveness_fresh(
            &handover_dir,
            AgentBackend::External,
            crate::queue::now_unix(),
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
    }

    #[test]
    #[cfg(unix)]
    fn watcher_liveness_touch_refuses_a_fifo() {
        // A FIFO at the marker path is refused — and must never
        // block the open: the open carries `O_NONBLOCK`, so a
        // planted FIFO stalls nothing. Without it this test hangs
        // on the open.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        std::fs::create_dir_all(&handover_dir).unwrap();
        let fifo = handover_dir.join("external.alive");
        // `mkfifo` has no safe std wrapper; the coreutils
        // binary is the way the live-executor tests make one.
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        assert!(touch_watcher_liveness(&handover_dir, AgentBackend::External).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn watcher_liveness_touch_refuses_a_fifo_with_a_reader() {
        // A FIFO with a reader attached: the O_NONBLOCK open
        // succeeds (a reader is present), so only the fstat
        // refuses it — this pins the regular-file check, which
        // the no-reader test cannot reach (its open fails with
        // ENXIO before the fstat runs).
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        std::fs::create_dir_all(&handover_dir).unwrap();
        let fifo = handover_dir.join("external.alive");
        // `mkfifo` has no safe std wrapper; the coreutils
        // binary is the way the live-executor tests make one.
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        // Hold a nonblocking read end open: a reader must be
        // attached before the touch, or the touch's write open
        // fails with ENXIO instead of reaching the fstat.
        use rustix::fs::{Mode, OFlags};
        use std::os::unix::ffi::OsStrExt as _;
        let cpath = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let _reader = rustix::fs::open(
            cpath.as_c_str(),
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let err = touch_watcher_liveness(&handover_dir, AgentBackend::External).unwrap_err();
        assert!(err.contains("not a regular file"), "error was: {err}");
    }

    #[test]
    fn watcher_liveness_touch_refuses_a_non_regular_marker() {
        // A directory at the marker path is not a marker: the
        // touch refuses it instead of following it or replacing
        // it with a file.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        std::fs::create_dir_all(handover_dir.join("external.alive")).unwrap();
        assert!(touch_watcher_liveness(&handover_dir, AgentBackend::External).is_err());
        assert!(handover_dir.join("external.alive").is_dir());
    }

    #[test]
    #[cfg(unix)]
    fn watcher_liveness_fresh_rejects_a_symlink() {
        // A symlinked marker is not a signal even when its target
        // is fresh: the reader reads the link itself, never
        // through it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        std::fs::create_dir_all(&handover_dir).unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"fresh").unwrap();
        std::os::unix::fs::symlink(&target, handover_dir.join("external.alive")).unwrap();
        assert!(!watcher_liveness_fresh(
            &handover_dir,
            AgentBackend::External,
            crate::queue::now_unix(),
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
    }

    #[cfg(unix)]
    #[test]
    fn shadow_handover_dir_symlink_is_refused() {
        // A planted symlink aliasing handover.dry-run onto the
        // live handover dir must not let a dry heartbeat touch
        // live watcher liveness, nor read it as shadow signal.
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("handover");
        touch_watcher_liveness(&live, AgentBackend::Muse).unwrap();
        let shadow = dir.path().join("handover.dry-run");
        std::os::unix::fs::symlink(&live, &shadow).unwrap();
        assert!(touch_watcher_liveness(&shadow, AgentBackend::Muse).is_err());
        assert!(!watcher_liveness_fresh(
            &shadow,
            AgentBackend::Muse,
            crate::queue::now_unix(),
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
    }

    #[test]
    fn watcher_liveness_fresh_rejects_a_far_future_marker() {
        // A far-future mtime is a bad clock, not a live watcher:
        // it would read as fresh forever and suppress the
        // fallback indefinitely, so it reads as no signal.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
        let now = crate::queue::now_unix();
        let far_future = std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(now + crate::config::DEFAULT_CLAIM_WINDOW_SECS + 1);
        std::fs::File::open(handover_dir.join("external.alive"))
            .unwrap()
            .set_modified(far_future)
            .unwrap();
        assert!(!watcher_liveness_fresh(
            &handover_dir,
            AgentBackend::External,
            now,
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
    }

    #[test]
    fn watcher_liveness_fresh_tolerates_clock_skew_within_the_window() {
        // A future mtime inside the window is clock skew between
        // the watcher host and the daemon: the watcher touched it
        // more recently than the daemon's clock believes, so it
        // still reads as fresh.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
        let now = crate::queue::now_unix();
        let skewed = std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(now + crate::config::DEFAULT_CLAIM_WINDOW_SECS - 1);
        std::fs::File::open(handover_dir.join("external.alive"))
            .unwrap()
            .set_modified(skewed)
            .unwrap();
        assert!(watcher_liveness_fresh(
            &handover_dir,
            AgentBackend::External,
            now,
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        ));
    }

    use crate::test_support::factory_plan;

    #[test]
    fn run_worktree_target_removal_keeps_sources() {
        // The spawn-clear cleanup removes the run worktree's
        // build cache and nothing else: the sources stay for
        // forensics, and a missing `target/` is already gone.
        // Only the deletion itself is Unix-gated — without a
        // confined walk the cleanup skips and the target stays,
        // so the sources-kept, missing-target and dry-run pins
        // run on every platform.
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let worktree = muse_worktree_path(&dir, "run-1");
        std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
        std::fs::write(
            worktree.join("target").join("debug").join("foo"),
            "build artifact",
        )
        .unwrap();
        std::fs::create_dir_all(worktree.join("src")).unwrap();
        std::fs::write(worktree.join("Cargo.toml"), "[package]").unwrap();
        remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
        #[cfg(unix)]
        assert!(!worktree.join("target").exists());
        #[cfg(not(unix))]
        assert!(
            worktree.join("target").exists(),
            "without a confined walk the cleanup skips and the target stays"
        );
        assert!(worktree.join("Cargo.toml").exists());
        assert!(worktree.join("src").exists());
        // A missing `target/` is already gone: no panic.
        remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
        // A dry run plans, it never deletes.
        std::fs::create_dir_all(worktree.join("target")).unwrap();
        remove_run_worktree_target(&dir, "run-1", &DryRun::new(true));
        assert!(worktree.join("target").exists());
    }

    #[test]
    fn run_worktree_target_removal_refuses_a_path_run_id() {
        // The worktree component is one literal dirname: a run
        // id naming a path must not escape it. The fixture builds
        // the walk the guard refuses: `worktrees/` and the
        // `freshcrab-muse-..` intermediate exist, so an unchecked
        // `remove_dir_all` on the joined path would resolve
        // through them to `worktrees/outside/target` and delete
        // it — the sentinel survives only because the run-id
        // validation refuses before any walk. A fixture without
        // the intermediate would pass vacuously: the walk would
        // stop at the missing directory before reaching the
        // sentinel. `freshcrab-muse-..` is one literal
        // component, so `../../outside` resolves to
        // `worktrees/outside`, not to `outside` beside the data
        // dir: the sentinel goes at the reachable destination.
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::create_dir_all(dir.join("worktrees").join("freshcrab-muse-..")).unwrap();
        let outside = dir.join("worktrees").join("outside");
        std::fs::create_dir_all(outside.join("target")).unwrap();
        std::fs::write(outside.join("target").join("keep"), "unrelated").unwrap();
        remove_run_worktree_target(&dir, "../../outside", &DryRun::new(false));
        assert!(
            outside.join("target").join("keep").exists(),
            "a run id naming a path must not remove anything"
        );
        // A backslash id is refused the same way: on a Windows
        // host the separators would resolve as a path, so the
        // validation refuses them on every platform. The literal
        // dirname exists, so survival pins the refusal, not a
        // missing directory.
        let backslash = dir.join("worktrees").join("freshcrab-muse-..\\..\\outside");
        std::fs::create_dir_all(backslash.join("target")).unwrap();
        std::fs::write(backslash.join("target").join("keep"), "unrelated").unwrap();
        remove_run_worktree_target(&dir, "..\\..\\outside", &DryRun::new(false));
        assert!(
            backslash.join("target").join("keep").exists(),
            "a run id with backslash separators must not remove anything"
        );
        remove_run_worktree_target(&dir, "", &DryRun::new(false));
    }

    #[test]
    fn run_worktree_cleanup_safe_requires_a_watcher_confirmed_state() {
        // A completion sidecar on a `revoked` or `requested`
        // handover is unattested: the watcher marks `completed`
        // only once the verdict sidecar lands too, so the cache
        // stays. `collected` counts: the daemon only writes it
        // after `completed`.
        let dir = crate::test_support::test_tempdir().unwrap();
        for state in [HANDOVER_STATE_REVOKED, HANDOVER_STATE_REQUESTED] {
            let recorded = write_handover_file(dir.path(), "run-1.json", state);
            std::fs::write(
                dir.path()
                    .join("work")
                    .join("run-1")
                    .join("completion.json"),
                "{}",
            )
            .unwrap();
            assert!(
                !run_worktree_cleanup_safe(&recorded, "run-1"),
                "an unattested sidecar on a {state} handover must not clear the cache"
            );
        }
        let collected = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COLLECTED);
        assert!(run_worktree_cleanup_safe(&collected, "run-1"));
        let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert!(run_worktree_cleanup_safe(&completed, "run-1"));
        let failed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_FAILED);
        assert!(run_worktree_cleanup_safe(&failed, "run-1"));
        assert!(run_worktree_cleanup_safe(
            &dir.path().join("run-9.json"),
            "run-9"
        ));
    }

    #[test]
    fn run_worktree_cleanup_safe_requires_the_matching_run() {
        // A terminal handover naming another run proves nothing
        // about this run: the file may be stale or replaced, so
        // the cache stays.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        let mut file = read_handover_file(&recorded);
        file.run_id = "run-2".to_string();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert!(!run_worktree_cleanup_safe(&recorded, "run-1"));
        assert!(run_worktree_cleanup_safe(&recorded, "run-2"));
    }

    #[test]
    #[cfg(unix)]
    fn run_worktree_target_removal_refuses_symlinked_worktrees() {
        // A `worktrees` symlink must not redirect the cleanup
        // outside the data dir: the unrelated tree survives.
        use std::os::unix::fs::symlink;
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().join("data");
        std::fs::create_dir_all(&dir).unwrap();
        let elsewhere = crate::test_support::test_tempdir().unwrap();
        let sentinel = elsewhere
            .path()
            .join("freshcrab-muse-run-1")
            .join("target")
            .join("keep");
        std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
        std::fs::write(&sentinel, "unrelated").unwrap();
        symlink(elsewhere.path(), dir.join("worktrees")).unwrap();
        remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
        assert!(
            sentinel.exists(),
            "a symlinked worktrees dir must not redirect the cleanup outside the data dir"
        );
    }

    #[test]
    #[cfg(unix)]
    fn run_worktree_target_removal_refuses_symlinked_run_dir() {
        // A symlinked per-run directory must not redirect the
        // cleanup: the unrelated tree survives.
        use std::os::unix::fs::symlink;
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().join("data");
        let worktrees = dir.join("worktrees");
        std::fs::create_dir_all(&worktrees).unwrap();
        let elsewhere = crate::test_support::test_tempdir().unwrap();
        let sentinel = elsewhere.path().join("target").join("keep");
        std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
        std::fs::write(&sentinel, "unrelated").unwrap();
        symlink(elsewhere.path(), worktrees.join("freshcrab-muse-run-1")).unwrap();
        remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
        assert!(
            sentinel.exists(),
            "a symlinked run dir must not redirect the cleanup outside the data dir"
        );
    }

    #[test]
    #[cfg(unix)]
    fn run_worktree_target_removal_unlinks_symlinked_target_only() {
        // A symlinked `target/` is unlinked as a link, never
        // followed: the unrelated tree survives, and the link
        // itself is gone.
        use std::os::unix::fs::symlink;
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().join("data");
        let worktree = muse_worktree_path(&dir, "run-1");
        std::fs::create_dir_all(&worktree).unwrap();
        let elsewhere = crate::test_support::test_tempdir().unwrap();
        let sentinel = elsewhere.path().join("keep");
        std::fs::write(&sentinel, "unrelated").unwrap();
        symlink(elsewhere.path(), worktree.join("target")).unwrap();
        remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
        assert!(
            sentinel.exists(),
            "a symlinked target must not redirect the cleanup outside the data dir"
        );
        assert!(
            !worktree.join("target").exists(),
            "the symlinked target link itself is removed"
        );
    }

    #[test]
    #[cfg(unix)]
    fn run_worktree_target_removal_unlinks_symlink_inside_target() {
        // A symlink planted inside the build cache is unlinked
        // as a link, never followed: the unrelated tree survives
        // while the cache itself goes.
        use std::os::unix::fs::symlink;
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().join("data");
        let worktree = muse_worktree_path(&dir, "run-1");
        let target = worktree.join("target");
        std::fs::create_dir_all(target.join("debug")).unwrap();
        std::fs::write(target.join("debug").join("foo"), "build artifact").unwrap();
        let elsewhere = crate::test_support::test_tempdir().unwrap();
        let sentinel = elsewhere.path().join("keep");
        std::fs::create_dir_all(elsewhere.path()).unwrap();
        std::fs::write(&sentinel, "unrelated").unwrap();
        symlink(elsewhere.path(), target.join("debug").join("escape")).unwrap();
        remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
        assert!(!target.exists(), "the run worktree target dir is removed");
        assert!(
            sentinel.exists(),
            "a symlink inside the target must not redirect the cleanup outside the data dir"
        );
    }

    #[test]
    #[cfg(not(unix))]
    fn run_worktree_target_removal_skips_without_a_confined_walk() {
        // Without a confined walk the cleanup is a no-op: the
        // target/ stays, whatever it contains.
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let worktree = muse_worktree_path(&dir, "run-1");
        std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
        std::fs::write(
            worktree.join("target").join("debug").join("foo"),
            "build artifact",
        )
        .unwrap();
        remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
        assert!(
            worktree.join("target").exists(),
            "without a confined walk the cleanup skips and the target stays"
        );
    }

    #[test]
    fn rfc3339_vectors() {
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339_from_unix(1_797_069_509), "2026-12-12T09:58:29Z");
        // Out-of-range input saturates instead of wrapping.
        assert_eq!(rfc3339_from_unix(u64::MAX), "9999-12-31T23:59:59Z");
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
        assert!(
            parts
                .iter()
                .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
        );
        assert_eq!(&parts[2][..1], "4");
        assert_ne!(new_run_id(), id);
    }

    #[test]
    fn render_replaces_tools_and_old_step_7() {
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(!brief.contains("## Tools in the container"));
        assert!(brief.contains("## Tools via SSH"));
        assert!(!brief.contains("7. **File the SR.**"));
        assert!(brief.contains("Hand the filing over — you never file in this run"));
        assert!(brief.contains("never write `verdict.json`"));
        assert!(brief.contains("- Package: foo (instance default)"));
        assert!(brief.contains("/srv/freshcrab"));
        assert!(brief.contains("CARGO_PROFILE_DEV_DEBUG=0 cargo run"));
        assert!(
            brief.contains("--target-dir '/srv/freshcrab/worktrees/freshcrab-muse-run-1/target'")
        );
        assert!(brief.contains("/srv/freshcrab/worktrees/freshcrab-muse-run-1"));
        // The heartbeat names the resolved queue path.
        assert!(brief.contains("--queue '/srv/freshcrab/queue.json' --live heartbeat"));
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

    #[test]
    fn render_muse_brief_uses_the_resolved_instance_alias() {
        // The brief names the resolved alias, never the raw entry
        // label: an unlabeled entry files through the filing alias,
        // and the worker must see that alias in its assignment —
        // the same alias the handover file carries.
        let mut plan = factory_plan();
        plan.instance = String::new();
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &plan,
            "run-1",
            "suse",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(brief.contains("- Package: foo (instance suse)"));
        assert!(!brief.contains("(instance )"));
    }

    #[test]
    fn render_muse_brief_uses_the_resolved_queue_path() {
        // The heartbeat names the daemon's resolved queue path,
        // never <data-dir>/queue.json: the daemon may run a
        // staged queue with a non-default basename.
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json.tmux-staged",
        )
        .unwrap();
        assert!(brief.contains("--queue '/srv/freshcrab/queue.json.tmux-staged' --live heartbeat"));
        assert!(!brief.contains("<data-dir>/queue.json"));
        assert!(!brief.contains("<queue-path>"));
    }

    #[test]
    fn render_muse_brief_quotes_a_queue_path_with_a_space_and_an_apostrophe() {
        // A staged queue basename with a space
        // or an apostrophe must stay one shell argument in the
        // heartbeat command — the template single-quotes it and
        // the renderer escapes the apostrophe.
        for (queue_path, quoted) in [
            (
                "/srv/freshcrab/queue staged.json",
                "--queue '/srv/freshcrab/queue staged.json' --live heartbeat",
            ),
            (
                "/srv/freshcrab/queue o'brien.json",
                "--queue '/srv/freshcrab/queue o'\\''brien.json' --live heartbeat",
            ),
        ] {
            let brief = render_muse_brief(
                WORKER_BRIEF_MD,
                &factory_plan(),
                "run-1",
                "default",
                Path::new("/srv/freshcrab"),
                queue_path,
            )
            .unwrap();
            assert!(brief.contains(quoted), "{brief}");
            assert!(!brief.contains("<queue-path>"));
        }
    }

    #[test]
    fn render_muse_brief_keeps_literal_paths_raw_and_quotes_shell_arguments() {
        // The worktree is both a literal path (the
        // clone destination) and a shell argument (the heartbeat's
        // --manifest-path/--target-dir), and the queue path is a
        // shell argument — one token cannot serve both. An
        // apostrophe, dollar sign and double quote in the
        // directory: the literal line names the raw path, the
        // heartbeat names the single-quote-escaped form.
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/fresh'crab $dir \"x\""),
            "/srv/fresh'crab/queue $staged \"x\".json",
        )
        .unwrap();
        assert!(brief.contains(
            "Clone fresh once into `/srv/fresh'crab $dir \"x\"/worktrees/freshcrab-muse-run-1` and work there."
        ));
        assert!(brief.contains(
            "--manifest-path '/srv/fresh'\\''crab $dir \"x\"/worktrees/freshcrab-muse-run-1/Cargo.toml'"
        ));
        assert!(brief.contains(
            "--target-dir '/srv/fresh'\\''crab $dir \"x\"/worktrees/freshcrab-muse-run-1/target'"
        ));
        assert!(
            brief.contains(
                "--queue '/srv/fresh'\\''crab/queue $staged \"x\".json' --live heartbeat"
            )
        );
        assert!(!brief.contains("<worktree>"));
        assert!(!brief.contains("<worktree-quoted>"));
        assert!(!brief.contains("<queue-path>"));
        assert!(!brief.contains("<queue-path-quoted>"));
    }

    #[test]
    fn render_muse_brief_substitutes_tokens_in_one_pass() {
        // A literal `<queue-path>` in the worktree
        // path must not be expanded again, and a literal
        // `<worktree>` in the queue path must not be expanded
        // either — substitution is one pass, values verbatim.
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/<queue-path>"),
            "/srv/<worktree>/queue.json",
        )
        .unwrap();
        assert!(brief.contains(
            "--manifest-path '/srv/<queue-path>/worktrees/freshcrab-muse-run-1/Cargo.toml'"
        ));
        assert!(brief.contains("--queue '/srv/<worktree>/queue.json' --live heartbeat"));
        assert!(!brief.contains("<data-dir>"));
    }

    #[test]
    fn render_muse_brief_resolves_sections_before_interpolating_paths() {
        // A queue named `queue ## Steps (in order).json`
        // carries the Steps heading into the tools section when
        // the paths are interpolated — the section lookup must
        // run on the pristine brief, so the heading-like filename
        // can never match first and break the step 7 lookup.
        // The same holds for a queue named after either variant
        // appendix: the appendix drop must not splice into the
        // tools section.
        for queue_path in [
            "/srv/freshcrab/queue ## Steps (in order).json",
            "/srv/freshcrab/queue ## Muse variant.json",
            "/srv/freshcrab/queue ## External variant.json",
            "/srv/freshcrab/queue o'brien.json",
        ] {
            let brief = render_muse_brief(
                WORKER_BRIEF_MD,
                &factory_plan(),
                "run-1",
                "default",
                Path::new("/srv/freshcrab"),
                queue_path,
            )
            .unwrap();
            // The heartbeat command carries the queue path
            // escaped for the shell, never raw: an apostrophe in
            // the path must stay one argument (same pattern as the
            // external renderer's section-resolution test).
            assert!(
                brief.contains(&format!(
                    "--queue '{}' --live heartbeat",
                    escape_shell_single_quotes(queue_path),
                )),
                "{brief}"
            );
            assert!(brief.contains("Hand the filing over — you never file in this run"));
            assert!(!brief.contains("ocr review --format json"));
            assert!(brief.contains("1. **Branch from the devel project.**"));
            assert!(brief.contains("6. **Adversarial audit.**"));
            assert!(!brief.contains("## Muse variant (Muse backend only)"));
            assert!(!brief.contains("The daemon renders the Muse worker's brief from this file"));
            assert!(!brief.contains("## External variant (external backend only)"));
            assert!(
                !brief.contains("The daemon renders the external watcher's brief from this file")
            );
        }
    }

    #[test]
    fn render_muse_brief_resolves_sections_before_interpolating_data_dir() {
        // A directory named
        // after the Steps heading carries it into the worktree
        // paths in the tools section.
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/fresh ## Steps (in order)"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(brief.contains("Hand the filing over — you never file in this run"));
        assert!(!brief.contains("ocr review --format json"));
        assert!(brief.contains("1. **Branch from the devel project.**"));
        assert!(brief.contains("6. **Adversarial audit.**"));
    }

    #[test]
    fn substitute_brief_tokens_once_resumes_at_a_nested_opening_delimiter() {
        // A literal `<` before the next `>` is literal text,
        // not the start of a token -- the scan resumes at the
        // nested opening delimiter.
        let values = [("worktree", "/srv/wt"), ("queue-path", "/srv/q.json")];
        assert_eq!(
            substitute_brief_tokens_once("Use < 2 jobs and clone into <worktree>", &values),
            "Use < 2 jobs and clone into /srv/wt"
        );
        assert_eq!(
            substitute_brief_tokens_once("a <<worktree> b", &values),
            "a </srv/wt b"
        );
        assert_eq!(
            substitute_brief_tokens_once("a < b <worktree>", &values),
            "a < b /srv/wt"
        );
        // Unknown tokens stay, a `<` with no `>` is literal, and
        // a substituted value is never rescanned.
        assert_eq!(
            substitute_brief_tokens_once("a <step> b", &values),
            "a <step> b"
        );
        assert_eq!(substitute_brief_tokens_once("a < b", &values), "a < b");
        // A run of openers is all literal: every opener in the
        // run precedes the token, so only the final `<worktree>`
        // substitutes.
        let run = "<".repeat(64);
        assert_eq!(
            substitute_brief_tokens_once(&format!("{run}<worktree>"), &values),
            format!("{run}/srv/wt")
        );
        assert_eq!(
            substitute_brief_tokens_once("<worktree>", &[("worktree", "<queue-path>")]),
            "<queue-path>"
        );
    }

    #[test]
    fn render_muse_brief_keeps_a_literal_less_than_before_a_token() {
        // A literal `<` in the
        // tools section must not swallow the token after it.
        // `Use < 2 jobs and clone into <worktree>` keeps the
        // literal comparison and substitutes `<worktree>`.
        let brief_md = r#"# Worker brief

## Tools in the container

Old tools.

## Steps (in order)

1. **Branch from the devel project.**
2. **Step two.**
3. **Step three.**
4. **Step four.**
5. **Step five.**
6. **Adversarial audit.**
7. **File the SR.**

## Completion file

Old completion.

## Muse variant (Muse backend only)

### Tools via SSH

Use < 2 jobs and clone into <worktree>.

### Step 7 (Muse)

7. **Hand the filing over -- you never file in this run.**

### Completion file (Muse)

always `null`
"#;
        let brief = render_muse_brief(
            brief_md,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(brief.contains(
            "Use < 2 jobs and clone into /srv/freshcrab/worktrees/freshcrab-muse-run-1."
        ));
        assert!(!brief.contains("<worktree>"));
    }

    fn spawn_fixture() -> HandoverFile {
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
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
            expected_grader: "muse-ocr-delegate:run-1".to_string(),
            config_path: String::new(),
            queue_path: String::new(),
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
        assert!(
            check_no_unfilled_markers(
                "brief {{brief_text}} here",
                &SPAWN_PLACEHOLDERS,
                Some("brief_text"),
                "run-1",
            )
            .is_ok()
        );
        assert!(
            check_no_unfilled_markers(
                "nothing to fill",
                &SPAWN_PLACEHOLDERS,
                Some("brief_text"),
                "run-1",
            )
            .is_ok()
        );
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
            expected_grader: "muse-ocr-delegate:muse-run-1".to_string(),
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
            "diff -ruN '/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/<devel project, : as %3A>/foo' '/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/<branch project, : as %3A>/foo'"
        ));
        assert!(brief.contains(
            "/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/<branch project, : as %3A>/foo/"
        ));
        // The temp-dir creation is quoted too: an unterminated
        // quote breaks the delegate's first step outright.
        assert!(
            brief.contains("mkdir -p '/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/'")
        );
        // The verdict claim is atomic: a second delegate's link
        // fails instead of overwriting the first verdict. The
        // claim single-quotes the verdict path, as the template's
        // other interpolated paths are single-quoted: a space in
        // the data dir must stay one argument in both the move
        // and the link.
        assert!(brief.contains("ln <temp> '/srv/freshcrab/handover/work/muse-run-1/verdict.json'"));
        assert!(brief.contains("mv <temp> '/srv/freshcrab/handover/work/muse-run-1/verdict.json'"));
        assert!(brief.contains("the first verdict for a tree stands"));
        assert!(brief.contains("the latest grading of the latest tree supersedes"));
        assert!(!brief.contains("`mv` it into place"));
        // The temp name is unique per delegate, and a failed
        // link reports the cause it observed, not a guess.
        assert!(brief.contains("mktemp <verdict-dir>/verdict.XXXXXX"));
        assert!(brief.contains(
            "read the verdict at /srv/freshcrab/handover/work/muse-run-1/verdict.json if one is present"
        ));
        assert!(brief.contains("instead of writing over it"));

        for name in DELEGATE_PLACEHOLDERS {
            assert!(
                !brief.contains(&format!("{{{{{name}}}}}")),
                "placeholder {name} left unfilled"
            );
        }
    }

    #[test]
    fn render_delegate_briefs_keep_literal_paths_raw_and_quote_shell_arguments() {
        // One token cannot serve both contexts.
        // The verdict and data-dir paths carry a space, an
        // apostrophe, a dollar sign and a double quote: the
        // literal lines name the raw paths, the shell commands
        // (`mv`/`ln`, `mkdir`/`cd`/`diff`) name the
        // single-quote-escaped form — a dollar inside double
        // quotes would change the destination.
        let mut brief = delegate_fixture();
        brief.verdict_path =
            "/srv/fresh crab's $dir \"x\"/handover/work/muse-run-1/verdict.json".to_string();
        brief.data_dir = "/srv/fresh crab's $dir \"x\"".to_string();
        let raw_verdict = "/srv/fresh crab's $dir \"x\"/handover/work/muse-run-1/verdict.json";
        let quoted_verdict =
            "/srv/fresh crab'\\''s $dir \"x\"/handover/work/muse-run-1/verdict.json";
        let raw_data_dir = "/srv/fresh crab's $dir \"x\"";
        let quoted_data_dir = "/srv/fresh crab'\\''s $dir \"x\"";
        for rendered in [
            render_ocr_delegate_brief(&brief).unwrap(),
            render_external_delegate_brief(&brief).unwrap(),
        ] {
            // Literal lines: the raw paths.
            assert!(
                rendered.contains(&format!("Verdict sidecar: {raw_verdict}")),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("Write the verdict to {raw_verdict}")),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!(
                    "read the verdict at {raw_verdict} if one is present"
                )),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("Daemon data dir: {raw_data_dir}")),
                "{rendered}"
            );
            // Shell commands: the single-quote-escaped form.
            assert!(
                rendered.contains(&format!("mv <temp> '{quoted_verdict}'")),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("ln <temp> '{quoted_verdict}'")),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("mkdir -p '{quoted_data_dir}/worktrees/")),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("diff -ruN '{quoted_data_dir}/worktrees/")),
                "{rendered}"
            );
            // No double-quoted form remains: a dollar inside one
            // would expand.
            assert!(
                !rendered.contains(&format!("mv <temp> \"{raw_verdict}\"")),
                "{rendered}"
            );
            assert!(
                !rendered.contains(&format!("ln <temp> \"{raw_verdict}\"")),
                "{rendered}"
            );
        }
    }

    #[test]
    fn render_delegate_briefs_quote_completion_values_in_shell_commands() {
        // The branch project and package come from the
        // worker-written completion file, so the shell commands
        // (`package-meta`, `checkout`, `diff`) must name the
        // single-quote-escaped form, never the raw values in
        // double quotes: a `$`, backtick or apostrophe in either
        // would otherwise expand or break out of the argument.
        // The literal lines keep the raw values.
        let mut brief = delegate_fixture();
        brief.branch_project = "home:evil'$(id)".to_string();
        brief.package = "foo'bar $x `y`".to_string();
        let raw_branch = "home:evil'$(id)";
        let raw_package = "foo'bar $x `y`";
        let quoted_branch = "home:evil'\\''$(id)";
        let quoted_package = "foo'\\''bar $x `y`";
        for rendered in [
            render_ocr_delegate_brief(&brief).unwrap(),
            render_external_delegate_brief(&brief).unwrap(),
        ] {
            // Literal lines: the raw values.
            assert!(
                rendered.contains(&format!("Package: {raw_package}")),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("Branch project: {raw_branch}")),
                "{rendered}"
            );
            // Shell commands: the single-quote-escaped form.
            assert!(
                rendered.contains(&format!(
                    "geectl remote package-meta '{quoted_branch}' '{quoted_package}'"
                )),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!(
                    "geectl checkout '{quoted_branch}' '{quoted_package}'"
                )),
                "{rendered}"
            );
            // The second checkout is a separate command from
            // the branch checkout above: assert it on its own,
            // or a devel checkout that reverted to the raw
            // package would pass the test unnoticed.
            assert!(
                rendered.contains(&format!(
                    "geectl checkout <devel project> '{quoted_package}'"
                )),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("<devel project, : as %3A>/{quoted_package}'")),
                "{rendered}"
            );
            assert!(
                rendered.contains(&format!("<branch project, : as %3A>/{quoted_package}'")),
                "{rendered}"
            );
            // No double-quoted form remains: a dollar or
            // backtick inside one would expand.
            assert!(
                !rendered.contains("geectl remote package-meta \""),
                "{rendered}"
            );
            assert!(!rendered.contains("geectl checkout \""), "{rendered}");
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
        let brief = render_muse_brief(
            post_489,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv"),
            "/srv/queue.json",
        )
        .unwrap();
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
        let err = render_muse_brief(
            no_base_step_7,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv"),
            "/srv/queue.json",
        )
        .unwrap_err();
        assert!(err.contains("step 7"), "{err}");
    }

    #[test]
    fn render_refuses_empty_variant_subsections() {
        // An empty Step 7 (Muse) subsection splices as Ok today;
        // it must fail closed like a missing one.
        let empty_step_7 = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\nMuse tools.\n\n### Step 7 (Muse)\n\n### Completion file (Muse)\n\nMuse completion.\n";
        let err = render_muse_brief(
            empty_step_7,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv"),
            "/srv/queue.json",
        )
        .unwrap_err();
        assert!(err.contains("no Step 7 subsection"), "{err}");
        // Same for an empty Tools subsection.
        let empty_tools = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\n### Step 7 (Muse)\n\n7. **Hand the filing over — you never file in this run.** Muse step 7.\n\n### Completion file (Muse)\n\nMuse completion.\n";
        let err = render_muse_brief(
            empty_tools,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv"),
            "/srv/queue.json",
        )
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
            "default",
            Path::new("/srv"),
            "/srv/queue.json",
        )
        .unwrap_err();
        assert!(err.contains("no Completion file section"), "{err}");
    }

    #[test]
    fn render_refuses_a_brief_without_the_variant_appendix() {
        let no_appendix = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Completion file\n\nWrite `completion.json`.\n";
        let err = render_muse_brief(
            no_appendix,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv"),
            "/srv/queue.json",
        )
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
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        let twice = render_muse_brief(
            &once,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert_eq!(twice.matches("## Tools via SSH").count(), 1);
        assert!(!twice.contains("## Muse variant"));
        assert!(!twice.contains("## Tools in the container"));
    }

    #[test]
    fn render_refuses_an_unknown_brief_shape() {
        let weird = "# Brief\n\nNo tools section, no step 7.\n";
        assert!(
            render_muse_brief(
                weird,
                &factory_plan(),
                "run-1",
                "default",
                Path::new("/srv"),
                "/srv/queue.json",
            )
            .is_err()
        );
    }

    #[test]
    fn handover_executor_stop_spawn_is_backend_agnostic() {
        // The handover executor's explicit stop: an invalid run
        // id is unconfirmed, never a silent true that clears an
        // opencode orphan this backend never touched.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json".to_string(),
        );
        let spawn = SpawnRecord::new(
            "../escape",
            "cid-1",
            "freshcrab-worker-escape",
            "/srv/work/escape",
        );
        assert!(!executor.stop_spawn(&spawn));
    }

    #[test]
    fn handover_executor_dir_follows_the_store_namespace() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json".to_string(),
        );
        assert_eq!(executor.handover_dir(), dir.path().join("handover"));
        let shadow = executor.with_shadow_store(true);
        assert_eq!(
            shadow.handover_dir(),
            dir.path().join("handover.dry-run"),
            "shadow store must not dispatch into the live handover dir"
        );
    }

    #[test]
    fn execute_writes_a_valid_handover_and_parks() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json".to_string(),
        );
        let plan = factory_plan();
        let mut gateway = FakeObsGateway::new();
        gateway.obs_url.clear();
        let dry = DryRun::new(false);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap();
        let spawn = match execution {
            Execution::Started { spawn } => spawn,
            other => panic!("expected Started, got {other:?}"),
        };
        assert_eq!(spawn.backend, AgentBackend::Muse);
        assert!(spawn.build_target.is_none());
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
        assert_eq!(
            value["expected_grader"],
            format!("muse-ocr-delegate:{}", spawn.run_id)
        );
        assert_eq!(value["config_path"], "/srv/freshcrab/config.yaml");
        assert_eq!(value["queue_path"], "/srv/freshcrab/queue.json");
        assert_eq!(value["target"], serde_json::json!("factory"));
        assert_eq!(value["kind"], "routine");
        assert_eq!(value["plan"]["package"], "foo");
        assert!(
            value["brief_text"]
                .as_str()
                .unwrap()
                .contains("## Tools via SSH")
        );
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
    fn execute_refuses_an_unjudged_sle_incident_plan() {
        // A stamped sle_incident beside an end-of-life Leap
        // target, a Factory target, or an unproven update
        // shape never hands over, in dry-run or live, on
        // either handover backend: no report, no handover
        // dir, no spawn. A judged SLE plan beside the
        // Gitea-route Leap target hands over and stamps the
        // maintained instance's target package.
        fn sle_plan(target: Target, update_project: &str) -> UpdatePlan {
            let mut plan = factory_plan();
            plan.target = target;
            plan.devel_project = None;
            plan.devel_package = None;
            plan.branch_project = Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string());
            plan.sle_incident = Some(crate::worker::SleIncidentPlan {
                sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
                update_project: update_project.to_string(),
                source_project: "SUSE:SLE-15-SP6:Update".to_string(),
                source_package: "foo".to_string(),
                target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                target_package: "foo.SUSE_SLE-15-SP6_Update".to_string(),
                proven_maintenance_target: "fixture:Maintenance".to_string(),
            });
            plan
        }
        let leap = |version: &str| Target::Leap {
            version: version.to_string(),
        };
        for (backend, agent) in [
            (AgentBackend::Muse, muse_agent()),
            (AgentBackend::External, external_agent()),
        ] {
            for plan in [
                sle_plan(leap("15.6"), "SUSE:SLE-15-SP6:Update"),
                sle_plan(Target::Factory, "SUSE:SLE-15-SP6:Update"),
                sle_plan(leap("16.0"), "openSUSE:Leap:15.6:Update"),
            ] {
                for live in [false, true] {
                    let dir = crate::test_support::test_tempdir().unwrap();
                    let executor = HandoverExecutor::new(
                        dir.path().to_path_buf(),
                        Some(agent.clone()),
                        backend,
                        "/srv/freshcrab/config.yaml".to_string(),
                        "/srv/freshcrab/queue.json".to_string(),
                    );
                    let gateway = FakeObsGateway::new();
                    let mut reports = 0;
                    let err = executor
                        .execute(
                            &plan,
                            &gateway,
                            &DryRun::new(!live),
                            &mut |_, _| {
                                reports += 1;
                                Ok(())
                            },
                            None,
                            None,
                        )
                        .unwrap_err();
                    assert!(
                        err.contains("does not match entry target"),
                        "backend {backend:?} live {live}: {err}"
                    );
                    assert_eq!(reports, 0, "backend {backend:?} live {live}");
                    assert!(
                        !dir.path().join("handover").exists(),
                        "backend {backend:?} live {live}: refused plan wrote a handover"
                    );
                }
            }
        }
        // The judged shape hands over: the spawn stamps the
        // maintained instance's dotted target package, never
        // the plain entry package.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json".to_string(),
        );
        let plan = sle_plan(leap("16.0"), "SUSE:SLE-15-SP6:Update");
        let gateway = FakeObsGateway::new();
        let execution = executor
            .execute(
                &plan,
                &gateway,
                &DryRun::new(false),
                &mut |_, _| Ok(()),
                None,
                None,
            )
            .unwrap();
        let Execution::Started { spawn } = execution else {
            panic!("expected Started");
        };
        let target = serde_json::to_value(spawn.build_target).unwrap();
        assert_eq!(target["package"], "foo.SUSE_SLE-15-SP6_Update");
        assert_eq!(
            target["project"],
            "home:scarabeus_iv:branches:OBS_Maintained:foo"
        );
    }

    #[test]
    fn execute_uses_the_dispatch_intent_run_id() {
        // The spawn carries the dispatcher's pre-assigned run
        // id, so the durable intent names this handover file.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json".to_string(),
        );
        let mut plan = factory_plan();
        plan.dispatch_run_id = Some("intent-run".to_string());
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap();
        let Execution::Started { spawn } = execution else {
            panic!("expected Started");
        };
        assert_eq!(spawn.run_id, "intent-run");
        assert_eq!(
            spawn.handover_path.as_deref(),
            Some(
                dir.path()
                    .join("handover")
                    .join("intent-run.json")
                    .to_str()
                    .unwrap()
            )
        );
    }

    #[test]
    fn execute_refuses_to_replace_a_standing_handover_or_workdir() {
        // Exclusive create: a claimed/completed handover or a
        // standing workdir at the intent run id refuses the
        // execute and stands untouched, for every backend.
        for backend in [AgentBackend::Muse, AgentBackend::External] {
            for standing in ["claimed", "completed", "workdir"] {
                let dir = crate::test_support::test_tempdir().unwrap();
                let agent = match backend {
                    AgentBackend::External => external_agent(),
                    _ => muse_agent(),
                };
                let executor = HandoverExecutor::new(
                    dir.path().to_path_buf(),
                    Some(agent),
                    backend,
                    "/srv/freshcrab/config.yaml".to_string(),
                    "/srv/freshcrab/queue.json".to_string(),
                );
                let handover_dir = dir.path().join("handover");
                std::fs::create_dir_all(&handover_dir).unwrap();
                let claimed = handover_dir.join("intent-run.claimed.json");
                let file = handover_dir.join("intent-run.json");
                let workdir = handover_dir.join("work").join("intent-run");
                match standing {
                    "claimed" => std::fs::write(&claimed, "standing").unwrap(),
                    "completed" => std::fs::write(&file, "standing").unwrap(),
                    _ => std::fs::create_dir_all(&workdir).unwrap(),
                }
                let mut plan = factory_plan();
                plan.dispatch_run_id = Some("intent-run".to_string());
                let gateway = FakeObsGateway::new();
                let dry = DryRun::new(false);
                let result =
                    executor.execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None);
                assert!(
                    result.is_err(),
                    "backend {backend:?} standing {standing}: execute replaced it"
                );
                if standing == "claimed" {
                    assert_eq!(std::fs::read_to_string(&claimed).unwrap(), "standing");
                    assert!(!file.exists());
                }
                if standing == "completed" {
                    assert_eq!(std::fs::read_to_string(&file).unwrap(), "standing");
                }
            }
        }
        // Invalid dispatch run id refuses before any write.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json".to_string(),
        );
        let mut plan = factory_plan();
        plan.dispatch_run_id = Some("../escape".to_string());
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        assert!(
            executor
                .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
                .is_err()
        );
        assert!(!dir.path().join("handover").exists());
        // External backend carries the intent run id too.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(external_agent()),
            AgentBackend::External,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json".to_string(),
        );
        let mut plan = factory_plan();
        plan.dispatch_run_id = Some("intent-run".to_string());
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap();
        let Execution::Started { spawn } = execution else {
            panic!("expected Started");
        };
        assert_eq!(spawn.run_id, "intent-run");
        assert_eq!(spawn.backend, AgentBackend::External);
    }

    #[test]
    fn valid_run_id_is_a_path_and_container_component() {
        for good in [
            "run-1",
            "a",
            "A.b_c-9",
            "923891ba-039f-4989-a63b-bd6776257971",
        ] {
            assert!(valid_run_id(good), "{good}");
            assert_eq!(
                derived_container_name(good).as_deref(),
                Some(format!("freshcrab-worker-{good}").as_str())
            );
        }
        for bad in [
            "",
            "../x",
            "a/b",
            "a\\b",
            "-x",
            ".x",
            "a..b",
            "has space",
            "a:b",
        ] {
            assert!(!valid_run_id(bad), "{bad}");
            assert!(derived_container_name(bad).is_none());
            assert!(derived_handover_path_in(Path::new("/data/handover"), bad).is_none());
        }
    }

    #[test]
    fn execute_writes_a_muse_handover_with_the_resolved_queue_path() {
        // The Muse brief names the daemon's resolved queue path:
        // a staged queue with a non-default basename must reach
        // the worker's heartbeat command, not <data-dir>/queue.json.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json.tmux-staged".to_string(),
        );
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
        assert_eq!(back.queue_path, "/srv/freshcrab/queue.json.tmux-staged");
        assert!(
            back.brief_text
                .contains("--queue '/srv/freshcrab/queue.json.tmux-staged' --live heartbeat")
        );
        assert!(!back.brief_text.contains("<data-dir>/queue.json"));
    }

    #[test]
    fn review_handover_read_live_rechecks_the_claimed_name_after_a_rename_between_reads() {
        // The claim race: the watcher renames the recorded file
        // to the claimed name between the two reads, so both
        // reads miss and dispatch would publish another request
        // for a handover already claimed. The hook lands the
        // claim after the first claimed-path miss, before the
        // recorded-path read; the re-attempt must find it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        let key = "a".repeat(64);
        let path = write_review_handover(
            &handover_dir,
            "default",
            "obs:42",
            "foo",
            &key,
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        let claimed = claimed_handover_path(&path);
        let (read_path, file) = ReviewHandoverFile::read_live_with_hook(&path, &mut || {
            std::fs::rename(&path, &claimed).unwrap();
        })
        .unwrap();
        assert_eq!(read_path, claimed);
        assert_eq!(file.handle, "obs:42");
        assert_eq!(file.stamp_key, key);
    }

    #[test]
    fn write_review_handover_absolutizes_relative_config_and_queue_paths() {
        // The watcher runs in another working directory, whose
        // cwd is not the daemon's: relative CLI defaults stored
        // verbatim would be unresolvable there. The write
        // absolutizes them against the daemon's cwd, like the
        // update handover's executor. The test never mutates the
        // process cwd; cargo test's cwd is the package root.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        let key = "a".repeat(64);
        let path = write_review_handover(
            &handover_dir,
            "default",
            "obs:42",
            "foo",
            &key,
            "config.yaml",
            "queue.json",
        )
        .unwrap();
        let back = ReviewHandoverFile::read_from(&path).unwrap();
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            back.config_path,
            cwd.join("config.yaml").to_string_lossy().into_owned()
        );
        assert_eq!(
            back.queue_path,
            cwd.join("queue.json").to_string_lossy().into_owned()
        );
    }

    #[test]
    fn write_review_handover_refuses_empty_config_and_queue_paths() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        let key = "a".repeat(64);
        assert!(
            write_review_handover(
                &handover_dir,
                "default",
                "obs:42",
                "foo",
                &key,
                "",
                "/srv/freshcrab/queue.json",
            )
            .is_err()
        );
        assert!(
            write_review_handover(
                &handover_dir,
                "default",
                "obs:42",
                "foo",
                &key,
                "/srv/freshcrab/config.yaml",
                "",
            )
            .is_err()
        );
        // Nothing was written for either refused handover.
        assert!(std::fs::read_dir(&handover_dir).unwrap().next().is_none());
    }

    #[test]
    fn review_handover_write_read_roundtrip_pins_the_schema() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        let key = "a".repeat(64);
        let path = write_review_handover(
            &handover_dir,
            "default",
            "obs:42",
            "foo",
            &key,
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            format!("review-default-obs-3a42-{key}.json")
        );
        let raw = std::fs::read_to_string(&path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["kind"], "review");
        assert_eq!(value["handle"], "obs:42");
        assert_eq!(value["instance"], "default");
        assert_eq!(value["package"], "foo");
        assert_eq!(value["stamp_key"], key);
        assert_eq!(value["expected_grader"], "skill-incoming-review");
        assert_eq!(value["config_path"], "/srv/freshcrab/config.yaml");
        assert_eq!(value["queue_path"], "/srv/freshcrab/queue.json");
        assert_eq!(value["state"], "requested");
        assert!(value["created_at"].as_str().unwrap().ends_with('Z'));
        // The file deserializes through the schema, not just JSON.
        let back = ReviewHandoverFile::read_from(&path).unwrap();
        assert_eq!(back.kind, "review");
        assert_eq!(back.handle, "obs:42");
        assert_eq!(back.stamp_key, key);
        assert_eq!(back.expected_grader, "skill-incoming-review");
    }

    #[test]
    fn review_handover_belongs_folds_folding_forge_handle() {
        // A case-variant Gitea handle names the same pull
        // request (the stored reference spelling may have
        // changed after the file was written); an OBS handle
        // stays exact.
        let file = ReviewHandoverFile {
            kind: REVIEW_HANDOVER_KIND.to_string(),
            handle: "gitea:OpenSUSE/Foo#7".to_string(),
            instance: "default".to_string(),
            package: "foo".to_string(),
            stamp_key: "a".repeat(64),
            expected_grader: SkillVerdictSource::IncomingReview.grader().to_string(),
            config_path: "/srv/freshcrab/config.yaml".to_string(),
            queue_path: "/srv/freshcrab/queue.json".to_string(),
            state: HANDOVER_STATE_REQUESTED.to_string(),
            created_at: "2026-12-22T00:00:00Z".to_string(),
        };
        assert!(review_handover_belongs_to_review(
            &file,
            "default",
            "gitea:opensuse/foo#7"
        ));
        assert!(!review_handover_belongs_to_review(
            &file,
            "default",
            "gitea:opensuse/bar#7"
        ));
        let obs = ReviewHandoverFile {
            handle: "obs:42".to_string(),
            ..file
        };
        assert!(review_handover_belongs_to_review(&obs, "default", "obs:42"));
        assert!(!review_handover_belongs_to_review(
            &obs, "default", "obs:43"
        ));
    }

    #[test]
    fn review_handover_cleanup_selects_a_changed_casing_file() {
        // The file was written under the server's old casing;
        // the record now spells the same Gitea pull request in
        // another case. Both cleanup scans select by forge
        // identity, not by the exact sanitized prefix, so the
        // superseded reap and the unclaimed retire both find it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        let old_key = "a".repeat(64);
        let new_key = "b".repeat(64);
        let written = write_review_handover(
            &handover_dir,
            "default",
            "gitea:OpenSUSE/Foo#7",
            "foo",
            &old_key,
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        // The legacy name the old casing produced on disk:
        // selection must find it under the new casing.
        let reap_path = handover_dir.join(format!(
            "review-default-gitea-3aOpenSUSE-2fFoo-237-{old_key}.json"
        ));
        std::fs::rename(&written, &reap_path).unwrap();
        assert_eq!(
            reap_superseded_review_handovers(
                &handover_dir,
                "default",
                "gitea:opensuse/foo#7",
                &new_key,
            ),
            1
        );
        assert!(!reap_path.exists());
        let written = write_review_handover(
            &handover_dir,
            "default",
            "gitea:OpenSUSE/Foo#7",
            "foo",
            &old_key,
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        let retire_path = handover_dir.join(format!(
            "review-default-gitea-3aOpenSUSE-2fFoo-237-{old_key}.json"
        ));
        std::fs::rename(&written, &retire_path).unwrap();
        assert_eq!(
            retire_unclaimed_review_handovers(
                &handover_dir,
                "default",
                "gitea:opensuse/foo#7",
                false,
            ),
            1
        );
        assert!(!retire_path.exists());
        // Both spellings on disk for one key: the reap keeps
        // the canonical file and removes the legacy duplicate,
        // so only one request stays claimable.
        let canonical = write_review_handover(
            &handover_dir,
            "default",
            "gitea:opensuse/foo#7",
            "foo",
            &old_key,
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        let legacy = handover_dir.join(format!(
            "review-default-gitea-3aOpenSUSE-2fFoo-237-{old_key}.json"
        ));
        // On a case-insensitive filesystem (macOS APFS) the
        // two spellings are one file: there is no duplicate
        // to reap, and the segment below cannot be built.
        if !legacy.exists() {
            std::fs::copy(&canonical, &legacy).unwrap();
            assert_eq!(
                reap_superseded_review_handovers(
                    &handover_dir,
                    "default",
                    "gitea:opensuse/foo#7",
                    &old_key,
                ),
                1
            );
            assert!(canonical.exists());
            assert!(!legacy.exists());
        }
        std::fs::remove_file(&canonical).unwrap();
    }

    #[test]
    fn review_handover_file_name_sanitizes_and_refuses_a_malformed_key() {
        let key = "b".repeat(64);
        assert_eq!(
            review_handover_file_name("default", "gitea:owner/repo#7", &key).unwrap(),
            format!("review-default-gitea-3aowner-2frepo-237-{key}.json")
        );
        assert!(review_handover_file_name("default", "obs:42", "xyz").is_err());
        assert!(review_handover_file_name("default", "obs:42", &"c".repeat(63)).is_err());
        assert!(review_handover_file_name("default", "obs:42", &"G".repeat(64)).is_err());
        // A case-variant folding-forge handle names the same
        // file; an exact forge keeps its case.
        assert_eq!(
            review_handover_file_name("default", "gitea:OpenSUSE/Foo#7", &key).unwrap(),
            review_handover_file_name("default", "gitea:opensuse/foo#7", &key).unwrap()
        );
    }

    #[test]
    fn review_handover_file_name_keeps_distinct_aliases_apart() {
        let key = "b".repeat(64);
        let slash = review_handover_file_name("a/b", "obs:42", &key).unwrap();
        let dash = review_handover_file_name("a-b", "obs:42", &key).unwrap();
        assert_ne!(slash, dash);
        // The dash alias keeps its readable form; the slash
        // alias encodes the separator instead of merging into it.
        assert_eq!(dash, format!("review-a--b-obs-3a42-{key}.json"));
        assert_eq!(slash, format!("review-a-2fb-obs-3a42-{key}.json"));
    }

    #[test]
    fn review_handover_read_live_reads_the_claimed_variant() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        let key = "d".repeat(64);
        let path = write_review_handover(
            &handover_dir,
            "default",
            "obs:42",
            "foo",
            &key,
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        let claimed = claimed_handover_path(&path);
        std::fs::rename(&path, &claimed).unwrap();
        let (read_path, back) = ReviewHandoverFile::read_live(&path).unwrap();
        assert_eq!(read_path, claimed);
        assert_eq!(back.handle, "obs:42");
        assert_eq!(back.stamp_key, key);
        // The recorded path alone reads as gone once claimed.
        assert!(matches!(
            ReviewHandoverFile::read_from(&path),
            Err(WorkdirReadError::NotFound(_))
        ));
    }

    #[test]
    fn execute_writes_an_external_handover_with_the_configured_grader() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(external_agent()),
            AgentBackend::External,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json".to_string(),
        );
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
        assert_eq!(spawn.backend, AgentBackend::External);
        assert_eq!(spawn.container_id, None);
        let handover_path = spawn.handover_path.clone().unwrap();
        let back = HandoverFile::read_from(Path::new(&handover_path)).unwrap();
        assert_eq!(back.backend, AgentBackend::External);
        assert_eq!(
            back.expected_grader,
            format!("skill-changes-review:{}", back.run_id)
        );
        assert_eq!(back.config_path, "/srv/freshcrab/config.yaml");
        assert_eq!(back.queue_path, "/srv/freshcrab/queue.json");
        // The external brief is container-local: tools on PATH
        // with the freshcrab binary and the daemon's real paths,
        // and no trace of the Muse variant.
        assert!(back.brief_text.contains("## Tools on PATH"));
        assert!(back.brief_text.contains(
            "freshcrab --config '/srv/freshcrab/config.yaml' --queue '/srv/freshcrab/queue.json' --live heartbeat"
        ));
        assert!(!back.brief_text.contains("## Tools via SSH"));
        assert!(!back.brief_text.contains("## Muse variant"));
        assert!(!back.brief_text.contains("## External variant"));
        // The completion section accepts metered usage.
        assert!(back.brief_text.contains("your metered token counts"));
    }

    #[test]
    fn execute_absolutizes_relative_config_and_queue_paths() {
        // The daemon is normally invoked with the relative CLI
        // defaults (`config.yaml` / `queue.json`); the watcher
        // container's cwd is not the daemon's, so the written
        // file and brief must carry absolute paths.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(external_agent()),
            AgentBackend::External,
            "config.yaml".to_string(),
            "queue.json".to_string(),
        );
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
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(back.config_path, cwd.join("config.yaml").to_str().unwrap());
        assert_eq!(back.queue_path, cwd.join("queue.json").to_str().unwrap());
        // The heartbeat line carries the absolute paths,
        // escaped for the shell: the relative CLI defaults were
        // absolutized to the daemon's cwd. The raw field
        // assertions above pin the literal paths; the command
        // expectation uses the escaped form. Apostrophe coverage
        // lives in the renderer's quoting tests, not here: these
        // paths come from the daemon cwd.
        assert!(back.brief_text.contains(&format!(
            "freshcrab --config '{}' --queue '{}' --live heartbeat",
            escape_shell_single_quotes(&back.config_path),
            escape_shell_single_quotes(&back.queue_path),
        )));
    }

    #[test]
    fn execute_refuses_empty_config_and_queue_paths() {
        // An empty config or queue path is refused before
        // resolving: the resolved empty path is the working
        // directory itself, which is absolute, so the absolute
        // check below would not catch it — and the handover
        // file must never carry the daemon's cwd as its config
        // or queue path.
        let dir = crate::test_support::test_tempdir().unwrap();
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let empty_config = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(external_agent()),
            AgentBackend::External,
            String::new(),
            "queue.json".to_string(),
        );
        let err = empty_config
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap_err();
        assert!(err.contains("config path is empty"), "{err}");
        let empty_queue = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(external_agent()),
            AgentBackend::External,
            "config.yaml".to_string(),
            String::new(),
        );
        let err = empty_queue
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap_err();
        assert!(err.contains("queue path is empty"), "{err}");
    }

    #[test]
    fn execute_external_without_a_grader_prefix_refuses() {
        // The executor fails closed when the agent section
        // carries no grader prefix: no handover file, no spawn.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut agent = external_agent();
        agent.grader_prefix = None;
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(agent),
            AgentBackend::External,
            "/srv/freshcrab/config.yaml".to_string(),
            "/srv/freshcrab/queue.json".to_string(),
        );
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let err = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap_err();
        assert!(err.contains("grader_prefix"), "{err}");
        assert!(
            crate::test_support::test_tempdir_unowned_entry_names(dir.path())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn expected_grader_names_the_review_agent_for_the_run() {
        assert_eq!(
            expected_grader(AgentBackend::Muse, None, "run-1").unwrap(),
            "muse-ocr-delegate:run-1"
        );
        assert_eq!(
            expected_grader(
                AgentBackend::External,
                Some("skill-changes-review"),
                "run-1"
            )
            .unwrap(),
            "skill-changes-review:run-1"
        );
        assert!(expected_grader(AgentBackend::External, None, "run-1").is_err());
        assert!(expected_grader(AgentBackend::Opencode, None, "run-1").is_err());
        assert!(expected_grader(AgentBackend::Auto, None, "run-1").is_err());
    }

    #[test]
    fn render_external_brief_fails_closed_without_the_appendix() {
        // No appendix at all, and a Muse-only appendix: both
        // fail instead of handing the watcher a container brief.
        let plain = "# Update worker brief\n\n## Tools in the container\n\n## Steps (in order)\n\n7. file\n\n## Completion file\n";
        assert!(
            render_external_brief(
                plain,
                &factory_plan(),
                "run-1",
                "default",
                Path::new("/srv"),
                "/srv/freshcrab/config.yaml",
                "/srv/freshcrab/queue.json",
            )
            .is_err()
        );
        let muse_only = format!(
            "{plain}\n## Muse variant\n\n### Tools via SSH\n\ntools\n\n### Step 7 (Muse)\n\nstep\n\n### Completion file (Muse)\n\ncompletion\n"
        );
        assert!(
            render_external_brief(
                &muse_only,
                &factory_plan(),
                "run-1",
                "default",
                Path::new("/srv"),
                "/srv/freshcrab/config.yaml",
                "/srv/freshcrab/queue.json",
            )
            .is_err()
        );
    }

    #[test]
    fn render_external_brief_quotes_config_and_queue_paths() {
        // The external heartbeat names the daemon's config
        // and queue paths, so a space or an apostrophe in either
        // must stay one shell argument.
        let brief = render_external_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/fresh crab/config.yaml",
            "/srv/queue $o'brien \"x\".json",
        )
        .unwrap();
        assert!(brief.contains(
            "--config '/srv/fresh crab/config.yaml' --queue '/srv/queue $o'\\''brien \"x\".json' --live heartbeat",
        ));
        assert!(!brief.contains("<config-path>"));
        assert!(!brief.contains("<config-path-quoted>"));
        assert!(!brief.contains("<queue-path>"));
        assert!(!brief.contains("<queue-path-quoted>"));
    }

    #[test]
    fn render_external_brief_resolves_sections_before_interpolating_paths() {
        // The same heading-like
        // filenames, in the queue path and in the config path —
        // both are interpolated into the tools section, so the
        // section lookup must run on the pristine brief.
        for (config_path, queue_path) in [
            (
                "/srv/freshcrab/config.yaml",
                "/srv/freshcrab/queue ## Steps (in order).json",
            ),
            (
                "/srv/freshcrab/config ## Steps (in order).yaml",
                "/srv/freshcrab/queue.json",
            ),
            (
                "/srv/freshcrab/config.yaml",
                "/srv/freshcrab/queue ## External variant.json",
            ),
            (
                "/srv/freshcrab/config.yaml",
                "/srv/freshcrab/queue ## Muse variant.json",
            ),
            (
                "/srv/freshcrab/config.yaml",
                "/srv/freshcrab/queue o'brien.json",
            ),
        ] {
            let brief = render_external_brief(
                WORKER_BRIEF_MD,
                &factory_plan(),
                "run-1",
                "default",
                Path::new("/srv/freshcrab"),
                config_path,
                queue_path,
            )
            .unwrap();
            // The heartbeat command carries the paths escaped
            // for the shell, never raw: an apostrophe in either
            // path must stay one argument (same pattern as the
            // absolutize test above).
            assert!(
                brief.contains(&format!(
                    "--config '{}' --queue '{}' --live heartbeat",
                    escape_shell_single_quotes(config_path),
                    escape_shell_single_quotes(queue_path),
                )),
                "{brief}"
            );
            assert!(brief.contains("Hand the filing over — you never file in this run"));
            assert!(!brief.contains("ocr review --format json"));
            assert!(brief.contains("1. **Branch from the devel project.**"));
            assert!(brief.contains("6. **Adversarial audit.**"));
            assert!(!brief.contains("## Muse variant (Muse backend only)"));
            assert!(!brief.contains("The daemon renders the Muse worker's brief from this file"));
            assert!(!brief.contains("## External variant (external backend only)"));
            assert!(
                !brief.contains("The daemon renders the external watcher's brief from this file")
            );
        }
    }

    #[test]
    fn render_muse_brief_ignores_inline_external_variant_mention() {
        // In a Muse-only brief, an inline mention of
        // `## External variant` in the Muse appendix must not
        // become a second range ending at EOF: deleting from the
        // mention to EOF and reusing the original outer end for
        // the appendix drop panics in replace_range. The mention
        // sits in the appendix intro prose — dropped with the
        // appendix, never spliced — so the rendered brief must
        // not carry it.
        let brief = strip_external_variant_appendix(WORKER_BRIEF_MD);
        let brief = brief.replacen(
            "## Muse variant (Muse backend only)\n",
            "## Muse variant (Muse backend only)\n\nSee `## External variant` for the other backend.\n",
            1,
        );
        let rendered = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(!rendered.contains("## Muse variant"));
        assert!(!rendered.contains("## External variant"));
        assert!(rendered.contains("## Tools via SSH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        assert!(rendered.contains("1. **Branch from the devel project.**"));
    }

    #[test]
    fn render_external_brief_ignores_inline_muse_variant_mention() {
        // In an External-only brief, an inline
        // mention of `## Muse variant` in the External appendix
        // must not become a second range ending at EOF.
        let brief = strip_muse_variant_appendix(WORKER_BRIEF_MD);
        let brief = brief.replacen(
            "## External variant (external backend only)\n",
            "## External variant (external backend only)\n\nSee `## Muse variant` for the other backend.\n",
            1,
        );
        let rendered = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(!rendered.contains("## External variant"));
        assert!(!rendered.contains("## Muse variant"));
        assert!(rendered.contains("## Tools on PATH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        assert!(rendered.contains("1. **Branch from the devel project.**"));
    }

    #[test]
    fn render_muse_brief_ignores_inline_steps_mention() {
        // An inline mention of the Steps heading must not
        // be mistaken for the section — the section lookup must
        // match a top-level heading line.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Steps (in order)\n",
            "See ## Steps (in order) for the order.\n\n## Steps (in order)\n",
            1,
        );
        let rendered = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        // The inserted mention is base-brief prose before
        // the section, so it must survive the splice.
        assert!(rendered.contains("See ## Steps (in order) for the order."));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        assert!(rendered.contains("1. **Branch from the devel project.**"));
    }

    #[test]
    fn find_heading_line_matches_complete_titles_only() {
        // The heading is a complete title - a longer-titled
        // section (`## External variant notes`) must not match a
        // search for `## External variant`, and the search must
        // continue to the complete title below it. The variant
        // headings carry a parenthetical suffix, so that shape
        // still matches.
        let text = "## External variant notes\n\nnotes.\n\n## External variant (external backend only)\n\nreal.\n";
        assert_eq!(
            find_heading_line(text, "## External variant"),
            Some(
                text.find("## External variant (external backend only)")
                    .unwrap()
            )
        );
        // Exact title, no suffix, at the end of the text.
        assert_eq!(
            find_heading_line("## Tools in the container", "## Tools in the container"),
            Some(0)
        );
        // A parenthetical suffix that never closes is not a
        // complete title.
        assert_eq!(
            find_heading_line("## External variant (notes\n", "## External variant"),
            None
        );
        // A longer title with no complete title below it.
        assert_eq!(
            find_heading_line("## External variant notes\n", "## External variant"),
            None
        );
        // Text after the closing paren is not a complete title.
        assert_eq!(
            find_heading_line(
                "## External variant (external backend only) notes\n",
                "## External variant"
            ),
            None
        );
    }

    #[test]
    fn find_heading_line_rejects_parenthetical_decoys() {
        // Any parenthetical text is not a
        // complete title — only the bare heading and that heading's
        // own appendix suffix match (see the cross-matched test).
        // A decoy before the real heading must be skipped.
        let text = "## External variant (notes) extra (draft)\n\ndecoy.\n\n## External variant (external backend only)\n\nreal.\n";
        assert_eq!(
            find_heading_line(text, "## External variant"),
            Some(
                text.find("## External variant (external backend only)")
                    .unwrap()
            )
        );
        // A Tools decoy is not the Tools section.
        assert_eq!(
            find_heading_line(
                "## Tools in the container (notes)\n\ndecoy.\n",
                "## Tools in the container"
            ),
            None
        );
        // A second suffix after a supported one is not a
        // complete title either.
        assert_eq!(
            find_heading_line(
                "## Muse variant (Muse backend only) (draft)\n",
                "## Muse variant"
            ),
            None
        );
        // An unknown suffix alone is not a complete title.
        assert_eq!(
            find_heading_line("## External variant (draft)\n", "## External variant"),
            None
        );
        // The two supported suffixes still match.
        assert_eq!(
            find_heading_line("## Muse variant (Muse backend only)\n", "## Muse variant"),
            Some(0)
        );
        assert_eq!(
            find_heading_line(
                "## External variant (external backend only)\n",
                "## External variant"
            ),
            Some(0)
        );
    }

    #[test]
    fn find_heading_line_rejects_cross_matched_suffix() {
        // The suffix allowlist was
        // global, so `## Muse variant (external backend only)`
        // matched a search for `## Muse variant` — a heading
        // carrying the other variant suffix is
        // self-contradictory, not that variant appendix. The
        // suffix is scoped per heading: each variant heading
        // accepts only its own suffix, any other heading accepts
        // no suffix at all.
        assert_eq!(
            find_heading_line(
                "## Muse variant (external backend only)\n",
                "## Muse variant"
            ),
            None
        );
        assert_eq!(
            find_heading_line(
                "## External variant (Muse backend only)\n",
                "## External variant"
            ),
            None
        );
        // A cross-matched decoy before the real appendix is
        // skipped, not resolved.
        let text = "## Muse variant (external backend only)\n\ndecoy.\n\n## Muse variant (Muse backend only)\n\nreal.\n";
        assert_eq!(
            find_heading_line(text, "## Muse variant"),
            Some(text.find("## Muse variant (Muse backend only)").unwrap())
        );
        // A supported suffix on a non-variant heading is not a
        // complete title either.
        assert_eq!(
            find_heading_line(
                "## Tools in the container (Muse backend only)\n\ndecoy.\n",
                "## Tools in the container"
            ),
            None
        );
        assert_eq!(
            find_heading_line(
                "### Tools via SSH (external backend only)\n",
                "### Tools via SSH"
            ),
            None
        );
    }

    #[test]
    fn find_heading_line_rejects_unseparated_suffix() {
        // `## External variant(external
        // backend only)` — no separator between the title and
        // the suffix — is a different, longer-titled section,
        // not the appendix: trim() accepted it, it won before
        // the real appendix and then failed to find Tools. The
        // suffix must be separated from the title by
        // whitespace. Pinned for both variants.
        assert_eq!(
            find_heading_line(
                "## External variant(external backend only)\n",
                "## External variant"
            ),
            None
        );
        assert_eq!(
            find_heading_line("## Muse variant(Muse backend only)\n", "## Muse variant"),
            None
        );
        // A no-separator decoy before the real appendix is
        // skipped, not resolved.
        let text = "## External variant(external backend only)\n\ndecoy.\n\n## External variant (external backend only)\n\nreal.\n";
        assert_eq!(
            find_heading_line(text, "## External variant"),
            Some(
                text.find("## External variant (external backend only)")
                    .unwrap()
            )
        );
        let text = "## Muse variant(Muse backend only)\n\ndecoy.\n\n## Muse variant (Muse backend only)\n\nreal.\n";
        assert_eq!(
            find_heading_line(text, "## Muse variant"),
            Some(text.find("## Muse variant (Muse backend only)").unwrap())
        );
    }

    #[test]
    fn render_muse_brief_skips_a_similarly_named_section_before_the_appendix() {
        // A `## Muse variant notes` section before the real
        // `## Muse variant (Muse backend only)` appendix must not
        // be mistaken for the appendix: a prefix match would
        // resolve the notes section as the appendix and fail
        // closed on the missing Tools subsection.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Muse variant (Muse backend only)\n",
            "## Muse variant notes\n\nThese notes are not the appendix.\n\n## Muse variant (Muse backend only)\n",
            1,
        );
        let rendered = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools via SSH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        assert!(rendered.contains("## Muse variant notes"));
        assert!(!rendered.contains("## Muse variant (Muse backend only)"));
    }

    #[test]
    fn render_external_brief_skips_a_similarly_named_section_before_the_appendix() {
        // A `## External variant notes` section
        // before the real `## External variant (external backend
        // only)` appendix must not be mistaken for the appendix.
        let brief = WORKER_BRIEF_MD.replacen(
            "## External variant (external backend only)\n",
            "## External variant notes\n\nThese notes are not the appendix.\n\n## External variant (external backend only)\n",
            1,
        );
        let rendered = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools on PATH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        assert!(rendered.contains("## External variant notes"));
        assert!(!rendered.contains("## External variant (external backend only)"));
    }

    #[test]
    fn render_muse_brief_skips_parenthetical_external_appendix_decoy() {
        // A `## External variant (notes)
        // extra (draft)` decoy before the real appendix must not
        // be resolved as the appendix — the renderer would select
        // the decoy and fail closed on its missing subsections.
        let brief = WORKER_BRIEF_MD.replacen(
            "## External variant (external backend only)\n",
            "## External variant (notes) extra (draft)\n\nThese notes are not the appendix.\n\n## External variant (external backend only)\n",
            1,
        );
        let rendered = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools via SSH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        // The real external appendix was dropped, not left behind.
        assert!(!rendered.contains("## External variant (external backend only)"));
        assert!(!rendered.contains("### Tools on PATH"));
        // The decoy itself survives as ordinary text.
        assert!(rendered.contains("## External variant (notes) extra (draft)"));
    }

    #[test]
    fn render_muse_brief_skips_parenthetical_tools_decoy() {
        // A `## Tools in the container
        // (notes)` decoy before the real Tools section must not
        // be resolved as the Tools section — the splice would
        // replace the decoy and leave the real section behind.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Tools in the container\n",
            "## Tools in the container (notes)\n\nThese notes are not the Tools section.\n\n## Tools in the container\n",
            1,
        );
        let rendered = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools via SSH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        // The real Tools section was replaced, not left behind.
        assert!(!rendered.contains("## Tools in the container\n"));
        // The decoy itself survives as ordinary text.
        assert!(rendered.contains("## Tools in the container (notes)"));
    }

    #[test]
    fn render_muse_brief_skips_cross_matched_muse_appendix_decoy() {
        // A `## Muse variant
        // (external backend only)` decoy before the real appendix
        // must not be resolved as the appendix — the suffix
        // belongs to the other variant.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Muse variant (Muse backend only)\n",
            "## Muse variant (external backend only)\n\nThese notes are not the appendix.\n\n## Muse variant (Muse backend only)\n",
            1,
        );
        let rendered = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools via SSH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        // The real appendix was dropped, not left behind.
        assert!(!rendered.contains("## Muse variant (Muse backend only)"));
        // The decoy itself survives as ordinary text.
        assert!(rendered.contains("## Muse variant (external backend only)"));
    }

    #[test]
    fn render_muse_brief_fails_closed_on_cross_matched_only_appendix() {
        // When the only Muse appendix
        // heading carries the other variant suffix, there is no
        // Muse appendix to render from — fail closed instead of
        // splicing the wrong variant subsections.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Muse variant (Muse backend only)\n",
            "## Muse variant (external backend only)\n",
            1,
        );
        let err = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap_err();
        assert_eq!(err, "brief has no Muse variant appendix to render from");
    }

    #[test]
    fn render_external_brief_fails_closed_on_cross_matched_only_appendix() {
        // When the
        // only External appendix heading carries the other
        // variant suffix, there is no External appendix to render
        // from — fail closed instead of splicing the wrong
        // variant subsections.
        let brief = WORKER_BRIEF_MD.replacen(
            "## External variant (external backend only)\n",
            "## External variant (Muse backend only)\n",
            1,
        );
        let err = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap_err();
        assert_eq!(err, "brief has no External variant appendix to render from");
    }

    #[test]
    fn render_external_brief_skips_parenthetical_muse_appendix_decoy() {
        // A `## Muse variant
        // (notes) extra (draft)` decoy before the real appendix
        // must not be resolved as the appendix.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Muse variant (Muse backend only)\n",
            "## Muse variant (notes) extra (draft)\n\nThese notes are not the appendix.\n\n## Muse variant (Muse backend only)\n",
            1,
        );
        let rendered = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools on PATH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        // The real Muse appendix was dropped, not left behind.
        assert!(!rendered.contains("## Muse variant (Muse backend only)"));
        assert!(!rendered.contains("### Tools via SSH"));
        // The decoy itself survives as ordinary text.
        assert!(rendered.contains("## Muse variant (notes) extra (draft)"));
    }

    #[test]
    fn render_external_brief_skips_parenthetical_tools_decoy() {
        // A `## Tools in the
        // container (notes)` decoy before the real Tools section
        // must not be resolved as the Tools section.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Tools in the container\n",
            "## Tools in the container (notes)\n\nThese notes are not the Tools section.\n\n## Tools in the container\n",
            1,
        );
        let rendered = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools on PATH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        // The real Tools section was replaced, not left behind.
        assert!(!rendered.contains("## Tools in the container\n"));
        // The decoy itself survives as ordinary text.
        assert!(rendered.contains("## Tools in the container (notes)"));
    }

    #[test]
    fn render_external_brief_skips_cross_matched_external_appendix_decoy() {
        // A `## External
        // variant (Muse backend only)` decoy before the real
        // appendix must not be resolved as the appendix.
        let brief = WORKER_BRIEF_MD.replacen(
            "## External variant (external backend only)\n",
            "## External variant (Muse backend only)\n\nThese notes are not the appendix.\n\n## External variant (external backend only)\n",
            1,
        );
        let rendered = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools on PATH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        // The real appendix was dropped, not left behind.
        assert!(!rendered.contains("## External variant (external backend only)"));
        // The decoy itself survives as ordinary text.
        assert!(rendered.contains("## External variant (Muse backend only)"));
    }

    #[test]
    fn render_external_brief_skips_unseparated_external_appendix_decoy() {
        // A `## External variant(external
        // backend only)` decoy — no separator — before the real
        // appendix must not be resolved as the appendix: it won
        // the heading search and then failed to find Tools.
        let brief = WORKER_BRIEF_MD.replacen(
            "## External variant (external backend only)\n",
            "## External variant(external backend only)\n\nThese notes are not the appendix.\n\n## External variant (external backend only)\n",
            1,
        );
        let rendered = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools on PATH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        // The real appendix was dropped, not left behind.
        assert!(!rendered.contains("## External variant (external backend only)"));
        // The decoy itself survives as ordinary text.
        assert!(rendered.contains("## External variant(external backend only)"));
    }

    #[test]
    fn render_muse_brief_skips_unseparated_muse_appendix_decoy() {
        // A `## Muse variant(Muse
        // backend only)` decoy — no separator — before the real
        // appendix must not be resolved as the appendix.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Muse variant (Muse backend only)\n",
            "## Muse variant(Muse backend only)\n\nThese notes are not the appendix.\n\n## Muse variant (Muse backend only)\n",
            1,
        );
        let rendered = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("## Tools via SSH"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        // The real appendix was dropped, not left behind.
        assert!(!rendered.contains("## Muse variant (Muse backend only)"));
        // The decoy itself survives as ordinary text.
        assert!(rendered.contains("## Muse variant(Muse backend only)"));
    }

    #[test]
    fn render_external_brief_ignores_inline_steps_mention() {
        // Same inline Steps mention.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Steps (in order)\n",
            "See ## Steps (in order) for the order.\n\n## Steps (in order)\n",
            1,
        );
        let rendered = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        // The inserted mention is base-brief prose before
        // the section, so it must survive the splice.
        assert!(rendered.contains("See ## Steps (in order) for the order."));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        assert!(rendered.contains("1. **Branch from the devel project.**"));
    }

    #[test]
    fn render_muse_brief_ignores_inline_tools_mention() {
        // An inline mention of the Tools heading must not
        // be mistaken for the section either.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Tools in the container\n",
            "See ## Tools in the container for the tools.\n\n## Tools in the container\n",
            1,
        );
        let rendered = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        // The inserted mention is base-brief prose before
        // the section, so it must survive the splice.
        assert!(rendered.contains("See ## Tools in the container for the tools."));
        assert!(rendered.contains("## Tools via SSH"));
        // The genuine Tools section body must be gone: a splice
        // ending at the genuine heading would leave the
        // container Tools section behind.
        // (The mention line itself is base-brief prose before
        // the section, so it survives — only the section goes.)
        assert!(!rendered.contains("pinned to defined versions"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
    }

    #[test]
    fn render_external_brief_ignores_inline_tools_mention() {
        // Same inline Tools mention —
        // the external render resolves the Tools section the
        // same way, so the mention must not be mistaken for
        // the section either.
        let brief = WORKER_BRIEF_MD.replacen(
            "## Tools in the container\n",
            "See ## Tools in the container for the tools.\n\n## Tools in the container\n",
            1,
        );
        let rendered = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        // The inserted mention is base-brief prose before
        // the section, so it must survive the splice.
        assert!(rendered.contains("See ## Tools in the container for the tools."));
        assert!(rendered.contains("## Tools on PATH"));
        // The genuine Tools section body must be gone: a splice
        // ending at the genuine heading would leave the
        // container Tools section behind.
        // (The mention line itself is base-brief prose before
        // the section, so it survives — only the section goes.)
        assert!(!rendered.contains("pinned to defined versions"));
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
    }

    #[test]
    fn splice_ranges_must_be_disjoint() {
        // The splice ranges resolved on the pristine brief
        // must be disjoint — an overlap means the resolved
        // sections are inconsistent, and applying the splices
        // would panic or delete the wrong text.
        assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 10, 20), ("c", 30, 40)]).is_ok());
        assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 20, 30)]).is_ok());
        // An empty range on a replaced span's boundary, and two
        // empty ranges at one point, are disjoint -- but an empty
        // insertion strictly inside a replaced span is rejected:
        // the later replacement would swallow the insertion.
        assert!(check_ranges_disjoint(&[("a", 5, 5), ("b", 5, 5)]).is_ok());
        assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 10, 10)]).is_ok());
        assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 0, 0)]).is_ok());
        assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 5, 5)]).is_err());
        // A partial overlap, and a range nested inside another.
        assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 5, 15)]).is_err());
        assert!(check_ranges_disjoint(&[("a", 0, 20), ("b", 5, 10)]).is_err());
        assert!(check_ranges_disjoint(&[("a", 10, 20), ("b", 0, 10), ("c", 15, 25)]).is_err());
        // The error names each overlapping section together with
        // its byte range, so a failure says which sections
        // collided and where.
        let err = check_ranges_disjoint(&[("Tools", 0, 10), ("Step 7", 5, 15)]).unwrap_err();
        assert!(err.contains("Tools 0..10"), "{err}");
        assert!(err.contains("Step 7 5..15"), "{err}");
    }

    #[test]
    fn strip_variant_appendix_ignores_inline_mention() {
        // An inline mention of an appendix heading is not
        // the appendix — the strip must leave the brief alone.
        let brief = "## Tools in the container\n\nSee `## Muse variant` for the other backend.\n\n## Steps (in order)\n\n1. **Branch.**\n";
        assert_eq!(strip_muse_variant_appendix(brief), brief);
        assert_eq!(strip_external_variant_appendix(brief), brief);
    }

    #[test]
    fn render_muse_brief_ignores_inline_step_7_mention() {
        // An inline mention of a variant subsection
        // heading inside the appendix must not be mistaken for
        // the subsection — the subsection lookup matches a
        // heading line too.
        let brief = WORKER_BRIEF_MD.replacen(
            "### Step 7 (Muse)\n",
            "See ### Step 7 (Muse) below.\n\n### Step 7 (Muse)\n",
            1,
        );
        let rendered = render_muse_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        assert!(rendered.contains("1. **Branch from the devel project.**"));
    }

    #[test]
    fn render_external_brief_ignores_inline_step_7_mention() {
        // Same inline Step 7 mention
        // inside the appendix — the subsection lookup matches
        // a heading line too.
        let brief = WORKER_BRIEF_MD.replacen(
            "### Step 7 (External)\n",
            "See ### Step 7 (External) below.\n\n### Step 7 (External)\n",
            1,
        );
        let rendered = render_external_brief(
            &brief,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .unwrap();
        assert!(rendered.contains("Hand the filing over — you never file in this run"));
        assert!(rendered.contains("1. **Branch from the devel project.**"));
    }

    #[test]
    fn render_external_spawn_brief_fills_every_placeholder() {
        let mut item = spawn_fixture();
        item.backend = AgentBackend::External;
        item.expected_grader = "skill-changes-review:run-1".to_string();
        item.config_path = "/srv/freshcrab/config.yaml".to_string();
        item.queue_path = "/srv/freshcrab/queue.json".to_string();
        let brief = render_external_spawn_brief(
            &item,
            Path::new("/srv/freshcrab/handover/run-1.json"),
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        assert!(brief.contains("skill-changes-review:run-1"));
        assert!(brief.contains("/srv/freshcrab/config.yaml"));
        assert!(brief.contains("/srv/freshcrab/queue.json"));
        assert!(brief.contains("external watcher container"));
        assert!(!brief.contains("{{"));
    }

    #[test]
    fn render_external_spawn_brief_quotes_config_and_queue_paths() {
        // The spawn wrapper names the same two paths in its own
        // heartbeat line, so the same quoting applies there: a
        // space in the config path, an apostrophe in the queue
        // path, each staying one shell argument.
        let mut item = spawn_fixture();
        item.backend = AgentBackend::External;
        item.expected_grader = "skill-changes-review:run-1".to_string();
        item.config_path = "/srv/fresh crab/config.yaml".to_string();
        item.queue_path = "/srv/queue $o'brien \"x\".json".to_string();
        let brief = render_external_spawn_brief(
            &item,
            Path::new("/srv/freshcrab/handover/run-1.json"),
            Path::new("/srv/freshcrab"),
        )
        .unwrap();
        // The literal fields name the raw paths —
        // the escaped form there would disagree with the files
        // the daemon holds — while the heartbeat line names the
        // single-quote-escaped form.
        assert!(brief.contains("- Daemon config: /srv/fresh crab/config.yaml"));
        assert!(brief.contains("- Daemon queue: /srv/queue $o'brien \"x\".json"));
        assert!(brief.contains(
            "--config '/srv/fresh crab/config.yaml' --queue '/srv/queue $o'\\''brien \"x\".json' --live heartbeat",
        ));
    }

    #[test]
    fn render_external_delegate_brief_fills_every_placeholder() {
        let mut brief = delegate_fixture();
        brief.expected_grader = "skill-changes-review:muse-run-1".to_string();
        let rendered = render_external_delegate_brief(&brief).unwrap();
        assert!(rendered.contains("skill-changes-review:muse-run-1"));
        assert!(rendered.contains("the latest grading of the latest tree supersedes"));
        assert!(!rendered.contains("{{"));
    }

    #[test]
    fn leap_spawn_pins_maintained_package() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            dir.path()
                .join("config.yaml")
                .to_string_lossy()
                .into_owned(),
            dir.path().join("queue.json").to_string_lossy().into_owned(),
        );
        let mut plan = factory_plan();
        plan.target = Target::Leap {
            version: "15.6".into(),
        };
        plan.devel_project = None;
        plan.devel_package = None;
        let execution = executor
            .execute(
                &plan,
                &FakeObsGateway::new(),
                &DryRun::new(false),
                &mut |_, _| Ok(()),
                None,
                None,
            )
            .unwrap();
        let Execution::Started { spawn } = execution else {
            panic!("expected Started")
        };
        let target = serde_json::to_value(spawn.build_target).unwrap();
        assert_eq!(target["package"], "foo");
        assert_eq!(target["project"], "home:scarabeus_iv");
    }

    #[test]
    fn execute_writes_the_resolved_alias_for_an_unlabeled_entry() {
        // The handover file and its brief name the resolved alias
        // for an unlabeled entry, not the empty label: the worker
        // files through the filing alias, so the file must say so.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            dir.path()
                .join("config.yaml")
                .to_string_lossy()
                .into_owned(),
            dir.path().join("queue.json").to_string_lossy().into_owned(),
        );
        let mut plan = factory_plan();
        plan.instance = String::new();
        plan.devel_package = Some("renamed".into());
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap();
        let spawn = match execution {
            Execution::Started { spawn } => spawn,
            other => panic!("expected Started, got {other:?}"),
        };
        let target = serde_json::to_value(&spawn.build_target).unwrap();
        assert_eq!(target["instance"], "default");
        assert_eq!(target["project"], "home:scarabeus_iv");
        assert_eq!(target["package"], "renamed");
        let handover_path = spawn.handover_path.clone().unwrap();
        let back = HandoverFile::read_from(Path::new(&handover_path)).unwrap();
        assert_eq!(back.instance, "default");
        // The heartbeat keeps the entry identity, not the alias:
        // the queue entry for this run is labeled with the empty
        // string, so the heartbeat must carry that.
        assert_eq!(back.heartbeat.instance, "");
        assert!(
            back.brief_text
                .contains("- Package: foo (instance default)")
        );
    }

    #[test]
    fn heartbeat_uses_the_handover_identity_for_an_unlabeled_run() {
        // The handover
        // wrote the resolved alias into heartbeat.instance, so the
        // worker reported `default` while the queue entry is
        // labeled with the empty string, and the heartbeat CLI
        // refused with "no queue entry for foo on default" — the
        // lock then went stale and the worker was told to stop.
        // Heartbeat the unlabeled entry using the handover's own
        // heartbeat identity: it must land on the entry.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            dir.path()
                .join("config.yaml")
                .to_string_lossy()
                .into_owned(),
            dir.path().join("queue.json").to_string_lossy().into_owned(),
        );
        let mut plan = factory_plan();
        plan.instance = String::new();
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
        assert_eq!(back.heartbeat.package, "foo");
        assert_eq!(back.heartbeat.instance, "");
        // The unlabeled queue entry, locked as the daemon leaves
        // it for a running worker.
        let queue_path = dir.path().join("queue.json");
        let entry = r#"{"package": "foo", "instance": "", "factory_version": "1.9", "upstream_version": "2.0", "status": "pending", "created_at": "1000", "updated_at": "1000", "lock": {"locked_by": "worker-1", "locked_at": "1000", "last_progress_at": "1000"}}"#;
        std::fs::write(
            &queue_path,
            format!("{{\"entries\": [{entry}], \"reviews\": []}}"),
        )
        .unwrap();
        let mut q = Queue::open(queue_path.to_str().unwrap()).unwrap();
        q.heartbeat_entry_for(
            &back.heartbeat.package,
            &back.heartbeat.instance,
            Some("build".to_string()),
            HandoffProgress::default(),
            2000,
            &dry,
        )
        .unwrap();
        let lock = q.find_for("foo", "").unwrap().lock.clone().unwrap();
        assert_eq!(lock.step.as_deref(), Some("build"));
    }

    #[test]
    fn handover_round_trips_plan_cves_through_cve_id() {
        // The handover file carries the plan's CVEs as geectl
        // CveIds: the write serializes them and the read
        // deserializes them back to the same ids.
        let mut plan = factory_plan();
        plan.cves = vec![
            crate::cve::CveId::parse("CVE-2026-12345").unwrap(),
            crate::cve::CveId::parse("cve-2024-1234").unwrap(),
        ];
        let mut file = spawn_fixture();
        file.plan = plan;
        let text = serde_json::to_string_pretty(&file).unwrap();
        let back: HandoverFile = serde_json::from_str(&text).unwrap();
        assert_eq!(
            back.plan
                .cves
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>(),
            vec!["CVE-2026-12345", "CVE-2024-1234"]
        );
    }

    #[test]
    fn handover_read_from_round_trips_the_written_file() {
        // The collect path reads the handover the daemon wrote:
        // the read must return the same run id and state.
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            dir.path()
                .join("config.yaml")
                .to_string_lossy()
                .into_owned(),
            dir.path().join("queue.json").to_string_lossy().into_owned(),
        );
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
        let dir = crate::test_support::test_tempdir().unwrap();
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
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            String::new(),
            String::new(),
        );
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
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            None,
            AgentBackend::Muse,
            String::new(),
            String::new(),
        );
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
        let dir = crate::test_support::test_tempdir().unwrap();
        let executor = HandoverExecutor::new(
            dir.path().to_path_buf(),
            Some(muse_agent()),
            AgentBackend::Muse,
            dir.path()
                .join("config.yaml")
                .to_string_lossy()
                .into_owned(),
            dir.path().join("queue.json").to_string_lossy().into_owned(),
        );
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

    fn write_sibling_handover_file(
        dir: &std::path::Path,
        run_id: &str,
        state: &str,
    ) -> std::path::PathBuf {
        // A second run sharing the handover dir: its own
        // handover file and its own work directory, so a test
        // can point one run's completion path at the other's
        // file. `write_handover_file` always writes a run-1
        // file, so the run id and paths are rewritten here.
        let path = write_handover_file(dir, &format!("{run_id}.json"), state);
        let workdir = dir.join("work").join(run_id);
        std::fs::create_dir_all(&workdir).unwrap();
        let mut file = read_handover_file(&path);
        file.run_id = run_id.to_string();
        file.workdir = workdir.to_string_lossy().into_owned();
        file.completion_path = workdir
            .join("completion.json")
            .to_string_lossy()
            .into_owned();
        file.verdict_path = workdir.join("verdict.json").to_string_lossy().into_owned();
        file.log_path = workdir.join("agent-log.txt").to_string_lossy().into_owned();
        std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        path
    }

    #[test]
    fn preview_revoke_outcome_mirrors_live_without_mutating() {
        let dir = crate::test_support::test_tempdir().unwrap();
        // Requested at its recorded path would be removed.
        let requested = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let before = std::fs::read(&requested).unwrap();
        assert_eq!(
            preview_revoke_outcome(&requested, "run-1").unwrap(),
            RevokeOutcome::Removed
        );
        assert_eq!(std::fs::read(&requested).unwrap(), before);
        // Claimed/working with a sidecar would revoke with it.
        let working = write_handover_file(dir.path(), "run-1.json", "working");
        std::fs::write(dir.path().join("work/run-1/completion.json"), "{}").unwrap();
        assert_eq!(
            preview_revoke_outcome(&working, "run-1").unwrap(),
            RevokeOutcome::RevokedWithCompletion
        );
        assert_eq!(read_handover_file(&working).state, "working");
        // Terminal parks; gone is gone.
        let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert_eq!(
            preview_revoke_outcome(&completed, "run-1").unwrap(),
            RevokeOutcome::Completed
        );
        assert_eq!(
            preview_revoke_outcome(&dir.path().join("gone.json"), "run-1").unwrap(),
            RevokeOutcome::Gone
        );
    }

    #[test]
    fn inspect_handover_for_revoke_reports_without_mutating() {
        // The read-only inspect mirrors the revoke's first phase:
        // completed and failed park, a revocable file reports
        // none, a gone file reports gone, a malformed file errors
        // permanent — and the file bytes never change.
        let dir = crate::test_support::test_tempdir().unwrap();
        let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert_eq!(
            inspect_handover_for_revoke(&completed, "run-1").unwrap(),
            Some(RevokeOutcome::Completed)
        );
        let failed = write_handover_file(dir.path(), "run-2.json", HANDOVER_STATE_FAILED);
        assert_eq!(
            inspect_handover_for_revoke(&failed, "run-1").unwrap(),
            Some(RevokeOutcome::Failed)
        );
        let requested = write_handover_file(dir.path(), "run-3.json", HANDOVER_STATE_REQUESTED);
        let bytes_before = std::fs::read(&requested).unwrap();
        assert_eq!(
            inspect_handover_for_revoke(&requested, "run-1").unwrap(),
            None
        );
        assert_eq!(std::fs::read(&requested).unwrap(), bytes_before);
        assert_eq!(
            inspect_handover_for_revoke(&dir.path().join("run-9.json"), "run-1").unwrap(),
            Some(RevokeOutcome::Gone)
        );
        let malformed = dir.path().join("run-4.json");
        std::fs::write(&malformed, "{not json").unwrap();
        let err = inspect_handover_for_revoke(&malformed, "run-1").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(malformed.exists());
    }

    #[test]
    fn revoke_writes_revoked_into_claimed_file() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let claimed = dir.path().join("run-1.claimed.json");
        // The watcher claims by rename, not copy: after the
        // claim the recorded path is gone (nit 2).
        std::fs::rename(&recorded, &claimed).unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Revoked);
        let revoked = read_handover_file(&claimed);
        assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
        assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
        assert!(!recorded.exists());
    }

    #[test]
    fn revoke_removes_unclaimed_file() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
    }

    #[test]
    fn revoke_on_gone_file_is_gone() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let outcome = revoke_handover_file(
            &dir.path().join("run-1.json"),
            "run-1",
            "reclaimed stale lock",
        )
        .unwrap();
        assert_eq!(outcome, RevokeOutcome::Gone);
    }

    #[test]
    fn revoke_errors_on_malformed_file() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("run-1.json");
        std::fs::write(&path, "{not json").unwrap();
        let err = revoke_handover_file(&path, "run-1", "reclaimed stale lock").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(
            err.message().contains("cannot parse handover file"),
            "{err}"
        );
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
        // surface the loop as an error. A directory at the
        // claimed path would not discriminate: it errors under
        // either resolution.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        std::os::unix::fs::symlink("run-1.claimed.json", dir.path().join("run-1.claimed.json"))
            .unwrap();
        let err = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(err.message().contains("is not a regular file"), "{err}");
        let untouched = read_handover_file(&recorded);
        assert_eq!(untouched.state, HANDOVER_STATE_REQUESTED);
        assert_eq!(untouched.revoked, None);
    }

    #[test]
    #[cfg(unix)]
    fn revoke_errors_when_a_parent_component_is_a_symlink_loop() {
        // The loop sits in a parent component, so the metadata
        // pre-check never sees the file itself: the no-follow
        // open fails ELOOP, and the same file must read as
        // permanent there as it does under the pre-check.
        let dir = crate::test_support::test_tempdir().unwrap();
        std::os::unix::fs::symlink("b", dir.path().join("a")).unwrap();
        std::os::unix::fs::symlink("a", dir.path().join("b")).unwrap();
        let recorded = dir.path().join("a").join("run-1.json");
        let err = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(err.message().contains("is not a regular file"), "{err}");
    }

    #[test]
    fn revoke_revokes_non_requested_file_at_recorded_path() {
        // A recorded-path file past `requested` was claimed and
        // written back, or the watcher left it: a worker may
        // exist, so it is revoked, never removed.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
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
        let dir = crate::test_support::test_tempdir().unwrap();
        let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert_eq!(
            mark_handover_collected(&completed, "run-1").unwrap(),
            MarkCollectedOutcome::Marked
        );
        assert!(!completed.exists());
        assert_eq!(
            read_handover_file(&dir.path().join("done").join("run-1.json")).state,
            HANDOVER_STATE_COLLECTED
        );
        for state in [
            HANDOVER_STATE_FAILED,
            HANDOVER_STATE_REVOKED,
            HANDOVER_STATE_REQUESTED,
        ] {
            let path = write_handover_file(dir.path(), "run-2.json", state);
            assert_eq!(
                mark_handover_collected(&path, "run-1").unwrap(),
                MarkCollectedOutcome::NotCompleted
            );
            assert_eq!(read_handover_file(&path).state, state);
        }
    }

    #[test]
    fn mark_collected_archives_claimed_handover_under_done() {
        // The terminal location is `done/<run_id>.json`: the
        // claimed name is the in-flight marker, so a collected
        // run leaves the claimed scan and the archive keeps the
        // collected state. A replay finds the archive instead
        // of reporting the run gone.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        let claimed = dir.path().join("run-1.claimed.json");
        std::fs::rename(&recorded, &claimed).unwrap();
        assert_eq!(
            mark_handover_collected(&recorded, "run-1").unwrap(),
            MarkCollectedOutcome::Marked
        );
        assert!(!recorded.exists());
        assert!(!claimed.exists());
        let archived = dir.path().join("done").join("run-1.json");
        assert_eq!(
            read_handover_file(&archived).state,
            HANDOVER_STATE_COLLECTED
        );
        assert_eq!(
            mark_handover_collected(&recorded, "run-1").unwrap(),
            MarkCollectedOutcome::Marked
        );
        assert_eq!(
            read_handover_file(&archived).state,
            HANDOVER_STATE_COLLECTED
        );
    }

    #[test]
    fn mark_collected_refuses_a_completed_file_for_another_run() {
        // The collect mark is bound to the run collect routed:
        // a completed file naming another run is left in place,
        // not stamped `collected` — the replacement must keep
        // its own state for its own collect.
        let dir = crate::test_support::test_tempdir().unwrap();
        let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert_eq!(
            mark_handover_collected(&completed, "run-2").unwrap(),
            MarkCollectedOutcome::NotCompleted
        );
        assert_eq!(
            read_handover_file(&completed).state,
            HANDOVER_STATE_COMPLETED
        );
        assert_eq!(
            mark_handover_collected(&completed, "run-1").unwrap(),
            MarkCollectedOutcome::Marked
        );
        assert!(!completed.exists());
        assert_eq!(
            read_handover_file(&dir.path().join("done").join("run-1.json")).state,
            HANDOVER_STATE_COLLECTED
        );
    }

    #[test]
    fn collected_mark_requires_durable_rename_even_on_replay() {
        // The mark rename and the archive rename each need
        // their directory sync confirmed before the pending
        // mark clears: a sync failure on either leaves the
        // collected file for the replay, at the live path
        // after the mark and under `done/` after the archive.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        crate::atomic::FAIL_DIR_SYNC.replace(Some(path.clone()));
        assert!(mark_handover_collected(&path, "run-1").is_err());
        assert_eq!(read_handover_file(&path).state, HANDOVER_STATE_COLLECTED);
        crate::atomic::FAIL_DIR_SYNC.replace(Some(path.clone()));
        assert!(mark_handover_collected(&path, "run-1").is_err());
        assert!(!path.exists());
        let archived = dir.path().join("done").join("run-1.json");
        assert_eq!(
            read_handover_file(&archived).state,
            HANDOVER_STATE_COLLECTED
        );
        assert_eq!(
            mark_handover_collected(&path, "run-1").unwrap(),
            MarkCollectedOutcome::Marked
        );
    }

    #[test]
    fn mark_collected_refuses_to_clobber_a_standing_archive() {
        // An archive already standing at the target is the
        // audit record of an earlier collect: the mark refuses
        // and leaves the collected file at its live path
        // instead of renaming over it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        std::fs::create_dir(dir.path().join("done")).unwrap();
        let archived = dir.path().join("done").join("run-1.json");
        std::fs::write(&archived, "earlier collect").unwrap();
        let err = mark_handover_collected(&completed, "run-1").unwrap_err();
        assert!(err.contains("already stands"), "{err}");
        assert_eq!(
            read_handover_file(&completed).state,
            HANDOVER_STATE_COLLECTED
        );
        assert_eq!(
            std::fs::read_to_string(&archived).unwrap(),
            "earlier collect"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mark_collected_refuses_a_symlinked_archive_dir() {
        // A symlinked `done/` would archive out of the
        // handover dir: the mark refuses and leaves the
        // collected file at its live path.
        let dir = crate::test_support::test_tempdir().unwrap();
        let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, dir.path().join("done")).unwrap();
        let err = mark_handover_collected(&completed, "run-1").unwrap_err();
        assert!(err.contains("not a real directory"), "{err}");
        assert_eq!(
            read_handover_file(&completed).state,
            HANDOVER_STATE_COLLECTED
        );
        assert!(!outside.join("run-1.json").exists());
        // With the live file gone, a collected file behind the
        // link confirms nothing: the replay errors for triage
        // instead of clearing the mark through the symlink.
        std::fs::copy(&completed, outside.join("run-1.json")).unwrap();
        std::fs::remove_file(&completed).unwrap();
        let err = mark_handover_collected(&completed, "run-1").unwrap_err();
        assert!(err.contains("not a real directory"), "{err}");
    }

    #[test]
    fn mark_collected_replay_refuses_an_archive_for_another_run() {
        // The live file is gone and the archive names another
        // run: that is corruption for triage, not a gone run
        // whose pending mark may clear.
        let dir = crate::test_support::test_tempdir().unwrap();
        std::fs::create_dir(dir.path().join("done")).unwrap();
        write_handover_file(
            &dir.path().join("done"),
            "run-1.json",
            HANDOVER_STATE_COLLECTED,
        );
        let err = mark_handover_collected(&dir.path().join("run-1.json"), "run-2").unwrap_err();
        assert!(err.contains("left for human triage"), "{err}");
    }

    #[test]
    fn mark_collected_refuses_a_file_that_moved_since_the_read() {
        // The mark writes through the guarded write: a watcher
        // failed transition landing after the read refuses
        // instead of being clobbered to collected — the file
        // keeps the terminal state for the watcher.
        let dir = crate::test_support::test_tempdir().unwrap();
        let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        let text = std::fs::read_to_string(&completed).unwrap();
        let mtime = std::fs::metadata(&completed)
            .and_then(|m| m.modified())
            .ok();
        let mut failed = read_handover_file(&completed);
        failed.state = HANDOVER_STATE_FAILED.to_string();
        std::fs::write(&completed, serde_json::to_string_pretty(&failed).unwrap()).unwrap();
        assert_eq!(
            write_collected_mark(&completed, &text, mtime, "run-1").unwrap(),
            MarkCollectedOutcome::NotCompleted
        );
        assert_eq!(read_handover_file(&completed).state, HANDOVER_STATE_FAILED);
    }

    #[test]
    fn mark_collected_refuses_an_over_cap_file() {
        // The mark reads through the bounded reader: a handover
        // file over the cap errors instead of reading unbounded.
        use crate::live_executor::MAX_COMPLETION_FILE_BYTES;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("run-1.json");
        std::fs::write(&path, " ".repeat((MAX_COMPLETION_FILE_BYTES + 1) as usize)).unwrap();
        let err = mark_handover_collected(&path, "run-1").unwrap_err();
        assert!(err.contains("over the"), "{err}");
    }

    #[test]
    fn mark_collected_on_gone_file_is_gone() {
        // The mark reads by attempt, not by probe: a file that
        // vanished between the probe and the read maps its inner
        // NotFound to Gone instead of erroring, like `read_live`
        // does — the collect already routed, so a vanished file
        // must not fail the bookkeeping.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("run-1.json");
        assert_eq!(
            mark_handover_collected(&path, "run-1").unwrap(),
            MarkCollectedOutcome::Gone
        );
    }

    #[test]
    fn revoke_leaves_completed_file_parked() {
        // A run that finished between reclaim's filter and the
        // revoke write stays parked for collect: revoking it
        // would drop the run collect is about to finish.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Completed);
        let parked = read_handover_file(&recorded);
        assert_eq!(parked.revoked, None);
        assert_eq!(parked.state, HANDOVER_STATE_COMPLETED);
    }

    #[test]
    fn revoke_leaves_completed_claimed_file_parked() {
        // The same guard on the claimed variant: the watcher
        // claimed the run, it finished, reclaim's filter raced it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let claimed = dir.path().join("run-1.claimed.json");
        std::fs::rename(&recorded, &claimed).unwrap();
        let mut file = read_handover_file(&claimed);
        file.state = HANDOVER_STATE_COMPLETED.to_string();
        std::fs::write(&claimed, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Completed);
        let parked = read_handover_file(&claimed);
        assert_eq!(parked.revoked, None);
        assert_eq!(parked.state, HANDOVER_STATE_COMPLETED);
    }

    #[test]
    fn revoke_revokes_requested_file_with_completion_file() {
        // A completion file alone proves nothing: the watcher
        // marks `completed` only once the verdict sidecar lands
        // too, so a run awaiting its delegate still shows a
        // completion file with a pre-completed state — and the
        // sidecar may belong to another run entirely. The revoke
        // proceeds; collect's revoked-with-completion path owns
        // the finished run from there.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        // The claimed variant: the watcher claimed the run, so
        // the revoke takes the write path, not the removal path
        // for a never-claimed file.
        let claimed = dir.path().join("run-1.claimed.json");
        std::fs::rename(&recorded, &claimed).unwrap();
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
        let revoked = read_handover_file(&claimed);
        assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
        assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn revoke_reports_revoked_when_completion_lands_between_recheck_and_write() {
        // The sidecar lands after the re-check read the file as
        // live and before the revoke mutation writes: the
        // hash/mtime guard cannot see it, so the post-write
        // re-read sees it too — and still reports the revoke,
        // not the completion: the sidecar is unattested until
        // the watcher marks the pair `completed`, so the outcome
        // names the sidecar and the caller keeps the collect
        // path instead of requeuing a fresh run. The `revoked`
        // bytes stay as published: the watcher saw them, so
        // restoring the pre-revoke bytes would rewrite history
        // it already acted on. The file is `working` at its
        // recorded path so the attempt takes the write path, not
        // the removal path.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let fresh = match recheck_revoke_target(&recorded, "run-1").unwrap() {
            RecheckedRevoke::Proceed(fresh) => fresh,
            other => panic!("expected Proceed, got {other:?}"),
        };
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let attempt = revoke_fresh_file(&recorded, fresh, "run-1", "reclaimed stale lock").unwrap();
        assert!(matches!(
            attempt,
            RevokeAttempt::Done(RevokeOutcome::RevokedWithCompletion)
        ));
        let revoked = read_handover_file(&recorded);
        assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
        assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn revoke_reports_removed_when_completion_lands_between_recheck_and_remove() {
        // The same window on the removal path: the sidecar lands
        // after the re-check and before the removal of an
        // unclaimed `requested` file. The file stays gone — the
        // bytes are never rewritten after a visible removal — and
        // the outcome reports removed, so reclaim requeues a
        // fresh run: the sidecar is unattested, so it cannot park
        // the spawn for a collect that has no file to read.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let fresh = match recheck_revoke_target(&recorded, "run-1").unwrap() {
            RecheckedRevoke::Proceed(fresh) => fresh,
            other => panic!("expected Proceed, got {other:?}"),
        };
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let attempt = revoke_fresh_file(&recorded, fresh, "run-1", "reclaimed stale lock").unwrap();
        assert!(matches!(
            attempt,
            RevokeAttempt::Done(RevokeOutcome::Removed)
        ));
        assert!(!recorded.exists());
    }

    #[test]
    fn revoke_parks_a_failed_file() {
        // A watcher terminal stop is collect's crash path, not a
        // revoke: revoking it would drop the failure report.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_FAILED);
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Failed);
        let parked = read_handover_file(&recorded);
        assert_eq!(parked.revoked, None);
        assert_eq!(parked.state, HANDOVER_STATE_FAILED);
    }

    #[test]
    fn recheck_parks_a_failed_file() {
        // The re-check parks a failure landing after the first
        // read, with the failed outcome reclaim reports.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_FAILED);
        assert!(matches!(
            recheck_revoke_target(&recorded, "run-1").unwrap(),
            RecheckedRevoke::Park(RevokeOutcome::Failed)
        ));
    }

    #[test]
    fn recheck_after_revoke_parse_failure_is_permanent() {
        // A post-revoke parse failure is permanent like every
        // other parse failure: the file will not un-malform
        // itself, so the revoke escalates instead of retrying
        // a file that fails the same way every cycle.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = dir.path().join("run-1.json");
        std::fs::write(&recorded, "{not json").unwrap();
        let err = recheck_after_revoke(&recorded, "run-1").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(err.message().contains("cannot parse"), "{err}");
    }

    #[test]
    fn restore_reports_a_stat_error_as_a_failed_restore_not_a_taken_path() {
        // The restore relies on the hard_link EEXIST result,
        // not on a stat pre-check: an over-long recorded name
        // fails the stat without the path being taken, so the
        // restore reports the failed link instead of claiming
        // the path is taken again — and the moved-aside copy
        // stays for triage.
        let dir = crate::test_support::test_tempdir().unwrap();
        let trash = dir.path().join("run-1.revoke-trash-1-1");
        std::fs::write(&trash, "{}").unwrap();
        let live = dir.path().join("x".repeat(300));
        let err = restore_removed_handover(&trash, &live).unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(err.message().contains("cannot put moved-aside"), "{err}");
        assert!(!err.message().contains("taken again"), "{err}");
        assert!(trash.exists());
    }

    #[test]
    fn recheck_after_revoke_reports_the_watchers_completed() {
        // The watcher writes `completed` after the revoke write
        // lands: the watcher's write stands, the outcome reports
        // completed, and the bytes are never restored.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let mut revoked = read_handover_file(&recorded);
        revoked.state = HANDOVER_STATE_REVOKED.to_string();
        revoked.revoked = Some("reclaimed stale lock".to_string());
        std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
        let mut completed = read_handover_file(&recorded);
        completed.state = HANDOVER_STATE_COMPLETED.to_string();
        std::fs::write(&recorded, serde_json::to_string_pretty(&completed).unwrap()).unwrap();
        let attempt = recheck_after_revoke(&recorded, "run-1").unwrap();
        assert!(matches!(
            attempt,
            RevokeAttempt::Done(RevokeOutcome::Completed)
        ));
        assert_eq!(
            read_handover_file(&recorded).state,
            HANDOVER_STATE_COMPLETED
        );
    }

    #[test]
    fn recheck_after_revoke_reports_revoked_when_the_sidecar_appears() {
        // The completion file appears after the revoke write: the
        // outcome reports the revoke, not the completion — the
        // sidecar is unattested until the watcher marks the pair
        // `completed` — and names the sidecar, so the caller
        // keeps the collect path instead of reclaiming the run.
        // The `revoked` bytes stay as published for the watcher
        // to attest.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let mut revoked = read_handover_file(&recorded);
        revoked.state = HANDOVER_STATE_REVOKED.to_string();
        revoked.revoked = Some("reclaimed stale lock".to_string());
        std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let attempt = recheck_after_revoke(&recorded, "run-1").unwrap();
        assert!(matches!(
            attempt,
            RevokeAttempt::Done(RevokeOutcome::RevokedWithCompletion)
        ));
        let revoked = read_handover_file(&recorded);
        assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
        assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn recheck_after_revoke_reports_revoked_when_nothing_changed() {
        // The clean revoke: the write stands, no completion
        // evidence appeared since, so the outcome is revoked.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let mut revoked = read_handover_file(&recorded);
        revoked.state = HANDOVER_STATE_REVOKED.to_string();
        revoked.revoked = Some("reclaimed stale lock".to_string());
        std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
        let attempt = recheck_after_revoke(&recorded, "run-1").unwrap();
        assert!(matches!(
            attempt,
            RevokeAttempt::Done(RevokeOutcome::Revoked)
        ));
    }

    #[test]
    fn recheck_after_revoke_retries_when_the_watcher_rewrites() {
        // The watcher overwrites the revoked bytes with a
        // non-terminal state after the write: the outcome is a
        // change, so the caller re-checks instead of reporting
        // a revoke it no longer owns.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let mut revoked = read_handover_file(&recorded);
        revoked.state = HANDOVER_STATE_REVOKED.to_string();
        revoked.revoked = Some("reclaimed stale lock".to_string());
        std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
        let mut working = read_handover_file(&recorded);
        working.state = "working".to_string();
        working.revoked = None;
        std::fs::write(&recorded, serde_json::to_string_pretty(&working).unwrap()).unwrap();
        let attempt = recheck_after_revoke(&recorded, "run-1").unwrap();
        assert_eq!(attempt, RevokeAttempt::Changed);
    }

    #[test]
    #[cfg(unix)]
    fn revoke_reports_unusable_completion_for_a_dangling_symlink_sidecar() {
        // A dangling symlink stats as a link, not a regular file:
        // the probe never follows it, so it is unusable like a
        // directory — not absent, which would park the run on a
        // path that can never become a completion.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        std::os::unix::fs::symlink(
            dir.path().join("work").join("run-1").join("gone.json"),
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
        )
        .unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
        assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    #[cfg(unix)]
    fn revoke_reports_unusable_completion_for_a_fifo_sidecar() {
        // A FIFO at the completion path is not a regular file
        // either: the probe reports it unusable instead of
        // parking the run — or, worse, opening it and blocking.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        // `mkfifo` has no safe std wrapper; the coreutils
        // binary is the way the atomic tests make one.
        let status = std::process::Command::new("mkfifo")
            .arg(
                dir.path()
                    .join("work")
                    .join("run-1")
                    .join("completion.json"),
            )
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
        assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn recheck_revoke_target_refuses_a_handover_for_another_run() {
        // The re-check binds the run id directly, not only
        // through the revoke entry point: a file naming another
        // run never proceeds to the revoke write.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let err = recheck_revoke_target(&recorded, "run-2").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(
            err.message()
                .contains("names run run-1 but the expected run is run-2"),
            "{err}"
        );
        assert_eq!(read_handover_file(&recorded).state, "working");
    }

    #[test]
    fn unattested_completion_age_is_none_for_another_run() {
        // The age read is bound to the run: a file naming
        // another run lends no age to this run's window — a
        // swapped-in file must not escalate or park this run on
        // its sidecar's age.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        assert_eq!(
            unattested_completion_age_secs(&recorded, "run-2", 4600),
            None
        );
        assert_eq!(
            unattested_completion_age_secs(&recorded, "run-1", 4600),
            Some(0)
        );
    }

    #[test]
    fn normalize_path_lexically_keeps_leading_dotdot() {
        // A `..` with nothing left to drop stays in the path:
        // collapsing it would hide an escape above the base.
        assert_eq!(
            normalize_path_lexically(Path::new("../../a")),
            PathBuf::from("../../a")
        );
        assert_eq!(
            normalize_path_lexically(Path::new("../..")),
            PathBuf::from("../..")
        );
        assert_eq!(
            normalize_path_lexically(Path::new("a/../../b")),
            PathBuf::from("../b")
        );
        assert_eq!(
            normalize_path_lexically(Path::new("/../etc/passwd")),
            PathBuf::from("/etc/passwd")
        );
        assert_eq!(
            normalize_path_lexically(Path::new("work/run-1/../run-1/completion.json")),
            PathBuf::from("work/run-1/completion.json")
        );
    }

    #[test]
    #[cfg(unix)]
    fn unattested_completion_age_is_none_for_a_symlinked_parent() {
        // The age read is confined like the presence probe: a
        // real file below a symlinked parent is not this run's
        // sidecar, so it lends no age to this run's window — a
        // symlinked parent must not supply an unrelated file's
        // mtime for the park/escalate decision.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
        let run_dir = dir.path().join("work").join("run-1");
        let target = run_dir.join("evil-target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("completion.json"), "{}").unwrap();
        std::os::unix::fs::symlink(&target, run_dir.join("evil")).unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = run_dir
            .join("evil")
            .join("completion.json")
            .to_string_lossy()
            .into_owned();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert_eq!(
            unattested_completion_age_secs(&recorded, "run-1", 4600),
            None
        );
    }

    #[test]
    fn unattested_completion_age_is_none_for_an_outside_file() {
        // An absolute path to a real regular file outside the
        // run directory is not this run's sidecar: it lends no
        // age to this run's window.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
        let outside_dir = crate::test_support::test_tempdir().unwrap();
        let outside = outside_dir.path().join("completion.json");
        std::fs::write(&outside, "{}").unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = outside.to_string_lossy().into_owned();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert_eq!(
            unattested_completion_age_secs(&recorded, "run-1", 4600),
            None
        );
    }

    #[test]
    fn unattested_completion_age_is_none_for_a_sibling_runs_completion() {
        // The age read is bound to the run's work directory,
        // not the shared handover dir: a sibling run's fresh
        // completion lends no age to this run's window — A
        // referencing B's file reads as no sidecar at all,
        // while B's own age still reads from its own file.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
        let sibling = write_sibling_handover_file(dir.path(), "run-2", "revoked");
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-2")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = dir
            .path()
            .join("work")
            .join("run-2")
            .join("completion.json")
            .to_string_lossy()
            .into_owned();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert_eq!(
            unattested_completion_age_secs(&recorded, "run-1", 4600),
            None
        );
        assert_eq!(
            unattested_completion_age_secs(&sibling, "run-2", 4600),
            Some(0)
        );
    }

    #[test]
    fn unattested_completion_age_is_none_for_a_dot_run_id() {
        // `.` would collapse `work/<run id>` to `work/`, so a
        // sibling run's completion would read as this run's
        // sidecar and lend its age: a `.` run id has no age to
        // bound, while the sibling's own age still reads.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
        let sibling = write_sibling_handover_file(dir.path(), "run-2", "revoked");
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-2")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let mut file = read_handover_file(&recorded);
        file.run_id = ".".to_string();
        file.completion_path = dir
            .path()
            .join("work")
            .join("run-2")
            .join("completion.json")
            .to_string_lossy()
            .into_owned();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert_eq!(unattested_completion_age_secs(&recorded, ".", 4600), None);
        assert_eq!(
            unattested_completion_age_secs(&sibling, "run-2", 4600),
            Some(0)
        );
    }

    #[test]
    fn revoke_reports_unusable_completion_for_a_directory_sidecar() {
        // A directory at the completion path can never attest the
        // run: the revoke reports it unusable instead of parking
        // the run indefinitely, so the caller escalates with the
        // evidence intact.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        std::fs::create_dir(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
        )
        .unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
        assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
        assert!(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json")
                .is_dir()
        );
    }

    #[test]
    #[cfg(unix)]
    fn revoke_reports_unusable_completion_for_a_symlinked_parent() {
        // A symlink in a parent component escapes the run
        // directory even though the spelled path stays inside
        // it: `work/run-1/evil` points at a real directory with
        // a real file below it, but that file is not this run's
        // completion — the revoke reports the sidecar unusable
        // instead of parking the run on an unrelated file.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let run_dir = dir.path().join("work").join("run-1");
        let target = run_dir.join("evil-target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("completion.json"), "{}").unwrap();
        std::os::unix::fs::symlink(&target, run_dir.join("evil")).unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = run_dir
            .join("evil")
            .join("completion.json")
            .to_string_lossy()
            .into_owned();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
        assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn revoke_reports_unusable_completion_for_an_outside_file() {
        // An absolute path to a real regular file outside the
        // run directory is unusable, not present: the file is
        // not this run's completion, so the revoke escalates
        // instead of parking the run on an unrelated file.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let outside_dir = crate::test_support::test_tempdir().unwrap();
        let outside = outside_dir.path().join("completion.json");
        std::fs::write(&outside, "{}").unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = outside.to_string_lossy().into_owned();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
        assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn revoke_reports_unusable_completion_for_a_sibling_runs_completion() {
        // The presence probe is bound to the run's work
        // directory, not the shared handover dir: A keeps its
        // correct run id but points its completion path at B's
        // real completion, and the revoke reports the sidecar
        // unusable instead of parking A on B's file — while
        // B's own revoke still sees its own sidecar.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let sibling = write_sibling_handover_file(dir.path(), "run-2", "working");
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-2")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = dir
            .path()
            .join("work")
            .join("run-2")
            .join("completion.json")
            .to_string_lossy()
            .into_owned();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
        assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
        let outcome = revoke_handover_file(&sibling, "run-2", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
        assert_eq!(read_handover_file(&sibling).state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn revoke_reports_unusable_completion_for_a_dotdot_run_id() {
        // The run-id guard is one plain component: `..` would
        // collapse `work/<run id>` back to the handover dir,
        // so any file below it would read as this run's
        // sidecar — the exact shared boundary this round
        // closes. A `..` run id reads unusable instead.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let mut file = read_handover_file(&recorded);
        file.run_id = "..".to_string();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        let outcome = revoke_handover_file(&recorded, "..", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
        assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    #[cfg(unix)]
    fn revoke_reports_unusable_completion_for_a_symlinked_work_dir() {
        // `work` is the leading component of the confined
        // walk: a symlinked `work` dir must fail the walk
        // closed instead of lending the file below it — the
        // no-follow checks cover the run-directory components,
        // not just the final file.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let real_work = dir.path().join("real-work");
        std::fs::create_dir_all(real_work.join("run-1")).unwrap();
        std::fs::write(real_work.join("run-1").join("completion.json"), "{}").unwrap();
        std::fs::remove_dir_all(dir.path().join("work")).unwrap();
        std::os::unix::fs::symlink(&real_work, dir.path().join("work")).unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
        assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    #[cfg(unix)]
    fn revoke_reports_unusable_completion_for_a_symlink_sidecar() {
        // A symlink at the completion path is unusable the same
        // way a directory is: the probe never follows it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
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
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
        assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn revoke_refuses_a_handover_for_another_run() {
        // The revoke read is bound to the run reclaim routed: a
        // file naming another run is left in place, not revoked —
        // the replacement must keep its own state for its own
        // reclaim.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let err = revoke_handover_file(&recorded, "run-2", "reclaimed stale lock").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(
            err.message()
                .contains("names run run-1 but the expected run is run-2"),
            "{err}"
        );
        assert_eq!(read_handover_file(&recorded).state, "working");
        assert!(read_handover_file(&recorded).revoked.is_none());
    }

    #[test]
    fn inspect_refuses_a_handover_for_another_run() {
        // The read-only inspect checks the run id too: a takeover
        // probe must not report another run's file as revocable.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let err = inspect_handover_for_revoke(&recorded, "run-2").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(
            err.message()
                .contains("names run run-1 but the expected run is run-2"),
            "{err}"
        );
        assert_eq!(read_handover_file(&recorded).state, "working");
    }

    #[test]
    fn recheck_after_revoke_refuses_a_handover_for_another_run() {
        // The post-revoke re-check checks the run id too: a
        // replacement file landing between the write and the
        // re-check is never reported as this run's revoke.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let mut revoked = read_handover_file(&recorded);
        revoked.state = HANDOVER_STATE_REVOKED.to_string();
        revoked.revoked = Some("reclaimed stale lock".to_string());
        std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
        let err = recheck_after_revoke(&recorded, "run-2").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(
            err.message()
                .contains("names run run-1 but the expected run is run-2"),
            "{err}"
        );
    }

    #[test]
    fn revoke_reports_completion_when_the_sidecar_precedes_the_revoke() {
        // Ordering A: the completion lands before the revoke
        // probe — the outcome reports the revoke with the
        // sidecar, so the caller keeps the collect path instead
        // of reclaiming the run.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
        let revoked = read_handover_file(&recorded);
        assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
        assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn revoke_reports_completion_when_the_sidecar_lands_after_the_revoke() {
        // Ordering B: the completion lands just after the revoke
        // probe — the first revoke reports plain revoked, and a
        // second revoke on the still-revoked file sees the
        // sidecar, so the caller still keeps the collect path.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Revoked);
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
        let revoked = read_handover_file(&recorded);
        assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
        assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
    }

    #[test]
    fn revoke_reports_completion_for_a_relative_path_inside_the_run_dir() {
        // A relative recorded path staying inside the run
        // directory still reads as the run's sidecar,
        // including one that collapses an interior `..` back
        // inside: the confinement is by resolution, not by
        // spelling the path absolute.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", "working");
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = "work/run-1/completion.json".to_string();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
        let mut file = read_handover_file(&recorded);
        file.completion_path = "work/run-1/../run-1/completion.json".to_string();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
    }

    #[test]
    fn restore_removed_handover_links_the_file_back() {
        // The restore is a hard link, not a rename: the file
        // returns to its recorded path and the trash name is gone.
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("run-1.json");
        let trash = dir.path().join("run-1.revoke-trash-1-1");
        std::fs::write(&trash, "{}\n").unwrap();
        assert_eq!(
            restore_removed_handover(&trash, &live).unwrap(),
            RevokeAttempt::Changed
        );
        assert_eq!(std::fs::read_to_string(&live).unwrap(), "{}\n");
        assert!(!trash.exists());
    }

    #[test]
    fn restore_removed_handover_refuses_a_taken_path() {
        // A file created at the recorded path since the move
        // stands: the link fails, the trash is left for triage,
        // and the existing file is never clobbered.
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("run-1.json");
        let trash = dir.path().join("run-1.revoke-trash-1-1");
        std::fs::write(&trash, "{}\n").unwrap();
        std::fs::write(&live, "{\"state\":\"completed\"}\n").unwrap();
        let err = restore_removed_handover(&trash, &live).unwrap_err();
        assert!(err.is_permanent());
        assert_eq!(
            std::fs::read_to_string(&live).unwrap(),
            "{\"state\":\"completed\"}\n"
        );
        assert!(trash.exists());
    }

    #[test]
    fn revoke_removal_refuses_a_replaced_file() {
        // A watcher rewrite landing between the re-check and the
        // removal must read as a change: the replaced file is
        // never deleted, and the attempt reports Changed so the
        // caller re-checks it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let fresh = match recheck_revoke_target(&recorded, "run-1").unwrap() {
            RecheckedRevoke::Proceed(fresh) => fresh,
            other => panic!("expected Proceed, got {other:?}"),
        };
        let mut replaced = read_handover_file(&recorded);
        replaced.state = "working".to_string();
        std::fs::write(&recorded, serde_json::to_string_pretty(&replaced).unwrap()).unwrap();
        let attempt = revoke_fresh_file(&recorded, fresh, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(attempt, RevokeAttempt::Changed);
        let kept = read_handover_file(&recorded);
        assert_eq!(kept.state, "working");
        assert_eq!(kept.revoked, None);
    }

    #[test]
    fn revoke_removal_leaves_no_trash_behind() {
        // The validated removal moves the file aside and unlinks
        // it: no moved-aside copy may survive a clean removal.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains("revoke-trash"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    fn revoke_trash_nanos_old() -> u128 {
        // Older than the sweep's age bound: the nanos baked
        // into a trash name are its creation time.
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            .saturating_sub(2 * 60 * 60 * 1_000_000_000)
    }

    fn revoke_trash_nanos_now() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    #[test]
    fn sweep_revoke_trash_removes_stale_litter() {
        // A moved-aside file whose live sibling is gone — the
        // revoke already removed it — and one whose sibling
        // holds the same bytes — the restore already linked it
        // back — are both litter once aged, and go. The gone
        // sibling goes only because the trash still holds the
        // `requested` bytes the revoke validated: a moved-aside
        // replacement is triage, not litter.
        let dir = crate::test_support::test_tempdir().unwrap();
        let old = revoke_trash_nanos_old();
        let gone = write_handover_file(
            dir.path(),
            &format!("run-1.json.revoke-trash-1-{old}"),
            HANDOVER_STATE_REQUESTED,
        );
        let twin = dir.path().join(format!("run-2.json.revoke-trash-1-{old}"));
        std::fs::write(&twin, "same bytes").unwrap();
        std::fs::write(dir.path().join("run-2.json"), "same bytes").unwrap();
        sweep_revoke_trash(dir.path());
        assert!(!gone.exists());
        assert!(!twin.exists());
        assert!(dir.path().join("run-2.json").exists());
    }

    #[test]
    fn sweep_revoke_trash_keeps_triage_copy() {
        // A moved-aside file whose live sibling holds different
        // bytes is the only copy of the pre-replacement file:
        // triage evidence, never swept whatever its age.
        let dir = crate::test_support::test_tempdir().unwrap();
        let old = revoke_trash_nanos_old();
        let trash = dir.path().join(format!("run-1.json.revoke-trash-1-{old}"));
        std::fs::write(&trash, "moved-aside bytes").unwrap();
        std::fs::write(dir.path().join("run-1.json"), "watcher replacement").unwrap();
        sweep_revoke_trash(dir.path());
        assert!(trash.exists());
        assert!(dir.path().join("run-1.json").exists());
    }

    #[test]
    fn sweep_revoke_trash_keeps_replacement_copy_without_sibling() {
        // A gone sibling is not proof the revoke removed the
        // file: the move-aside path can crash after moving a
        // replaced file aside and before restoring it, and then
        // the trash holds the watcher's replacement bytes as
        // the only copy. A trash file holding anything but the
        // validated `requested` bytes stays for triage, as does
        // one whose bytes do not parse as a handover at all.
        let dir = crate::test_support::test_tempdir().unwrap();
        let old = revoke_trash_nanos_old();
        let replaced = write_handover_file(
            dir.path(),
            &format!("run-1.json.revoke-trash-1-{old}"),
            HANDOVER_STATE_COMPLETED,
        );
        let unparsable = dir.path().join(format!("run-2.json.revoke-trash-1-{old}"));
        std::fs::write(&unparsable, "not a handover file").unwrap();
        sweep_revoke_trash(dir.path());
        assert!(replaced.exists());
        assert!(unparsable.exists());
    }

    #[test]
    fn sweep_revoke_trash_keeps_fresh_trash() {
        // A young trash file may still be mid-flight in a
        // revoke running beside this one: the sweep leaves it
        // until it ages out.
        let dir = crate::test_support::test_tempdir().unwrap();
        let now = revoke_trash_nanos_now();
        let trash = dir.path().join(format!("run-1.json.revoke-trash-1-{now}"));
        std::fs::write(&trash, "just moved aside").unwrap();
        sweep_revoke_trash(dir.path());
        assert!(trash.exists());
    }

    #[test]
    fn sweep_revoke_trash_ignores_other_names() {
        // Live files, plain files, and malformed trash names
        // are never touched by the sweep.
        let dir = crate::test_support::test_tempdir().unwrap();
        let old = revoke_trash_nanos_old();
        let live = dir.path().join("run-1.json");
        std::fs::write(&live, "live").unwrap();
        let malformed = dir
            .path()
            .join(format!("run-1.json.revoke-trash-abc-{old}"));
        std::fs::write(&malformed, "not a stamp").unwrap();
        let no_stamp = dir.path().join("run-1.json.revoke-trash-1");
        std::fs::write(&no_stamp, "no nanos").unwrap();
        let plain = dir.path().join("notes.txt");
        std::fs::write(&plain, "notes").unwrap();
        sweep_revoke_trash(dir.path());
        assert!(live.exists());
        assert!(malformed.exists());
        assert!(no_stamp.exists());
        assert!(plain.exists());
    }

    #[test]
    fn revoke_handover_file_sweeps_stale_trash() {
        // The sweep runs on every revoke, not only on the file
        // being revoked: a stale trash file left by an earlier
        // cycle is gone after an unrelated revoke in the same
        // directory.
        let dir = crate::test_support::test_tempdir().unwrap();
        let old = revoke_trash_nanos_old();
        let litter = write_handover_file(
            dir.path(),
            &format!("run-9.json.revoke-trash-1-{old}"),
            HANDOVER_STATE_REQUESTED,
        );
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!litter.exists());
    }

    #[test]
    #[cfg(unix)]
    fn revoke_error_is_transient_for_an_unreadable_file() {
        // A permission failure can heal (the operator fixes the
        // permissions), so it is transient: the entry stays for
        // the next cycle instead of escalating for triage.
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        std::fs::set_permissions(&recorded, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A privileged container (root / DAC override) can still
        // read a 0000 file, so a successful probe skips only this
        // permission-dependent case instead of failing the suite.
        if crate::test_support::file_is_readable(&recorded) {
            eprintln!("skipping: chmod 0000 did not deny reads (running as root?)");
            std::fs::set_permissions(&recorded, std::fs::Permissions::from_mode(0o644)).unwrap();
            return;
        }
        let err = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap_err();
        assert!(!err.is_permanent(), "{err}");
        std::fs::set_permissions(&recorded, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(recorded.exists());
    }

    #[test]
    fn recheck_parks_a_completed_file() {
        // The re-check reads the file as it stands at write
        // time: a run that finished after the first read parks
        // instead of being revoked.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert!(matches!(
            recheck_revoke_target(&recorded, "run-1").unwrap(),
            RecheckedRevoke::Park(RevokeOutcome::Completed)
        ));
    }

    #[test]
    fn recheck_proceeds_for_a_run_with_a_completion_file() {
        // A completion file alone no longer parks the re-check:
        // the sidecar is unattested, so the revoke proceeds.
        let dir = crate::test_support::test_tempdir().unwrap();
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
            recheck_revoke_target(&recorded, "run-1").unwrap(),
            RecheckedRevoke::Proceed(_)
        ));
    }

    #[test]
    fn recheck_reports_a_vanished_file_as_gone() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("run-1.json");
        assert!(matches!(
            recheck_revoke_target(&path, "run-1").unwrap(),
            RecheckedRevoke::Gone
        ));
    }

    #[test]
    fn recheck_returns_the_fresh_file_for_a_live_run() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        match recheck_revoke_target(&recorded, "run-1").unwrap() {
            RecheckedRevoke::Proceed(fresh) => {
                assert_eq!(fresh.live, recorded);
                assert_eq!(fresh.file.state, HANDOVER_STATE_REQUESTED);
            }
            RecheckedRevoke::Park(_) => panic!("expected Proceed, got Park"),
            RecheckedRevoke::Gone => panic!("expected Proceed, got Gone"),
        }
    }

    #[test]
    fn revoke_refuses_an_over_cap_file() {
        // The revoke read goes through the bounded reader: a
        // handover file over the cap errors instead of reading
        // unbounded.
        use crate::live_executor::MAX_COMPLETION_FILE_BYTES;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("run-1.json");
        std::fs::write(&path, " ".repeat((MAX_COMPLETION_FILE_BYTES + 1) as usize)).unwrap();
        let err = revoke_handover_file(&path, "run-1", "reclaimed stale lock").unwrap_err();
        assert!(err.is_permanent(), "{err}");
        assert!(err.message().contains("over the"), "{err}");
        assert!(path.exists());
    }

    #[test]
    fn revoke_removes_requested_file_with_directory_at_completion_path() {
        // The sidecar is never consulted: a directory at the
        // completion path changes nothing, so revoke removes
        // the requested file instead of parking it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        std::fs::create_dir(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
        )
        .unwrap();
        assert!(!handover_completion_present(&recorded));
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
    }

    #[test]
    #[cfg(unix)]
    fn revoke_removes_requested_file_with_symlink_at_completion_path() {
        // The sidecar is never consulted: a symlink at the
        // completion path changes nothing, so revoke removes
        // the requested file instead of parking it.
        let dir = crate::test_support::test_tempdir().unwrap();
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
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
    }

    #[test]
    #[cfg(unix)]
    fn revoke_removes_requested_file_with_symlinked_intermediate_at_completion_path() {
        // The sidecar is never consulted: a symlinked
        // intermediate at the completion path changes nothing,
        // so revoke removes the requested file instead of
        // parking it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let run_dir = dir.path().join("work").join("run-1");
        let target = run_dir.join("evil-target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("passwd"), "x").unwrap();
        std::os::unix::fs::symlink(&target, run_dir.join("evil")).unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = run_dir
            .join("evil")
            .join("passwd")
            .to_string_lossy()
            .into_owned();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert!(!handover_completion_present(&recorded));
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
    }

    #[test]
    fn mark_collected_errors_on_a_claimed_directory() {
        // A directory at the claimed path is corruption, not an
        // absent run: the mark surfaces it instead of routing
        // around it to the recorded path.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        std::fs::create_dir(dir.path().join("run-1.claimed.json")).unwrap();
        let err = mark_handover_collected(&recorded, "run-1").unwrap_err();
        assert!(err.contains("is not a regular file"), "{err}");
        assert_eq!(
            read_handover_file(&recorded).state,
            HANDOVER_STATE_COMPLETED
        );
    }

    #[test]
    fn completion_present_ignores_unattested_sidecar() {
        // A completion file with a pre-completed state proves
        // nothing: the watcher marks `completed` only once the
        // verdict sidecar lands too, so the sidecar alone never
        // reads as finished — reclaim and the spawn filters
        // must act on the run instead of parking it for a
        // collect that can never finish it.
        let dir = crate::test_support::test_tempdir().unwrap();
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
        assert!(!handover_completion_present(&recorded));
    }

    #[test]
    fn completion_present_reads_completed_state() {
        // The watcher marks `completed` only when the completion
        // is present, so the state alone proves the run finished
        // even if the completion file moved.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        assert!(handover_completion_present(&recorded));
    }

    #[test]
    fn completion_present_resolves_claimed_completed_file() {
        // The watcher claims by rename: after any claim the
        // recorded path is gone, so the check must resolve the
        // claimed variant — and a completed claimed file still
        // reads as finished, for this run only.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        let claimed = dir.path().join("run-1.claimed.json");
        std::fs::rename(&recorded, &claimed).unwrap();
        assert!(handover_completion_present(&recorded));
        assert!(handover_completion_present_for(&recorded, "run-1"));
        assert!(!handover_completion_present_for(&recorded, "run-2"));
    }

    #[test]
    fn completion_present_is_false_for_gone_or_malformed() {
        let dir = crate::test_support::test_tempdir().unwrap();
        assert!(!handover_completion_present(&dir.path().join("run-1.json")));
        let path = dir.path().join("run-1.json");
        std::fs::write(&path, "{not json").unwrap();
        assert!(!handover_completion_present(&path));
    }

    #[test]
    fn revoke_removes_requested_file_with_outside_completion_path() {
        // The sidecar is never consulted: an absolute path to
        // a real file outside the run directory changes
        // nothing, so revoke removes the requested file
        // instead of parking it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        let outside_dir = crate::test_support::test_tempdir().unwrap();
        let outside = outside_dir.path().join("completion.json");
        std::fs::write(&outside, "{}").unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = outside.to_string_lossy().into_owned();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert!(!handover_completion_present(&recorded));
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
    }

    #[test]
    fn revoke_removes_requested_file_with_dotdot_completion_path() {
        // The sidecar is never consulted: a relative path
        // escaping the run directory via `..` changes nothing,
        // so revoke removes the requested file instead of
        // parking it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_dir = dir.path().join("handover");
        let recorded = write_handover_file(&handover_dir, "run-1.json", HANDOVER_STATE_REQUESTED);
        let escape = dir.path().join("escape.json");
        std::fs::write(&escape, "{}").unwrap();
        let mut file = read_handover_file(&recorded);
        file.completion_path = "../escape.json".to_string();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert!(!handover_completion_present(&recorded));
        let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
        assert_eq!(outcome, RevokeOutcome::Removed);
        assert!(!recorded.exists());
    }

    #[test]
    fn completion_present_reads_completed_state_with_empty_path() {
        // The state alone proves the run finished even when
        // the path is empty: the watcher marks `completed`
        // only after the completion landed.
        let dir = crate::test_support::test_tempdir().unwrap();
        let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
        let mut file = read_handover_file(&recorded);
        file.completion_path = String::new();
        std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
        assert!(handover_completion_present(&recorded));
    }

    #[test]
    fn completion_present_for_requires_matching_run() {
        // The run-bound probe needs the watcher-attested state
        // for this run: a completed file naming another run, and
        // a requested file with a sidecar, both read as
        // unfinished for this run; a collected file names a
        // finished run too. The file's `run_id` rules, not its
        // filename: these files are all named for other runs.
        let dir = crate::test_support::test_tempdir().unwrap();
        let requested = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        assert!(!handover_completion_present_for(&requested, "run-1"));
        assert!(!handover_completion_present_for(&requested, "run-2"));
        let completed = write_handover_file(dir.path(), "run-2.json", HANDOVER_STATE_COMPLETED);
        assert!(handover_completion_present_for(&completed, "run-1"));
        assert!(!handover_completion_present_for(&completed, "run-2"));
        let collected = write_handover_file(dir.path(), "run-3.json", HANDOVER_STATE_COLLECTED);
        assert!(handover_completion_present_for(&collected, "run-1"));
        assert!(!handover_completion_present_for(&collected, "run-2"));
    }
}
