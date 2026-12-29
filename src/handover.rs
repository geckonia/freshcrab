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
mod tests;
