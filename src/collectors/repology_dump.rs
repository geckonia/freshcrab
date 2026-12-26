//! Repology database dump fallback (bulk path).
//!
//! When the API is unavailable, capped, or blocked, the collector
//! falls back to Repology's daily database dump instead of failing
//! the package:
//!
//! * Dumps: https://dumps.repology.org/ — one complete PostgreSQL
//!   dump per day (`repology-database-dump-latest.sql.zst`, ~2.6 GB
//!   zstd-compressed, >10 GB restored). No checksum file is
//!   published, so the download is verified by size (against
//!   `Content-Length` /
//!   `Content-Range`) and by the zstd stream itself, which fails
//!   the scan on corrupt input: the decoder is consumed to EOF
//!   after the packages block, so a corrupt tail fails the scan
//!   instead of passing silently.
//! * Streaming parse, not a restore: the dump is never loaded into
//!   PostgreSQL and never held in memory whole. The `.zst` is
//!   decoded in a stream and only the `COPY repology.packages` rows
//!   are scanned, aggregating one candidate per project (`effname`).
//!   A full restore would need a PostgreSQL server, the
//!   `libversion`/`trgm` extensions, and >10 GB of disk for a
//!   lookup the daemon makes a few times a day; the stream answers
//!   the same question with one sequential pass.
//! * A lookup never downloads or scans by default: with no
//!   prefetched map available it fails closed as deferred,
//!   so a poll cycle never pays the multi-GB download or
//!   scan (or waits on the download lock).
//!   The download runs outside the cycle — the daemon's
//!   background prefetch thread, bounded to one attempt per
//!   recheck interval with a longer backoff after a failure —
//!   or inline only where a caller explicitly opts in (the
//!   operator-invoked one-shot check). Prefetch downloads
//!   (resumable, at most once a day per generation) and scans,
//!   warming the shared map; a deferred lookup answers only
//!   from that warmed map (or a remembered recheck failure)
//!   and otherwise defers — it never downloads, scans, or
//!   invalidates in-cycle, even when a fresh file is cached
//!   but the map is cold. While CDN publication lags the
//!   04:00 UTC rollover, each prefetch re-checks the served
//!   identity (the body is dropped unread) and validates the
//!   scanned previous-generation map for the current
//!   generation, so deferred lookups answer from it until a
//!   recheck finds the identity changed or fails — a failed
//!   recheck clears the validation and deferred lookups read
//!   the failure instead of the stale map. Concurrent
//!   prefetch/inline downloads share the one download
//!   (serialized — see `ensure_dump`) and each scan the
//!   shared file. A scan
//!   that fails leaves the original API error standing — the dump
//!   never converts a failed read into a wrong answer — and a
//!   read/zstd failure drops the corrupt file (its meta stays:
//!   the recorded identity is what keeps a re-download during
//!   publication lag stamped as the previous generation) when
//!   it still belongs to the generation scanned, so the next
//!   download attempt re-downloads instead of re-scanning the same broken
//!   file for the rest of the day. A structural failure — a dump
//!   the parser cannot use — is remembered for the generation
//!   scanned, so later lookups in the sweep answer it without
//!   rescanning the file; a replacement retries the scan. A resume records the
//!   served dump identity with the partial file and restarts from
//!   zero when it changes, so a download straddling the 04:00 UTC
//!   rollover never splices two different dumps.

use crate::collectors::repology_limiter::utc_date_string;
use crate::collectors::{Candidate, is_prerelease_shaped_version};
use crate::http::{HttpClient, HttpError, StreamIdentity};
use crate::version::{compare_versions, strip_version_prefix, versions_equal};
#[cfg(test)]
use fs2::FileExt;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

pub const DUMP_BASE_URL: &str = "https://dumps.repology.org";
pub const DUMP_LATEST_FILE: &str = "repology-database-dump-latest.sql.zst";

const DUMP_FILE: &str = "repology-dump.sql.zst";
const DUMP_PART_FILE: &str = "repology-dump.sql.zst.part";
const DUMP_META_FILE: &str = "repology-dump.json";

/// The operator line for a dump download starting: the dump is
/// ~2.6 GB, so a silent download reads as a hung cycle. Named
/// once per download (the flock serializes cold downloads), with
/// the served size and resume offset when known. On a resume
/// the remaining segment is named against the total, so the
/// line never claims the whole dump is still to arrive.
fn download_log_line(url: &str, offset: u64, total: Option<u64>) -> String {
    match (total, offset) {
        (Some(total), 0) => {
            format!("repology dump fallback: downloading {total} bytes from {url}")
        }
        (Some(total), offset) => format!(
            "repology dump fallback: downloading {} of {total} bytes from {url} (resuming at {offset})",
            total.saturating_sub(offset)
        ),
        (None, 0) => {
            format!("repology dump fallback: downloading the daily dump from {url}")
        }
        (None, offset) => format!(
            "repology dump fallback: downloading the daily dump from {url} (resuming at {offset})"
        ),
    }
}

/// The operator line for a finished download: the copied
/// segment against its own elapsed, so the cycle's minutes
/// split between the network and the scan in the log. On a
/// resume the offset and final total are named separately —
/// the resumed prefix did not arrive in those seconds. No
/// scanning claim: the scan may be answered from cache, and
/// a meta-write failure after this line starts no scan at
/// all; `candidates` names the scan when it actually starts.
fn downloaded_log_line(offset: u64, copied: u64, secs: u64) -> String {
    if offset == 0 {
        format!("repology dump fallback: downloaded {copied} bytes in {secs}s")
    } else {
        format!(
            "repology dump fallback: downloaded {copied} bytes in {secs}s (resumed at {offset}, {} bytes total)",
            offset + copied
        )
    }
}

/// The operator line for a scan starting, emitted by
/// `candidates` on every path that actually scans — a fresh
/// download, a cached file after a restart, and a read-through
/// live dump alike — so the decompression minutes are never
/// silent. The size is captured before the scan; when it is
/// unknown it is omitted, never printed as 0.
fn scanning_log_line(size: Option<u64>) -> String {
    match size {
        Some(size) => format!("repology dump fallback: scanning {size} bytes"),
        None => "repology dump fallback: scanning the daily dump".to_string(),
    }
}

/// The operator line for a finished scan: compressed size
/// (captured before the scan, so a replacement published
/// meanwhile cannot relabel it; omitted when unknown),
/// project count, and elapsed.
fn scan_log_line(size: Option<u64>, projects: usize, secs: u64) -> String {
    match size {
        Some(size) => {
            format!("repology dump fallback: scanned {size} bytes, {projects} projects in {secs}s")
        }
        None => {
            format!(
                "repology dump fallback: scanned the daily dump, {projects} projects in {secs}s"
            )
        }
    }
}

/// The operator line for a contended dump lock: the
/// background prefetch (or an inline one-shot download)
/// holds it, possibly for a whole ~2.6 GB download, so the
/// wait is named before blocking instead of reading as a
/// hung cycle. Emitted only when the lock is actually
/// contended (`lock_dump` try-locks first). A deferred
/// cycle lookup never takes this lock.
const DUMP_LOCK_WAIT_LOG_LINE: &str = "repology dump fallback: waiting for the dump lock held by the background prefetch or an inline download";

/// Lock file beside the dump: an exclusive flock on it serializes
/// the shared download across threads and processes.
const DUMP_LOCK_FILE: &str = "repology-dump.lock";

/// The dump generation date for `now`: the UTC date four hours
/// ago. The dump rolls over at 04:00 UTC, so before 04:00 the
/// served dump is yesterday's generation — stamping it with the
/// calendar date would mark yesterday's dump fresh for the
/// whole of today, and a cache seeded before 04:00 would never
/// be served. Publication can lag the rollover, so the clock
/// alone never promotes a dump: when the served validator
/// identity still matches the previous generation's recorded
/// identity, the download keeps the previous generation's
/// stamp (see `download`), and only a changed identity — or
/// no validator signal at all — takes the clock generation.
fn dump_generation_date(now: std::time::SystemTime) -> String {
    let shifted = now
        .checked_sub(std::time::Duration::from_secs(4 * 60 * 60))
        .unwrap_or(now);
    utc_date_string(shifted)
}

/// The current dump generation date (see `dump_generation_date`).
pub(crate) fn dump_generation_date_now() -> String {
    dump_generation_date(std::time::SystemTime::now())
}

/// The most bytes one dump line may carry. A `packages` COPY
/// row is a few hundred bytes; a line past this cap has no
/// newline where the format promises one, and reading it whole
/// would hold the stream in memory without bound.
const MAX_DUMP_LINE_BYTES: usize = 1024 * 1024;

/// The most compressed bytes one dump download may carry: the
/// dump is ~2.6 GB, so this is headroom, not a target. A body
/// past it is not the dump and must not fill the disk.
const MAX_DUMP_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// The most decompressed bytes one scan may read, pre-header
/// lines, packages block, and tail together: the restored
/// dump is >10 GB, so this bounds a corrupt or hostile stream
/// (a zstd bomb inside the compressed download cap) without
/// refusing a real one.
const MAX_DUMP_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// The most distinct projects one scan may aggregate. The
/// dump carries on the order of a hundred thousand projects;
/// the bound keeps a hostile stream's per-project map from
/// growing with its decompressed size.
const MAX_DUMP_PROJECTS: usize = 2_000_000;

/// Why a bounded copy failed: the source carried more than
/// the bound, the source read failed, or the destination
/// write failed. The three are kept apart because they mean
/// different things: an oversized body never resumes, while a
/// transient read or write failure leaves a partial file the
/// next attempt resumes from — and a destination failure (a
/// full disk) must never be reported as a source read failure,
/// which the corrupt-dump classification keys on.
#[derive(Debug)]
enum CopyBoundedError {
    Exceeded { limit: u64 },
    Read(HttpError),
    Write(HttpError),
}

impl From<CopyBoundedError> for HttpError {
    fn from(error: CopyBoundedError) -> Self {
        match error {
            CopyBoundedError::Exceeded { limit } => {
                HttpError::Other(format!("repology dump exceeds the {limit}-byte bound"))
            }
            CopyBoundedError::Read(error) | CopyBoundedError::Write(error) => error,
        }
    }
}

/// Copy at most `limit` bytes; a source carrying more fails
/// closed instead of copying without bound. One byte past the
/// limit is read to prove the excess, never the whole source.
/// The probe saturates: a limit of `u64::MAX` (a server-stated
/// total with no cap) needs no excess byte and must not
/// overflow. The loop is written out instead of `io::copy`
/// so a read error and a write error stay distinguishable.
fn copy_bounded<R: std::io::Read, W: std::io::Write>(
    reader: &mut R,
    writer: &mut W,
    limit: u64,
) -> Result<u64, CopyBoundedError> {
    let mut remaining = limit.saturating_add(1);
    let mut copied: u64 = 0;
    // Heap-allocated: the copy sits deep in the collector
    // call chain, and a 64 KiB stack array is a needless
    // claim on the spawned-thread stack budget.
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let read = match reader.read(&mut buf[..want]) {
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(CopyBoundedError::Read(HttpError::Other(format!(
                    "repology dump read failed: {e}"
                ))));
            }
        };
        if read == 0 {
            break;
        }
        writer.write_all(&buf[..read]).map_err(|e| {
            CopyBoundedError::Write(HttpError::Other(format!("repology dump write failed: {e}")))
        })?;
        copied += read as u64;
        remaining -= read as u64;
        if copied > limit {
            return Err(CopyBoundedError::Exceeded { limit });
        }
    }
    Ok(copied)
}

/// The most bytes one download attempt may copy: bounded by
/// the served total when known and by the download cap
/// either way, so a stated total past the cap (up to
/// `u64::MAX`) cannot fill the disk.
fn download_limit(total: Option<u64>, offset: u64) -> u64 {
    let cap = MAX_DUMP_DOWNLOAD_BYTES.saturating_sub(offset);
    match total {
        Some(total) => total.saturating_sub(offset).min(cap),
        None => cap,
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DumpMeta {
    date: String,
    size: u64,
    /// The identity served with this dump (see
    /// [`StreamIdentity`]), recorded so a delayed CDN
    /// publication after the 04:00 UTC rollover is recognised:
    /// the same validator identity under a new clock
    /// generation is still the previous generation's dump. A
    /// URI identity proves no such thing. Absent in a meta
    /// written before the identity was recorded, or when the
    /// server states none — then there is no signal and the
    /// clock generation stands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<StreamIdentity>,
}

const DUMP_PART_META_FILE: &str = "repology-dump.sql.zst.part.json";

/// The identity served with a partial download, recorded beside
/// the `.part` file: a resume after the 04:00 UTC rollover
/// compares it against the identity the server serves now and
/// restarts from zero when it changes, instead of splicing two
/// different dumps together.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PartMeta {
    identity: StreamIdentity,
}

/// The most bytes a dump meta sidecar may carry: the files are
/// a date, a size, or an identity string, so anything larger is
/// not a meta file and reads as absent instead of loading
/// without bound.
const MAX_META_BYTES: u64 = 64 * 1024;

fn read_bounded_string(path: &Path) -> Option<String> {
    use std::io::Read as _;
    // A non-regular meta file (a FIFO would block the open)
    // reads as no meta, so the dump re-downloads or fails
    // closed instead of hanging.
    if !path.metadata().is_ok_and(|meta| meta.is_file()) {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    // Bound the raw bytes before decoding: a multi-byte
    // character spanning the cutoff must read as oversized,
    // not as a decode failure.
    let mut bytes = Vec::new();
    file.take(MAX_META_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_META_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn read_part_meta(path: &Path) -> Option<StreamIdentity> {
    let body = read_bounded_string(path)?;
    let meta: PartMeta = serde_json::from_str(&body).ok()?;
    Some(meta.identity)
}

/// Drop the recorded identity beside the partial file. An absent
/// sidecar is already dropped; any other removal failure is an
/// error for callers that must not proceed with a stale identity
/// still recorded (lifecycle cleanup discards it).
fn remove_part_meta(path: &Path) -> Result<(), HttpError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(HttpError::Other(format!(
            "repology dump part meta remove failed: {e}"
        ))),
    }
}

/// Record the served identity beside the partial file: a present
/// identity is written atomically, and no identity served means
/// no signal, so any stale sidecar is dropped instead of being
/// compared against later. A torn or silently failed write (or
/// removal) leaves a resume with no (or a stale) identity to
/// compare, and a resume after the rollover splices two dumps.
/// The error propagates so the download fails instead of
/// proceeding unrecorded.
fn write_part_meta(path: &Path, identity: Option<&StreamIdentity>) -> Result<(), HttpError> {
    let Some(identity) = identity else {
        return remove_part_meta(path);
    };
    let meta = PartMeta {
        identity: identity.clone(),
    };
    let body = serde_json::to_string(&meta)
        .map_err(|e| HttpError::Other(format!("repology dump part meta encode failed: {e}")))?;
    crate::atomic::atomic_write_private(path, &body)
        .map_err(|e| HttpError::Other(format!("repology dump part meta write failed: {e}")))
}

/// A recorded identity that differs from the served one means the
/// dump rolled over mid-download: the partial file belongs to a
/// different dump and can never resume. Either side missing means
/// no identity signal — the server (or a test fake) states none —
/// so the resume proceeds as before and the scan is the backstop.
fn identity_changed(recorded: &Option<StreamIdentity>, served: &Option<StreamIdentity>) -> bool {
    matches!((recorded, served), (Some(a), Some(b)) if a != b)
}

/// Whether the download must probe with a plain GET before any
/// resume: a complete previous-generation cache with a recorded
/// validator identity may still be what the server offers
/// (delayed CDN publication), and the identity check must run
/// before a Range resume can draw a 416 from a stale partial.
/// A URI identity proves nothing about unchanged content, so
/// it never probes: the download proceeds and takes the clock
/// generation. A partial recorded under a different identity
/// is a resumable download of a changed dump — the
/// steady-state daily download — so it resumes as before and
/// only its 416 path re-probes.
fn probe_identity_first(
    previous: Option<&DumpMeta>,
    generation: &str,
    cached_len: Option<u64>,
    offset: u64,
    recorded_identity: &Option<StreamIdentity>,
) -> bool {
    let Some(previous) = previous else {
        return false;
    };
    if !previous
        .identity
        .as_ref()
        .is_some_and(StreamIdentity::proves_unchanged)
        || previous.date == generation
        || cached_len != Some(previous.size)
    {
        return false;
    }
    offset == 0 || recorded_identity.is_none() || recorded_identity == &previous.identity
}

/// Repology `versionclass` values, from the `packages` table
/// (repology-updater `sql.d/schema.sql`): 1 newest, 2 outdated,
/// 3 ignored, 4 unique, 5 devel, 6 legacy, 7 incorrect,
/// 8 untrusted, 9 noscheme, 10 rolling. The API reports the same
/// names as `status` strings; the dump stores the numbers.
const VERSIONCLASS_NEWEST: i64 = 1;
const VERSIONCLASS_OUTDATED: i64 = 2;
const VERSIONCLASS_UNIQUE: i64 = 4;
const VERSIONCLASS_LEGACY: i64 = 6;
const VERSIONCLASS_ROLLING: i64 = 10;
const RELEASE_CLASSES: &[i64] = &[
    VERSIONCLASS_OUTDATED,
    VERSIONCLASS_UNIQUE,
    VERSIONCLASS_LEGACY,
    VERSIONCLASS_ROLLING,
];

/// Column indices in the `COPY repology.packages` header, resolved
/// by name at scan time so the parser survives a column reorder or
/// an added column in a later dump.
struct Columns {
    repo: usize,
    effname: usize,
    version: usize,
    versionclass: usize,
    shadow: usize,
    total: usize,
}

#[derive(Debug)]
struct Row {
    repo: String,
    effname: String,
    version: String,
    versionclass: i64,
}

/// One parsed COPY row: a usable non-shadow row, a row that
/// drops out (a missing field, a shadow placeholder, an
/// empty version), or a row whose present-but-unknown shape
/// poisons its project — scoped to that project, never the
/// whole dump, and never silently skipped for the project
/// being queried.
enum ParsedRow {
    Row(Row),
    Skip,
    Lost { effname: String, error: HttpError },
}

/// The scanned dump by project: the candidate, or the
/// unknown-shape error that project's rows carried.
type DumpMap = HashMap<String, Result<Candidate, HttpError>>;

/// Unescape one COPY text-format field: `\N` is NULL, `\\`, `\t`,
/// `\n`, `\r`, `\b`, `\f`, `\v` are the escapes pg_dump emits.
/// A field with no escape borrows the line instead of allocating
/// a copy of itself per row.
fn unescape_copy_field(field: &str) -> Option<std::borrow::Cow<'_, str>> {
    if field == "\\N" {
        return None;
    }
    if !field.contains('\\') {
        return Some(std::borrow::Cow::Borrowed(field));
    }
    let mut out = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('v') => out.push('\u{b}'),
            Some('\\') => out.push('\\'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    Some(std::borrow::Cow::Owned(out))
}

/// Parse the `COPY repology.packages (cols...) FROM stdin;` header.
/// Any other line is not the packages block. A packages header
/// without a required column is a hard error: the dump is not
/// what the parser expects, and guessing would invent answers.
fn parse_copy_header(line: &str) -> Result<Option<Columns>, HttpError> {
    let Some(rest) = line.strip_prefix("COPY ") else {
        return Ok(None);
    };
    let Some((table, cols)) = rest.split_once(" (") else {
        return Ok(None);
    };
    let table = table.replace('"', "");
    // The dump's schema is `repology`; `public` is the other
    // schema spelling. Either names the packages table; any
    // other table is not it.
    if table != "repology.packages" && table != "public.packages" {
        return Ok(None);
    }
    let Some((cols, _)) = cols.split_once(')') else {
        return Err(HttpError::Other(
            "repology dump packages COPY header has no closing parenthesis".to_string(),
        ));
    };
    let names: Vec<&str> = cols.split(',').map(str::trim).collect();
    let find = |name: &str| names.iter().position(|c| *c == name);
    let (Some(repo), Some(effname), Some(version), Some(versionclass), Some(shadow)) = (
        find("repo"),
        find("effname"),
        find("version"),
        find("versionclass"),
        find("shadow"),
    ) else {
        return Err(HttpError::Other(
            "repology dump packages COPY header lacks a required column (repo, effname, version, versionclass, shadow)".to_string(),
        ));
    };
    Ok(Some(Columns {
        repo,
        effname,
        version,
        versionclass,
        shadow,
        total: names.len(),
    }))
}

/// Parse one COPY row: fields split on raw tabs (COPY escapes a
/// literal tab as the two characters `\t`, so a raw split is
/// exact). A row with the wrong field count is a structural
/// error for the whole dump — its fields cannot be attributed
/// at all. Every other bad row is scoped: a missing field
/// (NULL/empty versionclass or shadow, like a missing API
/// status), a shadow placeholder, or an empty repo/version
/// drops the row out, while a present-but-unknown shape — an
/// unparsable or unknown versionclass, a non-boolean shadow,
/// on a shadow row too — poisons that row's project, so the
/// queried project reads Lost instead of silently passing on
/// its remaining rows, and no other project is affected. A
/// row with no effname cannot be attributed to a project and
/// drops out.
fn parse_copy_row(line: &str, cols: &Columns) -> Result<ParsedRow, HttpError> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != cols.total {
        return Err(HttpError::Other(format!(
            "repology dump packages row has {} fields, expected {}",
            fields.len(),
            cols.total
        )));
    }
    let field = |idx: usize| unescape_copy_field(fields[idx]);
    // Repo and effname trim like version, as on the API path:
    // a padded repo is the same source as its unpadded form,
    // and a padded effname aggregates with its project.
    let owned_trimmed = |value: std::borrow::Cow<'_, str>| match value {
        std::borrow::Cow::Owned(value) => crate::collectors::trim_owned(value),
        std::borrow::Cow::Borrowed(value) => value.trim().to_string(),
    };
    let Some(effname) = field(cols.effname).filter(|v| !v.trim().is_empty()) else {
        return Ok(ParsedRow::Skip);
    };
    let effname = owned_trimmed(effname);
    let lost = |message: String| ParsedRow::Lost {
        effname: effname.clone(),
        error: HttpError::Other(message),
    };
    // Present-but-unknown shape first, before any missing-field
    // tolerance or the shadow exemption: an unknown
    // versionclass on a shadow row is still a shape change
    // for that project, not a row to silently ignore.
    let versionclass_field = field(cols.versionclass);
    let versionclass_text = versionclass_field
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let versionclass = match versionclass_text {
        Some(text) => match text.parse::<i64>() {
            Ok(class) if (1..=10).contains(&class) => Some(class),
            Ok(class) => {
                return Ok(lost(format!(
                    "repology dump packages row has unknown versionclass {class}"
                )));
            }
            Err(_) => {
                return Ok(lost(
                    "repology dump packages row has unparsable versionclass".to_string(),
                ));
            }
        },
        None => None,
    };
    let shadow_field = field(cols.shadow);
    let shadow = match shadow_field.as_deref().map(str::trim) {
        Some("t") => Some(true),
        Some("f") => Some(false),
        Some("") | None => None,
        Some(_) => {
            return Ok(lost(
                "repology dump packages row has non-boolean shadow".to_string(),
            ));
        }
    };
    // A missing versionclass or shadow is a missing field:
    // the row drops out, like an API entry with no status.
    let (Some(versionclass), Some(shadow)) = (versionclass, shadow) else {
        return Ok(ParsedRow::Skip);
    };
    if shadow {
        return Ok(ParsedRow::Skip);
    }
    let Some(repo) = field(cols.repo).filter(|v| !v.trim().is_empty()) else {
        return Ok(ParsedRow::Skip);
    };
    let Some(version) = field(cols.version).filter(|v| !v.trim().is_empty()) else {
        return Ok(ParsedRow::Skip);
    };
    Ok(ParsedRow::Row(Row {
        repo: owned_trimmed(repo),
        effname,
        version: owned_trimmed(version),
        versionclass,
    }))
}

/// One `newest` tier of a project aggregation: the best
/// version, the first repo reporting it, and whether a second
/// distinct repo has reported it. Only two distinct repos are
/// ever needed to prove multi-source, so the pair replaces a
/// set: no hash lookup per row, and a hostile stream cannot
/// grow retained repo strings past the first. Repo identity
/// folds case, like the API parse: `Debian` and `debian` are
/// one repo, not two sources.
#[derive(Debug, Default)]
struct NewestAgg {
    best: Option<String>,
    repo: Option<String>,
    multi_source: bool,
}

/// Whether `version`'s spelling replaces `best` as a tier's
/// retained spelling: the higher RPM ordering wins (`2.0.0`
/// over `2.0`, though the two name one release), and a
/// compare-equal spelling breaks the tie lexicographically —
/// the same selection the API's `max_version` makes, so the
/// retained spelling never depends on row order.
fn spelling_wins(version: &str, best: &str) -> bool {
    match compare_versions(version, best) {
        Ordering::Greater => true,
        Ordering::Equal => version > best,
        Ordering::Less => false,
    }
}

impl NewestAgg {
    fn add(&mut self, repo: String, version: String) {
        let Some(best) = &self.best else {
            self.best = Some(version);
            self.repo = Some(repo);
            return;
        };
        if versions_equal(&version, best) || compare_versions(&version, best) == Ordering::Equal {
            // `2.0` and `2.0.0` are one release, however RPM
            // order ranks the spellings: a second distinct repo
            // proves multi-source, and the higher spelling is
            // retained without dropping that proof — row order
            // must not choose the spelling, matching the API.
            let wins = spelling_wins(&version, best);
            if matches!(&self.repo, Some(first) if !first.eq_ignore_ascii_case(&repo)) {
                self.multi_source = true;
            }
            if wins {
                self.best = Some(version);
            }
        } else if compare_versions(&version, best) == Ordering::Greater {
            self.best = Some(version);
            self.repo = Some(repo);
            self.multi_source = false;
        }
    }
}

/// Per-project aggregation while scanning, with the same candidate
/// rules as `parse_repology_response`: the best stable-shaped
/// `newest` version wins, `multi_source` when at least two
/// distinct repos report that version; otherwise the best
/// stable release-class version, then the prerelease-shaped
/// tiers in the same order — a prerelease-shaped `newest`
/// never outranks a stable release. Shadow rows never reach
/// here — they are placeholders, not sources, so a project
/// whose rows are all shadow yields no candidate instead of
/// self-confirming.
#[derive(Debug, Default)]
struct ProjectAgg {
    newest: NewestAgg,
    newest_stable: NewestAgg,
    release_best: Option<String>,
    release_stable_best: Option<String>,
    /// The first unknown-shape error this project's rows
    /// carried: the project reads Lost, however good its
    /// other rows are.
    lost: Option<HttpError>,
}

impl ProjectAgg {
    /// The row's owned repo/version move in: a storing row
    /// keeps its strings instead of copying them and dropping
    /// the originals.
    fn add(&mut self, repo: String, version: String, versionclass: i64) {
        // Known classes outside newest and the release classes
        // discard their classification: skip before
        // normalizing the version or lowercasing it for the
        // prerelease-shape check, so the dump scan pays no
        // allocation for rows it throws away.
        if versionclass != VERSIONCLASS_NEWEST && !RELEASE_CLASSES.contains(&versionclass) {
            return;
        }
        // Normalized once, at aggregation entry, like the
        // API parse: `v2.0` and `2.0` name one release, and
        // the raw compare would never count the two repos
        // as reporting the same best version.
        let version = strip_version_prefix(&version).to_string();
        let stable = !is_prerelease_shaped_version(&version);
        if versionclass == VERSIONCLASS_NEWEST {
            if stable {
                self.newest_stable.add(repo.clone(), version.clone());
            }
            self.newest.add(repo, version);
        } else if RELEASE_CLASSES.contains(&versionclass) {
            if stable
                && self
                    .release_stable_best
                    .as_ref()
                    .is_none_or(|best| spelling_wins(&version, best))
            {
                self.release_stable_best = Some(version.clone());
            }
            let better = match &self.release_best {
                Some(best) => spelling_wins(&version, best),
                None => true,
            };
            if better {
                self.release_best = Some(version);
            }
        }
    }

    fn note_lost(&mut self, error: HttpError) {
        if self.lost.is_none() {
            self.lost = Some(error);
        }
    }

    fn candidate(self) -> Option<Result<Candidate, HttpError>> {
        if let Some(error) = self.lost {
            return Some(Err(error));
        }
        if let Some(version) = self.newest_stable.best {
            return Some(Ok(Candidate {
                collector: "repology",
                version,
                multi_source: self.newest_stable.multi_source,
            }));
        }
        if let Some(version) = self.release_stable_best {
            return Some(Ok(Candidate {
                collector: "repology",
                version,
                multi_source: false,
            }));
        }
        if let Some(version) = self.newest.best {
            return Some(Ok(Candidate {
                collector: "repology",
                version,
                multi_source: self.newest.multi_source,
            }));
        }
        self.release_best.map(|version| {
            Ok(Candidate {
                collector: "repology",
                version,
                multi_source: false,
            })
        })
    }
}

/// Scan a decoded dump stream for the `packages` COPY block and
/// aggregate one candidate per project. Only the first packages
/// block is aggregated; the scan stops aggregating at its end, but
/// the decoder is consumed to EOF before the map is published, so
/// a corrupt tail fails the scan instead of passing silently.
fn scan_dump<R: std::io::BufRead>(read: R) -> Result<DumpMap, HttpError> {
    scan_dump_bounded(read, MAX_DUMP_DECOMPRESSED_BYTES, MAX_DUMP_PROJECTS)
}

/// `scan_dump` with its bounds stated: the whole decompressed
/// stream — pre-header lines, the packages block, and the
/// tail drain after the terminator — counts against
/// `max_decompressed_bytes`, and the aggregation map holds at
/// most `max_projects` projects. A stream past either bound
/// fails closed instead of expanding without limit in memory.
fn scan_dump_bounded<R: std::io::BufRead>(
    mut read: R,
    max_decompressed_bytes: u64,
    max_projects: usize,
) -> Result<DumpMap, HttpError> {
    let mut columns: Option<Columns> = None;
    let mut terminated = false;
    let mut aggs: HashMap<String, ProjectAgg> = HashMap::new();
    let mut decompressed: u64 = 0;
    // Lines are read as raw bytes with `read_until`, not
    // `lines()`: the iterator takes the reader by value, and
    // the drain to EOF below needs the reader still owned
    // here. The bound applies to the raw bytes before
    // decoding: a multi-byte character spanning the cutoff
    // is an oversized line (structural, generation retained),
    // never a decode failure reading as a corrupt dump.
    let mut raw: Vec<u8> = Vec::new();
    loop {
        raw.clear();
        // Bounded: a line past the cap fails the scan instead
        // of growing in memory until the stream ends.
        let read_bytes = std::io::BufRead::read_until(
            &mut std::io::Read::take(&mut read, MAX_DUMP_LINE_BYTES as u64 + 1),
            b'\n',
            &mut raw,
        )
        .map_err(|e| HttpError::Other(format!("repology dump read failed: {e}")))?;
        if raw.len() > MAX_DUMP_LINE_BYTES {
            return Err(HttpError::Other(format!(
                "repology dump line exceeds the {MAX_DUMP_LINE_BYTES}-byte bound"
            )));
        }
        // Invalid UTF-8 within the bound is a corrupt dump,
        // the same classification `read_line` gave it.
        let mut line = std::str::from_utf8(&raw).map_err(|e| {
            HttpError::Other(format!(
                "repology dump read failed: stream did not contain valid UTF-8: {e}"
            ))
        })?;
        decompressed = decompressed.saturating_add(read_bytes as u64);
        if decompressed > max_decompressed_bytes {
            return Err(HttpError::Other(format!(
                "repology dump decompressed stream exceeds the {max_decompressed_bytes}-byte bound"
            )));
        }
        if read_bytes == 0 {
            break;
        }
        // `BufRead::lines` strips one trailing newline and carriage
        // return; the scan does the same by hand.
        if let Some(stripped) = line.strip_suffix('\n') {
            line = stripped.strip_suffix('\r').unwrap_or(stripped);
        }
        let Some(cols) = columns.as_ref() else {
            match parse_copy_header(line)? {
                Some(cols) => columns = Some(cols),
                None => continue,
            }
            continue;
        };
        if line == "\\." {
            terminated = true;
            break;
        }
        match parse_copy_row(line, cols)? {
            ParsedRow::Skip => {}
            ParsedRow::Lost { effname, error } => {
                if aggs.len() >= max_projects && !aggs.contains_key(&effname) {
                    return Err(HttpError::Other(format!(
                        "repology dump project count exceeds the {max_projects}-project bound"
                    )));
                }
                aggs.entry(effname).or_default().note_lost(error);
            }
            ParsedRow::Row(row) => {
                // Count first: rows below the cap avoid the
                // extra aggregate lookup.
                if aggs.len() >= max_projects && !aggs.contains_key(&row.effname) {
                    return Err(HttpError::Other(format!(
                        "repology dump project count exceeds the {max_projects}-project bound"
                    )));
                }
                let Row {
                    repo,
                    effname,
                    version,
                    versionclass,
                } = row;
                aggs.entry(effname)
                    .or_default()
                    .add(repo, version, versionclass);
            }
        }
    }
    if columns.is_none() {
        return Err(HttpError::Other(
            "repology dump has no packages COPY block".to_string(),
        ));
    }
    if !terminated {
        // EOF without the COPY terminator: the table is partial —
        // a truncated download — and the rows read so far are not
        // a complete answer.
        return Err(HttpError::Other(
            "repology dump packages COPY block has no terminator".to_string(),
        ));
    }
    // Consume the decoder to EOF before publishing: the scan stops
    // at the terminator, so a corrupt zstd tail after it would
    // otherwise never be decoded and a partial table accepted.
    // The tail counts against the same decompressed bound.
    copy_bounded(
        &mut read,
        &mut std::io::sink(),
        max_decompressed_bytes.saturating_sub(decompressed),
    )
    .map_err(HttpError::from)?;
    Ok(aggs
        .into_iter()
        .filter_map(|(effname, agg)| agg.candidate().map(|c| (effname, c)))
        .collect())
}

fn scan_file(path: &Path) -> Result<DumpMap, HttpError> {
    if !path.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(HttpError::Other(
            "repology dump open failed: not a regular file".to_string(),
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|e| HttpError::Other(format!("repology dump open failed: {e}")))?;
    let decoder = zstd::stream::read::Decoder::new(file)
        .map_err(|e| HttpError::Other(format!("repology dump zstd open failed: {e}")))?;
    let reader = std::io::BufReader::with_capacity(128 * 1024, decoder);
    scan_dump(reader)
}

fn read_meta(path: &Path) -> Option<DumpMeta> {
    let body = read_bounded_string(path)?;
    serde_json::from_str(&body).ok()
}

/// Identity of the dump file as scanned: its length, mtime, and —
/// on Unix — its device and inode. A published replacement always
/// arrives by rename, so it has a different inode; comparing the
/// identity under the publication lock tells whether the paths on
/// disk still belong to the generation this scan read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DumpIdentity {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    file_id: (u64, u64),
}

fn dump_identity(path: &Path) -> Option<DumpIdentity> {
    let meta = std::fs::metadata(path).ok()?;
    Some(DumpIdentity {
        len: meta.len(),
        modified: meta.modified().ok(),
        #[cfg(unix)]
        file_id: {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        },
    })
}

/// Open the dump lock file and take it exclusively. The lock
/// serializes the shared download (`ensure_dump`) and the
/// corruption cleanup (`invalidate_dump_with_hook`): both hold it while
/// they decide what the dump paths belong to.
fn lock_dump(dir: &Path) -> Result<std::fs::File, HttpError> {
    // Try first so a contended wait is named before blocking.
    crate::atomic::blocking_lock(&dir.join(DUMP_LOCK_FILE), &mut || {
        eprintln!("{DUMP_LOCK_WAIT_LOG_LINE}");
    })
    .map_err(|e| HttpError::Other(format!("repology dump lock failed: {e}")))
}

/// Drop a corrupt dump, but only when the file on
/// disk still belongs to the generation the caller scanned.
/// The meta stays: `fresh_dump` needs the file, so a meta
/// beside a missing file serves nothing, and its recorded
/// identity is what keeps the re-download stamped as the
/// previous generation while CDN publication lags the
/// rollover — deleting it would let yesterday's dump take
/// today's stamp. The
/// scan runs after `ensure_dump` releases the publication lock,
/// so by invalidation time another reader may have removed the
/// corrupt file and a retry may have published a valid
/// replacement: deleting unconditionally would remove the
/// replacement and force another download. Reacquiring the lock
/// first serializes against the publisher, and the identity
/// recheck under it proves the paths are still the scanned
/// generation. When the lock cannot be taken, or the file is
/// already gone, nothing is removed: a stale meta beside a
/// missing file is harmless (`fresh_dump` needs the file), and
/// deleting without the lock is the race this exists to prevent.
///
/// `on_invalidate` is called once the scan failure is known and
/// before the publication lock is taken: production passes a no-op
/// through `candidates`; the stale-reader test injects a signal so
/// it can publish the replacement only after the reader's scan has
/// failed, instead of sleeping and hoping the reader was scheduled
/// inside the window.
fn invalidate_dump_with_hook(
    dir: &Path,
    shadow: bool,
    scanned: DumpIdentity,
    on_invalidate: &mut dyn FnMut(),
) {
    on_invalidate();
    // A shadow dir swapped for a symlink since construction
    // must not let the delete land in the live dir it aliases.
    if shadow && crate::dry_run::validate_shadow_dir(dir).is_err() {
        return;
    }
    let Ok(_lock) = lock_dump(dir) else {
        return;
    };
    if dump_identity(&dir.join(DUMP_FILE)) != Some(scanned) {
        return;
    }
    let _ = std::fs::remove_file(dir.join(DUMP_FILE));
}

/// The cached dump for the generation, when the meta date
/// matches and the file size matches the recorded size. No lock is taken here: a
/// hit means the file is complete (the meta is written after the
/// rename), so serving it needs no synchronization; the caller
/// rechecks under the lock when a download may happen.
fn fresh_dump(dir: &Path, generation: &str) -> Option<(PathBuf, String)> {
    let meta = read_meta(&dir.join(DUMP_META_FILE))?;
    if meta.date != generation {
        return None;
    }
    let len = std::fs::metadata(dir.join(DUMP_FILE))
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())?;
    if len != meta.size {
        return None;
    }
    Some((dir.join(DUMP_FILE), meta.date))
}

/// A 416 (range not satisfiable): the dump rolled over at 04:00 UTC
/// and shrank below the resumed offset. The partial file can never
/// resume, so it goes — the next call starts from zero.
fn is_range_not_satisfiable(error: &HttpError) -> bool {
    matches!(error, HttpError::Other(msg) if msg.contains("416"))
}

/// A scan failure caused by the file on disk being unreadable or
/// corrupt (a truncated download — including a COPY block without
/// its terminator — disk corruption, a rollover splice) — as
/// opposed to a structural failure, where the dump is well-formed
/// but not what the parser expects and re-downloading the same
/// dump cannot help. The bound errors are structural by policy:
/// a line, the decompressed stream, the project count, or the
/// tail past its bound is deterministic for the generation on
/// disk, so the generation is retained and the failure
/// remembered (see `ScanCache`) instead of invalidating the
/// dump and re-downloading the same generation on every
/// lookup; the next generation is scanned afresh. The messages
/// are constructed by `scan_file` / `scan_dump` in this module,
/// so the classification lives next to them.
fn is_corrupt_dump_error(error: &HttpError) -> bool {
    match error {
        HttpError::Other(msg) => {
            msg.starts_with("repology dump open failed")
                || msg.starts_with("repology dump zstd open failed")
                || msg.starts_with("repology dump read failed")
                || msg.starts_with("repology dump packages COPY block has no terminator")
        }
        _ => false,
    }
}

/// The scan cache: the dump date of the scanned dump plus the
/// project -> candidate map from that scan, and a deterministic
/// scan failure remembered for the generation that produced it.
/// One download per dump date per process: the download is
/// serialized by an exclusive flock on a lock file beside the
/// dump (see `ensure_dump`), so concurrent prefetch/inline
/// attempts share one file; each still scans it (a read-only
/// pass — the scan never writes), and the publication under
/// this mutex dedups the map. Deferred lookups read only the
/// map (or the remembered recheck failure); while CDN
/// publication lags the rollover, each prefetch first
/// re-checks the served identity and validates the map keyed
/// by the previous generation for the current one. A structural scan failure (no COPY
/// block, a header without a required column, a row with the
/// wrong field count, or a bound error — line, decompressed
/// stream, project count, or tail past its bound) is
/// deterministic for the dump on disk —
/// re-downloading the same dump cannot fix it — so it is
/// remembered keyed by the dump's date and identity instead of
/// rescanning the same file for every fallback package. A
/// replacement (a new identity, so a new inode) or a new day
/// retries the scan; a successful scan clears the record.
#[derive(Default)]
struct ScanCache {
    map: Option<(String, Arc<DumpMap>)>,
    /// The clock generation the cached map was last
    /// validated for: a delayed publication serves the
    /// previous generation's map, and a deferred lookup may
    /// answer from it only while a prefetch (or inline
    /// attempt) has validated it for the current generation.
    /// Without this a deferred lookup would fail closed for
    /// the whole publication lag, or serve a stale map
    /// nobody rechecked after the rollover. A failed
    /// recheck (identity changed, download or scan failed)
    /// clears it: the validation was a claim about the
    /// served identity at recheck time, and the failed
    /// recheck is newer evidence than the claim.
    validated_for: Option<String>,
    failure: Option<(String, DumpIdentity, HttpError)>,
    /// The last failed recheck, keyed by the clock
    /// generation it rechecked for: a deferred lookup in
    /// that generation reads this failure (Repology lost,
    /// failure named) instead of the stale map or a bare
    /// deferral. A successful recheck clears it; a new
    /// generation does not inherit it.
    recheck_failure: Option<(String, HttpError)>,
    /// A corrupt read-through (live) dump identity rejected in
    /// dry-run: never deleted, never served again this process;
    /// the next prefetch downloads into the shadow instead.
    rejected_read: Option<DumpIdentity>,
}

type DumpCache = Arc<Mutex<ScanCache>>;

/// Lock the scan cache, tolerating poison: a collector
/// panicking on a garbage answer degrades that package to
/// Lost at the collector boundary, and the cache is shared
/// across the sweep, so a poisoned lock must not turn every
/// later fallback lookup Lost too. The cache holds only a
/// fully scanned map and a remembered failure, both plain
/// values a panic cannot leave half-written.
fn lock_cache(cache: &DumpCache) -> MutexGuard<'_, ScanCache> {
    cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether a lookup may start the dump download itself.
/// Deferred is the default everywhere: a lookup answers
/// only from the warmed map (or the remembered recheck
/// failure) and otherwise fails closed — the download and
/// the scan belong to the background prefetch, so no poll
/// cycle pays the multi-GB transfer, the scan, or a wait
/// behind the download lock. Inline is an explicit opt-in
/// for an operator-invoked one-shot check, where the
/// operator is present for the cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpDownloadPolicy {
    Deferred,
    Inline,
}

/// Why `ensure_dump` could not return a dump file:
/// `Refused` is a configuration shape that cannot download
/// (no state directory, a refused shadow dir, the deferred
/// policy itself) — deferred lookups keep naming the
/// deferral for it. `Failed` is a recheck that ran and
/// failed (lock or download) — it clears any validated
/// map and is remembered for deferred lookups to name.
#[derive(Debug)]
enum EnsureDumpError {
    Refused(HttpError),
    Failed(HttpError),
}

/// How often the background prefetch rechecks for a fresh
/// dump after a successful attempt: the generation rolls
/// daily, and a delayed publication is re-probed at this
/// bound instead of per lookup.
pub(crate) const PREFETCH_RECHECK_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(15 * 60);

/// How long the background prefetch waits after a failed
/// attempt before retrying: a failing download (each attempt
/// may copy gigabytes before it fails) retries at most
/// hourly, never per poll cycle or per package.
pub(crate) const PREFETCH_FAILURE_BACKOFF: std::time::Duration =
    std::time::Duration::from_secs(60 * 60);

/// The deferred-lookup error: named as a deferral, never as
/// a miss, so coverage reads Repology lost for the cycle
/// instead of answering from a stale dump or silently
/// starting the download.
fn deferred_error() -> HttpError {
    HttpError::Other(
        "repology dump fallback deferred: no prefetched dump map is available and the download and scan run outside the poll cycle (background prefetch)"
            .to_string(),
    )
}

/// The dump fallback: downloads `repology-database-dump-latest.sql.zst`
/// into the state dir and answers project lookups from a streamed
/// scan of it. Cloning shares the download and the scan cache.
#[derive(Clone)]
pub struct RepologyDump<'a> {
    http: &'a dyn HttpClient,
    state_dir: Option<PathBuf>,
    /// Dry-run read-through dir (live cache): a fresh dump
    /// there is scanned read-only by prefetch/inline
    /// attempts, avoiding a duplicate multi-GB shadow
    /// download; downloads/invalidation only ever touch
    /// `state_dir` (the shadow).
    read_dir: Option<PathBuf>,
    cache: DumpCache,
    policy: DumpDownloadPolicy,
    /// Why the shadow dir was refused at construction, when
    /// it was: retained so a prefetch/inline attempt names
    /// the refusal instead of a bare no-state-directory,
    /// while a deferred lookup still names the deferral.
    shadow_refusal: Option<String>,
    /// Whether a deferred lookup may answer from a
    /// previous-generation map validated for the current
    /// generation. The gate/namespace mismatch view clears
    /// it: the gate that authorized the validating prefetch
    /// no longer matches the namespace and prefetching is
    /// paused, so the validation no longer bounds the
    /// map's staleness — only a current-generation warmed
    /// map answers there.
    serve_validated_map: bool,
}

/// A prefetch handle detached from any HTTP client: the
/// daemon's background thread owns its client and binds it
/// per attempt, sharing the scan cache with the poll-cycle
/// lookups so a prefetched dump answers without a rescan.
pub struct DumpPrefetch {
    state_dir: Option<PathBuf>,
    read_dir: Option<PathBuf>,
    cache: DumpCache,
    shadow_refusal: Option<String>,
}

impl DumpPrefetch {
    /// One bounded prefetch attempt: download the current
    /// generation when the cache is missing or stale, then
    /// scan it into the shared map. A fresh cached dump is
    /// scanned only when the map does not already hold it.
    pub fn run(&self, http: &dyn HttpClient) -> Result<(), HttpError> {
        RepologyDump {
            http,
            state_dir: self.state_dir.clone(),
            read_dir: self.read_dir.clone(),
            cache: self.cache.clone(),
            policy: DumpDownloadPolicy::Deferred,
            shadow_refusal: self.shadow_refusal.clone(),
            serve_validated_map: true,
        }
        .prefetch()
    }
}

impl<'a> RepologyDump<'a> {
    pub fn new(http: &'a dyn HttpClient, state_dir: Option<PathBuf>) -> Self {
        RepologyDump {
            http,
            state_dir,
            read_dir: None,
            cache: Arc::new(Mutex::new(ScanCache::default())),
            policy: DumpDownloadPolicy::Deferred,
            shadow_refusal: None,
            serve_validated_map: true,
        }
    }

    /// Opt in to downloading inside `lookup`: only for an
    /// operator-invoked one-shot check. A poll cycle never
    /// opts in; its download is the background prefetch.
    pub fn allow_inline_download(mut self) -> Self {
        self.policy = DumpDownloadPolicy::Inline;
        self
    }

    /// The download policy lookups on this handle run
    /// under (see [`DumpDownloadPolicy`]).
    pub fn policy(&self) -> DumpDownloadPolicy {
        self.policy
    }

    /// A clone sharing dirs and scan cache with the policy
    /// forced back to deferred: the daemon-cycle shape, so
    /// a shared handle that was opted inline elsewhere can
    /// never download inside a poll cycle.
    pub fn deferred_clone(&self) -> Self {
        let mut clone = self.clone();
        clone.policy = DumpDownloadPolicy::Deferred;
        clone
    }

    /// The detached prefetch handle sharing this dump's
    /// dirs and scan cache (see [`DumpPrefetch`]).
    pub fn prefetch_handle(&self) -> DumpPrefetch {
        DumpPrefetch {
            state_dir: self.state_dir.clone(),
            read_dir: self.read_dir.clone(),
            cache: self.cache.clone(),
            shadow_refusal: self.shadow_refusal.clone(),
        }
    }

    /// A read-only view of this dump over `live_dir`,
    /// sharing the scan cache: the gate/namespace mismatch
    /// shape, where downloads write neither namespace but a
    /// current-generation map the prefetch already warmed
    /// still answers. A validated previous-generation map
    /// does not: prefetching is paused under the mismatch,
    /// so nothing bounds that validation's staleness.
    pub fn read_only_sharing_cache(&self, live_dir: PathBuf) -> Self {
        RepologyDump {
            http: self.http,
            state_dir: None,
            read_dir: Some(live_dir),
            cache: self.cache.clone(),
            policy: DumpDownloadPolicy::Deferred,
            shadow_refusal: None,
            serve_validated_map: false,
        }
    }

    /// Download and scan the current generation now,
    /// outside any lookup: the background prefetch attempt.
    /// The same bounds as an inline download apply (one
    /// serialized download, the size caps, resume); a fresh
    /// cached dump already in the map costs no network.
    pub fn prefetch(&self) -> Result<(), HttpError> {
        self.candidates_with_policy(DumpDownloadPolicy::Inline, &mut || {})
            .map(|_| ())
    }

    /// Dry-run dump: write/download only in `shadow_dir`, serve a
    /// fresh live dump from `live_dir` read-only when present.
    pub fn shadow(http: &'a dyn HttpClient, live_dir: PathBuf, shadow_dir: PathBuf) -> Self {
        // A shadow dir that cannot be created as a real
        // directory (a planted symlink aliasing the live dir
        // included) is logged and dropped: downloads and
        // invalidation then fail closed, and only a fresh live
        // dump reads through. Keeping the aliased path would
        // write and delete live files as if they were shadow.
        let (state_dir, shadow_refusal) = match crate::dry_run::ensure_shadow_dir(&shadow_dir) {
            Ok(()) => (Some(shadow_dir), None),
            Err(e) => {
                eprintln!("cannot use repology dry-run shadow dump dir: {e}");
                (
                    None,
                    Some(format!(
                        "repology dump fallback cannot use the dry-run shadow dump dir: {e}"
                    )),
                )
            }
        };
        RepologyDump {
            http,
            state_dir,
            read_dir: Some(live_dir),
            cache: Arc::new(Mutex::new(ScanCache::default())),
            policy: DumpDownloadPolicy::Deferred,
            shadow_refusal,
            serve_validated_map: true,
        }
    }

    /// Read-only dump for a gate/namespace mismatch: a fresh
    /// live dump reads through, downloads and invalidation
    /// write neither namespace (no state dir at all).
    pub fn read_only(http: &'a dyn HttpClient, live_dir: PathBuf) -> Self {
        RepologyDump {
            http,
            state_dir: None,
            read_dir: Some(live_dir),
            cache: Arc::new(Mutex::new(ScanCache::default())),
            policy: DumpDownloadPolicy::Deferred,
            shadow_refusal: None,
            serve_validated_map: true,
        }
    }

    /// Look a project up in the dump. Under the default
    /// deferred policy this never downloads, scans, or
    /// invalidates: it answers from the warmed shared map
    /// (or the remembered recheck failure) and otherwise
    /// fails closed as deferred, even when a fresh file is
    /// cached but the map is cold.
    /// `None` when the dump has no usable entry for the
    /// project; `Err` when the dump cannot be used at all
    /// (deferred, no state dir, download failed under the
    /// inline opt-in, scan failed) or when the project's own
    /// rows carry an unknown shape.
    pub fn lookup(&self, project: &str) -> Result<Option<Candidate>, HttpError> {
        let map = self.candidates()?;
        match map.get(project) {
            Some(Ok(candidate)) => Ok(Some(candidate.clone())),
            Some(Err(error)) => Err(error.clone()),
            None => Ok(None),
        }
    }

    fn candidates(&self) -> Result<Arc<DumpMap>, HttpError> {
        self.candidates_with_policy(self.policy, &mut || {})
    }

    /// The error a deferred lookup reads when no warmed
    /// map answers: the deferral, named as such, for every
    /// shape that has a state or read-through dir (the
    /// read-only mismatch view and a construction-refused
    /// shadow included); the disabled shape with neither
    /// dir keeps the no-state-directory error.
    fn deferred_lookup_error(&self) -> HttpError {
        if self.state_dir.is_none() && self.read_dir.is_none() {
            HttpError::Other("repology dump fallback has no state directory".to_string())
        } else {
            deferred_error()
        }
    }

    /// Record a failed recheck for `generation`: the
    /// validated-map claim is cleared (the failed recheck
    /// is newer evidence about the served identity) and
    /// the failure is remembered so deferred lookups in
    /// this generation read it instead of the stale map.
    fn record_recheck_failure(&self, generation: &str, error: &HttpError) {
        let mut cache = lock_cache(&self.cache);
        cache.validated_for = None;
        cache.recheck_failure = Some((generation.to_string(), error.clone()));
    }

    /// `candidates` under an explicit download policy,
    /// forwarding `on_invalidate` to the corruption cleanup
    /// (see `invalidate_dump_with_hook`): lookups pass the
    /// dump's own policy, `prefetch` passes inline. A
    /// deferred lookup answers only from the warmed map or
    /// the remembered recheck failure and otherwise
    /// defers: it never downloads, scans, or invalidates,
    /// so a poll cycle's Repology cost is bounded by the
    /// map lookup. Scanning and invalidating belong to
    /// prefetch/inline attempts, whose failures clear any
    /// validated map (see `record_recheck_failure`).
    fn candidates_with_policy(
        &self,
        policy: DumpDownloadPolicy,
        on_invalidate: &mut dyn FnMut(),
    ) -> Result<Arc<DumpMap>, HttpError> {
        let generation = dump_generation_date_now();
        if policy == DumpDownloadPolicy::Deferred {
            let cache = lock_cache(&self.cache);
            if let Some((date, map)) = cache.map.as_ref()
                && (*date == generation
                    || (self.serve_validated_map
                        && cache.validated_for.as_deref() == Some(generation.as_str())))
            {
                // The warmed current-generation map, or a
                // previous-generation map a prefetch
                // validated for this generation (delayed
                // publication), answers without probing the
                // server or touching the file.
                return Ok(map.clone());
            }
            if let Some((failed_generation, error)) = cache.recheck_failure.as_ref()
                && *failed_generation == generation
            {
                return Err(error.clone());
            }
            return Err(self.deferred_lookup_error());
        }
        {
            let mut cache = lock_cache(&self.cache);
            if let Some((date, map)) = cache.map.as_ref()
                && *date == generation
            {
                // The current generation is already warmed:
                // no recheck, no network. An inline attempt
                // with only a previous-generation map always
                // revalidates, so the prefetch recheck
                // discovers a publication that has caught up.
                let map = map.clone();
                cache.recheck_failure = None;
                return Ok(map);
            }
        }
        let (path, date) = match self.ensure_dump(&generation, policy) {
            Ok(found) => found,
            Err(EnsureDumpError::Refused(error)) => {
                // A shape that cannot recheck (refused
                // shadow, no state dir) must not keep
                // serving a map validated under an earlier
                // shape; deferred lookups name the deferral.
                lock_cache(&self.cache).validated_for = None;
                return Err(error);
            }
            Err(EnsureDumpError::Failed(error)) => {
                self.record_recheck_failure(&generation, &error);
                return Err(error);
            }
        };
        // A delayed CDN publication returns the previous
        // generation's date: its already-scanned map is the
        // answer, without rescanning the same dump per attempt
        // while publication catches up.
        {
            let mut cache = lock_cache(&self.cache);
            if let Some((cached_date, map)) = cache.map.as_ref()
                && *cached_date == date
            {
                let map = map.clone();
                cache.validated_for = Some(generation.clone());
                cache.failure = None;
                cache.recheck_failure = None;
                return Ok(map);
            }
        }
        // The identity of the file about to be scanned. The scan
        // runs after `ensure_dump` releases the publication lock,
        // so by the time it fails another reader may already have
        // published a replacement — invalidation rechecks this
        // identity under the lock and drops only the generation
        // actually scanned.
        let scanned = dump_identity(&path);
        // A deterministic scan failure remembered for this
        // generation: answer it without rescanning the same file
        // for every fallback package. A replacement has a new
        // identity, so it retries the scan instead.
        if let Some(scanned) = scanned {
            let cache = lock_cache(&self.cache);
            if let Some((failed_date, failed_identity, error)) = cache.failure.as_ref()
                && *failed_date == date
                && *failed_identity == scanned
            {
                let error = error.clone();
                drop(cache);
                self.record_recheck_failure(&generation, &error);
                return Err(error);
            }
        }
        // Every path that actually scans names it here —
        // downloaded, cached, or read through — while the
        // cache and remembered-failure answers above return
        // without claiming a scan. The size comes from the
        // identity captured before the scan, so the finished
        // line names the file scanned even when a replacement
        // is published meanwhile.
        let scan_size = scanned.map(|identity| identity.len);
        eprintln!("{}", scanning_log_line(scan_size));
        let scan_started = std::time::Instant::now();
        let map = match scan_file(&path) {
            Ok(map) => Arc::new(map),
            Err(error) => {
                // The failed recheck clears the validated
                // map before any invalidation wait, so a
                // deferred lookup during the cleanup reads
                // the failure, not the stale map.
                self.record_recheck_failure(&generation, &error);
                if is_corrupt_dump_error(&error) {
                    // A read/zstd failure means the file on disk is
                    // corrupt — a truncated download, disk corruption,
                    // or a rollover splice — so drop it (the meta and its identity record stay):
                    // the next download attempt re-downloads instead of
                    // re-scanning the same broken file for the rest
                    // of the day. A structural failure (no COPY
                    // block, a bad header or row, or a bound error)
                    // cannot be fixed by re-downloading the same
                    // dump, so that file stays and the failure is
                    // remembered below.
                    if let Some(scanned) = scanned {
                        if let Some(dir) = &self.state_dir
                            && path.parent() == Some(dir.as_path())
                        {
                            invalidate_dump_with_hook(
                                dir,
                                self.read_dir.is_some(),
                                scanned,
                                on_invalidate,
                            );
                        } else {
                            // Read-through live dump: never delete
                            // it in dry-run; reject this identity
                            // and download into the shadow next.
                            // Remembered even with no writable
                            // state dir (shadow creation failed,
                            // or the read-only mismatch fallback):
                            // without it every fallback rescans
                            // the same broken dump.
                            lock_cache(&self.cache).rejected_read = Some(scanned);
                        }
                    }
                } else if let Some(scanned) = scanned {
                    // A structural failure is deterministic for
                    // this generation: remember it, so deferred
                    // lookups and the next prefetch answer
                    // without rescanning the file. Without an
                    // identity there is no generation to key on,
                    // so nothing is remembered and the next
                    // prefetch scans again.
                    let mut cache = lock_cache(&self.cache);
                    cache.failure = Some((date.clone(), scanned, error.clone()));
                }
                return Err(error);
            }
        };
        eprintln!(
            "{}",
            scan_log_line(scan_size, map.len(), scan_started.elapsed().as_secs())
        );
        let mut cache = lock_cache(&self.cache);
        if let Some((cached_date, cached_map)) = cache.map.as_ref()
            && *cached_date == date
        {
            let cached_map = cached_map.clone();
            cache.validated_for = Some(generation);
            cache.failure = None;
            cache.recheck_failure = None;
            return Ok(cached_map);
        }
        cache.map = Some((date, map.clone()));
        cache.validated_for = Some(generation);
        // The generation that failed structurally is gone — replaced
        // or superseded — so its remembered failure goes with it.
        cache.failure = None;
        cache.recheck_failure = None;
        Ok(map)
    }

    /// Return the dump file for the generation for a
    /// prefetch/inline attempt, downloading it when the
    /// cached copy is missing, stale, or the wrong size.
    /// The deferred policy never reaches the file: it is
    /// refused here as the deferral, before any lock, so a
    /// cycle lookup neither downloads, scans, nor waits
    /// behind the background download (deferred lookups
    /// answer from the warmed map in
    /// `candidates_with_policy` and do not call this).
    /// A fresh cached dump is returned without taking the
    /// lock; anything else takes an exclusive flock on a
    /// lock file beside the dump and rechecks freshness
    /// under it, so concurrent prefetch/inline attempts
    /// share one download instead of both creating and
    /// truncating the same part file and renaming it. The
    /// lock is released before the scan — scanning is
    /// read-only — and the cache publication rechecks
    /// under its own mutex. A scan failure invalidates
    /// under the lock again (see
    /// `invalidate_dump_with_hook`), so a stale reader can
    /// never delete a replacement published after its scan.
    fn ensure_dump(
        &self,
        generation: &str,
        policy: DumpDownloadPolicy,
    ) -> Result<(PathBuf, String), EnsureDumpError> {
        if policy == DumpDownloadPolicy::Deferred {
            return Err(EnsureDumpError::Refused(self.deferred_lookup_error()));
        }
        let Some(dir) = &self.state_dir else {
            // No usable shadow dir (refused at construction)
            // or the read-only mismatch shape: a fresh live
            // dump still reads through for the prefetch to
            // scan, downloads fail closed naming the refusal
            // when there is one.
            if let Some(read_dir) = &self.read_dir
                && let Some(fresh) = fresh_dump(read_dir, generation)
                && lock_cache(&self.cache).rejected_read != dump_identity(&fresh.0)
            {
                return Ok(fresh);
            }
            return Err(EnsureDumpError::Refused(HttpError::Other(
                self.shadow_refusal
                    .clone()
                    .unwrap_or_else(|| "repology dump fallback has no state directory".to_string()),
            )));
        };
        // A shadow dir swapped for a symlink since construction
        // is not served as shadow and never downloaded into:
        // only the live read-through may still answer.
        let shadow_ok = self.read_dir.is_none() || crate::dry_run::validate_shadow_dir(dir).is_ok();
        // A fresh cached dump needs no lock: return it even
        // when the state dir is read-only and no lock file
        // can be created there. Anything else takes the lock
        // and rechecks under it, so two concurrent
        // prefetch/inline attempts still share one download.
        if shadow_ok && let Some(fresh) = fresh_dump(dir, generation) {
            return Ok(fresh);
        }
        if let Some(read_dir) = &self.read_dir
            && let Some(fresh) = fresh_dump(read_dir, generation)
            && lock_cache(&self.cache).rejected_read != dump_identity(&fresh.0)
        {
            return Ok(fresh);
        }
        if !shadow_ok {
            return Err(EnsureDumpError::Refused(HttpError::Other(format!(
                "repology dry-run shadow dump dir {} is not a directory; refusing to use it",
                dir.display()
            ))));
        }
        let _lock = lock_dump(dir).map_err(EnsureDumpError::Failed)?;
        if let Some(fresh) = fresh_dump(dir, generation) {
            return Ok(fresh);
        }
        if let Some(read_dir) = &self.read_dir
            && let Some(fresh) = fresh_dump(read_dir, generation)
            && lock_cache(&self.cache).rejected_read != dump_identity(&fresh.0)
        {
            return Ok(fresh);
        }
        let meta_path = dir.join(DUMP_META_FILE);
        let file_path = dir.join(DUMP_FILE);
        self.download(&file_path, &meta_path, generation)
            .map_err(EnsureDumpError::Failed)
    }

    /// Download the dump, resuming a partial `.part` file when the
    /// server honours ranges. One download attempt per call; a
    /// failure leaves the partial file for the next call, except a
    /// 416 (the dump rolled over and the offset can never
    /// resume) and an oversized body (not the dump), which
    /// delete it. The served identity is recorded with the
    /// partial file, and a resume under a different identity
    /// restarts from zero: the dump rolls over at 04:00 UTC, and
    /// resuming yesterday's prefix into today's dump splices two
    /// different dumps. The meta records the generation date,
    /// the verified size, and the served identity, so a stale
    /// or truncated file is never mistaken for the current
    /// generation. Publication can lag the 04:00 UTC rollover:
    /// when the served validator identity still matches the
    /// previous generation's recorded identity, the dump on
    /// offer is still that generation — a complete cached
    /// copy is kept without re-downloading its body, and a
    /// body that must copy stamps the previous generation,
    /// so the next prefetch re-checks instead of serving
    /// yesterday's dump as today's for the rest of the day.
    fn download(
        &self,
        file_path: &Path,
        meta_path: &Path,
        generation: &str,
    ) -> Result<(PathBuf, String), HttpError> {
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let part_path = file_path
            .parent()
            .map(|dir| dir.join(DUMP_PART_FILE))
            .unwrap_or_else(|| PathBuf::from(DUMP_PART_FILE));
        let part_meta_path = file_path
            .parent()
            .map(|dir| dir.join(DUMP_PART_META_FILE))
            .unwrap_or_else(|| PathBuf::from(DUMP_PART_META_FILE));
        let mut offset = std::fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
        let recorded_identity = read_part_meta(&part_meta_path);
        let previous = read_meta(meta_path);
        // Delayed publication probe (see `probe_identity_first`):
        // a plain GET first when the complete previous cache may
        // still be the served dump and no resumable partial of a
        // changed dump exists. A changed identity downloads the
        // full body this response already carries, from zero.
        let probe_identity = probe_identity_first(
            previous.as_ref(),
            generation,
            std::fs::metadata(file_path).map(|m| m.len()).ok(),
            offset,
            &recorded_identity,
        );
        let range = if offset > 0 && !probe_identity {
            Some(offset)
        } else {
            None
        };
        let (mut reader, mut status, mut total, mut identity) =
            match self.http.get_stream(&url, range) {
                Ok(value) => value,
                Err(error) => {
                    if offset > 0 && is_range_not_satisfiable(&error) {
                        let _ = std::fs::remove_file(&part_path);
                        let _ = remove_part_meta(&part_meta_path);
                        // The partial belonged to a dump the server
                        // no longer offers at that offset. With a
                        // complete previous-generation cache on
                        // disk, re-probe unranged: the served
                        // identity may be that cache's again
                        // (publication flapped back), and the skip
                        // check below serves it instead of failing
                        // the lookup.
                        if probe_identity_first(
                            previous.as_ref(),
                            generation,
                            std::fs::metadata(file_path).map(|m| m.len()).ok(),
                            0,
                            &None,
                        ) {
                            offset = 0;
                            self.http.get_stream(&url, None)?
                        } else {
                            return Err(error);
                        }
                    } else {
                        return Err(error);
                    }
                }
            };
        if probe_identity {
            // No Range was sent, so this response cannot join a
            // resume prefix whatever its status: any copy starts
            // at zero (the unchanged-identity check below may
            // still keep the cache and copy nothing).
            offset = 0;
        }
        if offset > 0 && (identity_changed(&recorded_identity, &identity) || status == 200) {
            // The server ignored the range, or the dump rolled over
            // at 04:00 UTC and the partial file belongs to a
            // different dump: either way a full body appended after
            // a partial prefix would corrupt the file, so restart
            // from zero instead.
            let _ = std::fs::remove_file(&part_path);
            let _ = remove_part_meta(&part_meta_path);
            offset = 0;
            (reader, status, total, identity) = self.http.get_stream(&url, None)?;
        }
        if status != 200 && status != 206 {
            return Err(HttpError::Other(format!(
                "repology dump download failed: http status {status} for {url}"
            )));
        }
        // Delayed publication: the clock generation rolled but
        // the server still offers the previous generation's
        // dump under its recorded validator identity. A URI
        // identity matching proves nothing — new content can
        // be served from the same URI — so it never holds the
        // previous generation. A complete cached copy of that
        // dump needs no body copy — keep it under its own
        // generation stamp and let the next prefetch re-check.
        // The unread body is dropped with the reader.
        let unchanged_identity = match (&previous, &identity) {
            (Some(previous), Some(identity)) => {
                identity.proves_unchanged()
                    && previous.identity.as_ref() == Some(identity)
                    && previous.date != generation
            }
            _ => false,
        };
        if unchanged_identity
            && let Some(previous) = &previous
            && total.is_none_or(|total| total == previous.size)
            && std::fs::metadata(file_path).map(|m| m.len()).ok() == Some(previous.size)
        {
            return Ok((file_path.to_path_buf(), previous.date.clone()));
        }
        // Record the served identity with the partial file, so a
        // later resume can tell whether the dump rolled over.
        write_part_meta(&part_meta_path, identity.as_ref())?;
        eprintln!("{}", download_log_line(&url, offset, total));
        let download_started = std::time::Instant::now();
        let copied = {
            let mut file = if offset == 0 {
                std::fs::File::create(&part_path)
            } else {
                std::fs::OpenOptions::new().append(true).open(&part_path)
            }
            .map_err(|e| HttpError::Other(format!("repology dump part open failed: {e}")))?;
            let mut writer = std::io::BufWriter::with_capacity(128 * 1024, &mut file);
            let mut reader = std::io::BufReader::with_capacity(128 * 1024, reader);
            // Bounded by the served total when known, and by
            // the download cap either way: a body past either
            // is not the dump and must not fill the disk.
            let limit = download_limit(total, offset);
            let copied = match copy_bounded(&mut reader, &mut writer, limit) {
                Ok(copied) => copied,
                Err(CopyBoundedError::Exceeded { limit }) => {
                    // An oversized body never resumes: drop the
                    // partial file and its identity.
                    drop(writer);
                    drop(file);
                    let _ = std::fs::remove_file(&part_path);
                    let _ = remove_part_meta(&part_meta_path);
                    return Err(HttpError::from(CopyBoundedError::Exceeded { limit }));
                }
                Err(CopyBoundedError::Read(error) | CopyBoundedError::Write(error)) => {
                    // A transient read or write failure is not
                    // an oversized body: flush what arrived and
                    // keep the partial file and its identity,
                    // so the next attempt resumes instead of
                    // restarting the download from zero.
                    let _ = writer.flush();
                    return Err(error);
                }
            };
            writer
                .flush()
                .map_err(|e| HttpError::Other(format!("repology dump part flush failed: {e}")))?;
            copied
        };
        let final_size = offset + copied;
        if let Some(total) = total
            && final_size != total
        {
            // The copy was bounded by the stated total, so a
            // mismatch is a body that ended short of it: a
            // partial download, kept with its identity so the
            // next attempt resumes from it. A rollover is
            // caught by the identity comparison, and a shrunk
            // dump by the 416 path.
            return Err(HttpError::Other(format!(
                "repology dump download size mismatch: got {final_size} bytes, expected {total}"
            )));
        }
        std::fs::rename(&part_path, file_path)
            .map_err(|e| HttpError::Other(format!("repology dump rename failed: {e}")))?;
        eprintln!(
            "{}",
            downloaded_log_line(offset, copied, download_started.elapsed().as_secs())
        );
        let _ = remove_part_meta(&part_meta_path);
        // The stamp follows the dump, not only the clock: a
        // body still carrying the previous generation's
        // identity stamps that generation (delayed publication),
        // anything else stamps the clock generation.
        let stamped = if unchanged_identity {
            previous
                .as_ref()
                .map(|previous| previous.date.clone())
                .unwrap_or_else(|| generation.to_string())
        } else {
            generation.to_string()
        };
        let meta = DumpMeta {
            date: stamped.clone(),
            size: final_size,
            identity: identity.clone(),
        };
        let body = serde_json::to_string(&meta)
            .map_err(|e| HttpError::Other(format!("repology dump meta encode failed: {e}")))?;
        crate::atomic::atomic_write_private(meta_path, &body)
            .map_err(|e| HttpError::Other(format!("repology dump meta write failed: {e}")))?;
        Ok((file_path.to_path_buf(), stamped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    const HEADER: &str = "COPY repology.packages (repo, family, subrepo, name, effname, version, origversion, versionclass, maintainers, category, comment, homepage, licenses, downloads, flags, shadow, verfixed, flavors, extrafields) FROM stdin;";
    const ROW_TMUX_DEBIAN: &str =
        "debian\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}";
    const ROW_TMUX_FEDORA: &str =
        "fedora\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}	{}";
    const ROW_TMUX_ARCH: &str =
        "arch\ttmux\t\\N\ttmux\ttmux\t3.8\t3.8\t2\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}";
    const ROW_OTHER: &str =
        "debian\tother\t\\N\tother\tother\t1.0\t1.0\t2\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}";
    const ROW_SHADOWED: &str = "debian\tshadowed\t\\N\tshadowed\tshadowed\t9.9\t9.9\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tt\tf\t{}\t{}";
    const ROW_BAD_VERSION: &str =
        "debian\tbadver\t\\N\tbadver\tbadver\t\t\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}";

    fn fixture_sql() -> String {
        [
            "-- fixture",
            HEADER,
            ROW_TMUX_DEBIAN,
            ROW_TMUX_FEDORA,
            ROW_TMUX_ARCH,
            ROW_OTHER,
            ROW_SHADOWED,
            ROW_BAD_VERSION,
            "\\.",
        ]
        .join("\n")
    }

    fn compress(text: &str) -> Vec<u8> {
        zstd::stream::encode_all(text.as_bytes(), 3).unwrap()
    }

    #[test]
    fn dump_progress_log_lines_name_size_and_resume() {
        // The dump is ~2.6 GB: a silent download reads as a
        // hung cycle. The operator lines name the size, the
        // resume offset, and the scan, so a first cycle's
        // minutes are attributable from the log alone.
        assert_eq!(
            download_log_line("https://dumps.example/dump.sql.zst", 0, Some(2600)),
            "repology dump fallback: downloading 2600 bytes from https://dumps.example/dump.sql.zst"
        );
        assert_eq!(
            download_log_line("https://dumps.example/dump.sql.zst", 100, Some(2600)),
            "repology dump fallback: downloading 2500 of 2600 bytes from https://dumps.example/dump.sql.zst (resuming at 100)"
        );
        assert_eq!(
            download_log_line("https://dumps.example/dump.sql.zst", 0, None),
            "repology dump fallback: downloading the daily dump from https://dumps.example/dump.sql.zst"
        );
        // A ranged answer without Content-Range carries no
        // total: the resume offset is still named.
        assert_eq!(
            download_log_line("https://dumps.example/dump.sql.zst", 100, None),
            "repology dump fallback: downloading the daily dump from https://dumps.example/dump.sql.zst (resuming at 100)"
        );
        // No scanning claim here: the scan may be answered
        // from cache or never start (a meta-write failure);
        // `candidates` names the scan when it actually starts.
        assert_eq!(
            downloaded_log_line(0, 2600, 12),
            "repology dump fallback: downloaded 2600 bytes in 12s"
        );
        // A resume logs the copied segment against its own
        // elapsed, with the final total named separately:
        // the resumed prefix did not arrive in those seconds.
        assert_eq!(
            downloaded_log_line(2500, 100, 5),
            "repology dump fallback: downloaded 100 bytes in 5s (resumed at 2500, 2600 bytes total)"
        );
        // Scan start is named on every path that scans,
        // cached file included; an unknown size is omitted,
        // never printed as 0.
        assert_eq!(
            scanning_log_line(Some(2600)),
            "repology dump fallback: scanning 2600 bytes"
        );
        assert_eq!(
            scanning_log_line(None),
            "repology dump fallback: scanning the daily dump"
        );
        assert_eq!(
            scan_log_line(Some(2600), 12345, 34),
            "repology dump fallback: scanned 2600 bytes, 12345 projects in 34s"
        );
        assert_eq!(
            scan_log_line(None, 12345, 34),
            "repology dump fallback: scanned the daily dump, 12345 projects in 34s"
        );
        assert_eq!(
            DUMP_LOCK_WAIT_LOG_LINE,
            "repology dump fallback: waiting for the dump lock held by the background prefetch or an inline download"
        );
    }

    #[test]
    fn live_dump_schema_scans() {
        // The dump puts the table in the `repology` schema:
        // `COPY repology.packages (...)`. A parser keyed on
        // `public.packages` scans the whole dump, finds no
        // block, and every fallback lookup fails.
        let sql = "COPY repology.packages (id, repo, effname, version, versionclass, shadow) FROM stdin;\n1\tdebian\ttmux\t3.8a\t1\tf\n2\tfedora\ttmux\t3.8a\t1\tf\n\\.\n";
        let map = scan_dump(std::io::Cursor::new(sql)).unwrap();
        let candidate = map.get("tmux").unwrap().as_ref().unwrap();
        assert_eq!(candidate.version, "3.8a");
        assert!(candidate.multi_source);
    }

    #[test]
    fn public_dump_schema_still_scans() {
        // The compatibility branch: an older dump generation
        // puts the table in `public`. Retain a scan case so
        // accepting the live `repology` schema cannot
        // silently regress it.
        let sql = "COPY public.packages (id, repo, effname, version, versionclass, shadow) FROM stdin;\n1\tdebian\ttmux\t3.8a\t1\tf\n2\tfedora\ttmux\t3.8a\t1\tf\n\\.\n";
        let map = scan_dump(std::io::Cursor::new(sql)).unwrap();
        let candidate = map.get("tmux").unwrap().as_ref().unwrap();
        assert_eq!(candidate.version, "3.8a");
        assert!(candidate.multi_source);
    }

    #[test]
    fn unescape_copy_fields() {
        // Match the variant, not just the contents: `Cow`
        // equality compares contents, so `assert_eq!` against
        // `Cow::Borrowed` would pass for an owned copy too and
        // never pin the borrow.
        assert_eq!(unescape_copy_field("\\N"), None);
        assert!(matches!(
            unescape_copy_field("a\\tb"),
            Some(std::borrow::Cow::Owned(value)) if value == "a\tb"
        ));
        assert!(matches!(
            unescape_copy_field("a\\\\b"),
            Some(std::borrow::Cow::Owned(value)) if value == "a\\b"
        ));
        assert!(matches!(
            unescape_copy_field("a\\nb"),
            Some(std::borrow::Cow::Owned(value)) if value == "a\nb"
        ));
        assert!(matches!(
            unescape_copy_field("plain"),
            Some(std::borrow::Cow::Borrowed("plain"))
        ));
    }

    #[test]
    fn newest_aggregation_needs_two_distinct_repos() {
        let mut agg = ProjectAgg::default();
        let add = |agg: &mut ProjectAgg, repo: &str, version: &str| {
            agg.add(repo.to_string(), version.to_string(), VERSIONCLASS_NEWEST);
        };
        add(&mut agg, "fedora", "2.0");
        // The same repo again is one source, however often it
        // reports the best version.
        add(&mut agg, "fedora", "2.0");
        assert!(!agg.newest.multi_source);
        add(&mut agg, "debian", "2.0");
        assert!(agg.newest.multi_source);
        // A greater version resets the proof to its one repo;
        // a lesser version changes nothing.
        add(&mut agg, "arch", "2.1");
        assert!(!agg.newest.multi_source);
        add(&mut agg, "debian", "2.0");
        assert!(!agg.newest.multi_source);
        add(&mut agg, "fedora", "2.1");
        let candidate = agg.candidate().unwrap().unwrap();
        assert_eq!(candidate.version, "2.1");
        assert!(candidate.multi_source);
    }

    #[test]
    fn retained_spelling_is_row_order_independent_like_the_api() {
        // Two newest repos spelling one release `2.0` and
        // `2.0.0`: the dump keeps the higher spelling in both
        // row orders, exactly as the API's `max_version` does,
        // and the distinct-repo proof survives the spelling
        // upgrade. A compare-equal spelling pair (`1-0`/`1_0`)
        // breaks the tie the same way on both paths.
        for (first, second, expected) in [
            ("2.0", "2.0.0", "2.0.0"),
            ("2.0.0", "2.0", "2.0.0"),
            ("1-0", "1_0", "1_0"),
            ("1_0", "1-0", "1_0"),
        ] {
            let mut agg = ProjectAgg::default();
            agg.add("debian".to_string(), first.to_string(), VERSIONCLASS_NEWEST);
            agg.add(
                "fedora".to_string(),
                second.to_string(),
                VERSIONCLASS_NEWEST,
            );
            let dump = agg.candidate().unwrap().unwrap();
            let body = format!(
                r#"[{{"repo":"debian","version":"{first}","status":"newest"}},{{"repo":"fedora","version":"{second}","status":"newest"}}]"#
            );
            let api = crate::collectors::repology::parse_repology_response(&body)
                .unwrap()
                .unwrap();
            assert_eq!(dump.version, expected, "{first} then {second}");
            assert_eq!(dump.version, api.version, "{first} then {second}");
            assert!(dump.multi_source, "{first} then {second}");
            assert!(api.multi_source, "{first} then {second}");
        }
        // The proof is retained when the higher spelling
        // arrives after two repos already proved the release,
        // and when it arrives first.
        for rows in [
            [("debian", "2.0"), ("fedora", "2.0"), ("arch", "2.0.0")],
            [("arch", "2.0.0"), ("debian", "2.0"), ("fedora", "2.0")],
        ] {
            let mut agg = ProjectAgg::default();
            for (repo, version) in rows {
                agg.add(repo.to_string(), version.to_string(), VERSIONCLASS_NEWEST);
            }
            let candidate = agg.candidate().unwrap().unwrap();
            assert_eq!(candidate.version, "2.0.0", "{rows:?}");
            assert!(candidate.multi_source, "{rows:?}");
        }
        // The release tiers retain the same spelling in both
        // orders, and a known class outside newest/release
        // (devel) contributes no candidate.
        for (first, second) in [("2.0", "2.0.0"), ("2.0.0", "2.0")] {
            let mut agg = ProjectAgg::default();
            agg.add(
                "debian".to_string(),
                first.to_string(),
                VERSIONCLASS_OUTDATED,
            );
            agg.add(
                "fedora".to_string(),
                second.to_string(),
                VERSIONCLASS_OUTDATED,
            );
            let candidate = agg.candidate().unwrap().unwrap();
            assert_eq!(candidate.version, "2.0.0", "{first} then {second}");
            assert!(!candidate.multi_source);
        }
        let mut agg = ProjectAgg::default();
        agg.add("debian".to_string(), "9.9".to_string(), 5);
        assert!(agg.candidate().is_none());
    }

    #[test]
    fn prerelease_newest_does_not_outrank_stable_in_dump() {
        // The dump twin of the API rule: a prerelease-shaped
        // `newest` in two repos does not outrank the stable
        // release, and repo identity folds case.
        let mut agg = ProjectAgg::default();
        agg.add(
            "fedora".to_string(),
            "2.0-rc1".to_string(),
            VERSIONCLASS_NEWEST,
        );
        agg.add(
            "debian".to_string(),
            "2.0-rc1".to_string(),
            VERSIONCLASS_NEWEST,
        );
        agg.add("arch".to_string(), "2.0".to_string(), VERSIONCLASS_NEWEST);
        agg.add("gentoo".to_string(), "2.0".to_string(), VERSIONCLASS_NEWEST);
        let candidate = agg.candidate().unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(candidate.multi_source);
        let mut agg = ProjectAgg::default();
        agg.add("Debian".to_string(), "2.0".to_string(), VERSIONCLASS_NEWEST);
        agg.add("debian".to_string(), "2.0".to_string(), VERSIONCLASS_NEWEST);
        assert!(!agg.candidate().unwrap().unwrap().multi_source);
        // An unknown versionclass reads Lost for its project,
        // like an unknown API status for the queried project.
        let row = ROW_TMUX_DEBIAN.replace("\t1\t{}\t", "\t99\t{}\t");
        let sql = [HEADER, &row, "\\."].join("\n");
        let map = scan_dump(std::io::Cursor::new(sql)).unwrap();
        assert!(map.get("tmux").unwrap().is_err());
    }

    #[test]
    fn unknown_versionclass_poisons_only_its_project() {
        // Present-but-unknown shape — unknown or unparsable
        // versionclass, non-boolean shadow, on a shadow row
        // too — poisons only its own project: the scan stands,
        // other projects answer, and the poisoned project
        // reads Lost even beside a good row of its own. A
        // missing versionclass/shadow is a missing field: the
        // row drops out and the project is simply absent.
        let row = |class: &str, shadow: &str| {
            format!(
                "debian\tbadclass\t\\N\tbadclass\tbadclass\t9.9\t9.9\t{class}\t{{}}\t\\N\t\\N\t\\N\t{{}}\t{{}}\t0\t{shadow}\tf\t{{}}\t{{}}"
            )
        };
        let good_badclass = row("2", "f");
        for (class, shadow) in [
            ("99", "f"),
            ("0", "f"),
            ("foo", "f"),
            ("99", "t"),
            ("foo", "t"),
            ("1", "x"),
        ] {
            let sql = [
                HEADER,
                ROW_TMUX_DEBIAN,
                ROW_TMUX_FEDORA,
                &good_badclass,
                &row(class, shadow),
                "\\.",
            ]
            .join("\n");
            let map = scan_dump(std::io::Cursor::new(sql)).unwrap();
            assert_eq!(
                map.get("tmux").unwrap().as_ref().unwrap().version,
                "3.8a",
                "{class}/{shadow}"
            );
            assert!(
                map.get("badclass").unwrap().is_err(),
                "{class}/{shadow} must poison badclass"
            );
        }
        for (class, shadow) in [("\\N", "f"), ("", "f"), ("1", "\\N"), ("1", "")] {
            let sql = [HEADER, ROW_TMUX_DEBIAN, &row(class, shadow), "\\."].join("\n");
            let map = scan_dump(std::io::Cursor::new(sql)).unwrap();
            assert!(map.contains_key("tmux"), "{class}/{shadow}");
            assert!(!map.contains_key("badclass"), "{class}/{shadow}");
        }
    }

    #[test]
    fn v_prefixed_newest_versions_confirm_across_repos() {
        // The dump path normalizes like the API parse: `v2.0`
        // in one repo and `2.0` in another are two repos at
        // the same best version, not one repo at a greater
        // raw spelling.
        for prefixed in ["v2.0", "V2.0"] {
            let mut agg = ProjectAgg::default();
            agg.add(
                "fedora".to_string(),
                prefixed.to_string(),
                VERSIONCLASS_NEWEST,
            );
            agg.add("debian".to_string(), "2.0".to_string(), VERSIONCLASS_NEWEST);
            let candidate = agg.candidate().unwrap().unwrap();
            assert_eq!(candidate.version, "2.0", "{prefixed}");
            assert!(candidate.multi_source, "{prefixed}");
        }
    }

    #[test]
    fn scan_aggregates_like_the_api_parse() {
        let map = scan_dump(std::io::Cursor::new(fixture_sql())).unwrap();
        // Newest 3.8a from two repos: multi-source.
        let tmux = map.get("tmux").unwrap().as_ref().unwrap();
        assert_eq!(tmux.version, "3.8a");
        assert!(tmux.multi_source);
        // Release-class only: best release version, never multi-source.
        let other = map.get("other").unwrap().as_ref().unwrap();
        assert_eq!(other.version, "1.0");
        assert!(!other.multi_source);
        // All-shadow project: no candidate. Empty version: no candidate.
        assert!(!map.contains_key("shadowed"));
        assert!(!map.contains_key("badver"));
    }

    #[test]
    fn scan_trims_repo_and_effname() {
        // The dump path normalizes like the API path: padded
        // repo/effname fields aggregate with their unpadded
        // forms, so one repo cannot self-confirm by padding.
        let padded = ROW_TMUX_DEBIAN
            .replace("debian\t", " debian \t")
            .replace("\ttmux\t3.8a", "\t tmux \t3.8a");
        // Padded debian plus unpadded fedora at the same
        // version: two repos for one project, multi-source —
        // only when the padded effname aggregates with `tmux`.
        let sql = [HEADER, &padded, ROW_TMUX_FEDORA, "\\."].join("\n");
        let map = scan_dump(std::io::Cursor::new(sql)).unwrap();
        let tmux = map.get("tmux").unwrap().as_ref().unwrap();
        assert_eq!(tmux.version, "3.8a");
        assert!(tmux.multi_source);
        // The same repo padded and unpadded is one source.
        let sql = [HEADER, &padded, ROW_TMUX_DEBIAN, "\\."].join("\n");
        let map = scan_dump(std::io::Cursor::new(sql)).unwrap();
        assert!(!map.get("tmux").unwrap().as_ref().unwrap().multi_source);
    }

    #[test]
    fn scan_rejects_an_oversized_line() {
        // A line with no newline must not grow without bound:
        // the scan fails closed past the line cap instead of
        // holding the whole stream in memory.
        let sql = format!("{HEADER}\n{}\n\\.\n", "x".repeat(2 * 1024 * 1024));
        let err = scan_dump(std::io::Cursor::new(sql)).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    #[test]
    fn scan_oversized_line_split_utf8_is_a_bound_error() {
        // A multi-byte character spanning the line bound must
        // not turn the bound error into a decode failure: the
        // raw bytes are bounded before decoding, so the error
        // stays structural (generation retained) instead of
        // reading as a corrupt dump (re-download). The prefix
        // fills the bound exactly, so the first byte of the
        // two-byte character is the excess byte the bounded
        // read delivers.
        let sql = format!("{}\u{e9}\n", "x".repeat(MAX_DUMP_LINE_BYTES));
        let err = scan_dump(std::io::Cursor::new(sql)).unwrap_err();
        assert!(
            err.to_string().contains("exceeds"),
            "bound error expected, got: {err}"
        );
        assert!(!is_corrupt_dump_error(&err), "{err}");
        // Invalid UTF-8 within the bound is still a corrupt
        // dump: decoding still fails closed, it just happens
        // after the bound check.
        let err = scan_dump(std::io::Cursor::new(vec![0xff, b'\n'])).unwrap_err();
        assert!(is_corrupt_dump_error(&err), "{err}");
    }

    #[test]
    fn dump_generation_date_rolls_at_0400_utc() {
        // The dump rolls over at 04:00 UTC, so the generation
        // date is the UTC date four hours ago: before 04:00 the
        // served dump is yesterday's generation.
        let at = |rfc3339: &str| {
            std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(
                    crate::version::parse_rfc3339_to_epoch(rfc3339).unwrap() as u64,
                )
        };
        assert_eq!(
            dump_generation_date(at("2026-12-20T03:59:59Z")),
            "2026-12-19"
        );
        assert_eq!(
            dump_generation_date(at("2026-12-20T04:00:00Z")),
            "2026-12-20"
        );
        assert_eq!(
            dump_generation_date(at("2027-01-01T00:30:00Z")),
            "2026-12-31"
        );
    }

    #[test]
    fn bounded_copy_refuses_past_the_limit() {
        let mut out: Vec<u8> = Vec::new();
        let err = copy_bounded(&mut std::io::Cursor::new(vec![b'x'; 10]), &mut out, 4).unwrap_err();
        assert!(
            matches!(err, CopyBoundedError::Exceeded { limit: 4 }),
            "{err:?}"
        );
        assert!(out.len() <= 5);
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            copy_bounded(&mut std::io::Cursor::new(vec![b'x'; 4]), &mut out, 4).unwrap(),
            4
        );
    }

    #[test]
    fn bounded_copy_at_u64_max_does_not_overflow() {
        // A server-stated total of u64::MAX must not overflow
        // the excess probe: the copy is bounded by the download
        // cap in the caller, and the probe saturates here.
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            copy_bounded(&mut std::io::Cursor::new(vec![b'x'; 4]), &mut out, u64::MAX).unwrap(),
            4
        );
        assert_eq!(download_limit(Some(u64::MAX), 0), MAX_DUMP_DOWNLOAD_BYTES);
        assert_eq!(download_limit(Some(10), 4), 6);
        assert_eq!(download_limit(None, 4), MAX_DUMP_DOWNLOAD_BYTES - 4);
    }

    #[test]
    fn bounded_copy_distinguishes_read_and_write_errors() {
        // io::copy conflates the two sides: a destination write
        // failure (full disk) must not be labelled a source read
        // failure, and a source read failure keeps the read label
        // the corrupt-dump classification keys on.
        struct FailingReader;
        impl std::io::Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("source boom"))
            }
        }
        struct FailingWriter;
        impl std::io::Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("destination boom"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut out: Vec<u8> = Vec::new();
        let err = copy_bounded(&mut FailingReader, &mut out, 1024).unwrap_err();
        let err = HttpError::from(err);
        assert!(err.to_string().contains("read failed"), "{err}");
        assert!(err.to_string().contains("source boom"), "{err}");
        assert!(is_corrupt_dump_error(&err), "{err}");
        let err = copy_bounded(
            &mut std::io::Cursor::new(vec![b'x'; 4]),
            &mut FailingWriter,
            1024,
        )
        .unwrap_err();
        let err = HttpError::from(err);
        assert!(err.to_string().contains("write failed"), "{err}");
        assert!(err.to_string().contains("destination boom"), "{err}");
        assert!(!err.to_string().contains("read failed"), "{err}");
        assert!(!is_corrupt_dump_error(&err), "{err}");
    }

    #[test]
    fn delayed_cdn_publication_keeps_previous_generation() {
        // The clock generation rolled at 04:00 UTC but the CDN
        // still serves yesterday's dump under yesterday's
        // identity: the cached copy stays yesterday's generation
        // (its body is not re-downloaded) instead of being
        // stamped as today's and served stale all day. Once the
        // identity changes, the new dump downloads and stamps
        // the current generation.
        let dir = crate::test_support::test_tempdir().unwrap();
        let body = compress(&fixture_sql());
        std::fs::write(dir.path().join(DUMP_FILE), &body).unwrap();
        let meta = serde_json::json!({
            "date": "2026-12-19",
            "size": body.len(),
            "identity": "dump-a",
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        // Different bytes under the same identity: a body copy
        // would replace the cached file, so unchanged content
        // proves the skip.
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, vec![b'x'; body.len()])
            .with_stream_identity(&url, "dump-a");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let (path, date) = dump
            .ensure_dump("2026-12-20", DumpDownloadPolicy::Inline)
            .unwrap();
        assert_eq!(date, "2026-12-19");
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert!(!dir.path().join(DUMP_PART_FILE).exists());
        // Publication catches up: a new identity downloads and
        // stamps the current generation, identity recorded.
        let new_body = compress(&fixture_sql());
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, new_body.clone())
            .with_stream_identity(&url, "dump-b");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let (_path, date) = dump
            .ensure_dump("2026-12-20", DumpDownloadPolicy::Inline)
            .unwrap();
        assert_eq!(date, "2026-12-20");
        let meta = read_meta(&dir.path().join(DUMP_META_FILE)).unwrap();
        assert_eq!(meta.date, "2026-12-20");
        assert_eq!(meta.identity, Some(StreamIdentity::validator("dump-b")));
        assert_eq!(meta.size, new_body.len() as u64);
    }

    #[test]
    fn uri_identity_never_holds_previous_generation() {
        // No validator, only a stable redirect URI: the same
        // URI can serve new content, so it is no signal that
        // the previous generation's dump is still on offer.
        // The body copies and stamps the clock generation
        // instead of holding yesterday's stamp until the URI
        // happens to change.
        let dir = crate::test_support::test_tempdir().unwrap();
        let body = compress(&fixture_sql());
        std::fs::write(dir.path().join(DUMP_FILE), vec![b'x'; body.len()]).unwrap();
        let uri = "https://dumps.repology.org/repology-database-dump-2026-12-19.sql.zst";
        let meta = serde_json::json!({
            "date": "2026-12-19",
            "size": body.len(),
            "identity": {"kind": "uri", "value": uri},
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, body.clone())
            .with_stream_uri_identity(&url, uri);
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let (path, date) = dump
            .ensure_dump("2026-12-20", DumpDownloadPolicy::Inline)
            .unwrap();
        assert_eq!(date, "2026-12-20");
        assert_eq!(std::fs::read(&path).unwrap(), body);
        let meta = read_meta(&dir.path().join(DUMP_META_FILE)).unwrap();
        assert_eq!(meta.identity, Some(StreamIdentity::uri(uri)));
        // A legacy plain-string identity holding that same
        // URI reads as a validator, so it differs in kind
        // from the served URI identity and promotes the same
        // way instead of holding the previous generation.
        std::fs::write(dir.path().join(DUMP_FILE), vec![b'x'; body.len()]).unwrap();
        let meta = serde_json::json!({
            "date": "2026-12-19",
            "size": body.len(),
            "identity": uri,
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, body.clone())
            .with_stream_uri_identity(&url, uri);
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let (path, date) = dump
            .ensure_dump("2026-12-20", DumpDownloadPolicy::Inline)
            .unwrap();
        assert_eq!(date, "2026-12-20");
        assert_eq!(std::fs::read(&path).unwrap(), body);
    }

    #[test]
    fn download_of_unchanged_identity_stamps_previous_generation() {
        // The cached file is incomplete, so the body must copy —
        // but it is still yesterday's dump under yesterday's
        // identity, so the stamp stays yesterday's generation
        // and the next prefetch re-checks instead of trusting the
        // clock.
        let dir = crate::test_support::test_tempdir().unwrap();
        std::fs::write(dir.path().join(DUMP_FILE), b"short").unwrap();
        let meta = serde_json::json!({
            "date": "2026-12-19",
            "size": 9999,
            "identity": "dump-a",
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let body = compress(&fixture_sql());
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, body.clone())
            .with_stream_identity(&url, "dump-a");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let (_path, date) = dump
            .ensure_dump("2026-12-20", DumpDownloadPolicy::Inline)
            .unwrap();
        assert_eq!(date, "2026-12-19");
        let meta = read_meta(&dir.path().join(DUMP_META_FILE)).unwrap();
        assert_eq!(meta.date, "2026-12-19");
        assert_eq!(meta.size, body.len() as u64);
        assert_eq!(meta.identity, Some(StreamIdentity::validator("dump-a")));
    }

    #[test]
    fn meta_without_identity_still_reads() {
        // A meta written before the identity was recorded has no
        // identity signal: it reads with identity None and the
        // clock generation stands for it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let meta = serde_json::json!({ "date": "2026-12-19", "size": 42 });
        let path = dir.path().join(DUMP_META_FILE);
        std::fs::write(&path, serde_json::to_string(&meta).unwrap()).unwrap();
        let meta = read_meta(&path).unwrap();
        assert_eq!(meta.date, "2026-12-19");
        assert_eq!(meta.identity, None);
        // A plain-string identity is the shape written before
        // the kind was recorded; it reads as a validator.
        let meta = serde_json::json!({
            "date": "2026-12-19",
            "size": 42,
            "identity": "dump-a",
        });
        std::fs::write(&path, serde_json::to_string(&meta).unwrap()).unwrap();
        let meta = read_meta(&path).unwrap();
        assert_eq!(meta.identity, Some(StreamIdentity::validator("dump-a")));
    }

    #[cfg(unix)]
    #[test]
    fn delayed_publication_prefetch_reuses_scanned_map() {
        // While publication lags, each prefetch re-checks the
        // served identity but answers from the already-scanned
        // map: the dump file is made unreadable after the first
        // lookup, so a rescan would fail the second.
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_support::test_tempdir().unwrap();
        let body = compress(&fixture_sql());
        std::fs::write(dir.path().join(DUMP_FILE), &body).unwrap();
        let previous = dump_generation_date(
            std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 60 * 60),
        );
        let meta = serde_json::json!({
            "date": previous,
            "size": body.len(),
            "identity": "dump-a",
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, compress(&fixture_sql()))
            .with_stream_identity(&url, "dump-a");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        std::fs::set_permissions(
            dir.path().join(DUMP_FILE),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        dump.prefetch().unwrap();
        let second = dump.lookup("other");
        std::fs::set_permissions(
            dir.path().join(DUMP_FILE),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(second.unwrap().unwrap().version, "1.0");
        // One identity re-check per prefetch, no body download;
        // the lookups between them touch no network.
        assert_eq!(http.gets().len(), 2);
    }

    #[test]
    fn corrupt_cache_during_publication_lag_keeps_previous_stamp() {
        // The cached previous-generation file is corrupt, so
        // invalidation drops it and the re-download copies the
        // still-served previous dump: the preserved meta
        // identity keeps the stamp at the previous generation
        // instead of promoting yesterday's dump to today.
        let dir = crate::test_support::test_tempdir().unwrap();
        let body = compress(&fixture_sql());
        let garbage = vec![0x7fu8; body.len()];
        std::fs::write(dir.path().join(DUMP_FILE), &garbage).unwrap();
        let previous = dump_generation_date(
            std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 60 * 60),
        );
        let meta = serde_json::json!({
            "date": previous,
            "size": garbage.len(),
            "identity": "dump-a",
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, body)
            .with_stream_identity(&url, "dump-a");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        assert!(dump.prefetch().is_err());
        assert!(!dir.path().join(DUMP_FILE).exists());
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        let meta = read_meta(&dir.path().join(DUMP_META_FILE)).unwrap();
        assert_eq!(meta.date, previous);
        assert_eq!(meta.identity, Some(StreamIdentity::validator("dump-a")));
    }

    #[test]
    fn no_identity_signal_stamps_clock_generation() {
        // A legacy meta without identity and a server stating
        // none: no signal to recognise delayed publication, so
        // the clock generation stands, as documented.
        let dir = crate::test_support::test_tempdir().unwrap();
        std::fs::write(dir.path().join(DUMP_FILE), b"short").unwrap();
        let meta = serde_json::json!({ "date": "2026-12-19", "size": 9999 });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let (_path, date) = dump
            .ensure_dump("2026-12-20", DumpDownloadPolicy::Inline)
            .unwrap();
        assert_eq!(date, "2026-12-20");
        let meta = read_meta(&dir.path().join(DUMP_META_FILE)).unwrap();
        assert_eq!(meta.date, "2026-12-20");
        assert_eq!(meta.identity, None);
    }

    #[test]
    fn resume_under_unchanged_identity_stamps_previous_generation() {
        // A partial download of the still-served previous dump
        // resumes and completes during publication lag: the
        // stamp stays at the previous generation.
        let dir = crate::test_support::test_tempdir().unwrap();
        let body = compress(&fixture_sql());
        std::fs::write(dir.path().join(DUMP_PART_FILE), &body[..10]).unwrap();
        let part_meta = serde_json::json!({ "identity": "dump-a" });
        std::fs::write(
            dir.path().join(DUMP_PART_META_FILE),
            serde_json::to_string(&part_meta).unwrap(),
        )
        .unwrap();
        let meta = serde_json::json!({
            "date": "2026-12-19",
            "size": 9999,
            "identity": "dump-a",
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, body.clone())
            .with_stream_identity(&url, "dump-a");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let (path, date) = dump
            .ensure_dump("2026-12-20", DumpDownloadPolicy::Inline)
            .unwrap();
        assert_eq!(date, "2026-12-19");
        assert_eq!(std::fs::read(&path).unwrap(), body);
    }

    #[test]
    fn stale_part_past_served_total_does_not_block_delayed_cache() {
        // A stale partial longer than the still-served previous
        // dump would draw a 416 on a Range resume: with a
        // complete previous-generation cache on disk, the
        // identity check runs on a plain GET first and serves
        // the cache instead of failing the lookup.
        let dir = crate::test_support::test_tempdir().unwrap();
        let body = compress(&fixture_sql());
        std::fs::write(dir.path().join(DUMP_FILE), &body).unwrap();
        std::fs::write(
            dir.path().join(DUMP_PART_FILE),
            vec![b'y'; body.len() + 100],
        )
        .unwrap();
        let meta = serde_json::json!({
            "date": "2026-12-19",
            "size": body.len(),
            "identity": "dump-a",
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, vec![b'x'; body.len()])
            .with_stream_identity(&url, "dump-a");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let (path, date) = dump
            .ensure_dump("2026-12-20", DumpDownloadPolicy::Inline)
            .unwrap();
        assert_eq!(date, "2026-12-19");
        assert_eq!(std::fs::read(&path).unwrap(), body);
    }

    #[test]
    fn probe_decision_preserves_resume_of_changed_dump() {
        // The steady state: a complete previous cache plus a
        // partial recorded under the new dump's identity resumes
        // (no probe); a partial of the previous dump, an
        // unrecorded partial, or no partial probes first.
        let previous = DumpMeta {
            date: "2026-12-19".to_string(),
            size: 100,
            identity: Some(StreamIdentity::validator("dump-a")),
        };
        let probe = |offset, recorded: Option<&str>| {
            probe_identity_first(
                Some(&previous),
                "2026-12-20",
                Some(100),
                offset,
                &recorded.map(StreamIdentity::validator),
            )
        };
        assert!(probe(0, None));
        assert!(probe(50, None));
        assert!(probe(50, Some("dump-a")));
        assert!(!probe(50, Some("dump-b")));
        assert!(!probe_identity_first(
            Some(&previous),
            "2026-12-20",
            Some(99),
            0,
            &None
        ));
        assert!(!probe_identity_first(
            Some(&previous),
            "2026-12-19",
            Some(100),
            0,
            &None
        ));
        assert!(!probe_identity_first(
            None,
            "2026-12-20",
            Some(100),
            0,
            &None
        ));
        // A URI identity proves nothing about unchanged
        // content, so it never probes either.
        let previous_uri = DumpMeta {
            identity: Some(StreamIdentity::uri("https://example.invalid/dump")),
            ..previous
        };
        assert!(!probe_identity_first(
            Some(&previous_uri),
            "2026-12-20",
            Some(100),
            0,
            &None
        ));
    }

    #[test]
    fn range_416_flap_back_serves_previous_cache() {
        // A partial of a larger new dump, then the CDN serves
        // the previous dump again: the Range resume draws a
        // 416, and the unranged re-probe serves the complete
        // previous cache instead of failing the lookup.
        let dir = crate::test_support::test_tempdir().unwrap();
        let body = compress(&fixture_sql());
        std::fs::write(dir.path().join(DUMP_FILE), &body).unwrap();
        std::fs::write(
            dir.path().join(DUMP_PART_FILE),
            vec![b'y'; body.len() + 100],
        )
        .unwrap();
        let part_meta = serde_json::json!({ "identity": "dump-b" });
        std::fs::write(
            dir.path().join(DUMP_PART_META_FILE),
            serde_json::to_string(&part_meta).unwrap(),
        )
        .unwrap();
        let meta = serde_json::json!({
            "date": "2026-12-19",
            "size": body.len(),
            "identity": "dump-a",
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, vec![b'x'; body.len()])
            .with_stream_identity(&url, "dump-a");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let (path, date) = dump
            .ensure_dump("2026-12-20", DumpDownloadPolicy::Inline)
            .unwrap();
        assert_eq!(date, "2026-12-19");
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert!(!dir.path().join(DUMP_PART_FILE).exists());
    }

    #[test]
    fn scan_rejects_decompressed_past_the_bound() {
        // The whole decompressed stream is bounded, not only
        // the tail after the terminator: pre-header lines and
        // the packages block count against the same cap, and
        // the per-project map has its own entry bound.
        let sql = format!("-- pre-header padding\n{}", fixture_sql());
        let err = scan_dump_bounded(std::io::Cursor::new(sql), 64, 100).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
        let err = scan_dump_bounded(std::io::Cursor::new(fixture_sql()), u64::MAX, 1).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
        // The tail drain counts against the same total: a cap
        // the packages block fits under but the tail pushes
        // past still fails.
        let sql = format!("{}\n{}", fixture_sql(), "x".repeat(4096));
        let cap = fixture_sql().len() as u64 + 16;
        let err = scan_dump_bounded(std::io::Cursor::new(sql), cap, 100).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    #[test]
    fn scan_rejects_missing_column() {
        let sql = "COPY repology.packages (repo, effname, version) FROM stdin;\n\\.\n";
        assert!(scan_dump(std::io::Cursor::new(sql)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dump_lock_file_is_created_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_support::test_tempdir().unwrap();
        let _lock = lock_dump(dir.path()).unwrap();
        assert_eq!(
            std::fs::metadata(dir.path().join(DUMP_LOCK_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn dump_lock_waits_for_the_holder_then_acquires() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let holder = lock_dump(dir.path()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter_dir = dir.path().to_path_buf();
        let waiter = std::thread::spawn(move || {
            let acquired = lock_dump(&waiter_dir).is_ok();
            let _ = tx.send(acquired);
        });
        // Still blocked behind the holder: no acquisition, and
        // no error either — the wait is the behaviour.
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "contended lock_dump must wait, not acquire or fail"
        );
        drop(holder);
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(10))
                .expect("waiter acquires after the holder releases")
        );
        waiter.join().unwrap();
    }

    #[test]
    fn scan_rejects_no_copy_block() {
        assert!(scan_dump(std::io::Cursor::new("nothing here\n")).is_err());
    }

    #[test]
    fn scan_rejects_missing_terminator() {
        // EOF without the COPY terminator is a partial table: the
        // rows read so far are not a complete answer.
        let sql = format!("{HEADER}\n{ROW_TMUX_DEBIAN}\n");
        assert!(scan_dump(std::io::Cursor::new(sql)).is_err());
    }

    #[test]
    fn scan_accepts_trailing_sql_after_terminator() {
        // The dump continues past the packages block: trailing SQL
        // is consumed, not rejected — only a corrupt tail fails.
        let sql = format!("{}\n-- later statements\n", fixture_sql());
        let map = scan_dump(std::io::Cursor::new(sql)).unwrap();
        assert_eq!(map.get("tmux").unwrap().as_ref().unwrap().version, "3.8a");
    }

    #[test]
    fn scan_file_rejects_corrupt_zstd_tail() {
        // The scan stops aggregating at the terminator, so a corrupt
        // tail after it must still fail: the decoder is consumed to
        // EOF before the map is published.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut bytes = compress(&fixture_sql());
        bytes.extend_from_slice(b"this is not a zstd frame");
        let path = dir.path().join("dump.sql.zst");
        std::fs::write(&path, &bytes).unwrap();
        assert!(scan_file(&path).is_err());
    }

    #[test]
    fn scan_failure_missing_terminator_drops_dump_for_redownload() {
        // The control for the corrupt-drop: a truncated dump — the
        // COPY block without its terminator — is a corrupt file, so
        // it goes and the next prefetch re-downloads instead of
        // re-scanning the same partial table.
        let dir = crate::test_support::test_tempdir().unwrap();
        let truncated = [HEADER, ROW_TMUX_DEBIAN, ROW_TMUX_FEDORA].join("\n");
        let body = compress(&truncated);
        std::fs::write(dir.path().join(DUMP_FILE), &body).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": body.len(),
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        assert!(dump.prefetch().is_err());
        assert!(!dir.path().join(DUMP_FILE).exists());
        // The meta stays: its identity record keeps a
        // re-download during publication lag stamped as the
        // previous generation.
        assert!(dir.path().join(DUMP_META_FILE).exists());
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn scan_rejects_field_count_mismatch() {
        let sql = format!("{HEADER}\nshort\trow\n\\.\n");
        assert!(scan_dump(std::io::Cursor::new(sql)).is_err());
    }

    #[test]
    fn scan_file_decodes_zstd() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("dump.sql.zst");
        std::fs::write(&path, compress(&fixture_sql())).unwrap();
        let map = scan_file(&path).unwrap();
        assert_eq!(map.get("tmux").unwrap().as_ref().unwrap().version, "3.8a");
    }

    #[test]
    fn dump_cache_poison_recovers_for_later_lookup() {
        // Poison the scan-cache guard in a controlled way,
        // then a later lookup must still use the cached map
        // instead of reading Lost for the rest of the sweep.
        let http = FakeHttpClient::new();
        let dump = RepologyDump::new(&http, None);
        {
            let mut cache = lock_cache(&dump.cache);
            let mut map = HashMap::new();
            map.insert(
                "tmux".to_string(),
                Ok(Candidate {
                    collector: "repology-dump",
                    version: "3.8a".to_string(),
                    multi_source: false,
                }),
            );
            cache.map = Some((dump_generation_date_now(), Arc::new(map)));
        }
        let cache = dump.cache.clone();
        let panicked = std::panic::catch_unwind(move || {
            let _guard = lock_cache(&cache);
            panic!("garbage answer");
        });
        assert!(panicked.is_err());
        assert_eq!(
            dump.lookup("tmux").unwrap().unwrap().version,
            "3.8a",
            "dump cache poisoned by panicking lookup"
        );
    }

    /// Seed a previous-generation dump and validate it for
    /// the current generation through a delayed-publication
    /// prefetch (identity still `dump-a`): the warmed map
    /// answers deferred lookups. Returns the dump handle;
    /// the caller drives the next prefetch under a new
    /// identity through `prefetch_handle`.
    fn validated_previous_generation<'a>(
        dir: &std::path::Path,
        http: &'a FakeHttpClient,
    ) -> RepologyDump<'a> {
        let body = compress(&fixture_sql());
        std::fs::write(dir.join(DUMP_FILE), &body).unwrap();
        let previous = dump_generation_date(
            std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 60 * 60),
        );
        let meta = serde_json::json!({
            "date": previous,
            "size": body.len(),
            "identity": "dump-a",
        });
        std::fs::write(
            dir.join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let dump = RepologyDump::new(http, Some(dir.to_path_buf()));
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        dump
    }

    #[test]
    fn validated_map_stops_serving_after_structural_revalidation_failure() {
        // Delayed publication validates the previous map,
        // publication catches up, and the new dump fails
        // structurally: deferred lookups must read the
        // remembered failure, not keep answering from the
        // stale previous-generation map.
        let dir = crate::test_support::test_tempdir().unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http_a = FakeHttpClient::new()
            .with_bytes(&url, 200, compress(&fixture_sql()))
            .with_stream_identity(&url, "dump-a");
        let dump = validated_previous_generation(dir.path(), &http_a);
        let http_b = FakeHttpClient::new()
            .with_bytes(&url, 200, compress("nothing here\n"))
            .with_stream_identity(&url, "dump-b");
        let err = dump.prefetch_handle().run(&http_b).unwrap_err();
        assert!(err.to_string().contains("no packages COPY block"), "{err}");
        let err = dump.lookup("tmux").unwrap_err();
        assert!(
            err.to_string().contains("no packages COPY block"),
            "deferred lookup must name the remembered failure, not serve the stale map: {err}"
        );
        // A second prefetch hits the remembered failure
        // without rescanning, and deferred lookups keep
        // naming it.
        let err = dump.prefetch_handle().run(&http_b).unwrap_err();
        assert!(err.to_string().contains("no packages COPY block"), "{err}");
        assert!(dump.lookup("other").is_err());
    }

    #[test]
    fn validated_map_stops_serving_after_download_revalidation_failure() {
        // The identity changed but the download itself
        // fails: the previous map is no longer validated
        // for this generation, so deferred lookups fail
        // closed instead of serving it for the rest of the
        // generation.
        let dir = crate::test_support::test_tempdir().unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http_a = FakeHttpClient::new()
            .with_bytes(&url, 200, compress(&fixture_sql()))
            .with_stream_identity(&url, "dump-a");
        let dump = validated_previous_generation(dir.path(), &http_a);
        let http_b = FakeHttpClient::new();
        assert!(dump.prefetch_handle().run(&http_b).is_err());
        let err = dump.lookup("tmux").unwrap_err();
        assert!(
            err.to_string().contains("no canned response"),
            "deferred lookup must read the failed recheck, not the stale map: {err}"
        );
    }

    #[test]
    fn validated_map_stops_serving_after_corrupt_revalidation_failure() {
        // Publication catches up and the new dump is
        // corrupt: the scan failure invalidates the new
        // file and stops the stale validated map serving.
        let dir = crate::test_support::test_tempdir().unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http_a = FakeHttpClient::new()
            .with_bytes(&url, 200, compress(&fixture_sql()))
            .with_stream_identity(&url, "dump-a");
        let dump = validated_previous_generation(dir.path(), &http_a);
        let http_b = FakeHttpClient::new()
            .with_bytes(&url, 200, vec![0x7fu8; 64])
            .with_stream_identity(&url, "dump-b");
        assert!(dump.prefetch_handle().run(&http_b).is_err());
        assert!(!dir.path().join(DUMP_FILE).exists(), "corrupt dump dropped");
        let err = dump.lookup("tmux").unwrap_err();
        assert!(
            err.to_string().contains("read failed"),
            "deferred lookup must read the corrupt recheck, not the stale map: {err}"
        );
    }

    #[test]
    fn deferred_lookup_defers_on_fresh_file_with_cold_map() {
        // A fresh cached file with a cold map (cold start
        // with a seeded cache, or the rollover window
        // where prefetch published file+meta but not yet
        // the map): a deferred cycle lookup must not scan
        // the dump in-cycle. It defers; the prefetch scan
        // warms the map and only then lookups answer.
        let dir = crate::test_support::test_tempdir().unwrap();
        seed_dump(dir.path(), &compress(&fixture_sql()));
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let err = dump.lookup("tmux").unwrap_err();
        assert!(
            err.to_string().contains("deferred"),
            "deferred lookup must not scan a fresh file in-cycle: {err}"
        );
        assert_eq!(http.gets().len(), 0);
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(http.gets().len(), 0, "prefetch scans the seeded file");
    }

    #[test]
    fn deferred_lookup_defers_on_corrupt_fresh_file_without_lock_wait() {
        // A corrupt fresh file must not make a deferred
        // lookup scan and then block invalidating it on
        // the download flock: scanning and invalidating
        // belong to prefetch/inline. The lookup defers at
        // once and leaves the file for the prefetch.
        let dir = crate::test_support::test_tempdir().unwrap();
        let garbage = vec![0x7fu8; 64];
        seed_dump(dir.path(), &garbage);
        let lock_file = crate::atomic::open_lock_file(&dir.path().join(DUMP_LOCK_FILE)).unwrap();
        lock_file.lock_exclusive().unwrap();
        let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new()));
        let path = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let dump = RepologyDump::new(http, Some(path));
            let _ = tx.send(dump.lookup("tmux").map(|_| ()).map_err(|e| e.to_string()));
        });
        let result = rx.recv_timeout(std::time::Duration::from_secs(5));
        // Release the lock either way so a regressed lookup
        // parked in invalidation can finish and join.
        drop(lock_file);
        worker.join().unwrap();
        let err = result
            .expect("deferred lookup blocked on the download lock")
            .unwrap_err();
        assert!(err.contains("deferred"), "{err}");
        assert_eq!(
            std::fs::read(dir.path().join(DUMP_FILE)).unwrap(),
            garbage,
            "deferred lookup must not invalidate the corrupt file"
        );
    }

    #[test]
    fn lookup_without_fresh_dump_defers_without_downloading() {
        // A poll-cycle lookup must never start the multi-GB
        // download: with no prefetched map it fails closed
        // as deferred and touches no network. The background
        // prefetch (or an explicit inline opt-in) downloads.
        let dir = crate::test_support::test_tempdir().unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let err = dump.lookup("tmux").unwrap_err();
        assert!(
            err.to_string().contains("deferred"),
            "deferred lookup must name the deferral: {err}"
        );
        assert_eq!(http.gets().len(), 0, "lookup downloaded: {:?}", http.gets());
        assert!(!dir.path().join(DUMP_FILE).exists());
        // The prefetch is the download trigger; after it the
        // same lookup answers from the warmed map.
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn inline_opt_in_lookup_downloads() {
        // The one-shot shape: an explicit opt-in keeps the
        // download inside the lookup, operator present.
        let dir = crate::test_support::test_tempdir().unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn deferred_lookup_does_not_wait_for_the_download_lock() {
        // A background download holds the flock for the whole
        // transfer: a deferred lookup with no warmed map must
        // fail closed at once, never queue behind it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let lock_file = crate::atomic::open_lock_file(&dir.path().join(DUMP_LOCK_FILE)).unwrap();
        lock_file.lock_exclusive().unwrap();
        let http = FakeHttpClient::new();
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let started = std::time::Instant::now();
        let err = dump.lookup("tmux").unwrap_err();
        assert!(err.to_string().contains("deferred"), "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "deferred lookup waited on the download lock"
        );
        assert_eq!(http.gets().len(), 0);
    }

    #[test]
    fn prefetch_handle_warms_the_shared_map_for_lookups() {
        // The daemon shape: the background thread binds its
        // own client through the detached handle, and cycle
        // lookups answer from the warmed map with no network
        // and no rescan. A read-only view sharing the cache
        // (gate/namespace mismatch) answers from it too.
        let dir = crate::test_support::test_tempdir().unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        assert!(dump.lookup("tmux").is_err());
        dump.prefetch_handle().run(&http).unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        let read_only = dump.read_only_sharing_cache(dir.path().to_path_buf());
        assert_eq!(read_only.lookup("other").unwrap().unwrap().version, "1.0");
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn mismatch_view_does_not_serve_validated_previous_map() {
        // Gate flips to mismatch after the prefetch validated
        // the previous-generation map: prefetching pauses, so
        // nothing bounds that validation's staleness. The
        // read-only sharing view defers instead of serving
        // the validated map; the shared handle itself still
        // answers from it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, compress(&fixture_sql()))
            .with_stream_identity(&url, "dump-a");
        let dump = validated_previous_generation(dir.path(), &http);
        let mismatch = dump.read_only_sharing_cache(dir.path().to_path_buf());
        let err = mismatch.lookup("tmux").unwrap_err();
        assert!(err.to_string().contains("deferred"), "{err}");
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
    }

    #[test]
    fn deferred_clone_forces_deferred_policy() {
        // A shared handle opted inline elsewhere must never
        // download inside a poll cycle: the daemon-cycle
        // clone forces the deferred policy while sharing
        // the warmed map.
        let dir = crate::test_support::test_tempdir().unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let inline =
            RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        let deferred = inline.deferred_clone();
        let err = deferred.lookup("tmux").unwrap_err();
        assert!(err.to_string().contains("deferred"), "{err}");
        assert_eq!(http.gets().len(), 0, "deferred clone downloaded");
        inline.prefetch().unwrap();
        assert_eq!(deferred.lookup("tmux").unwrap().unwrap().version, "3.8a");
    }

    #[test]
    fn prefetch_downloads_once_then_lookup_serves_from_cache() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(dump.lookup("other").unwrap().unwrap().version, "1.0");
        assert!(dump.lookup("absent").unwrap().is_none());
        // One GET for the prefetch download; the lookups and a
        // second prefetch read the in-memory map, not the network.
        dump.prefetch().unwrap();
        assert_eq!(http.gets().len(), 1);
        assert!(dir.path().join(DUMP_FILE).exists());
    }

    #[test]
    fn scan_failure_drops_corrupt_dump_for_redownload() {
        // The wedge: a corrupt-but-size-valid dump (a truncated
        // download with unknown total, disk corruption) was trusted
        // by ensure_dump and failed every fallback lookup for the
        // rest of the day, with no re-download ever attempted. A
        // read/zstd scan failure drops the file (the meta and
        // its identity record stay), so the next prefetch
        // re-downloads.
        let dir = crate::test_support::test_tempdir().unwrap();
        let garbage = vec![0x7fu8; 64];
        std::fs::write(dir.path().join(DUMP_FILE), &garbage).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": garbage.len(),
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        assert!(dump.prefetch().is_err());
        // The corrupt file is gone: the next prefetch
        // re-downloads instead of re-scanning the same broken file.
        assert!(!dir.path().join(DUMP_FILE).exists());
        // The meta stays: its identity record keeps a
        // re-download during publication lag stamped as the
        // previous generation.
        assert!(dir.path().join(DUMP_META_FILE).exists());
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(http.gets().len(), 1);
    }

    fn seed_dump(dir: &std::path::Path, body: &[u8]) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(DUMP_FILE), body).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": body.len(),
        });
        std::fs::write(
            dir.join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn shadow_dump_serves_fresh_live_dump_read_only() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("live");
        let shadow = dir.path().join("shadow");
        seed_dump(&live, &compress(&fixture_sql()));
        let live_bytes = std::fs::read(live.join(DUMP_FILE)).unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::shadow(&http, live.clone(), shadow.clone());
        // A deferred lookup defers until the prefetch scans
        // the fresh live dump read-through into the map.
        assert!(dump.lookup("tmux").is_err());
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(http.gets().len(), 0, "fresh live dump needs no download");
        assert!(!shadow.join(DUMP_FILE).exists(), "no shadow copy written");
        assert_eq!(std::fs::read(live.join(DUMP_FILE)).unwrap(), live_bytes);
    }

    #[test]
    fn shadow_dump_rejects_corrupt_live_dump_and_downloads_to_shadow() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("live");
        let shadow = dir.path().join("shadow");
        let garbage = vec![0x7fu8; 64];
        seed_dump(&live, &garbage);
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::shadow(&http, live.clone(), shadow.clone());
        assert!(dump.prefetch().is_err());
        // Corrupt live dump is never deleted by dry-run.
        assert_eq!(std::fs::read(live.join(DUMP_FILE)).unwrap(), garbage);
        // Next prefetch downloads into the shadow only.
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(http.gets().len(), 1);
        assert!(shadow.join(DUMP_FILE).exists());
        assert_eq!(std::fs::read(live.join(DUMP_FILE)).unwrap(), garbage);
    }

    #[cfg(unix)]
    #[test]
    fn shadow_dump_symlinked_shadow_dir_never_writes_live() {
        // A planted symlink aliasing the shadow dump dir onto
        // the live dir must not let invalidation or download
        // delete or overwrite the live dump.
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("live");
        let garbage = vec![0x7fu8; 64];
        seed_dump(&live, &garbage);
        let shadow = dir.path().join("repology.dry-run");
        std::os::unix::fs::symlink(&live, &shadow).unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::shadow(&http, live.clone(), shadow);
        // A deferred lookup names the deferral, not the
        // construction refusal or a missing state dir.
        let first = dump.lookup("tmux").unwrap_err();
        assert!(first.to_string().contains("deferred"), "{first}");
        // The prefetch scans the fresh live dump read-through
        // and rejects its corrupt identity even though the
        // shadow dir was refused (no writable state dir).
        assert!(dump.prefetch().is_err());
        let second = dump.lookup("tmux").unwrap_err();
        assert!(
            second.to_string().contains("read failed"),
            "lookup must read the remembered corrupt failure: {second}"
        );
        // The next prefetch does not rescan the rejected
        // dump: it names the shadow refusal instead.
        let refusal = dump.prefetch().unwrap_err();
        assert!(
            refusal.to_string().contains("refusing to use it"),
            "prefetch must name the shadow refusal: {refusal}"
        );
        assert_eq!(http.gets().len(), 0);
        assert_eq!(std::fs::read(live.join(DUMP_FILE)).unwrap(), garbage);
    }

    #[test]
    fn read_only_dump_rejects_corrupt_live_dump_without_rescan() {
        // Gate/namespace mismatch fallback: fresh live dump
        // reads through, a corrupt one is rejected by identity
        // and never rescanned or deleted, nothing downloads.
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("live");
        let garbage = vec![0x7fu8; 64];
        seed_dump(&live, &garbage);
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::read_only(&http, live.clone());
        // Deferred with no warmed map names the deferral,
        // not a missing state directory.
        let deferred = dump.lookup("tmux").unwrap_err();
        assert!(deferred.to_string().contains("deferred"), "{deferred}");
        let first = dump.prefetch().unwrap_err();
        let second = dump.lookup("tmux").unwrap_err();
        assert_eq!(second.to_string(), first.to_string());
        // A second prefetch does not rescan the rejected
        // identity: with no writable state dir it refuses.
        let refusal = dump.prefetch().unwrap_err();
        assert!(
            refusal.to_string().contains("no state directory"),
            "{refusal}"
        );
        assert_eq!(http.gets().len(), 0);
        assert_eq!(std::fs::read(live.join(DUMP_FILE)).unwrap(), garbage);
    }

    #[test]
    fn structural_scan_failure_keeps_dump() {
        // The control for the corrupt-drop: a well-formed dump the
        // parser cannot use (no packages COPY block) cannot be
        // fixed by re-downloading the same dump, so the file stays
        // and no re-download is attempted.
        let dir = crate::test_support::test_tempdir().unwrap();
        let body = compress("nothing here\n");
        std::fs::write(dir.path().join(DUMP_FILE), &body).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": body.len(),
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        assert!(dump.prefetch().is_err());
        assert!(dump.lookup("tmux").is_err());
        assert_eq!(http.gets().len(), 0);
        assert!(dir.path().join(DUMP_FILE).exists());
    }

    #[test]
    fn bound_scan_errors_are_structural_and_retain_the_generation() {
        // The cache policy, stated: every bound error is
        // structural, not corrupt — deterministic for the
        // generation on disk, so the dump is retained and the
        // failure remembered instead of invalidating and
        // re-downloading the same generation per lookup. The
        // corrupt control stays corrupt.
        for message in [
            format!("repology dump line exceeds the {MAX_DUMP_LINE_BYTES}-byte bound"),
            "repology dump decompressed stream exceeds the 64-byte bound".to_string(),
            "repology dump project count exceeds the 1-project bound".to_string(),
            "repology dump exceeds the 64-byte bound".to_string(),
        ] {
            assert!(
                !is_corrupt_dump_error(&HttpError::Other(message.clone())),
                "{message}"
            );
        }
        assert!(is_corrupt_dump_error(&HttpError::Other(
            "repology dump read failed: boom".to_string()
        )));
        // Behaviourally: a dump whose line is past the bound
        // stays on disk, the prefetch and the deferred
        // lookup answer the bound error, and no re-download
        // is attempted.
        let dir = crate::test_support::test_tempdir().unwrap();
        let sql = format!("{HEADER}\n{}\n\\.\n", "x".repeat(2 * 1024 * 1024));
        let body = compress(&sql);
        std::fs::write(dir.path().join(DUMP_FILE), &body).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": body.len(),
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let first = dump.prefetch().unwrap_err();
        assert!(first.to_string().contains("exceeds"), "{first}");
        let second = dump.lookup("other").unwrap_err();
        assert_eq!(second.to_string(), first.to_string());
        assert_eq!(http.gets().len(), 0);
        assert!(dir.path().join(DUMP_FILE).exists());
        assert!(dir.path().join(DUMP_META_FILE).exists());
    }

    #[test]
    fn structural_scan_failure_remembered_across_lookups() {
        // A structurally incompatible dump (here a
        // packages header without a required column) stayed on disk
        // and was rescanned for every fallback package. The failure
        // is deterministic for this generation, so the
        // deferred lookup and a second prefetch answer from
        // the remembered failure without touching the file
        // at all: with the file unreadable, a rescan would
        // fail on open, not with the structural error.
        let dir = crate::test_support::test_tempdir().unwrap();
        let sql = "COPY repology.packages (repo, effname, version) FROM stdin;\n\\.\n";
        let body = compress(sql);
        std::fs::write(dir.path().join(DUMP_FILE), &body).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": body.len(),
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let first = dump.prefetch().unwrap_err();
        assert!(first.to_string().contains("lacks a required column"));
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join(DUMP_FILE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let second = dump.lookup("other").unwrap_err();
        let third = dump.prefetch().unwrap_err();
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        assert_eq!(second.to_string(), first.to_string());
        assert_eq!(third.to_string(), first.to_string());
        assert_eq!(http.gets().len(), 0);
        assert!(dir.path().join(DUMP_FILE).exists());
    }

    #[test]
    fn structural_scan_failure_retries_on_replacement() {
        // The control: the remembered failure belongs to the
        // generation scanned, so a replacement dump (new
        // inode) is scanned again by the next prefetch
        // instead of answering the old failure — and the
        // success clears the record, so later lookups serve
        // the new map. A deferred lookup before that
        // prefetch still reads the remembered failure: it
        // never scans the replacement in-cycle.
        let dir = crate::test_support::test_tempdir().unwrap();
        let sql = "COPY repology.packages (repo, effname, version) FROM stdin;\n\\.\n";
        let body = compress(sql);
        std::fs::write(dir.path().join(DUMP_FILE), &body).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": body.len(),
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        assert!(dump.prefetch().is_err());
        // Publish a valid replacement exactly as a retry's download
        // would: write beside the dump and rename over it, so the
        // path gains a new inode, then write the meta for the new
        // generation.
        let replacement = compress(&fixture_sql());
        let tmp = dir.path().join("repology-dump.sql.zst.tmp");
        std::fs::write(&tmp, &replacement).unwrap();
        std::fs::rename(&tmp, dir.path().join(DUMP_FILE)).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": replacement.len(),
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        assert!(dump.lookup("tmux").is_err());
        dump.prefetch().unwrap();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(dump.lookup("other").unwrap().unwrap().version, "1.0");
        assert_eq!(http.gets().len(), 0);
    }

    #[test]
    fn resume_restarts_when_dump_identity_changes() {
        // The rollover splice: a resume straddling the 04:00 UTC
        // rollover spliced two different dumps, and the size check
        // passed on the spliced content by construction. A served
        // identity that differs from the one recorded with the
        // partial file restarts the download from zero instead.
        let dir = crate::test_support::test_tempdir().unwrap();
        let dump_a = compress(&fixture_sql());
        let dump_b = compress(&fixture_sql().replace("3.8a", "3.9a"));
        let half = dump_a.len() / 2;
        std::fs::write(dir.path().join(DUMP_PART_FILE), &dump_a[..half]).unwrap();
        std::fs::write(
            dir.path().join(DUMP_PART_META_FILE),
            serde_json::to_string(&PartMeta {
                identity: StreamIdentity::validator("dump-a"),
            })
            .unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, dump_b.clone())
            .with_stream_identity(&url, "dump-b");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.9a");
        // The file is dump B whole, not a splice of A and B.
        assert_eq!(std::fs::read(dir.path().join(DUMP_FILE)).unwrap(), dump_b);
        assert!(!dir.path().join(DUMP_PART_FILE).exists());
        assert!(!dir.path().join(DUMP_PART_META_FILE).exists());
    }

    #[test]
    fn resume_continues_when_dump_identity_matches() {
        // The control for the identity restart: the same dump
        // under the same identity resumes as before, with one
        // ranged GET and no re-download.
        let dir = crate::test_support::test_tempdir().unwrap();
        let compressed = compress(&fixture_sql());
        let half = compressed.len() / 2;
        std::fs::write(dir.path().join(DUMP_PART_FILE), &compressed[..half]).unwrap();
        std::fs::write(
            dir.path().join(DUMP_PART_META_FILE),
            serde_json::to_string(&PartMeta {
                identity: StreamIdentity::validator("dump-a"),
            })
            .unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new()
            .with_bytes(&url, 200, compressed.clone())
            .with_stream_identity(&url, "dump-a");
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(
            std::fs::metadata(dir.path().join(DUMP_FILE)).unwrap().len(),
            compressed.len() as u64
        );
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn range_not_satisfiable_drops_part_and_identity() {
        // A 416 means the dump rolled over and shrank below the
        // resumed offset: the partial file goes, and the identity
        // recorded with it goes too, so a later resume cannot
        // compare against a stale identity.
        let dir = crate::test_support::test_tempdir().unwrap();
        let compressed = compress(&fixture_sql());
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        // The partial file is longer than the served dump, so the
        // ranged request answers 416.
        std::fs::write(
            dir.path().join(DUMP_PART_FILE),
            vec![0u8; compressed.len() + 10],
        )
        .unwrap();
        std::fs::write(
            dir.path().join(DUMP_PART_META_FILE),
            serde_json::to_string(&PartMeta {
                identity: StreamIdentity::validator("dump-a"),
            })
            .unwrap(),
        )
        .unwrap();
        let http = FakeHttpClient::new().with_bytes(&url, 200, compressed);
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        assert!(dump.lookup("tmux").is_err());
        assert!(!dir.path().join(DUMP_PART_FILE).exists());
        assert!(!dir.path().join(DUMP_PART_META_FILE).exists());
    }

    #[test]
    fn lookup_resumes_a_partial_download() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let compressed = compress(&fixture_sql());
        let half = compressed.len() / 2;
        std::fs::write(
            dir.path().join("repology-dump.sql.zst.part"),
            &compressed[..half],
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compressed.clone());
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(
            std::fs::metadata(dir.path().join(DUMP_FILE)).unwrap().len(),
            compressed.len() as u64
        );
        assert!(!dir.path().join("repology-dump.sql.zst.part").exists());
    }

    /// A reader that yields its bytes, then fails instead of
    /// ending cleanly: a transient network failure mid-body.
    struct FailAfterReader {
        data: std::io::Cursor<Vec<u8>>,
    }

    impl std::io::Read for FailAfterReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let read = self.data.read(buf)?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "connection reset",
                ));
            }
            Ok(read)
        }
    }

    /// A client whose first stream fails mid-body and whose
    /// later streams honour the range: the partial file from
    /// the failed attempt is what the retry resumes from.
    struct FlakyStreamClient {
        body: Vec<u8>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl HttpClient for FlakyStreamClient {
        fn get(&self, _url: &str) -> Result<String, HttpError> {
            Err(HttpError::Other("unused".to_string()))
        }

        fn post(
            &self,
            _url: &str,
            _body: &str,
            _auth: Option<(&str, &str)>,
        ) -> Result<String, HttpError> {
            Err(HttpError::Other("unused".to_string()))
        }

        fn get_stream(
            &self,
            _url: &str,
            range_from: Option<u64>,
        ) -> Result<crate::http::StreamedGet, HttpError> {
            let total = self.body.len() as u64;
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                let half = self.body.len() / 2;
                return Ok((
                    Box::new(FailAfterReader {
                        data: std::io::Cursor::new(self.body[..half].to_vec()),
                    }),
                    200,
                    Some(total),
                    Some(StreamIdentity::validator("dump-a")),
                ));
            }
            let offset = range_from.unwrap_or(0) as usize;
            Ok((
                Box::new(std::io::Cursor::new(self.body[offset..].to_vec())),
                if offset > 0 { 206 } else { 200 },
                Some(total),
                Some(StreamIdentity::validator("dump-a")),
            ))
        }
    }

    #[test]
    fn download_keeps_part_after_a_transient_read_error() {
        // A read failure mid-download is not an oversized body:
        // the partial file and its identity stay, and the next
        // lookup resumes from them instead of restarting the
        // ~2.6 GB download from zero.
        let dir = crate::test_support::test_tempdir().unwrap();
        let compressed = compress(&fixture_sql());
        let http = FlakyStreamClient {
            body: compressed.clone(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        assert!(dump.lookup("tmux").is_err());
        let part = dir.path().join(DUMP_PART_FILE);
        assert_eq!(
            std::fs::metadata(&part).unwrap().len(),
            (compressed.len() / 2) as u64
        );
        assert_eq!(
            read_part_meta(&dir.path().join(DUMP_PART_META_FILE)),
            Some(StreamIdentity::validator("dump-a"))
        );
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(
            std::fs::read(dir.path().join(DUMP_FILE)).unwrap(),
            compressed
        );
    }

    #[test]
    fn download_keeps_part_after_a_truncated_body() {
        // A body that ends cleanly short of the stated total is
        // a partial download, not a corrupt one: it resumes.
        let dir = crate::test_support::test_tempdir().unwrap();
        let compressed = compress(&fixture_sql());
        // The stated total is the full dump; the served body
        // ends cleanly at half of it.
        let half = compressed.len() / 2;
        struct TruncatingClient {
            body: Vec<u8>,
            total: u64,
            calls: std::sync::atomic::AtomicUsize,
        }
        impl HttpClient for TruncatingClient {
            fn get(&self, _url: &str) -> Result<String, HttpError> {
                Err(HttpError::Other("unused".to_string()))
            }
            fn post(
                &self,
                _url: &str,
                _body: &str,
                _auth: Option<(&str, &str)>,
            ) -> Result<String, HttpError> {
                Err(HttpError::Other("unused".to_string()))
            }
            fn get_stream(
                &self,
                _url: &str,
                range_from: Option<u64>,
            ) -> Result<crate::http::StreamedGet, HttpError> {
                let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if call == 0 {
                    return Ok((
                        Box::new(std::io::Cursor::new(self.body.clone())),
                        200,
                        Some(self.total),
                        Some(StreamIdentity::validator("dump-a")),
                    ));
                }
                let offset = range_from.unwrap_or(0) as usize;
                Ok((
                    Box::new(std::io::Cursor::new(Vec::new())),
                    if offset > 0 { 206 } else { 200 },
                    Some(self.total),
                    Some(StreamIdentity::validator("dump-a")),
                ))
            }
        }
        let http = TruncatingClient {
            body: compressed[..half].to_vec(),
            total: compressed.len() as u64,
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        assert!(dump.lookup("tmux").is_err());
        assert_eq!(
            std::fs::metadata(dir.path().join(DUMP_PART_FILE))
                .unwrap()
                .len(),
            half as u64
        );
        assert!(dir.path().join(DUMP_PART_META_FILE).exists());
    }

    #[test]
    fn download_drops_part_after_an_oversized_body() {
        // The control: a body past the stated total never
        // resumes, so the partial file and its identity go.
        let dir = crate::test_support::test_tempdir().unwrap();
        struct OversizedClient;
        impl HttpClient for OversizedClient {
            fn get(&self, _url: &str) -> Result<String, HttpError> {
                Err(HttpError::Other("unused".to_string()))
            }
            fn post(
                &self,
                _url: &str,
                _body: &str,
                _auth: Option<(&str, &str)>,
            ) -> Result<String, HttpError> {
                Err(HttpError::Other("unused".to_string()))
            }
            fn get_stream(
                &self,
                _url: &str,
                _range_from: Option<u64>,
            ) -> Result<crate::http::StreamedGet, HttpError> {
                Ok((
                    Box::new(std::io::Cursor::new(vec![0u8; 64])),
                    200,
                    Some(16),
                    Some(StreamIdentity::validator("dump-a")),
                ))
            }
        }
        let http = OversizedClient;
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        assert!(dump.lookup("tmux").is_err());
        assert!(!dir.path().join(DUMP_PART_FILE).exists());
        assert!(!dir.path().join(DUMP_PART_META_FILE).exists());
    }

    #[test]
    fn lookup_fails_when_no_state_dir() {
        // The disabled shape (no state dir, no read-through
        // dir) keeps the no-state-directory error under
        // both policies; shapes with a read-through dir
        // name the deferral instead.
        let http = FakeHttpClient::new();
        let dump = RepologyDump::new(&http, None);
        let err = dump.lookup("tmux").unwrap_err();
        assert!(err.to_string().contains("no state directory"), "{err}");
        let err = dump
            .clone()
            .allow_inline_download()
            .lookup("tmux")
            .unwrap_err();
        assert!(err.to_string().contains("no state directory"), "{err}");
    }

    #[test]
    fn fresh_dump_served_from_read_only_state_dir() {
        // The fast path needs no lock: a fresh cached dump is
        // scanned by the prefetch even when the state dir is
        // read-only and no lock file can be created there —
        // no download is attempted, and the deferred lookup
        // then answers from the warmed map.
        let dir = crate::test_support::test_tempdir().unwrap();
        let compressed = compress(&fixture_sql());
        std::fs::write(dir.path().join(DUMP_FILE), &compressed).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": compressed.len(),
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let original = std::fs::metadata(dir.path()).unwrap().permissions();
        let mut perms = original.clone();
        perms.set_readonly(true);
        std::fs::set_permissions(dir.path(), perms).unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compressed);
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf()));
        let prefetched = dump.prefetch();
        let found = dump.lookup("tmux");
        std::fs::set_permissions(dir.path(), original).unwrap();
        prefetched.unwrap();
        assert_eq!(found.unwrap().unwrap().version, "3.8a");
        assert_eq!(http.gets().len(), 0);
        assert!(!dir.path().join(DUMP_LOCK_FILE).exists());
    }

    /// A client that ignores `Range` and answers 200 with the full
    /// body: the downloader must restart from zero instead of
    /// appending the full body after the partial prefix.
    struct IgnoresRangeClient {
        body: Vec<u8>,
    }

    impl HttpClient for IgnoresRangeClient {
        fn get(&self, _url: &str) -> Result<String, HttpError> {
            Err(HttpError::Other("unused".to_string()))
        }

        fn post(
            &self,
            _url: &str,
            _body: &str,
            _auth: Option<(&str, &str)>,
        ) -> Result<String, HttpError> {
            Err(HttpError::Other("unused".to_string()))
        }

        fn get_stream(
            &self,
            _url: &str,
            _range_from: Option<u64>,
        ) -> Result<crate::http::StreamedGet, HttpError> {
            let total = self.body.len() as u64;
            Ok((
                Box::new(std::io::Cursor::new(self.body.clone())),
                200,
                Some(total),
                None,
            ))
        }
    }

    #[test]
    fn download_restarts_when_server_ignores_range() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let compressed = compress(&fixture_sql());
        let half = compressed.len() / 2;
        std::fs::write(
            dir.path().join("repology-dump.sql.zst.part"),
            &compressed[..half],
        )
        .unwrap();
        let http = IgnoresRangeClient {
            body: compressed.clone(),
        };
        let dump = RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        assert_eq!(
            std::fs::metadata(dir.path().join(DUMP_FILE)).unwrap().len(),
            compressed.len() as u64
        );
    }

    /// A client whose first `get_stream` waits for the test
    /// to release it, and counts GETs: the stalled first
    /// download the second inline download must wait behind.
    struct GatedStreamClient {
        started: std::sync::atomic::AtomicUsize,
        gate: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        body: Vec<u8>,
    }

    impl GatedStreamClient {
        fn new(gate: std::sync::mpsc::Receiver<()>, body: Vec<u8>) -> Self {
            GatedStreamClient {
                started: std::sync::atomic::AtomicUsize::new(0),
                gate: std::sync::Mutex::new(Some(gate)),
                body,
            }
        }

        fn started(&self) -> usize {
            self.started.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl HttpClient for GatedStreamClient {
        fn get(&self, _url: &str) -> Result<String, HttpError> {
            Err(HttpError::Other("unused".to_string()))
        }

        fn post(
            &self,
            _url: &str,
            _body: &str,
            _auth: Option<(&str, &str)>,
        ) -> Result<String, HttpError> {
            Err(HttpError::Other("unused".to_string()))
        }

        fn get_stream(
            &self,
            _url: &str,
            _range_from: Option<u64>,
        ) -> Result<crate::http::StreamedGet, HttpError> {
            let n = self
                .started
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            if n == 1 {
                // The first download stalls until the test releases
                // it; the gate is taken out of the mutex first, so
                // a second download is never blocked on this lock —
                // only on the dump lock.
                if let Some(rx) = self.gate.lock().unwrap().take() {
                    let _ = rx.recv();
                }
            }
            let total = self.body.len() as u64;
            Ok((
                Box::new(std::io::Cursor::new(self.body.clone())),
                200,
                Some(total),
                None,
            ))
        }
    }

    #[test]
    fn concurrent_inline_downloads_share_one_download() {
        // Two concurrent inline downloads both created and
        // truncated the same part file and renamed it. With
        // the download serialized under the dump lock, the
        // second caller waits out the first caller's stalled
        // stream, rechecks freshness under the lock, and
        // reuses the first caller's file — one download
        // serves both. Deferred cycle lookups never enter
        // this path.
        use std::sync::mpsc;
        let dir = crate::test_support::test_tempdir().unwrap();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let http = GatedStreamClient::new(release_rx, compress(&fixture_sql()));
        let path = dir.path().to_path_buf();
        std::thread::scope(|s| {
            let first = s.spawn(|| {
                RepologyDump::new(&http, Some(path.clone()))
                    .allow_inline_download()
                    .lookup("tmux")
            });
            // Wait until the first download started: a test that
            // passes over a download that never stalled proves nothing.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while http.started() == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "first download never started"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let second = s.spawn(|| {
                RepologyDump::new(&http, Some(path.clone()))
                    .allow_inline_download()
                    .lookup("tmux")
            });
            std::thread::sleep(std::time::Duration::from_millis(300));
            // The second download never reached the client
            // while the first was stalled: one download, not two.
            assert_eq!(http.started(), 1);
            assert!(!second.is_finished());
            drop(release_tx);
            assert_eq!(first.join().unwrap().unwrap().unwrap().version, "3.8a");
            assert_eq!(second.join().unwrap().unwrap().unwrap().version, "3.8a");
            assert_eq!(http.started(), 1);
        });
    }

    #[test]
    fn stale_scan_failure_keeps_published_replacement() {
        // A stale reader scanned the corrupt dump, then a
        // retry published a valid replacement, then the stale
        // reader's unconditional cleanup deleted the replacement
        // (and its meta) and forced another download. With
        // invalidation under the publication lock and a generation
        // recheck, the paused reader wakes to a different
        // generation and leaves it alone.
        let dir = crate::test_support::test_tempdir().unwrap();
        let garbage = vec![0x7fu8; 64];
        std::fs::write(dir.path().join(DUMP_FILE), &garbage).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": garbage.len(),
        });
        std::fs::write(
            dir.path().join(DUMP_META_FILE),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let http = FakeHttpClient::new().with_bytes(&url, 200, compress(&fixture_sql()));
        let path = dir.path().to_path_buf();
        // Hold the publication lock: the stale reader pauses on it
        // after its scan fails, before it can invalidate anything.
        let lock_file = crate::atomic::open_lock_file(&path.join(DUMP_LOCK_FILE)).unwrap();
        lock_file.lock_exclusive().unwrap();
        std::thread::scope(|s| {
            // The invalidate hook signals once the reader's scan has
            // failed and it is about to park on the publication lock
            // held above. Sleeping instead would order the publish
            // by wall clock: a reader not scheduled inside the sleep
            // would scan the replacement and succeed, failing the
            // is_err assertion on correct code.
            let (scanned_tx, scanned_rx) = std::sync::mpsc::channel::<()>();
            let stale_path = &path;
            let stale_http = &http;
            let stale = s.spawn(move || {
                RepologyDump::new(stale_http, Some(stale_path.clone())).candidates_with_policy(
                    DumpDownloadPolicy::Inline,
                    &mut || {
                        let _ = scanned_tx.send(());
                    },
                )
            });
            scanned_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("stale reader never reached invalidation");
            // Parked on the lock held above: it cannot have finished.
            assert!(!stale.is_finished());
            // Publish a replacement exactly as a retry's download
            // would: write beside the dump and rename over it, so
            // the path gains a new inode, then write the meta for
            // the new generation.
            let replacement = compress(&fixture_sql());
            let tmp = path.join("repology-dump.sql.zst.tmp");
            std::fs::write(&tmp, &replacement).unwrap();
            std::fs::rename(&tmp, path.join(DUMP_FILE)).unwrap();
            let meta = serde_json::json!({
                "date": dump_generation_date_now(),
                "size": replacement.len(),
            });
            std::fs::write(
                path.join(DUMP_META_FILE),
                serde_json::to_string(&meta).unwrap(),
            )
            .unwrap();
            // Release the lock: the stale reader now rechecks the
            // generation and must leave the replacement alone.
            drop(lock_file);
            assert!(stale.join().unwrap().is_err());
            // The replacement and its meta survive, and the
            // next prefetch scans them without another
            // download; the deferred lookup then serves the
            // warmed map.
            assert_eq!(std::fs::read(path.join(DUMP_FILE)).unwrap(), replacement);
            let meta: DumpMeta =
                serde_json::from_str(&std::fs::read_to_string(path.join(DUMP_META_FILE)).unwrap())
                    .unwrap();
            assert_eq!(meta.date, dump_generation_date_now());
            assert_eq!(meta.size, replacement.len() as u64);
            let dump = RepologyDump::new(&http, Some(path.clone()));
            dump.prefetch().unwrap();
            assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
            assert_eq!(http.gets().len(), 0);
        });
    }

    #[test]
    fn part_meta_without_identity_removes_stale_sidecar() {
        // No identity served means no signal: recording that must
        // drop a stale sidecar, not silently leave it for a later
        // resume to compare against.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join(DUMP_PART_META_FILE);
        write_part_meta(&path, Some(&StreamIdentity::validator("etag-1"))).unwrap();
        assert!(path.exists());
        write_part_meta(&path, None).unwrap();
        assert!(!path.exists());
        // Absent sidecar is already the recorded state.
        write_part_meta(&path, None).unwrap();
        // A removal that cannot happen surfaces instead of
        // leaving the stale identity in place silently.
        std::fs::create_dir(&path).unwrap();
        assert!(write_part_meta(&path, None).is_err());
    }

    #[test]
    fn part_meta_write_failure_is_an_error() {
        // The recorded identity is what stops a resume splicing
        // two dumps: a failed sidecar write must surface, never
        // proceed unrecorded.
        let dir = crate::test_support::test_tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let path = blocker.join(DUMP_PART_META_FILE);
        assert!(write_part_meta(&path, Some(&StreamIdentity::validator("etag-1"))).is_err());
        // And a writable sidecar round-trips.
        let path = dir.path().join(DUMP_PART_META_FILE);
        write_part_meta(&path, Some(&StreamIdentity::validator("etag-1"))).unwrap();
        assert_eq!(
            read_part_meta(&path),
            Some(StreamIdentity::validator("etag-1"))
        );
    }
}
