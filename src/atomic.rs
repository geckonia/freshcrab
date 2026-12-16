//! One atomic file write, shared by the config writer, the queue
//! store, and the budget ledger (observer): a unique tmp file in the
//! same directory (pid + nanoseconds, created with O_EXCL), fsync,
//! rename over the target, fsync the parent directory. The three
//! saves had the sequence written out three times with divergent
//! failure semantics; now there is one sequence, one tmp-name
//! construction, and one dir-fsync policy.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use fs2::FileExt;

/// Allocate a unique tmp file next to `path`, write `text` into it and fsync it,
/// and return the tmp path: the caller renames it (or removes it when the write
/// is refused). The tmp name is built from the target as a `PathBuf`, never
/// through `display()`: a non-UTF8 target keeps its exact bytes in the tmp
/// name instead of a lossy replacement. Any failure removes the tmp file
/// instead of leaving an orphan behind.
fn write_tmp_file(path: &Path, text: &str) -> Result<PathBuf, String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    // The base is cloned per attempt: pushing onto one buffer would grow the
    // suffix on every retry.
    let mut tmp = PathBuf::new();
    let mut file = None;
    for attempt in 0..10 {
        tmp = path.to_path_buf();
        tmp.as_mut_os_string()
            .push(format!(".{pid}.{nanos}.{attempt}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write file {tmp:?}: {e}")),
        }
    }
    let mut file = match file {
        Some(f) => f,
        None => {
            return Err(format!("cannot allocate a unique tmp file for {path:?}"));
        }
    };
    if let Err(e) = file.write_all(text.as_bytes()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write file {tmp:?}: {e}"));
    }
    if let Err(e) = file.sync_all() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot fsync file {tmp:?}: {e}"));
    }
    drop(file);
    Ok(tmp)
}

/// Rename a tmp file over `path` and fsync the parent directory. A
/// parent-directory fsync failure is logged, not an error: the rename already
/// landed and the file itself is fsynced, so the write succeeded, only the
/// rename's durability is unconfirmed. Reporting failure after the write
/// landed made the config writer exit 1 on a written config and the queue
/// save discard notifications for a landed save.
fn rename_tmp_file(tmp: &Path, path: &Path) -> Result<(), String> {
    if let Err(e) = std::fs::rename(tmp, path) {
        let _ = std::fs::remove_file(tmp);
        return Err(format!("cannot replace file {path:?}: {e}"));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if let Err(e) = std::fs::File::open(parent).and_then(|dir| dir.sync_all()) {
        eprintln!(
            "cannot fsync directory {parent:?} after replacing {path:?}: {e} (file written, durability of the rename not confirmed)"
        );
    }
    Ok(())
}

/// Write `text` to `path` atomically: a unique tmp file in the same
/// directory (pid + nanoseconds, created with O_EXCL), fsync, rename
/// over the target, fsync the parent directory. The tmp name is
/// built from the target as a `PathBuf`, never through `display()`:
/// a non-UTF8 target keeps its exact bytes in the tmp name instead
/// of a lossy replacement. `text` is written exactly as given; the
/// callers that need a trailing newline add it. Any failure removes
/// the tmp file instead of leaving an orphan behind.
///
/// A parent-directory fsync failure is logged, not an error: the
/// rename already landed and the file itself is fsynced, so the
/// write succeeded — only the rename's durability is unconfirmed.
/// Reporting failure after the write landed made the config writer
/// exit 1 on a written config and the queue save discard
/// notifications for a landed save.
pub fn atomic_write(path: &Path, text: &str) -> Result<(), String> {
    let tmp = write_tmp_file(path, text)?;
    rename_tmp_file(&tmp, path)
}

/// Whether an I/O error is a symlink loop (ELOOP): the open
/// refused to follow a link that loops back on itself. The
/// `ErrorKind` for it is still unstable (`io_error_more`), so
/// the check reads the raw OS error on Unix and never matches
/// elsewhere.
pub(crate) fn is_symlink_loop(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

/// Hash the bytes of a loaded file, for the guarded write below: a
/// change detector that does not depend on the filesystem clock.
pub(crate) fn hash_bytes(bytes: &[u8]) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// Read the guarded-write target the way the bounded workdir reader reads:
/// a metadata pre-check catches the steady-state over-cap or non-regular
/// file, but the file can change between the check and the read — and a
/// FIFO reports length 0 yet blocks forever on read — so the open carries
/// O_NOFOLLOW and O_NONBLOCK, the opened fd is re-validated with fstat,
/// and the read goes through `take` so the allocation itself is bounded
/// to the cap plus one byte (the extra byte proves the over-cap case
/// instead of truncating silently). The checks apply to the opened file,
/// not the path that named it. Returns `Ok(None)` when the target is
/// missing; any other failure is a real error, not a change.
/// `max_bytes` is `None` when the caller enforces no size cap on the
/// target: the size checks are skipped, but the no-follow, nonblocking
/// and regular-file checks still apply.
fn read_guarded_bytes(
    path: &Path,
    max_bytes: Option<u64>,
) -> Result<Option<(Vec<u8>, std::time::SystemTime)>, String> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.is_file() {
            return Err(format!("cannot read file {path:?}: not a regular file"));
        }
        if max_bytes.is_some_and(|cap| metadata.len() > cap) {
            return Err(format!(
                "cannot read file {path:?}: {} bytes, over the {}-byte cap",
                metadata.len(),
                max_bytes.unwrap()
            ));
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if is_symlink_loop(&e) => {
            // A symlink loop is a non-regular file like the
            // pre-check refuses: the same file must not read
            // as transient here and permanent there.
            return Err(format!("cannot read file {path:?}: not a regular file"));
        }
        Err(e) => return Err(format!("cannot read file {path:?}: {e}")),
    };
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot read metadata for {path:?}: {e}"))?;
    if !opened.is_file() {
        return Err(format!("cannot read file {path:?}: not a regular file"));
    }
    if let Some(cap) = max_bytes {
        if opened.len() > cap {
            return Err(format!(
                "cannot read file {path:?}: {} bytes, over the {cap}-byte cap",
                opened.len()
            ));
        }
    }
    let mtime = opened
        .modified()
        .map_err(|e| format!("cannot read metadata for {path:?}: {e}"))?;
    let mut bytes = Vec::new();
    {
        use std::io::Read as _;
        match max_bytes {
            Some(cap) => file.take(cap.saturating_add(1)).read_to_end(&mut bytes),
            None => file.read_to_end(&mut bytes),
        }
        .map_err(|e| format!("cannot read file {path:?}: {e}"))?;
    }
    if let Some(cap) = max_bytes {
        if bytes.len() as u64 > cap {
            return Err(format!(
                "cannot read file {path:?}: {} bytes, over the {cap}-byte cap",
                bytes.len()
            ));
        }
    }
    Ok(Some((bytes, mtime)))
}

/// Write `text` to `path` atomically, but only when the target is unchanged
/// since the caller loaded it: the optimistic-concurrency write for a writer
/// that cannot hold the file lock. Two gates, both read after the tmp file is
/// written and fsynced, immediately before the rename, so the
/// check-then-write window is one read plus one rename, not the whole tmp
/// write: a concurrent save landing during the tmp write is still caught.
///
/// POSIX has no compare-and-swap rename, so the check and the rename are
/// still two separate operations — but they run while the
/// compare-and-replace guard lock (`{path}.guard.lock`) is held, so no
/// second writer can land between them: a concurrent save either runs
/// entirely before the guard read (and is caught by the mtime/hash
/// comparison) or entirely after the rename (and the next guard read
/// sees it).
/// The mtime must still equal `expected_mtime`, and the target's bytes must
/// still hash to `expected_hash`. The hash is the gate that makes the check
/// reliable: the mtime alone is not, two back-to-back writes can share one
/// tick, so a concurrent save landing in the same tick as the load is
/// invisible to the mtime and only the hash catches it. Returns `Ok(true)`
/// when the write landed, `Ok(false)` when the target changed under the
/// caller, the tmp file is removed and nothing is written, so the caller
/// reloads and retries. A target missing at check time counts as changed
/// when `expected_mtime` is `Some` (the file existed at load and is gone
/// now); when both are `None` the target must still be missing for the write
/// to proceed.
///
/// The guard read goes through the same checks as the bounded reader the
/// caller loaded through: no-follow, nonblocking, regular-file, and the
/// `max_bytes` size cap. A plain `File::open` plus unbounded `read_to_end`
/// would let a symlink, a FIFO, or an over-cap file past the checks the
/// load enforced — the FIFO case blocks forever on read, the symlink reads
/// a file outside the guarded path. Each caller passes the cap its load
/// enforces, so the handover guard reads at the handover cap; a caller
/// whose load enforces no cap passes `None`, and the guard read then
/// carries no size cap either — a cap the load does not enforce would
/// refuse a file the caller itself wrote.
/// How long a guarded writer waits for the compare-and-replace lock:
/// the queue lock's own retry policy (50 attempts, 10 ms apart).
const GUARD_LOCK_RETRY_ATTEMPTS: usize = 50;
const GUARD_LOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

/// The sidecar lock serializing compare-and-replace across writers of
/// `path`: `{path}.guard.lock`. Built as a `PathBuf`, never through
/// `display()`, so a non-UTF8 target keeps its exact bytes in the lock
/// name instead of a lossy replacement. It is a sidecar, not the queue
/// `{path}.lock`: the daemon holds the queue lock while it owns the
/// queue, and a CLI guarded save must serialize against the daemon's
/// merge-plus-write without taking the queue lock itself.
fn guard_lock_path(path: &Path) -> PathBuf {
    let mut lock = path.to_path_buf();
    let mut name = lock
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".guard.lock");
    lock.set_file_name(name);
    lock
}

/// Take the exclusive compare-and-replace lock for `path`, holding it
/// until the returned `File` is dropped. A lock that cannot be taken
/// within the retry window is a real error, not a change: the caller
/// must not treat it as "the file changed" and retry silently.
pub(crate) fn guard_lock(path: &Path) -> Result<std::fs::File, String> {
    guard_lock_with_retry_hook(path, &mut || {})
}

/// Take the exclusive compare-and-replace lock for `path`, calling
/// `on_would_block` on every `WouldBlock` before sleeping for the next
/// attempt. Production callers pass a no-op through `guard_lock`;
/// tests inject a hook that drives the contention deterministically
/// instead of depending on a scheduling window.
fn guard_lock_with_retry_hook(
    path: &Path,
    on_would_block: &mut dyn FnMut(),
) -> Result<std::fs::File, String> {
    let lock_path = guard_lock_path(path);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| {
            format!(
                "cannot write {}: cannot open guard lock {lock_path:?}: {e}",
                path.display()
            )
        })?;
    for _ in 0..GUARD_LOCK_RETRY_ATTEMPTS {
        match file.try_lock_exclusive() {
            Ok(()) => return Ok(file),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                on_would_block();
                std::thread::sleep(GUARD_LOCK_RETRY_DELAY);
            }
            Err(e) => {
                return Err(format!(
                    "cannot write {}: cannot lock guard lock {lock_path:?}: {e}",
                    path.display()
                ));
            }
        }
    }
    Err(format!(
        "cannot write {}: guard lock {lock_path:?} still held after {GUARD_LOCK_RETRY_ATTEMPTS} attempts",
        path.display()
    ))
}

pub(crate) fn atomic_write_if_unchanged(
    path: &Path,
    text: &str,
    expected_mtime: Option<std::time::SystemTime>,
    expected_hash: Option<u64>,
    max_bytes: Option<u64>,
) -> Result<bool, String> {
    atomic_write_if_unchanged_with_retry_hook(
        path,
        text,
        expected_mtime,
        expected_hash,
        max_bytes,
        &mut || {},
    )
}

/// Whether a guarded edit landed or the target changed under the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardedEdit {
    /// The edit's text was written over the target.
    Applied,
    /// The target changed since the caller loaded it: nothing was
    /// written, so the caller reloads and retries (or reports the
    /// conflict, for a client-held revision).
    Stale,
}

/// Read the target the way the guarded write reads it (one open,
/// O_NOFOLLOW, fstat-validated, bounded), returning the bytes and
/// the mtime from the same descriptor — or `None` when the target
/// is missing. Any other failure is a real error, not a change.
/// This is the read half of a guarded edit: the caller mints a
/// revision from it and hands the same version back to
/// `guarded_edit`, so the check compares exactly what this read saw.
pub(crate) fn read_guarded_version(
    path: &Path,
    max_bytes: Option<u64>,
) -> Result<Option<(Vec<u8>, std::time::SystemTime)>, String> {
    read_guarded_bytes(path, max_bytes)
}

/// Apply `edit` to the target's current text and write the result
/// over the target — but only when the target is unchanged since
/// the caller loaded it. The read, the edit, and the rename all
/// run while the compare-and-replace guard lock is held, so no
/// second writer can land between the read and the rename: a
/// concurrent save either runs entirely before the guard read (and
/// is caught by the mtime/hash comparison) or entirely after the
/// rename (and the next guard read sees it).
///
/// `expected` is the version the caller loaded: `Some((mtime,
/// hash))` requires the guarded read to match it exactly, else
/// `Stale` with nothing written; `None` applies the edit to
/// whatever the guarded read sees (for a writer with no
/// client-held revision, such as the CLI, which re-reads on
/// `Stale`). A target missing at guard time counts as changed
/// when `expected` is `Some` (the file existed at load and is gone
/// now); with `expected` `None` the edit runs against the empty
/// text and the write creates the file. An edit failure writes
/// nothing and returns the error. The tmp file is removed on every
/// error path.
pub(crate) fn guarded_edit(
    path: &Path,
    expected: Option<(Option<std::time::SystemTime>, Option<u64>)>,
    max_bytes: Option<u64>,
    edit: impl FnOnce(&str) -> Result<String, String>,
) -> Result<GuardedEdit, String> {
    let _guard = guard_lock(path)?;
    let (current_bytes, current_mtime) = match read_guarded_bytes(path, max_bytes) {
        Ok(Some((bytes, mtime))) => (Some(bytes), Some(mtime)),
        Ok(None) => (None, None),
        Err(e) => return Err(e),
    };
    if let Some((expected_mtime, expected_hash)) = expected {
        let current_hash = current_bytes.as_ref().map(|b| hash_bytes(b));
        if current_mtime != expected_mtime || current_hash != expected_hash {
            return Ok(GuardedEdit::Stale);
        }
    }
    let current_text = match &current_bytes {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|e| format!("cannot edit file {path:?}: not valid UTF-8: {e}"))?,
        None => "",
    };
    let updated = edit(current_text)?;
    let tmp = write_tmp_file(path, &updated)?;
    rename_tmp_file(&tmp, path)?;
    Ok(GuardedEdit::Applied)
}

/// The guarded compare-and-replace, calling `on_would_block` on
/// every `WouldBlock` while taking the guard lock. Production
/// callers pass a no-op through `atomic_write_if_unchanged`;
/// tests inject a hook that drives the contention deterministically
/// instead of depending on a scheduling window.
fn atomic_write_if_unchanged_with_retry_hook(
    path: &Path,
    text: &str,
    expected_mtime: Option<std::time::SystemTime>,
    expected_hash: Option<u64>,
    max_bytes: Option<u64>,
    on_would_block: &mut dyn FnMut(),
) -> Result<bool, String> {
    let tmp = write_tmp_file(path, text)?;
    // The guard lock serializes check-plus-rename across writers: the
    // tmp write happens first (outside the lock, so a slow fsync does
    // not block other writers), then the guard read, the mtime/hash
    // comparison, and the rename all run while the lock is held. Two
    // writers can no longer both observe the same starting version and
    // both return Written. The lock is dropped at the end of the
    // function, after the rename.
    let _guard = guard_lock_with_retry_hook(path, on_would_block).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    // One open for both gates: the bytes and the mtime come from the
    // same descriptor, so a concurrent rename cannot pair old bytes
    // with new metadata. Two separate path lookups could: the read
    // and the stat each resolve the path on their own, and a rename
    // landing between them pairs the old content with the new mtime.
    // Only a missing target counts as changed: any other open, read
    // or metadata failure is a real error, not a change. Mapping it
    // to `None` made a permission or transient failure read as
    // Changed, so the caller retried up to ten times and then
    // reported a misleading retries-exhausted instead of the error.
    // The tmp file is removed on the error path.
    let (current_bytes, current_mtime) = match read_guarded_bytes(path, max_bytes) {
        Ok(Some((bytes, mtime))) => (Some(bytes), Some(mtime)),
        Ok(None) => (None, None),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };
    let current_hash = current_bytes.as_ref().map(|b| hash_bytes(b));
    if current_mtime != expected_mtime || current_hash != expected_hash {
        let _ = std::fs::remove_file(&tmp);
        return Ok(false);
    }
    rename_tmp_file(&tmp, path)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_files(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "tmp"))
            .collect()
    }

    // Give each write a unique slot so a later success cannot mask a lost update.
    fn mark_slot(
        path: &Path,
        slot: usize,
        slots: usize,
        conflicts: &mut usize,
    ) -> Result<(), String> {
        let cap = Some(slots as u64);
        // Every stale snapshot requires at least one other writer to have landed.
        for _ in 0..slots {
            let (mut bytes, mtime) = read_guarded_bytes(path, cap)?.ok_or("missing state")?;
            let hash = hash_bytes(&bytes);
            assert_eq!(bytes[slot], b'0');
            bytes[slot] = b'1';
            let text = std::str::from_utf8(&bytes).unwrap();
            if atomic_write_if_unchanged(path, text, Some(mtime), Some(hash), cap)? {
                return Ok(());
            }
            *conflicts += 1;
        }
        Err("conflict budget exhausted".into())
    }

    /// Whether a guarded-write error is the guard-lock retry budget
    /// running out: the lock was held for the whole 50 x 10 ms
    /// window. A scheduling delay can hold it that long under load,
    /// so a caller that asserts on the write outcome retries on
    /// exactly this error instead of treating it as a failure.
    fn is_guard_lock_timeout(error: &str) -> bool {
        error.ends_with(&format!(
            "still held after {GUARD_LOCK_RETRY_ATTEMPTS} attempts"
        ))
    }

    /// Retries after the first guarded write when it times out on
    /// the guard lock: six guarded writes in total. Each failed
    /// attempt already burned the full 50 x 10 ms window, so a
    /// further attempt only runs when the lock was genuinely held
    /// that long.
    const GUARD_TIMEOUT_RETRY_ATTEMPTS: usize = 5;

    /// One guarded write for the overlapping-writer test, retrying
    /// only a guard-lock timeout with the same expected version:
    /// the timeout means the lock never cleared inside the retry
    /// window, not that the file changed, so a retry re-runs the
    /// same check-plus-rename. A loser still observes the change
    /// and returns false, so exactly one writer still wins; any
    /// other error returns at once.
    fn write_if_unchanged_retrying_guard_timeout(
        path: &Path,
        text: &str,
        expected_mtime: Option<std::time::SystemTime>,
        expected_hash: Option<u64>,
        max_bytes: Option<u64>,
    ) -> Result<bool, String> {
        write_if_unchanged_retrying_guard_timeout_with_hook(
            path,
            text,
            expected_mtime,
            expected_hash,
            max_bytes,
            &mut || {},
        )
    }

    /// The retry helper with a hook into the guard-lock acquisition:
    /// `on_would_block` runs on every `WouldBlock` the guarded write
    /// observes, so a test can release the holder once the helper
    /// has observed a full timeout window and assert a retry
    /// actually occurred, instead of depending on a sleep to order
    /// the release.
    fn write_if_unchanged_retrying_guard_timeout_with_hook(
        path: &Path,
        text: &str,
        expected_mtime: Option<std::time::SystemTime>,
        expected_hash: Option<u64>,
        max_bytes: Option<u64>,
        on_would_block: &mut dyn FnMut(),
    ) -> Result<bool, String> {
        let mut last_timeout = String::new();
        for _ in 0..=GUARD_TIMEOUT_RETRY_ATTEMPTS {
            match atomic_write_if_unchanged_with_retry_hook(
                path,
                text,
                expected_mtime,
                expected_hash,
                max_bytes,
                &mut *on_would_block,
            ) {
                Err(e) if is_guard_lock_timeout(&e) => last_timeout = e,
                other => return other,
            }
        }
        Err(last_timeout)
    }

    #[test]
    #[ignore = "offline contention benchmark; set FRESHCRAB_PERF_WRITES for writes per worker"]
    fn perf_guarded_contention() {
        use std::sync::mpsc;
        use std::time::Instant;

        let writes = std::env::var("FRESHCRAB_PERF_WRITES")
            .map(|s| s.parse::<usize>().unwrap())
            .unwrap_or(2);
        assert!((1..=128).contains(&writes));
        for workers in [1, 4, 16, 64] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("state");
            let slots = workers * writes;
            let mut expected = vec![b'1'; slots];
            atomic_write(&path, &"0".repeat(slots)).unwrap();
            let mut conflicts = 0;
            let mut timeouts = 0;
            let mut errors = Vec::new();
            let elapsed = std::thread::scope(|scope| {
                let mut handles = Vec::new();
                let mut starts = Vec::new();
                for worker in 0..workers {
                    let path = &path;
                    // Dropping the senders releases every worker if setup fails.
                    let (start, ready) = mpsc::channel();
                    starts.push(start);
                    handles.push(scope.spawn(move || {
                        let mut stale = 0;
                        let mut failed = Vec::new();
                        if ready.recv().is_err() {
                            return (stale, failed);
                        }
                        for i in 0..writes {
                            let slot = worker * writes + i;
                            if let Err(e) = mark_slot(path, slot, slots, &mut stale) {
                                failed.push((slot, e));
                            }
                        }
                        (stale, failed)
                    }));
                }
                let now = Instant::now();
                for start in starts {
                    start.send(()).unwrap();
                }
                for handle in handles {
                    let (stale, failed) = handle.join().unwrap();
                    conflicts += stale;
                    for (slot, error) in failed {
                        expected[slot] = b'0';
                        if is_guard_lock_timeout(&error) {
                            timeouts += 1;
                        } else {
                            errors.push(error);
                        }
                    }
                }
                now.elapsed().as_secs_f64()
            });
            let state = std::fs::read(&path).unwrap();
            let committed = slots - timeouts - errors.len();
            let persisted = state.iter().filter(|&&b| b == b'1').count();
            println!(
                "guarded workers={workers} writes_per_worker={writes} committed={committed} \
                 persisted={persisted} conflicts={conflicts} errors={} lock_timeouts={timeouts} \
                 seconds={elapsed:.6} writes/s={:.1}",
                timeouts + errors.len(),
                committed as f64 / elapsed
            );
            // Contention timeouts stay diagnostic at every worker
            // count, reported in the line above and never asserted:
            // the 50 x 10 ms retry window offers no fairness or
            // filesystem-latency guarantee, so a timeout can land on
            // a correct run at any concurrency. What the benchmark
            // asserts is persistence of acknowledged writes: every
            // write that returned success landed, and no failed
            // write did. The zero-timeout expectation lives in
            // `guard_lock_waiter_acquires_when_holder_releases_inside_window`,
            // under controlled lock scheduling.
            assert!(errors.is_empty(), "{errors:?}");
            assert!(committed > 0);
            assert_eq!(
                persisted, committed,
                "workers={workers}: every acknowledged write must persist"
            );
            assert_eq!(state, expected);
            assert!(tmp_files(dir.path()).is_empty());
        }
    }

    #[test]
    fn guard_lock_waiter_acquires_when_holder_releases_inside_window() {
        // The zero-timeout expectation, under controlled lock
        // scheduling rather than the shared contention benchmark:
        // the waiter's retry hook releases the held guard the
        // first time the waiter observes `WouldBlock`, so the
        // waiter must acquire on a later attempt. No scheduling
        // window, no sleep as the mechanism: the waiter cannot
        // acquire before the hook runs (the lock is held until
        // then), and once the hook has released it no other
        // writer contends, so a later attempt must succeed.
        // Asserting the hook ran proves the waiter actually
        // retried instead of passing without ever contending.
        // The holder and the waiter live in this thread: the waiter
        // is an independent open of the same guard lock, so it
        // contends with the held guard exactly like a second writer
        // would, with no thread or channel.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("state");
        let mut holder = Some(guard_lock(&path).unwrap());
        let mut released = false;
        let acquired = guard_lock_with_retry_hook(&path, &mut || {
            if holder.take().is_some() {
                released = true;
            }
        });
        assert!(
            released,
            "retry hook must have run: the waiter never observed WouldBlock, so the test proved nothing about the retry"
        );
        assert!(
            acquired.is_ok(),
            "waiter must acquire the lock once the holder releases on the first WouldBlock"
        );
    }

    #[test]
    fn atomic_write_roundtrip_and_replace() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let path = path.to_str().unwrap();
        atomic_write(std::path::Path::new(path), "kill_switch: true\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "kill_switch: true\n"
        );
        atomic_write(std::path::Path::new(path), "kill_switch: false\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "kill_switch: false\n"
        );
        // No orphan tmp files left behind.
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn guarded_edit_applies_to_the_guarded_read() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "packages:\n  - foo\n").unwrap();
        let outcome = guarded_edit(&path, None, None, |text| {
            Ok(format!("{text}exclusions:\n  - bar\n"))
        })
        .unwrap();
        assert_eq!(outcome, GuardedEdit::Applied);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "packages:\n  - foo\nexclusions:\n  - bar\n"
        );
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn guarded_edit_reports_stale_and_writes_nothing() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "packages:\n  - foo\n").unwrap();
        let (bytes, mtime) = read_guarded_version(&path, None).unwrap().unwrap();
        let hash = hash_bytes(&bytes);
        // An external writer lands between the version read and the edit.
        std::fs::write(&path, "packages:\n  - foo\n  - bar\n").unwrap();
        let outcome = guarded_edit(
            &path,
            Some((Some(mtime), Some(hash))),
            None,
            |text| Ok(format!("{text}exclusions:\n  - baz\n")),
        )
        .unwrap();
        assert_eq!(outcome, GuardedEdit::Stale);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "packages:\n  - foo\n  - bar\n"
        );
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn guarded_edit_treats_a_deleted_target_as_stale() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "packages:\n  - foo\n").unwrap();
        let (bytes, mtime) = read_guarded_version(&path, None).unwrap().unwrap();
        let hash = hash_bytes(&bytes);
        std::fs::remove_file(&path).unwrap();
        let outcome = guarded_edit(
            &path,
            Some((Some(mtime), Some(hash))),
            None,
            |text| Ok(format!("{text}exclusions:\n  - baz\n")),
        )
        .unwrap();
        assert_eq!(outcome, GuardedEdit::Stale);
        assert!(!path.exists());
    }

    #[test]
    fn guarded_edit_writes_nothing_when_the_edit_fails() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "packages:\n  - foo\n").unwrap();
        let err = guarded_edit(&path, None, None, |_| Err("invalid edit".to_string()))
            .unwrap_err();
        assert!(err.contains("invalid edit"), "got: {err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "packages:\n  - foo\n"
        );
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn guarded_edit_creates_a_missing_target_without_a_revision() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let outcome = guarded_edit(&path, None, None, |text| {
            assert!(text.is_empty());
            Ok("packages:\n  - foo\n".to_string())
        })
        .unwrap();
        assert_eq!(outcome, GuardedEdit::Applied);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "packages:\n  - foo\n"
        );
    }

    #[test]
    fn atomic_write_if_unchanged_serializes_overlapping_writers() {
        // Finding 2: the guard check and the rename were separate,
        // so two overlapping writers could both observe the same
        // starting version, both return Written, and lose one
        // write. The guard lock serializes check-plus-rename, so
        // exactly one writer wins each round and the loser sees
        // the change. The write retries only a guard-lock timeout:
        // under load a scheduling delay can hold the lock for the
        // whole 50 x 10 ms window, and that delay is not a lost
        // write — retrying with the same expected version isolates
        // it from the one-winner assertion without weakening it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("ledger.json");
        std::fs::write(&path, "v0").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        for round in 0..50u32 {
            let (current_bytes, mtime) = read_guarded_bytes(&path, None).unwrap().unwrap();
            let hash = hash_bytes(&current_bytes);
            let mut handles = Vec::new();
            for (text, barrier) in [
                (format!("round{round}-a"), barrier.clone()),
                (format!("round{round}-b"), barrier.clone()),
            ] {
                let path = path.clone();
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    write_if_unchanged_retrying_guard_timeout(
                        &path,
                        &text,
                        Some(mtime),
                        Some(hash),
                        None,
                    )
                }));
            }
            let mut written = 0;
            for handle in handles {
                if handle.join().unwrap().unwrap() {
                    written += 1;
                }
            }
            assert_eq!(
                written, 1,
                "round {round}: exactly one overlapping writer must win"
            );
        }
    }

    #[test]
    fn guard_timeout_retry_recovers_after_holder_releases() {
        // Pins the retry in `write_if_unchanged_retrying_guard_timeout`:
        // a plain guarded write errors with a guard timeout while the
        // guard is held, while the retrying write waits the holder out
        // and lands. No sleep as the mechanism: the holder releases
        // only when the retry hook observes the first `WouldBlock`
        // after one full 50 x 10 ms window, so the release is
        // synchronized with the helper observing a timeout — the
        // helper's first attempt must time out and its second must
        // land. The holder cannot release before the direct write
        // returns its timeout, so no scheduling delay can let that
        // write succeed and trip the `unwrap_err`. Asserting the hook
        // ran past one full window proves the helper actually retried
        // instead of succeeding on its first attempt.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("ledger.json");
        std::fs::write(&path, "v0").unwrap();
        let (current_bytes, mtime) = read_guarded_bytes(&path, None).unwrap().unwrap();
        let hash = hash_bytes(&current_bytes);
        // The holder is local: the direct and retrying writes are
        // independent opens of the same guard lock, so they contend
        // with the held guard in this thread, with no holder thread
        // or channel needed to order the hold.
        let mut holder = Some(guard_lock(&path).unwrap());
        // The direct write burns its whole window against the held
        // guard and errors: the fixture really does block.
        let err =
            atomic_write_if_unchanged(&path, "v1", Some(mtime), Some(hash), None).unwrap_err();
        assert!(
            is_guard_lock_timeout(&err),
            "expected a guard timeout while the lock is held, got: {err}"
        );
        // The retrying write: the hook releases the holder on the
        // first `WouldBlock` after one full window, so the helper's
        // first attempt times out and its second lands.
        let mut would_blocks = 0usize;
        let mut release_on_second_window = || {
            would_blocks += 1;
            if would_blocks == GUARD_LOCK_RETRY_ATTEMPTS + 1 {
                drop(holder.take());
            }
        };
        assert!(
            write_if_unchanged_retrying_guard_timeout_with_hook(
                &path,
                "v1",
                Some(mtime),
                Some(hash),
                None,
                &mut release_on_second_window,
            )
            .unwrap(),
            "retrying write must win once the holder releases"
        );
        assert!(
            would_blocks > GUARD_LOCK_RETRY_ATTEMPTS,
            "retry hook must have run past one full window: the helper never observed a timeout, so the test proved nothing about retries"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "v1");
    }

    // Non-UTF8 filenames cannot exist on macOS: APFS rejects
    // them with EILSEQ, so the roundtrip only runs where such
    // names exist (Linux CI).
    #[test]
    #[cfg(target_os = "linux")]
    fn atomic_write_roundtrip_with_non_utf8_path() {
        use std::os::unix::ffi::OsStrExt;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir
            .path()
            .join(std::ffi::OsStr::from_bytes(b"config-\xff.yaml"));
        atomic_write(&path, "kill_switch: true\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "kill_switch: true\n"
        );
        // No orphan tmp files left behind.
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn atomic_write_error_names_non_utf8_path_exactly() {
        // The tmp path is built from the target's exact bytes, so a
        // failure names the path exactly (debug-escaped), never a
        // lossy replacement-character rendering of it.
        use std::os::unix::ffi::OsStrExt;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir
            .path()
            .join("nope")
            .join(std::ffi::OsStr::from_bytes(b"config-\xff.yaml"));
        let err = atomic_write(&path, "kill_switch: true\n").unwrap_err();
        assert!(err.contains(r#"config-\xFF.yaml"#), "error was: {err}");
    }

    #[test]
    fn atomic_write_failure_leaves_no_tmp() {
        let dir = crate::test_support::test_tempdir().unwrap();
        // The target is a directory: the rename fails, and the tmp
        // file is removed instead of orphaned.
        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        let path = subdir.to_str().unwrap();
        assert!(atomic_write(std::path::Path::new(path), "kill_switch: true\n").is_err());
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_writes_when_unchanged() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        atomic_write(&path, "one\n").unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let hash = hash_bytes(b"one\n");
        assert!(
            atomic_write_if_unchanged(&path, "two\n", Some(mtime), Some(hash), Some(1024)).unwrap()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_refuses_when_changed_and_writes_nothing() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        atomic_write(&path, "one\n").unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let hash = hash_bytes(b"one\n");
        // A concurrent save lands after the load: the guarded write
        // refuses and the concurrent content stands. The concurrent
        // write is forced back onto the load-time mtime tick, so the
        // mtime gate alone would pass and only the hash catches it:
        // back-to-back writes can share one tick.
        atomic_write(&path, "two\n").unwrap();
        std::fs::File::open(&path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        assert!(
            !atomic_write_if_unchanged(&path, "three\n", Some(mtime), Some(hash), Some(1024))
                .unwrap()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_errors_on_unreadable_target() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        atomic_write(&path, "one\n").unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let hash = hash_bytes(b"one\n");
        // The target is a directory, so reading it fails with a
        // non-NotFound error: that is a real error, not a change —
        // only a missing target counts as changed. The old `.ok()`
        // mapping returned `Changed` here and the caller retried.
        let subdir = dir.path().join("unreadable");
        std::fs::create_dir(&subdir).unwrap();
        assert!(
            atomic_write_if_unchanged(&subdir, "two\n", Some(mtime), Some(hash), Some(1024))
                .is_err()
        );
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_writes_when_the_target_was_absent() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        assert!(atomic_write_if_unchanged(&path, "one\n", None, None, Some(1024)).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\n");
        // ...but not when the file appeared after the load.
        assert!(!atomic_write_if_unchanged(&path, "two\n", None, None, Some(1024)).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\n");
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn atomic_write_if_unchanged_refuses_a_symlink_target() {
        // The guard read must not follow a symlink out of the
        // guarded path: the outer reader refuses symlinks, and a
        // plain File::open would have read the link target
        // instead. The guard errors, and the target stands.
        let dir = crate::test_support::test_tempdir().unwrap();
        let target = dir.path().join("target.json");
        atomic_write(&target, "one\n").unwrap();
        let link = dir.path().join("queue.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mtime = std::fs::metadata(&target).unwrap().modified().unwrap();
        let hash = hash_bytes(b"one\n");
        let err = atomic_write_if_unchanged(&link, "two\n", Some(mtime), Some(hash), Some(1024))
            .unwrap_err();
        assert!(err.contains("not a regular file"), "error was: {err}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "one\n");
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn guarded_read_reports_a_symlink_loop_parent_as_non_regular() {
        // The loop sits in a parent component, so the metadata
        // pre-check never sees the file itself: the no-follow
        // open fails ELOOP, and the guard reports the same
        // non-regular refusal as the pre-check.
        let dir = crate::test_support::test_tempdir().unwrap();
        std::os::unix::fs::symlink("b", dir.path().join("a")).unwrap();
        std::os::unix::fs::symlink("a", dir.path().join("b")).unwrap();
        let path = dir.path().join("a").join("queue.json");
        let err = read_guarded_bytes(&path, Some(1024)).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn atomic_write_if_unchanged_refuses_a_fifo_target() {
        // A FIFO reports length 0 yet blocks forever on a plain
        // read: the guard read refuses non-regular files before
        // opening, and opens nonblocking, so it errors instead of
        // hanging. This test would hang on the pre-fix code.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        // `mkfifo` has no safe std wrapper; the coreutils
        // binary is the way the live-executor tests make one.
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        let err = atomic_write_if_unchanged(&path, "two\n", None, None, Some(1024)).unwrap_err();
        assert!(err.contains("not a regular file"), "error was: {err}");
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_refuses_an_over_cap_target() {
        // The guard read is bounded to the caller's cap: a file
        // grown past it errors instead of being read unbounded.
        // A plain read_to_end would hash the grown bytes and
        // return Changed instead of erroring.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        atomic_write(&path, "one\n").unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let hash = hash_bytes(b"one\n");
        std::fs::write(&path, "one\ntwo\nthree\n").unwrap();
        let err = atomic_write_if_unchanged(&path, "two\n", Some(mtime), Some(hash), Some(10))
            .unwrap_err();
        assert!(err.contains("over the 10-byte cap"), "error was: {err}");
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_without_a_cap_reads_any_size() {
        // A caller whose load enforces no cap passes `None`: the
        // guard read then carries no size cap either, so a target
        // grown past every realistic cap still writes when it is
        // otherwise unchanged. The no-follow, nonblocking and
        // regular-file checks still apply.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        // Sixteen bytes: past the 10-byte cap the sibling test
        // refuses, so a capped guard read would error here.
        atomic_write(&path, "one\ntwo\nthree\n").unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let hash = hash_bytes(b"one\ntwo\nthree\n");
        assert!(atomic_write_if_unchanged(&path, "two\n", Some(mtime), Some(hash), None).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
        assert!(tmp_files(dir.path()).is_empty());
    }
}
