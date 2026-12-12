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

/// Hash the bytes of a loaded file, for the guarded write below: a
/// change detector that does not depend on the filesystem clock.
pub(crate) fn hash_bytes(bytes: &[u8]) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// Write `text` to `path` atomically, but only when the target is unchanged
/// since the caller loaded it: the optimistic-concurrency write for a writer
/// that cannot hold the file lock. Two gates, both read after the tmp file is
/// written and fsynced, immediately before the rename, so the
/// check-then-write window is one read plus one rename, not the whole tmp
/// write: a concurrent save landing during the tmp write is still caught.
///
/// The check and the rename are still two separate operations: POSIX has no
/// compare-and-swap rename, so a concurrent save landing after the guard
/// check but before the rename is not caught and still overwrites. The
/// guard only narrows the window to one read plus one rename; it does not
/// close it. If a true guard is ever required, serialize the check plus
/// the rename under the queue lock file.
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
pub(crate) fn atomic_write_if_unchanged(
    path: &Path,
    text: &str,
    expected_mtime: Option<std::time::SystemTime>,
    expected_hash: Option<u64>,
) -> Result<bool, String> {
    let tmp = write_tmp_file(path, text)?;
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
    let (current_bytes, current_mtime) = match std::fs::File::open(path) {
        Ok(mut file) => {
            let mtime = match file.metadata().and_then(|m| m.modified()) {
                Ok(mtime) => Some(mtime),
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!("cannot read metadata for {path:?}: {e}"));
                }
            };
            let mut bytes = Vec::new();
            if let Err(e) = std::io::Read::read_to_end(&mut file, &mut bytes) {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("cannot read file {path:?}: {e}"));
            }
            (Some(bytes), mtime)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot read file {path:?}: {e}"));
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

    #[test]
    fn atomic_write_roundtrip_and_replace() {
        let dir = tempfile::TempDir::new().unwrap();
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

    // Non-UTF8 filenames cannot exist on macOS: APFS rejects
    // them with EILSEQ, so the roundtrip only runs where such
    // names exist (Linux CI).
    #[test]
    #[cfg(target_os = "linux")]
    fn atomic_write_roundtrip_with_non_utf8_path() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::TempDir::new().unwrap();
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
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir
            .path()
            .join("nope")
            .join(std::ffi::OsStr::from_bytes(b"config-\xff.yaml"));
        let err = atomic_write(&path, "kill_switch: true\n").unwrap_err();
        assert!(err.contains(r#"config-\xFF.yaml"#), "error was: {err}");
    }

    #[test]
    fn atomic_write_failure_leaves_no_tmp() {
        let dir = tempfile::TempDir::new().unwrap();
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
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("queue.json");
        atomic_write(&path, "one\n").unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let hash = hash_bytes(b"one\n");
        assert!(atomic_write_if_unchanged(&path, "two\n", Some(mtime), Some(hash)).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_refuses_when_changed_and_writes_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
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
        assert!(!atomic_write_if_unchanged(&path, "three\n", Some(mtime), Some(hash)).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_errors_on_unreadable_target() {
        let dir = tempfile::TempDir::new().unwrap();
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
        assert!(atomic_write_if_unchanged(&subdir, "two\n", Some(mtime), Some(hash)).is_err());
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_writes_when_the_target_was_absent() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("queue.json");
        assert!(atomic_write_if_unchanged(&path, "one\n", None, None).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\n");
        // ...but not when the file appeared after the load.
        assert!(!atomic_write_if_unchanged(&path, "two\n", None, None).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\n");
        assert!(tmp_files(dir.path()).is_empty());
    }
}
