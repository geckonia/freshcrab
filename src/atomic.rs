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
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    // The tmp path is built from the target as a PathBuf, never
    // through `display()`: a non-UTF8 target keeps its exact bytes
    // in the tmp name instead of a lossy replacement. The base is
    // cloned per attempt — pushing onto one buffer would grow the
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
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot replace file {path:?}: {e}"));
    }
    // The rename already landed: a directory-fsync failure leaves
    // the file written but the rename's durability unconfirmed.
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
}
