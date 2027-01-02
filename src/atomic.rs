//! One atomic file write, shared by the config writer, the queue
//! store, and the budget ledger (observer): a unique tmp file in the
//! same directory (pid + nanoseconds, created with O_EXCL), fsync,
//! rename over the target, fsync the parent directory. The three
//! saves had the sequence written out three times with divergent
//! failure semantics; now there is one sequence, one tmp-name
//! construction, and one dir-fsync policy. The parent-directory
//! fsync is shared with the auth breaker's state removals, under
//! the same logged-not-error policy.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The mode a landed atomic write carries. `Preserve` keeps an
/// existing regular file's mode (the config writer rewrites a
/// user-owned file) and creates a new file `0600`. `Private`
/// always lands `0600`, tightening a state file an older
/// umask-default write left group/world-readable. The tmp file
/// is created `0600` and the contents are written under that
/// mode; the landed mode is set on the tmp file after the write
/// and before the rename, so a `Preserve` write briefly exposes
/// the tmp file at the existing file's wider mode, in the same
/// directory the landed file carries that mode in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModePolicy {
    #[cfg(test)]
    Preserve,
    Private,
}

/// The mode `policy` lands on `path`: `0600` for `Private` and
/// for a new file; the existing regular file's permission bits
/// for `Preserve`. A symlink target never lends its mode: the
/// rename replaces the link, and the landed file is new.
#[cfg(unix)]
fn landed_mode(path: &Path, policy: ModePolicy) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    if policy == ModePolicy::Private {
        return 0o600;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => meta.permissions().mode() & 0o777,
        _ => 0o600,
    }
}

/// Allocate a unique tmp file next to `path`, write `text` into it and fsync it,
/// and return the tmp path: the caller renames it (or removes it when the write
/// is refused). The tmp name is built from the target as a `PathBuf`, never
/// through `display()`: a non-UTF8 target keeps its exact bytes in the tmp
/// name instead of a lossy replacement. Any failure removes the tmp file
/// instead of leaving an orphan behind.
fn write_tmp_file(path: &Path, text: &str, policy: ModePolicy) -> Result<PathBuf, String> {
    write_open_tmp_file(path, text, policy).map(|(tmp, _)| tmp)
}

pub(crate) fn write_private_tmp_file(
    path: &Path,
    text: &str,
) -> Result<(PathBuf, std::fs::File), String> {
    write_open_tmp_file(path, text, ModePolicy::Private)
}

fn write_open_tmp_file(
    path: &Path,
    text: &str,
    policy: ModePolicy,
) -> Result<(PathBuf, std::fs::File), String> {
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
        #[cfg(test)]
        if COLLIDE_TMP_FILE.with_borrow_mut(|slot| slot.take_if(|target| target == path).is_some())
        {
            // Pre-create this attempt's tmp name so the
            // `create_new` open below collides exactly once.
            let _ = std::fs::File::create(&tmp);
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        match options.open(&tmp) {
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
    // Set the landed mode on the tmp file before the rename, so
    // the target never exists under the tmp's creation mode when
    // `Preserve` owes it a different one, and a `Private` write
    // tightens a legacy wider mode in the same rename.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = landed_mode(path, policy);
        if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(mode)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot set mode on file {tmp:?}: {e}"));
        }
    }
    #[cfg(not(unix))]
    let _ = policy;
    if let Err(e) = file.sync_all() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot fsync file {tmp:?}: {e}"));
    }
    Ok((tmp, file))
}

#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_RENAME: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    pub(crate) static FAIL_RENAME_SYNC: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    pub(crate) static COLLIDE_TMP_FILE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    pub(crate) static SWAP_TO_SYMLINK_AFTER_PRECHECK: std::cell::RefCell<Option<(PathBuf, PathBuf)>> = const { std::cell::RefCell::new(None) };
}

/// Test hook: replace the regular file at `path` with a symlink
/// to the armed target, at the point where the guarded read and
/// the no-follow write have passed their metadata pre-check and
/// are about to open. That is the swap the `O_NOFOLLOW` open
/// flags exist to refuse; without the hook the race window
/// between the pre-check and the open cannot be hit on demand.
#[cfg(test)]
fn swap_to_symlink_after_precheck(path: &Path) {
    if let Some((_, _target)) = SWAP_TO_SYMLINK_AFTER_PRECHECK
        .with_borrow_mut(|slot| slot.take_if(|(armed, _)| armed == path))
    {
        let _ = std::fs::remove_file(path);
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&_target, path);
    }
}

/// Fsync the parent directory of `path` after `action` it
/// ("replacing", "removing"), so the directory-entry change is
/// durable. A failure is logged, not an error: the change
/// already landed (`landed`: "file written", "file removed"),
/// only the durability of `durability` ("the rename", "the
/// removal") is unconfirmed. Reporting failure after the change
/// landed made the config writer exit 1 on a written config
/// and the queue save discard notifications for a landed save;
/// a removal caller likewise has nothing left to retry.
pub(crate) fn sync_parent_dir(path: &Path, action: &str, landed: &str, durability: &str) {
    sync_directory(path, action, landed, durability);
}

/// Rename a tmp file over `path` and fsync the parent directory. A
/// parent-directory fsync failure is logged, not an error: the rename already
/// landed and the file itself is fsynced, so the write succeeded, only the
/// rename's durability is unconfirmed. Reporting failure after the write
/// landed made the config writer exit 1 on a written config and the queue
/// save discard notifications for a landed save.
pub(crate) fn rename_tmp_file(tmp: &Path, path: &Path) -> Result<bool, String> {
    #[cfg(test)]
    FAIL_RENAME.with_borrow_mut(|target| {
        if target.as_deref() == Some(path) {
            *target = None;
            let _ = std::fs::remove_file(tmp);
        }
    });
    if let Err(e) = std::fs::rename(tmp, path) {
        let _ = std::fs::remove_file(tmp);
        return Err(format!("cannot replace file {path:?}: {e}"));
    }
    #[cfg(test)]
    if let Some(target) =
        FAIL_RENAME_SYNC.with_borrow_mut(|slot| slot.take_if(|target| target == path))
    {
        FAIL_DIR_SYNC.set(Some(target));
    }
    Ok(sync_parent(path))
}

/// Confirm the prior rename is durable in its parent directory.
#[must_use]
pub(crate) fn sync_parent(path: &Path) -> bool {
    sync_directory(path, "replacing", "file written", "the rename")
}

fn sync_directory(path: &Path, action: &str, landed: &str, durability: &str) -> bool {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    #[cfg(test)]
    let inject =
        FAIL_DIR_SYNC.with_borrow_mut(|slot| slot.take_if(|target| target == path).is_some());
    if let Err(e) = std::fs::File::open(parent).and_then(|dir| {
        #[cfg(test)]
        if inject {
            return Err(std::io::Error::other("injected directory sync failure"));
        }
        dir.sync_all()
    }) {
        eprintln!(
            "cannot fsync directory {parent:?} after {action} {path:?}: {e} ({landed}, durability of {durability} not confirmed)"
        );
        return false;
    }
    true
}

#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_DIR_SYNC: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Atomic write for daemon state: the landed file is always
/// `0600` on Unix, tightening a state file an older
/// umask-default write left wider — on write: a state file no
/// save has rewritten yet keeps its legacy mode until the next
/// save lands. State carries queue, ledger, handover, and
/// credential-fingerprint material no other local user needs.
pub fn atomic_write_private(path: &Path, text: &str) -> Result<(), String> {
    atomic_write_private_with_durability(path, text).map(|_| ())
}

/// `Ok(false)` means the rename landed but its directory sync failed.
pub(crate) fn atomic_write_private_with_durability(
    path: &Path,
    text: &str,
) -> Result<bool, String> {
    let tmp = write_tmp_file(path, text, ModePolicy::Private)?;
    rename_tmp_file(&tmp, path)
}

/// True when both paths provably name the same file
/// (device+inode on Unix): the rollback identity check,
/// so taking a publish back never removes a replacement
/// another writer landed meanwhile. Off Unix there is no
/// stable file identity in std, and equal bytes do not
/// establish one — a separately created identical copy is
/// a distinct record — so identity is unprovable and the
/// answer is false: callers refuse the removal instead
/// of deleting a file they cannot prove is theirs.
pub(crate) fn same_file_identity(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static REPLACE_DURING_ROLLBACK_READ: std::cell::RefCell<Option<(PathBuf, String)>> =
        const { std::cell::RefCell::new(None) };
    pub(crate) static REPLACE_DURING_ROLLBACK_READ_SUCCEEDED: std::cell::RefCell<Option<bool>> =
        const { std::cell::RefCell::new(None) };
}

/// Test hook: replace the file at `path` with a fresh file
/// carrying the armed bytes, between the rollback identity
/// check and its read — the replacement window the
/// post-read identity recheck exists to refuse.
#[cfg(test)]
fn replace_during_rollback_read(path: &Path) {
    if let Some((_, text)) = REPLACE_DURING_ROLLBACK_READ
        .with_borrow_mut(|slot| slot.take_if(|(armed, _)| armed == path))
    {
        let succeeded = std::fs::remove_file(path).is_ok() && std::fs::write(path, text).is_ok();
        REPLACE_DURING_ROLLBACK_READ_SUCCEEDED.set(Some(succeeded));
    }
}

/// Atomic write that refuses to replace an existing file: the
/// tmp file is hard-linked onto the target, so an existing
/// target (a claimed or completed handover, a planted symlink)
/// fails the link instead of being overwritten. The tmp name
/// is removed either way; the parent directory is fsynced on
/// success like the rename path.
pub(crate) fn atomic_write_private_exclusive(path: &Path, text: &str) -> Result<(), String> {
    let tmp = write_tmp_file(path, text, ModePolicy::Private)?;
    let linked = std::fs::hard_link(&tmp, path);
    match linked {
        Ok(()) => {
            if sync_parent(path) {
                let _ = std::fs::remove_file(&tmp);
                Ok(())
            } else {
                // The publish is not durable: take the file
                // back rather than report a handover a power
                // loss can silently unpublish beside a spawn
                // that already acted on it. Only the file
                // this call linked goes: a replacement (or an
                // in-place edit) landed meanwhile is another
                // writer's state, never rollback fodder. The
                // guard lock serializes the check-plus-remove
                // against guarded replacement writers, and
                // identity is rechecked after the bounded
                // read, so a replacement landing during the
                // read — old bytes on the open descriptor,
                // a new record at the path — is never the
                // file removed. A lock that cannot be taken
                // leaves the publish standing: unproven
                // ownership removes nothing.
                if let Ok(_guard) = guard_lock(path) {
                    let ours = same_file_identity(&tmp, path)
                        && {
                            #[cfg(test)]
                            replace_during_rollback_read(path);
                            // Guarded read: the pathname can
                            // change after the identity check,
                            // so the open itself must refuse a
                            // non-regular replacement instead
                            // of blocking on it. An error or a
                            // missing file is unproven
                            // ownership, never ours to remove.
                            matches!(
                                read_guarded_bytes_typed(path, Some(text.len() as u64)),
                                Ok(Some((standing, _))) if standing == text.as_bytes()
                            )
                        }
                        && same_file_identity(&tmp, path);
                    if ours {
                        let _ = std::fs::remove_file(path);
                        let _ = sync_parent(path);
                    }
                }
                let _ = std::fs::remove_file(&tmp);
                Err(format!(
                    "cannot write {} exclusively: directory sync failed",
                    path.display()
                ))
            }
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(format!("cannot write {} exclusively: {e}", path.display()))
        }
    }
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

/// Whether a state file is a regular file (a symlink to one
/// counts: the state readers follow it) or verified absent.
/// The only two answers an absence decision may act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilePresence {
    Regular,
    VerifiedAbsent,
}

/// Why a state file's presence refuses an absence decision:
/// present but not a regular file, present but not resolving
/// to one (a dangling symlink, a symlink loop), or presence
/// itself unverifiable. None of these is missing state.
#[derive(Debug)]
pub(crate) enum FilePresenceRefusal {
    NotRegular,
    Unresolvable,
    Unverifiable(std::io::Error),
}

/// The verified presence of the state file at `path`:
/// `try_exists` answers `false` for a dangling symlink, so an
/// existence check built on it reads present-but-unresolvable
/// state as missing and a later save overwrites it. Here only
/// a `NotFound` that also holds without following links is
/// verified absence; everything else present or unverifiable
/// refuses, and the caller names the file in its own error.
pub(crate) fn verified_file_presence(path: &Path) -> Result<FilePresence, FilePresenceRefusal> {
    match path.metadata() {
        Ok(meta) if meta.is_file() => Ok(FilePresence::Regular),
        Ok(_) => Err(FilePresenceRefusal::NotRegular),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FilePresence::VerifiedAbsent),
            Ok(_) => Err(FilePresenceRefusal::Unresolvable),
            Err(e) => Err(FilePresenceRefusal::Unverifiable(e)),
        },
        Err(e) if is_symlink_loop(&e) => Err(FilePresenceRefusal::Unresolvable),
        Err(e) => Err(FilePresenceRefusal::Unverifiable(e)),
    }
}

/// The verified presence of a shadow state file: like
/// [`verified_file_presence`], but a symlink never counts as
/// the file, even when it resolves to a regular one. A shadow
/// symlink aliasing the live file would report live state as
/// the preview (and a later shadow save would rename over the
/// link, silently forking from live bytes the preview never
/// owned), so the shadow readers refuse it the way the writer
/// seeding does. A dangling link or loop keeps the
/// `Unresolvable` refusal; a link to a regular file is
/// `NotRegular` — present, but not the shadow file itself.
pub(crate) fn verified_shadow_file_presence(
    path: &Path,
) -> Result<FilePresence, FilePresenceRefusal> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(FilePresence::Regular),
        Ok(meta) if meta.file_type().is_symlink() => match path.metadata() {
            Ok(_) => Err(FilePresenceRefusal::NotRegular),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || is_symlink_loop(&e) => {
                Err(FilePresenceRefusal::Unresolvable)
            }
            Err(e) => Err(FilePresenceRefusal::Unverifiable(e)),
        },
        Ok(_) => Err(FilePresenceRefusal::NotRegular),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FilePresence::VerifiedAbsent),
        Err(e) => Err(FilePresenceRefusal::Unverifiable(e)),
    }
}

/// The presence check for a state file at `path`, shadow-aware:
/// a shadow path gets the no-follow check, a live path the
/// following one (an operator-symlinked live ledger or queue
/// is legitimate configuration). One selector, so every
/// reader of a possibly-shadow store refuses an aliased
/// shadow the same way.
pub(crate) fn verified_state_file_presence(
    path: &Path,
) -> Result<FilePresence, FilePresenceRefusal> {
    if crate::dry_run::is_shadow_path(path) {
        verified_shadow_file_presence(path)
    } else {
        verified_file_presence(path)
    }
}

/// Whether `path` is present in any form, or its absence
/// cannot be verified: `symlink_metadata` does not follow
/// links, so a dangling symlink counts as present, and any
/// error other than NotFound leaves absence unproven. For
/// callers that fail safe on any presence at all, regular or
/// not (the auth-breaker restore).
pub(crate) fn present_or_unverifiable(path: &Path) -> bool {
    match path.symlink_metadata() {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Read a state file's text under a byte cap: the open is
/// nonblocking and the opened fd is re-validated as a regular
/// file before the bounded read, so a path swapped after a
/// presence check for a FIFO cannot block the read and a
/// swapped-in huge file cannot allocate past the cap. The
/// open follows links: an operator-symlinked live state file
/// is legitimate, and the checks apply to the opened file.
pub(crate) fn read_state_text_bounded(path: &Path, cap: u64) -> Result<String, std::io::Error> {
    use std::io::Read as _;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("cannot read file {path:?}: not a regular file"),
        ));
    }
    if opened.len() > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "cannot read file {path:?}: {} bytes, over the {cap}-byte cap",
                opened.len()
            ),
        ));
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "cannot read file {path:?}: {} bytes, over the {cap}-byte cap",
                bytes.len()
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("cannot read file {path:?}: not UTF-8"),
        )
    })
}

/// Write `bytes` to `path` in place, refusing a symlink or any
/// other non-regular file at `path`: the open carries
/// `O_NOFOLLOW` and `O_NONBLOCK`, and the opened fd is
/// re-validated with fstat before anything is truncated, so a
/// link planted where a regular file is expected (a checkout
/// entry a package controls) can never redirect the write
/// outside the directory the caller named. `O_NONBLOCK` keeps
/// a FIFO at `path` from blocking the open; it is inert on the
/// regular file the fstat check admits. A missing file is
/// created with the umask default mode, like `fs::write`; an
/// existing regular file keeps its mode and is truncated only
/// after the check. Not atomic and not fsynced: callers that
/// need a torn-write proof use the rename-based writes above.
/// This is for a scratch checkout whose commit re-reads the
/// tree on the same host, so the page cache is the handoff; a
/// crash loses the scratch directory either way and the write
/// is redone from its source, so per-file fsync would buy no
/// durability, only latency.
pub(crate) fn write_regular_file_no_follow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    // One error prefix for every write refusal below: the
    // caller surfaces it as-is instead of wrapping it in a
    // second "cannot write" layer.
    let not_regular = || format!("cannot write file {path:?}: not a regular file");
    let write_failed = |e: std::io::Error| format!("cannot write file {path:?}: {e}");
    // Pre-check like the guarded read: the steady-state
    // non-regular entry refuses with the same message the
    // fstat check gives, instead of the raw open error (a
    // FIFO open for write with no reader is ENXIO). The open
    // flags and fstat below cover an entry swapped in after
    // this check.
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && !metadata.is_file()
    {
        return Err(not_regular());
    }
    #[cfg(test)]
    swap_to_symlink_after_precheck(path);
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path).map_err(|e| {
        if is_symlink_loop(&e) {
            not_regular()
        } else {
            write_failed(e)
        }
    })?;
    let opened = file
        .metadata()
        .map_err(|e| format!("cannot read metadata for {path:?}: {e}"))?;
    if !opened.is_file() {
        return Err(not_regular());
    }
    file.set_len(0).map_err(write_failed)?;
    file.write_all(bytes).map_err(write_failed)?;
    Ok(())
}

/// FNV-1a 64-bit offset basis: the starting hash for
/// [`fnv1a_64`] and [`fnv1a_64_update`].
pub(crate) const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// Fold `bytes` into a running FNV-1a 64-bit hash. FNV-1a, not
/// std's `DefaultHasher`: std does not guarantee its hash
/// algorithm across releases, so a `DefaultHasher` value must
/// never be persisted — a toolchain bump would flip it and a
/// restored comparison (the auth breaker's credential
/// fingerprint, the review-queue classification fingerprint)
/// would read as changed. FNV-1a is fixed by its constants.
pub(crate) fn fnv1a_64_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// FNV-1a 64-bit of `bytes`: a stable hash for persisted
/// fingerprints (see [`fnv1a_64_update`]).
pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    fnv1a_64_update(FNV1A_64_OFFSET_BASIS, bytes)
}

/// Hash the bytes of a loaded file, for the guarded write below: a
/// change detector that does not depend on the filesystem clock.
/// The comparisons are in-process, but the hash is the stable
/// FNV-1a anyway: one hash for the crate, and no value that
/// silently flips if it is ever persisted.
pub(crate) fn hash_bytes(bytes: &[u8]) -> u64 {
    fnv1a_64(bytes)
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
/// A guarded read/write failure with its permanence typed at
/// the source: an over-cap or non-regular target is
/// permanent (waiting never makes it readable), every other
/// failure is transient. Callers classify by this flag,
/// never by matching the message.
#[derive(Debug)]
pub(crate) struct GuardedError {
    pub message: String,
    pub permanent: bool,
}

impl GuardedError {
    fn transient(message: String) -> Self {
        GuardedError {
            message,
            permanent: false,
        }
    }
    fn permanent(message: String) -> Self {
        GuardedError {
            message,
            permanent: true,
        }
    }
}

pub(crate) fn read_guarded_bytes(
    path: &Path,
    max_bytes: Option<u64>,
) -> Result<Option<(Vec<u8>, std::time::SystemTime)>, String> {
    read_guarded_bytes_typed(path, max_bytes).map_err(|e| e.message)
}

pub(crate) fn read_guarded_bytes_typed(
    path: &Path,
    max_bytes: Option<u64>,
) -> Result<Option<(Vec<u8>, std::time::SystemTime)>, GuardedError> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.is_file() {
            return Err(GuardedError::permanent(format!(
                "cannot read file {path:?}: not a regular file"
            )));
        }
        if max_bytes.is_some_and(|cap| metadata.len() > cap) {
            return Err(GuardedError::permanent(format!(
                "cannot read file {path:?}: {} bytes, over the {}-byte cap",
                metadata.len(),
                max_bytes.unwrap()
            )));
        }
    }
    #[cfg(test)]
    swap_to_symlink_after_precheck(path);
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
            return Err(GuardedError::permanent(format!(
                "cannot read file {path:?}: not a regular file"
            )));
        }
        Err(e) => {
            return Err(GuardedError::transient(format!(
                "cannot read file {path:?}: {e}"
            )));
        }
    };
    let opened = file
        .metadata()
        .map_err(|e| GuardedError::transient(format!("cannot read metadata for {path:?}: {e}")))?;
    if !opened.is_file() {
        return Err(GuardedError::permanent(format!(
            "cannot read file {path:?}: not a regular file"
        )));
    }
    if let Some(cap) = max_bytes
        && opened.len() > cap
    {
        return Err(GuardedError::permanent(format!(
            "cannot read file {path:?}: {} bytes, over the {cap}-byte cap",
            opened.len()
        )));
    }
    let mtime = opened
        .modified()
        .map_err(|e| GuardedError::transient(format!("cannot read metadata for {path:?}: {e}")))?;
    let mut bytes = Vec::new();
    {
        use std::io::Read as _;
        match max_bytes {
            Some(cap) => file.take(cap.saturating_add(1)).read_to_end(&mut bytes),
            None => file.read_to_end(&mut bytes),
        }
        .map_err(|e| GuardedError::transient(format!("cannot read file {path:?}: {e}")))?;
    }
    if let Some(cap) = max_bytes
        && bytes.len() as u64 > cap
    {
        return Err(GuardedError::permanent(format!(
            "cannot read file {path:?}: {} bytes, over the {cap}-byte cap",
            bytes.len()
        )));
    }
    Ok(Some((bytes, mtime)))
}

/// Guard-lock retry bound for the guarded write below: only a
/// lock held for the whole budget errors.
const GUARD_LOCK_RETRY_ATTEMPTS: usize = 50;
const GUARD_LOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

/// Further guard-lock windows retried after the first times out:
/// six windows in total, about three seconds. Each window is a
/// fresh run at the same lock, so a holder delayed past one window
/// by scheduling or a slow fsync does not fail the write — the
/// next window acquires once it releases. A lock held for the
/// whole budget is a genuinely wedged holder, and only then does
/// the acquisition error.
const GUARD_TIMEOUT_RETRY_ATTEMPTS: usize = 5;

/// Total guard-lock attempts across the whole retry budget: six
/// windows of fifty, the number the timeout error reports and the
/// budget test counts.
const GUARD_LOCK_TOTAL_ATTEMPTS: usize =
    (GUARD_TIMEOUT_RETRY_ATTEMPTS + 1) * GUARD_LOCK_RETRY_ATTEMPTS;

/// Open the lock file at `path`, creating it `0600` on Unix: a
/// lock file holds an flock and no contents, and it sits beside
/// state no other local user needs to see. The mode applies at
/// creation; a lock file an older umask-default open left wider
/// keeps its mode until it is removed and recreated. The open
/// never truncates: the file is locked, not written.
pub(crate) fn open_lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    // No-follow, nonblocking, regular-file only, like the
    // guarded lock path: a FIFO planted at a lock path must
    // refuse at once instead of hanging startup on a blocking
    // write-only open, and a symlink must never lend its
    // target as the lock another writer could swap or share.
    // `O_NONBLOCK` is inert on the regular file the fstat
    // check admits.
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("lock file {path:?} is not a regular file"),
        ));
    }
    Ok(file)
}

/// Take an exclusive flock on `file`, retrying `WouldBlock`
/// up to `retries` times `delay` apart: `on_would_block` runs
/// on every `WouldBlock` the budget counts, and `sleep` runs
/// only before a retry. The terminal `WouldBlock` (budget
/// exhausted) errors without the hook unless
/// `hook_on_terminal` — the guard lock's budget test counts
/// every observed `WouldBlock`, the writer locks count only
/// retried ones — and never sleeps: there is no retry to
/// sleep before. Any other error returns at once. The one
/// flock retry loop for the guard, queue and ledger locks;
/// callers keep their own error wording.
fn try_lock_exclusive_with_retry(
    file: &std::fs::File,
    retries: u32,
    delay: std::time::Duration,
    hook_on_terminal: bool,
    on_would_block: &mut dyn FnMut(),
    sleep: &mut dyn FnMut(std::time::Duration),
) -> std::io::Result<()> {
    let mut attempt = 0;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if attempt < retries => {
                attempt += 1;
                on_would_block();
                sleep(delay);
            }
            Err(e @ std::fs::TryLockError::WouldBlock) if hook_on_terminal => {
                on_would_block();
                return Err(e.into());
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// `path` with `suffix` appended to the whole path (never through
/// `display()`, so non-UTF8 bytes survive): the one lock-path
/// derivation for queue (`{path}.lock`), ledger shadow and guard
/// (`{path}.guard.lock`) sidecars.
pub(crate) fn suffixed_path(path: &Path, suffix: &str) -> PathBuf {
    let mut out = path.as_os_str().to_os_string();
    out.push(suffix);
    PathBuf::from(out)
}

/// Why [`writer_lock`] failed: opening the sidecar vs taking the
/// flock. Callers keep their own error wording per phase.
#[derive(Debug)]
pub(crate) enum WriterLockError {
    Open {
        lock_path: PathBuf,
        source: std::io::Error,
    },
    Lock {
        lock_path: PathBuf,
        source: std::io::Error,
    },
}

impl std::fmt::Display for WriterLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Phase and lock path, not just the OS error: callers
        // that format this directly (the Repology limiter)
        // would otherwise drop both.
        match self {
            WriterLockError::Open { lock_path, source } => {
                write!(f, "cannot open lock file {}: {source}", lock_path.display())
            }
            WriterLockError::Lock { lock_path, source } => {
                write!(f, "cannot lock lock file {}: {source}", lock_path.display())
            }
        }
    }
}

/// Take the writer lock for `path`: open `suffixed_path(path, suffix)`
/// and flock it, retrying `WouldBlock` up to `attempts` times
/// `delay` apart through `hook`/`sleep` (see
/// `try_lock_exclusive_with_retry` for hook-on-terminal semantics).
/// The one open+retry sequence for queue, ledger-shadow and guard
/// locks; budgets differ per caller (queue/ledger 50, guard six
/// 50-windows) and stay parameters.
pub(crate) fn writer_lock(
    path: &Path,
    suffix: &str,
    attempts: u32,
    delay: std::time::Duration,
    hook_on_terminal: bool,
    hook: &mut dyn FnMut(),
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<std::fs::File, WriterLockError> {
    let lock_path = suffixed_path(path, suffix);
    let file = open_lock_file(&lock_path).map_err(|source| WriterLockError::Open {
        lock_path: lock_path.clone(),
        source,
    })?;
    try_lock_exclusive_with_retry(&file, attempts, delay, hook_on_terminal, hook, sleep)
        .map_err(|source| WriterLockError::Lock { lock_path, source })?;
    Ok(file)
}

/// Open the lock file at `path` and take it exclusively, waiting
/// indefinitely: try first, run `on_wait` once if contended, then
/// block. Any other try-lock error falls through to the blocking
/// lock, which surfaces a real failure itself. The Repology
/// blocking-lock policy, spelled once.
pub(crate) fn blocking_lock(
    path: &Path,
    on_wait: &mut dyn FnMut(),
) -> Result<std::fs::File, WriterLockError> {
    let file = open_lock_file(path).map_err(|source| WriterLockError::Open {
        lock_path: path.to_path_buf(),
        source,
    })?;
    match file.try_lock() {
        Ok(()) => return Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => on_wait(),
        Err(_) => {}
    }
    file.lock().map_err(|source| WriterLockError::Lock {
        lock_path: path.to_path_buf(),
        source,
    })?;
    Ok(file)
}

/// Take the exclusive compare-and-replace lock for `path`, holding it
/// until the returned `File` is dropped. A lock held past one retry
/// window is retried, not an error: a scheduling delay under load
/// can hold it for the whole 50 x 10 ms window, and that delay is
/// transient — the write it guards has not failed. Only a lock held
/// for the whole retry budget (`GUARD_TIMEOUT_RETRY_ATTEMPTS`
/// further windows) errors, and the caller must not treat that as
/// "the file changed" and retry silently.
pub(crate) fn guard_lock(path: &Path) -> Result<std::fs::File, String> {
    guard_lock_with_retry_hook(path, &mut || {}, &mut std::thread::sleep)
}

/// Take the exclusive compare-and-replace lock for `path`, calling
/// `on_would_block` on every `WouldBlock` before sleeping for the next
/// attempt, and sleeping through `sleep`. Production callers pass a
/// no-op hook and the real sleeper through `guard_lock`; tests inject
/// a hook that drives the contention deterministically instead of
/// depending on a scheduling window, and a no-wait sleeper so
/// exhausting the retry budget does not sleep through it in real time.
fn guard_lock_with_retry_hook(
    path: &Path,
    on_would_block: &mut dyn FnMut(),
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<std::fs::File, String> {
    // A timeout is transient, not a failure: a scheduling delay
    // under load can hold the lock for a whole window, so the
    // acquisition retries across further windows on the same lock
    // file. Only a lock held for the whole budget errors. The
    // budget is GUARD_LOCK_TOTAL_ATTEMPTS tries; the hook runs
    // on every WouldBlock, the terminal one included. The guard
    // sidecar is `{path}.guard.lock`, distinct from the queue
    // `{path}.lock` the daemon holds while it owns the queue.
    writer_lock(
        path,
        ".guard.lock",
        (GUARD_LOCK_TOTAL_ATTEMPTS - 1) as u32,
        GUARD_LOCK_RETRY_DELAY,
        true,
        on_would_block,
        sleep,
    )
    .map_err(|e| match e {
        WriterLockError::Open { lock_path, source } => format!(
            "cannot write {}: cannot open guard lock {lock_path:?}: {source}",
            path.display()
        ),
        WriterLockError::Lock { lock_path, source }
            if source.kind() == std::io::ErrorKind::WouldBlock =>
        {
            format!(
                "cannot write {}: guard lock {lock_path:?} still held after {GUARD_LOCK_TOTAL_ATTEMPTS} attempts",
                path.display()
            )
        }
        WriterLockError::Lock { lock_path, source } => format!(
            "cannot write {}: cannot lock guard lock {lock_path:?}: {source}",
            path.display()
        ),
    })
}

/// Write `text` to `path` atomically only if the target is unchanged
/// since the caller loaded it: optimistic concurrency for a writer
/// that cannot hold the file lock. Both gates (mtime and hash) are
/// read after the tmp file is written and fsynced, immediately before
/// rename, under the compare-and-replace guard lock
/// (`{path}.guard.lock`), so no second writer lands between check and
/// rename. The hash is the reliable gate: back-to-back writes can
/// share one mtime tick. Returns `Ok(true)` when the write landed,
/// `Ok(false)` when the target changed (tmp removed, nothing written,
/// caller reloads and retries). A missing target counts as changed
/// when `expected_mtime` is `Some`; when both expectations are `None`
/// it must still be missing. The guard read uses the bounded reader's
/// checks (no-follow, nonblocking, regular-file, `max_bytes` cap);
/// each caller passes its load's cap, or `None` when its load
/// enforces none. Lands `0600` (see [`atomic_write_private`]), so
/// the guarded state writers (queue, ledger, handover) tighten a
/// legacy wider mode on save.
pub(crate) fn atomic_write_if_unchanged_private(
    path: &Path,
    text: &str,
    expected_mtime: Option<std::time::SystemTime>,
    expected_hash: Option<u64>,
    max_bytes: Option<u64>,
) -> Result<bool, String> {
    atomic_write_if_unchanged_private_typed(path, text, expected_mtime, expected_hash, max_bytes)
        .map_err(|e| e.message)
}

/// [`atomic_write_if_unchanged_private`] with the failure's
/// permanence typed (see [`GuardedError`]).
pub(crate) fn atomic_write_if_unchanged_private_typed(
    path: &Path,
    text: &str,
    expected_mtime: Option<std::time::SystemTime>,
    expected_hash: Option<u64>,
    max_bytes: Option<u64>,
) -> Result<bool, GuardedError> {
    atomic_write_if_unchanged_with_hooks_private(
        path,
        text,
        expected_mtime,
        expected_hash,
        max_bytes,
        guard_lock,
        |_| {},
    )
    .map(|outcome| outcome != GuardedWrite::Changed)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GuardedWrite {
    Changed,
    Renamed,
    Durable,
}

pub(crate) fn atomic_write_guarded_private(
    path: &Path,
    text: &str,
    expected_mtime: Option<std::time::SystemTime>,
    expected_hash: Option<u64>,
    max_bytes: Option<u64>,
) -> Result<GuardedWrite, String> {
    atomic_write_if_unchanged_with_hooks_private(
        path,
        text,
        expected_mtime,
        expected_hash,
        max_bytes,
        guard_lock,
        |_| {},
    )
    .map_err(|e| e.message)
}

/// [`atomic_write_if_unchanged_private`] with test hooks: tests
/// inject a no-wait guard to exercise the retry budget.
/// `before_rename` runs only after a successful comparison, under the guard.
pub(crate) fn atomic_write_if_unchanged_with_hooks_private(
    path: &Path,
    text: &str,
    expected_mtime: Option<std::time::SystemTime>,
    expected_hash: Option<u64>,
    max_bytes: Option<u64>,
    lock: impl FnOnce(&Path) -> Result<std::fs::File, String>,
    before_rename: impl FnOnce(Option<&[u8]>),
) -> Result<GuardedWrite, GuardedError> {
    let tmp = write_tmp_file(path, text, ModePolicy::Private).map_err(GuardedError::transient)?;
    // The guard lock serializes check-plus-rename across writers: the
    // tmp write happens first (outside the lock, so a slow fsync does
    // not block other writers), then the guard read, the mtime/hash
    // comparison, and the rename all run while the lock is held. Two
    // writers can no longer both observe the same starting version and
    // both return Written. The lock is dropped at the end of the
    // function, after the rename.
    let _guard = lock(path)
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
        .map_err(GuardedError::transient)?;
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
    let (current_bytes, current_mtime) = match read_guarded_bytes_typed(path, max_bytes) {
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
        return Ok(GuardedWrite::Changed);
    }
    before_rename(current_bytes.as_deref());
    rename_tmp_file(&tmp, path)
        .map(|synced| {
            if synced {
                GuardedWrite::Durable
            } else {
                GuardedWrite::Renamed
            }
        })
        .map_err(GuardedError::transient)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mode-preserving atomic write, test-only: production
    /// state writers use `atomic_write_private` (always 0600).
    fn atomic_write(path: &Path, text: &str) -> Result<(), String> {
        let tmp = write_tmp_file(path, text, ModePolicy::Preserve)?;
        rename_tmp_file(&tmp, path).map(|_| ())
    }

    #[test]
    fn exclusive_write_refuses_and_removes_on_directory_sync_failure() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("handover.json");
        FAIL_DIR_SYNC.set(Some(path.clone()));
        assert!(atomic_write_private_exclusive(&path, "{}\n").is_err());
        // Off Unix the rollback cannot prove the standing
        // file is the one it linked, so it removes nothing.
        #[cfg(unix)]
        assert!(!path.exists(), "unconfirmed publish left standing");
        #[cfg(not(unix))]
        assert!(path.exists(), "unprovable rollback removed the file");
        let _ = std::fs::remove_file(&path);
        // A standing file refuses the exclusive write whole.
        std::fs::write(&path, "standing\n").unwrap();
        assert!(atomic_write_private_exclusive(&path, "new\n").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "standing\n");
    }

    #[test]
    fn same_file_identity_needs_the_same_file_not_equal_bytes() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let a = dir.path().join("a");
        let copy = dir.path().join("copy");
        let link = dir.path().join("link");
        std::fs::write(&a, "same bytes\n").unwrap();
        std::fs::write(&copy, "same bytes\n").unwrap();
        std::fs::hard_link(&a, &link).unwrap();
        assert!(
            !same_file_identity(&a, &copy),
            "identical copy read as the same file"
        );
        #[cfg(unix)]
        assert!(same_file_identity(&a, &link), "hard link not recognised");
        #[cfg(not(unix))]
        assert!(
            !same_file_identity(&a, &link),
            "identity claimed where it cannot be proved"
        );
    }

    #[cfg(unix)]
    #[test]
    fn exclusive_rollback_never_removes_a_replacement_landed_during_the_read() {
        // The replacement carries identical bytes at a new
        // inode, landing between the identity check and
        // the read: only the post-read recheck keeps the
        // rollback from removing the new record.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("handover.json");
        FAIL_DIR_SYNC.set(Some(path.clone()));
        REPLACE_DURING_ROLLBACK_READ.set(Some((path.clone(), "{}\n".to_string())));
        assert!(atomic_write_private_exclusive(&path, "{}\n").is_err());
        // The replacement carries identical bytes, so the
        // standing contents alone prove nothing: the armed
        // slot must have been consumed and the replacement
        // write must have succeeded, or the hook never ran
        // and this case exercised no replacement at all.
        assert!(
            REPLACE_DURING_ROLLBACK_READ.with_borrow(|slot| slot.is_none()),
            "replacement hook never ran"
        );
        assert_eq!(
            REPLACE_DURING_ROLLBACK_READ_SUCCEEDED.take(),
            Some(true),
            "replacement write did not succeed"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{}\n",
            "rollback removed the replacement record"
        );
    }

    #[test]
    fn directory_sync_injection_consumed_on_open_failure() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let parent = dir.path().join("missing");
        let path = parent.join("file");
        FAIL_DIR_SYNC.set(Some(path.clone()));
        assert!(!sync_parent(&path));
        std::fs::create_dir(parent).unwrap();
        assert!(sync_parent(&path));
    }

    fn tmp_files(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "tmp"))
            .collect()
    }

    #[test]
    fn injected_rename_failure_with_missing_tmp_returns_an_error() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue");
        std::fs::write(&path, "committed").unwrap();
        FAIL_RENAME.set(Some(path.clone()));
        assert!(rename_tmp_file(&dir.path().join("missing.tmp"), &path).is_err());
        assert!(FAIL_RENAME.take().is_none());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "committed");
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
            if atomic_write_if_unchanged_private(path, text, Some(mtime), Some(hash), cap)? {
                return Ok(());
            }
            *conflicts += 1;
        }
        Err("conflict budget exhausted".into())
    }

    /// Whether a guarded-write error is the guard-lock retry budget
    /// running out: the lock was held for the whole budget (six
    /// 50 x 10 ms windows, 300 attempts). A scheduling delay can hold
    /// it that long under load, so the benchmark treats a timeout as
    /// diagnostic, never asserted: a timed-out write is dropped,
    /// never half landed, and the no-lost-spend assertions still hold.
    fn is_guard_lock_timeout(error: &str) -> bool {
        error.ends_with(&format!(
            "still held after {GUARD_LOCK_TOTAL_ATTEMPTS} attempts"
        ))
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
            // the retry budget (six 50 x 10 ms windows) offers no
            // fairness or filesystem-latency guarantee, so a timeout
            // can land on a correct run at any concurrency. What the
            // benchmark asserts is persistence of acknowledged
            // writes: every write that returned success landed, and
            // no failed write did. The zero-timeout expectation lives
            // in `guard_lock_waiter_acquires_when_holder_releases_inside_window`,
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
        let acquired = guard_lock_with_retry_hook(
            &path,
            &mut || {
                if holder.take().is_some() {
                    released = true;
                }
            },
            &mut |_| {},
        );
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
    fn flock_retry_terminal_hook_does_not_sleep() {
        // Zero retries: the terminal WouldBlock still runs the
        // hook (contention accounting) but must not sleep --
        // there is no retry to sleep before.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("state");
        let _holder = guard_lock(&path).unwrap();
        let file = open_lock_file(&suffixed_path(&path, ".guard.lock")).unwrap();
        let mut hooks = 0;
        let mut sleeps = 0;
        let result = try_lock_exclusive_with_retry(
            &file,
            0,
            std::time::Duration::from_millis(10),
            true,
            &mut || hooks += 1,
            &mut |_| sleeps += 1,
        );
        assert!(result.is_err());
        assert_eq!(hooks, 1);
        assert_eq!(sleeps, 0);
        // Exhausted retries sleep once per retry, never after
        // the terminal attempt.
        let mut hooks = 0;
        let mut sleeps = 0;
        let result = try_lock_exclusive_with_retry(
            &file,
            2,
            std::time::Duration::from_millis(10),
            true,
            &mut || hooks += 1,
            &mut |_| sleeps += 1,
        );
        assert!(result.is_err());
        assert_eq!(hooks, 3);
        assert_eq!(sleeps, 2);
    }

    #[test]
    fn file_lock_semantics_shared_exclusive_try_unlock_and_drop() {
        // The lock contract every writer relies on, through
        // independent opens of one lock file: shared holds
        // coexist and exclude an exclusive try, an exclusive
        // hold excludes shared and exclusive tries with
        // `WouldBlock`, and both `unlock` and drop release.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("writer.lock");
        let shared = open_lock_file(&path).unwrap();
        shared.lock_shared().unwrap();
        let shared2 = open_lock_file(&path).unwrap();
        shared2.try_lock_shared().unwrap();
        let probe = open_lock_file(&path).unwrap();
        assert!(matches!(
            probe.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(shared);
        drop(shared2);
        // A forked child can hold an inherited descriptor for
        // its fork-to-exec window, so poll briefly for a
        // release instead of asserting it is instant.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match probe.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("exclusive lock not acquirable after shared drop: {e}"),
            }
        }
        let other = open_lock_file(&path).unwrap();
        assert!(matches!(
            other.try_lock_shared(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        assert!(matches!(
            other.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        probe.unlock().unwrap();
        other.try_lock().unwrap();
        drop(other);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match probe.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("exclusive lock not acquirable after holder drop: {e}"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn verified_file_presence_distinguishes_absent_from_dangling() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        assert_eq!(
            verified_file_presence(&missing).unwrap(),
            FilePresence::VerifiedAbsent
        );
        assert!(!present_or_unverifiable(&missing));
        let regular = dir.path().join("state.json");
        std::fs::write(&regular, "{}").unwrap();
        assert_eq!(
            verified_file_presence(&regular).unwrap(),
            FilePresence::Regular
        );
        // A symlink to a regular file is the state file: the
        // readers follow it.
        let linked = dir.path().join("linked.json");
        std::os::unix::fs::symlink(&regular, &linked).unwrap();
        assert_eq!(
            verified_file_presence(&linked).unwrap(),
            FilePresence::Regular
        );
        // A dangling symlink and a symlink loop are present
        // state that does not resolve, never verified absence.
        let dangling = dir.path().join("dangling.json");
        std::os::unix::fs::symlink(&missing, &dangling).unwrap();
        assert!(matches!(
            verified_file_presence(&dangling),
            Err(FilePresenceRefusal::Unresolvable)
        ));
        assert!(present_or_unverifiable(&dangling));
        let looped = dir.path().join("loop.json");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        assert!(matches!(
            verified_file_presence(&looped),
            Err(FilePresenceRefusal::Unresolvable)
        ));
        // A directory is present and not a regular file.
        assert!(matches!(
            verified_file_presence(dir.path()),
            Err(FilePresenceRefusal::NotRegular)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn shadow_presence_refuses_a_symlink_to_a_regular_file() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("budget.json");
        std::fs::write(&live, "{}").unwrap();
        let shadow = dir.path().join("budget.json.dry-run");
        // A shadow symlink to the live file: the following
        // check reads it as regular, the shadow check refuses.
        std::os::unix::fs::symlink(&live, &shadow).unwrap();
        assert_eq!(
            verified_file_presence(&shadow).unwrap(),
            FilePresence::Regular
        );
        assert!(matches!(
            verified_shadow_file_presence(&shadow),
            Err(FilePresenceRefusal::NotRegular)
        ));
        assert!(matches!(
            verified_state_file_presence(&shadow),
            Err(FilePresenceRefusal::NotRegular)
        ));
        // The live path keeps the following check.
        let linked_live = dir.path().join("linked.json");
        std::os::unix::fs::symlink(&live, &linked_live).unwrap();
        assert_eq!(
            verified_state_file_presence(&linked_live).unwrap(),
            FilePresence::Regular
        );
        // Dangling shadow keeps the unresolvable refusal, and
        // a missing shadow is verified absence.
        std::fs::remove_file(&shadow).unwrap();
        std::os::unix::fs::symlink(dir.path().join("gone.json"), &shadow).unwrap();
        assert!(matches!(
            verified_shadow_file_presence(&shadow),
            Err(FilePresenceRefusal::Unresolvable)
        ));
        std::fs::remove_file(&shadow).unwrap();
        assert_eq!(
            verified_shadow_file_presence(&shadow).unwrap(),
            FilePresence::VerifiedAbsent
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_lock_file_refuses_fifo_and_symlink_without_hanging() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let fifo = dir.path().join("writer.lock");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(
            open_lock_file(&fifo).is_err(),
            "a FIFO lock path refuses instead of blocking the open"
        );
        let target = dir.path().join("target");
        std::fs::write(&target, "not a lock\n").unwrap();
        let linked = dir.path().join("linked.lock");
        std::os::unix::fs::symlink(&target, &linked).unwrap();
        assert!(
            open_lock_file(&linked).is_err(),
            "a symlinked lock path is never followed"
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "not a lock\n");
        // A plain lock path still opens and locks.
        let plain = dir.path().join("plain.lock");
        let file = open_lock_file(&plain).unwrap();
        assert!(file.metadata().unwrap().is_file());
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

    #[cfg(unix)]
    #[test]
    fn atomic_write_new_file_is_private_and_replace_preserves_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("state.json");
        atomic_write(&path, "one\n").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        atomic_write(&path, "two\n").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        atomic_write(&path, "three\n").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_private_tightens_a_wider_existing_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        std::fs::write(&path, "one\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        atomic_write_private(&path, "two\n").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // The guarded private write tightens the same way.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (bytes, mtime) = read_guarded_bytes(&path, None).unwrap().unwrap();
        assert!(
            atomic_write_if_unchanged_private(
                &path,
                "three\n",
                Some(mtime),
                Some(hash_bytes(&bytes)),
                None
            )
            .unwrap()
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_over_a_symlink_lands_private_not_the_link_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_support::test_tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, "one\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        atomic_write(&link, "two\n").unwrap();
        assert_eq!(
            std::fs::metadata(&link).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "one\n");
    }

    #[cfg(unix)]
    #[test]
    fn write_regular_file_no_follow_refuses_a_symlink() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "original\n").unwrap();
        let link = dir.path().join("pkg.changes");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let err = write_regular_file_no_follow(&link, b"attacker bytes\n").unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "original\n");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link itself stays in place for the caller to refuse on"
        );
    }

    #[test]
    fn write_regular_file_no_follow_creates_and_truncates() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("pkg.spec");
        write_regular_file_no_follow(&path, b"longer contents\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"longer contents\n");
        write_regular_file_no_follow(&path, b"short\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"short\n");
    }

    #[cfg(unix)]
    #[test]
    fn write_regular_file_no_follow_preserves_existing_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("pkg.spec");
        // Modes neither the umask default nor the private
        // atomic write's 0600: a checkout file's mode (an
        // executable script, a group-readable spec) survives
        // the in-place truncation instead of being reset.
        for mode in [0o751, 0o640] {
            std::fs::write(&path, "longer contents\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            write_regular_file_no_follow(&path, b"short\n").unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"short\n");
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                mode,
                "existing mode {mode:o} must survive truncation"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_regular_file_no_follow_refuses_a_fifo() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let fifo = dir.path().join("pkg.changes");
        // mkfifo has no safe std wrapper; the coreutils
        // binary is the test fixture, like the guarded-write
        // FIFO test below.
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        let err = write_regular_file_no_follow(&fifo, b"bytes\n").unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn atomic_write_if_unchanged_serializes_overlapping_writers() {
        // Finding 2: the guard check and the rename were separate,
        // so two overlapping writers could both observe the same
        // starting version, both return Written, and lose one
        // write. The guard lock serializes check-plus-rename, so
        // exactly one writer wins each round and the loser sees
        // the change. The guarded write itself retries a guard-lock
        // timeout across further windows: under load a scheduling
        // delay can hold the lock for a whole 50 x 10 ms window,
        // and that delay is not a lost write — retrying with the
        // same expected version isolates it from the one-winner
        // assertion without weakening it.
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
                    atomic_write_if_unchanged_private(&path, &text, Some(mtime), Some(hash), None)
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
        // Pins the retry in the production guarded write: a holder
        // that keeps the guard past one full 50 x 10 ms window must
        // not fail the write — the acquisition retries across
        // further windows and lands once the holder releases. No
        // sleep as the mechanism: the holder releases only when the
        // retry hook observes the first `WouldBlock` after one full
        // window, so the release is synchronized with the write
        // having burned a whole window. Asserting the hook ran past
        // one full window proves the write actually retried instead
        // of succeeding on its first window. The sleeper is a no-op:
        // the window is still burned in real `WouldBlock`s against
        // the held lock; only the 10 ms backoffs are skipped.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("ledger.json");
        std::fs::write(&path, "v0").unwrap();
        let (current_bytes, mtime) = read_guarded_bytes(&path, None).unwrap().unwrap();
        let hash = hash_bytes(&current_bytes);
        // The holder is local: the write is an independent open of
        // the same guard lock, so it contends with the held guard
        // in this thread, with no holder thread or channel needed
        // to order the hold.
        let mut holder = Some(guard_lock(&path).unwrap());
        let mut would_blocks = 0usize;
        let mut release_on_second_window = || {
            would_blocks += 1;
            if would_blocks == GUARD_LOCK_RETRY_ATTEMPTS + 1 {
                drop(holder.take());
            }
        };
        assert!(
            atomic_write_if_unchanged_with_hooks_private(
                &path,
                "v1",
                Some(mtime),
                Some(hash),
                None,
                |path| guard_lock_with_retry_hook(path, &mut release_on_second_window, &mut |_| {}),
                |_| {},
            )
            .unwrap()
                == GuardedWrite::Durable,
            "guarded write must win once the holder releases"
        );
        assert!(
            would_blocks > GUARD_LOCK_RETRY_ATTEMPTS,
            "retry hook must have run past one full window: the write never observed a timeout, so the test proved nothing about retries"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "v1");
    }

    #[test]
    fn guard_timeout_errors_only_after_the_retry_budget() {
        // The other side of the retry: a holder that never releases
        // still errors, but only after the whole budget is burned —
        // a single window's delay is transient, a lock held for the
        // budget is a wedged holder. The hook counts every
        // `WouldBlock`, so the count pins the budget: the error must
        // arrive after exactly the budgeted attempts. On single-window code
        // this fails — the error arrives after 50 attempts, not 300.
        // The sleeper is a no-op: the 300 `WouldBlock`s are real
        // (the holder genuinely holds the lock for the whole budget),
        // only the 10 ms backoffs are skipped, so the test pins the
        // exact attempt count and terminal error without waiting
        // through the 300 x 10 ms budget in real time.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("ledger.json");
        std::fs::write(&path, "v0").unwrap();
        let (current_bytes, mtime) = read_guarded_bytes(&path, None).unwrap().unwrap();
        let hash = hash_bytes(&current_bytes);
        let _holder = guard_lock(&path).unwrap();
        let mut would_blocks = 0usize;
        let mut count_would_block = || would_blocks += 1;
        let err = atomic_write_if_unchanged_with_hooks_private(
            &path,
            "v1",
            Some(mtime),
            Some(hash),
            None,
            |path| guard_lock_with_retry_hook(path, &mut count_would_block, &mut |_| {}),
            |_| {},
        )
        .unwrap_err();
        assert!(
            is_guard_lock_timeout(&err.message),
            "expected a guard timeout after the retry budget, got: {}",
            err.message
        );
        assert_eq!(
            would_blocks, GUARD_LOCK_TOTAL_ATTEMPTS,
            "the error must arrive after the whole retry budget, not one window"
        );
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
            atomic_write_if_unchanged_private(&path, "two\n", Some(mtime), Some(hash), Some(1024))
                .unwrap()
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
            !atomic_write_if_unchanged_private(
                &path,
                "three\n",
                Some(mtime),
                Some(hash),
                Some(1024)
            )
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
        // only a missing target counts as changed. An `.ok()`
        // mapping would return `Changed` here and the caller
        // would retry.
        let subdir = dir.path().join("unreadable");
        std::fs::create_dir(&subdir).unwrap();
        assert!(
            atomic_write_if_unchanged_private(
                &subdir,
                "two\n",
                Some(mtime),
                Some(hash),
                Some(1024)
            )
            .is_err()
        );
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn atomic_write_if_unchanged_writes_when_the_target_was_absent() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        assert!(atomic_write_if_unchanged_private(&path, "one\n", None, None, Some(1024)).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\n");
        // ...but not when the file appeared after the load.
        assert!(
            !atomic_write_if_unchanged_private(&path, "two\n", None, None, Some(1024)).unwrap()
        );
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
        let err =
            atomic_write_if_unchanged_private(&link, "two\n", Some(mtime), Some(hash), Some(1024))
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
        // hanging. Without the guard this test would hang.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        // `mkfifo` has no safe std wrapper; the coreutils
        // binary is the way the live-executor tests make one.
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        let err =
            atomic_write_if_unchanged_private(&path, "two\n", None, None, Some(1024)).unwrap_err();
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
        let err =
            atomic_write_if_unchanged_private(&path, "two\n", Some(mtime), Some(hash), Some(10))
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
        assert!(
            atomic_write_if_unchanged_private(&path, "two\n", Some(mtime), Some(hash), None)
                .unwrap()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
        assert!(tmp_files(dir.path()).is_empty());
    }
    #[test]
    fn fnv1a_64_matches_known_vectors() {
        // Persisted fingerprints are only stable if the hash is
        // exactly FNV-1a: a self-consistent but different fold
        // (or-ing the byte in instead of xor-ing it) passes
        // every round-trip comparison and still flips every
        // stored fingerprint. Pin the published vectors.
        assert_eq!(fnv1a_64(b""), FNV1A_64_OFFSET_BASIS);
        assert_eq!(fnv1a_64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a_64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a_64(b"foobar"), 0x8594_4171_f739_67e8);
        assert_eq!(hash_bytes(b"foobar"), 0x8594_4171_f739_67e8);
        // The incremental fold continues the same hash: folding
        // in two chunks lands on the one-shot value, and an
        // empty chunk changes nothing.
        let split = fnv1a_64_update(fnv1a_64(b"foo"), b"bar");
        assert_eq!(split, fnv1a_64(b"foobar"));
        assert_eq!(fnv1a_64_update(split, b""), split);
    }

    #[cfg(unix)]
    #[test]
    fn is_symlink_loop_matches_only_eloop() {
        assert!(is_symlink_loop(&std::io::Error::from_raw_os_error(
            libc::ELOOP
        )));
        for errno in [libc::EIO, libc::ENOENT, libc::EACCES, libc::ENOTDIR] {
            assert!(
                !is_symlink_loop(&std::io::Error::from_raw_os_error(errno)),
                "errno {errno} is not a symlink loop"
            );
        }
        // An error with no raw OS code is not a loop either.
        assert!(!is_symlink_loop(&std::io::Error::other("synthetic")));
    }

    #[test]
    fn read_guarded_bytes_non_loop_open_error_is_not_non_regular() {
        // A path through a regular file fails the open with
        // ENOTDIR after the metadata pre-check errors and is
        // skipped. That is a real read error naming its cause,
        // not the non-regular refusal a symlink loop gets:
        // collapsing the two would report a permanent refusal
        // for a transient-looking path mistake.
        let dir = crate::test_support::test_tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "bytes").unwrap();
        let path = file.join("queue.json");
        let err = read_guarded_bytes(&path, Some(1024)).unwrap_err();
        assert!(err.contains("cannot read file"), "{err}");
        assert!(!err.contains("not a regular file"), "{err}");
        // A plainly missing target is still `Ok(None)`, the
        // absent case the guarded write compares against.
        assert!(
            read_guarded_bytes(&dir.path().join("missing"), Some(1024))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn read_guarded_bytes_cap_is_exact_not_exclusive() {
        // Exactly at the cap is inside it, at every size check
        // (metadata pre-check, opened-fd check, bytes-read
        // check): a file the caller's load accepted at the cap
        // must pass the guard read at the same cap. One byte
        // over is refused with the cap named.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        std::fs::write(&path, "0123456789").unwrap();
        let (bytes, _) = read_guarded_bytes(&path, Some(10)).unwrap().unwrap();
        assert_eq!(bytes, b"0123456789");
        let err = read_guarded_bytes(&path, Some(9)).unwrap_err();
        assert!(err.contains("10 bytes, over the 9-byte cap"), "{err}");
        // The zero cap admits exactly the empty file.
        std::fs::write(&path, "").unwrap();
        let (bytes, _) = read_guarded_bytes(&path, Some(0)).unwrap().unwrap();
        assert!(bytes.is_empty());
        std::fs::write(&path, "x").unwrap();
        let err = read_guarded_bytes(&path, Some(0)).unwrap_err();
        assert!(err.contains("1 bytes, over the 0-byte cap"), "{err}");
    }

    #[test]
    fn tmp_file_collision_retries_without_clobbering() {
        // The first tmp name is already taken: the write must
        // retry under the next attempt name, land its contents
        // there, and leave the colliding file untouched — it is
        // not ours to truncate or remove.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        COLLIDE_TMP_FILE.set(Some(path.clone()));
        let (tmp, _file) = write_private_tmp_file(&path, "landed\n").unwrap();
        assert!(COLLIDE_TMP_FILE.take().is_none());
        assert!(
            tmp.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".1.tmp"),
            "retry must use the next attempt name: {tmp:?}"
        );
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "landed\n");
        let others: Vec<PathBuf> = tmp_files(dir.path())
            .into_iter()
            .filter(|p| p != &tmp)
            .collect();
        assert_eq!(others.len(), 1, "colliding tmp file must remain");
        assert!(
            others[0]
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".0.tmp"),
            "{:?}",
            others[0]
        );
        assert_eq!(std::fs::read(&others[0]).unwrap(), b"");
    }

    #[test]
    fn tmp_file_collision_hook_ignores_other_paths() {
        // The collision hook armed for another target must not
        // fire here: this write takes the first attempt name
        // and the hook stays armed for its own path.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let other = dir.path().join("other.json");
        COLLIDE_TMP_FILE.set(Some(other.clone()));
        let (tmp, _file) = write_private_tmp_file(&path, "landed\n").unwrap();
        assert!(
            tmp.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".0.tmp"),
            "no collision was armed for this path: {tmp:?}"
        );
        assert_eq!(COLLIDE_TMP_FILE.take(), Some(other));
        assert_eq!(tmp_files(dir.path()), vec![tmp]);
    }

    #[test]
    fn tmp_file_open_error_other_than_collision_is_immediate() {
        // A missing parent directory is not a name collision:
        // retrying the other attempt names cannot fix it, and
        // the error must name the open failure instead of the
        // exhausted-allocation message a collision loop ends in.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("missing").join("queue.json");
        let err = write_private_tmp_file(&path, "landed\n").unwrap_err();
        assert!(err.contains("cannot write file"), "{err}");
        assert!(!err.contains("cannot allocate"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn read_guarded_bytes_refuses_symlink_swapped_in_after_precheck() {
        // The file is regular at the metadata pre-check and a
        // symlink by the open: only the `O_NOFOLLOW` open flag
        // refuses it. Without the flag the guard read would
        // return the link target's bytes as the guarded file's.
        let dir = crate::test_support::test_tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "outside\n").unwrap();
        let path = dir.path().join("queue.json");
        std::fs::write(&path, "inside\n").unwrap();
        // Armed for another path, the swap must not fire.
        SWAP_TO_SYMLINK_AFTER_PRECHECK.set(Some((dir.path().join("other"), outside.clone())));
        let (bytes, _) = read_guarded_bytes(&path, Some(1024)).unwrap().unwrap();
        assert_eq!(bytes, b"inside\n");
        assert!(SWAP_TO_SYMLINK_AFTER_PRECHECK.take().is_some());
        SWAP_TO_SYMLINK_AFTER_PRECHECK.set(Some((path.clone(), outside.clone())));
        let err = read_guarded_bytes(&path, Some(1024)).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside\n");
    }

    #[cfg(unix)]
    #[test]
    fn write_regular_file_no_follow_refuses_symlink_swapped_in_after_precheck() {
        // Same swap on the write side: regular at the
        // pre-check, symlink by the open. The `O_NOFOLLOW`
        // flag is the only refusal left, and the link target
        // must stand untouched.
        let dir = crate::test_support::test_tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "original\n").unwrap();
        let path = dir.path().join("pkg.changes");
        std::fs::write(&path, "inside\n").unwrap();
        SWAP_TO_SYMLINK_AFTER_PRECHECK.set(Some((dir.path().join("other"), outside.clone())));
        write_regular_file_no_follow(&path, b"inside\n").unwrap();
        assert!(SWAP_TO_SYMLINK_AFTER_PRECHECK.take().is_some());
        SWAP_TO_SYMLINK_AFTER_PRECHECK.set(Some((path.clone(), outside.clone())));
        let err = write_regular_file_no_follow(&path, b"attacker bytes\n").unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "original\n");
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn writer_lock_pins_attempt_counts_and_suffixed_path() {
        // suffixed_path appends to the whole path, bytes intact.
        assert_eq!(
            suffixed_path(Path::new("/tmp/state"), ".lock"),
            PathBuf::from("/tmp/state.lock")
        );
        assert_eq!(
            suffixed_path(Path::new("/tmp/state"), ".guard.lock"),
            PathBuf::from("/tmp/state.guard.lock")
        );
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("state");
        let _holder = writer_lock(
            &path,
            ".lock",
            0,
            std::time::Duration::from_millis(10),
            false,
            &mut || {},
            &mut |_| {},
        )
        .unwrap();
        // attempts=3, hook not on terminal: 3 hooks, 3 sleeps, Lock error.
        let mut hooks = 0;
        let mut sleeps = 0;
        let err = writer_lock(
            &path,
            ".lock",
            3,
            std::time::Duration::from_millis(10),
            false,
            &mut || hooks += 1,
            &mut |_| sleeps += 1,
        )
        .unwrap_err();
        assert!(matches!(err, WriterLockError::Lock { .. }));
        // Display names the phase and the lock path: callers
        // that format the error directly (the Repology
        // limiter) must not drop either.
        let shown = err.to_string();
        assert!(shown.contains("cannot lock"), "{shown}");
        assert!(shown.contains("state.lock"), "{shown}");
        assert_eq!(hooks, 3);
        assert_eq!(sleeps, 3);
        // An open failure names its phase and path too.
        let missing = dir.path().join("no-such-dir").join("state");
        let err = writer_lock(
            &missing,
            ".lock",
            0,
            std::time::Duration::from_millis(10),
            false,
            &mut || {},
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, WriterLockError::Open { .. }));
        let shown = err.to_string();
        assert!(shown.contains("cannot open"), "{shown}");
        assert!(shown.contains("state.lock"), "{shown}");
        // blocking_lock on a free path acquires; on_wait not run.
        let other = dir.path().join("other.lock");
        let mut waits = 0;
        let _f = blocking_lock(&other, &mut || waits += 1).unwrap();
        assert_eq!(waits, 0);
    }

    #[cfg(unix)]
    #[test]
    fn guard_lock_refuses_a_symlinked_lock_file() {
        // The guard lock file itself planted as a symlink: the
        // `O_NOFOLLOW` open refuses it instead of locking the
        // link target, which another writer could swap or
        // share to break the compare-and-replace exclusion.
        let dir = crate::test_support::test_tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, "not a lock\n").unwrap();
        let path = dir.path().join("state");
        std::os::unix::fs::symlink(&target, dir.path().join("state.guard.lock")).unwrap();
        let err = guard_lock(&path).unwrap_err();
        assert!(err.contains("cannot open guard lock"), "{err}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "not a lock\n");
    }

    #[test]
    fn sync_parent_reports_missing_and_bare_parents() {
        // A parent directory that does not exist cannot be
        // fsynced: the sync reports failure instead of syncing
        // the current directory and claiming durability. A
        // bare file name has the current directory as its
        // parent and syncs it.
        let dir = crate::test_support::test_tempdir().unwrap();
        assert!(!sync_parent(&dir.path().join("missing").join("file")));
        assert!(sync_parent(&dir.path().join("file")));
        assert!(sync_parent(Path::new("file")));
    }

    #[test]
    fn sync_parent_dir_actually_syncs() {
        // The removal-side wrapper must reach the directory
        // sync, not just accept the arguments: the armed
        // failure is consumed by its sync, and an injection
        // armed for another path is left for that path.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("file");
        let other = dir.path().join("other");
        FAIL_DIR_SYNC.set(Some(other.clone()));
        sync_parent_dir(&path, "removing", "file removed", "the removal");
        assert!(!sync_parent(&other), "injection for other must remain");
        FAIL_DIR_SYNC.set(Some(path.clone()));
        sync_parent_dir(&path, "removing", "file removed", "the removal");
        assert!(
            sync_parent(&path),
            "sync_parent_dir must consume the armed failure"
        );
    }

    #[test]
    fn rename_tmp_file_reports_sync_failure_only_for_its_target() {
        // The rename lands either way; the returned bool is the
        // directory sync's verdict for this target. A sync
        // failure armed for the target reports `false`, and
        // one armed for another path neither fires here nor is
        // consumed.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let tmp = dir.path().join("one.tmp");
        std::fs::write(&tmp, "one\n").unwrap();
        FAIL_RENAME_SYNC.set(Some(path.clone()));
        assert!(!rename_tmp_file(&tmp, &path).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\n");
        assert!(sync_parent(&path), "armed failure must be consumed");
        let other = dir.path().join("other.json");
        let tmp = dir.path().join("two.tmp");
        std::fs::write(&tmp, "two\n").unwrap();
        FAIL_RENAME_SYNC.set(Some(other.clone()));
        assert!(rename_tmp_file(&tmp, &path).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
        // Still armed for its own target: renaming onto
        // `other` consumes it and reports the sync failure.
        let tmp = dir.path().join("three.tmp");
        std::fs::write(&tmp, "three\n").unwrap();
        assert!(!rename_tmp_file(&tmp, &other).unwrap());
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "three\n");
    }
}
