//! Dry-run mode: the global shadow-persistence switch.
//!
//! External or irreversible operations go through `DryRun::allow`:
//! in dry-run they are skipped and recorded as would-do lines.
//! Persistent operator-state mutations go through
//! `DryRun::allow_state` and apply only to the shadow namespace
//! (see `shadow_path`): a disposable preview fork beside each live
//! state file. Live queue, budget, auth-breaker, limiter, and cache
//! files are never written, removed, quarantined, or renamed by a
//! dry run, a shadow directory (`repology.dry-run`,
//! `handover.dry-run`) that is a planted symlink or non-directory
//! is refused instead of followed into live state (see
//! `ensure_shadow_dir`), and shadow state is never adopted into
//! live state.
//! Explicit operator-authored config edits are the documented
//! exception: they edit config, not operator state.
//!
//! The effective mode is resolved once at startup, in this precedence:
//! CLI flag (`--dry-run` / `--live`) > env var (`FRESHCRAB_DRY_RUN`) >
//! config file (`dry_run`). It is logged loudly at startup so it is
//! always obvious which mode is running. The state namespace
//! (live or shadow fork) is fixed at startup and never switches
//! in-process. The daemon re-resolves the config-sourced gate
//! every cycle (see `set_enabled`): a CLI or env override is
//! fixed for the run, and a config reload may turn dry-run on
//! but never off (the mode boundary), so going live takes a
//! restart. Turning dry-run on over a live namespace engages
//! the gate without moving the store: external actions are
//! would-do and state mutations refuse the live fork, so
//! nothing live is written; the shadow preview persists only
//! after a restart into the shadow namespace.
//! A live state path must not end in `.dry-run`; that suffix
//! names the shadow namespace and startup refuses it as a
//! live path.
//!
//! Reads are NOT gated: the watcher still polls the collectors in dry-run
//! (it has to, to say what it WOULD queue), and the queue still evaluates
//! the dedup rules. Collector cache/quota state is shadow state too;
//! a usable live Repology dump may be read, never mutated.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};

/// The most would-do lines retained for `plan()`: every line
/// is printed as it is recorded, so retention serves only
/// `plan()` readers, and a dry-run daemon records for its
/// whole lifetime with nothing draining the plan. The tail
/// stays; older lines drop.
const MAX_PLAN_LINES: usize = 4096;

/// The global dry-run mode.
#[derive(Debug)]
pub struct DryRun {
    enabled: AtomicBool,
    plan: RefCell<VecDeque<String>>,
}

impl DryRun {
    /// A dry-run mode with the given setting. `true` = dry-run
    /// (external actions are would-do, state mutations land in
    /// the shadow preview); `false` = live.
    pub fn new(enabled: bool) -> Self {
        DryRun {
            enabled: AtomicBool::new(enabled),
            plan: RefCell::new(VecDeque::new()),
        }
    }

    /// True when dry-run is on (nothing live is written or filed).
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Replace the mode, visible to every holder of this `DryRun`
    /// (the watcher included — it reads the same flag). The daemon
    /// uses this to re-resolve the config-sourced gate each cycle
    /// from the boundary-clamped config: the CLI/env override
    /// never reaches here, and a config flip can only turn
    /// dry-run on, never off. The flip moves the gate only, never
    /// the namespace the process opened at startup (see the
    /// module docs).
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// True when live (dry-run off).
    pub fn live(&self) -> bool {
        !self.enabled()
    }

    /// At most the latest 4096 would-do lines, in order: older lines
    /// are evicted once the bound is reached. Tests assert on this;
    /// stderr still receives every line as it is recorded.
    pub fn plan(&self) -> Vec<String> {
        self.plan.borrow().iter().cloned().collect()
    }

    /// Merge another dry-run's recorded plan into this one, verbatim.
    /// The lines are already formatted (`[dry-run] ...`) and already
    /// printed by their owner (geectl's `DryRun` prints as it
    /// records), so this records them without printing or
    /// re-prefixing: it only makes `plan()` consumers see the merged
    /// lines, subject to the same latest-4096-lines retention.
    /// In live mode the other plan is empty, so merging is a
    /// no-op — and a live `DryRun` records nothing even if lines
    /// are passed in, keeping the "live plan is empty" invariant.
    pub fn merge_plan(&self, lines: &[String]) {
        if self.enabled() {
            for line in lines {
                self.record(line.clone());
            }
        }
    }

    /// Retain one recorded line within `MAX_PLAN_LINES`,
    /// dropping the oldest lines past the bound. The one
    /// retention path `note` and `merge_plan` share.
    fn record(&self, line: String) {
        let mut plan = self.plan.borrow_mut();
        plan.push_back(line);
        while plan.len() > MAX_PLAN_LINES {
            plan.pop_front();
        }
    }

    /// The guard. Call before any mutating operation. Returns true when
    /// the operation may proceed (live mode). In dry-run, records and
    /// prints the would-do action and returns false.
    pub fn allow(&self, action: &str) -> bool {
        if self.enabled() {
            self.note(&format!("would: {action}"));
            false
        } else {
            true
        }
    }

    /// The state-mutation guard. Live mode proceeds. Dry-run also
    /// proceeds, but only against a shadow store: callers that hold
    /// a store must first prove it is shadow (see
    /// `Queue::state_allowed`); this records the would-do line with
    /// its shadow destination so the plan never reads as live.
    pub fn allow_state(&self, action: &str) -> bool {
        if self.enabled() {
            self.note(&format!("would (shadow): {action}"));
        }
        true
    }

    /// Whether this gate's mode matches a store namespace:
    /// dry over shadow, live over live. The one predicate
    /// every mismatch refusal shares, so gate/namespace
    /// comparisons cannot drift between call sites.
    pub(crate) fn matches_shadow(&self, shadow: bool) -> bool {
        self.enabled() == shadow
    }

    /// The namespace gate every state mutator shares: the mode
    /// must match the store namespace. Dry-on-live records the
    /// would-do (`dry_action`, naming the shadow destination)
    /// and refuses; live-on-shadow refuses without recording
    /// (the caller names the refusal in its own error or log
    /// line); a matching mode records the shadow would-do
    /// (`state_action`) and proceeds. One gate, so mismatch
    /// refusal and plan recording cannot drift between the
    /// queue, the decision writer, the saves, and the ledger.
    pub(crate) fn gate_state(
        &self,
        shadow: bool,
        dry_action: &str,
        state_action: &str,
    ) -> StateGate {
        if self.enabled() && !shadow {
            self.allow(dry_action);
            return StateGate::DryOnLive;
        }
        if self.live() && shadow {
            return StateGate::LiveOnShadow;
        }
        self.allow_state(state_action);
        StateGate::Allowed
    }

    /// Record (and print) a would-do decision, e.g. a would-skip with its
    /// reason. Gating is `allow`'s job.
    pub fn note(&self, message: &str) {
        if self.enabled() {
            let line = format!("[dry-run] {message}");
            eprintln!("{line}");
            self.record(line);
        }
    }

    /// Log the effective mode loudly at startup (stderr, so stdout stays
    /// machine-readable JSON).
    pub fn log_mode(&self) {
        if self.enabled() {
            eprintln!(
                "=== freshcrab DRY-RUN mode: no live changes will be made; state writes go to the .dry-run shadow ==="
            );
        } else {
            eprintln!("=== freshcrab LIVE mode: changes WILL be made ===");
        }
    }
}

/// The verdict of [`DryRun::gate_state`]: proceed on the
/// matching namespace, refuse a dry mutation of the live
/// store, or refuse a live mutation of the shadow fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StateGate {
    Allowed,
    DryOnLive,
    LiveOnShadow,
}

/// Suffix naming the dry-run shadow namespace beside a live file.
pub const SHADOW_SUFFIX: &str = ".dry-run";

/// The shadow sibling of a live state path. Idempotent: a path
/// already in the shadow namespace maps to itself, so routing a
/// routed path can never stack suffixes.
pub fn shadow_path(path: &std::path::Path) -> std::path::PathBuf {
    if is_shadow_path(path) {
        return path.to_path_buf();
    }
    let mut shadow = path.as_os_str().to_os_string();
    shadow.push(SHADOW_SUFFIX);
    std::path::PathBuf::from(shadow)
}

/// A named directory in the shadow or live namespace:
/// `<dir>/<name>.dry-run` or `<dir>/<name>`. The one spelling
/// of the shadow-directory suffix beside a live directory.
pub fn shadow_dir_path(dir: &std::path::Path, name: &str, shadow: bool) -> std::path::PathBuf {
    if shadow {
        shadow_path(&dir.join(name))
    } else {
        dir.join(name)
    }
}

/// String form of `shadow_path`, for the queue store's path type.
pub fn shadow_path_str(path: &str) -> String {
    if path.ends_with(SHADOW_SUFFIX) {
        path.to_string()
    } else {
        format!("{path}{SHADOW_SUFFIX}")
    }
}

/// Whether `path` already names a shadow file.
pub fn is_shadow_path(path: &std::path::Path) -> bool {
    // OS bytes, not UTF-8: a non-UTF-8 parent (a cwd a bare
    // queue filename resolves under) must not lose the shadow
    // marker on the file name, or shadow-directory validation
    // is skipped for exactly the paths it exists for.
    use std::os::unix::ffi::OsStrExt as _;
    path.as_os_str()
        .as_bytes()
        .ends_with(SHADOW_SUFFIX.as_bytes())
}

/// The live sibling of a shadow path: the exact inverse of
/// `shadow_path`, byte-preserving. `None` when `path` is not a
/// shadow path or stripping the suffix would leave an empty file
/// name. Never lossy: a non-UTF8 shadow name keeps its bytes.
pub fn live_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = path.as_os_str().as_bytes();
    let live = bytes.strip_suffix(SHADOW_SUFFIX.as_bytes())?;
    if live.is_empty() || live.ends_with(b"/") {
        return None;
    }
    Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(live)))
}

/// Refuse a configured live state path that already ends in the
/// shadow suffix: routing it would treat live state as a preview
/// fork (live saves refused, shadow spend silently rebound).
/// Fail closed with a named error at startup instead.
pub fn validate_live_path(path: &std::path::Path, what: &str) -> Result<(), String> {
    if is_shadow_path(path) {
        return Err(format!(
            "{what} path {} must not end in {SHADOW_SUFFIX}: that suffix names the dry-run shadow namespace",
            path.display()
        ));
    }
    Ok(())
}

/// String form of `validate_live_path`, for the queue store.
pub fn validate_live_path_str(path: &str, what: &str) -> Result<(), String> {
    validate_live_path(std::path::Path::new(path), what)
}

/// Refuse a shadow directory that is not a real directory: a
/// planted symlink at `repology.dry-run` / `handover.dry-run`
/// aliasing the live directory would redirect every shadow
/// write and delete into live state, the directory form of
/// the planted-symlink file the seeding paths refuse. The
/// check is an lstat, never a follow: a symlink (dangling or
/// not), a regular file, a FIFO, and a missing directory all
/// refuse, so callers fail closed instead of writing through
/// the alias or recreating over it.
pub fn validate_shadow_dir(path: &std::path::Path) -> Result<(), String> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(format!(
            "dry-run shadow dir {} is not a directory; refusing to use it",
            path.display()
        )),
        Err(e) => Err(format!(
            "cannot inspect dry-run shadow dir {}: {e}",
            path.display()
        )),
    }
}

/// Create a shadow directory when absent, refusing a planted
/// symlink or non-directory already at the path (see
/// `validate_shadow_dir`). The created directory is
/// re-validated, so a swap landing during creation refuses
/// instead of being used.
pub fn ensure_shadow_dir(path: &std::path::Path) -> Result<(), String> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(format!(
                "dry-run shadow dir {} is not a directory; refusing to use it",
                path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot inspect dry-run shadow dir {}: {e}",
                path.display()
            ));
        }
    }
    std::fs::create_dir_all(path)
        .map_err(|e| format!("cannot create dry-run shadow dir {}: {e}", path.display()))?;
    validate_shadow_dir(path)
}

/// Seed a shadow text state file from its live sibling. With
/// `reseed`, the shadow is replaced by the current live bytes (or
/// removed when no live file exists): a writer-open dry process
/// previews current live truth, never a stale fork. Without it, an
/// existing shadow is kept, so a CLI action cannot clobber a
/// running dry daemon's preview; a missing shadow is seeded.
/// The live file is only read. The shadow write is the shared
/// private atomic write, so a planted symlink at the shadow path
/// is replaced, never followed. The check-and-write runs under
/// the shadow file's guard lock, the same lock guarded saves
/// take, so seeding serializes against a concurrent shadow save
/// instead of overwriting it. A writer that reseeds must also
/// hold the namespace writer lock first (see the queue and
/// observer writer opens): the guard lock alone does not stop a
/// second dry writer from reseeding a running daemon's preview.
pub fn seed_shadow(live: &std::path::Path, reseed: bool) -> Result<std::path::PathBuf, String> {
    let shadow = shadow_path(live);
    let _guard = crate::atomic::guard_lock(&shadow)?;
    seed_shadow_file(live, &shadow, reseed)?;
    Ok(shadow)
}

/// `seed_shadow` without the guard lock, for callers seeding a
/// unit of files under one guard lock they already hold (the
/// queue plus its comparisons sidecars). The caller serializes.
///
/// Fail closed on anything unverifiable: a kept shadow must be
/// a regular file (a planted symlink would alias the preview
/// to whatever it points at, a FIFO would block the opener),
/// and the live source must be a regular file or verified
/// absent (a dangling live symlink is not absence — clearing
/// the preview as if live were missing would preview an empty
/// system over state that merely failed to resolve).
pub fn seed_shadow_file(
    live: &std::path::Path,
    shadow: &std::path::Path,
    reseed: bool,
) -> Result<(), String> {
    if !reseed {
        match shadow.symlink_metadata() {
            Ok(meta) if meta.is_file() => return Ok(()),
            Ok(_) => {
                return Err(format!(
                    "dry-run shadow {} is not a regular file; refusing to keep or read through it",
                    shadow.display()
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot inspect dry-run shadow {}: {e}",
                    shadow.display()
                ));
            }
        }
    }
    match crate::atomic::verified_file_presence(live) {
        Ok(crate::atomic::FilePresence::Regular) => {}
        Ok(crate::atomic::FilePresence::VerifiedAbsent) => {
            // Only a verified-absent live file seeds an empty
            // preview (and clears a stale shadow on reseed).
            if reseed {
                match std::fs::remove_file(shadow) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!(
                            "cannot clear stale shadow {}: {e}",
                            shadow.display()
                        ));
                    }
                }
            }
            return Ok(());
        }
        Err(crate::atomic::FilePresenceRefusal::NotRegular) => {
            return Err(format!(
                "live state {} is not a regular file; refusing to seed its shadow",
                live.display()
            ));
        }
        Err(crate::atomic::FilePresenceRefusal::Unresolvable) => {
            return Err(format!(
                "live state {} does not resolve to a regular file; refusing to seed its shadow as if it were missing",
                live.display()
            ));
        }
        Err(crate::atomic::FilePresenceRefusal::Unverifiable(e)) => {
            return Err(format!(
                "cannot inspect live state {} to seed its shadow: {e}",
                live.display()
            ));
        }
    }
    let text = std::fs::read_to_string(live).map_err(|e| {
        format!(
            "cannot read live state {} to seed its shadow: {e}",
            live.display()
        )
    })?;
    crate::atomic::atomic_write_private(shadow, &text)?;
    Ok(())
}

/// Parse an env-var boolean. Accepts true/false/1/0/yes/no
/// (case-insensitive). None for anything else.
pub fn parse_env_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

/// Resolve the effective dry-run mode. Precedence: CLI flag > env var >
/// config file. `cli` is Some(true) for `--dry-run`, Some(false) for
/// `--live`, None when neither flag is given. `env` is the
/// `FRESHCRAB_DRY_RUN` value, if set.
pub fn resolve(cli: Option<bool>, env: Option<String>, config: bool) -> Result<DryRun, String> {
    if let Some(flag) = cli {
        return Ok(DryRun::new(flag));
    }
    if let Some(value) = env {
        // An empty env var is unset: fall back to the config value
        // instead of hard-failing on an empty string.
        if !value.trim().is_empty() {
            match parse_env_bool(&value) {
                Some(parsed) => return Ok(DryRun::new(parsed)),
                None => {
                    return Err(format!(
                        "invalid FRESHCRAB_DRY_RUN value: {value:?} (expected true/false/1/0/yes/no)"
                    ));
                }
            }
        }
    }
    Ok(DryRun::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_enabled_flips_the_guard() {
        let dry = DryRun::new(true);
        assert!(!dry.allow("write the queue file"));
        dry.set_enabled(false);
        assert!(dry.allow("write the queue file"));
        dry.set_enabled(true);
        assert!(!dry.allow("write the queue file"));
    }

    #[test]
    fn allow_live_proceeds() {
        let dry = DryRun::new(false);
        assert!(dry.allow("write the queue file"));
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn allow_dry_run_blocks_and_records() {
        let dry = DryRun::new(true);
        assert!(!dry.allow("write the queue file"));
        assert_eq!(dry.plan(), vec!["[dry-run] would: write the queue file"]);
    }

    #[test]
    fn merge_plan_records_verbatim() {
        let dry = DryRun::new(true);
        dry.note("would do the local step");
        dry.merge_plan(&["[dry-run] would: file submit request for foo".to_string()]);
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would do the local step",
                "[dry-run] would: file submit request for foo",
            ]
        );

        // Live mode records nothing, even merged lines.
        let live = DryRun::new(false);
        live.merge_plan(&["[dry-run] would: file submit request for foo".to_string()]);
        assert!(live.plan().is_empty());
    }

    #[test]
    fn plan_retention_is_bounded_and_keeps_the_tail() {
        // A dry-run daemon records a line per would-do action
        // for its whole lifetime and nothing drains the plan
        // in production: retention is bounded, and the tail
        // (the most recent decisions) is what stays.
        let dry = DryRun::new(true);
        for i in 0..4106 {
            dry.note(&format!("would do step {i}"));
        }
        let plan = dry.plan();
        assert_eq!(plan.len(), 4096);
        assert_eq!(plan[0], "[dry-run] would do step 10");
        assert_eq!(plan[4095], format!("[dry-run] would do step {}", 4105));
        // Merged lines share the same bound.
        let merged: Vec<String> = (0..4096).map(|i| format!("[dry-run] merged {i}")).collect();
        dry.merge_plan(&merged);
        let plan = dry.plan();
        assert_eq!(plan.len(), 4096);
        assert_eq!(plan[0], "[dry-run] merged 0");
    }

    #[test]
    fn note_only_records_in_dry_run() {
        let dry = DryRun::new(true);
        dry.note("would-skip foo: task already in flight");
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would-skip foo: task already in flight"]
        );

        let live = DryRun::new(false);
        live.note("would-skip foo: task already in flight");
        assert!(live.plan().is_empty());
    }

    #[test]
    fn resolve_precedence_cli_over_env_over_config() {
        // CLI wins over env and config.
        assert!(
            resolve(Some(true), Some("false".to_string()), false)
                .unwrap()
                .enabled()
        );
        assert!(
            !resolve(Some(false), Some("true".to_string()), true)
                .unwrap()
                .enabled()
        );
        // Env wins over config.
        assert!(
            resolve(None, Some("true".to_string()), false)
                .unwrap()
                .enabled()
        );
        assert!(
            !resolve(None, Some("false".to_string()), true)
                .unwrap()
                .enabled()
        );
        // Config is the fallback.
        assert!(resolve(None, None, true).unwrap().enabled());
        assert!(!resolve(None, None, false).unwrap().enabled());
    }

    #[test]
    fn resolve_invalid_env_is_error() {
        assert!(resolve(None, Some("maybe".to_string()), true).is_err());
    }

    #[test]
    fn resolve_empty_env_falls_back_to_config() {
        // An empty env var counts as unset.
        assert!(resolve(None, Some("".to_string()), true).unwrap().enabled());
        assert!(
            !resolve(None, Some("   ".to_string()), false)
                .unwrap()
                .enabled()
        );
    }

    #[test]
    fn parse_env_bool_values() {
        assert_eq!(parse_env_bool("true"), Some(true));
        assert_eq!(parse_env_bool("TRUE"), Some(true));
        assert_eq!(parse_env_bool("1"), Some(true));
        assert_eq!(parse_env_bool("yes"), Some(true));
        assert_eq!(parse_env_bool("false"), Some(false));
        assert_eq!(parse_env_bool("0"), Some(false));
        assert_eq!(parse_env_bool("no"), Some(false));
        assert_eq!(parse_env_bool("maybe"), None);
        assert_eq!(parse_env_bool(""), None);
    }

    #[test]
    fn allow_state_proceeds_in_dry_run_and_records_shadow() {
        let dry = DryRun::new(true);
        assert!(dry.allow_state("enqueue foo"));
        assert_eq!(dry.plan(), vec!["[dry-run] would (shadow): enqueue foo"]);
        let live = DryRun::new(false);
        assert!(live.allow_state("enqueue foo"));
        assert!(live.plan().is_empty());
    }

    #[test]
    fn shadow_dir_path_names_the_namespace() {
        let dir = std::path::Path::new("/data");
        assert_eq!(
            shadow_dir_path(dir, "handover", false),
            dir.join("handover")
        );
        assert_eq!(
            shadow_dir_path(dir, "handover", true),
            dir.join("handover.dry-run")
        );
        assert_eq!(
            shadow_dir_path(dir, "repology", true),
            dir.join("repology.dry-run")
        );
    }

    #[test]
    fn shadow_path_is_idempotent() {
        assert_eq!(shadow_path_str("queue.json"), "queue.json.dry-run");
        assert_eq!(shadow_path_str("queue.json.dry-run"), "queue.json.dry-run");
        assert!(is_shadow_path(std::path::Path::new("budget.json.dry-run")));
        assert!(!is_shadow_path(std::path::Path::new("budget.json")));
    }

    #[cfg(unix)]
    #[test]
    fn shadow_suffix_survives_a_non_utf8_parent() {
        use std::os::unix::ffi::OsStrExt as _;
        let parent = std::ffi::OsStr::from_bytes(b"/tmp/bad-\xff-dir");
        let shadow = std::path::Path::new(parent).join("handover.dry-run");
        assert!(is_shadow_path(&shadow));
        assert_eq!(
            shadow_path(&shadow),
            shadow,
            "routing a shadow path never stacks suffixes"
        );
        let live = std::path::Path::new(parent).join("queue.json");
        assert!(!is_shadow_path(&live));
        assert!(is_shadow_path(&shadow_path(&live)));
        assert_eq!(live_path(&shadow_path(&live)), Some(live));
    }

    #[test]
    fn live_path_strips_suffix_and_validate_refuses_it() {
        assert_eq!(
            live_path(std::path::Path::new("queue.json.dry-run")),
            Some(std::path::PathBuf::from("queue.json"))
        );
        assert_eq!(live_path(std::path::Path::new("queue.json")), None);
        assert_eq!(live_path(std::path::Path::new(".dry-run")), None);
        assert!(validate_live_path(std::path::Path::new("queue.json"), "queue").is_ok());
        let err =
            validate_live_path(std::path::Path::new("queue.json.dry-run"), "queue").unwrap_err();
        assert!(err.contains("must not end in .dry-run"), "{err}");
    }

    #[test]
    fn seed_shadow_reseeds_and_keeps_existing_without_reseed() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("queue.json");
        std::fs::write(&live, "live-1").unwrap();
        let shadow = seed_shadow(&live, true).unwrap();
        assert_eq!(std::fs::read_to_string(&shadow).unwrap(), "live-1");
        std::fs::write(&shadow, "preview").unwrap();
        std::fs::write(&live, "live-2").unwrap();
        seed_shadow(&live, false).unwrap();
        assert_eq!(std::fs::read_to_string(&shadow).unwrap(), "preview");
        seed_shadow(&live, true).unwrap();
        assert_eq!(std::fs::read_to_string(&shadow).unwrap(), "live-2");
        assert_eq!(std::fs::read_to_string(&live).unwrap(), "live-2");
        std::fs::remove_file(&live).unwrap();
        seed_shadow(&live, true).unwrap();
        assert!(!shadow.exists());
    }

    #[cfg(unix)]
    #[test]
    fn seed_shadow_refuses_planted_symlink_and_dangling_live() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let live = dir.path().join("queue.json");
        std::fs::write(&live, "live").unwrap();
        let shadow = shadow_path(&live);
        // A planted symlink at the shadow path is never kept or
        // read through on a seed-if-missing open: it would make
        // the preview alias whatever it points at.
        std::os::unix::fs::symlink(&live, &shadow).unwrap();
        assert!(seed_shadow(&live, false).is_err());
        assert_eq!(std::fs::read_to_string(&live).unwrap(), "live");
        std::fs::remove_file(&shadow).unwrap();
        // A non-regular shadow is refused, not kept for the
        // opener to block or fail on.
        std::fs::create_dir(&shadow).unwrap();
        assert!(seed_shadow(&live, false).is_err());
        std::fs::remove_dir(&shadow).unwrap();
        // A dangling live symlink is not verified absence: a
        // reseed must not clear the preview as if live were
        // simply missing.
        std::fs::write(&shadow, "preview").unwrap();
        std::fs::remove_file(&live).unwrap();
        std::os::unix::fs::symlink(dir.path().join("gone"), &live).unwrap();
        assert!(seed_shadow(&live, true).is_err());
        assert_eq!(std::fs::read_to_string(&shadow).unwrap(), "preview");
    }

    #[test]
    fn validate_live_path_str_refuses_the_shadow_suffix() {
        assert!(validate_live_path_str("queue.json", "queue").is_ok());
        let err = validate_live_path_str("queue.json.dry-run", "queue").unwrap_err();
        assert!(err.contains("must not end in .dry-run"), "{err}");
    }

    #[test]
    fn shadow_dir_validation_and_ensure_refuse_non_directories() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let shadow = dir.path().join("handover.dry-run");
        // Missing: validation refuses, ensure creates.
        assert!(validate_shadow_dir(&shadow).is_err());
        ensure_shadow_dir(&shadow).unwrap();
        assert!(shadow.is_dir());
        validate_shadow_dir(&shadow).unwrap();
        ensure_shadow_dir(&shadow).unwrap();
        // A regular file at the shadow path refuses both ways:
        // it is never followed or recreated over.
        let file = dir.path().join("repology.dry-run");
        std::fs::write(&file, "planted").unwrap();
        assert!(validate_shadow_dir(&file).is_err());
        assert!(ensure_shadow_dir(&file).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "planted");
        // An uninspectable path (through a regular file) is an
        // inspection refusal, not a creation attempt.
        let through_file = file.join("nested.dry-run");
        let err = ensure_shadow_dir(&through_file).unwrap_err();
        assert!(err.contains("cannot inspect"), "{err}");
    }

    #[test]
    fn seed_shadow_file_error_guards_fail_closed() {
        let dir = crate::test_support::test_tempdir().unwrap();
        // Reseed over a verified-absent live file cannot clear
        // a shadow that is a directory: that removal error is
        // not absence and must surface.
        let live = dir.path().join("queue.json");
        let shadow = dir.path().join("queue.json.dry-run");
        std::fs::create_dir(&shadow).unwrap();
        let err = seed_shadow_file(&live, &shadow, true).unwrap_err();
        assert!(err.contains("cannot clear stale shadow"), "{err}");
        // A shadow that cannot be inspected (through a regular
        // file) refuses on a keep-existing open instead of
        // seeding over the unverifiable path.
        std::fs::write(&live, "live").unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "file").unwrap();
        let through_file = blocker.join("queue.json.dry-run");
        let err = seed_shadow_file(&live, &through_file, false).unwrap_err();
        assert!(err.contains("cannot inspect dry-run shadow"), "{err}");
    }
}
