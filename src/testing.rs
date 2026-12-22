//! Testing mode: the "work is real, nothing will be filed" switch.
//!
//! The daemon-wide mode for the initial testing runs: every
//! dispatched entry is a testing entry. The worker executes every
//! real step and hands a `PendingFiling` to the submitter; the
//! submitter holds the filing instead of filing it. A held filing
//! never files itself — the mark clears only when the filing is
//! dropped (see `src/submitter.rs`).
//!
//! The effective mode is resolved once at startup, in this precedence:
//! CLI flag (`--testing` on, `--no-testing` off) > env var
//! (`FRESHCRAB_TESTING`) > config file (`testing`), mirroring
//! `dry_run.rs`. It is logged loudly at startup so it is always
//! obvious a run files nothing. The daemon re-resolves the
//! config-sourced value every cycle (see `set_enabled`): a CLI or
//! env override is fixed for the run, and a config reload may
//! turn testing on but never off (the mode boundary, see
//! `config::ModeBoundary`), so ending testing takes a restart
//! with `--no-testing` / `FRESHCRAB_TESTING=false` or a config
//! that already says `testing: false` at startup.
//!
//! Testing mode is orthogonal to dry-run: dry-run executes no
//! external action (state mutations land in the shadow
//! preview), so a testing run is a live run with filing
//! withheld. The hold itself is a live-mode check in the
//! submitter — a dry-run plans the filing, never holds it.

use crate::dry_run::{DryRun, parse_env_bool};
use std::sync::atomic::{AtomicBool, Ordering};

/// The global testing mode.
#[derive(Debug)]
pub struct Testing {
    enabled: AtomicBool,
}

impl Testing {
    /// A testing mode with the given setting. `true` = testing
    /// (real work, nothing filed); `false` = normal.
    pub fn new(enabled: bool) -> Self {
        Testing {
            enabled: AtomicBool::new(enabled),
        }
    }

    /// True when testing mode is on (work is real, nothing files).
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Replace the mode, visible to every holder of this `Testing`.
    /// The daemon uses this to re-resolve the config-sourced value
    /// each cycle from the boundary-clamped config: the CLI/env
    /// override never reaches here, and a config flip can only
    /// turn testing on, never off.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Log the effective mode loudly at startup (stderr, so stdout
    /// stays machine-readable JSON). Silent when testing is off:
    /// the dry-run log already names the base mode.
    pub fn log_mode(&self) {
        if self.enabled() {
            eprintln!("=== freshcrab TESTING mode: work is real, nothing will be filed ===");
        }
    }

    /// Warn when testing runs under dry-run: dry-run plans, never
    /// holds, so the testing hold never engages — the operator must
    /// pass `--live` for a testing run to hold anything. Silent
    /// otherwise.
    pub fn warn_if_dry_run(&self, dry_run: &DryRun) {
        if self.enabled() && dry_run.enabled() {
            eprintln!(
                "warning: testing mode has no effect under dry-run: the run plans every filing and holds nothing; pass --live for the testing hold to engage"
            );
        }
    }
}

/// Resolve the effective testing mode. Precedence: CLI flag > env var >
/// config file. `cli` is Some(true) for `--testing`, Some(false) for
/// `--no-testing`, None when neither flag is given. `env` is the
/// `FRESHCRAB_TESTING` value, if set.
pub fn resolve(cli: Option<bool>, env: Option<String>, config: bool) -> Result<Testing, String> {
    if let Some(flag) = cli {
        return Ok(Testing::new(flag));
    }
    if let Some(value) = env {
        // An empty env var is unset: fall back to the config value
        // instead of hard-failing on an empty string.
        if !value.trim().is_empty() {
            match parse_env_bool(&value) {
                Some(parsed) => return Ok(Testing::new(parsed)),
                None => {
                    return Err(format!(
                        "invalid FRESHCRAB_TESTING value: {value:?} (expected true/false/1/0/yes/no)"
                    ));
                }
            }
        }
    }
    Ok(Testing::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_enabled_flips_the_mode() {
        let testing = Testing::new(true);
        assert!(testing.enabled());
        testing.set_enabled(false);
        assert!(!testing.enabled());
        testing.set_enabled(true);
        assert!(testing.enabled());
    }

    #[test]
    fn resolve_precedence_cli_over_env_over_config() {
        // CLI wins over env and config.
        assert!(
            resolve(Some(true), Some("false".to_string()), false)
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
    fn resolve_no_testing_flag_forces_off() {
        // --no-testing wins over env and config, like --live wins
        // for dry-run.
        assert!(
            !resolve(Some(false), Some("true".to_string()), true)
                .unwrap()
                .enabled()
        );
        assert!(!resolve(Some(false), None, true).unwrap().enabled());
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
}
