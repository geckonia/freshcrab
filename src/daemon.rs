//! The daemon core: the central queue planner's run loop.
//!
//! One long-running loop, one queue, one poll interval. Each cycle:
//!
//! 1. Reload the config (a new forge, a priority override, or a
//!    new poll interval is picked up without a restart; the mode
//!    boundary clamps the reload toward safe — the kill switch
//!    may engage on reload, never lift).
//! 2. The kill switch pauses everything: no poll, no filing.
//! 3. The budget headroom probe: a zero-token `check` (which costs
//!    nothing and needs no model price) decides whether this cycle
//!    may act. Exhausted finishes the daemon; throttled skips the
//!    cycle until tomorrow.
//! 4. Poll the forges through the registry and ingest the
//!    submissions as review records (see [`ingest_poll_items`]).
//! 5. Run one pipeline pass over the queue with the reloaded
//!    config ([`crate::pipeline`]).
//! 6. Run the cleanup sweeps when a trigger fires: newly
//!    qualified entries are notified and first-seen, due entries
//!    are enforced when live (see [`run_cleanup_if_due`]).
//!
//! A cycle that fails does not kill the daemon: a failed poll keeps
//! the queue as-is, a failed pipeline is logged and retried next
//! cycle, a failed cleanup is retried next cycle. Only a corrupt
//! budget ledger at startup, or a spent monthly budget, finishes
//! the run — the observer is fail-closed by design.
//!
//! The daemon keeps no state of its own: the queue store holds the
//! items and the review records, the observer ledger holds the
//! spend, the config holds the schedule — and the queue store holds
//! the cleanup last-run time too, so a restart does not re-run a
//! sweep on the first cycle.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use arc_swap::ArcSwap;

use crate::api::{
    ApiState, CycleStatus, PublishedState, lock_observer, lock_queue, spawn_api_server,
};
use crate::cleanup::{
    CleanupState, CleanupTrigger, ExecutionFailure, ExecutionReport, HygienePartition,
    cleanup_retry_after, execute_cleanup, obsolete_notify_reason, obsolete_repository_key,
    partition_qualified, plan_cleanup, run_sweeps, should_run, stale_package_key, stale_reason,
};
use crate::config::{Config, ForgeScope, SharedModeBoundary, load_config};
use crate::credential_policy::{SshObsClient, SshPullRequestClient};
use crate::dry_run::DryRun;
use crate::factory::FactoryClient;
use crate::hygiene::resolve_hygiene_projects_for_obs;
use crate::ident::identity_reference;
use crate::live_executor::{PodmanInspector, podman_binary_available};
use crate::live_gate::MayAct;
use crate::metrics::{
    Metrics, STAGE_CLEANUP, STAGE_CYCLE, STAGE_PIPELINE, STAGE_POLL, STAGE_RECLAIM, STAGE_SAVE,
};
use crate::notify::{Notifier, NotifyEvent};
use crate::observer::{BudgetClient, BudgetDecision, BudgetError, Observer, TokenUsage};
use crate::pipeline::reclaim_for_cycle;
use crate::queue::{
    CleanupBackoff, HygieneFirstSeen, Queue, ReclaimSummary, StageProgress, now_unix,
};
use crate::review_queue::{
    CheckEntry, Instance, ReviewEntry, ReviewQueue, ReviewQueueError, ReviewRecord,
    credential_ref_for, enumerate_instances,
};
use crate::sources::registry::{DownSet, ForgePoll, PollOutcome, build_registry};
use crate::sources::{ForgeKind, HostTokens, PollScope, SourceItem, env_token, tokens_for_hosts};
use crate::testing::Testing;
use crate::watcher::Watcher;
use geectl::auth::ResolvedCredential;
use geectl::gitea::GiteaClient;
use geectl::http::UreqClient;
use serde::{Deserialize, Serialize};

/// How long a tripped auth breaker waits before a single probe
/// cycle re-tests the same credentials. One hour: long enough
/// that a rejected credential cannot trip a provider lockout by
/// repetition, short enough that a lockout expiring on its own
/// recovers without an operator restart.
pub const AUTH_BREAKER_PROBE_SECONDS: u64 = 3600;

/// A poll failure, classified: an auth rejection trips the
/// daemon's circuit breaker; anything else retries next cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollError {
    /// A forge rejected the credentials (401): stop collect for
    /// this credential set until it changes or the probe interval
    /// elapses. Re-polling rejected credentials every cycle
    /// trips provider account lockouts.
    AuthRejected(String),
    /// Any other poll failure: logged, retried next cycle.
    Other(String),
}

impl std::fmt::Display for PollError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PollError::AuthRejected(message) | PollError::Other(message) => {
                write!(f, "{message}")
            }
        }
    }
}

/// Circuit breaker for rejected credentials. Tripped by an auth
/// rejection, it blocks every forge-touching stage (poll,
/// pipeline, cleanup) while the credential fingerprint is
/// unchanged, until one probe cycle after
/// [`AUTH_BREAKER_PROBE_SECONDS`]. A changed fingerprint (rotated
/// token, changed forge/instance selection) probes immediately. The fingerprint is
/// a hash of credential material; it is never logged.
#[derive(Debug)]
pub struct AuthBreaker {
    tripped: Option<TrippedAuth>,
    /// Random salt for the credential fingerprint, persisted
    /// with the tripped state so a restart recomputes the same
    /// fingerprint for the same credentials. The salt makes the
    /// persisted SHA-256 digest differ per install, defeating
    /// precomputation across installs; it is change detection,
    /// not password storage — the salt sits beside the digest,
    /// so a state-file reader can still test credential guesses
    /// against it, and the state file's `0600` mode is the
    /// barrier against other local users reading it.
    salt: [u8; 16],
    /// The daemon-shared broker state the trip latches: a
    /// breaker trip refuses every running broker's next
    /// credential presentation, not only the next cycle's.
    broker_state: Option<std::sync::Arc<crate::worker_broker::BrokerState>>,
    /// The latch epoch this breaker last judged: a sync
    /// re-arms only on a newer rejection, never refreshes
    /// the trip an unchanged latch already caused.
    seen_latch_epoch: u64,
}

impl Default for AuthBreaker {
    fn default() -> Self {
        AuthBreaker {
            tripped: None,
            salt: new_breaker_salt(),
            broker_state: None,
            seen_latch_epoch: 0,
        }
    }
}

/// A fresh fingerprint salt from the OS random source. The
/// fallback mixes time, pid, and a process counter through
/// SHA-256: a salt only needs to differ per install, and a
/// daemon that cannot read `/dev/urandom` still needs a
/// working breaker more than a perfect salt.
fn new_breaker_salt() -> [u8; 16] {
    use std::io::Read as _;
    if let Ok(bytes) = std::fs::File::open("/dev/urandom").and_then(|file| {
        std::io::BufReader::new(file)
            .bytes()
            .take(16)
            .collect::<std::io::Result<Vec<u8>>>()
    }) && let Ok(salt) = <[u8; 16]>::try_from(bytes)
    {
        return salt;
    }
    use sha2::{Digest as _, Sha256};
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(
        COUNTER
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .to_le_bytes(),
    );
    hasher.finalize()[..16]
        .try_into()
        .expect("a 16-byte slice converts to a 16-byte array")
}

fn salt_hex(salt: &[u8; 16]) -> String {
    salt.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Parse a persisted salt: exactly the 32 lowercase hex
/// characters [`salt_hex`] writes. Anything else is malformed
/// state and the caller fails safe.
fn salt_from_hex(text: &str) -> Option<[u8; 16]> {
    if !crate::digest::is_lower_hex_digest(text, 32) {
        return None;
    }
    let bytes = text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    bytes.try_into().ok()
}

/// Whether `text` is a persisted credential fingerprint:
/// exactly the 64 lowercase hex characters of a SHA-256 digest,
/// the only shape [`credential_fingerprint`] writes. A truncated
/// or otherwise malformed value beside a valid salt is malformed
/// state, never a credential rotation the breaker probes on.
fn is_fingerprint(text: &str) -> bool {
    crate::digest::is_lower_hex_digest(text, 64)
}

#[derive(Debug)]
struct TrippedAuth {
    fingerprint: String,
    tripped_at: u64,
    reason: String,
}

impl AuthBreaker {
    /// Whether forge work is blocked at `now` for this credential
    /// fingerprint. A changed fingerprint or an elapsed probe
    /// interval unblocks exactly one probe cycle: the caller runs
    /// it, and [`AuthBreaker::trip`] re-arms on a fresh rejection
    /// or [`AuthBreaker::clear`] closes the breaker on success.
    pub fn blocks(&self, now: u64, fingerprint: &str) -> Option<&str> {
        let tripped = self.tripped.as_ref()?;
        if tripped.fingerprint != fingerprint {
            return None;
        }
        if now.saturating_sub(tripped.tripped_at) >= AUTH_BREAKER_PROBE_SECONDS {
            return None;
        }
        Some(&tripped.reason)
    }

    /// Read the broker auth latch into the breaker: a broker
    /// auth failure latches the shared state from its thread,
    /// and the daemon stages must stop presenting the same
    /// credential instead of waiting for a noted rejection
    /// at cycle end. A newer latch epoch re-arms the breaker
    /// even when it already tripped on this fingerprint: the
    /// probe that stood open is consumed by the fresh
    /// rejection, never presented past it. An unchanged latch
    /// never refreshes the trip it already caused, and a trip
    /// left from a rotated-away credential never swallows the
    /// current rejection. `stamp` orders this cycle's
    /// fingerprint against a generation a broker resolved
    /// after the cycle published.
    pub fn sync_broker_auth_latch(
        &mut self,
        state: &std::sync::Arc<crate::worker_broker::BrokerState>,
        now: u64,
        fingerprint: &str,
        stamp: crate::worker_broker::GenerationStamp,
    ) {
        // One state for both operations: the latch is read
        // from the supplied state and the trip judges that
        // state's epoch, so bind it first when it is not the
        // bound state. A split pair (read one state, trip
        // through another or none) treats the same rejection
        // as new on every sync. Binding mirrors nothing: a
        // latch already standing in the supplied state is
        // unjudged evidence, and mirroring the tripped
        // fingerprint over it would read a fresh rejection
        // as already seen. The mirror rides the sync itself,
        // under the latch guard, only when no current
        // rejection stands.
        if !self
            .broker_state
            .as_ref()
            .is_some_and(|bound| std::sync::Arc::ptr_eq(bound, state))
        {
            self.seen_latch_epoch = 0;
            self.broker_state = Some(state.clone());
        }
        // The latch binds to the generation that was
        // rejected: a rotation between the broker rejection
        // and this sync releases it instead of charging the
        // new credential with the old refusal, so the
        // immediate probe `blocks` permits still runs. An
        // unrecorded generation fails closed. The compare
        // and the clear happen under one guard in the broker
        // state, so a current-generation rejection landing
        // during the sync is preserved, not erased.
        use crate::worker_broker::AuthLatchSync;
        let mirror = self.tripped_fingerprint().map(str::to_string);
        match state.sync_auth_latch_mirroring(fingerprint, stamp, mirror.as_deref()) {
            AuthLatchSync::StaleReleased { epoch } => {
                self.seen_latch_epoch = epoch;
                eprintln!(
                    "broker auth latch bound to a rotated credential: released, probe stands"
                );
            }
            AuthLatchSync::MirroredRejected { epoch } => {
                // The mirror is this breaker's own trip
                // installed in the latch: record the epoch so
                // the next sync reads it as seen, and never
                // re-trip (refreshing the probe interval) on
                // it. The final latch refuses the current
                // credential, so the log says that, not that a
                // probe stands.
                self.seen_latch_epoch = epoch;
                eprintln!(
                    "broker auth latch mirrored from the tripped breaker: current credential refused"
                );
            }
            AuthLatchSync::CurrentRejected { epoch }
                if epoch != self.seen_latch_epoch
                    || self.tripped_fingerprint() != Some(fingerprint) =>
            {
                self.trip(
                    now,
                    fingerprint,
                    "broker authentication failed; credential refused".to_string(),
                );
                eprintln!(
                    "broker auth latch tripped: auth circuit breaker tripped, forge work stopped"
                );
            }
            AuthLatchSync::Unlatched { epoch } | AuthLatchSync::CurrentRejected { epoch } => {
                self.seen_latch_epoch = epoch;
            }
        }
    }

    /// The fingerprint salt: the caller computes each cycle's
    /// fingerprint under it, so a trip and the cycles after it
    /// compare like with like.
    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    /// Record an auth rejection for this fingerprint.
    pub fn trip(&mut self, now: u64, fingerprint: &str, reason: String) {
        self.tripped = Some(TrippedAuth {
            fingerprint: fingerprint.to_string(),
            tripped_at: now,
            reason,
        });
        if let Some(state) = &self.broker_state {
            self.seen_latch_epoch = state.trip_auth_latch_for(Some(fingerprint));
        }
    }

    /// Share the daemon's broker state: the latch mirrors
    /// the breaker from here on, including a trip restored
    /// at startup, bound to the tripped fingerprint.
    pub fn set_broker_state(&mut self, state: std::sync::Arc<crate::worker_broker::BrokerState>) {
        // Re-setting the bound state is not a switch: the
        // seen epoch stands, or an unchanged rejection would
        // read as new at the next sync and refresh the probe
        // interval. The mirror still lands if the latch was
        // cleared beside a standing trip.
        if self
            .broker_state
            .as_ref()
            .is_some_and(|bound| std::sync::Arc::ptr_eq(bound, &state))
        {
            if let Some(fingerprint) = self.tripped_fingerprint().map(str::to_string)
                && let Some(epoch) = state.trip_auth_latch_for_if_unlatched(Some(&fingerprint))
            {
                self.seen_latch_epoch = epoch;
            }
            return;
        }
        // A new state's epoch space starts unjudged: a latch
        // already standing there trips this breaker at the
        // next sync instead of reading as already seen.
        self.seen_latch_epoch = 0;
        if let Some(fingerprint) = self.tripped_fingerprint().map(str::to_string)
            && let Some(epoch) = state.trip_auth_latch_for_if_unlatched(Some(&fingerprint))
        {
            self.seen_latch_epoch = epoch;
        }
        self.broker_state = Some(state);
    }

    /// Whether the breaker is tripped (blocking or probing).
    pub fn is_tripped(&self) -> bool {
        self.tripped.is_some()
    }

    /// Re-arm after a probe cycle that did not clear the
    /// breaker: the probe is consumed, the next one waits a
    /// full interval.
    pub fn retrip(&mut self, now: u64, fingerprint: &str) {
        if let Some(tripped) = &mut self.tripped {
            tripped.tripped_at = now;
            tripped.fingerprint = fingerprint.to_string();
        }
        if let Some(state) = &self.broker_state {
            self.seen_latch_epoch = state.trip_auth_latch_for(Some(fingerprint));
        }
    }

    /// Snapshot the shared latch before a probe poll: the
    /// clear after the poll carries it, so the poll clears
    /// only the rejection that stood before it.
    pub fn latch_snapshot(&self) -> Option<crate::worker_broker::AuthLatchSnapshot> {
        self.broker_state
            .as_ref()
            .map(|state| state.auth_latch_snapshot())
    }

    /// A poll succeeded: the credentials it presented work,
    /// so close the breaker and clear the latch that stood
    /// before the poll. A latch that changed during the poll
    /// is newer evidence than the poll and stands, breaker
    /// included, for the boundary sync to trip on. Returns
    /// whether the breaker cleared.
    pub fn clear_proved(
        &mut self,
        snapshot: Option<crate::worker_broker::AuthLatchSnapshot>,
    ) -> bool {
        match (&self.broker_state, snapshot) {
            (Some(state), Some(snapshot)) => match state.clear_auth_latch_if_unchanged(snapshot) {
                Some(epoch) => {
                    self.seen_latch_epoch = epoch;
                    self.tripped = None;
                    true
                }
                None => false,
            },
            (None, _) => {
                self.tripped = None;
                true
            }
            // A shared latch with no snapshot was never proved
            // unchanged: fail closed.
            (Some(_), None) => false,
        }
    }

    /// Whether a probe cycle failing `Other` (network/5xx,
    /// never auth-tested) consumes the probe: only when the
    /// fingerprint is the one that tripped. A changed
    /// fingerprint keeps probing until a poll succeeds or
    /// auth-rejects.
    pub fn probe_consumed_by_other(&self, fingerprint: &str) -> bool {
        self.tripped_fingerprint() == Some(fingerprint)
    }

    /// The fingerprint the breaker tripped on, when tripped.
    pub fn tripped_fingerprint(&self) -> Option<&str> {
        self.tripped
            .as_ref()
            .map(|tripped| tripped.fingerprint.as_str())
    }

    /// Persist the tripped state beside the queue store, so a
    /// restart or crash-loop does not re-present rejected
    /// credentials: only `tripped_at`, the salted `fingerprint`,
    /// and its `salt` are stored (never credential material,
    /// never the reason
    /// text, which may quote a forge). A cleared breaker
    /// removes the quarantine first and the state second: an
    /// interruption between the removals leaves the tripped
    /// state (fail safe), never an orphan quarantine a restart
    /// would read as an interrupted fail-safe and revive after
    /// a legitimate clear. A quarantine that cannot be removed
    /// keeps the state in place and errors, so the clear
    /// retries instead of stranding the orphan. Each removal
    /// fsyncs the parent directory before the next step, so
    /// the quarantine removal is durable before the state
    /// removal can land: a crash cannot resurrect the
    /// quarantine alone beside a durably removed state.
    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        match &self.tripped {
            Some(tripped) => {
                let text = serde_json::json!({
                    "tripped_at": tripped.tripped_at,
                    "fingerprint": tripped.fingerprint,
                    "salt": salt_hex(&self.salt),
                })
                .to_string();
                crate::atomic::atomic_write_private(path, &text)
            }
            None => {
                remove_state_file(&quarantine_path(path), "auth breaker quarantine")?;
                remove_state_file(path, "auth breaker state")
            }
        }
    }

    /// Parse persisted breaker state: the one validation the
    /// live load and the read-only seed share, so they cannot
    /// disagree on which states are valid. A state without a
    /// salt is a legacy unsalted fingerprint: malformed here,
    /// so the fail-safe re-trips under a fresh salt instead of
    /// trusting the legacy value.
    fn parse_state(text: &str) -> Result<(u64, String, [u8; 16]), String> {
        serde_json::from_str::<serde_json::Value>(text)
            .map_err(|e| format!("malformed auth breaker state: {e}"))
            .and_then(|value| {
                let tripped_at = value
                    .get("tripped_at")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| "malformed auth breaker state: no tripped_at".to_string())?;
                let fingerprint = value
                    .get("fingerprint")
                    .and_then(serde_json::Value::as_str)
                    .filter(|fingerprint| is_fingerprint(fingerprint))
                    .ok_or_else(|| {
                        "malformed auth breaker state: fingerprint is not a SHA-256 hex digest"
                            .to_string()
                    })?
                    .to_string();
                let salt = value
                    .get("salt")
                    .and_then(serde_json::Value::as_str)
                    .and_then(salt_from_hex)
                    .ok_or_else(|| "malformed auth breaker state: no salt".to_string())?;
                Ok((tripped_at, fingerprint, salt))
            })
    }

    /// A parsed state as a breaker: a future `tripped_at`
    /// clamps to `now` (see `load`).
    fn restored(tripped_at: u64, fingerprint: String, salt: [u8; 16], now: u64) -> Self {
        AuthBreaker {
            tripped: Some(TrippedAuth {
                fingerprint,
                tripped_at: tripped_at.min(now),
                reason: "credentials rejected (restored after restart)".to_string(),
            }),
            salt,
            broker_state: None,
            seen_latch_epoch: 0,
        }
    }

    /// Restore a persisted tripped state. A verified-absent
    /// state file with no quarantine beside it is a closed
    /// breaker. Anything else — a dangling symlink at the state
    /// path (NotFound through the link, present on recheck),
    /// unreadable or malformed state, and a quarantine orphaned
    /// by a fail-safe interrupted before its replacement
    /// landed — fails safe, never open: the breaker starts
    /// tripped for the current fingerprint and a valid tripped
    /// state is written back at once, so a crash-loop must not
    /// re-present rejected credentials on every restart
    /// because the state file rotted. A future `tripped_at`
    /// (clock skew, hand edit) clamps to `now`, so it blocks
    /// for one probe interval from now, never arbitrarily far
    /// out.
    pub fn load(
        path: &std::path::Path,
        now: u64,
        fingerprint_for_salt: &dyn Fn(&[u8; 16]) -> String,
    ) -> Self {
        // A non-regular state file (a FIFO would block the
        // read, and the quarantine copy) fails safe without
        // opening it.
        if let Ok(meta) = path.metadata()
            && !meta.is_file()
        {
            return Self::fail_safe(
                path,
                now,
                fingerprint_for_salt,
                "auth breaker state is not a regular file",
                false,
            );
        }
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // NotFound through a dangling symlink is not
                // absence: recheck without following links, and
                // fail safe on anything present or unverifiable
                // at either path. Only verified absence of both
                // the state and its quarantine is a closed
                // breaker.
                // Quarantine first, as before: an existing
                // quarantine is preserved, never replaced by a
                // copy attempt of a dangling symlink.
                if crate::atomic::present_or_unverifiable(&quarantine_path(path)) {
                    return Self::fail_safe(
                        path,
                        now,
                        fingerprint_for_salt,
                        "auth breaker state missing beside its quarantine",
                        false,
                    );
                }
                if crate::atomic::present_or_unverifiable(path) {
                    return Self::fail_safe(
                        path,
                        now,
                        fingerprint_for_salt,
                        "auth breaker state missing on read but present or unverifiable on recheck",
                        true,
                    );
                }
                return AuthBreaker::default();
            }
            Err(e) => {
                return Self::fail_safe(
                    path,
                    now,
                    fingerprint_for_salt,
                    &format!("cannot read auth breaker state: {e}"),
                    true,
                );
            }
        };
        match Self::parse_state(&text) {
            Ok((tripped_at, fingerprint, salt)) => {
                Self::restored(tripped_at, fingerprint, salt, now)
            }
            Err(e) => Self::fail_safe(path, now, fingerprint_for_salt, &e, true),
        }
    }

    /// Load for the resolved namespace. Dry-run persists only to
    /// the shadow breaker file, seeded conservatively from live:
    /// a tripped live or shadow breaker stays tripped, so a dry
    /// restart cannot re-present rejected credentials. A trip
    /// for the current credential beats a later trip for a
    /// different one — later-wins across fingerprints would
    /// discard the current credential's trip and re-present
    /// it; between trips for the same credential state, the
    /// later trip wins. The live breaker file is read only —
    /// a corrupt live file fails safe in memory, never
    /// quarantined by dry.
    pub fn load_for_mode(
        queue_path: &str,
        dry: bool,
        now: u64,
        fingerprint_for_salt: &dyn Fn(&[u8; 16]) -> String,
    ) -> (Self, std::path::PathBuf) {
        let live_path = auth_breaker_state_path(queue_path);
        if !dry {
            let breaker = Self::load(&live_path, now, fingerprint_for_salt);
            return (breaker, live_path);
        }
        let shadow_path = crate::dry_run::shadow_path(&live_path);
        let shadow = Self::load(&shadow_path, now, fingerprint_for_salt);
        let live = Self::load_readonly(&live_path, now, fingerprint_for_salt);
        let current = |breaker: &Self| {
            breaker
                .tripped
                .as_ref()
                .is_some_and(|trip| trip.fingerprint == fingerprint_for_salt(&breaker.salt))
        };
        let merged = match (shadow.tripped.as_ref(), live.tripped.as_ref()) {
            (Some(shadow_trip), Some(live_trip)) => match (current(&shadow), current(&live)) {
                (true, false) => shadow,
                (false, true) => live,
                _ if live_trip.tripped_at > shadow_trip.tripped_at => live,
                _ => shadow,
            },
            (None, Some(_)) => live,
            _ => shadow,
        };
        if merged.is_tripped()
            && let Err(e) = merged.save(&shadow_path)
        {
            // The trip still blocks this process; a restart
            // re-derives it from the live/shadow state that
            // produced it. Logged, never silently dropped.
            eprintln!(
                "cannot persist the merged dry-run auth circuit breaker to {} ({e}): it blocks this process and a restart re-derives the trip",
                shadow_path.display()
            );
        }
        (merged, shadow_path)
    }

    /// Read-only load: malformed/missing-beside-quarantine state
    /// fails safe in memory without writing or quarantining.
    fn load_readonly(
        path: &std::path::Path,
        now: u64,
        fingerprint_for_salt: &dyn Fn(&[u8; 16]) -> String,
    ) -> Self {
        // Fail safe in memory only: any fail-safe write would
        // land beside `path`, in the live namespace.
        let fail_safe = || {
            let mut breaker = AuthBreaker::default();
            breaker.trip(
                now,
                &fingerprint_for_salt(&breaker.salt),
                "auth breaker state unreadable; failing safe".to_string(),
            );
            breaker
        };
        // A non-regular state file fails safe in memory
        // without opening it (a FIFO would block the read).
        if let Ok(meta) = path.metadata()
            && !meta.is_file()
        {
            return fail_safe();
        }
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if crate::atomic::present_or_unverifiable(&quarantine_path(path))
                    || crate::atomic::present_or_unverifiable(path)
                {
                    return fail_safe();
                }
                return AuthBreaker::default();
            }
            Err(_) => return fail_safe(),
        };
        match Self::parse_state(&text) {
            Ok((tripped_at, fingerprint, salt)) => {
                Self::restored(tripped_at, fingerprint, salt, now)
            }
            Err(_) => fail_safe(),
        }
    }

    /// The fail-safe restore for unreadable/malformed state (or
    /// an orphan quarantine): start tripped for the current
    /// fingerprint and persist that state immediately. The
    /// original is copied to the quarantine, never renamed
    /// away, and stays at the state path until the replacement
    /// is atomically installed over it: a failed write or an
    /// exit between the steps leaves the malformed original
    /// (or the orphan quarantine) for the next restart to fail
    /// safe on again, instead of a missing file reading as a
    /// closed breaker. Every step is logged; a failed
    /// quarantine copy or write still returns the tripped
    /// breaker (the cycle-end save retries).
    fn fail_safe(
        path: &std::path::Path,
        now: u64,
        fingerprint_for_salt: &dyn Fn(&[u8; 16]) -> String,
        cause: &str,
        quarantine_original: bool,
    ) -> Self {
        let quarantine = quarantine_path(path);
        if quarantine_original {
            // Replace any stale quarantine without following a
            // symlink planted at its path; the original stays
            // put throughout, so an interruption here loses
            // only the forensic copy.
            let _ = std::fs::remove_file(&quarantine);
            let copied = std::fs::File::open(path).and_then(|mut original| {
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.mode(0o600);
                }
                let mut copy = options.open(&quarantine)?;
                std::io::copy(&mut original, &mut copy)?;
                copy.sync_all()
            });
            match copied {
                Ok(()) => eprintln!(
                    "{cause}: quarantined to {}; auth circuit breaker starts tripped (fail safe, not open)",
                    quarantine.display()
                ),
                Err(e) => eprintln!(
                    "{cause}: cannot quarantine to {} ({e}); auth circuit breaker starts tripped (fail safe, not open)",
                    quarantine.display()
                ),
            }
        } else {
            eprintln!(
                "{cause}: quarantined state at {}; auth circuit breaker starts tripped (fail safe, not open)",
                quarantine.display()
            );
        }
        let mut breaker = AuthBreaker::default();
        breaker.tripped = Some(TrippedAuth {
            fingerprint: fingerprint_for_salt(&breaker.salt),
            tripped_at: now,
            reason: "auth breaker state unreadable; failing safe".to_string(),
        });
        if let Err(e) = breaker.save(path) {
            eprintln!(
                "cannot persist the fail-safe auth circuit breaker ({e}): it blocks this process and the cycle-end save retries; a restart before a successful save re-reads the malformed or quarantined state and fails safe again"
            );
        }
        breaker
    }
}

/// The quarantine beside an auth-breaker state file: the
/// malformed original, copied there by the fail-safe restore.
fn quarantine_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut quarantine = path.as_os_str().to_os_string();
    quarantine.push(".corrupt");
    std::path::PathBuf::from(quarantine)
}

/// Remove one auth-breaker state file; already-gone is success.
/// A removal fsyncs the parent directory before returning, so
/// the clear's quarantine removal is durable before the state
/// removal starts (see [`AuthBreaker::save`]); the fsync
/// failure policy is [`crate::atomic::sync_parent_dir`]'s.
fn remove_state_file(path: &std::path::Path, what: &str) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            crate::atomic::sync_parent_dir(path, "removing", "file removed", "the removal");
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot remove {what}: {e}")),
    }
}

/// The auth-breaker state file: beside the queue store, so it
/// survives restarts with the rest of the daemon state.
pub fn auth_breaker_state_path(queue_path: &str) -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(queue_path);
    path.as_mut_os_string().push(".auth-breaker.json");
    path
}

/// Build the default OBS client from the current credential
/// resolution (geectl config + environment), the same
/// resolution the poll's per-instance clients use. The daemon
/// calls this every cycle, so a rotated credential reaches
/// the pipeline and cleanup clients too — a startup-captured
/// client would re-present the old rejected credential and
/// re-trip under the new fingerprint until restart.
pub fn build_default_obs_client<'a>(
    geectl_http: &'a UreqClient,
) -> Result<SshObsClient<'a>, String> {
    default_obs_binding(geectl_http).map(|(client, _)| client)
}

fn default_obs_binding(geectl_http: &UreqClient) -> Result<(SshObsClient<'_>, String), String> {
    let file_config = geectl::config::load_config().map_err(|e| e.to_string())?;
    let effective = geectl::config::effective_config(&file_config).map_err(|e| e.to_string())?;
    let obs_url = effective
        .config
        .obs_url
        .as_deref()
        .unwrap_or(geectl::obs::OBS_API_BASE);
    let credentials =
        geectl::auth::EnvObsAuth::credentials_for_url(obs_url, obs_url, &file_config.instances)
            .map_err(|e| e.to_string())?;
    if let Some(refusal) = crate::credential_policy::obs_credential_refusal(&credentials) {
        return Err(refusal);
    }
    SshObsClient::with_base_and_credentials(geectl_http, obs_url, credentials)
        .map(|client| (client, obs_url.to_owned()))
        .map_err(|e| e.to_string())
}

/// Whether an environment variable name carries non-geectl
/// credential material the daemon presents: the forge tokens
/// (plain and per-host), Jira, Bugzilla, Redmine, every
/// `<PROVIDER>_API_KEY` model-provider key, and the webhook
/// URLs whose path carries the secret. Geectl variables are
/// not selected by name: only the winning credential's
/// source variables enter the fingerprint, from its
/// descriptor (see [`credential_fingerprint`]) — a shadowed
/// scope's or losing form's variable is not presented, so
/// rotating it must not re-probe rejected credentials. A
/// credential source missing here is a rotation the breaker
/// cannot see.
fn is_credential_env_name(name: &str) -> bool {
    is_token_env_name(name, crate::sources::github::TOKEN_ENV)
        || is_token_env_name(name, crate::sources::gitlab::TOKEN_ENV)
        || name.starts_with("JIRA_")
        || name.starts_with("BUGZILLA_")
        || name.starts_with("REDMINE_")
        || name.ends_with("_API_KEY")
        || name.ends_with("_WEBHOOK_URL")
}

/// The plain token variable or a per-host variant; a longer
/// unrelated name sharing the prefix is not a credential
/// source.
fn is_token_env_name(name: &str, token_env: &str) -> bool {
    name.strip_prefix(token_env)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("_"))
}

/// The credential-relevant selection in the freshcrab config:
/// which forges and instances the daemon presents credentials
/// to (`forges`, `maintenance_gitea_host`, `jira_base_url`,
/// `redmine_base_url`), as a length-prefixed encoding. Nothing
/// else in the config selects a credential: scope, priority
/// overrides, caps, and the agent model do not, so a UI
/// priority/scope write must not flip the fingerprint and
/// re-probe rejected credentials. Forge entries sort, so
/// reordering the list is not a selection change either.
fn credential_selection(config: &Config) -> Vec<u8> {
    fn field(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    let mut forges: Vec<(&str, &str)> = config
        .forges
        .iter()
        .map(|entry| (entry.forge.as_str(), entry.instance.as_str()))
        .collect();
    forges.sort_unstable();
    let mut out = Vec::new();
    out.extend_from_slice(&(forges.len() as u64).to_le_bytes());
    for (forge, instance) in forges {
        field(&mut out, forge.as_bytes());
        field(&mut out, instance.as_bytes());
    }
    field(&mut out, config.maintenance_gitea_host.as_bytes());
    field(&mut out, config.jira_base_url.as_bytes());
    field(&mut out, config.redmine_base_url.as_bytes());
    out
}

/// Fingerprint of the credential material the daemon would
/// present this cycle: for geectl, exactly the winning
/// credentials from instance enumeration — each descriptor's
/// effective scope, winning form, and source variables, the
/// source variables' values, the winning file's contents, and
/// the companion private key's contents beside a public-key
/// file (its existence included)
/// — plus every non-geectl credential-bearing environment
/// variable, the geectl config file, and the freshcrab
/// config's forge/instance selection
/// (`credential_selection`) — never the whole freshcrab
/// config, whose UI-written scope/priority fields would
/// re-probe rejected credentials on every write. The config
/// is the effective one (the last good reload), so a broken
/// edit mid-flight changes nothing until it loads. Salted
/// SHA-256 hex digest under the breaker's `salt`. Hashed,
/// never logged; only equality matters (changed credentials
/// probe at once). The value is persisted in the auth-breaker
/// state under a per-install salt, so the digest differs
/// across installs and precomputed guess tables do not
/// transfer; the salt is persisted beside the digest, so this
/// is change detection, not password storage. SHA-256 is
/// fixed by its specification, never std's `DefaultHasher`,
/// whose algorithm std does not guarantee across releases.
fn credential_fingerprint(config: &Config, salt: &[u8; 16]) -> String {
    // The winning geectl credentials, from the same
    // enumeration the poll resolves: descriptor identity,
    // source-variable names, and winning files. An
    // unscannable instance or a misconfigured arm contributes
    // its reason, so fixing it flips the fingerprint; an
    // enumeration failure contributes its error likewise.
    let mut winning_vars: HashSet<String> = HashSet::new();
    let mut dotenv_winning_vars: HashSet<String> = HashSet::new();
    let mut files: Vec<Option<Vec<u8>>> = Vec::new();
    match enumerate_instances() {
        Ok(scan) => {
            for instance in &scan.instances {
                for (backend, descriptor) in [
                    ("obs", &instance.obs_descriptor),
                    ("gitea", &instance.gitea_descriptor),
                ] {
                    if let Some(descriptor) = descriptor {
                        winning_vars
                            .extend(descriptor.source_vars().into_iter().map(str::to_string));
                        // A `.env`-supplied winning variable is
                        // not in the process environment: its
                        // value hashes from the dotenv map
                        // below, or rotating it in `.env` would
                        // not flip the fingerprint.
                        dotenv_winning_vars.extend(
                            descriptor
                                .passthrough_vars()
                                .into_iter()
                                .filter(|var| {
                                    var.origin() == geectl::auth::CredentialVarOrigin::Dotenv
                                })
                                .map(|var| var.name().to_string()),
                        );
                        files.push(Some(descriptor_fingerprint_bytes(
                            backend,
                            &instance.alias,
                            &instance.url,
                            descriptor,
                        )));
                        files.extend(descriptor_file_fingerprint_inputs(descriptor));
                    }
                }
                for error in [&instance.obs_error, &instance.gitea_error]
                    .into_iter()
                    .flatten()
                {
                    files.push(Some(
                        format!("error:{}:{}:{error}", instance.alias, instance.url).into_bytes(),
                    ));
                }
            }
            for (alias, reason) in &scan.unscannable {
                files.push(Some(format!("unscannable:{alias}:{reason}").into_bytes()));
            }
        }
        Err(e) => files.push(Some(format!("enumerate:{e}").into_bytes())),
    }
    // vars_os: a non-Unicode value must not panic the daemon
    // loop (a crash loop would also reset the breaker).
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            is_credential_env_name(&name) || winning_vars.contains(name.as_ref())
        })
        .collect();
    if !dotenv_winning_vars.is_empty() {
        match geectl::auth::load_dotenv() {
            Ok(Some(dotenv)) => {
                for name in &dotenv_winning_vars {
                    if let Some(value) = dotenv.get(name) {
                        vars.push((
                            std::ffi::OsString::from(name),
                            std::ffi::OsString::from(value),
                        ));
                    }
                }
            }
            Ok(None) => {}
            Err(e) => files.push(Some(format!("dotenv:{e}").into_bytes())),
        }
    }
    vars.sort();
    // The geectl config file: instance credentials resolved
    // from it rotate there, not in the environment.
    files.push(
        geectl::config::config_path()
            .ok()
            .and_then(|path| std::fs::read(path).ok()),
    );
    files.push(Some(credential_selection(config)));
    credential_fingerprint_of(&vars, &files, salt)
}

/// One winning credential's descriptor as fingerprint input:
/// backend, instance alias and URL, effective scope, winning
/// form, and source variables, length-prefixed so field
/// boundaries are unambiguous. No secret and no username
/// value: the descriptor carries neither.
fn descriptor_fingerprint_bytes(
    backend: &str,
    alias: &str,
    url: &str,
    descriptor: &ResolvedCredential,
) -> Vec<u8> {
    fn field(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    let mut out = Vec::new();
    field(&mut out, backend.as_bytes());
    field(&mut out, alias.as_bytes());
    field(&mut out, url.as_bytes());
    match descriptor.effective_scope() {
        geectl::auth::CredentialScope::Plain => field(&mut out, b"plain"),
        geectl::auth::CredentialScope::Alias(scope_alias) => {
            field(&mut out, b"alias");
            field(&mut out, scope_alias.as_bytes());
        }
    }
    field(&mut out, descriptor.winning_form().as_str().as_bytes());
    field(&mut out, descriptor.source_var().as_bytes());
    field(&mut out, descriptor.username_var().unwrap_or("").as_bytes());
    field(
        &mut out,
        descriptor
            .file_path()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default()
            .as_bytes(),
    );
    field(
        &mut out,
        descriptor.key_fingerprint().unwrap_or("").as_bytes(),
    );
    field(&mut out, descriptor.source_var_origin().as_str().as_bytes());
    field(
        &mut out,
        descriptor
            .username_var_origin()
            .map(|origin| origin.as_str())
            .unwrap_or("")
            .as_bytes(),
    );
    field(
        &mut out,
        descriptor
            .key_kind()
            .map(|kind| kind.as_str())
            .unwrap_or("")
            .as_bytes(),
    );
    field(
        &mut out,
        descriptor.agent_socket_var().unwrap_or("").as_bytes(),
    );
    out
}

/// The winning credential's file contents as fingerprint
/// inputs: the descriptor's file, and beside a public-key
/// file its companion private key — the credential actually
/// presented signs with the companion (or the agent), so
/// adding, replacing, or fixing the companion with the same
/// `.pub` file must flip the fingerprint and re-probe a
/// tripped breaker, like a private-key-file or `_FILE`
/// rotation does. An absent or unreadable file is `None`, so
/// existence flips the fingerprint too.
fn descriptor_file_fingerprint_inputs(descriptor: &ResolvedCredential) -> Vec<Option<Vec<u8>>> {
    let mut inputs = Vec::new();
    if let Some(path) = descriptor.file_path() {
        inputs.push(std::fs::read(path).ok());
    }
    if let Some(companion) = descriptor.companion_private_key_path() {
        inputs.push(std::fs::read(companion).ok());
    }
    inputs
}

/// The pure core of [`credential_fingerprint`]: salted SHA-256
/// over a length-prefixed encoding of the domain separator,
/// the salt, the sorted variables, and the file contents in
/// order (`None` for an unreadable file, so a file appearing
/// or vanishing flips the fingerprint, and an empty file
/// differs from a missing one). The length prefixes keep field
/// boundaries unambiguous: no two different variable sets
/// encode to the same byte stream.
fn credential_fingerprint_of(
    vars: &[(std::ffi::OsString, std::ffi::OsString)],
    files: &[Option<Vec<u8>>],
    salt: &[u8; 16],
) -> String {
    use sha2::{Digest as _, Sha256};
    fn field(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    let mut hasher = Sha256::new();
    field(&mut hasher, b"freshcrab-auth-breaker-fingerprint-v3");
    field(&mut hasher, salt);
    hasher.update((vars.len() as u64).to_le_bytes());
    for (name, value) in vars {
        field(&mut hasher, name.as_encoded_bytes());
        field(&mut hasher, value.as_encoded_bytes());
    }
    hasher.update((files.len() as u64).to_le_bytes());
    for file in files {
        match file {
            Some(bytes) => {
                hasher.update([1]);
                field(&mut hasher, bytes);
            }
            None => {
                hasher.update([0]);
            }
        }
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// What one cycle did: continue with the next cycle, pause (the
/// kill switch is on — the loop sleeps and re-checks), or stop
/// (the monthly budget is spent, or the budget gate cannot be
/// trusted — the daemon finishes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CycleOutcome {
    /// Run the next cycle after the poll interval.
    Continue,
    /// The kill switch is on: sleep and re-check.
    Paused,
    /// The monthly budget is spent: finish the daemon (exit 0).
    Stop(String),
    /// A budget gate or check failed: finish the daemon with an
    /// error (exit 1), so a supervisor can tell a failed gate or
    /// check from clean exhaustion — the same failure startup
    /// maps to exit 1.
    StopFailed(String),
}

/// Reclaim stale locks in both stores at run start, and persist
/// the result: a lock a dead worker held is dropped (or the item
/// parked when the lock carries an unreconciled action intent),
/// so the daemon never starts behind a lock nobody holds. The
/// save is part of the reclaim — without it the next start would
/// reclaim the same locks again.
pub fn reclaim_at_startup(
    queue: &mut Queue,
    now: u64,
    dry_run: &DryRun,
    claim_window: &dyn Fn(crate::config::AgentBackend) -> u64,
) -> Result<ReclaimSummary, String> {
    // The startup reclaim is the one reclaim pass
    // (`reclaim_for_cycle` in `pipeline.rs`): the daemon runs it
    // once at start, and the pipeline runs it once per cycle, so
    // the startup and per-cycle reclaims are the same driver, not
    // two copies of the same four store calls.
    reclaim_for_cycle(queue, now, dry_run, &PodmanInspector, claim_window)
}

/// Probe the budget headroom for one cycle: a `check` with a zero
/// `TokenUsage` estimate, then immediately `release` the
/// reservation. Zero tokens cost nothing and need no model price
/// (`cost_of` returns early on a zero total), so the probe reuses
/// the exact cap/allowance decision logic without spending
/// anything — and without needing a model the daemon does not use
/// yet. The reservation is released on `Proceed` (the probe holds
/// nothing); on `Throttled` / `BudgetExhausted` there is no
/// reservation to release.
pub fn budget_headroom(observer: &mut Observer) -> Result<BudgetDecision, BudgetError> {
    let decision = observer.check(
        BudgetClient::Obs,
        "",
        TokenUsage {
            input: 0,
            output: 0,
        },
    )?;
    if let BudgetDecision::Proceed(reservation) = &decision {
        observer.release(reservation.id);
    }
    Ok(decision)
}

/// The outcome of ingesting one poll's items into the review queue.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestReport {
    /// Items upserted as records that did not exist yet.
    pub upserted: usize,
    /// Items that refreshed a record that already existed.
    pub updated: usize,
    /// Items whose handle or label could not be mapped to a
    /// record key (an unknown forge label, a handle shape the
    /// ingest does not know).
    pub skipped_unknown: usize,
    /// Items whose target repository is outside the watch scope
    /// (see `Config::admits_target`): the pipeline's
    /// discovery would drop them before acting, so ingesting them
    /// only buys a wasted show/refresh per record.
    pub skipped_out_of_scope: usize,
    /// GitHub, GitLab, Bugwarden, Jira, or Redmine records marked
    /// terminal because the
    /// cycle's complete poll did not list them: the ref left the
    /// server (closed or merged) or the watch.
    pub marked_terminal: usize,
}

/// Map a polled submission to its review-record key: the instance
/// alias and the reference (`obs:<id>`,
/// `gitea:<owner>/<repo>#<number>`,
/// `github:<owner>/<repo>#<number>`,
/// `gitlab:<project-path>!<iid>`, `bugzilla:<id>`,
/// `jira:<key>`, or `redmine:<id>`), plus the
/// handle label the item arrived under: the label resolves to the
/// instance URL on the item's forge (`label_to_url`), which is
/// what the configured-alias check keys on. The handle
/// is built by `obs_handle` / `gitea_handle` / `github_handle` /
/// `gitlab_handle` / `bugzilla_handle` / `jira_handle` in
/// [`crate::sources`]; this
/// is the inverse parse. `label_to_alias` maps the handle's label
/// — the URL host, the geectl alias, or the forge name for the
/// default instance — to the alias the record is keyed by, keyed
/// per (forge, label): one host can serve the OBS API and the Gitea
/// API under different geectl aliases, and a forge-agnostic map
/// would resolve the shared label first-wins to one alias for both
/// forges.
/// The GitLab reference keys on the project path (`item.target`) while
/// the handle keys on the numeric project id: a merge request with
/// no derivable path maps to no key, since path-less requests
/// would collide on one reference.
/// Split one handle into its (alias, label, key): strip the
/// forge's `handle_prefix`, split label/reference on the last
/// `:`, resolve the alias, and rebuild the key as
/// `{prefix}{reference}`. The one spine every `ingest_key` arm
/// reads, so a parse change lands once; each arm keeps only how
/// the key is rebuilt — only GitLab rebuilds it, keying on the
/// target path instead of the numeric project id.
fn ingest_handle_parts(
    item: &SourceItem,
    label_to_alias: &HashMap<(ForgeKind, String), String>,
) -> Option<(String, String, String)> {
    let prefix = item.forge.handle_prefix();
    let rest = item.forge.strip_handle_prefix(&item.handle)?;
    let (label, reference) = rest.rsplit_once(':')?;
    let alias = label_to_alias.get(&(item.forge, label.to_string()))?;
    Some((
        alias.clone(),
        label.to_string(),
        format!("{prefix}{reference}"),
    ))
}

fn ingest_key(
    item: &SourceItem,
    label_to_alias: &HashMap<(ForgeKind, String), String>,
) -> Option<(String, String, String)> {
    match item.forge {
        ForgeKind::Obs => {
            let (alias, label, key) = ingest_handle_parts(item, label_to_alias)?;
            Some((alias, key, label))
        }
        ForgeKind::Gitea => {
            let (alias, label, key) = ingest_handle_parts(item, label_to_alias)?;
            Some((alias, key, label))
        }
        ForgeKind::GitHub => {
            let (alias, label, key) = ingest_handle_parts(item, label_to_alias)?;
            Some((alias, key, label))
        }
        ForgeKind::GitLab => {
            let (alias, label, key) = ingest_handle_parts(item, label_to_alias)?;
            let (_, iid) = key.split_once('!')?;
            if item.target.is_empty() {
                return None;
            }
            Some((
                alias,
                format!("{}{}!{iid}", ForgeKind::GitLab.handle_prefix(), item.target),
                label,
            ))
        }
        ForgeKind::Bugwarden => {
            let (alias, label, key) = ingest_handle_parts(item, label_to_alias)?;
            Some((alias, key, label))
        }
        ForgeKind::Jira => {
            let (alias, label, key) = ingest_handle_parts(item, label_to_alias)?;
            Some((alias, key, label))
        }
        ForgeKind::Redmine => {
            let (alias, label, key) = ingest_handle_parts(item, label_to_alias)?;
            Some((alias, key, label))
        }
    }
}

/// True when a polled item's status names an open submission:
/// `open` on OBS, Gitea, GitHub, and Redmine, `opened` on
/// GitLab, and —
/// for a Bugzilla bug — one of the pinned open statuses
/// (`OPEN_STATUSES`, shared with the bugwarden source, never
/// re-spelled here) — and, for a Jira issue, a non-done status
/// category key (`new`, `indeterminate`), read by the jira
/// source's `is_open_category_key`, never re-spelled here. The
/// record vocabulary has one open spelling; the GitLab source,
/// the bugwarden source, and the Jira poll carry the forge-native
/// spellings.
fn item_is_open(item: &SourceItem) -> bool {
    if item.forge == ForgeKind::Bugwarden {
        return crate::sources::bugwarden::is_open_status(&item.status);
    }
    if item.forge == ForgeKind::Jira {
        return crate::sources::jira::is_open_category_key(&item.status);
    }
    item.status == "open" || item.status == "opened"
}

/// Ingest one poll's items into the review queue: each submission
/// becomes (or refreshes) a review record keyed by
/// (instance alias, reference), with `binding: None` until
/// `discover()` fills it in — the acting stages refuse
/// binding-less records, so an ingested record is never acted on
/// before the pipeline has seen the server state. The record's
/// status follows the item: `open` (`opened` on GitLab) stays open,
/// anything else (`merged`, …) is terminal — `discover()` re-opens a record
/// the server still shows open, and the upsert re-opens a
/// terminal record the same way, so either order converges. A
/// GitHub, GitLab, Bugwarden, Jira, or Redmine record the
/// cycle's complete poll
/// did not list is marked terminal: the polls list open items only,
/// so a record absent from a complete, untruncated poll left the
/// server (closed or merged) or the poll-level watch (its repo left
/// the configured repos, or the poll-level packages narrowed; a bug
/// record is absent once its status leaves the open set or the
/// quicksearch no longer matches it). The delivered set holds every polled item the
/// ingest can key, before the ingest-side filters, so a
/// listed-but-skipped item still counts as delivered and its
/// record stays open. A GitLab row with no derivable project
/// path has no key, so its poll reports truncated and the forge
/// never enters `complete_polls`: the sweep never runs on a poll
/// that could not enumerate identities completely. `complete_polls`
/// names the (forge, instance alias) pairs that polled
/// completely; a truncated, down, or unconfigured forge is never
/// in it, so an absent record is never marked terminal on an
/// incomplete read. The sweep covers GitHub, GitLab, Bugwarden, Jira, and
/// Redmine:
/// the OBS/Gitea arms re-check their records through
/// `discover()`. An
/// existing record keeps its binding (and with it its
/// classification): upserting with no binding would reset it.
/// A bug becomes a review record like any submission
/// (`bugzilla:<id>` on `bugzilla.opensuse.org`, backend
/// `bugwarden`): binding-less and triage-only — the acting stages
/// refuse binding-less records, so a bug record is visible for
/// overview and triage and never acted on. A bug record is marked
/// terminal by the sweep when a complete bugwarden poll no longer
/// lists it — the poll asks only for open statuses, so a resolved
/// bug is not delivered, and the sweep is the leg that retires it.
/// Items whose target
/// repository is outside the watch scope are skipped the same way:
/// the pipeline's discovery applies the same predicate before
/// acting (and re-discovers in-scope records on its own search,
/// own filings included), so dropping one here loses nothing the
/// pipeline would act on — it only skips the show/refresh an
/// out-of-scope record would cost. For a bug the scope check is
/// the exclusions-only predicate (`Config::watched_bug`): the
/// package list never names a `product/component` target.
/// The skip is ingest-only: the item still counts as delivered,
/// so the sweep leaves its record open, like the OBS/Gitea arm
/// leaves an open-but-out-of-scope ref untouched. The
/// scope-retirement split -- which leg leaves an excluded record
/// open and which retires it -- is stated once in
/// `docs/review-queue.md` (Scope retirement).
/// The ingest saves the queue, so the records survive a pipeline
/// that fails before its own save.
// The label maps and the descriptor map push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn ingest_poll_items(
    review: &mut ReviewQueue,
    items: &[SourceItem],
    label_to_alias: &HashMap<(ForgeKind, String), String>,
    label_to_url: &HashMap<(ForgeKind, String), String>,
    config: &Config,
    complete_polls: &[(ForgeKind, String)],
    dry_run: &DryRun,
    descriptors: &HashMap<(ForgeKind, String), ResolvedCredential>,
) -> Result<IngestReport, ReviewQueueError> {
    ingest_poll_items_with_vars(
        review,
        items,
        label_to_alias,
        label_to_url,
        config,
        complete_polls,
        dry_run,
        descriptors,
        &crate::sources::env_token_set,
    )
}

/// The injectable half of `ingest_poll_items`: `vars` reports
/// whether a variable supplies a credential value (non-blank after
/// trimming), so tests pin the GitHub/GitLab credential reference
/// with a canned map instead of the process environment.
/// `descriptors` is the resolved-credential descriptor per
/// (forge, instance URL) from instance enumeration, so an
/// OBS/Gitea record names the variable geectl's resolution
/// actually read. Keyed per (forge, URL), not per alias or
/// host: two scan instances can share the alias `default` with
/// different descriptors — across forges, and on one forge at
/// different URLs — and two same-forge instances on one host
/// can differ by scheme or path, so an alias or host map would
/// let one instance's item read another's descriptor.
/// `label_to_url` resolves the handle label to the instance URL
/// the item was polled from, keyed per (forge, label): a label
/// the forges share — the `default` alias — resolves to the
/// instance on the item's own forge, first-wins the same way
/// `client_for` resolves the label to its client on that forge.
// The function takes its inputs flat; the injected variable lookup
// and the descriptor map push this one past clippy's argument
// count.
#[allow(clippy::too_many_arguments)]
fn ingest_poll_items_with_vars(
    review: &mut ReviewQueue,
    items: &[SourceItem],
    label_to_alias: &HashMap<(ForgeKind, String), String>,
    label_to_url: &HashMap<(ForgeKind, String), String>,
    config: &Config,
    complete_polls: &[(ForgeKind, String)],
    dry_run: &DryRun,
    descriptors: &HashMap<(ForgeKind, String), ResolvedCredential>,
    vars: &dyn Fn(&str) -> bool,
) -> Result<IngestReport, ReviewQueueError> {
    let mut report = IngestReport::default();
    // Watch scopes prepared once per forge: the ingest check
    // asks per item, never re-scanning the configured lists.
    let mut scopes: std::collections::HashMap<ForgeKind, crate::config::PreparedWatchScope> =
        std::collections::HashMap::new();
    let mut delivered: HashSet<(String, String)> = HashSet::new();
    for item in items {
        // The delivered set keys on the polled item, before the
        // ingest-side filters: the poll listed the ref, so an
        // item the filters skip is still on the server, and the
        // sweep must not retire its record on that absence. Only
        // a record a complete poll did not list at all left the
        // server or the poll-level watch.
        let key = ingest_key(item, label_to_alias);
        if let Some((instance, reference, _)) = &key {
            // The delivered key is the reference identity: a
            // case-variant listing delivered the stored
            // record, whatever spelling each side carries.
            delivered.insert((instance.clone(), identity_reference(reference)));
        }
        // The ingest-side scope check is the one per-forge rule
        // (`Config::admits_target`): a bug carries a
        // `product/component` target, never an OBS
        // `project/package`, so only the exclusions check applies,
        // on the component name — the quicksearch is the bug
        // scope. A Jira issue carries a bare project key target,
        // which the package list cannot name either: only the
        // configured `jira_projects` list admits it. The poll
        // reads the same rule through `scope_for_forge`, so the
        // two halves cannot disagree about a forge's scope.
        let in_scope = scopes
            .entry(item.forge)
            .or_insert_with(|| config.prepare_scope(item.forge))
            .admits_target(&item.target);
        if !in_scope {
            report.skipped_out_of_scope += 1;
            eprintln!(
                "ingest: {} targets {} which is outside the watch scope; skipped",
                item.handle, item.target
            );
            continue;
        }
        let Some((instance, reference, label)) = key else {
            report.skipped_unknown += 1;
            eprintln!(
                "ingest: cannot map {} to a review record; skipped",
                item.handle
            );
            continue;
        };
        // Carry the existing binding into the upsert: upserting
        // with no binding would reset the classification of a
        // record discovery already bound.
        let binding = review
            .record(&instance, &reference)
            .and_then(|record| record.binding.clone());
        let mut record = ReviewRecord::new(
            &reference,
            &instance,
            item.forge.as_str(),
            &item.title,
            &item.author,
            binding,
        );
        // The credential reference names the variable that
        // supplied the credentials, from the descriptor of the
        // instance the item was polled from. Keyed per (forge,
        // URL): neither the alias nor the host can tell two
        // same-forge instances apart (shared `default` alias,
        // or one host differing by scheme or path), so the
        // descriptor comes from the instance URL the handle
        // label resolves to. `label_to_url` resolves per forge,
        // first-wins the same way `client_for` does on that
        // forge, so an alias- or forge-labeled item resolves to
        // the instance that client would serve. An unknown
        // label names nothing: never a descriptor on a guess.
        let descriptor = label_to_url
            .get(&(item.forge, label.clone()))
            .and_then(|url| descriptors.get(&(item.forge, url.clone())));
        record.credential_ref =
            credential_ref_for(item.forge.as_str(), &instance, descriptor, vars);
        // The Bugzilla status rides on the record beside the queue
        // status: a triage queue that cannot show whether a bug is
        // UNCONFIRMED or IN_PROGRESS cannot triage. Only bugs
        // carry one; every other forge leaves it empty.
        if item.forge == ForgeKind::Bugwarden {
            record.bugzilla_status = item.status.clone();
        }
        // The GitHub head, review state, and check state ride on
        // the record beside the queue status the same way: a
        // catch-up loop that cannot show the head a review state
        // was read at cannot judge it, and one that cannot show
        // whether the checks passed cannot judge the head either.
        // Review/check state is GitHub-only; the head also rides
        // GitLab records as their act binding.
        if matches!(item.forge, ForgeKind::GitHub | ForgeKind::GitLab) {
            // One direct-forge ingest shape: head binding, asks,
            // assignees, and review/check state ride the record
            // the same way on both forges — the shared core
            // reads one shape, never per-forge copies.
            record.head = item.head.clone();
            record.asked_reviewers = item.asked_reviewers.clone();
            record.asked_teams = item.asked_teams.clone();
            record.assignees = item.assignees.clone();
            record.review_state = item.review_state.clone();
            record.review_sha = item.review_sha.clone();
            record.reviews = item
                .reviews
                .iter()
                .map(|review| ReviewEntry {
                    reviewer: review.reviewer.clone(),
                    state: review.state.clone(),
                    when: review.when.clone(),
                    event_id: review.event_id,
                    commit_id: review.commit_id.clone(),
                })
                .collect();
            record.check_state = item.check_state.clone();
            record.check_sha = item.check_sha.clone();
            record.checks = item
                .checks
                .iter()
                .map(|check| CheckEntry {
                    name: check.name.clone(),
                    app: check.app.clone(),
                    state: check.state.clone(),
                    when: check.when.clone(),
                    event_id: check.event_id,
                })
                .collect();
        }
        // The instance base rides on the item: the source that
        // polled it stamps its own base URL (Jira: its
        // `base_url`), so ingest stamps the record's instance URL
        // forge-agnostically instead of re-reading the config
        // per forge. The Jira browse link needs the site root —
        // the Jira instance label is always the forge name, never
        // a host, so the link builder has nothing to build from
        // unless the item carries it. An empty base (Jira
        // unnamed) leaves the record link-less, like before.
        if !item.instance_url.is_empty() {
            record.instance_url = item.instance_url.clone();
        }
        if !item_is_open(item) {
            record.status = "terminal".to_string();
        }
        if review.upsert(record) {
            report.upserted += 1;
        } else {
            report.updated += 1;
        }
    }
    // The terminal sweep: a GitHub, GitLab, Bugwarden, Jira, or
    // Redmine record a
    // complete poll did not list left the server or the poll-level watch.
    // The delivered set keys on (instance, reference), the record
    // key, and holds every polled item the ingest can key,
    // including ones the ingest-side filters skipped, so a GitLab
    // rename retires the old-path record while the new-path one
    // upserts above, and a listed-but-excluded item never retires
    // its record. The split across the three legs is stated once
    // in `docs/review-queue.md` (Scope retirement). A GitLab row with
    // no derivable project path has
    // no key; its poll reports truncated, so the forge is absent
    // from `complete_polls` and the sweep skips it.
    let missing: Vec<(String, String)> = review
        .entries()
        .iter()
        .filter_map(|record| {
            if record.status == "terminal" {
                return None;
            }
            // A human-decided record is never swept: the decision
            // is final, and `record_human_decision` already
            // terminalizes it — the sweep filter itself must never
            // retire one on a false absence. Defense in depth.
            if record.human_decision.is_some() {
                return None;
            }
            let forge = match ForgeKind::from_str(record.backend.as_str()) {
                Ok(forge) if forge.is_swept_on_absence() => forge,
                _ => return None,
            };
            if !complete_polls
                .iter()
                .any(|(poll_forge, instance)| *poll_forge == forge && instance == &record.instance)
            {
                return None;
            }
            if delivered.contains(&(
                record.instance.clone(),
                identity_reference(&record.reference),
            )) {
                return None;
            }
            Some((record.instance.clone(), record.reference.clone()))
        })
        .collect();
    for (instance, reference) in missing {
        if review.mark_terminal(&instance, &reference) {
            report.marked_terminal += 1;
            eprintln!("ingest: {reference} on {instance} is no longer listed: marked terminal");
        }
    }
    review.save(dry_run)?;
    Ok(report)
}

/// The labels a registry client registers under for one
/// instance: the URL host, the geectl alias, and — for the
/// default instance — the forge name (`obs` / `gitea`), so a bare
/// config entry resolves to the default instance. A client must
/// be findable by every label a config entry can carry
/// (`client_for` matches the entry's instance exactly):
/// registering only the host strands bare entries and
/// alias-labeled entries. Mirrors `label_to_alias` (the ingest
/// side), which maps the same labels, per forge, to the alias.
fn client_labels(instance: &Instance, forge: &str) -> Vec<String> {
    let labels = vec![
        crate::url::url_host(&instance.url).to_string(),
        instance.alias.clone(),
    ];
    let mut labels = if instance.alias == "default" {
        labels.into_iter().chain([forge.to_string()]).collect()
    } else {
        labels
    };
    let mut seen = std::collections::HashSet::new();
    labels.retain(|label| seen.insert(label.clone()));
    labels
}

/// The (forge, label) keys one instance contributes to
/// `label_to_alias`, for the arms whose clients built. A label is
/// the URL host, the geectl alias, or the forge name for the default
/// instance — the same labels `client_for` resolves per forge. An
/// arm that did not build contributes nothing: its labels must not
/// claim the map, or a second instance at the same host would lose
/// its own forge's entries first-wins to an instance that cannot
/// serve them.
fn built_label_keys(
    instance: &Instance,
    obs_built: bool,
    gitea_built: bool,
) -> Vec<(ForgeKind, String)> {
    let mut keys = Vec::new();
    if obs_built {
        for label in client_labels(instance, "obs") {
            keys.push((ForgeKind::Obs, label));
        }
    }
    if gitea_built {
        for label in client_labels(instance, "gitea") {
            keys.push((ForgeKind::Gitea, label));
        }
    }
    keys
}

/// The resolved-credential descriptor per (forge, instance
/// URL) from instance enumeration. Keyed by the full URL, not
/// the alias or the host: two scan instances can share the
/// alias `default` with different descriptors — across forges,
/// and on one forge at different URLs — and two same-forge
/// instances on one host can differ by scheme or path, so a
/// host key (which strips both) would let one instance's item
/// read another's descriptor and name the wrong variable.
/// First-wins on a duplicate (forge, URL), the same resolution
/// `label_to_url` and `label_to_alias` apply, so the three
/// maps never disagree about which instance a label serves.
/// An instance counts for a forge when a descriptor resolved
/// for it there.
fn descriptors_by_forge_url(
    instances: &[Instance],
) -> HashMap<(ForgeKind, String), ResolvedCredential> {
    let mut descriptors: HashMap<(ForgeKind, String), ResolvedCredential> = HashMap::new();
    for instance in instances {
        if let Some(descriptor) = &instance.obs_descriptor {
            descriptors
                .entry((ForgeKind::Obs, instance.url.clone()))
                .or_insert_with(|| descriptor.clone());
        }
        if let Some(descriptor) = &instance.gitea_descriptor {
            descriptors
                .entry((ForgeKind::Gitea, instance.url.clone()))
                .or_insert_with(|| descriptor.clone());
        }
    }
    descriptors
}

/// What one registry poll produced, before the pipeline runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollSummary {
    /// Items the poll returned.
    pub items: usize,
    /// Forges that polled.
    pub polled_forges: usize,
    /// Forges skipped because they are down (their items wait).
    pub skipped_down: usize,
    /// Forges skipped because they are not configured.
    pub skipped_not_configured: usize,
    /// Forges skipped because they answered with a malformed
    /// response (their items wait; the other forges still polled).
    pub skipped_wrong_response: usize,
    /// The (forge, instance) pairs down or malformed this cycle:
    /// dispatch skips their entries without a gate read. Empty
    /// when every forge answered. Dispatch-internal: no
    /// rendering reads it, so it never crosses the wire.
    #[serde(skip)]
    pub down: DownSet,
    /// Items ingested as new review records.
    pub upserted: usize,
    /// Items that refreshed an existing review record.
    pub updated: usize,
    /// Items skipped for an unmappable handle or label.
    pub skipped_unknown: usize,
    /// Forges whose poll truncated: a truncated poll may omit open
    /// items (row limit reached, unkeyable row, unreadable repo,
    /// or page cap), never a complete list, and the next cycle
    /// re-polls.
    pub truncated_forges: usize,
    /// Items skipped because their target repository is outside
    /// the watch scope.
    pub skipped_out_of_scope: usize,
    /// GitHub, GitLab, Bugwarden, Jira, or Redmine records marked
    /// terminal because the
    /// cycle's complete poll did not list them.
    pub marked_terminal: usize,
}

/// The poll counters the dashboard publishes: the scalar fields
/// of [`PollSummary`], without its `down` set. The down set is
/// dispatch-internal; a published read never clones it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollCounters {
    pub items: usize,
    pub polled_forges: usize,
    pub skipped_down: usize,
    pub skipped_not_configured: usize,
    pub skipped_wrong_response: usize,
    pub upserted: usize,
    pub updated: usize,
    pub skipped_unknown: usize,
    pub truncated_forges: usize,
    pub skipped_out_of_scope: usize,
    pub marked_terminal: usize,
}

impl PollCounters {
    /// Exhaustive by construction: the destructure names every
    /// `PollSummary` field, so a new summary field fails to
    /// compile here until it is either carried into the
    /// counters or explicitly dropped like `down`.
    pub fn from_summary(summary: &PollSummary) -> Self {
        let PollSummary {
            items,
            polled_forges,
            skipped_down,
            skipped_not_configured,
            skipped_wrong_response,
            down: _,
            upserted,
            updated,
            skipped_unknown,
            truncated_forges,
            skipped_out_of_scope,
            marked_terminal,
        } = summary;
        Self {
            items: *items,
            polled_forges: *polled_forges,
            skipped_down: *skipped_down,
            skipped_not_configured: *skipped_not_configured,
            skipped_wrong_response: *skipped_wrong_response,
            upserted: *upserted,
            updated: *updated,
            skipped_unknown: *skipped_unknown,
            truncated_forges: *truncated_forges,
            skipped_out_of_scope: *skipped_out_of_scope,
            marked_terminal: *marked_terminal,
        }
    }
}

/// What one cycle's poll attempt did. Reasons are fixed labels,
/// never the raw forge or config error: the dashboard read is
/// unauthenticated, so error detail stays in the daemon log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollAttempt {
    Succeeded { at: u64, summary: PollSummary },
    Failed { at: u64, reason: &'static str },
    Skipped { at: u64, reason: &'static str },
}

impl PollAttempt {
    pub fn succeeded(at: u64, summary: PollSummary) -> Self {
        Self::Succeeded { at, summary }
    }

    /// The publishable form: counters extracted, the dispatch-
    /// internal down set dropped, so cloning it inside the
    /// publication RCU never clones the down set.
    pub fn into_record(self) -> PollAttemptRecord {
        self.record()
    }

    /// The publishable form of a retained attempt: a stage
    /// boundary publishes the record while the cycle keeps the
    /// attempt for its end-of-cycle publish and dispatch.
    pub fn record(&self) -> PollAttemptRecord {
        match self {
            PollAttempt::Succeeded { at, summary } => PollAttemptRecord::Succeeded {
                at: *at,
                counters: PollCounters::from_summary(summary),
            },
            PollAttempt::Failed { at, reason } => PollAttemptRecord::Failed { at: *at, reason },
            PollAttempt::Skipped { at, reason } => PollAttemptRecord::Skipped { at: *at, reason },
        }
    }
}

/// A poll attempt reduced to what publication retains: scalar
/// counters and fixed reason labels, cheap to clone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollAttemptRecord {
    Succeeded { at: u64, counters: PollCounters },
    Failed { at: u64, reason: &'static str },
    Skipped { at: u64, reason: &'static str },
}

/// The latest poll outcome, as published on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PollLatestOutcome {
    Succeeded,
    Failed,
    Skipped,
}

/// The latest poll outcome, as published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollLatest {
    pub outcome: PollLatestOutcome,
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The last successful poll: its counters with their own time,
/// retained across later failed or skipped attempts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollSuccess {
    pub at: u64,
    #[serde(flatten)]
    pub counters: PollCounters,
}

/// The published poll state: the latest attempt outcome plus
/// the retained last success, each with its own timestamp, so
/// retained counters are never read as the latest cycle's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollState {
    pub latest: PollLatest,
    pub last_success: Option<PollSuccess>,
}

impl PollState {
    pub fn from_attempt(attempt: PollAttempt) -> Self {
        Self::from_record(attempt.into_record())
    }

    pub fn from_record(attempt: PollAttemptRecord) -> Self {
        let mut state = Self {
            latest: PollLatest {
                outcome: PollLatestOutcome::Skipped,
                at: 0,
                reason: None,
            },
            last_success: None,
        };
        state.record_published(attempt);
        state
    }

    pub fn record(&mut self, attempt: PollAttempt) {
        self.record_published(attempt.into_record());
    }

    pub fn record_published(&mut self, attempt: PollAttemptRecord) {
        match attempt {
            PollAttemptRecord::Succeeded { at, counters } => {
                self.latest = PollLatest {
                    outcome: PollLatestOutcome::Succeeded,
                    at,
                    reason: None,
                };
                self.last_success = Some(PollSuccess { at, counters });
            }
            PollAttemptRecord::Failed { at, reason } => {
                self.latest = PollLatest {
                    outcome: PollLatestOutcome::Failed,
                    at,
                    reason: Some(reason.to_string()),
                };
            }
            PollAttemptRecord::Skipped { at, reason } => {
                self.latest = PollLatest {
                    outcome: PollLatestOutcome::Skipped,
                    at,
                    reason: Some(reason.to_string()),
                };
            }
        }
    }
}

/// The poll scope for this cycle, from the config's watch list:
/// the qualified `packages` entries (`project/package` on OBS,
/// `owner/repo` on Gitea) are the repositories in scope. Jira
/// project keys are not folded in here: a bare key never equals a
/// `project/package` or `owner/repo` target, so folding them in
/// would narrow the shared scope to Jira keys only and silently
/// drop every non-Jira poll item on the broad default. Jira polls
/// in a scope of just its keys (`scope_for_forge`).
/// Bare package names are updater entries, not repositories, so
/// they name no repository here — but a list of only bare names
/// is not the broad default: it admits no repository target, and
/// `scope_for_forge` reads that distinction for the OBS/Gitea
/// arms. The ingest filter still applies the exact predicate,
/// exclusions included, which the scope's exact match cannot
/// express.
fn watch_scope(config: &Config) -> PollScope {
    let repositories: Vec<String> = config
        .packages
        .iter()
        .filter(|p| p.contains('/'))
        .cloned()
        .collect();
    PollScope {
        repositories,
        limit: None,
        admit_none: false,
    }
}

/// The poll scope for one forge, derived from the one per-forge
/// scope rule (`Config::forge_scope`) the ingest filter reads
/// through `Config::admits_target`: Bugwarden polls in the broad
/// scope — its quicksearch vocabulary (`product/component`) never
/// matches the package list, so the list must never filter bugs.
/// Jira polls in a scope of just its configured project keys —
/// the shared scope would admit no Jira issue (a bare key never
/// equals a `project/package` target), and folding the keys into
/// the shared scope would narrow it to Jira keys only. Every
/// other forge polls in the shared watch scope. One Shared
/// refinement: on the OBS/Gitea arms the scope names only the
/// qualified entries that can admit a target there
/// (`Config::qualified_entries_for`) — a bare-only list, every
/// qualified entry excluded, a nested GitLab path, or an
/// OBS-only colon entry on the Gitea arm admits nothing, and
/// the poll searches nothing instead of reading as the broad
/// default and global-searching every cycle for rows ingest
/// drops. Known OBS/Gitea records still re-check by id in
/// review discovery, so no record strands. The swept forges
/// (GitHub, GitLab) keep the shared scope unnarrowed: their
/// poll listing is the retirement and retention read for
/// records already stored, and a listed-but-excluded row
/// never retires its record, whatever admission now says.
fn scope_for_forge(config: &Config, shared: &PollScope, forge: ForgeKind) -> PollScope {
    match config.forge_scope(forge) {
        ForgeScope::ExclusionsOnly | ForgeScope::ExclusionsOnlyWholeName => PollScope::default(),
        ForgeScope::Listed(projects) => PollScope::listed(projects),
        ForgeScope::Shared if matches!(forge, ForgeKind::Obs | ForgeKind::Gitea) => {
            if config.packages.is_empty() {
                // The broad default: exclusions filter at
                // ingest, the global search lists.
                return shared.clone();
            }
            let repositories: Vec<String> = config
                .qualified_entries_for(forge)
                .into_iter()
                .map(str::to_string)
                .collect();
            if repositories.is_empty() {
                PollScope::admit_none(shared.limit)
            } else {
                PollScope {
                    repositories,
                    limit: shared.limit,
                    admit_none: false,
                }
            }
        }
        ForgeScope::Shared => shared.clone(),
    }
}

/// What one poll's per-forge outcomes add up to, for the cycle
/// summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct OutcomeCounts {
    /// Forges that polled.
    polled: usize,
    /// Forges skipped because they are down.
    skipped_down: usize,
    /// Forges skipped because they are not configured.
    skipped_not_configured: usize,
    /// Forges skipped because they answered with a malformed
    /// response (their items wait; the other forges still polled).
    skipped_wrong_response: usize,
    /// Forges whose poll truncated: the row limit reached, an
    /// unkeyable row, an unreadable repo, or the page cap.
    truncated: usize,
}

/// Fold one poll's per-forge outcomes into the summary counts. A
/// truncated poll may omit open items, never a complete list — it
/// is counted here so the cycle log says the poll was partial
/// instead of silently ingesting a partial list as if it were the
/// whole list.
fn fold_poll_outcomes(outcomes: &[ForgePoll]) -> OutcomeCounts {
    let mut counts = OutcomeCounts::default();
    for outcome in outcomes {
        match &outcome.outcome {
            PollOutcome::Polled { truncated, .. } => {
                counts.polled += 1;
                if *truncated {
                    counts.truncated += 1;
                }
            }
            PollOutcome::SkippedDown { .. } => counts.skipped_down += 1,
            PollOutcome::SkippedNotConfigured { .. } => counts.skipped_not_configured += 1,
            PollOutcome::SkippedWrongResponse { .. } => counts.skipped_wrong_response += 1,
            // Unreachable: an auth rejection returns Err from
            // `poll_and_ingest_with_tokens` before folding, so no
            // summary ever counts one. The arm exists because the
            // match is exhaustive.
            PollOutcome::AuthRejected { .. } | PollOutcome::SkippedAuthRejected { .. } => {}
        }
    }
    counts
}

/// Poll the forges through the registry and ingest the
/// submissions. The backend clients are built first, then the
/// pull-request clients borrowing them, all in this scope: the
/// registry borrows the pull-request clients, so nothing here can
/// outlive the poll. Each client is registered under its URL host;
/// the label-to-alias map also carries the geectl alias and (for
/// the default instance) the forge name, so a bare `obs` / `gitea`
/// label resolves to the default instance. GitHub and GitLab carry
/// no geectl instance: their labels are the hosts the registry
/// polls, and the alias is the label itself. An instance with no
/// usable credentials on either backend is not polled, and is
/// named, never silently dropped. A wrong forge response is a
/// per-forge outcome, named in the report and logged loudly, and
/// the other forges still poll; a down or unconfigured forge is a
/// skip and the other forges still poll. The Bugzilla key comes from
/// `BUGZILLA_API_KEY` (empty or unset means public reads); the
/// GitHub and GitLab tokens come from the environment per host:
/// `GITHUB_TOKEN` / `GITLAB_TOKEN` serve the default host, and
/// `GITHUB_TOKEN_<HOST>` / `GITLAB_TOKEN_<HOST>` serve a non-default host
/// (host uppercased, dots and dashes to underscores). A host with
/// no token reads unconfigured: the poll report names the gap and
/// nothing is polled for it. The Jira credential comes from
/// `JIRA_USER` + `JIRA_TOKEN`, read once per cycle and passed
/// through like the others; a half-configured pair reads as no
/// credential.
pub fn poll_and_ingest(
    geectl_http: &UreqClient,
    http: &dyn crate::http::HttpClient,
    config: &Config,
    queue: &mut Queue,
    dry_run: &DryRun,
    metrics: &Metrics,
) -> Result<PollSummary, PollError> {
    poll_and_ingest_with_tokens(
        geectl_http,
        http,
        config,
        queue,
        dry_run,
        &tokens_for_hosts(
            crate::sources::github::TOKEN_ENV,
            crate::sources::github::DEFAULT_HOST,
            &hosts_for(config, ForgeKind::GitHub),
            &env_token,
        ),
        &tokens_for_hosts(
            crate::sources::gitlab::TOKEN_ENV,
            crate::sources::gitlab::DEFAULT_HOST,
            &hosts_for(config, ForgeKind::GitLab),
            &env_token,
        ),
        crate::sources::jira::jira_credentials(),
        metrics,
    )
}

/// The distinct normalized hosts for one forge in the config's
/// `forges:` list, first-seen order: the hosts the per-host token
/// map covers. A bare entry names the forge's default host. The
/// host mapping lives once in the registry
/// (`forge_instance_label`); this only filters it by forge.
fn hosts_for(config: &Config, forge: ForgeKind) -> Vec<String> {
    let mut hosts = Vec::new();
    for entry in &config.forges {
        if entry.kind() != Some(forge) {
            continue;
        }
        if let Some((_, host)) = crate::sources::registry::forge_instance_label(entry)
            && !hosts.contains(&host)
        {
            hosts.push(host);
        }
    }
    hosts
}

/// Poll the forges and ingest the submissions, with the per-host
/// GitHub and GitLab token maps passed in explicitly.
/// `poll_and_ingest` reads them from the environment; tests call
/// this form directly, so the covered path never depends on ambient
/// environment.
// The tokens are passed flat, one per forge, like the registry
// below; the eighth parameter (the Jira credential) tips it over
// clippy's seven-argument limit.
#[allow(clippy::too_many_arguments)]
fn poll_and_ingest_with_tokens(
    geectl_http: &UreqClient,
    http: &dyn crate::http::HttpClient,
    config: &Config,
    queue: &mut Queue,
    dry_run: &DryRun,
    github_tokens: &HostTokens,
    gitlab_tokens: &HostTokens,
    jira_credentials: Option<(String, String)>,
    metrics: &Metrics,
) -> Result<PollSummary, PollError> {
    let scan = enumerate_instances()
        .map_err(|e| PollError::Other(format!("cannot enumerate geectl instances: {e}")))?;
    for (alias, reason) in &scan.unscannable {
        eprintln!(
            "instance {} is unscannable ({}): its forges are not polled",
            crate::notify::strip_newlines(alias),
            crate::notify::strip_newlines(reason)
        );
    }
    let mut obs_backends: Vec<SshObsClient> = Vec::new();
    let mut gitea_backends: Vec<GiteaClient> = Vec::new();
    let mut obs_labels: Vec<(String, usize)> = Vec::new();
    let mut gitea_labels: Vec<(String, usize)> = Vec::new();
    let mut label_to_alias: HashMap<(ForgeKind, String), String> = HashMap::new();
    let mut label_to_url: HashMap<(ForgeKind, String), String> = HashMap::new();
    for instance in &scan.instances {
        let mut obs_built = false;
        let mut gitea_built = false;
        if let Some(creds) = &instance.obs_credentials {
            match SshObsClient::with_base_and_credentials(geectl_http, &instance.url, creds.clone())
                .and_then(|obs| {
                    crate::obs_gateway::with_devel_gitea_credentials(
                        obs,
                        instance.devel_gitea_credentials.as_ref(),
                    )
                }) {
                Ok(obs) => {
                    obs_backends.push(obs);
                    let index = obs_backends.len() - 1;
                    for label in client_labels(instance, "obs") {
                        label_to_url
                            .entry((ForgeKind::Obs, label.clone()))
                            .or_insert_with(|| instance.url.clone());
                        obs_labels.push((label, index));
                    }
                    obs_built = true;
                }
                Err(e) => eprintln!(
                    "cannot build the OBS client for {} ({e}): its OBS arm is not polled",
                    instance.alias
                ),
            }
        }
        if let Some(creds) = &instance.gitea_credentials {
            match GiteaClient::with_base(geectl_http, &instance.url, creds.clone()) {
                Ok(gitea) => {
                    gitea_backends.push(gitea);
                    let index = gitea_backends.len() - 1;
                    for label in client_labels(instance, "gitea") {
                        label_to_url
                            .entry((ForgeKind::Gitea, label.clone()))
                            .or_insert_with(|| instance.url.clone());
                        gitea_labels.push((label, index));
                    }
                    gitea_built = true;
                }
                Err(e) => eprintln!(
                    "cannot build the Gitea client for {} ({e}): its Gitea arm is not polled",
                    instance.alias
                ),
            }
        }
        // `label_to_alias` takes its entries from the arms that
        // built, first-wins within a forge: an OBS-only instance
        // must not claim the (Gitea, host) entry, or a second
        // instance at the same host would lose its Gitea entries
        // to an instance that cannot serve them.
        for (forge, label) in built_label_keys(instance, obs_built, gitea_built) {
            label_to_alias
                .entry((forge, label))
                .or_insert_with(|| instance.alias.clone());
        }
    }
    // GitHub, GitLab, Bugzilla, Jira, and Redmine carry no geectl
    // instance:
    // the label is the host the registry polls, and the alias is the
    // label itself. The mapping lives once in the registry
    // (`forge_instance_label`), shared with the status view's
    // orphan check.
    for entry in &config.forges {
        let Some((kind, label)) = crate::sources::registry::forge_instance_label(entry) else {
            continue;
        };
        label_to_url
            .entry((kind, label.clone()))
            .or_insert_with(|| label.clone());
        label_to_alias.entry((kind, label.clone())).or_insert(label);
    }
    let obs_clients: Vec<SshPullRequestClient> = obs_backends
        .iter()
        .map(|obs| SshPullRequestClient::new(Some(obs), None))
        .collect();
    let gitea_clients: Vec<SshPullRequestClient> = gitea_backends
        .iter()
        .map(|gitea| SshPullRequestClient::new(None, Some(gitea)))
        .collect();
    let obs_pairs: Vec<(&str, &SshPullRequestClient)> = obs_labels
        .iter()
        .map(|(label, i)| (label.as_str(), &obs_clients[*i]))
        .collect();
    let gitea_pairs: Vec<(&str, &SshPullRequestClient)> = gitea_labels
        .iter()
        .map(|(label, i)| (label.as_str(), &gitea_clients[*i]))
        .collect();
    let bugzilla_api_key = env_token(crate::sources::bugwarden::API_KEY_ENV);
    let registry = build_registry(
        config,
        &obs_pairs,
        &gitea_pairs,
        http,
        bugzilla_api_key,
        github_tokens,
        gitlab_tokens,
        jira_credentials,
        crate::sources::redmine::redmine_api_key(),
    );
    // The registry is rebuilt each cycle from the reloaded
    // config: drop the per-forge poll stages for instances it
    // no longer names, so retired labels do not accumulate
    // across reloads.
    metrics.prune_poll_stages(&registry.poll_stage_names());
    // Bugzilla's scope is the quicksearch, not the OBS package
    // list: the list names `project/package` repositories, a
    // vocabulary a `product/component` bug target never matches,
    // so bugwarden polls in the broad scope and the package list
    // never filters bugs. The exclusions check still applies at
    // ingest, on the component name. Jira's scope is just its
    // configured project keys, for the same reason in reverse: a
    // bare key never matches a `project/package` target, so the
    // shared scope would admit no Jira issue.
    // `Config::forge_scope` owns the per-forge split;
    // `scope_for_forge` derives the poll scope from it.
    let scope = watch_scope(config);
    let report = registry.poll_all_scoped(
        |forge| scope_for_forge(config, &scope, forge),
        Some(metrics),
    );
    // An auth rejection stops the poll, loudly: a rotated token
    // must never degrade to per-forge skips with a green exit (the
    // worker path aborts the run on AuthRejected the same way).
    // Nothing is ingested from this poll — not even the healthy
    // forges' items: they wait for the next cycle, after the token
    // is fixed. The cycle logs the failure and continues with the
    // queue as-is; reviewer discovery re-polls and reads UNKNOWN
    // legs, so nothing is misread as "nothing pending".
    let rejected: Vec<String> = report
        .outcomes
        .iter()
        .filter_map(|outcome| match &outcome.outcome {
            PollOutcome::AuthRejected { reason } => Some(format!(
                "{} on {} rejected the credentials ({reason})",
                outcome.forge.as_str(),
                outcome.instance
            )),
            PollOutcome::SkippedAuthRejected { reason } => Some(format!(
                "{} on {} was not polled ({reason})",
                outcome.forge.as_str(),
                outcome.instance
            )),
            _ => None,
        })
        .collect();
    if !rejected.is_empty() {
        // Only a forge that itself rejected the credentials
        // points at the forge token: a poll skipped on a
        // rejection noted by an earlier stage never presented
        // a forge credential, and its reason names that
        // rejection instead.
        let forge_rejected = report
            .outcomes
            .iter()
            .any(|outcome| matches!(outcome.outcome, PollOutcome::AuthRejected { .. }));
        let remedy = if forge_rejected {
            "refresh the forge token and retry"
        } else {
            "fix the noted rejection and retry"
        };
        return Err(PollError::AuthRejected(format!(
            "{}: {remedy}; nothing was ingested from this poll",
            rejected.join("; ")
        )));
    }
    // The GitHub, GitLab, Bugwarden, Jira, and Redmine polls that
    // ran completely this cycle: a
    // complete poll lists every open item on the instance, so a
    // record it did not list left the server or the watch. A
    // truncated, down, or unconfigured forge is never in the set.
    let complete_polls: Vec<(ForgeKind, String)> = report
        .outcomes
        .iter()
        .filter_map(|outcome| match &outcome.outcome {
            PollOutcome::Polled {
                truncated: false, ..
            } => {
                if !outcome.forge.is_swept_on_absence() {
                    return None;
                }
                let alias = label_to_alias.get(&(outcome.forge, outcome.instance.clone()))?;
                Some((outcome.forge, alias.clone()))
            }
            _ => None,
        })
        .collect();
    let counts = fold_poll_outcomes(&report.outcomes);
    for outcome in &report.outcomes {
        if let PollOutcome::SkippedDown { reason } = &outcome.outcome {
            eprintln!(
                "forge {} on {} is down ({reason}): its items wait until it returns",
                outcome.forge.as_str(),
                outcome.instance
            );
        }
        if let PollOutcome::SkippedWrongResponse { reason } = &outcome.outcome {
            eprintln!(
                "forge {} on {} answered with a malformed response ({reason}): its items wait until it returns; the other forges still polled",
                outcome.forge.as_str(),
                outcome.instance
            );
        }
    }
    // The down set is keyed by the aliases entries are keyed by:
    // the poll's ForgePoll instances are config labels
    // (host, alias, or forge name), while entry.instance carries
    // the geectl alias — an exact match across the two spellings
    // would miss a down instance whose label is not its alias.
    let mut down = DownSet::from_outcomes(&report.outcomes);
    down.normalize_instances(&label_to_alias);
    let mut summary = PollSummary {
        items: report.items.len(),
        polled_forges: counts.polled,
        skipped_down: counts.skipped_down,
        skipped_not_configured: counts.skipped_not_configured,
        skipped_wrong_response: counts.skipped_wrong_response,
        truncated_forges: counts.truncated,
        down,
        ..PollSummary::default()
    };
    // The resolved-credential descriptor per (forge, URL), so
    // the ingest names the variable geectl's resolution read for
    // the instance each item was polled from (see
    // `descriptors_by_forge_url`).
    let descriptors = descriptors_by_forge_url(&scan.instances);
    let mut review = ReviewQueue::new(queue);
    let ingest = ingest_poll_items(
        &mut review,
        &report.items,
        &label_to_alias,
        &label_to_url,
        config,
        &complete_polls,
        dry_run,
        &descriptors,
    )
    .map_err(|e| PollError::Other(e.0))?;
    summary.upserted = ingest.upserted;
    summary.updated = ingest.updated;
    summary.skipped_unknown = ingest.skipped_unknown;
    summary.skipped_out_of_scope = ingest.skipped_out_of_scope;
    summary.marked_terminal = ingest.marked_terminal;
    Ok(summary)
}

/// Undo the first-seen changes a cleanup run made, when the
/// cycle's save failed: a key the run recorded brand-new is
/// dropped, and a key the run re-qualified gets back the record
/// it replaced. The notifications recorded with the new records
/// were discarded with the pending events, so a later save must
/// not persist records for undelivered notifications — the entries
/// would then become due without ever being notified. But the
/// replaced record was already notified and saved: dropping it
/// would restart the entry's grace and re-notify it from scratch.
/// The next trigger re-qualifies the dropped keys as newly
/// qualified and notifies again. Mirrors the review queue's marker
/// rollback on a failed save (see `notify_expired_cooldowns`).
fn rollback_hygiene_first_seen(
    queue: &mut Queue,
    recorded: &[(String, Option<HygieneFirstSeen>)],
    dry_run: &DryRun,
) {
    for (key, replaced) in recorded {
        match replaced {
            Some(record) => {
                queue.set_hygiene_first_seen(
                    key.clone(),
                    record.first_seen,
                    record.notified_reason.clone(),
                    dry_run,
                );
            }
            None => queue.remove_hygiene_first_seen(key, dry_run),
        }
    }
}

/// Save the queue after a cleanup run (`Queue::save_and_flush`):
/// on a failed save restore the first-seen records the cleanup
/// just set or replaced (see [`rollback_hygiene_first_seen`]) —
/// a later save must not persist records for notifications that
/// were discarded. The
/// last-run time is set by the cleanup run before
/// the save, so the save persists it: the next cycle reloads the
/// store from disk, and a last-run set only in memory would be
/// reverted by the reload and the timer would fire every cycle.
/// On a failed save the last-run time is restored to the value the
/// run replaced, so the next cycle's timer is still due and the
/// discarded notifications are retried at once instead of waiting
/// out the interval. Shared by the daemon cycle and the one-shot
/// `freshcrab hygiene --enforce` starter, which has no cycle to
/// end. Returns whether the queue is clean after this save.
pub fn save_after_cleanup(queue: &mut Queue, dry_run: &DryRun, run: &CleanupRun) -> bool {
    match queue.save_and_flush(dry_run) {
        Ok(()) => true,
        Err(e) => {
            // The save failed, so the first-seen records the
            // cleanup just set never landed: roll them back, or a
            // later save would persist records for notifications
            // that were discarded with the pending events. The
            // last-run time and the failure backoff the run set
            // go back too: the run did not land, so the timer
            // stays due and no backoff arms on an unsaved failure.
            rollback_hygiene_first_seen(queue, &run.newly_recorded, dry_run);
            queue.set_cleanup_last_run(run.prev_last_run, dry_run);
            queue.set_cleanup_backoff(run.prev_backoff, dry_run);
            eprintln!("cannot save the queue ({e}): the next cycle retries the save");
            false
        }
    }
}

/// Hold due entries whose notification was never delivered: a
/// due entry is enforced only once its notification is confirmed
/// sent — or, when `count_noted`, previewed in a dry run — see
/// [`Notifier::was_told`]. `notify` only queues the event; the
/// flush sends it later, and a failing webhook re-queues it to
/// retries, so without this gate a misconfigured webhook would
/// record first-seen, run the 7-day grace, and enforce with zero
/// deliveries. A held entry keeps its first-seen
/// record and is re-checked at the next trigger; its notification
/// is re-queued when it is in none of the notifier's sets (a
/// restart drops the in-memory sent set, so a delivered-before
/// notification is re-sent instead of blocking enforcement
/// forever), and left alone when it is already pending or in
/// retries. The event is rebuilt with the first-seen time as its
/// fingerprint — the time `notify` used when the entry qualified —
/// and the notified reason, so the rebuilt key matches the queued
/// one.
fn hold_undelivered_due(
    partition: &mut HygienePartition,
    first_seen: &BTreeMap<String, HygieneFirstSeen>,
    notifier: &Notifier,
    count_noted: bool,
) {
    let mut held: Vec<String> = Vec::new();
    partition.due_packages.retain(|stale| {
        let key = stale_package_key(&stale.project, &stale.package);
        let Some(record) = first_seen.get(&key) else {
            held.push(key);
            return false;
        };
        let event = NotifyEvent::hygiene_package(
            &stale.project,
            &stale.package,
            &stale_reason(stale),
            record.first_seen,
        );
        if notifier.was_told(&event, count_noted) {
            return true;
        }
        notifier.notify(&event);
        held.push(key);
        false
    });
    partition.due_repositories.retain(|obsolete| {
        let key = obsolete_repository_key(&obsolete.project, &obsolete.repository);
        let Some(record) = first_seen.get(&key) else {
            held.push(key);
            return false;
        };
        let event = NotifyEvent::hygiene_repository(
            &obsolete.project,
            &obsolete.repository,
            &obsolete_notify_reason(obsolete),
            record.first_seen,
        );
        if notifier.was_told(&event, count_noted) {
            return true;
        }
        notifier.notify(&event);
        held.push(key);
        false
    });
    for key in held {
        eprintln!("cleanup: {key} due but notification undelivered, holding enforcement");
    }
}

/// What a cleanup run returns: the first-seen keys it recorded,
/// each with the record it replaced if the entry was already
/// first-seen (the caller restores those when the cycle's save
/// fails, and drops the brand-new keys) and the last-run time it
/// replaced (the caller restores it when the save fails, so a
/// failed save never advances the timer), plus what the run did,
/// for the caller's report.
pub struct CleanupRun {
    pub newly_recorded: Vec<(String, Option<HygieneFirstSeen>)>,
    pub prev_last_run: Option<u64>,
    /// The failure backoff the run replaced, as one
    /// validated value (the caller restores it when the save
    /// fails, like `prev_last_run`).
    pub prev_backoff: CleanupBackoff,
    /// The trigger that ran, or None when no trigger fired.
    pub trigger: Option<CleanupTrigger>,
    /// Whether the sweep ran. False when the run stopped before
    /// sweeping (timer not due, project resolution failed, or the
    /// sweep itself failed): the caller must not report the run
    /// as a successful empty sweep.
    pub swept: bool,
    /// The sweep/resolution presented rejected credentials:
    /// the daemon trips its auth circuit breaker on it instead
    /// of retrying the sweep every cycle.
    pub auth_rejected: Option<String>,
    /// Due entries held on undelivered notification by this run.
    pub held: usize,
    /// Entries newly qualified (notified) by this run.
    pub newly_qualified: usize,
    /// Entries due for enforcement in this run.
    pub due: usize,
    /// What enforcement did.
    pub execution: ExecutionReport,
}

impl CleanupRun {
    /// A run that swept nothing: no trigger fired, or the run
    /// stopped before sweeping.
    fn not_run(queue: &Queue, trigger: Option<CleanupTrigger>) -> Self {
        CleanupRun {
            newly_recorded: Vec::new(),
            prev_last_run: queue.cleanup_last_run(),
            prev_backoff: queue.cleanup_backoff(),
            trigger,
            swept: false,
            auth_rejected: None,
            held: 0,
            newly_qualified: 0,
            due: 0,
            execution: ExecutionReport::default(),
        }
    }
}

/// What a one-shot enforcement run did, printed as JSON on stdout
/// by `freshcrab hygiene --enforce`. The counts and the execution
/// lists are the run's own outcome; `ran` is false when the kill
/// switch paused the run before sweeping, or when the sweep itself
/// failed to run.
#[derive(Debug, serde::Serialize)]
pub struct EnforcementReport {
    /// Whether the sweep ran.
    pub ran: bool,
    /// The trigger that ran the sweep ("manual" for the CLI starter).
    pub trigger: Option<&'static str>,
    /// True when the run was dry: nothing was executed.
    pub dry_run: bool,
    /// Entries newly qualified (notified) by this run.
    pub newly_qualified: usize,
    /// Entries due for enforcement in this run.
    pub due: usize,
    /// Due entries held on undelivered notification in this run.
    pub held: usize,
    /// Packages deleted.
    pub deleted_packages: Vec<String>,
    /// Repositories removed.
    pub removed_repositories: Vec<String>,
    /// Entries already gone when enforcement reached them.
    pub already_gone: Vec<String>,
    /// Due entries skipped because the run is not live.
    pub skipped_dry_run: Vec<String>,
    /// Entries that failed, with the error.
    pub failures: Vec<ExecutionFailure>,
}

impl EnforcementReport {
    /// Build the report from a finished run.
    pub fn from_run(run: &CleanupRun, dry_run: bool) -> Self {
        EnforcementReport {
            ran: run.swept,
            trigger: run.trigger.map(|trigger| trigger.as_str()),
            dry_run,
            newly_qualified: run.newly_qualified,
            due: run.due,
            held: run.held,
            deleted_packages: run.execution.deleted_packages.clone(),
            removed_repositories: run.execution.removed_repositories.clone(),
            already_gone: run.execution.already_gone.clone(),
            skipped_dry_run: run.execution.skipped_dry_run.clone(),
            failures: run.execution.failures.clone(),
        }
    }

    /// The report for a run the kill switch paused before sweeping.
    pub fn paused(dry_run: bool) -> Self {
        EnforcementReport {
            ran: false,
            trigger: None,
            dry_run,
            newly_qualified: 0,
            due: 0,
            held: 0,
            deleted_packages: Vec::new(),
            removed_repositories: Vec::new(),
            already_gone: Vec::new(),
            skipped_dry_run: Vec::new(),
            failures: Vec::new(),
        }
    }
}

/// Run the cleanup sweeps for one trigger: sweep, plan,
/// partition by grace, notify the newly qualified entries, and
/// enforce the due entries when live. The sweeps are report-only
/// reads; enforcement is the only mutation, and it runs only
/// when the caller's [`MayAct`] token is live (testing,
/// report-only, dry-run and the kill switch suppress it).
/// A newly qualified entry is notified once and its first-seen time recorded, starting
/// the grace period — and only when the notification was recorded:
/// a disabled notifier records nothing, so with no notification
/// channel configured nothing becomes due and nothing is enforced.
/// A due entry is deleted or removed, and a failure on one entry
/// is logged while the rest still run (the failed entry keeps its
/// first-seen record, so the next cleanup trigger retries it). An
/// entry that was deleted, removed, or already gone has its
/// first-seen record cleared. First-seen keys that stopped
/// qualifying are dropped. A due entry is enforced only once its
/// notification is confirmed delivered (see
/// `hold_undelivered_due`): a failing webhook holds enforcement
/// instead of letting the grace period run untold, and a due entry
/// whose notification was lost to a restart is re-notified rather
/// than blocked forever. Returns what the run did (see
/// [`CleanupRun`]): the caller rolls the recorded first-seen keys
/// back when the save fails (restoring the records they replaced,
/// dropping the brand-new keys), since the notifications recorded
/// with them were discarded with the pending events, and restores
/// the last-run time when the save fails. A sweep that ran sets
/// the last-run time here, before the save — the save persists
/// it, so the next cycle's reload reads it back instead of
/// re-running a sweep on the first cycle. A sweep failure is
/// logged and retried at the next trigger; cleanup never stops
/// the daemon.
fn run_cleanup_triggered(
    obs: &SshObsClient,
    queue: &mut Queue,
    now: u64,
    may_act: MayAct,
    dry_run: &DryRun,
    trigger: CleanupTrigger,
    projects: &[String],
) -> CleanupRun {
    // The projects are already resolved by the caller: the CLI
    // starter resolves its --project overrides, the daemon's
    // trigger resolves the config's list. Resolving again here
    // with empty overrides would silently enforce in the config's
    // projects while the log line names the CLI's.
    let prev_last_run = queue.cleanup_last_run();
    let prev_backoff = queue.cleanup_backoff();
    let mut auth_rejected: Option<String> = None;
    let mut newly_recorded = Vec::new();
    let mut swept = false;
    let mut outcome = (0usize, 0usize, 0usize, ExecutionReport::default());
    match run_sweeps(obs, projects, now) {
        Ok(report) => {
            swept = true;
            let plan = plan_cleanup(&report, &[]);
            let first_seen = queue.hygiene_first_seen();
            let mut partition = partition_qualified(&plan, first_seen, now);
            for entry in &partition.newly_qualified {
                let event = if entry.is_package {
                    NotifyEvent::hygiene_package(&entry.project, &entry.name, &entry.reason, now)
                } else {
                    NotifyEvent::hygiene_repository(&entry.project, &entry.name, &entry.reason, now)
                };
                // First-seen is recorded only when the notification
                // was recorded: the grace period must never run for
                // an entry the maintainer was not told about. A
                // disabled notifier (no webhook) records nothing, so
                // without a notification channel nothing becomes due
                // and nothing is enforced. A dedup refusal means the
                // maintainer was already told (or is about to be),
                // so the entry is re-notified with a fresh
                // fingerprint at the next trigger instead.
                if queue.notifier().notify(&event) {
                    let replaced = queue.set_hygiene_first_seen(
                        entry.key.clone(),
                        now,
                        entry.reason.clone(),
                        dry_run,
                    );
                    newly_recorded.push((entry.key.clone(), replaced));
                } else if !queue.notifier().enabled() {
                    eprintln!(
                        "cleanup: notifier disabled, cannot notify about {} — first-seen not recorded, entry will not be enforced",
                        entry.key
                    );
                } else {
                    eprintln!(
                        "cleanup: {} already notified, first-seen not recorded",
                        entry.key
                    );
                }
            }
            for key in &partition.stale_keys {
                queue.remove_hygiene_first_seen(key, dry_run);
            }
            // Report-only is dry for enforcement: the executor's
            // dry-run path lists the due entries instead of
            // executing them, and makes no OBS calls.
            // A due entry is enforced only once its notification
            // is confirmed delivered (see `hold_undelivered_due`):
            // a failing webhook holds enforcement, it never lets
            // the grace period run untold.
            // Re-borrow after the notify loop above: it mutates
            // the queue, so the snapshot taken for the partition
            // cannot span it.
            let first_seen = queue.hygiene_first_seen();
            // A dry-run note counts toward the hold only when
            // enforcement is dry itself: counting it on a live run
            // would let a dry-to-live config flip enforce on a
            // notification that was never sent to any channel.
            let due_before_hold = partition.due_packages.len() + partition.due_repositories.len();
            hold_undelivered_due(
                &mut partition,
                first_seen,
                queue.notifier(),
                !may_act.may_enforce_cleanup(),
            );
            let held =
                due_before_hold - (partition.due_packages.len() + partition.due_repositories.len());
            let execution = execute_cleanup(obs, &partition, may_act);
            for failure in &execution.failures {
                if auth_rejected.is_none() {
                    auth_rejected = crate::error::auth_rejection_reason(&failure.error);
                }
            }
            for failure in &execution.failures {
                eprintln!(
                    "cleanup enforcement failed for {}: {}",
                    failure.key, failure.error
                );
            }
            // Entries that landed no longer qualify: clear their
            // first-seen record, so a stale sweep read cannot
            // re-attempt an already-landed delete at the next
            // trigger. Failures and skipped (dry-run) entries keep
            // theirs, for retry. Each landed and skipped entry is
            // logged by key: for irreversible deletes the operator
            // needs a per-entry audit trail, not just counts.
            for key in &execution.deleted_packages {
                eprintln!("cleanup enforcement deleted package {key}");
                queue.remove_hygiene_first_seen(key, dry_run);
            }
            for key in &execution.removed_repositories {
                eprintln!("cleanup enforcement removed repository {key}");
                queue.remove_hygiene_first_seen(key, dry_run);
            }
            for key in &execution.already_gone {
                eprintln!("cleanup enforcement already gone {key}");
                queue.remove_hygiene_first_seen(key, dry_run);
            }
            for key in &execution.skipped_dry_run {
                eprintln!("cleanup enforcement skipped (dry run) {key}");
            }
            eprintln!(
                "cleanup ({}): {} stale packages, {} obsolete repositories; {} newly qualified, {} due ({} deleted, {} removed, {} already gone, {} failed, {} not run)",
                trigger.as_str(),
                plan.stale_packages.qualified.len(),
                plan.obsolete_repositories.len(),
                partition.newly_qualified.len(),
                partition.due_packages.len() + partition.due_repositories.len(),
                execution.deleted_packages.len(),
                execution.removed_repositories.len(),
                execution.already_gone.len(),
                execution.failures.len(),
                execution.skipped_dry_run.len()
            );
            // newly_qualified counts only the entries whose
            // notification was actually recorded: a notify() the
            // notifier refused (already told, or disabled) records
            // no first-seen, so it is not a newly qualified entry.
            outcome = (
                newly_recorded.len(),
                partition.due_packages.len() + partition.due_repositories.len(),
                held,
                execution,
            );
            // The last-run time is set here, before the cycle's
            // save, so the save persists it; `save_after_cleanup`
            // restores the previous value when the save fails, so
            // a failed save leaves the timer due and the discarded
            // notifications are retried at once.
            queue.set_cleanup_last_run(Some(now), dry_run);
            // A successful sweep clears the failure backoff.
            queue.set_cleanup_backoff(CleanupBackoff::cleared(), dry_run);
        }
        Err(e) => {
            if e.kind() == geectl::error::ErrorKind::AuthFailed {
                auth_rejected = Some(e.to_string());
            }
            // A failed sweep backs off instead of re-running
            // the full scan inline every cycle: persist the
            // retry-after (the cycle-end save carries it, and
            // a failed save restores the previous backoff).
            let backoff = prev_backoff.next_failure(|count| cleanup_retry_after(now, count.get()));
            queue.set_cleanup_backoff(backoff, dry_run);
            eprintln!(
                "cleanup sweep failed ({e}): backing off until {} (failure {})",
                backoff.retry_after().unwrap_or_default(),
                backoff.failure_count()
            );
        }
    }
    CleanupRun {
        newly_recorded,
        prev_last_run,
        prev_backoff,
        trigger: Some(trigger),
        swept,
        auth_rejected,
        held: outcome.2,
        newly_qualified: outcome.0,
        due: outcome.1,
        execution: outcome.3,
    }
}

/// Record a cleanup failure that stopped the run before
/// sweeping (project resolution failed): arm the exponential
/// retry-after on the queue and return the run carrying the
/// backoff it replaced, so the caller's save persists it —
/// and a failed save restores the previous backoff through
/// [`save_after_cleanup`]. Shared by the daemon trigger and
/// the manual CLI starter, whose resolution failure must
/// back off the automatic triggers the same way.
pub fn record_cleanup_failure(
    queue: &mut Queue,
    now: u64,
    trigger: CleanupTrigger,
    dry_run: &DryRun,
) -> CleanupRun {
    // The run snapshots the backoff it replaces, so it is
    // constructed before the new backoff lands: rollback
    // captures the original state directly, with no patching
    // back over an already-mutated snapshot.
    let run = CleanupRun::not_run(queue, Some(trigger));
    let backoff = run
        .prev_backoff
        .next_failure(|count| cleanup_retry_after(now, count.get()));
    queue.set_cleanup_backoff(backoff, dry_run);
    run
}

/// Run the cleanup sweeps when a trigger fires: the timer
/// (`cleanup_interval_hours`, weekly by default) or a usage
/// threshold. The shared body is [`run_cleanup_triggered`]; the
/// one-shot CLI starter (`freshcrab hygiene --enforce`) runs the
/// same body with [`CleanupTrigger::Manual`] — see
/// [`run_cleanup_manual`].
pub fn run_cleanup_if_due(
    obs: &SshObsClient,
    config: &Config,
    queue: &mut Queue,
    queue_path: &str,
    now: u64,
    may_act: MayAct,
    dry_run: &DryRun,
) -> CleanupRun {
    // Home lab: the sweeps delete stale branch state across
    // the home project, far beyond the lab's own subprojects.
    // They never run in the lab.
    if config.home_lab() {
        return CleanupRun::not_run(queue, None);
    }
    let state = CleanupState {
        last_run_unix: queue.cleanup_last_run(),
        retry_after_unix: queue.cleanup_backoff().retry_after(),
        now_unix: now,
        // Entries and review records: the store holds both, and
        // the threshold guards the store's growth, not just the
        // dispatch queue.
        item_count: (queue.entries().len() + queue.reviews().len()) as u64,
        store_bytes: std::fs::metadata(queue_path).map(|m| m.len()).unwrap_or(0),
    };
    let timer_due = should_run(CleanupTrigger::Timer, config, &state);
    let threshold_due = should_run(CleanupTrigger::Threshold, config, &state);
    if !timer_due && !threshold_due {
        return CleanupRun::not_run(queue, None);
    }
    let trigger = if timer_due {
        CleanupTrigger::Timer
    } else {
        CleanupTrigger::Threshold
    };
    // A mode/namespace mismatch (dry-run turned on over the
    // live fork by a config reload) cannot advance the
    // scheduling state the triggers read: the last-run time
    // and the failure backoff live in the store, and
    // `state_allowed` refuses both writes against the live
    // fork. Sweeping anyway would re-run the full OBS sweep
    // every cycle on the overdue timer, failure included.
    // Defer until a restart opens the shadow namespace,
    // where the preview records its own scheduling state.
    if !queue.namespace_matches(dry_run) {
        eprintln!(
            "cleanup deferred: dry-run over the live store cannot advance cleanup scheduling state; restart to preview cleanup in the .dry-run shadow namespace"
        );
        return CleanupRun::not_run(queue, None);
    }
    let projects = match resolve_hygiene_projects_for_obs(config, &[], obs) {
        Ok(projects) => projects,
        Err(e) => {
            // Project resolution is part of the sweep cost:
            // its failure backs off the same way, instead of
            // re-resolving (an OBS lookup) every cycle.
            let mut run = record_cleanup_failure(queue, now, trigger, dry_run);
            eprintln!(
                "cleanup skipped: cannot resolve sweep projects: {e}; backing off until {}",
                queue.cleanup_backoff().retry_after().unwrap_or_default()
            );
            run.auth_rejected = crate::error::auth_rejection_reason(&e);
            return run;
        }
    };
    run_cleanup_triggered(obs, queue, now, may_act, dry_run, trigger, &projects)
}

/// Run the cleanup sweeps on demand, for the `freshcrab hygiene
/// --enforce` starter: the same sweep-plan-notify-enforce body as
/// the daemon's triggers ([`run_cleanup_if_due`]), with the manual
/// trigger — always due, so the run happens even when the timer
/// and the threshold are not due. A manual run counts as a run:
/// it sets the last-run time, so the daemon's timer restarts from
/// it instead of re-sweeping at the next cycle.
pub fn run_cleanup_manual(
    obs: &SshObsClient,
    queue: &mut Queue,
    now: u64,
    may_act: MayAct,
    dry_run: &DryRun,
    projects: &[String],
) -> CleanupRun {
    run_cleanup_triggered(
        obs,
        queue,
        now,
        may_act,
        dry_run,
        CleanupTrigger::Manual,
        projects,
    )
}
/// Reload the queue from disk at a cycle start, when the previous
/// cycle ended with a clean save and this run writes for real. The
/// daemon holds the queue open for its whole run, so a second
/// `Queue::open` writer cannot have changed the file — but a
/// lock-bypassing edit (a hand edit, a restore) can, and without a
/// reload the cycle's save would silently overwrite it. A failed
/// previous save leaves unsaved in-memory changes, so the reload is
/// skipped then (the next cycle retries the save instead). Dry-run
/// reloads the shadow fork the same way, adopting CLI/API shadow
/// writes instead of overwriting them.
fn maybe_reload_queue(queue: &mut Queue, queue_clean: bool, dry_run: &DryRun) -> bool {
    if !queue_clean {
        eprintln!(
            "queue not reloaded: the previous cycle's save failed, keeping the in-memory queue so the unsaved changes are retried"
        );
        return false;
    }
    if !queue.namespace_matches(dry_run) {
        return false;
    }
    if let Err(e) = queue.load() {
        eprintln!("cannot reload the queue ({e}): keeping the in-memory queue for this cycle");
        return false;
    }
    true
}

pub(crate) fn verified_check_instance(
    config_current: bool,
    bound_url: &str,
    resolve: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if !config_current {
        return None;
    }
    let bound = crate::queue::checks::instance_key(bound_url)?;
    resolve().filter(|current| *current == bound)
}

/// The effective dry-run gate for this cycle: the CLI/env
/// override given at startup wins when one was given; otherwise
/// the reloaded config's `dry_run`, clamped to the mode
/// boundary — a reload may turn dry-run on, never off, so
/// going live takes a restart (see `ModeBoundary`). The gate
/// is not the namespace: the store fork was fixed at startup
/// (see `apply_dry_run_reload`).
pub(crate) fn effective_dry_run(dry_run_override: Option<bool>, config_dry_run: bool) -> bool {
    dry_run_override.unwrap_or(config_dry_run)
}

/// Clamp the cycle's config reload to the shared mode
/// boundary and publish the restriction to running
/// brokers immediately, before any filing-alias lookup
/// or drain-hold persistence: a safe flip this cycle
/// observes binds broker authorization from the clamp,
/// not from the cycle gate reset after that I/O. A
/// failed reload enforces the boundary on the last good
/// config and publishes the same way. Returns whether
/// the config is current.
pub(crate) fn clamp_cycle_config(
    boundary: &SharedModeBoundary,
    broker_state: &crate::worker_broker::BrokerState,
    current: &mut Config,
    reloaded: Result<Config, crate::config::ConfigError>,
) -> bool {
    // The shared mode boundary: the reload may move only
    // toward safe, and the ratchet is the one the API
    // serves from, so a safe window this cycle observes
    // binds the API even if the file flips back before
    // the next request (and the reverse).
    let config_current = match reloaded {
        Ok(mut reloaded) => {
            boundary.clamp_reload(&mut reloaded);
            *current = reloaded;
            true
        }
        Err(e) => {
            // The last good config still runs the cycle
            // (live stages paused), held to the boundary
            // the API may have ratcheted since it loaded.
            boundary.enforce(current);
            eprintln!(
                "cannot reload the config ({e}): keeping the last good config, live stages paused until it loads"
            );
            false
        }
    };
    broker_state.tighten_gate(boundary.gate());
    config_current
}

/// Persist the drain hold a dry-run flip over the live
/// namespace needs before the gate turns: hold recorded and
/// in-flight work while the store still writes live, with
/// one retry on a failed save. Returns true when the flip
/// may proceed — the hold is durable, or there was nothing
/// to hold. False keeps the flip held: the caller runs the
/// cycle under the kill switch instead and retries next
/// cycle, because turning dry with the hold only in memory
/// loses it on the next reload or restart and flip-back
/// could file unreviewed. `unsaved` carries a previous
/// cycle's failed save: the hold already stands in memory,
/// so the drain counts zero newly held and the save must
/// still retry.
pub(crate) fn persist_dry_drain_hold(
    queue: &mut crate::queue::Queue,
    dry_run: &DryRun,
    filing_alias: Option<&str>,
    unsaved: bool,
) -> bool {
    let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_alias);
    if direct + forwards == 0 && !unsaved {
        return true;
    }
    match queue.save(dry_run).or_else(|_| queue.save(dry_run)) {
        Ok(()) => {
            if direct + forwards > 0 {
                eprintln!(
                    "dry-run flip: drain-held {} pending filing(s) before the gate turned",
                    direct + forwards
                );
            }
            true
        }
        Err(e) => {
            eprintln!(
                "dry-run flip drain hold save failed ({e}): holding the dry-run flip, this cycle runs under the kill switch and the save retries next cycle"
            );
            false
        }
    }
}

/// Apply the boundary-clamped dry-run gate to the running
/// daemon. The gate may turn on, never off: turning it on
/// over the live namespace engages would-do for external
/// actions and refuses state mutations against the live fork
/// (see `Queue::state_allowed`), so nothing live is written
/// and nothing files — but the store stays the live fork the
/// process opened at startup, so the preview does not
/// persist until a restart opens the shadow namespace and
/// reseeds it. Turning it off is refused outright (the mode
/// boundary already clamps it; this is the second lock), so
/// a shadow daemon never goes live in-process. Returns true
/// when the gate flipped on.
pub(crate) fn apply_dry_run_reload(
    dry_run: &DryRun,
    effective: bool,
    queue_is_shadow: bool,
) -> bool {
    if effective == dry_run.enabled() {
        return false;
    }
    if !effective {
        eprintln!("dry-run mode change from reloaded config refused: going live takes a restart");
        return false;
    }
    dry_run.set_enabled(true);
    if queue_is_shadow {
        eprintln!("dry-run turned on from the reloaded config: shadow preview");
    } else {
        eprintln!(
            "dry-run turned on from the reloaded config: external actions are would-do and live state is not written; restart to persist the preview in the .dry-run shadow namespace"
        );
    }
    true
}

/// The effective testing mode for this cycle: the CLI/env override
/// given at startup wins when one was given; otherwise the reloaded
/// config's `testing`, clamped to the mode boundary — a reload
/// may turn testing on, never off.
pub(crate) fn effective_testing(testing_override: Option<bool>, config_testing: bool) -> bool {
    testing_override.unwrap_or(config_testing)
}

/// Finish one cycle: persist what the cycle recorded. The
/// cycle-end save is not unconditional: it runs only when the
/// cycle mutated state (or needs the rescue persist below) - an
/// unchanged cycle flushes notifications and skips the save, so an
/// idle daemon does not rewrite the store every cycle. When the
/// cleanup recorded nothing and the queue entered the cycle clean,
/// the save would persist nothing — and its failure path would
/// discard the submitter's notifications for filings that already
/// landed — so the run just flushes there. But a failed poll or
/// pipeline may have mutated the queue without persisting it: the
/// poll ingest and the submitter save inline, and either aborts on
/// its save failure, so the in-memory queue can hold a filed
/// decision the file lacks. Reviewer discovery and the delta watch
/// save inline too, and log-and-continue on their save failure,
/// so the same holds for a discovery record or a delta baseline —
/// their failure rides the pipeline report into the mid-cycle
/// flag below. The flush shortcut would then report
/// clean and the next cycle's reload would drop the mutation, so
/// a failed mid-cycle run takes the save path instead: the save is
/// the rescue persist for that state, and a failed rescue reports
/// dirty so the next cycle keeps the in-memory queue and retries
/// the save.
fn finish_cycle(
    queue: &mut Queue,
    dry_run: &DryRun,
    run: &CleanupRun,
    queue_clean: bool,
    mid_cycle_failed: bool,
    // A changed last-cycle dispatch record: the cycle-end save
    // persists it even when nothing else in the cycle mutated
    // the store, or the status view would keep reading the
    // cycle before.
    last_cycle_changed: bool,
) -> bool {
    if run.newly_recorded.is_empty()
        && queue.cleanup_last_run() == run.prev_last_run
        && queue.cleanup_backoff() == run.prev_backoff
        && queue_clean
        && !mid_cycle_failed
        && !last_cycle_changed
    {
        queue.notifier().flush(dry_run);
        // A flush that delivered a pending notification
        // must persist the delivery marker, or the next
        // cycle re-sends it. The promotion save is
        // best-effort: the delivery already landed, so a
        // failed save only risks one duplicate.
        if queue.promote_delivered_notifications(dry_run) {
            match queue.save(dry_run) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!(
                        "cycle-end promotion save failed ({e}): the delivery stands, the marker retry will re-notify once"
                    );
                    false
                }
            }
        } else {
            queue_clean
        }
    } else {
        save_after_cleanup(queue, dry_run, run)
    }
}

/// The `pipeline by forge` line for one pass: the per-forge
/// dispatched/skipped counts, or a named empty line when the pass
/// dispatched and skipped nothing — the store records the pass
/// either way, so the log must say the pass was empty instead of
/// saying nothing at all.
fn pipeline_by_forge_line(
    by_forge: &std::collections::BTreeMap<String, crate::dispatcher::ForgeDispatchCounts>,
) -> String {
    if by_forge.is_empty() {
        "pipeline by forge: none dispatched or skipped".to_string()
    } else {
        format!(
            "pipeline by forge: {}",
            crate::dispatcher::format_dispatch_by_forge(by_forge)
        )
    }
}

/// Run one daemon cycle: the kill switch, the budget headroom
/// probe, the forge poll with ingest, one pipeline pass, the
/// cleanup triggers, and a queue save. A failed poll keeps the
/// queue as-is and the pipeline still runs on it; a failed
/// pipeline is logged and retried next cycle. The post-cycle save
/// persists the ingest (and any pipeline additions the pipeline
/// did not save itself, e.g. when it failed loudly on an auth
/// rejection before its own save). Returns the outcome and whether
/// the queue is clean after this cycle: true unless the post-cycle
/// save failed — an early return (kill switch, budget gate) leaves
/// the flag as it entered.
/// A poll Ok clears the breaker only when no stage noted a
/// rejection into it: a swallowed enrichment rejection is not
/// credentials working. The note stays for the pipeline's
/// opening auth stop, which trips the breaker.
fn clear_breaker_after_poll(
    breaker: &mut AuthBreaker,
    snapshot: Option<crate::worker_broker::AuthLatchSnapshot>,
) {
    if crate::error::auth_rejection_noted() {
        eprintln!(
            "poll: a stage noted an auth rejection; the breaker is not cleared and the pipeline stops on it"
        );
    } else if !breaker.clear_proved(snapshot) {
        eprintln!(
            "poll: a broker auth rejection landed during the poll; the breaker is not cleared and the pipeline stops on it"
        );
    }
}

/// Publish a known poll attempt at its stage boundary, with
/// the queue snapshot, instead of leaving the previous
/// cycle's poll standing until the cycle-end publish. A
/// requested wake records no poll attempt and publishes
/// nothing here.
fn stage_publish_poll(queue: &mut Queue, poll: &Option<PollAttempt>) {
    if let Some(attempt) = poll {
        queue.report_stage_progress(StageProgress {
            poll: Some(attempt.record()),
            coverage: None,
        });
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn cycle(
    geectl_http: &UreqClient,
    http: &crate::http::UreqClient,
    obs: &SshObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    observer: &mut Observer,
    queue_path: &str,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    testing: &Testing,
    queue_clean: bool,
    metrics: &Metrics,
    breaker: &mut AuthBreaker,
    fingerprint: &str,
    requested: bool,
    config_current: bool,
) -> (
    CycleOutcome,
    bool,
    Option<PollAttempt>,
    Option<crate::api_dto::CoverageHealthDto>,
    Option<crate::api_dto::ReviewClassificationHealthDto>,
) {
    let broker_state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled()),
    ));
    cycle_with_state(
        geectl_http,
        http,
        obs,
        factory,
        watcher,
        config,
        queue,
        observer,
        queue_path,
        review_ruleset_path,
        dry_run,
        testing,
        queue_clean,
        metrics,
        breaker,
        fingerprint,
        requested,
        config_current,
        &broker_state,
    )
}

#[allow(clippy::too_many_arguments)]
fn cycle_with_state(
    geectl_http: &UreqClient,
    http: &crate::http::UreqClient,
    obs: &SshObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    observer: &mut Observer,
    queue_path: &str,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    testing: &Testing,
    queue_clean: bool,
    metrics: &Metrics,
    breaker: &mut AuthBreaker,
    fingerprint: &str,
    requested: bool,
    config_current: bool,
    broker_state: &std::sync::Arc<crate::worker_broker::BrokerState>,
) -> (
    CycleOutcome,
    bool,
    Option<PollAttempt>,
    Option<crate::api_dto::CoverageHealthDto>,
    Option<crate::api_dto::ReviewClassificationHealthDto>,
) {
    // Publish this cycle's credential generation before any
    // latch sync: a broker rejection binds to the generation
    // it presented, recomputed through the resolver after
    // resolution, and a rotation releases a latch bound to
    // the old one instead of blocking the probe. The stamp
    // orders this fingerprint against a generation resolved
    // after the publication.
    let resolver_config = config.clone();
    let resolver_salt = *breaker.salt();
    let generation_stamp = broker_state.set_credential_generation(
        fingerprint,
        Some(std::sync::Arc::new(move || {
            credential_fingerprint(&resolver_config, &resolver_salt)
        })),
    );
    // The observer caps reload every cycle: a tightened cap
    // applies from this cycle's budget gate, not from the next
    // restart. The ledger, reservations, and carried remainders
    // are kept (see `Observer::update_settings`).
    observer.update_settings(config.observer.clone());
    // Drain any stale noted rejection from outside this cycle:
    // it must not trip this cycle for a previous rejection.
    let _ = crate::error::take_auth_rejection();
    queue.retry_scope.clear();
    // Drain hold first: throttled / breaker-open cycles never
    // reach the pipeline, but the brake must still hold
    // recorded and in-flight work against flip-back. A failed
    // drain save dirties the queue for every early return
    // below: a later drain in this cycle sees zero changes and
    // would report clean, and the next reload would discard
    // the unsaved holds.
    let mut queue_clean = queue_clean;
    let drains = dry_run.live()
        && crate::live_gate::MayAct::resolve(config, dry_run, testing.enabled()).drains();
    let filing_alias = drains.then(crate::pipeline::filing_alias).flatten();
    if drains {
        let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_alias.as_deref());
        if direct + forwards > 0
            && let Err(e) = queue.save(dry_run)
        {
            eprintln!("drain hold save failed: {e}");
            queue_clean = false;
        }
    }
    let now = now_unix();
    breaker.sync_broker_auth_latch(broker_state, now, fingerprint, generation_stamp);
    if config.kill_switch {
        let poll = (!requested).then_some(PollAttempt::Skipped {
            at: now,
            reason: "kill switch on",
        });
        stage_publish_poll(queue, &poll);
        // The brake drains: finished in-flight runs collect
        // into the testing hold and recorded filings are held,
        // so lifting the switch cannot file them unreviewed.
        let clean = if breaker.blocks(now, fingerprint).is_some() {
            // Rejected credentials are not re-presented to
            // collect; the hold alone protects flip-back.
            let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_alias.as_deref());
            direct + forwards == 0 || queue.save(dry_run).is_ok()
        } else {
            crate::pipeline::drain_in_flight(
                geectl_http,
                obs,
                config,
                queue,
                observer,
                dry_run,
                testing.enabled(),
                metrics,
            )
            .unwrap_or_else(|e| {
                eprintln!("kill switch drain failed: {e}");
                false
            })
        };
        if let Some(reason) = crate::error::take_auth_rejection() {
            breaker.trip(now, fingerprint, reason);
        }
        eprintln!("kill switch is on: daemon paused, nothing polled or filed this cycle");
        let queue_clean = queue_clean && clean;
        return (CycleOutcome::Paused, queue_clean, poll, None, None);
    }
    // The budget gate runs every cycle, not just at startup: a
    // live cycle must not run with an unlimited budget, however
    // the budget settings were reloaded. A throttled budget
    // skips the cycle
    // (like a paused one), it never acts; a gate that cannot be
    // trusted stops the daemon, like exhaustion.
    let may_act = MayAct::resolve(config, dry_run, testing.enabled());
    let live = may_act.live_run();
    // A failed config reload pauses the live stages, like the
    // kill switch: the last good config stays loaded for the
    // read-only surfaces, but acting on it live would defeat the
    // edit that failed to load — it may have been the kill
    // switch, dry-run, or a tightened cap. Dry-run and
    // report-only cycles mutate nothing live, so they proceed
    // on the last good config until the file loads again.
    // Precedence: this pause runs BEFORE the budget gate below,
    // so a failed reload deliberately defers a budget-gate
    // failure (StopFailed) until the first live cycle after the
    // config loads again. Nothing acts live while paused, so
    // the gate has nothing to protect yet; stopping the daemon
    // here would also defeat pause-until-it-loads — the broken
    // edit may be the operator fixing the very budget the gate
    // would refuse, and a stop would then need a restart after
    // the fix instead of resuming on the next cycle. The kill
    // switch above defers the gate the same way. Deferral is
    // not a waiver: that first unpaused live cycle runs the
    // gate before any poll or filing, so an untrusted budget
    // still stops the daemon before it can act.
    if live && !config_current {
        eprintln!("config reload failed: live stages paused this cycle, nothing polled or filed");
        return (
            CycleOutcome::Paused,
            queue_clean,
            (!requested).then_some(PollAttempt::Skipped {
                at: now,
                reason: "config reload failed",
            }),
            None,
            None,
        );
    }
    if let Err(e) = observer.require_finite_for_live(live).and_then(|_| {
        if live {
            observer.ensure_live_ledger(dry_run)
        } else {
            Ok(())
        }
    }) {
        // A budget gate that cannot be trusted stops the daemon,
        // like exhaustion: skipping would spin skipped cycles
        // forever on a misconfigured budget, one log line per cycle
        // and no exit. The gate fails on a live run with an
        // unlimited budget — a config error, not observer health;
        // the probe below fails on a degraded observer or an
        // invalid ledger month — so every gate failure stops.
        return (
            CycleOutcome::StopFailed(format!("budget gate failed: {e}")),
            queue_clean,
            (!requested).then_some(PollAttempt::Skipped {
                at: now,
                reason: "budget gate refused the cycle",
            }),
            None,
            None,
        );
    }
    if requested
        && (config.report_only
            || queue.check_instance.is_none()
            || !queue
                .update_checks
                .iter()
                .any(|c| c.outcome == crate::queue::checks::Outcome::Pending))
    {
        return (CycleOutcome::Continue, queue_clean, None, None, None);
    }
    // Neither a throttle nor an open breaker should strand a local worker.
    let reconcile = |queue: &mut Queue, observer: &mut Observer| {
        // A requested wake is discovery-only, even when scheduled work is blocked.
        if requested {
            return true;
        }
        crate::pipeline::reconcile_cancellations_only(
            geectl_http,
            obs,
            config,
            queue,
            observer,
            dry_run,
            testing.enabled(),
            metrics,
            crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled()),
            broker_state,
        )
        .unwrap_or_else(|e| {
            eprintln!("cancellation collection failed: {e}");
            false
        })
    };
    match budget_headroom(observer) {
        Ok(BudgetDecision::Proceed(_)) => {}
        Ok(BudgetDecision::Throttled { reason }) => {
            eprintln!("budget throttled: {reason}; cancellation collection only");
            let poll = (!requested).then_some(PollAttempt::Skipped {
                at: now,
                reason: "budget throttled",
            });
            stage_publish_poll(queue, &poll);
            let clean = reconcile(queue, observer);
            return (
                CycleOutcome::Continue,
                queue_clean && clean,
                poll,
                None,
                None,
            );
        }
        Ok(BudgetDecision::BudgetExhausted { reason }) => {
            return (
                CycleOutcome::Stop(reason),
                queue_clean,
                (!requested).then_some(PollAttempt::Skipped {
                    at: now,
                    reason: "budget exhausted",
                }),
                None,
                None,
            );
        }
        Err(e) => {
            return (
                CycleOutcome::StopFailed(format!("budget check failed: {e}")),
                queue_clean,
                (!requested).then_some(PollAttempt::Skipped {
                    at: now,
                    reason: "budget check failed",
                }),
                None,
                None,
            );
        }
    }
    // The auth circuit breaker: a forge rejected these
    // credentials, so no forge-touching stage runs until the
    // credentials change or the probe interval elapses.
    // Re-polling rejected credentials every cycle trips provider
    // lockouts; the stopped state is logged
    // every cycle so the dashboard log names it, not silence.
    if let Some(reason) = breaker.blocks(now, fingerprint) {
        eprintln!(
            "auth circuit breaker open ({reason}): poll, pipeline and cleanup stopped until the credentials change or the {}s probe interval elapses",
            AUTH_BREAKER_PROBE_SECONDS
        );
        let poll = (!requested).then_some(PollAttempt::Skipped {
            at: now,
            reason: "auth circuit breaker open",
        });
        stage_publish_poll(queue, &poll);
        let clean = reconcile(queue, observer);
        return (
            CycleOutcome::Continue,
            queue_clean && clean,
            poll,
            None,
            None,
        );
    }
    if requested {
        // Only a scheduled poll can probe and clear a tripped breaker.
        if breaker.is_tripped() {
            return (CycleOutcome::Continue, queue_clean, None, None, None);
        }
        // A wake grants discovery only, never another dispatch or submission pass.
        let pool_host = (!config.maintenance_gitea_host.is_empty())
            .then_some(config.maintenance_gitea_host.as_str());
        let selection = crate::pipeline::maintenance_gitea_client(geectl_http, pool_host);
        // The wake presents the filing instance's credentials,
        // like scheduled discovery: the raw default client
        // lacks the enumerated devel-packages token, so an
        // alias-only token would skip valid candidates here
        // while the scheduled pass queues them.
        let filing_client = crate::pipeline::filing_obs_client(geectl_http);
        match crate::pipeline::discover_updates(
            filing_client.as_ref().unwrap_or(obs),
            factory,
            watcher,
            config,
            queue,
            None,
            dry_run,
            crate::pipeline::Sweep::Requested,
            selection.client.as_ref().map(|(_, client)| client),
            selection.error.as_deref(),
            &[],
        ) {
            Ok(discovery) => {
                let coverage = discovery.coverage.health(now_unix());
                queue.report_stage_progress(StageProgress {
                    poll: None,
                    coverage: Some(coverage.clone()),
                });
                return (
                    CycleOutcome::Continue,
                    queue_clean,
                    None,
                    Some(coverage),
                    None,
                );
            }
            Err(e) => {
                if let Some(reason) = crate::error::auth_rejection_reason(&e) {
                    breaker.trip(now_unix(), fingerprint, reason);
                }
                eprintln!("requested discovery failed: {e}");
                let coverage = crate::api_dto::CoverageHealthDto::failed_sweep(
                    now_unix(),
                    format!("requested discovery failed: {e}"),
                );
                queue.report_stage_progress(StageProgress {
                    poll: None,
                    coverage: Some(coverage.clone()),
                });
                return (CycleOutcome::Continue, false, None, Some(coverage), None);
            }
        }
    }
    // The cycle's stage timings start here: the budget gate
    // and kill switch above are not cycle work, so a throttled
    // or paused cycle never counts as a pipeline pass.
    let cycle_no = metrics.begin_cycle();
    let _cycle_timer = metrics.timer(STAGE_CYCLE);
    // A failed poll or pipeline may have mutated the queue
    // without persisting it (the ingest saves itself, the
    // submitter saves inline, and either aborts on its save
    // failure; reviewer discovery and the delta watch save
    // inline and report their failure on the pipeline report),
    // so the failure is carried to the cycle-end save: the flush
    // shortcut below is only safe when nothing failed.
    // A tripped breaker that no longer blocks is probing: this
    // cycle is the single probe, consumed whatever its outcome
    // unless the poll succeeds and clears the breaker.
    let probing = breaker.is_tripped();
    // The latch as it stands before the poll: a successful
    // poll clears only this rejection, never one a broker
    // lands while the poll runs.
    let latch_snapshot = breaker.latch_snapshot();
    let poll_timer = metrics.timer(STAGE_POLL);
    let (poll_failed, down_set, poll_summary) = match poll_and_ingest(
        geectl_http,
        http,
        config,
        queue,
        dry_run,
        metrics,
    ) {
        Ok(summary) => {
            eprintln!(
                "poll: {} items from {} forges ({} down, {} unconfigured, {} truncated); ingest: {} new, {} updated, {} skipped, {} out of scope",
                summary.items,
                summary.polled_forges,
                summary.skipped_down,
                summary.skipped_not_configured,
                summary.truncated_forges,
                summary.upserted,
                summary.updated,
                summary.skipped_unknown,
                summary.skipped_out_of_scope
            );
            clear_breaker_after_poll(breaker, latch_snapshot);
            let down = summary.down.clone();
            (
                false,
                down,
                Some(PollAttempt::succeeded(now_unix(), summary)),
            )
        }
        Err(PollError::AuthRejected(e)) => {
            eprintln!(
                "forge poll failed ({e}): auth circuit breaker tripped; pipeline and cleanup skipped this cycle"
            );
            breaker.trip(now_unix(), fingerprint, e);
            (
                true,
                DownSet::default(),
                Some(PollAttempt::Failed {
                    at: now_unix(),
                    reason: "credentials rejected",
                }),
            )
        }
        Err(PollError::Other(e)) => {
            // Consume the probe only when the fingerprint is
            // unchanged: a changed fingerprint was never
            // auth-tested by an Other failure (network/5xx),
            // so re-arming against it would lock the new
            // credentials out for an hour untested. The old
            // trip stands; the next cycle probes again.
            if probing && breaker.probe_consumed_by_other(fingerprint) {
                breaker.retrip(now_unix(), fingerprint);
            }
            eprintln!("forge poll failed ({e}): continuing with the queue as-is");
            (
                true,
                DownSet::default(),
                Some(PollAttempt::Failed {
                    at: now_unix(),
                    reason: "forge poll failed",
                }),
            )
        }
    };
    drop(poll_timer);
    // Stage-boundary snapshot progress: entries and this
    // cycle's poll advance together before the pipeline, so a
    // long pipeline stage does not leave the dashboard
    // serving the previous cycle's poll beside fresh entries.
    stage_publish_poll(queue, &poll_summary);
    let mut last_cycle_changed = false;
    let pipeline_timer = metrics.timer(STAGE_PIPELINE);
    // A poll auth rejection this cycle stops the pipeline too:
    // discovery and collect would present the same rejected
    // credentials again within the cycle.
    breaker.sync_broker_auth_latch(broker_state, now_unix(), fingerprint, generation_stamp);
    let auth_stopped = breaker.blocks(now_unix(), fingerprint).is_some();
    let mut coverage = None;
    let mut review_classification = None;
    let (pipeline_failed, pipeline_save_failed) = if auth_stopped {
        (true, !reconcile(queue, observer))
    } else {
        match crate::pipeline::run_pipeline_once_with_state(
            geectl_http,
            http,
            obs,
            factory,
            watcher,
            config,
            queue,
            None,
            review_ruleset_path,
            dry_run,
            testing,
            Some(observer),
            crate::pipeline::Sweep::Scheduled,
            down_set,
            metrics,
            &[],
            broker_state,
            &mut review_classification,
        ) {
            Ok(report) => {
                eprintln!(
                    "pipeline: dispatched {} filed {} planned {} skipped {} cap-stopped {} escalated {} stuck {} held {}",
                    report.dispatched,
                    report.filed,
                    report.planned,
                    report.skipped,
                    report.cap_stopped,
                    report.escalated,
                    report.stuck,
                    report.held
                );
                eprintln!("{}", pipeline_by_forge_line(&report.dispatch_by_forge));
                if report.save_failed {
                    eprintln!(
                        "pipeline: a mid-cycle save failed; the cycle-end save takes the rescue path"
                    );
                }
                // The last-cycle record is what the status view shows:
                // record it even when the pass dispatched and skipped
                // nothing, so the view never reads the cycle before. A
                // pass with the same counts as the stored one reports
                // unchanged and skips the cycle-end save (see
                // `record_last_cycle_dispatch`).
                if let Some(reason) = &report.auth_rejected {
                    breaker.trip(now_unix(), fingerprint, reason.clone());
                    eprintln!("pipeline stage auth rejection: auth circuit breaker tripped");
                }
                coverage = report.coverage.clone();
                review_classification = report.review_classification.clone();
                last_cycle_changed =
                    queue.record_last_cycle_dispatch(now_unix(), report.dispatch_by_forge, dry_run);
                (false, report.save_failed)
            }
            Err(e) => {
                // A pipeline auth rejection (discovery/collect
                // presenting rejected credentials the poll did not
                // trip on) opens the breaker the same way.
                if crate::error::auth_rejection_reason(&e).is_some() {
                    breaker.trip(now_unix(), fingerprint, e.clone());
                    eprintln!("pipeline failed ({e}): auth circuit breaker tripped");
                } else {
                    eprintln!("pipeline failed ({e}): continuing next cycle");
                }
                // A failure after the discovery boundary keeps
                // that sweep's coverage; only a failure before
                // it banners as a failed sweep.
                coverage = Some(queue.stage_coverage().cloned().unwrap_or_else(|| {
                    crate::api_dto::CoverageHealthDto::failed_sweep(
                        now_unix(),
                        format!("pipeline failed before coverage could publish: {e}"),
                    )
                }));
                // A classification that ran already recorded
                // its health through the out-param, failure
                // included. Only a pipeline that errored before
                // classify leaves it unset: reload the ruleset
                // so a dead classification banners instead of
                // the retained seed reading healthy while the
                // breaker blocks later cycles.
                if review_classification.is_none() {
                    review_classification = Some(classification_health(review_ruleset_path));
                }
                (true, false)
            }
        }
    };
    drop(pipeline_timer);
    queue.report_progress();
    if let Some(reason) = crate::error::take_auth_rejection() {
        breaker.trip(now_unix(), fingerprint, reason);
        eprintln!("stage auth rejection: auth circuit breaker tripped");
    }
    let mut cleanup_timer = metrics.timer(STAGE_CLEANUP);
    // Boundary recheck before cleanup enforcement: a safe
    // flip during the pipeline binds cleanup too.
    let cleanup_live = live && broker_state.gate().may_mutate();
    if live && !cleanup_live {
        eprintln!(
            "mode flipped safe mid-cycle ({}): cleanup enforcement held this cycle",
            broker_state.gate().as_str()
        );
    }
    breaker.sync_broker_auth_latch(broker_state, now_unix(), fingerprint, generation_stamp);
    let run = if breaker.blocks(now_unix(), fingerprint).is_some() {
        CleanupRun::not_run(queue, None)
    } else {
        run_cleanup_if_due(
            obs,
            config,
            queue,
            queue_path,
            now,
            may_act.restrict(broker_state.gate()),
            dry_run,
        )
    };
    // A cleanup that never started (no trigger fired) records
    // nothing: a near-zero observation would deflate the average
    // of the cycles that really swept. An attempted cleanup — a
    // trigger fired, even when the sweep failed — is timed: the
    // failure is the signal, and a silent cycle hides it.
    if run.trigger.is_none() {
        cleanup_timer.cancel();
    }
    drop(cleanup_timer);
    queue.report_progress();
    if let Some(reason) = crate::error::take_auth_rejection() {
        breaker.trip(now_unix(), fingerprint, reason);
        eprintln!("stage auth rejection: auth circuit breaker tripped");
    }
    if let Some(reason) = &run.auth_rejected {
        breaker.trip(now_unix(), fingerprint, reason.clone());
        eprintln!("cleanup auth rejection: auth circuit breaker tripped");
    }
    let save_timer = metrics.timer(STAGE_SAVE);
    let queue_clean = finish_cycle(
        queue,
        dry_run,
        &run,
        queue_clean,
        poll_failed || pipeline_failed || pipeline_save_failed,
        last_cycle_changed,
    );
    drop(save_timer);
    // The cycle timer drops here, not at function return: the
    // cycle's own duration is recorded (and its log line prints)
    // before the summary below reads it.
    drop(_cycle_timer);
    // The cycle-end summary: the one line a ticket starts from
    // ("spinning machines takes X, the slowest step").
    if let Some((total_ms, slowest, slowest_ms)) = metrics.cycle_summary() {
        eprintln!(
            "metrics cycle={cycle_no} total_ms={total_ms} slowest={slowest} slowest_ms={slowest_ms}"
        );
    }
    (
        CycleOutcome::Continue,
        queue_clean,
        poll_summary,
        coverage,
        review_classification,
    )
}

/// Persist the auth breaker at a cycle end, logging a failure:
/// the in-memory breaker still blocks this process, and the
/// save retries at the next cycle end — including a cycle
/// whose OBS client could not be rebuilt. A mode/namespace
/// mismatch persists nothing: dry-run turned on over the live
/// namespace must not write or clear the live breaker file,
/// and a live gate must never clear the shadow one. The
/// in-memory trip still blocks this process; a restart
/// re-derives the breaker from the namespace it opens.
/// Returns true when the state was persisted.
fn persist_auth_breaker(
    auth_breaker: &AuthBreaker,
    breaker_path: &std::path::Path,
    dry_run: &DryRun,
) -> bool {
    if !dry_run.matches_shadow(crate::dry_run::is_shadow_path(breaker_path)) {
        if auth_breaker.is_tripped() {
            eprintln!(
                "auth circuit breaker trip not persisted: dry-run gate and state namespace differ until a restart; the in-memory breaker still blocks this process"
            );
        }
        return false;
    }
    match auth_breaker.save(breaker_path) {
        Ok(()) => true,
        Err(e) => {
            eprintln!(
                "cannot persist the auth circuit breaker ({e}): the in-memory breaker still blocks this process and the save retries next cycle; a restart before a successful save may re-present rejected credentials once"
            );
            false
        }
    }
}

/// Finish a cycle whose OBS client could not be rebuilt: no
/// forge work is presented, but the cycle still ends like any
/// other — the queue reloads, so external edits are not held
/// hostage to a broken credential resolution; the dashboard
/// publishes a finished cycle instead of showing one in
/// progress until the resolution heals; and the auth-breaker
/// save retries, as its failure log promises. The queue-clean
/// flag is untouched: no save ran, so a dirty queue stays
/// dirty and its reload stays skipped.
#[allow(clippy::too_many_arguments)]
fn finish_cycle_without_obs_client(
    api_state: &Arc<ApiState>,
    mut queue: std::sync::MutexGuard<'_, Queue>,
    queue_clean: bool,
    dry_run: &DryRun,
    ui_base_url: Option<String>,
    cycle_started: u64,
    auth_breaker: &AuthBreaker,
    breaker_path: &std::path::Path,
    requested: bool,
) {
    let shadow;
    {
        let observer = lock_observer(&api_state.observer);
        let reloaded = maybe_reload_queue(&mut queue, queue_clean, dry_run);
        shadow = queue.is_shadow();
        queue.check_instance = None;
        api_state.watch_cycle(&mut queue, reloaded);
        // The notification link line follows the reloaded
        // config, like a cycle that runs.
        queue.notifier().set_ui_base_url(ui_base_url);
        queue.on_progress = None;
        drop(observer);
    }
    // The audit trail loads outside both locks: reading
    // and validating it must never hold queue mutations
    // hostage to disk I/O. A mutation landing during the
    // load rides the publish snapshot below.
    drop(queue);
    let releaser_audit = api_state.load_releaser_audit(shadow);
    {
        let queue = lock_queue(&api_state.queue);
        let observer = lock_observer(&api_state.observer);
        api_state.publish(
            &queue,
            &observer,
            (!requested).then_some(PollAttempt::Skipped {
                at: now_unix(),
                reason: "OBS client unavailable",
            }),
            CycleStatus {
                in_progress: false,
                started_at: Some(cycle_started),
                finished_at: Some(now_unix()),
            },
            releaser_audit,
        );
    }
    persist_auth_breaker(auth_breaker, breaker_path, dry_run);
}

/// Start the daemon's only HTTP listener: the JSON/mutation
/// API on `api_bind:api_port`. Legacy `ui_bind`/`ui_port`
/// config is accepted for migration, warned about once here,
/// and never bound — so a legacy dashboard address that now
/// equals the API address cannot collide with itself.
/// `api_port: 0` is the explicit headless choice and leaves
/// no HTTP listener at all.
fn start_api_listener(
    state: Arc<ApiState>,
    config: &Config,
) -> std::io::Result<Option<JoinHandle<()>>> {
    if let Some(warning) = config.legacy_ui_warning() {
        eprintln!("{warning}");
    }
    if config.api_port == 0 {
        eprintln!("freshcrab-api: disabled (api_port: 0), daemon is headless");
        return Ok(None);
    }
    spawn_api_server(state, &config.api_bind, config.api_port, config.clone()).map(Some)
}

/// The daemon startup budget check: a live run (the MayAct
/// token's `live_run` — kill switch, dry-run and report-only
/// exempt, testing live) refuses an unlimited observer budget
/// before the daemon acts, like the one-shot path and the
/// per-cycle gate. Extracted from `run_daemon` so the
/// kill-switch/Live split is testable without starting the
/// daemon.
fn daemon_startup_budget_check(
    config: &Config,
    dry_run: &DryRun,
    testing: &Testing,
    observer: &Observer,
) -> Result<(), BudgetError> {
    let live = MayAct::resolve(config, dry_run, testing.enabled()).live_run();
    observer.require_finite_for_live(live)
}

/// The daemon startup podman check: a live run whose agent
/// section can spawn containers (a container-bearing backend,
/// or a handover backend with the opencode fallback/grader
/// configured) refuses startup when no `podman` binary
/// resolves, naming the prerequisite. The quadlet deployment
/// is the shape this refuses: its image ships no Podman
/// binary and its units provide no runtime endpoint, and
/// mounting the host runtime socket into the daemon would
/// hand a daemon compromise host container control, so live
/// opencode workers are explicitly unsupported there — a
/// handover backend, report-only/dry-run, or a daemon where
/// Podman is available to the daemon process are the
/// supported shapes. Kill switch, dry-run and report-only
/// never spawn and are exempt, like the budget check;
/// testing spawns and is live here. Extracted from
/// `run_daemon` so the mode/backend split is testable
/// without starting the daemon.
fn daemon_startup_podman_check(
    config: &Config,
    dry_run: &DryRun,
    testing: &Testing,
    podman_available: bool,
) -> Result<(), String> {
    if podman_available || !MayAct::resolve(config, dry_run, testing.enabled()).live_run() {
        return Ok(());
    }
    let Some(agent) = &config.agent else {
        return Ok(());
    };
    if !(agent.backend.container_bearing() || agent.opencode_configured()) {
        return Ok(());
    }
    Err(format!(
        "agent backend {} spawns worker containers with podman, but no podman binary resolves on PATH: live opencode workers are unsupported in this deployment (the quadlet image ships no Podman binary and no runtime endpoint, and the host runtime socket is not mounted into the daemon); use a handover backend (muse/external), report-only or dry-run, or run the daemon where Podman is available to the daemon process",
        agent.backend.as_str()
    ))
}

/// The outcome of one Repology dump prefetch attempt and
/// how long the thread sleeps before the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefetchAttempt {
    Paused,
    Succeeded,
    Failed,
}

/// One bounded prefetch attempt under the shared mode
/// boundary: the gate is read from the boundary itself
/// before the attempt — including the first attempt after
/// spawn, seeded from the startup config — so a dry gate
/// over the live namespace, a live gate over the shadow
/// namespace, or an engaged kill switch pauses
/// prefetching, including a flip an API reload ratcheted
/// between daemon cycles. Dry over shadow downloads into
/// the shadow. A download already running when the gate
/// flips finishes into the startup namespace; the next
/// attempt rechecks the boundary. Success and pause
/// recheck after the recheck interval; failure and panic
/// back off longer.
fn repology_prefetch_attempt(
    handle: &crate::collectors::repology_dump::DumpPrefetch,
    http: &dyn crate::http::HttpClient,
    boundary: &SharedModeBoundary,
    namespace_shadow: bool,
) -> (PrefetchAttempt, std::time::Duration) {
    use crate::collectors::repology_dump::{PREFETCH_FAILURE_BACKOFF, PREFETCH_RECHECK_INTERVAL};
    if !boundary.allows_namespace_writes(namespace_shadow) {
        return (PrefetchAttempt::Paused, PREFETCH_RECHECK_INTERVAL);
    }
    let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle.run(http)));
    match attempt {
        Ok(Ok(())) => (PrefetchAttempt::Succeeded, PREFETCH_RECHECK_INTERVAL),
        Ok(Err(e)) => {
            eprintln!("repology dump prefetch failed: {e}; retrying after backoff");
            (PrefetchAttempt::Failed, PREFETCH_FAILURE_BACKOFF)
        }
        Err(_) => {
            eprintln!("repology dump prefetch panicked; retrying after backoff");
            (PrefetchAttempt::Failed, PREFETCH_FAILURE_BACKOFF)
        }
    }
}

/// Spawn the one background Repology dump prefetch thread:
/// it downloads and scans the daily dump outside the poll
/// cycle, sharing the warmed map with cycle lookups, which
/// defer (fail closed) instead of downloading. Bounded:
/// one thread, one serialized download, and the shared
/// mode boundary checked before every attempt (see
/// `repology_prefetch_attempt`). Detached like the API
/// thread: process exit ends it and a partial download
/// resumes on the next start. A spawn failure is logged
/// and the daemon runs with Repology deferred until a
/// restart, never downloading in-cycle.
fn spawn_repology_dump_prefetch(
    handle: crate::collectors::repology_dump::DumpPrefetch,
    boundary: SharedModeBoundary,
    namespace_shadow: bool,
) -> bool {
    spawn_repology_dump_prefetch_with(handle, boundary, namespace_shadow, |run| {
        std::thread::Builder::new()
            .name("repology-dump-prefetch".to_string())
            .spawn(run)
    })
}

/// `spawn_repology_dump_prefetch` with the thread spawner
/// explicit, so the spawn-failure branch is testable
/// without exhausting real threads. Returns whether the
/// thread spawned.
fn spawn_repology_dump_prefetch_with<F>(
    handle: crate::collectors::repology_dump::DumpPrefetch,
    boundary: SharedModeBoundary,
    namespace_shadow: bool,
    spawn: F,
) -> bool
where
    F: FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>>,
{
    let spawned = spawn(Box::new(move || {
        let http = crate::http::UreqClient::new();
        loop {
            let (_attempt, sleep) =
                repology_prefetch_attempt(&handle, &http, &boundary, namespace_shadow);
            std::thread::sleep(sleep);
        }
    }));
    match spawned {
        Ok(_handle) => true,
        Err(e) => {
            eprintln!(
                "cannot spawn the repology dump prefetch thread ({e}): Repology dump lookups stay deferred"
            );
            false
        }
    }
}

/// Run the daemon: reclaim stale locks, check the budget is
/// finite for a live run, then loop forever (until the monthly
/// budget is spent). The config is reloaded each cycle, clamped
/// to the mode boundary shared with the API thread (a reload
/// moves only toward safe: dry-run, report-only, the kill
/// switch, and testing may turn on, review stages may turn
/// off, and nothing moves away from safe without a restart —
/// see `SharedModeBoundary`); a
/// reload failure keeps the last good config loaded and pauses
/// the live stages for that cycle (see `cycle`). The queue is
/// reloaded each cycle too, when the previous cycle saved cleanly
/// (see `maybe_reload_queue`), and the dry-run gate is re-resolved
/// from the clamped config unless the CLI or env overrode it at
/// startup (see `effective_dry_run` and `apply_dry_run_reload`:
/// the gate may turn on over the live namespace, the namespace
/// itself never switches in-process). The clients
/// (`geectl_http`, `http`, `obs`, `factory`, `watcher`) are built once by
/// the caller and shared across cycles; the per-cycle registry
/// clients are built fresh each cycle inside [`poll_and_ingest`].
/// Returns 0 when the budget finishes the daemon, 1 on a startup
/// failure (an unreadable queue, a corrupt budget ledger, an
/// unlimited budget on a live run, or an unreclaimable store) or on
/// a mid-run stop failure (a budget gate or budget check failure,
/// `CycleOutcome::StopFailed`). The OBS/factory/watcher
/// clients are rebuilt every cycle from the current credential
/// resolution (see [`build_default_obs_client`]), so credential
/// rotation reaches every stage without a restart.
/// The classification health one ruleset load proves: ok
/// when it loads, the bounded failure when it does not. The
/// startup seed and the pipeline-error arm record it, so a
/// missing or invalid ruleset banners even when no
/// classification ran to report it.
fn classification_health(
    review_ruleset_path: &str,
) -> crate::api_dto::ReviewClassificationHealthDto {
    match crate::review_queue::Ruleset::load(review_ruleset_path) {
        Ok(_) => crate::api_dto::ReviewClassificationHealthDto::ok(review_ruleset_path, now_unix()),
        Err(e) => crate::api_dto::ReviewClassificationHealthDto::failed(
            review_ruleset_path,
            now_unix(),
            e.to_string(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_daemon(
    geectl_http: &UreqClient,
    http: &crate::http::UreqClient,
    config: Config,
    config_path: &str,
    queue_path: &str,
    review_ruleset_path: &str,
    review_ruleset_explicit: bool,
    dry_run: &DryRun,
    dry_run_override: Option<bool>,
    testing: &Testing,
    testing_override: Option<bool>,
) -> std::process::ExitCode {
    use std::process::ExitCode;
    // Operator configuration validates before any startup side
    // effect: a malformed mutation token refuses startup
    // before the queue opens or the reclaim mutates and
    // notifies, never after.
    let mutation_token = match crate::api::mutation_token_from_env() {
        Ok(token) => token,
        Err(e) => {
            eprintln!("cannot configure the API mutation token ({e})");
            return ExitCode::from(1);
        }
    };
    if mutation_token.is_some() {
        eprintln!(
            "freshcrab-daemon: API mutations accept loopback peers without a presented token, or the configured bearer token"
        );
    }
    if let Err(e) =
        daemon_startup_podman_check(&config, dry_run, testing, podman_binary_available())
    {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    eprintln!(
        "freshcrab daemon starting: poll interval {}s",
        config.planner.poll_interval_seconds
    );
    let mut queue = match Queue::open_for_mode(queue_path, dry_run) {
        Ok(queue) => queue,
        Err(e) => {
            eprintln!("cannot open the queue ({e})");
            return ExitCode::from(1);
        }
    };
    // The notification sink for the daemon's runs: the review queue
    // and the dispatcher notify it when an item needs human
    // attention. The webhooks come from the environment; without
    // them the sink is a no-op and the run behaves exactly as before.
    // The UI base travels with the notifier from the start:
    // the startup reclaim below flushes
    // escalations, and without the base those notifications go out
    // without the UI link line even when ui_base_url is configured
    // -- the loop sets it again on every cycle from the reloaded
    // config (see below), so this set only covers the reclaim
    // before the loop starts. Same shape as the one-shot runs
    // in main.rs.
    let notifier = Notifier::from_env_with_ui_base(config.ui_base_url.clone());
    queue.set_notifier(notifier);
    let observer = match Observer::initialize_for_writer(&config.observer, queue_path, dry_run) {
        Ok(observer) => observer,
        Err(e) => {
            eprintln!("cannot initialize the budget observer ({e})");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = daemon_startup_budget_check(&config, dry_run, testing, &observer) {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    // The stage-timing store: one per daemon, passed into every
    // cycle.
    let metrics = Arc::new(Metrics::new());
    // The claim window is the configured per-backend window,
    // the same one backend selection reads: a watcher that touched
    // its marker inside it is live, so the startup reclaim
    // preserves the request it is about to claim.
    let claim_window = |backend: crate::config::AgentBackend| {
        config
            .agent
            .as_ref()
            .map(|agent| agent.claim_window_secs(backend))
            .unwrap_or(crate::config::DEFAULT_CLAIM_WINDOW_SECS)
    };
    // Grader-container recovery at startup: a previous daemon
    // that crashed after a grader launch left its persisted
    // identity record under the workdir root; reconcile
    // exactly those containers (live only) before the first
    // cycle, beside the startup reclaim.
    if dry_run.live()
        && let Some(agent) = &config.agent
    {
        crate::grader::reconcile_grader_containers(
            std::path::Path::new(&agent.workdir_root),
            &PodmanInspector,
        );
    }
    let startup_reclaim_timer = metrics.timer(STAGE_RECLAIM);
    let startup_reclaim = reclaim_at_startup(&mut queue, now_unix(), dry_run, &claim_window);
    drop(startup_reclaim_timer);
    match startup_reclaim {
        Ok(reclaim) => eprintln!(
            "reclaim at startup: queue requeued {} parked {} content-silence {}, review requeued {} parked {} content-silence {}",
            reclaim.queue_requeued,
            reclaim.queue_parked,
            reclaim.queue_content_silence,
            reclaim.review_requeued,
            reclaim.review_parked,
            reclaim.review_content_silence
        ),
        Err(e) => {
            eprintln!("cannot reclaim stale locks at startup ({e})");
            return ExitCode::from(1);
        }
    }
    // The mode boundary shared by the daemon loop, the API
    // thread, and the Repology prefetch thread, seeded from
    // the startup config before any of them spawn: a flip
    // either side ratchets binds the others at once.
    let mode_boundary = SharedModeBoundary::new(&config, dry_run_override, testing_override);
    // The Repology dump handle shared across cycles and with
    // the background prefetch thread: cycle lookups defer to
    // the warmed map and never download in-cycle. The
    // namespace is the startup fork; the prefetch thread
    // checks the shared boundary before every attempt, so
    // a dry gate over the live namespace or an engaged kill
    // switch pauses downloads into the startup namespace
    // as soon as the flip is observed, not next cycle.
    let repology_namespace_shadow = queue.is_shadow();
    let repology_dump = crate::watcher::repology_state_dir(queue_path).map(|dir| {
        let dump = crate::collectors::repology::dump_for_state_dir(
            http,
            dir.clone(),
            repology_namespace_shadow,
        );
        (dir, dump)
    });
    if let Some((_, dump)) = &repology_dump {
        spawn_repology_dump_prefetch(
            dump.prefetch_handle(),
            mode_boundary.clone(),
            repology_namespace_shadow,
        );
    }
    let mut current = config;
    // The queue is shared with the API server thread:
    // the thread serves snapshots of the in-memory queue, never
    // the file, and takes them under a try_lock, so a cycle
    // never blocks on a dashboard request
    // (and a request never blocks on a cycle). The handle is
    // intentionally dropped: the thread is detached and serves
    // until the process exits.
    let (wake, requests) = std::sync::mpsc::sync_channel(32);
    queue.check_wake = Some(wake);
    let shared_queue = Arc::new(Mutex::new(queue));
    // The observer is shared with the API server thread
    // the same way: the thread snapshots the budget from the
    // in-memory observer, never the ledger file, so the panel
    // shows live reservations. The daemon loop locks
    // it per cycle, like the queue.
    let shared_observer = Arc::new(Mutex::new(observer));
    let api_state = Arc::new(ApiState {
        queue: Arc::clone(&shared_queue),
        observer: Arc::clone(&shared_observer),
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: config_path.to_string(),
        queue_path: queue_path.to_string(),
        dry_run_override,
        testing_override,
        mode_boundary,
        broker_state: Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::resolve(&current, dry_run, testing.enabled()),
        )),
        metrics: Arc::clone(&metrics),
        mutation_token,
    });
    // Seed the published API state from the freshly loaded
    // queue and observer, so the first request already renders the
    // daemon's state as-is instead of 503ing until a request
    // lands between cycles.
    // Capture the namespace, then load outside the lock:
    // a temporary guard in the load argument would hold
    // the queue lock for the whole trail read.
    let shadow = lock_queue(&shared_queue).is_shadow();
    let releaser_audit = api_state.load_releaser_audit(shadow);
    api_state.publish(
        &lock_queue(&shared_queue),
        &lock_observer(&shared_observer),
        None,
        CycleStatus::default(),
        releaser_audit,
    );
    // Seed the classification health from a ruleset load, so
    // a missing or invalid ruleset banners from startup —
    // including a paused daemon that never reaches the
    // classify stage — instead of only after the first cycle
    // that classifies. Each classification replaces it.
    api_state.record_review_classification(Some(classification_health(
        &crate::review_queue::resolve_review_ruleset_path(
            review_ruleset_path,
            review_ruleset_explicit,
            config_path,
        ),
    )));
    // The daemon API listener (JSON/mutations for the
    // standalone UI): fatal on bind failure when enabled,
    // disabled explicitly by `api_port: 0` (headless).
    let _api_server = match start_api_listener(Arc::clone(&api_state), &current) {
        Ok(handle) => handle,
        Err(e) => {
            eprintln!("cannot start the daemon API ({e})");
            return ExitCode::from(1);
        }
    };
    // Freshly opened, the in-memory queue matches the file.
    let mut queue_clean = true;
    // The auth circuit breaker lives across cycles: a rejected
    // credential stops collect until it changes or the probe
    // interval elapses (see `AuthBreaker`).
    // Restore the persisted breaker: a restart must not
    // re-present rejected credentials (see `AuthBreaker::save`).
    let (mut auth_breaker, breaker_path) =
        AuthBreaker::load_for_mode(queue_path, dry_run.enabled(), now_unix(), &|salt| {
            credential_fingerprint(&current, salt)
        });
    auth_breaker.set_broker_state(api_state.broker_state.clone());
    // A dry-flip drain hold whose save failed: the flip
    // stays held and the save retries every cycle until it
    // lands (see `persist_dry_drain_hold`).
    let mut dry_drain_hold_unsaved = false;
    let mut requested = false;
    let mut last_poll = std::time::Instant::now();
    let mut interval = Duration::ZERO;
    let mut config_current;
    loop {
        // Scope Apply holds this same lock through replacement.
        let mut queue = lock_queue(&shared_queue);
        // Clamp and publish the restriction before the
        // filing-alias lookup and drain-hold persistence
        // below: a running broker must not authorize
        // against the previous gate during that I/O.
        config_current = clamp_cycle_config(
            &api_state.mode_boundary,
            &api_state.broker_state,
            &mut current,
            load_config(config_path),
        );
        // The dry-run gate follows the clamped config unless the
        // CLI or env overrode it at startup: a reload may turn
        // dry-run on from this cycle, never off. The namespace
        // stays the startup fork (see `apply_dry_run_reload`).
        let effective = effective_dry_run(dry_run_override, current.dry_run);
        // Dry turning on over the live namespace removes the
        // cycle drain-hold (the gate is no longer live), so
        // hold recorded and in-flight work first, while the
        // store still writes live: adding dry-run beside
        // kill/report-only must not release the brake. A
        // daemon that starts dry on the shadow namespace
        // never holds the live store; `holds_filing` covers
        // dry while it runs, and the restart-live residual
        // is the operator's restart decision.
        let mut dry_flip_held = false;
        if effective && dry_run.live() && !queue.is_shadow() {
            let filing_alias = crate::pipeline::filing_alias();
            if persist_dry_drain_hold(
                &mut queue,
                dry_run,
                filing_alias.as_deref(),
                dry_drain_hold_unsaved,
            ) {
                dry_drain_hold_unsaved = false;
            } else {
                dry_drain_hold_unsaved = true;
                dry_flip_held = true;
                queue_clean = false;
                // The operator asked for a safe gate; until
                // the hold persists, the kill switch is that
                // gate for this cycle — never the live
                // snapshot the dry flip was replacing.
                current.kill_switch = true;
            }
        }
        let dry_flipped =
            !dry_flip_held && apply_dry_run_reload(dry_run, effective, queue.is_shadow());
        // No gate publish for the prefetch thread: it reads
        // the shared mode boundary before every attempt, so
        // this cycle's clamp (and any API clamp between
        // cycles) already binds its next attempt.
        // The testing mode follows the clamped config the same way:
        // a reload may turn testing on from this cycle, never
        // off. A flip is logged loudly, like the startup mode.
        let testing_effective = effective_testing(testing_override, current.testing);
        let testing_flipped = testing_effective != testing.enabled();
        if testing_flipped {
            testing.set_enabled(testing_effective);
            eprintln!(
                "testing mode changed from the reloaded config: now {}",
                if testing_effective {
                    "testing"
                } else {
                    "normal"
                }
            );
            testing.log_mode();
        }
        // Either flip can leave the testing hold inert: testing
        // turning on under dry-run, or dry-run turning on while
        // testing stays enabled. Warn once, like at startup.
        if dry_flipped || testing_flipped {
            testing.warn_if_dry_run(dry_run);
        }
        // Publish the cycle's gate to running brokers: the
        // boundary ratchet and the dry/testing flips above
        // bind mutating broker operations from here, and the
        // API reload path tightens between cycles. The cycle
        // reset loosens only the cycle component (a held dry
        // flip's forced kill switch releases once the hold
        // persists); the boundary publishes as a separate
        // tighten-only restriction, so an API clamp landing
        // between the boundary read above and this reset
        // stands at every instant, with no overwrite window.
        api_state
            .broker_state
            .set_gate(crate::live_gate::LiveGate::resolve(
                &current,
                dry_run,
                testing.enabled(),
            ));
        api_state
            .broker_state
            .tighten_gate(api_state.mode_boundary.gate());
        let cycle_started = now_unix();
        api_state.mark_cycle_started(cycle_started);
        // Rebuild the OBS client from the current credential
        // resolution every cycle: rotation recovery must reach
        // the pipeline and cleanup, not only the poll. A build
        // failure presents nothing; the cycle still finishes
        // (queue reload, finished publish, breaker save) instead
        // of leaving the dashboard showing it in progress.
        let (obs, obs_url) = match default_obs_binding(geectl_http) {
            Ok(obs) => obs,
            Err(e) => {
                eprintln!(
                    "cannot build the OBS client ({e}): skipping this cycle, no forge work presented"
                );
                finish_cycle_without_obs_client(
                    &api_state,
                    queue,
                    queue_clean,
                    dry_run,
                    current.ui_base_url.clone(),
                    cycle_started,
                    &auth_breaker,
                    &breaker_path,
                    requested,
                );
                if requested {
                    std::thread::sleep(interval.saturating_sub(last_poll.elapsed()));
                    requested = false;
                } else {
                    std::thread::sleep(Duration::from_secs(current.planner.poll_interval_seconds));
                }
                continue;
            }
        };
        let (outcome, clean) = {
            let mut observer = lock_observer(&shared_observer);
            let reloaded = maybe_reload_queue(&mut queue, queue_clean, dry_run);
            queue.check_instance = verified_check_instance(
                config_current,
                &obs_url,
                crate::queue::checks::current_instance,
            );
            api_state.watch_cycle(&mut queue, reloaded);
            // The notification link line follows the reloaded config:
            // a base-URL change lands this cycle.
            queue
                .notifier()
                .set_ui_base_url(current.ui_base_url.clone());
            let factory = FactoryClient::new(&obs).with_project(&current.factory_project);
            // The maintained Leap set reads through the
            // maintenance Gitea instance (geectl's
            // `maintained_packages` leaf needs both arms):
            // select it only when a git-maintained Leap
            // target runs, so a Factory-only daemon spends
            // no selection. No client leaves the set
            // unavailable and the Leap scope fails closed on
            // it; the selection error is already logged by
            // the selector.
            let leap_gitea = if current.targets.iter().any(|t| t.is_git_maintained()) {
                let pool_host = (!current.maintenance_gitea_host.is_empty())
                    .then_some(current.maintenance_gitea_host.as_str());
                crate::pipeline::maintenance_gitea_client(geectl_http, pool_host)
                    .client
                    .map(|(_, client)| client)
            } else {
                None
            };
            let mut watcher = Watcher::new(
                http,
                FactoryClient::new(&obs).with_project(&current.factory_project),
                None,
                dry_run,
            )
            .with_targets(current.targets.clone())
            .with_leap_cves(current.leap_cves.clone())
            .with_testing_mode(testing.enabled())
            .with_leap_scope_bound(crate::watcher::leap_scope_bound(
                &current.packages,
                &current.exclusions,
            ))
            .with_leap_gitea_client(leap_gitea);
            if let Some((dir, dump)) = &repology_dump {
                watcher =
                    watcher.with_repology_shared_dump(dir.clone(), repology_namespace_shadow, dump);
            }
            watcher = watcher.with_csaf_discovery_state(
                crate::watcher::csaf_discovery_state_path(queue_path, repology_namespace_shadow),
                repology_namespace_shadow,
            );
            watcher = watcher.with_forge_tokens_from_env();
            let fingerprint = credential_fingerprint(&current, auth_breaker.salt());
            let (outcome, mut clean, poll, coverage, review_classification) = cycle_with_state(
                geectl_http,
                http,
                &obs,
                &factory,
                &watcher,
                &current,
                &mut queue,
                &mut observer,
                queue_path,
                // Resolved per cycle, like status per
                // invocation: a ruleset mounted beside the
                // config after startup classifies without a
                // restart, and the two surfaces never disagree
                // on which file is in force.
                &crate::review_queue::resolve_review_ruleset_path(
                    review_ruleset_path,
                    review_ruleset_explicit,
                    config_path,
                ),
                dry_run,
                testing,
                queue_clean,
                &metrics,
                &mut auth_breaker,
                &fingerprint,
                requested,
                config_current,
                &api_state.broker_state,
            );
            queue.on_progress = None;
            // Publish the cycle-end state before releasing the
            // locks, so the dashboard always has a snapshot to
            // serve — even when no request ever lands between
            // cycles.
            if let Some(summary) = poll
                .as_ref()
                .and_then(|attempt| match attempt {
                    PollAttempt::Succeeded { summary, .. } => Some(summary),
                    _ => None,
                })
                .filter(|_| {
                    !requested
                        && crate::live_gate::MayAct::resolve(&current, dry_run, testing.enabled())
                            .live_run()
                        && !auth_breaker.is_tripped()
                        && queue.entries().iter().any(crate::obs_build::active)
                })
            {
                // Keep both mutexes free during OBS I/O, then publish one coherent take.
                drop(observer);
                drop(queue);
                let changed = crate::obs_build::poll(&shared_queue, &summary.down, dry_run);
                if let Some(reason) = crate::error::take_auth_rejection() {
                    auth_breaker.trip(now_unix(), &fingerprint, reason);
                    eprintln!("OBS build auth rejection: auth circuit breaker tripped");
                }
                queue = lock_queue(&shared_queue);
                observer = lock_observer(&shared_observer);
                if changed && let Err(e) = queue.save(dry_run) {
                    eprintln!("cannot save OBS build observations: {e}");
                    clean = false;
                }
            }
            api_state.record_coverage(coverage);
            api_state.record_review_classification(review_classification);
            // The audit trail loads outside both locks:
            // reading and validating it must never hold
            // queue mutations hostage to disk I/O. A
            // mutation landing during the load rides the
            // publish snapshot below.
            let shadow = queue.is_shadow();
            drop(observer);
            drop(queue);
            let releaser_audit = api_state.load_releaser_audit(shadow);
            queue = lock_queue(&shared_queue);
            observer = lock_observer(&shared_observer);
            api_state.publish(
                &queue,
                &observer,
                poll,
                CycleStatus {
                    in_progress: false,
                    started_at: Some(cycle_started),
                    finished_at: Some(now_unix()),
                },
                releaser_audit,
            );
            (outcome, clean)
        };
        drop(queue);
        queue_clean = clean;
        persist_auth_breaker(&auth_breaker, &breaker_path, dry_run);
        match outcome {
            CycleOutcome::Continue | CycleOutcome::Paused => {}
            CycleOutcome::Stop(reason) => {
                eprintln!("stopping ({reason}): daemon finishing");
                return ExitCode::from(0);
            }
            CycleOutcome::StopFailed(reason) => {
                eprintln!("stopping ({reason}): daemon finishing");
                return ExitCode::from(1);
            }
        }
        if !requested {
            last_poll = std::time::Instant::now();
            interval = Duration::from_secs(current.planner.poll_interval_seconds);
        }
        let remaining = interval.saturating_sub(last_poll.elapsed());
        requested = !remaining.is_zero()
            && requests.recv_timeout(remaining).is_ok()
            && last_poll.elapsed() < interval;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cleanup::CLEANUP_GRACE_SECS;
    use crate::config::{ModelPrice, ObserverSettings, load_config_text};
    use crate::http::FakeHttpClient;
    use crate::hygiene::BROKEN_DURATION_SECS;
    use crate::test_support::{live, tmp_queue, token_map};
    use std::sync::Arc;

    /// A well-formed persisted credential fingerprint: exactly
    /// the 64 lowercase hex characters of a SHA-256 digest.
    /// Every breaker fixture uses this shape, so a load
    /// restores the saved state instead of failing safe on a
    /// malformed value and passing for the wrong reason.
    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FP_OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn test_notifier() -> (Notifier, Arc<FakeHttpClient>) {
        // Canned 200s, so the posts succeed and the event is marked
        // sent (without them the fake fails the post and the next
        // flush retries it).
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        (notifier, client)
    }

    fn api_state(dir: &Path) -> Arc<ApiState> {
        let queue_path = dir.join("queue.json");
        Arc::new(ApiState {
            queue: Arc::new(Mutex::new(tmp_queue(dir))),
            observer: Arc::new(Mutex::new(
                Observer::initialize(
                    &ObserverSettings::default(),
                    queue_path.to_str().unwrap(),
                    &DryRun::new(true),
                )
                .unwrap(),
            )),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: dir.join("config.yaml").to_str().unwrap().to_string(),
            queue_path: queue_path.to_str().unwrap().to_string(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        })
    }

    fn free_port(bind: &str) -> u16 {
        std::net::TcpListener::bind((bind, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn classification_health_names_a_missing_ruleset() {
        let missing = classification_health("/nonexistent/review_ruleset.json");
        assert!(missing.degraded());
        assert_eq!(missing.ruleset_path, "/nonexistent/review_ruleset.json");
        let shipped = classification_health(&format!(
            "{}/review_ruleset.json",
            env!("CARGO_MANIFEST_DIR")
        ));
        assert!(!shipped.degraded());
    }

    #[test]
    fn legacy_ui_listener_config_binds_only_the_daemon_api() {
        // Every overlap shape that would make the embedded UI
        // and daemon API fight for one address: identical binds,
        // legacy wildcard over API loopback, API wildcard over
        // legacy loopback, and IPv6 loopback.
        for (ui_bind, api_bind) in [
            ("127.0.0.1", "127.0.0.1"),
            ("0.0.0.0", "127.0.0.1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::1", "::1"),
        ] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let state = api_state(dir.path());
            let port = free_port(api_bind);
            let config = load_config_text(&format!(
                "ui_bind: {ui_bind}\nui_port: {port}\napi_bind: {api_bind}\napi_port: {port}\n"
            ))
            .unwrap();

            let _server = start_api_listener(Arc::clone(&state), &config)
                .unwrap()
                .expect("the daemon API listener starts");
            std::net::TcpStream::connect((api_bind, port)).unwrap();

            // A second startup attempt reaches the same single
            // API address and fails there; there is no legacy UI
            // listener to bind first or fall back to.
            let error = start_api_listener(state, &config).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        }
    }

    #[test]
    fn headless_api_port_zero_leaves_no_http_listener() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = api_state(dir.path());
        let port = free_port("127.0.0.1");
        let config =
            load_config_text(&format!("ui_bind: 0.0.0.0\nui_port: {port}\napi_port: 0\n")).unwrap();

        assert!(start_api_listener(state, &config).unwrap().is_none());
        // The legacy UI address is still free: headless means no
        // embedded dashboard listener and no API listener.
        let _listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    }

    use crate::queue::{DecisionRecord, DedupChecks, QueueEntry, UpdateKind, now_iso, now_unix};
    use crate::review_queue::ReviewBinding;
    use crate::sources::{
        ItemKind, bugzilla_handle, gitea_handle, github_handle, gitlab_handle, jira_handle,
        obs_handle, redmine_handle,
    };
    use crate::target::Target;
    use std::collections::BTreeMap;
    use std::path::Path;

    fn labels() -> HashMap<(ForgeKind, String), String> {
        HashMap::from([
            (
                (ForgeKind::Obs, "api.opensuse.org".to_string()),
                "default".to_string(),
            ),
            (
                (ForgeKind::Gitea, "src.opensuse.org".to_string()),
                "default".to_string(),
            ),
            ((ForgeKind::Obs, "obs".to_string()), "default".to_string()),
            (
                (ForgeKind::Gitea, "gitea".to_string()),
                "default".to_string(),
            ),
            (
                (ForgeKind::GitHub, "github.com".to_string()),
                "default".to_string(),
            ),
            (
                (ForgeKind::GitLab, "gitlab.example.com".to_string()),
                "default".to_string(),
            ),
            (
                (ForgeKind::Bugwarden, "bugzilla.opensuse.org".to_string()),
                "bugzilla.opensuse.org".to_string(),
            ),
            ((ForgeKind::Jira, "jira".to_string()), "jira".to_string()),
            (
                (ForgeKind::Redmine, "redmine".to_string()),
                "redmine".to_string(),
            ),
        ])
    }

    fn label_urls() -> HashMap<(ForgeKind, String), String> {
        // The production shape for `label_to_url`: keyed per
        // (forge, label), so a label the forges share — the
        // `default` alias — resolves to the instance URL on the
        // item's own forge. A host label resolves to that
        // instance's URL, and the `obs` / `gitea` labels resolve
        // first-wins to the default instance on that forge — the
        // same resolution `client_for` applies. The non-geectl
        // forges resolve to their label itself: no descriptor
        // map entry ever matches them.
        HashMap::from([
            (
                (ForgeKind::Obs, "api.opensuse.org".to_string()),
                "https://api.opensuse.org".to_string(),
            ),
            (
                (ForgeKind::Obs, "default".to_string()),
                "https://api.opensuse.org".to_string(),
            ),
            (
                (ForgeKind::Obs, "obs".to_string()),
                "https://api.opensuse.org".to_string(),
            ),
            (
                (ForgeKind::Gitea, "src.opensuse.org".to_string()),
                "https://src.opensuse.org".to_string(),
            ),
            (
                (ForgeKind::Gitea, "default".to_string()),
                "https://src.opensuse.org".to_string(),
            ),
            (
                (ForgeKind::Gitea, "gitea".to_string()),
                "https://src.opensuse.org".to_string(),
            ),
            (
                (ForgeKind::GitHub, "github.com".to_string()),
                "github.com".to_string(),
            ),
            (
                (ForgeKind::GitLab, "gitlab.example.com".to_string()),
                "gitlab.example.com".to_string(),
            ),
            (
                (ForgeKind::Bugwarden, "bugzilla.opensuse.org".to_string()),
                "bugzilla.opensuse.org".to_string(),
            ),
            ((ForgeKind::Jira, "jira".to_string()), "jira".to_string()),
            (
                (ForgeKind::Redmine, "redmine".to_string()),
                "redmine".to_string(),
            ),
        ])
    }

    fn submission(handle: String, forge: ForgeKind) -> SourceItem {
        SourceItem {
            handle,
            forge,
            instance: "default".to_string(),
            instance_url: String::new(),
            title: "title".to_string(),
            author: "author".to_string(),
            kind: ItemKind::Submission,
            status: "open".to_string(),
            target: "devel:foo/foo".to_string(),
            assignees: Vec::new(),
            asked_reviewers: Vec::new(),
            asked_teams: Vec::new(),
            head: String::new(),
            review_state: String::new(),
            reviews: Vec::new(),
            review_sha: String::new(),
            check_state: String::new(),
            checks: Vec::new(),
            check_sha: String::new(),
        }
    }

    fn bug(handle: String) -> SourceItem {
        SourceItem {
            handle,
            forge: ForgeKind::Bugwarden,
            instance: "bugzilla.opensuse.org".to_string(),
            instance_url: String::new(),
            title: "a bug".to_string(),
            author: "reporter".to_string(),
            kind: ItemKind::Bug,
            status: "CONFIRMED".to_string(),
            target: "openSUSE Tumbleweed/foo".to_string(),
            assignees: Vec::new(),
            asked_reviewers: Vec::new(),
            asked_teams: Vec::new(),
            head: String::new(),
            review_state: String::new(),
            reviews: Vec::new(),
            review_sha: String::new(),
            check_state: String::new(),
            checks: Vec::new(),
            check_sha: String::new(),
        }
    }

    fn jira_bug(handle: String) -> SourceItem {
        SourceItem {
            handle,
            forge: ForgeKind::Jira,
            instance: "jira".to_string(),
            instance_url: String::new(),
            title: "a jira issue".to_string(),
            author: "reporter".to_string(),
            kind: ItemKind::Bug,
            status: "new".to_string(),
            target: "FACTORY".to_string(),
            assignees: Vec::new(),
            asked_reviewers: Vec::new(),
            asked_teams: Vec::new(),
            head: String::new(),
            review_state: String::new(),
            reviews: Vec::new(),
            review_sha: String::new(),
            check_state: String::new(),
            checks: Vec::new(),
            check_sha: String::new(),
        }
    }

    fn redmine_bug(handle: String) -> SourceItem {
        SourceItem {
            handle,
            forge: ForgeKind::Redmine,
            instance: "redmine".to_string(),
            instance_url: "https://progress.example.org".to_string(),
            title: "a redmine task".to_string(),
            author: "5".to_string(),
            kind: ItemKind::Bug,
            status: "open".to_string(),
            target: "openSUSE Factory".to_string(),
            assignees: Vec::new(),
            asked_reviewers: Vec::new(),
            asked_teams: Vec::new(),
            head: String::new(),
            review_state: String::new(),
            reviews: Vec::new(),
            review_sha: String::new(),
            check_state: String::new(),
            checks: Vec::new(),
            check_sha: String::new(),
        }
    }

    fn settings(token_cap: u64, money_cap: u64) -> ObserverSettings {
        let mut prices = BTreeMap::new();
        prices.insert(
            "test-model".to_string(),
            ModelPrice {
                input_per_million_micros: 1_000_000,
                output_per_million_micros: 2_000_000,
            },
        );
        ObserverSettings {
            token_cap: Some(token_cap),
            money_cap_micros: Some(money_cap),
            model_prices: prices,
            budget_file: String::new(),
            action_unit_model: String::new(),
            action_unit_estimate_input_tokens: 0,
            action_unit_estimate_output_tokens: 0,
            batch_per_package_estimate_input_tokens: 0,
            batch_per_package_estimate_output_tokens: 0,
        }
    }

    fn observer_in(dir: &Path, token_cap: u64, money_cap: u64) -> Observer {
        let queue = dir.join("queue.json");
        Observer::initialize(
            &settings(token_cap, money_cap),
            queue.to_str().unwrap(),
            &live(),
        )
        .unwrap()
    }

    fn spend(observer: &mut Observer, tokens: u64) {
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected Proceed, got {decision:?}");
        };
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: tokens,
                    output: 0,
                },
                &live(),
            )
            .unwrap();
    }

    #[test]
    fn client_labels_cover_host_alias_and_forge_name() {
        let default = Instance {
            alias: "default".to_string(),
            alias_configured: false,
            url: "https://api.opensuse.org".to_string(),
            obs_credentials: None,
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        };
        assert_eq!(
            client_labels(&default, "obs"),
            vec!["api.opensuse.org", "default", "obs"]
        );
        // A ported host keeps its port, and a non-default
        // instance gets no forge name.
        let named = Instance {
            alias: "staging".to_string(),
            alias_configured: false,
            url: "https://obs.example.com:8443".to_string(),
            obs_credentials: None,
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        };
        assert_eq!(
            client_labels(&named, "obs"),
            vec!["obs.example.com:8443", "staging"]
        );
    }

    #[test]
    fn built_label_keys_cover_only_built_arms() {
        // The builder case: OBS
        // https://forge.example.com and Gitea
        // http://forge.example.com survive dedup as two instances
        // with the same host label under different aliases. Each
        // instance contributes keys only for the arm whose client
        // built, so neither claims the other forge's entry
        // first-wins.
        let obs_only = Instance {
            alias: "obs-prod".to_string(),
            alias_configured: true,
            url: "https://forge.example.com".to_string(),
            obs_credentials: None,
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        };
        assert_eq!(
            built_label_keys(&obs_only, true, false),
            vec![
                (ForgeKind::Obs, "forge.example.com".to_string()),
                (ForgeKind::Obs, "obs-prod".to_string()),
            ]
        );
        let gitea_only = Instance {
            alias: "gitea-prod".to_string(),
            alias_configured: true,
            url: "http://forge.example.com".to_string(),
            obs_credentials: None,
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        };
        assert_eq!(
            built_label_keys(&gitea_only, false, true),
            vec![
                (ForgeKind::Gitea, "forge.example.com".to_string()),
                (ForgeKind::Gitea, "gitea-prod".to_string()),
            ]
        );
        // Merged first-wins into one map, the way the poll loop
        // builds it: the shared host label resolves per forge.
        let mut map: HashMap<(ForgeKind, String), String> = HashMap::new();
        for (instance, obs_built, gitea_built) in
            [(&obs_only, true, false), (&gitea_only, false, true)]
        {
            for (forge, label) in built_label_keys(instance, obs_built, gitea_built) {
                map.entry((forge, label))
                    .or_insert_with(|| instance.alias.clone());
            }
        }
        assert_eq!(
            map.get(&(ForgeKind::Obs, "forge.example.com".to_string())),
            Some(&"obs-prod".to_string())
        );
        assert_eq!(
            map.get(&(ForgeKind::Gitea, "forge.example.com".to_string())),
            Some(&"gitea-prod".to_string())
        );
        // A default instance with both arms built also carries the
        // forge-name labels, one per forge.
        let default = Instance {
            alias: "default".to_string(),
            alias_configured: false,
            url: "https://api.opensuse.org".to_string(),
            obs_credentials: None,
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        };
        assert_eq!(
            built_label_keys(&default, true, true),
            vec![
                (ForgeKind::Obs, "api.opensuse.org".to_string()),
                (ForgeKind::Obs, "default".to_string()),
                (ForgeKind::Obs, "obs".to_string()),
                (ForgeKind::Gitea, "api.opensuse.org".to_string()),
                (ForgeKind::Gitea, "default".to_string()),
                (ForgeKind::Gitea, "gitea".to_string()),
            ]
        );
        // A default instance with only one arm built carries the
        // forge-name label for that arm only: the unbuilt arm's
        // forge name must not claim the map, or a second instance
        // at the same host would lose its entries first-wins to
        // an instance that cannot serve them.
        assert_eq!(
            built_label_keys(&default, true, false),
            vec![
                (ForgeKind::Obs, "api.opensuse.org".to_string()),
                (ForgeKind::Obs, "default".to_string()),
                (ForgeKind::Obs, "obs".to_string()),
            ]
        );
        assert_eq!(
            built_label_keys(&default, false, true),
            vec![
                (ForgeKind::Gitea, "api.opensuse.org".to_string()),
                (ForgeKind::Gitea, "default".to_string()),
                (ForgeKind::Gitea, "gitea".to_string()),
            ]
        );
    }

    #[test]
    fn daemon_startup_budget_check_rejects_only_live_unlimited() {
        // The startup check covers the same unlimited budget
        // under every mode: kill switch, report-only and
        // dry-run are exempt; Live and Testing refuse.
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue_path = queue_path.to_str().unwrap();
        let live_dry = DryRun::new(false);
        let testing = Testing::new(false);
        let unlimited = Config {
            report_only: false,
            ..Config::default()
        };
        assert!(unlimited.observer.token_cap.is_none());
        assert!(unlimited.observer.money_cap_micros.is_none());
        let observer = Observer::initialize(&unlimited.observer, queue_path, &live_dry).unwrap();
        let killed = Config {
            kill_switch: true,
            ..unlimited.clone()
        };
        assert!(
            daemon_startup_budget_check(&killed, &live_dry, &testing, &observer).is_ok(),
            "kill switch exempt"
        );
        // Report-only and dry-run are exempt at the same
        // startup boundary, with the same unlimited budget.
        let reported = Config {
            report_only: true,
            ..unlimited.clone()
        };
        assert!(
            daemon_startup_budget_check(&reported, &live_dry, &testing, &observer).is_ok(),
            "report-only exempt"
        );
        assert!(
            daemon_startup_budget_check(&unlimited, &DryRun::new(true), &testing, &observer)
                .is_ok(),
            "dry-run exempt"
        );
        let err =
            daemon_startup_budget_check(&unlimited, &live_dry, &testing, &observer).unwrap_err();
        assert!(err.to_string().contains("unlimited"), "{err}");
        // Testing is a live run for the budget: it refuses
        // the same unlimited budget at startup.
        let err =
            daemon_startup_budget_check(&unlimited, &live_dry, &Testing::new(true), &observer)
                .unwrap_err();
        assert!(err.to_string().contains("unlimited"), "{err}");
    }

    #[test]
    fn daemon_startup_podman_check_refuses_only_live_container_backends() {
        let live_dry = DryRun::new(false);
        let testing = Testing::new(false);
        let agent_config = |backend: &str, fallback: bool| {
            let fallback_fields = if fallback {
                "  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
            } else {
                ""
            };
            load_config_text(&format!(
                "report_only: false\nobserver:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: {backend}\n{fallback_fields}"
            ))
            .unwrap()
        };
        // Live opencode without podman refuses, naming it.
        let opencode = agent_config("opencode", true);
        let err = daemon_startup_podman_check(&opencode, &live_dry, &testing, false).unwrap_err();
        assert!(err.contains("no podman binary"), "{err}");
        assert!(err.contains("quadlet"), "{err}");
        // Podman present, dry-run, and report-only all pass.
        assert!(daemon_startup_podman_check(&opencode, &live_dry, &testing, true).is_ok());
        assert!(
            daemon_startup_podman_check(&opencode, &DryRun::new(true), &testing, false).is_ok()
        );
        let reported = Config {
            report_only: true,
            ..opencode.clone()
        };
        assert!(daemon_startup_podman_check(&reported, &live_dry, &testing, false).is_ok());
        // Testing spawns: live for this check.
        assert!(
            daemon_startup_podman_check(&opencode, &live_dry, &Testing::new(true), false).is_err()
        );
        // A handover-only section never spawns; the same
        // backend with the opencode fallback configured can.
        let handover = agent_config("muse", false);
        assert!(daemon_startup_podman_check(&handover, &live_dry, &testing, false).is_ok());
        let fallback = agent_config("muse", true);
        assert!(daemon_startup_podman_check(&fallback, &live_dry, &testing, false).is_err());
        // No agent section: live mode already refuses dispatch.
        let none = Config {
            report_only: false,
            ..Config::default()
        };
        assert!(daemon_startup_podman_check(&none, &live_dry, &testing, false).is_ok());
    }

    #[test]
    fn budget_headroom_proceeds_and_releases() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut observer = observer_in(dir.path(), 1_000_000, 1_000_000_000);
        let decision = budget_headroom(&mut observer).unwrap();
        assert!(matches!(decision, BudgetDecision::Proceed(_)));
        // The probe holds nothing after it returns.
        assert_eq!(observer.reserved(), (0, 0));
    }

    #[test]
    fn budget_headroom_exhausted_when_month_spent() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut observer = observer_in(dir.path(), 100, 1_000_000_000);
        spend(&mut observer, 200);
        let decision = budget_headroom(&mut observer).unwrap();
        assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
    }

    #[test]
    fn budget_headroom_throttled_when_day_allowance_spent() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut observer = observer_in(dir.path(), 3000, 1_000_000_000);
        // 2000 tokens today: over the daily share of a 3000-token
        // month, under the month cap — throttled, not exhausted.
        spend(&mut observer, 2000);
        let decision = budget_headroom(&mut observer).unwrap();
        assert!(matches!(decision, BudgetDecision::Throttled { .. }));
    }

    #[test]
    fn first_live_cycle_discards_simulated_spend_before_budget_gate() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let store = dir.path().join("queue.json");
        let path = store.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let mut config = load_config_text("report_only: false\ndry_run: false\n").unwrap();
        config.observer = settings(3000, 1_000_000_000);
        let preview = DryRun::new(true);
        let mut observer = Observer::initialize(&config.observer, path, &preview).unwrap();
        let BudgetDecision::Proceed(hold) = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap()
        else {
            panic!("no budget")
        };
        observer
            .commit(
                hold.id,
                TokenUsage {
                    input: 3001,
                    output: 0,
                },
                &preview,
            )
            .unwrap();
        assert!(matches!(
            budget_headroom(&mut observer).unwrap(),
            BudgetDecision::BudgetExhausted { .. }
        ));
        assert!(observer.path().exists(), "shadow ledger persisted");
        assert!(
            !dir.path().join("budget.json").exists(),
            "live ledger untouched"
        );
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let http = crate::http::UreqClient::new();
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry = live();
        let watcher = Watcher::new(&fake, factory, None, &dry);
        let mut breaker = AuthBreaker::default();
        breaker.trip(now_unix(), FP, "obs rejected".into());
        let (outcome, _, _, _, _) = cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            path,
            "review-ruleset.json",
            &dry,
            &Testing::new(false),
            true,
            &Metrics::new(),
            &mut breaker,
            FP,
            false,
            true,
        );
        assert!(
            matches!(outcome, CycleOutcome::Continue | CycleOutcome::Paused),
            "{outcome:?}"
        );
        assert_eq!(
            Observer::load(&config.observer, path, &dry)
                .unwrap()
                .spent_in_current_month(),
            (0, 0)
        );
        assert!(fake.gets().is_empty());
    }

    #[test]
    fn cycle_with_tripped_auth_breaker_skips_forge_work() {
        // A tripped breaker blocks the whole cycle: no poll, no
        // pipeline, no cleanup — the cycle continues (daemon
        // stays up, dashboard serves) and reports no poll.
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue_path = queue_path.to_str().unwrap();
        let mut queue = Queue::open(queue_path).unwrap();
        let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
        let config = load_config_text("report_only: true\n").unwrap();
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let http = crate::http::UreqClient::new();
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry_run = DryRun::new(true);
        let watcher = Watcher::new(&fake, factory, None, &dry_run);
        let testing = Testing::new(false);
        let mut breaker = AuthBreaker::default();
        breaker.trip(now_unix(), FP, "obs rejected".to_string());
        let (outcome, clean, poll, _, _) = cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            queue_path,
            "review-ruleset.json",
            &dry_run,
            &testing,
            true,
            &Metrics::new(),
            &mut breaker,
            FP,
            false,
            true,
        );
        assert!(matches!(outcome, CycleOutcome::Continue), "{outcome:?}");
        assert!(clean);
        assert!(matches!(
            poll,
            Some(PollAttempt::Skipped {
                reason: "auth circuit breaker open",
                ..
            })
        ));
        assert!(breaker.is_tripped());
    }

    #[test]
    fn breaker_cycle_stage_publishes_skipped_poll() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue_path = queue_path.to_str().unwrap();
        let mut queue = Queue::open(queue_path).unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_hook = std::sync::Arc::clone(&seen);
        queue.on_progress = Some(Box::new(move |_queue, progress| {
            seen_hook.lock().unwrap().push(progress.clone());
        }));
        let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
        let config = load_config_text("report_only: true\n").unwrap();
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let http = crate::http::UreqClient::new();
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry_run = DryRun::new(true);
        let watcher = Watcher::new(&fake, factory, None, &dry_run);
        let testing = Testing::new(false);
        let mut breaker = AuthBreaker::default();
        breaker.trip(now_unix(), FP, "obs rejected".to_string());
        let (outcome, _clean, _poll, _coverage, _classification) = cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            queue_path,
            "review-ruleset.json",
            &dry_run,
            &testing,
            true,
            &Metrics::new(),
            &mut breaker,
            FP,
            false,
            true,
        );
        assert!(matches!(outcome, CycleOutcome::Continue), "{outcome:?}");
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter().any(|progress| matches!(
                &progress.poll,
                Some(PollAttemptRecord::Skipped {
                    reason: "auth circuit breaker open",
                    ..
                })
            )),
            "skipped poll stage-published: {seen:?}"
        );
    }

    #[test]
    fn cycle_drain_save_failure_stays_dirty_through_breaker_early_return() {
        // The opening drain mutates the queue; when its save
        // fails, the kill branch's second drain sees zero changes
        // and the breaker return must still report dirty, or the
        // next reload discards the unsaved hold. Same for the
        // report-only breaker return.
        for (kill, report) in [(true, false), (false, true)] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let queue_path = dir.path().join("queue.json");
            let queue_path_str = queue_path.to_str().unwrap().to_string();
            let mut queue = Queue::open(&queue_path_str).unwrap();
            let mut entry = QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            );
            entry.spawn_record = Some(crate::queue::SpawnRecord::new(
                "run-1",
                "c1",
                "c1",
                "/tmp/run-1",
            ));
            queue
                .add(entry, DedupChecks::none(), &live())
                .expect("queue add");
            queue.save(&live()).unwrap();
            let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
            // Break the store: every save from here fails.
            std::fs::remove_file(&queue_path).unwrap();
            std::fs::create_dir(&queue_path).unwrap();
            let mut config = load_config_text("report_only: false\n").unwrap();
            config.kill_switch = kill;
            config.report_only = report;
            config.observer = settings(300_000, 3_000_000_000);
            let geectl_http =
                geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
            let http = crate::http::UreqClient::new();
            let fake = FakeHttpClient::new();
            let obs = obs_with_creds(&fake);
            let factory = FactoryClient::new(&obs);
            let dry_run = live();
            let watcher = Watcher::new(&fake, factory, None, &dry_run);
            let mut breaker = AuthBreaker::default();
            breaker.trip(now_unix(), FP, "obs rejected".to_string());
            let (outcome, clean, _poll, _coverage, _) = cycle(
                &geectl_http,
                &http,
                &obs,
                &factory,
                &watcher,
                &config,
                &mut queue,
                &mut observer,
                &queue_path_str,
                "review-ruleset.json",
                &dry_run,
                &Testing::new(false),
                true,
                &Metrics::new(),
                &mut breaker,
                FP,
                false,
                true,
            );
            assert!(
                matches!(outcome, CycleOutcome::Continue | CycleOutcome::Paused),
                "kill={kill} report={report}: {outcome:?}"
            );
            assert!(
                queue.find("foo").unwrap().testing,
                "kill={kill} report={report}: the drain held the spawn in memory"
            );
            assert!(
                !clean,
                "kill={kill} report={report}: a failed drain save stays dirty"
            );
            assert!(
                !maybe_reload_queue(&mut queue, clean, &live()),
                "kill={kill} report={report}: reload must not discard the unsaved hold"
            );
            assert!(queue.find("foo").unwrap().testing);
        }
    }

    #[test]
    fn update_check_rejection_trips_breaker_and_leaves_probe_for_poll() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let instance = "obs/https/api.opensuse.org";
        queue.check_instance = Some(instance.into());
        for package in ["foo", "bar"] {
            queue
                .request_check(instance, package.into(), 1, &DryRun::new(false))
                .unwrap();
        }
        let mut observer = observer_in(dir.path(), 1_000_000, 1_000_000_000);
        let config = Config {
            watch_all_packages: true,
            report_only: false,
            dry_run: false,
            observer: settings(1_000_000, 1_000_000_000),
            ..Config::default()
        };
        let listing = "https://api.opensuse.org/source/openSUSE:Factory";
        let fake = FakeHttpClient::new().with_status(listing, 401, "rejected");
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry = live();
        let watcher = Watcher::new(&fake, factory, None, &dry);
        let mut breaker = AuthBreaker::default();
        for attempt in 0..3 {
            if attempt == 2 {
                breaker.trip(
                    now_unix() - AUTH_BREAKER_PROBE_SECONDS,
                    FP,
                    "expired".into(),
                );
            }
            let (outcome, _, poll, _, _) = cycle(
                &UreqClient::new(geectl::http::Timeout::default()).unwrap(),
                &crate::http::UreqClient::new(),
                &obs,
                &factory,
                &watcher,
                &config,
                &mut queue,
                &mut observer,
                path,
                "",
                &dry,
                &Testing::new(false),
                true,
                &Metrics::new(),
                &mut breaker,
                FP,
                true,
                true,
            );
            assert!(matches!(outcome, CycleOutcome::Continue) && poll.is_none());
            assert!(breaker.is_tripped());
            assert_eq!(fake.authed_gets(), [listing]);
            assert_eq!(
                queue.update_checks[1].outcome,
                crate::queue::checks::Outcome::Pending
            );
        }
    }

    #[test]
    fn update_check_wake_preserves_scheduled_cycle_metrics() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let instance = "obs/https/api.opensuse.org";
        queue.check_instance = Some(instance.into());
        queue
            .request_check(instance, "foo".into(), 1, &DryRun::new(false))
            .unwrap();
        let mut observer = observer_in(dir.path(), 1_000_000, 1_000_000_000);
        let config = Config {
            packages: vec!["bar".into()],
            report_only: false,
            dry_run: false,
            observer: settings(1_000_000, 1_000_000_000),
            ..Config::default()
        };
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry = live();
        let watcher = Watcher::new(&fake, factory, None, &dry);
        let metrics = Metrics::new();
        metrics.begin_cycle();
        let now = now_unix();
        metrics.record_observation(STAGE_SAVE, 75, now);
        metrics.record_observation(STAGE_SAVE, 20, now);
        metrics.record_observation(STAGE_CYCLE, 110, now);
        let before = metrics.snapshot();
        let summary = metrics.cycle_summary().unwrap();
        let (outcome, clean, poll, _, _) = cycle(
            &UreqClient::new(geectl::http::Timeout::default()).unwrap(),
            &crate::http::UreqClient::new(),
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            path,
            "",
            &dry,
            &Testing::new(false),
            true,
            &metrics,
            &mut AuthBreaker::default(),
            FP,
            true,
            true,
        );
        assert!(matches!(outcome, CycleOutcome::Continue) && clean && poll.is_none());
        assert_eq!(
            queue.update_checks[0].outcome,
            crate::queue::checks::Outcome::OutsideScope
        );
        let after = metrics.snapshot();
        assert_eq!(after.cycle, before.cycle);
        assert_eq!(after.cycle_started_unix, before.cycle_started_unix);
        assert_eq!(after.stages, before.stages);
        assert_eq!(metrics.cycle_summary(), Some(summary));
        assert_eq!(metrics.begin_cycle(), 2);
        metrics.record_observation(STAGE_SAVE, 10, now);
        metrics.record_observation(STAGE_CYCLE, 15, now);
        assert_eq!(metrics.cycle_summary(), Some((15, STAGE_SAVE.into(), 10)));
    }

    #[test]
    fn update_check_respects_pause_and_exhausted_budget_before_discovery() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        queue.check_instance = Some("obs/https/api.opensuse.org".into());
        queue
            .request_check(
                "obs/https/api.opensuse.org",
                "foo".into(),
                1,
                &DryRun::new(false),
            )
            .unwrap();
        let mut observer = observer_in(dir.path(), 100, 1_000_000_000);
        spend(&mut observer, 200);
        let geectl_http = UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let http = crate::http::UreqClient::new();
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry = live();
        let watcher = Watcher::new(&fake, factory, None, &dry);
        for paused in [true, false] {
            let config = Config {
                kill_switch: paused,
                report_only: false,
                dry_run: false,
                observer: settings(100, 1_000_000_000),
                ..Config::default()
            };
            let (outcome, _, _, _, _) = cycle(
                &geectl_http,
                &http,
                &obs,
                &factory,
                &watcher,
                &config,
                &mut queue,
                &mut observer,
                path,
                "",
                &dry,
                &Testing::new(false),
                true,
                &Metrics::new(),
                &mut AuthBreaker::default(),
                FP,
                true,
                true,
            );
            assert!(matches!(
                (paused, outcome),
                (true, CycleOutcome::Paused) | (false, CycleOutcome::Stop(_))
            ));
            assert_eq!(
                queue.update_checks[0].outcome,
                crate::queue::checks::Outcome::Pending
            );
            assert!(
                fake.gets().is_empty() && fake.authed_gets().is_empty() && fake.posted().is_empty()
            );
        }
    }

    #[test]
    fn throttled_cycle_reconciles_only_live_cancellations() {
        blocked_cancellation(true, false);
        blocked_cancellation(true, true);
    }

    #[test]
    fn open_auth_breaker_reconciles_only_live_cancellations() {
        blocked_cancellation(false, true);
    }

    fn blocked_cancellation(throttle: bool, tripped: bool) {
        use crate::queue::{CancelPhase, RunAction, SpawnRecord};
        let dir = crate::test_support::test_tempdir().unwrap();
        let (workdir, mut queue) = crate::pipeline::tests::completed_cancel_fixture();
        let store = queue.path().to_owned();
        let path = store.as_str();
        let completed = queue.find("foo").unwrap().clone();
        let live = live();
        for package in ["cancelled", "other"] {
            queue
                .add(
                    QueueEntry::new(
                        package,
                        "1",
                        "2",
                        "repology",
                        &Target::Factory,
                        UpdateKind::Routine,
                    ),
                    DedupChecks::none(),
                    &live,
                )
                .unwrap();
        }
        queue
            .transition_to_working_for("cancelled", "", "worker", None, now_unix(), &live)
            .unwrap();
        queue
            .record_spawn_for(
                "cancelled",
                "",
                SpawnRecord::new("run", "id", "name", "."),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        let request = queue
            .find("cancelled")
            .unwrap()
            .run_request(RunAction::Cancel)
            .unwrap();
        assert!(
            queue
                .request_run_action(RunAction::Cancel, &request, &live)
                .unwrap()
        );
        let entry = queue.find("cancelled").unwrap().clone();
        queue
            .reconcile_cancel(&entry, CancelPhase::Escalated, now_unix(), &live)
            .unwrap();
        queue.pending_marks.push(crate::queue::PendingMark {
            path: dir.path().join("gone.json").to_string_lossy().into_owned(),
            run_id: "gone".into(),
        });
        queue.save(&live).unwrap();
        let mut observer = observer_in(dir.path(), 3000, 1_000_000_000);
        if throttle {
            spend(&mut observer, 2000);
        }
        let mut breaker = AuthBreaker::default();
        if tripped {
            breaker.trip(now_unix(), FP, "obs rejected".into());
        }
        let mut config = load_config_text("report_only: false\n").unwrap();
        config.observer = settings(3000, 1_000_000_000);
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let http = crate::http::UreqClient::new();
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let instance = "obs/https/api.opensuse.org";
        queue.check_instance = Some(instance.into());
        queue
            .request_check(instance, "other".into(), 1, &DryRun::new(false))
            .unwrap();
        let mut graduation_revoked = false;
        for (dry, report, kill, requested) in [
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
            (false, false, false, false),
        ] {
            let dry_run = DryRun::new(dry);
            config.report_only = report;
            config.kill_switch = kill;
            let watcher = Watcher::new(&fake, factory, None, &dry_run);
            let metrics = Metrics::new();
            let (outcome, clean, poll, _, _) = cycle(
                &geectl_http,
                &http,
                &obs,
                &factory,
                &watcher,
                &config,
                &mut queue,
                &mut observer,
                path,
                "review-ruleset.json",
                &dry_run,
                &Testing::new(false),
                true,
                &metrics,
                &mut breaker,
                FP,
                requested,
                true,
            );
            assert_eq!(breaker.is_tripped(), tripped);
            assert!(
                matches!(outcome, CycleOutcome::Continue | CycleOutcome::Paused),
                "{outcome:?}"
            );
            assert!(clean && metrics.stage(STAGE_PIPELINE).is_none());
            // A scheduled cycle blocked before polling records
            // the skipped attempt; a requested wake records none.
            if requested {
                assert!(poll.is_none(), "{poll:?}");
            } else {
                let reason = if kill {
                    "kill switch on"
                } else if throttle {
                    "budget throttled"
                } else {
                    "auth circuit breaker open"
                };
                assert!(
                    matches!(poll, Some(PollAttempt::Skipped { reason: r, .. }) if r == reason),
                    "{poll:?}"
                );
            }
            let disk = Queue::open_read(path).unwrap();
            assert_eq!(
                disk.update_checks[0].outcome,
                crate::queue::checks::Outcome::Pending
            );
            assert_eq!(
                disk.pending_marks.is_empty(),
                !(dry || report || kill || requested)
            );
            let entry = disk.find("cancelled").unwrap();
            assert_eq!(
                entry.spawn_record.is_some(),
                dry || report || kill || requested
            );
            assert_eq!(disk.find("other").unwrap().status, "pending");
            // Drain modes mark the in-flight entry testing-held
            // and revoke its graduation; nothing else about it
            // moves. The revocation stands for later iterations.
            let mut expected = completed.clone();
            if (kill || report) && !dry {
                assert!(disk.find("foo").unwrap().testing);
                graduation_revoked = true;
            }
            expected.testing = disk.find("foo").unwrap().testing;
            expected.testing_graduated = completed.testing_graduated && !graduation_revoked;
            expected.updated_at = disk.find("foo").unwrap().updated_at.clone();
            assert_eq!(disk.find("foo").unwrap(), &expected);
            assert!(fake.gets().is_empty());
        }
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        crate::pipeline::tests::muse_collect(&mut queue, &live, &mut Some(&mut observer));
        if throttle {
            // The throttled budget denies the fresh grader even
            // at a zero estimate: the leg stays NOT-PROVEN and
            // no filing records until the budget recovers.
            let foo = queue.find("foo").unwrap();
            assert!(
                foo.pending_filing.is_none(),
                "throttled collect filed: {foo:?}"
            );
            assert_eq!(foo.status, "escalated");
        } else {
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
        }
        let _ = std::fs::remove_dir_all(workdir);
    }

    #[test]
    fn cycle_pauses_live_stages_when_the_config_reload_failed() {
        // A broken config edit must not keep acting live on the
        // last good config: the edit may have been the kill
        // switch or dry-run. The live cycle pauses like the kill
        // switch — nothing polled or filed — while a dry-run
        // cycle, which mutates nothing live, proceeds.
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue_path = queue_path.to_str().unwrap();
        let mut queue = Queue::open(queue_path).unwrap();
        let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
        let mut config = load_config_text("report_only: false\n").unwrap();
        config.observer = settings(300_000, 3_000_000_000);
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let http = crate::http::UreqClient::new();
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry = live();
        let watcher = Watcher::new(&fake, factory, None, &dry);
        let (outcome, clean, poll, _, _) = cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            queue_path,
            "review-ruleset.json",
            &dry,
            &Testing::new(false),
            true,
            &Metrics::new(),
            &mut AuthBreaker::default(),
            FP,
            false,
            false,
        );
        assert!(matches!(outcome, CycleOutcome::Paused), "{outcome:?}");
        assert!(clean);
        assert!(
            matches!(
                poll,
                Some(PollAttempt::Skipped {
                    reason: "config reload failed",
                    ..
                })
            ),
            "{poll:?}"
        );
        assert!(
            fake.gets().is_empty() && fake.authed_gets().is_empty() && fake.posted().is_empty()
        );
        // The same broken reload under dry-run proceeds: the
        // cycle is not paused (the poll fails on the empty fake,
        // which is the cycle continuing, not pausing).
        let preview = DryRun::new(true);
        let watcher = Watcher::new(&fake, factory, None, &preview);
        let (outcome, _, poll, _, _) = cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            queue_path,
            "review-ruleset.json",
            &preview,
            &Testing::new(false),
            true,
            &Metrics::new(),
            &mut AuthBreaker::default(),
            FP,
            false,
            false,
        );
        assert!(
            !matches!(outcome, CycleOutcome::Paused),
            "dry-run must not pause on a broken reload: {outcome:?}"
        );
        assert!(
            !matches!(
                poll,
                Some(PollAttempt::Skipped {
                    reason: "config reload failed",
                    ..
                })
            ),
            "{poll:?}"
        );
    }

    #[test]
    fn cycle_stops_when_the_budget_gate_cannot_be_trusted() {
        // A live cycle with an unlimited budget: the gate cannot
        // be trusted, so the cycle stops the daemon instead of
        // skipping forever — a degraded observer would otherwise
        // spin skipped cycles with one log line each and no exit.
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue_path = queue_path.to_str().unwrap();
        let mut queue = Queue::open(queue_path).unwrap();
        let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
        let config = load_config_text("report_only: false\n").unwrap();
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let http = crate::http::UreqClient::new();
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry_run = live();
        let watcher = Watcher::new(&fake, factory, None, &dry_run);
        let testing = Testing::new(false);
        // Precedence: while the config reload is failing, the
        // reload pause defers this gate failure — the cycle
        // pauses instead of stopping the daemon, because
        // nothing acts live and the broken edit may be the
        // operator fixing the budget. The gate is deferred,
        // not waived: the next live cycle, once the config
        // loads again, stops on it below before acting.
        let (outcome, clean, poll, _, _) = cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            queue_path,
            "review-ruleset.json",
            &dry_run,
            &testing,
            true,
            &Metrics::new(),
            &mut AuthBreaker::default(),
            FP,
            false,
            false,
        );
        assert!(
            matches!(outcome, CycleOutcome::Paused),
            "failed reload must defer the budget-gate failure: {outcome:?}"
        );
        assert!(clean);
        assert!(
            matches!(
                poll,
                Some(PollAttempt::Skipped {
                    reason: "config reload failed",
                    ..
                })
            ),
            "{poll:?}"
        );
        let (outcome, clean, _, _, _) = cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            queue_path,
            "review-ruleset.json",
            &dry_run,
            &testing,
            true,
            &Metrics::new(),
            &mut AuthBreaker::default(),
            FP,
            false,
            true,
        );
        assert!(
            matches!(outcome, CycleOutcome::StopFailed(ref reason) if reason.contains("budget gate failed")),
            "unexpected outcome: {outcome:?}"
        );
        assert!(clean);
    }

    #[test]
    fn cycle_stops_when_the_budget_check_fails() {
        // A degraded observer — its ledger save failed, so no
        // check can be trusted — stops the daemon at the probe,
        // like exhaustion, instead of skipping the cycle forever.
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue_path = queue_path.to_str().unwrap();
        let mut queue = Queue::open(queue_path).unwrap();
        let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
        let ledger = dir.path().join("budget.json");
        std::fs::remove_file(&ledger).unwrap();
        std::fs::create_dir(&ledger).unwrap();
        assert!(observer.save(&live()).is_err());
        let mut config = load_config_text("report_only: false\n").unwrap();
        config.observer = settings(300_000, 3_000_000_000);
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let http = crate::http::UreqClient::new();
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry_run = live();
        let watcher = Watcher::new(&fake, factory, None, &dry_run);
        let testing = Testing::new(false);
        let (outcome, clean, _, _, _) = cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            queue_path,
            "review-ruleset.json",
            &dry_run,
            &testing,
            true,
            &Metrics::new(),
            &mut AuthBreaker::default(),
            FP,
            false,
            true,
        );
        assert!(
            matches!(outcome, CycleOutcome::StopFailed(ref reason) if reason.contains("budget check failed")),
            "unexpected outcome: {outcome:?}"
        );
        assert!(clean);
    }

    #[test]
    fn ingest_upserts_submissions_and_bugs() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut items = vec![
            submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs),
            submission(
                gitea_handle("src.opensuse.org", "openSUSE", "foo", 7),
                ForgeKind::Gitea,
            ),
            bug(bugzilla_handle("bugzilla.opensuse.org", 1234567)),
            submission(obs_handle("unknown.example", 999), ForgeKind::Obs),
        ];
        let report = ingest_poll_items(
            &mut review,
            &items,
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 3);
        assert_eq!(report.updated, 0);
        assert_eq!(report.skipped_unknown, 1);
        assert_eq!(report.skipped_out_of_scope, 0);
        let stored = review.record("default", "obs:1400001").unwrap();
        assert_eq!(stored.backend, "obs");
        assert!(stored.binding.is_none());
        let stored = review.record("default", "gitea:openSUSE/foo#7").unwrap();
        assert_eq!(stored.backend, "gitea");
        // The bug is a review record too: backend `bugwarden`,
        // reference `bugzilla:<id>`, title the summary, author
        // the reporter, binding-less and open.
        let stored = review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap();
        assert_eq!(stored.backend, "bugwarden");
        assert_eq!(stored.title, "a bug");
        assert_eq!(stored.author, "reporter");
        assert_eq!(stored.status, "open");
        assert_eq!(stored.bugzilla_status, "CONFIRMED");
        assert!(stored.binding.is_none());
        // A second ingest of the same items refreshes, never dupes;
        // a changed title updates the record in place.
        items[2].title = "a bug, updated".to_string();
        let report = ingest_poll_items(
            &mut review,
            &items,
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 0);
        assert_eq!(report.updated, 3);
        assert_eq!(report.skipped_unknown, 1);
        assert_eq!(report.skipped_out_of_scope, 0);
        let stored = review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap();
        assert_eq!(stored.title, "a bug, updated");
    }

    #[test]
    fn ingest_marks_bug_with_non_open_status_terminal() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
        item.status = "RESOLVED".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[item],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let stored = review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap();
        assert_eq!(stored.status, "terminal");
        assert_eq!(stored.bugzilla_status, "RESOLVED");
    }

    #[test]
    fn ingest_refreshes_bugzilla_status_without_resetting_classification() {
        // A status change on re-poll updates the record's Bugzilla
        // status in place; the classification the record already
        // carries (tier, action, rule) survives the refresh.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
        ingest_poll_items(
            &mut review,
            &[item],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(review.set_classification(
            "bugzilla.opensuse.org",
            "bugzilla:1234567",
            "human",
            "escalate-human",
            Some("bug-needs-human"),
            "1",
        ));
        let stored = review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap();
        assert_eq!(stored.bugzilla_status, "CONFIRMED");
        assert_eq!(stored.status, "triaged");
        let mut item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
        item.status = "IN_PROGRESS".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[item],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap();
        assert_eq!(stored.bugzilla_status, "IN_PROGRESS");
        assert_eq!(stored.tier, "human");
        assert_eq!(stored.action.as_deref(), Some("escalate-human"));
        assert_eq!(stored.matched_rule.as_deref(), Some("bug-needs-human"));
        assert_eq!(stored.ruleset_version.as_deref(), Some("1"));
        assert_eq!(stored.status, "triaged");
    }

    #[test]
    fn ingest_refreshes_bugzilla_status_for_human_decided_record() {
        // A human decision freezes the triage state, never the
        // server-derived Bugzilla status: a bug decided while
        // CONFIRMED still carries its current status when a
        // re-poll finds it IN_PROGRESS. The decision, the
        // classification, and the terminal queue status never
        // move; only the Bugzilla status refreshes.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
        ingest_poll_items(
            &mut review,
            &[item],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            review
                .record_human_decision("bugzilla.opensuse.org", "bugzilla:1234567", "dismissed",)
                .unwrap()
        );
        let stored = review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap();
        assert_eq!(stored.bugzilla_status, "CONFIRMED");
        assert_eq!(stored.status, "terminal");
        let mut item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
        item.status = "IN_PROGRESS".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[item],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap();
        assert_eq!(stored.bugzilla_status, "IN_PROGRESS");
        assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
        assert_eq!(stored.status, "terminal");
    }

    #[test]
    fn ingest_carries_github_head_and_review_state() {
        // A GitHub item carrying a head SHA and a collapsed
        // review state lands both on the record at ingest; the
        // per-reviewer entries ride with the state.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "abc1234".to_string();
        github.review_state = "changes_requested".to_string();
        github.review_sha = "abc1234".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "changes_requested".to_string(),
            when: Some("2026-12-16T10:46:08Z".to_string()),
            event_id: Some(99),
            commit_id: Some("abc1234".to_string()),
        }];
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "abc1234");
        assert_eq!(stored.review_state, "changes_requested");
        assert_eq!(stored.review_sha, "abc1234");
        assert_eq!(stored.reviews.len(), 1);
        assert_eq!(stored.reviews[0].reviewer, "plusky");
        assert_eq!(stored.reviews[0].state, "changes_requested");
        assert_eq!(stored.reviews[0].event_id, Some(99));
        assert_eq!(stored.reviews[0].commit_id.as_deref(), Some("abc1234"));
    }

    #[test]
    fn ingest_applies_listing_asks_on_first_ingest_when_read_missing() {
        // A first ingest whose review read did not happen carries
        // the listing's asks: the record reads `asked_pending`,
        // not an empty state — a review was asked for and nobody
        // has read whether it arrived.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "abc1234".to_string();
        github.asked_reviewers = vec!["carol".to_string()];
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.review_state, "asked_pending");
        assert_eq!(stored.asked_reviewers, vec!["carol".to_string()]);
        assert!(stored.review_sha.is_empty());
    }

    #[test]
    fn ingest_applies_listing_team_asks_on_first_ingest_when_read_missing() {
        // A team ask counts the same as a reviewer ask.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "abc1234".to_string();
        github.asked_teams = vec!["reviewers".to_string()];
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.review_state, "asked_pending");
        assert_eq!(stored.asked_teams, vec!["reviewers".to_string()]);
    }

    #[test]
    fn ingest_keeps_missing_review_state_empty_on_first_ingest_without_asks() {
        // No asks and no read: the state stays missing — it is
        // incomplete evidence, never defaulted to `none`.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "abc1234".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert!(stored.review_state.is_empty());
        assert!(stored.review_sha.is_empty());
    }

    #[test]
    fn ingest_refreshes_github_head_and_review_state_without_resetting_classification() {
        // A head move and a review-state change on re-poll update
        // the record in place; the classification the record
        // already carries (tier, action, rule) survives the
        // refresh, like the Bugzilla status refresh.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "asked_pending".to_string();
        github.review_sha = "aaa1111".to_string();
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(review.set_classification(
            "default",
            "github:geckonia/freshcrab#12",
            "human",
            "escalate-human",
            Some("needs-human"),
            "1",
        ));
        github.head = "bbb2222".to_string();
        github.review_state = "approved".to_string();
        github.review_sha = "bbb2222".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "approved".to_string(),
            when: Some("2026-12-16T11:00:00Z".to_string()),
            event_id: Some(100),
            commit_id: Some("bbb2222".to_string()),
        }];
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "bbb2222");
        assert_eq!(stored.review_state, "approved");
        assert_eq!(stored.review_sha, "bbb2222");
        assert_eq!(stored.reviews.len(), 1);
        assert_eq!(stored.reviews[0].reviewer, "plusky");
        assert_eq!(stored.reviews[0].commit_id.as_deref(), Some("bbb2222"));
        assert_eq!(stored.tier, "human");
        assert_eq!(stored.action.as_deref(), Some("escalate-human"));
        assert_eq!(stored.matched_rule.as_deref(), Some("needs-human"));
        assert_eq!(stored.ruleset_version.as_deref(), Some("1"));
    }

    #[test]
    fn ingest_keeps_known_github_review_state_when_read_failed() {
        // A re-poll whose reviews read failed carries an empty
        // review state: the record keeps its known head and
        // reviews instead of clearing them on a read gap.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "approved".to_string();
        github.review_sha = "aaa1111".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "approved".to_string(),
            when: None,
            event_id: None,
            commit_id: Some("aaa1111".to_string()),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        github.head = String::new();
        github.review_state = String::new();
        github.reviews = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "aaa1111");
        assert_eq!(stored.review_state, "approved");
        assert_eq!(stored.review_sha, "aaa1111");
        assert_eq!(stored.reviews.len(), 1);
    }

    #[test]
    fn ingest_keeps_known_github_review_state_for_human_decided_record_when_read_failed() {
        // The human-decided branch refreshes the head and review
        // state the same way as the normal branch: a re-poll whose
        // reviews read failed carries an empty review state, and
        // the decided record keeps its known head and reviews
        // instead of clearing them on a read gap.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "approved".to_string();
        github.review_sha = "aaa1111".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "approved".to_string(),
            when: None,
            event_id: None,
            commit_id: Some("aaa1111".to_string()),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            review
                .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
                .unwrap()
        );
        github.head = String::new();
        github.review_state = String::new();
        github.reviews = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "aaa1111");
        assert_eq!(stored.review_state, "approved");
        assert_eq!(stored.review_sha, "aaa1111");
        assert_eq!(stored.reviews.len(), 1);
        assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
        assert_eq!(stored.status, "terminal");
    }

    #[test]
    fn ingest_demotes_approved_to_asked_pending_when_repolled_with_fresh_ask_and_read_failed() {
        // A re-poll whose reviews read failed but whose listing
        // re-asks the approver carries the ask on the item: the
        // record demotes from `approved` to `asked_pending`
        // instead of keeping the approval as current.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "approved".to_string();
        github.review_sha = "aaa1111".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "approved".to_string(),
            when: None,
            event_id: None,
            commit_id: Some("aaa1111".to_string()),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        github.review_state = String::new();
        github.review_sha = String::new();
        github.reviews = Vec::new();
        github.asked_reviewers = vec!["plusky".to_string()];
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "aaa1111");
        assert_eq!(stored.review_state, "asked_pending");
        assert_eq!(stored.review_sha, "aaa1111");
        assert_eq!(stored.reviews.len(), 1);
        assert_eq!(stored.asked_reviewers, vec!["plusky".to_string()]);
    }

    #[test]
    fn ingest_marks_review_state_stale_when_head_moves_and_read_fails() {
        // A head move past the SHA the stored review state was
        // read at, with the refresh read failed, marks the state
        // `stale`: the approval belongs to the old head, not the
        // current one. The entries stay — they carry the head
        // they were given for — and the next successful read
        // re-determines the state.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "approved".to_string();
        github.review_sha = "aaa1111".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "approved".to_string(),
            when: None,
            event_id: None,
            commit_id: Some("aaa1111".to_string()),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        github.head = "bbb2222".to_string();
        github.review_state = String::new();
        github.review_sha = String::new();
        github.reviews = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "bbb2222");
        assert_eq!(stored.review_state, "stale");
        assert_eq!(stored.review_sha, "aaa1111");
        assert_eq!(stored.reviews.len(), 1);
        assert_eq!(stored.reviews[0].commit_id.as_deref(), Some("aaa1111"));
    }

    #[test]
    fn ingest_marks_review_state_stale_when_head_moves_and_read_fails_for_human_decided_record() {
        // The human-decided branch marks stale the same way as
        // the normal branch: a decided record whose head moved
        // past its approval's head, with the refresh read failed,
        // reads `stale`, not `approved`.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "approved".to_string();
        github.review_sha = "aaa1111".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "approved".to_string(),
            when: None,
            event_id: None,
            commit_id: Some("aaa1111".to_string()),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            review
                .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
                .unwrap()
        );
        github.head = "bbb2222".to_string();
        github.review_state = String::new();
        github.review_sha = String::new();
        github.reviews = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "bbb2222");
        assert_eq!(stored.review_state, "stale");
        assert_eq!(stored.review_sha, "aaa1111");
        assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
    }

    #[test]
    fn ingest_keeps_review_state_when_head_unchanged_and_read_fails() {
        // Staleness is about the head moving, not the read
        // failing: the same head with a failed refresh keeps its
        // known approval.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "approved".to_string();
        github.review_sha = "aaa1111".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "approved".to_string(),
            when: None,
            event_id: None,
            commit_id: Some("aaa1111".to_string()),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        github.head = "aaa1111".to_string();
        github.review_state = String::new();
        github.review_sha = String::new();
        github.reviews = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "aaa1111");
        assert_eq!(stored.review_state, "approved");
        assert_eq!(stored.review_sha, "aaa1111");
        assert_eq!(stored.reviews.len(), 1);
    }

    #[test]
    fn ingest_keeps_review_state_when_head_unchanged_and_read_fails_for_human_decided_record() {
        // Same-head failed refresh on the human-decided branch
        // keeps the known approval, like the normal branch.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "approved".to_string();
        github.review_sha = "aaa1111".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "approved".to_string(),
            when: None,
            event_id: None,
            commit_id: Some("aaa1111".to_string()),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            review
                .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
                .unwrap()
        );
        github.head = "aaa1111".to_string();
        github.review_state = String::new();
        github.review_sha = String::new();
        github.reviews = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "aaa1111");
        assert_eq!(stored.review_state, "approved");
        assert_eq!(stored.review_sha, "aaa1111");
        assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
    }

    #[test]
    fn ingest_clears_github_reviews_when_read_reports_none() {
        // A read that happened and found no standing verdict —
        // state `none`, empty list — clears the stored reviews: a
        // dismissed verdict must not linger past the read that saw
        // it dismissed.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "approved".to_string();
        github.review_sha = "aaa1111".to_string();
        github.reviews = vec![crate::sources::SourceReview {
            reviewer: "plusky".to_string(),
            state: "approved".to_string(),
            when: None,
            event_id: None,
            commit_id: Some("aaa1111".to_string()),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        github.head = "bbb2222".to_string();
        github.review_state = "none".to_string();
        github.review_sha = "bbb2222".to_string();
        github.reviews = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "bbb2222");
        assert_eq!(stored.review_state, "none");
        assert_eq!(stored.review_sha, "bbb2222");
        assert!(stored.reviews.is_empty());
    }

    #[test]
    fn ingest_carries_github_check_state() {
        // A GitHub item carrying a collapsed check state lands it
        // on the record at ingest; the per-check entries ride
        // with the state.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "abc1234".to_string();
        github.check_state = "failed".to_string();
        github.check_sha = "abc1234".to_string();
        github.checks = vec![
            crate::sources::SourceCheck {
                name: "ci".to_string(),
                app: "github-actions".to_string(),
                state: "failure".to_string(),
                when: Some("2026-12-16T09:30:00Z".to_string()),
                event_id: Some(6),
            },
            crate::sources::SourceCheck {
                name: "fmt".to_string(),
                app: "github-actions".to_string(),
                state: "pending".to_string(),
                when: None,
                event_id: Some(7),
            },
        ];
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.check_state, "failed");
        assert_eq!(stored.check_sha, "abc1234");
        assert_eq!(stored.checks.len(), 2);
        assert_eq!(stored.checks[0].name, "ci");
        assert_eq!(stored.checks[0].app, "github-actions");
        assert_eq!(stored.checks[0].state, "failure");
        assert_eq!(stored.checks[0].event_id, Some(6));
        assert_eq!(stored.checks[1].name, "fmt");
        assert_eq!(stored.checks[1].app, "github-actions");
        assert_eq!(stored.checks[1].state, "pending");
    }

    #[test]
    fn ingest_carries_github_check_app_identity() {
        // Same-name checks from two publishers land as two
        // entries with their apps: the newer success from one
        // app never hides the older failure from the other.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "abc1234".to_string();
        github.check_state = "failed".to_string();
        github.check_sha = "abc1234".to_string();
        github.checks = vec![
            crate::sources::SourceCheck {
                name: "ci".to_string(),
                app: "github-actions".to_string(),
                state: "failure".to_string(),
                when: Some("2026-12-16T09:00:00Z".to_string()),
                event_id: Some(1),
            },
            crate::sources::SourceCheck {
                name: "ci".to_string(),
                app: "other-ci".to_string(),
                state: "success".to_string(),
                when: Some("2026-12-16T09:30:00Z".to_string()),
                event_id: Some(6),
            },
        ];
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.check_state, "failed");
        assert_eq!(stored.checks.len(), 2);
        assert_eq!(stored.checks[0].name, "ci");
        assert_eq!(stored.checks[0].app, "github-actions");
        assert_eq!(stored.checks[0].state, "failure");
        assert_eq!(stored.checks[1].name, "ci");
        assert_eq!(stored.checks[1].app, "other-ci");
        assert_eq!(stored.checks[1].state, "success");
    }

    #[test]
    fn ingest_refreshes_github_check_state_without_resetting_classification() {
        // A check-state change on re-poll updates the record in
        // place; the classification the record already carries
        // (tier, action, rule) survives the refresh, like the
        // review-state refresh.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.check_state = "success".to_string();
        github.check_sha = "aaa1111".to_string();
        github.checks = vec![crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: String::new(),
            state: "success".to_string(),
            when: Some("2026-12-16T09:00:00Z".to_string()),
            event_id: Some(1),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(review.set_classification(
            "default",
            "github:geckonia/freshcrab#12",
            "human",
            "escalate-human",
            Some("needs-human"),
            "1",
        ));
        github.head = "bbb2222".to_string();
        github.check_state = "failed".to_string();
        github.check_sha = "bbb2222".to_string();
        github.checks = vec![
            crate::sources::SourceCheck {
                name: "ci".to_string(),
                app: String::new(),
                state: "failure".to_string(),
                when: Some("2026-12-16T10:00:00Z".to_string()),
                event_id: Some(2),
            },
            crate::sources::SourceCheck {
                name: "clippy".to_string(),
                app: String::new(),
                state: "failure".to_string(),
                when: None,
                event_id: Some(3),
            },
        ];
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "bbb2222");
        assert_eq!(stored.check_state, "failed");
        assert_eq!(stored.check_sha, "bbb2222");
        assert_eq!(stored.checks.len(), 2);
        assert_eq!(stored.checks[0].name, "ci");
        assert_eq!(stored.tier, "human");
        assert_eq!(stored.action.as_deref(), Some("escalate-human"));
        assert_eq!(stored.matched_rule.as_deref(), Some("needs-human"));
        assert_eq!(stored.ruleset_version.as_deref(), Some("1"));
    }

    #[test]
    fn ingest_keeps_known_github_check_state_when_read_failed() {
        // A re-poll whose check-runs read failed carries an empty
        // check state: the record keeps its known checks instead
        // of clearing them on a read gap.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.check_state = "failed".to_string();
        github.check_sha = "aaa1111".to_string();
        github.checks = vec![crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: String::new(),
            state: "failure".to_string(),
            when: None,
            event_id: Some(6),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        github.head = String::new();
        github.check_state = String::new();
        github.checks = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "aaa1111");
        assert_eq!(stored.check_state, "failed");
        assert_eq!(stored.check_sha, "aaa1111");
        assert_eq!(stored.checks.len(), 1);
    }

    #[test]
    fn ingest_keeps_known_github_check_state_for_human_decided_record_when_read_failed() {
        // The human-decided branch refreshes the check state the
        // same way as the normal branch: a re-poll whose
        // check-runs read failed carries an empty check state,
        // and the decided record keeps its known checks instead
        // of clearing them on a read gap.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.check_state = "failed".to_string();
        github.check_sha = "aaa1111".to_string();
        github.checks = vec![crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: String::new(),
            state: "failure".to_string(),
            when: None,
            event_id: Some(6),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            review
                .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
                .unwrap()
        );
        github.head = String::new();
        github.check_state = String::new();
        github.checks = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "aaa1111");
        assert_eq!(stored.check_state, "failed");
        assert_eq!(stored.check_sha, "aaa1111");
        assert_eq!(stored.checks.len(), 1);
        assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
        assert_eq!(stored.status, "terminal");
    }

    #[test]
    fn ingest_clears_github_checks_when_read_reports_none() {
        // A read that happened and found no failing, pending, or
        // passing check — state `none`, empty list — clears the
        // stored checks: a cleared check must not linger past the
        // read that saw it cleared.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.check_state = "failed".to_string();
        github.check_sha = "aaa1111".to_string();
        github.checks = vec![crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: String::new(),
            state: "failure".to_string(),
            when: None,
            event_id: Some(6),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        github.head = "bbb2222".to_string();
        github.check_state = "none".to_string();
        github.check_sha = "bbb2222".to_string();
        github.checks = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "bbb2222");
        assert_eq!(stored.check_state, "none");
        assert_eq!(stored.check_sha, "bbb2222");
        assert!(stored.checks.is_empty());
    }

    #[test]
    fn ingest_marks_check_state_stale_when_head_moves_and_read_fails() {
        // The check state follows the same staleness rule as the
        // review state: a head move past the SHA the stored runs
        // were read at, with the refresh read failed, marks the
        // state `stale` — the passing runs belong to the old head,
        // not the current one. The entries stay, and the next
        // successful read re-determines the state.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.check_state = "success".to_string();
        github.check_sha = "aaa1111".to_string();
        github.checks = vec![crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: String::new(),
            state: "success".to_string(),
            when: None,
            event_id: Some(1),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        github.head = "bbb2222".to_string();
        github.check_state = String::new();
        github.check_sha = String::new();
        github.checks = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "bbb2222");
        assert_eq!(stored.check_state, "stale");
        assert_eq!(stored.check_sha, "aaa1111");
        assert_eq!(stored.checks.len(), 1);
        assert_eq!(stored.checks[0].name, "ci");
    }

    #[test]
    fn ingest_marks_check_state_stale_when_head_moves_and_read_fails_for_human_decided_record() {
        // The human-decided branch marks the check state stale
        // the same way as the normal branch.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.check_state = "success".to_string();
        github.check_sha = "aaa1111".to_string();
        github.checks = vec![crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: String::new(),
            state: "success".to_string(),
            when: None,
            event_id: Some(1),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            review
                .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
                .unwrap()
        );
        github.head = "bbb2222".to_string();
        github.check_state = String::new();
        github.check_sha = String::new();
        github.checks = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "bbb2222");
        assert_eq!(stored.check_state, "stale");
        assert_eq!(stored.check_sha, "aaa1111");
        assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
    }

    #[test]
    fn ingest_keeps_check_state_when_head_unchanged_and_read_fails() {
        // Staleness is about the head moving, not the read
        // failing: the same head with a failed refresh keeps its
        // known check state.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.check_state = "success".to_string();
        github.check_sha = "aaa1111".to_string();
        github.checks = vec![crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: String::new(),
            state: "success".to_string(),
            when: None,
            event_id: Some(1),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        github.head = "aaa1111".to_string();
        github.check_state = String::new();
        github.check_sha = String::new();
        github.checks = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "aaa1111");
        assert_eq!(stored.check_state, "success");
        assert_eq!(stored.check_sha, "aaa1111");
        assert_eq!(stored.checks.len(), 1);
    }

    #[test]
    fn ingest_keeps_check_state_when_head_unchanged_and_read_fails_for_human_decided_record() {
        // Same-head failed refresh on the human-decided branch
        // keeps the known check state, like the normal branch.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.check_state = "success".to_string();
        github.check_sha = "aaa1111".to_string();
        github.checks = vec![crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: String::new(),
            state: "success".to_string(),
            when: None,
            event_id: Some(1),
        }];
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            review
                .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
                .unwrap()
        );
        github.head = "aaa1111".to_string();
        github.check_state = String::new();
        github.check_sha = String::new();
        github.checks = Vec::new();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "aaa1111");
        assert_eq!(stored.check_state, "success");
        assert_eq!(stored.check_sha, "aaa1111");
        assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
    }

    #[test]
    fn ingest_refreshes_github_head_for_human_decided_record() {
        // A human decision freezes the triage state, never the
        // server-derived head and review state: a record decided
        // while its head was `aaa1111` still carries its current
        // head when a re-poll finds `bbb2222`.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.head = "aaa1111".to_string();
        github.review_state = "asked_pending".to_string();
        ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert!(
            review
                .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
                .unwrap()
        );
        github.head = "bbb2222".to_string();
        github.review_state = "approved".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.head, "bbb2222");
        assert_eq!(stored.review_state, "approved");
        assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
        assert_eq!(stored.status, "terminal");
    }

    #[test]
    fn ingest_preserves_binding_and_classification() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let binding = ReviewBinding {
            source_repository: "home:foo/foo".to_string(),
            source_commit: Some("abc".to_string()),
            target_repository: "devel:foo/foo".to_string(),
            target_commit: Some("def".to_string()),
        };
        let mut record = ReviewRecord::new(
            "obs:1400001",
            "default",
            "obs",
            "title",
            "author",
            Some(binding.clone()),
        );
        record.tier = "routine".to_string();
        review.upsert(record);
        review.save(&live()).unwrap();
        let items = vec![SourceItem {
            handle: obs_handle("api.opensuse.org", 1400001),
            forge: ForgeKind::Obs,
            instance: "default".to_string(),
            instance_url: String::new(),
            title: "new title".to_string(),
            author: "author".to_string(),
            kind: ItemKind::Submission,
            status: "open".to_string(),
            target: "devel:foo/foo".to_string(),
            assignees: Vec::new(),
            asked_reviewers: Vec::new(),
            asked_teams: Vec::new(),
            head: String::new(),
            review_state: String::new(),
            reviews: Vec::new(),
            review_sha: String::new(),
            check_state: String::new(),
            checks: Vec::new(),
            check_sha: String::new(),
        }];
        let report = ingest_poll_items(
            &mut review,
            &items,
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 0);
        assert_eq!(report.updated, 1);
        let stored = review.record("default", "obs:1400001").unwrap();
        assert_eq!(stored.binding, Some(binding));
        assert_eq!(stored.tier, "routine");
        assert_eq!(stored.title, "new title");
    }

    #[test]
    fn ingest_marks_merged_terminal_and_reopens() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut merged = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
        merged.status = "merged".to_string();
        ingest_poll_items(
            &mut review,
            &[merged],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        let stored = review.record("default", "obs:1400001").unwrap();
        assert_eq!(stored.status, "terminal");
        let open = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
        ingest_poll_items(
            &mut review,
            &[open],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        let stored = review.record("default", "obs:1400001").unwrap();
        assert_eq!(stored.status, "open");
    }

    /// A descriptor as enumeration would carry it for one
    /// instance: the form and source variable named, plain or
    /// alias scope as given.
    fn test_descriptor(
        form: geectl::auth::CredentialForm,
        source_var: &str,
        scope: geectl::auth::CredentialScope,
    ) -> ResolvedCredential {
        let suffix = match &scope {
            geectl::auth::CredentialScope::Plain => String::new(),
            geectl::auth::CredentialScope::Alias(alias) => {
                format!("_{}", alias.to_ascii_uppercase())
            }
        };
        let username_var = match form {
            geectl::auth::CredentialForm::ObsSignature | geectl::auth::CredentialForm::ObsBasic => {
                Some(format!("GEECTL_OBS_USERNAME{suffix}"))
            }
            _ => None,
        };
        let scope = match &scope {
            geectl::auth::CredentialScope::Plain => serde_json::json!("plain"),
            geectl::auth::CredentialScope::Alias(alias) => {
                serde_json::json!({"alias": alias})
            }
        };
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "effective_scope": scope,
            "winning_form": form.as_str(),
            "source_var": {"name": source_var, "origin": "caller-supplied"},
            "username_var": username_var.map(|name| {
                serde_json::json!({"name": name, "origin": "caller-supplied"})
            }),
            "file_path": null,
            "key_fingerprint": null,
            "key_kind": null,
        }))
        .unwrap()
    }

    #[test]
    fn ingest_poll_items_with_vars_sets_credential_ref() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("ghe.example.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        let mut gitlab = submission(
            gitlab_handle("gitlab.example.com", 42, 7),
            ForgeKind::GitLab,
        );
        gitlab.target = "group/project".to_string();
        gitlab.status = "opened".to_string();
        let obs = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
        let labels = HashMap::from([
            (
                (ForgeKind::GitHub, "ghe.example.com".to_string()),
                "ghe.example.com".to_string(),
            ),
            (
                (ForgeKind::GitLab, "gitlab.example.com".to_string()),
                "gitlab.example.com".to_string(),
            ),
            (
                (ForgeKind::Obs, "api.opensuse.org".to_string()),
                "default".to_string(),
            ),
        ]);
        let urls = HashMap::from([
            (
                (ForgeKind::GitHub, "ghe.example.com".to_string()),
                "ghe.example.com".to_string(),
            ),
            (
                (ForgeKind::GitLab, "gitlab.example.com".to_string()),
                "gitlab.example.com".to_string(),
            ),
            (
                (ForgeKind::Obs, "api.opensuse.org".to_string()),
                "https://api.opensuse.org".to_string(),
            ),
        ]);
        let descriptors = HashMap::from([(
            (ForgeKind::Obs, "https://api.opensuse.org".to_string()),
            test_descriptor(
                geectl::auth::CredentialForm::ObsBearer,
                "GEECTL_OBS_APIKEY",
                geectl::auth::CredentialScope::Plain,
            ),
        )]);
        let set = [
            "GITHUB_TOKEN_GHE_EXAMPLE_COM",
            "GITLAB_TOKEN_GITLAB_EXAMPLE_COM",
        ];
        let is_set = |name: &str| set.contains(&name);
        let report = ingest_poll_items_with_vars(
            &mut review,
            &[github, gitlab, obs],
            &labels,
            &urls,
            &Config::default(),
            &[],
            &live(),
            &descriptors,
            &is_set,
        )
        .unwrap();
        assert_eq!(report.upserted, 3);
        assert_eq!(
            review
                .record("ghe.example.com", "github:geckonia/freshcrab#12")
                .unwrap()
                .credential_ref,
            "github:ghe.example.com:GITHUB_TOKEN_GHE_EXAMPLE_COM"
        );
        assert_eq!(
            review
                .record("gitlab.example.com", "gitlab:group/project!7")
                .unwrap()
                .credential_ref,
            "gitlab:gitlab.example.com:GITLAB_TOKEN_GITLAB_EXAMPLE_COM"
        );
        assert_eq!(
            review
                .record("default", "obs:1400001")
                .unwrap()
                .credential_ref,
            "obs:default:GEECTL_OBS_APIKEY"
        );
    }

    #[test]
    fn ingest_poll_items_keys_the_descriptor_per_forge_and_url() {
        // Two instances share the alias `default`: a configured
        // OBS `default` whose descriptor names its `_DEFAULT`
        // variables, and a synthesized Gitea default whose
        // descriptor names the plain token. The ingest keys the
        // descriptor per (forge, URL), so each record names
        // the variable its own resolution read — and a second
        // Gitea instance with its own descriptor names its own
        // alias variable, never the first instance's.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let obs = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
        let gitea = submission(
            gitea_handle("src.opensuse.org", "openSUSE", "foo", 7),
            ForgeKind::Gitea,
        );
        let gitea_other = submission(
            gitea_handle("gitea.example.com", "openSUSE", "foo", 8),
            ForgeKind::Gitea,
        );
        let labels = HashMap::from([
            (
                (ForgeKind::Obs, "api.opensuse.org".to_string()),
                "default".to_string(),
            ),
            (
                (ForgeKind::Gitea, "src.opensuse.org".to_string()),
                "default".to_string(),
            ),
            (
                (ForgeKind::Gitea, "gitea.example.com".to_string()),
                "default".to_string(),
            ),
        ]);
        let urls = HashMap::from([
            (
                (ForgeKind::Obs, "api.opensuse.org".to_string()),
                "https://api.opensuse.org".to_string(),
            ),
            (
                (ForgeKind::Gitea, "src.opensuse.org".to_string()),
                "https://src.opensuse.org".to_string(),
            ),
            (
                (ForgeKind::Gitea, "gitea.example.com".to_string()),
                "https://gitea.example.com".to_string(),
            ),
        ]);
        let descriptors = HashMap::from([
            (
                (ForgeKind::Obs, "https://api.opensuse.org".to_string()),
                test_descriptor(
                    geectl::auth::CredentialForm::ObsBearer,
                    "GEECTL_OBS_APIKEY_DEFAULT",
                    geectl::auth::CredentialScope::Alias("default".to_string()),
                ),
            ),
            (
                (ForgeKind::Gitea, "https://src.opensuse.org".to_string()),
                test_descriptor(
                    geectl::auth::CredentialForm::GiteaBearer,
                    "GEECTL_GITEA_TOKEN",
                    geectl::auth::CredentialScope::Plain,
                ),
            ),
            (
                (ForgeKind::Gitea, "https://gitea.example.com".to_string()),
                test_descriptor(
                    geectl::auth::CredentialForm::GiteaBearer,
                    "GEECTL_GITEA_TOKEN_DEFAULT",
                    geectl::auth::CredentialScope::Alias("default".to_string()),
                ),
            ),
        ]);
        let is_set = |_: &str| false;
        let report = ingest_poll_items_with_vars(
            &mut review,
            &[obs, gitea, gitea_other],
            &labels,
            &urls,
            &Config::default(),
            &[],
            &live(),
            &descriptors,
            &is_set,
        )
        .unwrap();
        assert_eq!(report.upserted, 3);
        assert_eq!(
            review
                .record("default", "obs:1400001")
                .unwrap()
                .credential_ref,
            "obs:default:GEECTL_OBS_APIKEY_DEFAULT"
        );
        assert_eq!(
            review
                .record("default", "gitea:openSUSE/foo#7")
                .unwrap()
                .credential_ref,
            "gitea:default:GEECTL_GITEA_TOKEN"
        );
        assert_eq!(
            review
                .record("default", "gitea:openSUSE/foo#8")
                .unwrap()
                .credential_ref,
            "gitea:default:GEECTL_GITEA_TOKEN_DEFAULT"
        );
    }

    #[test]
    fn ingest_poll_items_resolves_shared_alias_label_per_forge() {
        // Both items arrive under the shared alias label
        // `default`; the label map resolves per forge, so each
        // item reads the descriptor of the instance on its own
        // forge.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let obs = submission(obs_handle("default", 1400001), ForgeKind::Obs);
        let gitea = submission(
            gitea_handle("default", "openSUSE", "foo", 7),
            ForgeKind::Gitea,
        );
        let labels = HashMap::from([
            (
                (ForgeKind::Obs, "default".to_string()),
                "default".to_string(),
            ),
            (
                (ForgeKind::Gitea, "default".to_string()),
                "default".to_string(),
            ),
        ]);
        let urls = HashMap::from([
            (
                (ForgeKind::Obs, "default".to_string()),
                "https://api.opensuse.org".to_string(),
            ),
            (
                (ForgeKind::Gitea, "default".to_string()),
                "https://gitea.example.com".to_string(),
            ),
        ]);
        let descriptors = HashMap::from([
            (
                (ForgeKind::Obs, "https://api.opensuse.org".to_string()),
                test_descriptor(
                    geectl::auth::CredentialForm::ObsBearer,
                    "GEECTL_OBS_APIKEY_DEFAULT",
                    geectl::auth::CredentialScope::Alias("default".to_string()),
                ),
            ),
            (
                (ForgeKind::Gitea, "https://gitea.example.com".to_string()),
                test_descriptor(
                    geectl::auth::CredentialForm::GiteaBearer,
                    "GEECTL_GITEA_TOKEN_DEFAULT",
                    geectl::auth::CredentialScope::Alias("default".to_string()),
                ),
            ),
        ]);
        let is_set = |_: &str| false;
        let report = ingest_poll_items_with_vars(
            &mut review,
            &[obs, gitea],
            &labels,
            &urls,
            &Config::default(),
            &[],
            &live(),
            &descriptors,
            &is_set,
        )
        .unwrap();
        assert_eq!(report.upserted, 2);
        assert_eq!(
            review
                .record("default", "obs:1400001")
                .unwrap()
                .credential_ref,
            "obs:default:GEECTL_OBS_APIKEY_DEFAULT"
        );
        assert_eq!(
            review
                .record("default", "gitea:openSUSE/foo#7")
                .unwrap()
                .credential_ref,
            "gitea:default:GEECTL_GITEA_TOKEN_DEFAULT"
        );
    }

    #[test]
    fn ingest_poll_items_tells_same_host_instances_apart_by_url() {
        // Two same-forge instances on one host differing only
        // by path: a (forge, host) descriptor map would keep
        // one instance's descriptor for both and name the
        // wrong variable. Keyed by instance URL, each alias
        // label resolves to its own instance's descriptor.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let first = submission(obs_handle("a", 1400001), ForgeKind::Obs);
        let second = submission(obs_handle("b", 1400002), ForgeKind::Obs);
        let labels = HashMap::from([
            ((ForgeKind::Obs, "a".to_string()), "a".to_string()),
            ((ForgeKind::Obs, "b".to_string()), "b".to_string()),
        ]);
        let urls = HashMap::from([
            (
                (ForgeKind::Obs, "a".to_string()),
                "https://forge.example.com/obs-a".to_string(),
            ),
            (
                (ForgeKind::Obs, "b".to_string()),
                "https://forge.example.com/obs-b".to_string(),
            ),
        ]);
        let instance = |alias: &str, url: &str, source_var: &str| Instance {
            alias: alias.to_string(),
            alias_configured: true,
            url: url.to_string(),
            obs_credentials: None,
            gitea_credentials: None,
            obs_descriptor: Some(test_descriptor(
                geectl::auth::CredentialForm::ObsBearer,
                source_var,
                geectl::auth::CredentialScope::Alias(alias.to_string()),
            )),
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        };
        let descriptors = descriptors_by_forge_url(&[
            instance(
                "a",
                "https://forge.example.com/obs-a",
                "GEECTL_OBS_APIKEY_A",
            ),
            instance(
                "b",
                "https://forge.example.com/obs-b",
                "GEECTL_OBS_APIKEY_B",
            ),
            // A duplicate (forge, URL) keeps the first
            // descriptor, matching `label_to_url` first-wins.
            {
                let mut dup = instance(
                    "a",
                    "https://forge.example.com/obs-a",
                    "GEECTL_OBS_APIKEY_A",
                );
                dup.obs_descriptor = Some(test_descriptor(
                    geectl::auth::CredentialForm::ObsBasic,
                    "GEECTL_OBS_PASSWORD_A",
                    geectl::auth::CredentialScope::Alias("a".to_string()),
                ));
                dup
            },
        ]);
        assert_eq!(descriptors.len(), 2);
        assert_eq!(
            descriptors[&(
                ForgeKind::Obs,
                "https://forge.example.com/obs-a".to_string()
            )]
                .source_var(),
            "GEECTL_OBS_APIKEY_A"
        );
        let is_set = |_: &str| false;
        let report = ingest_poll_items_with_vars(
            &mut review,
            &[first, second],
            &labels,
            &urls,
            &Config::default(),
            &[],
            &live(),
            &descriptors,
            &is_set,
        )
        .unwrap();
        assert_eq!(report.upserted, 2);
        assert_eq!(
            review.record("a", "obs:1400001").unwrap().credential_ref,
            "obs:a:GEECTL_OBS_APIKEY_A"
        );
        assert_eq!(
            review.record("b", "obs:1400002").unwrap().credential_ref,
            "obs:b:GEECTL_OBS_APIKEY_B"
        );
    }

    #[test]
    fn ingest_poll_items_with_vars_resolves_shared_host_label_per_forge() {
        // The sharp edge: one URL
        // host serves the OBS API and the Gitea API under different
        // geectl aliases, so both items arrive under the shared
        // host label. A forge-agnostic label map would resolve the
        // label first-wins to one alias for both forges, and the
        // second forge's record would key on the wrong alias. The
        // ingest keys the label map per (forge, label), so each
        // item resolves to the alias on its own forge.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let obs = submission(obs_handle("forge.example.com", 1400001), ForgeKind::Obs);
        let gitea = submission(
            gitea_handle("forge.example.com", "openSUSE", "foo", 7),
            ForgeKind::Gitea,
        );
        let labels = HashMap::from([
            (
                (ForgeKind::Obs, "forge.example.com".to_string()),
                "obs-prod".to_string(),
            ),
            (
                (ForgeKind::Gitea, "forge.example.com".to_string()),
                "gitea-prod".to_string(),
            ),
        ]);
        let urls = HashMap::from([
            (
                (ForgeKind::Obs, "forge.example.com".to_string()),
                "https://forge.example.com".to_string(),
            ),
            (
                (ForgeKind::Gitea, "forge.example.com".to_string()),
                "https://forge.example.com".to_string(),
            ),
        ]);
        let is_set = |_: &str| false;
        let report = ingest_poll_items_with_vars(
            &mut review,
            &[obs, gitea],
            &labels,
            &urls,
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
            &is_set,
        )
        .unwrap();
        assert_eq!(report.upserted, 2);
        assert!(review.record("obs-prod", "obs:1400001").is_some());
        assert!(
            review
                .record("gitea-prod", "gitea:openSUSE/foo#7")
                .is_some()
        );
        assert!(review.record("gitea-prod", "obs:1400001").is_none());
        assert!(review.record("obs-prod", "gitea:openSUSE/foo#7").is_none());
    }

    #[test]
    fn ingest_marks_unlisted_github_and_gitlab_terminal_on_a_complete_poll() {
        // A complete poll that does not list a known open record
        // marks it terminal: the polls list open items only, so
        // absence from a complete poll means the ref left the
        // server.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        let mut gitlab = submission(
            gitlab_handle("gitlab.example.com", 42, 7),
            ForgeKind::GitLab,
        );
        gitlab.target = "group/project".to_string();
        gitlab.status = "opened".to_string();
        let complete = [
            (ForgeKind::GitHub, "default".to_string()),
            (ForgeKind::GitLab, "default".to_string()),
        ];
        let report = ingest_poll_items(
            &mut review,
            &[github, gitlab],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 2);
        assert_eq!(report.marked_terminal, 0);
        // The next complete poll lists neither: both records go
        // terminal.
        let report = ingest_poll_items(
            &mut review,
            &[],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.marked_terminal, 2);
        assert_eq!(
            review
                .record("default", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "terminal"
        );
        assert_eq!(
            review
                .record("default", "gitlab:group/project!7")
                .unwrap()
                .status,
            "terminal"
        );
    }

    #[test]
    fn ingest_sweep_keeps_case_variant_listed_record() {
        // A complete poll listing the record under another
        // case delivered it: the sweep keys on the reference
        // identity, so a listed-but-excluded case variant
        // never retires the stored record.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "Geckonia", "Freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "Geckonia/Freshcrab".to_string();
        let complete = [(ForgeKind::GitHub, "default".to_string())];
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let mut listed = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        listed.target = "geckonia/freshcrab".to_string();
        let config = Config {
            exclusions: vec!["freshcrab".to_string()],
            ..Config::default()
        };
        let report = ingest_poll_items(
            &mut review,
            &[listed],
            &labels(),
            &label_urls(),
            &config,
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.marked_terminal, 0);
        assert_eq!(
            review
                .record("default", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "open"
        );
    }

    #[test]
    fn ingest_sweep_skips_incomplete_polls_and_other_forges() {
        // No complete poll for the forge: an absent record stays
        // open. An OBS record stays open too: its arm re-checks
        // through discover(), never through this sweep.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        let obs = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
        let report = ingest_poll_items(
            &mut review,
            &[github, obs],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 2);
        let report = ingest_poll_items(
            &mut review,
            &[],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.marked_terminal, 0);
        assert_eq!(
            review
                .record("default", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "open"
        );
        // A complete GitHub poll sweeps only the GitHub record.
        let complete = [(ForgeKind::GitHub, "default".to_string())];
        let report = ingest_poll_items(
            &mut review,
            &[],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.marked_terminal, 1);
        assert_eq!(
            review
                .record("default", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "terminal"
        );
        assert_eq!(
            review.record("default", "obs:1400001").unwrap().status,
            "open"
        );
    }

    #[test]
    fn ingest_sweep_marks_unlisted_bug_terminal_on_complete_bugwarden_poll() {
        // A resolved bug is never delivered — the poll asks only
        // for open statuses — so the sweep is the leg that retires
        // it: a complete bugwarden poll that did not list the bug
        // marks its record terminal.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let report = ingest_poll_items(
            &mut review,
            &[bug(bugzilla_handle("bugzilla.opensuse.org", 1234567))],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let complete = [(ForgeKind::Bugwarden, "bugzilla.opensuse.org".to_string())];
        let report = ingest_poll_items(
            &mut review,
            &[],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.marked_terminal, 1);
        assert_eq!(
            review
                .record("bugzilla.opensuse.org", "bugzilla:1234567")
                .unwrap()
                .status,
            "terminal"
        );
    }

    #[test]
    fn ingest_sweep_leaves_bug_open_without_complete_bugwarden_poll() {
        // A truncated or down bugwarden poll is absent from
        // `complete_polls`, so an unlisted bug stays open: the
        // sweep never runs on a poll that could not enumerate
        // identities completely.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let report = ingest_poll_items(
            &mut review,
            &[bug(bugzilla_handle("bugzilla.opensuse.org", 1234567))],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let report = ingest_poll_items(
            &mut review,
            &[],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.marked_terminal, 0);
        assert_eq!(
            review
                .record("bugzilla.opensuse.org", "bugzilla:1234567")
                .unwrap()
                .status,
            "open"
        );
    }

    #[test]
    fn ingest_sweep_leaves_listed_but_excluded_bug_open() {
        // The delivered set keys on the polled item before the
        // ingest-side filters: a bug the poll listed but the
        // exclusions skip still counts as delivered, so the sweep
        // leaves its record open.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let report = ingest_poll_items(
            &mut review,
            &[bug(bugzilla_handle("bugzilla.opensuse.org", 1234567))],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        let config = load_config_text("exclusions:\n  - foo\n").unwrap();
        let complete = [(ForgeKind::Bugwarden, "bugzilla.opensuse.org".to_string())];
        let report = ingest_poll_items(
            &mut review,
            &[bug(bugzilla_handle("bugzilla.opensuse.org", 1234567))],
            &labels(),
            &label_urls(),
            &config,
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.skipped_out_of_scope, 1);
        assert_eq!(report.marked_terminal, 0);
        assert_eq!(
            review
                .record("bugzilla.opensuse.org", "bugzilla:1234567")
                .unwrap()
                .status,
            "open"
        );
    }

    #[test]
    fn ingest_sweep_retires_the_old_gitlab_reference_on_rename() {
        // A project rename upserts a second record under the new
        // reference; the complete poll does not list the old one,
        // so the sweep marks it terminal.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut gitlab = submission(
            gitlab_handle("gitlab.example.com", 42, 7),
            ForgeKind::GitLab,
        );
        gitlab.target = "group/project".to_string();
        gitlab.status = "opened".to_string();
        let complete = [(ForgeKind::GitLab, "default".to_string())];
        let report = ingest_poll_items(
            &mut review,
            &[gitlab],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        assert_eq!(report.marked_terminal, 0);
        let mut renamed = submission(
            gitlab_handle("gitlab.example.com", 42, 7),
            ForgeKind::GitLab,
        );
        renamed.target = "group/renamed/project".to_string();
        renamed.status = "opened".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[renamed],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        assert_eq!(report.marked_terminal, 1);
        assert_eq!(
            review
                .record("default", "gitlab:group/project!7")
                .unwrap()
                .status,
            "terminal"
        );
        assert_eq!(
            review
                .record("default", "gitlab:group/renamed/project!7")
                .unwrap()
                .status,
            "open"
        );
    }

    #[test]
    fn ingest_excluded_item_keeps_its_record_open_on_a_complete_poll() {
        // The poll lists the item and ingest skips it as
        // excluded: the ref is still on the server, so the
        // complete poll must not sweep its record terminal.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        let complete = [(ForgeKind::GitHub, "default".to_string())];
        let report = ingest_poll_items(
            &mut review,
            &[github.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        assert_eq!(report.marked_terminal, 0);
        // The target is excluded after the record exists: the
        // next complete poll still lists the item, ingest skips
        // it, and the record stays open.
        let config = load_config_text("exclusions:\n  - freshcrab\n").unwrap();
        let report = ingest_poll_items(
            &mut review,
            &[github],
            &labels(),
            &label_urls(),
            &config,
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 0);
        assert_eq!(report.skipped_out_of_scope, 1);
        assert_eq!(report.marked_terminal, 0);
        assert_eq!(
            review
                .record("default", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "open"
        );
    }

    #[test]
    fn ingest_false_absence_never_sweeps_a_human_decided_record_and_redelivery_reopens() {
        // A human decision is final: the upsert never re-opens a
        // human-decided record, so the sweep must never mark one
        // terminal on a false absence. An ordinarily swept record
        // re-opens on re-delivery.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let complete = [(ForgeKind::GitHub, "default".to_string())];
        let mut decided = ReviewRecord::new(
            "github:geckonia/freshcrab#12",
            "default",
            "github",
            "title",
            "author",
            None,
        );
        decided.human_decision = Some("approved".to_string());
        assert!(review.upsert(decided));
        let mut listed = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        listed.target = "geckonia/freshcrab".to_string();
        let mut ordinary = submission(
            github_handle("github.com", "geckonia", "geectl", 7),
            ForgeKind::GitHub,
        );
        ordinary.target = "geckonia/geectl".to_string();
        // Both items listed: the decided record refreshes in
        // place (its decision is final) and the ordinary one
        // upserts; neither is swept.
        let report = ingest_poll_items(
            &mut review,
            &[listed.clone(), ordinary.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        assert_eq!(report.updated, 1);
        assert_eq!(report.marked_terminal, 0);
        // The decided record's item is listed but excluded at
        // ingest: the record stays open.
        let config = load_config_text("exclusions:\n  - freshcrab\n").unwrap();
        // The ordinary record's item is listed too, so the
        // exclusion is the only absence in this ingest.
        let report = ingest_poll_items(
            &mut review,
            &[listed.clone(), ordinary.clone()],
            &labels(),
            &label_urls(),
            &config,
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.skipped_out_of_scope, 1);
        assert_eq!(report.marked_terminal, 0);
        assert_eq!(
            review
                .record("default", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "open"
        );
        // Honest absence sweeps the ordinary record, and
        // re-delivery re-opens it. The complete poll omits the
        // decided record too: the sweep must spare it — a human
        // decision is final, and absence from a complete poll
        // never retires it.
        let report = ingest_poll_items(
            &mut review,
            &[],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.marked_terminal, 1);
        assert_eq!(
            review
                .record("default", "github:geckonia/geectl#7")
                .unwrap()
                .status,
            "terminal"
        );
        let decided = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(decided.status, "open");
        assert_eq!(decided.human_decision.as_deref(), Some("approved"));
        let report = ingest_poll_items(
            &mut review,
            &[ordinary],
            &labels(),
            &label_urls(),
            &Config::default(),
            &complete,
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.updated, 1);
        assert_eq!(
            review
                .record("default", "github:geckonia/geectl#7")
                .unwrap()
                .status,
            "open"
        );
    }

    #[test]
    fn ingest_upserts_github_and_gitlab_items_by_handle() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        let mut gitlab = submission(
            gitlab_handle("gitlab.example.com", 42, 7),
            ForgeKind::GitLab,
        );
        gitlab.target = "group/project".to_string();
        // The GitLab source carries the forge-native open spelling.
        gitlab.status = "opened".to_string();
        let items = vec![github.clone(), gitlab.clone()];
        let report = ingest_poll_items(
            &mut review,
            &items,
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 2);
        assert_eq!(report.updated, 0);
        assert_eq!(report.skipped_unknown, 0);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.backend, "github");
        assert_eq!(stored.status, "open");
        assert!(stored.binding.is_none());
        let stored = review.record("default", "gitlab:group/project!7").unwrap();
        assert_eq!(stored.backend, "gitlab");
        assert_eq!(stored.status, "open");
        assert!(stored.binding.is_none());
        // A second ingest of the same items refreshes in place,
        // never duplicates: the title change lands on the same
        // records.
        github.title = "new title".to_string();
        let items = vec![github, gitlab];
        let report = ingest_poll_items(
            &mut review,
            &items,
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 0);
        assert_eq!(report.updated, 2);
        let stored = review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap();
        assert_eq!(stored.title, "new title");
    }

    #[test]
    fn ingest_keeps_nested_group_gitlab_merge_request() {
        // A merge request in a nested GitLab group
        // (`group/subgroup/project`) is in scope: the watch
        // predicate matches the project full path, so the item
        // upserts instead of skipping as out of scope.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut gitlab = submission(
            gitlab_handle("gitlab.example.com", 42, 7),
            ForgeKind::GitLab,
        );
        gitlab.target = "group/subgroup/project".to_string();
        gitlab.status = "opened".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[gitlab],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        assert_eq!(report.skipped_out_of_scope, 0);
        let stored = review
            .record("default", "gitlab:group/subgroup/project!7")
            .unwrap();
        assert_eq!(stored.backend, "gitlab");
        assert_eq!(stored.status, "open");
    }

    #[test]
    fn ingest_marks_closed_github_and_gitlab_terminal() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let mut github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        github.target = "geckonia/freshcrab".to_string();
        github.status = "closed".to_string();
        let mut gitlab = submission(
            gitlab_handle("gitlab.example.com", 42, 7),
            ForgeKind::GitLab,
        );
        gitlab.target = "group/project".to_string();
        gitlab.status = "merged".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[github.clone(), gitlab.clone()],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 2);
        assert_eq!(
            review
                .record("default", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "terminal"
        );
        assert_eq!(
            review
                .record("default", "gitlab:group/project!7")
                .unwrap()
                .status,
            "terminal"
        );
        // Re-discovery of the same requests still open re-opens
        // the records in place.
        github.status = "open".to_string();
        gitlab.status = "opened".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[github, gitlab],
            &labels(),
            &label_urls(),
            &Config::default(),
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 0);
        assert_eq!(report.updated, 2);
        assert_eq!(
            review
                .record("default", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "open"
        );
        assert_eq!(
            review
                .record("default", "gitlab:group/project!7")
                .unwrap()
                .status,
            "open"
        );
    }

    #[test]
    fn ingest_key_maps_github_and_gitlab_handles() {
        let labels = labels();
        let github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        assert_eq!(
            ingest_key(&github, &labels),
            Some((
                "default".to_string(),
                "github:geckonia/freshcrab#12".to_string(),
                "github.com".to_string()
            ))
        );
        // The GitLab reference keys on the project path while the
        // handle keys on the numeric project id.
        let mut gitlab = submission(
            gitlab_handle("gitlab.example.com", 42, 7),
            ForgeKind::GitLab,
        );
        gitlab.target = "group/project".to_string();
        assert_eq!(
            ingest_key(&gitlab, &labels),
            Some((
                "default".to_string(),
                "gitlab:group/project!7".to_string(),
                "gitlab.example.com".to_string()
            ))
        );
        // No path maps to no key: path-less requests would collide
        // on one reference.
        gitlab.target = String::new();
        assert_eq!(ingest_key(&gitlab, &labels), None);
        // An unknown label maps to no key.
        let unknown = submission(
            github_handle("unknown.example", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        assert_eq!(ingest_key(&unknown, &labels), None);
    }

    #[test]
    fn ingest_key_maps_bugzilla_handles() {
        let labels = labels();
        let item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
        assert_eq!(
            ingest_key(&item, &labels),
            Some((
                "bugzilla.opensuse.org".to_string(),
                "bugzilla:1234567".to_string(),
                "bugzilla.opensuse.org".to_string()
            ))
        );
        // An unknown label maps to no key.
        let unknown = bug(bugzilla_handle("unknown.example", 1234567));
        assert_eq!(ingest_key(&unknown, &labels), None);
    }

    #[test]
    fn ingest_key_maps_jira_handles() {
        let labels = labels();
        let item = jira_bug(jira_handle("jira", "FACTORY-1"));
        assert_eq!(
            ingest_key(&item, &labels),
            Some((
                "jira".to_string(),
                "jira:FACTORY-1".to_string(),
                "jira".to_string()
            ))
        );
        // An unknown label maps to no key.
        let unknown = jira_bug(jira_handle("unknown.example", "FACTORY-1"));
        assert_eq!(ingest_key(&unknown, &labels), None);
    }

    #[test]
    fn ingest_key_round_trips_every_builder_handle() {
        // Each builder's handle parses back to its own
        // key — the forward and inverse sides share the one
        // `ForgeKind::handle_prefix` table, so they cannot drift.
        let labels = labels();
        let obs = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
        assert_eq!(
            ingest_key(&obs, &labels),
            Some((
                "default".to_string(),
                "obs:1400001".to_string(),
                "api.opensuse.org".to_string()
            ))
        );
        let gitea = submission(
            gitea_handle("src.opensuse.org", "openSUSE", "foo", 7),
            ForgeKind::Gitea,
        );
        assert_eq!(
            ingest_key(&gitea, &labels),
            Some((
                "default".to_string(),
                "gitea:openSUSE/foo#7".to_string(),
                "src.opensuse.org".to_string()
            ))
        );
        let github = submission(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            ForgeKind::GitHub,
        );
        assert_eq!(
            ingest_key(&github, &labels),
            Some((
                "default".to_string(),
                "github:geckonia/freshcrab#12".to_string(),
                "github.com".to_string()
            ))
        );
        let mut gitlab = submission(
            gitlab_handle("gitlab.example.com", 42, 7),
            ForgeKind::GitLab,
        );
        gitlab.target = "group/project".to_string();
        assert_eq!(
            ingest_key(&gitlab, &labels),
            Some((
                "default".to_string(),
                "gitlab:group/project!7".to_string(),
                "gitlab.example.com".to_string()
            ))
        );
        let bugwarden = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
        assert_eq!(
            ingest_key(&bugwarden, &labels),
            Some((
                "bugzilla.opensuse.org".to_string(),
                "bugzilla:1234567".to_string(),
                "bugzilla.opensuse.org".to_string()
            ))
        );
        let jira = jira_bug(jira_handle("jira", "FACTORY-1"));
        assert_eq!(
            ingest_key(&jira, &labels),
            Some((
                "jira".to_string(),
                "jira:FACTORY-1".to_string(),
                "jira".to_string()
            ))
        );
    }

    #[test]
    fn reclaim_at_startup_requeues_stale_locks() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path_str = path.to_str().unwrap();
        let mut queue = Queue::open(path_str).unwrap();
        queue
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        queue.lock_entry("foo", "worker", 1000, &live()).unwrap();
        {
            let mut review = ReviewQueue::new(&mut queue);
            let mut record =
                ReviewRecord::new("obs:1400001", "default", "obs", "title", "author", None);
            record.lock = Some(crate::queue::ItemLock::new("worker", 1000));
            review.upsert(record);
            // A fresh lock is not reclaimable at the same `now`.
            let mut fresh =
                ReviewRecord::new("obs:1400002", "default", "obs", "title", "author", None);
            fresh.lock = Some(crate::queue::ItemLock::new("worker", 8200));
            review.upsert(fresh);
            review.save(&live()).unwrap();
        }
        queue.save(&live()).unwrap();
        let summary = reclaim_at_startup(&mut queue, 8200, &live(), &|_| {
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        })
        .unwrap();
        assert_eq!(summary.queue_requeued, 1);
        assert_eq!(summary.queue_parked, 0);
        assert_eq!(summary.review_requeued, 1);
        assert_eq!(summary.review_parked, 0);
        // The reclaim persisted: reopen and the locks are gone,
        // except the fresh one.
        drop(queue);
        let reopened = Queue::open(path_str).unwrap();
        assert!(reopened.entries()[0].lock.is_none());
        let reviews = reopened.reviews();
        let stale = reviews
            .iter()
            .find(|r| r.reference == "obs:1400001")
            .unwrap();
        assert!(stale.lock.is_none());
        let fresh = reviews
            .iter()
            .find(|r| r.reference == "obs:1400002")
            .unwrap();
        assert!(fresh.lock.is_some());
    }

    #[test]
    fn reclaim_at_startup_flushes_escalations() {
        // A reclaim that escalates a record with an unreconciled
        // action intent queues a notification: the startup reclaim
        // must flush it after the save lands, like every pipeline
        // stage — otherwise the escalation lingers in pending until
        // the next pipeline flush, and a save failure there would
        // discard a notification that already landed.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path_str = path.to_str().unwrap();
        let mut queue = Queue::open(path_str).unwrap();
        let (notifier, client) = test_notifier();
        // With the UI base set on the
        // notifier before the reclaim -- as run_daemon now does -- a
        // startup escalation carries the UI link line.
        notifier.set_ui_base_url(Some("https://freshcrab.lab.example".to_string()));
        queue.set_notifier(notifier);
        {
            let mut review = ReviewQueue::new(&mut queue);
            let mut record =
                ReviewRecord::new("obs:1400001", "default", "obs", "title", "author", None);
            record.lock = Some(crate::queue::ItemLock::new("worker", 1000));
            review.upsert(record);
            review.record_action_intent("default", "obs:1400001", "file SR 1401757", &live());
            review.save(&live()).unwrap();
        }
        queue.save(&live()).unwrap();
        let summary = reclaim_at_startup(&mut queue, 8200, &live(), &|_| {
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        })
        .unwrap();
        assert_eq!(summary.review_parked, 1);
        assert_eq!(summary.review_requeued, 0);
        // The escalation posted (one post per channel) — it did
        // not linger in pending.
        assert_eq!(client.posted().len(), 2);
        assert!(client.posted()[0].1.contains("obs:1400001"));
        assert!(client.posted()[0].1.contains("file SR 1401757"));
        assert!(client.posted()[0].1.contains(
            "https://freshcrab.lab.example/item?kind=review&ref=obs%3A1400001&instance=default"
        ));
    }

    #[test]
    fn reclaim_at_startup_escalates_content_silence() {
        // A lock heartbeating with frozen content escalates at
        // run start, on both stores, and the escalation persists:
        // reopen and the items are escalated, not merely requeued.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path_str = path.to_str().unwrap();
        let mut queue = Queue::open(path_str).unwrap();
        queue
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        queue.set_status("foo", "in_progress", &live()).unwrap();
        queue.lock_entry("foo", "worker", 1000, &live()).unwrap();
        queue
            .heartbeat_entry(
                "foo",
                Some("validate".to_string()),
                crate::queue::HandoffProgress {
                    branch_project: Some("home:foo:branches:bar".to_string()),
                    gate_stamp_tree: Some("deadbeef".to_string()),
                    identity: Default::default(),
                    pending_filing: false,
                },
                1000,
                &live(),
            )
            .unwrap();
        // A bare heartbeat at 8200: alive, not advancing.
        queue
            .heartbeat_entry(
                "foo",
                None,
                crate::queue::HandoffProgress::default(),
                8200,
                &live(),
            )
            .unwrap();
        {
            let mut review = ReviewQueue::new(&mut queue);
            let mut record =
                ReviewRecord::new("obs:1400001", "default", "obs", "title", "author", None);
            let mut lock = crate::queue::ItemLock::new("worker", 1000);
            lock.step = Some("follow-up".to_string());
            lock.last_progress_at = "8200".to_string();
            record.lock = Some(lock);
            review.upsert(record);
            review.save(&live()).unwrap();
        }
        queue.save(&live()).unwrap();
        let summary = reclaim_at_startup(&mut queue, 8200, &live(), &|_| {
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        })
        .unwrap();
        assert_eq!(summary.queue_content_silence, 1);
        assert_eq!(summary.review_content_silence, 1);
        assert_eq!(summary.queue_requeued, 0);
        assert_eq!(summary.review_requeued, 0);
        assert_eq!(summary.queue_parked, 0);
        assert_eq!(summary.review_parked, 0);
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(
            entry
                .escalation_reason
                .as_ref()
                .unwrap()
                .contains("frozen at step 'validate'")
        );
        // The escalation persisted: reopen and both items are
        // still escalated.
        drop(queue);
        let reopened = Queue::open(path_str).unwrap();
        assert_eq!(reopened.entries()[0].status, "escalated");
        let record = reopened
            .reviews()
            .iter()
            .find(|r| r.reference == "obs:1400001")
            .unwrap();
        assert_eq!(record.status, "escalated");
    }

    #[test]
    fn ingest_skips_out_of_scope_targets() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let config = load_config_text("packages:\n  - devel:foo/foo\n").unwrap();
        let out_of_scope = SourceItem {
            handle: obs_handle("api.opensuse.org", 1400002),
            forge: ForgeKind::Obs,
            instance: "default".to_string(),
            instance_url: String::new(),
            title: "title".to_string(),
            author: "author".to_string(),
            kind: ItemKind::Submission,
            status: "open".to_string(),
            target: "devel:gcc/gcc".to_string(),
            assignees: Vec::new(),
            asked_reviewers: Vec::new(),
            asked_teams: Vec::new(),
            head: String::new(),
            review_state: String::new(),
            reviews: Vec::new(),
            review_sha: String::new(),
            check_state: String::new(),
            checks: Vec::new(),
            check_sha: String::new(),
        };
        let items = vec![
            submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs),
            out_of_scope,
        ];
        let report = ingest_poll_items(
            &mut review,
            &items,
            &labels(),
            &label_urls(),
            &config,
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        assert_eq!(report.skipped_out_of_scope, 1);
        assert!(review.record("default", "obs:1400001").is_some());
        assert!(review.record("default", "obs:1400002").is_none());
    }

    #[test]
    fn ingest_admits_listed_jira_issue_and_carries_base_url() {
        // With `packages:` non-empty, a Jira issue in a configured
        // project is in scope (the shared repository check would
        // drop it — a bare key never equals a `project/package`
        // entry), and the ingested record carries the Jira base
        // URL the item brought from its source, so the browse link
        // resolves through the record path, not just the link
        // builder.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let config = load_config_text(
            "packages:\n  - devel:foo/foo\njira_projects:\n  - FACTORY\njira_base_url: https://example.atlassian.net\n",
        )
        .unwrap();
        let mut listed = jira_bug(jira_handle("jira", "FACTORY-1"));
        // The item carries the base URL from the source that
        // polled it; ingest stamps the record from the item,
        // never from the config.
        listed.instance_url = "https://example.atlassian.net".to_string();
        let mut unlisted = jira_bug(jira_handle("jira", "OTHER-1"));
        unlisted.target = "OTHER".to_string();
        let items = vec![listed, unlisted];
        let report = ingest_poll_items(
            &mut review,
            &items,
            &labels(),
            &label_urls(),
            &config,
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        assert_eq!(report.skipped_out_of_scope, 1);
        let record = review
            .record("jira", "jira:FACTORY-1")
            .expect("listed Jira issue ingested");
        assert_eq!(record.instance_url, "https://example.atlassian.net");
        assert_eq!(
            crate::notify::NotifyItem::from_record(record)
                .url
                .as_deref(),
            Some("https://example.atlassian.net/browse/FACTORY-1")
        );
        assert!(review.record("jira", "jira:OTHER-1").is_none());
    }

    #[test]
    fn ingest_admits_redmine_task_carries_base_url_and_sweeps_absent() {
        // With `packages:` non-empty, a Redmine task is in scope
        // through the exclusions-only rule (a bare project name
        // never equals a `project/package` entry), an excluded
        // project stays out, and the record carries the base URL
        // so the issue link resolves. A later complete poll that
        // no longer lists the task sweeps it terminal.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        let mut review = ReviewQueue::new(&mut queue);
        let config = load_config_text(
            "packages:\n  - devel:foo/foo\nexclusions:\n  - gcc\nredmine_assignees:\n  - '7'\nredmine_base_url: https://progress.example.org\n",
        )
        .unwrap();
        let listed = redmine_bug(redmine_handle("redmine", 101));
        let mut excluded = redmine_bug(redmine_handle("redmine", 102));
        excluded.target = "gcc".to_string();
        let report = ingest_poll_items(
            &mut review,
            &[listed, excluded],
            &labels(),
            &label_urls(),
            &config,
            &[],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.upserted, 1);
        assert_eq!(report.skipped_out_of_scope, 1);
        let record = review
            .record("redmine", "redmine:101")
            .expect("redmine task ingested");
        assert_eq!(record.backend, "redmine");
        assert_eq!(record.status, "open");
        assert_eq!(record.instance_url, "https://progress.example.org");
        assert_eq!(
            crate::notify::NotifyItem::from_record(record)
                .url
                .as_deref(),
            Some("https://progress.example.org/issues/101")
        );
        assert!(review.record("redmine", "redmine:102").is_none());
        let report = ingest_poll_items(
            &mut review,
            &[],
            &labels(),
            &label_urls(),
            &config,
            &[(ForgeKind::Redmine, "redmine".to_string())],
            &live(),
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(report.marked_terminal, 1);
        assert_eq!(
            review.record("redmine", "redmine:101").unwrap().status,
            "terminal"
        );
    }

    #[test]
    fn bare_packages_poll_scope_admits_nothing_on_obs_gitea() {
        // A bare package list admits no repository target on
        // the OBS/Gitea arms (discovery searches nothing
        // there), so the registry poll scope must not read as
        // the broad default and global-search.
        let config = load_config_text("packages:\n  - tmux\n  - geectl\n").unwrap();
        let shared = watch_scope(&config);
        for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
            let scope = scope_for_forge(&config, &shared, forge);
            assert!(
                scope.admit_none,
                "{forge:?} scope {scope:?} global-searches"
            );
            assert!(!scope.admits_for(forge, "openSUSE/foo"));
        }
        // Swept forges keep listing: their poll is the
        // retirement/retention read.
        for forge in [ForgeKind::GitHub, ForgeKind::GitLab] {
            assert!(!scope_for_forge(&config, &shared, forge).admit_none);
        }
        // Broad default still broad on every arm.
        let broad = Config::default();
        let shared = watch_scope(&broad);
        assert!(!scope_for_forge(&broad, &shared, ForgeKind::Gitea).admit_none);
    }

    #[test]
    fn excluded_packages_poll_scope_admits_nothing_on_obs_gitea() {
        // A qualified list whose every entry is
        // excluded admits no repository target on the
        // OBS/Gitea arms (discovery searches nothing there),
        // so the registry poll must not search either. The
        // exclusion reads the arm identity rule: FOO excludes
        // the Gitea repo, not the OBS project.
        let config =
            load_config_text("packages:\n  - openSUSE/foo\nexclusions:\n  - FOO\n").unwrap();
        let shared = watch_scope(&config);
        assert!(scope_for_forge(&config, &shared, ForgeKind::Gitea).admit_none);
        assert!(!scope_for_forge(&config, &shared, ForgeKind::Obs).admit_none);
        let config =
            load_config_text("packages:\n  - devel:tools/foo\nexclusions:\n  - foo\n").unwrap();
        let shared = watch_scope(&config);
        for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
            assert!(
                scope_for_forge(&config, &shared, forge).admit_none,
                "{forge:?} poll searches an excluded-only scope"
            );
        }
        // Mixed: the excluded entry scopes no search, the
        // admitted sibling still does.
        let config = load_config_text(
            "packages:\n  - openSUSE/foo\n  - openSUSE/bar\nexclusions:\n  - foo\n",
        )
        .unwrap();
        let shared = watch_scope(&config);
        let gitea = scope_for_forge(&config, &shared, ForgeKind::Gitea);
        assert!(!gitea.admit_none);
        assert_eq!(gitea.repositories, vec!["openSUSE/bar".to_string()]);
        // Broad default with exclusions still polls broad.
        let config = load_config_text("exclusions:\n  - foo\n").unwrap();
        let shared = watch_scope(&config);
        assert!(!scope_for_forge(&config, &shared, ForgeKind::Gitea).admit_none);
    }

    #[test]
    fn scope_for_forge_admit_nothing_states() {
        // Admit-nothing is one state however it is spelled:
        // every qualified entry excluded, a nested GitLab-only
        // path, or an OBS-only colon entry on the Gitea arm.
        // None of them may read as the broad default and
        // global-search the OBS/Gitea poll; the swept arms keep
        // listing (their poll is the retirement read, and a
        // listed-but-excluded row never retires its record).
        let excluded = load_config_text(
            "packages:\n  - geckonia/freshcrab\n  - openSUSE:Factory/tmux\nexclusions:\n  - freshcrab\n  - tmux\n",
        )
        .unwrap();
        let shared = watch_scope(&excluded);
        for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
            assert!(
                scope_for_forge(&excluded, &shared, forge).admit_none,
                "{forge:?} excluded-only scope global-searches"
            );
        }
        assert!(!scope_for_forge(&excluded, &shared, ForgeKind::GitHub).admit_none);
        assert!(!scope_for_forge(&excluded, &shared, ForgeKind::GitLab).admit_none);

        let nested = load_config_text("packages:\n  - group/sub/project\n").unwrap();
        let shared = watch_scope(&nested);
        for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
            assert!(
                scope_for_forge(&nested, &shared, forge).admit_none,
                "{forge:?} nested-only scope global-searches"
            );
        }
        assert!(!scope_for_forge(&nested, &shared, ForgeKind::GitLab).admit_none);

        let obs_only = load_config_text("packages:\n  - openSUSE:Factory/tmux\n").unwrap();
        let shared = watch_scope(&obs_only);
        assert!(scope_for_forge(&obs_only, &shared, ForgeKind::Gitea).admit_none);
        let obs = scope_for_forge(&obs_only, &shared, ForgeKind::Obs);
        assert!(!obs.admit_none);
        assert_eq!(obs.repositories, vec!["openSUSE:Factory/tmux".to_string()]);

        // Mixed: the excluded and nested entries narrow away,
        // the kept OBS entry is the whole OBS scope, and no
        // Gitea entry can admit, so the Gitea arm admits none.
        let mixed = load_config_text(
            "packages:\n  - geckonia/freshcrab\n  - openSUSE:Factory/tmux\n  - group/sub/project\nexclusions:\n  - freshcrab\n",
        )
        .unwrap();
        let shared = watch_scope(&mixed);
        assert!(scope_for_forge(&mixed, &shared, ForgeKind::Gitea).admit_none);
        assert_eq!(
            scope_for_forge(&mixed, &shared, ForgeKind::Obs).repositories,
            vec!["openSUSE:Factory/tmux".to_string()]
        );

        // Broad with exclusions is still broad: the global
        // search is the only way to list what the exclusions
        // then filter at ingest.
        let broad = load_config_text("exclusions:\n  - tmux\n").unwrap();
        let shared = watch_scope(&broad);
        for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
            let scope = scope_for_forge(&broad, &shared, forge);
            assert!(!scope.admit_none, "{forge:?} broad scope admits nothing");
            assert!(scope.repositories.is_empty());
        }
    }

    #[test]
    fn watch_scope_keeps_only_qualified_entries() {
        // A bare project name in `packages:` no longer loads: the
        // pre-pass fails it fast, so only the bare name pins
        // the filtered-out side here.
        let config = load_config_text("packages:\n  - foo\n  - devel:foo/foo\n").unwrap();
        let scope = watch_scope(&config);
        assert_eq!(scope.repositories, vec!["devel:foo/foo".to_string()]);
        assert_eq!(scope.limit, None);
        // The broad default names no repositories.
        let scope = watch_scope(&Config::default());
        assert!(scope.repositories.is_empty());
    }

    #[test]
    fn watch_scope_excludes_jira_projects() {
        // A Jira project key has no `/`, so the qualified-entries
        // filter would drop it before the scope is built — and the
        // keys must not be wired into the shared scope: a bare key
        // never equals a `project/package` target, so folding them
        // in would narrow the scope to Jira keys only.
        let config = load_config_text(
            "packages:\n  - devel:foo/foo\njira_projects:\n  - FACTORY\n  - OBS42\n",
        )
        .unwrap();
        let scope = watch_scope(&config);
        assert_eq!(scope.repositories, vec!["devel:foo/foo".to_string()]);
        assert!(scope.admits("devel:foo/foo"));
        assert!(!scope.admits("FACTORY"));
        assert!(!scope.admits("OBS42"));
        assert!(!scope.admits("OTHER"));
        // The broad default names no repositories and admits all.
        let scope = watch_scope(&Config::default());
        assert!(scope.repositories.is_empty());
        assert!(scope.admits("FACTORY"));
    }

    #[test]
    fn item_is_open_reads_jira_category_key() {
        // A Jira status name never equals `open`/`opened`, so the
        // predicate reads the category key the poll carries — never
        // the display name.
        let mut item = jira_bug(jira_handle("jira", "FACTORY-1"));
        item.status = "new".to_string();
        assert!(item_is_open(&item));
        item.status = "indeterminate".to_string();
        assert!(item_is_open(&item));
        item.status = "done".to_string();
        assert!(!item_is_open(&item));
        // A display name is not an open spelling, even one that
        // looks open: the key is the only signal.
        item.status = "In Progress".to_string();
        assert!(!item_is_open(&item));
    }

    #[test]
    fn scope_for_forge_mixed_config_keeps_other_forges_broad() {
        // The mixed config that broke the fold: `jira_projects`
        // set, `packages:` empty (the broad default). Jira polls
        // only its keys; every other forge still admits all.
        let config = load_config_text("jira_projects:\n  - FACTORY\n").unwrap();
        let shared = watch_scope(&config);
        assert!(shared.repositories.is_empty());
        let jira = scope_for_forge(&config, &shared, ForgeKind::Jira);
        assert_eq!(jira.repositories, vec!["FACTORY".to_string()]);
        assert!(jira.admits("FACTORY"));
        assert!(!jira.admits("OTHER"));
        // The poll scope and the ingest admission agree on Jira:
        // both read the one per-forge rule, so a key the poll
        // admits is a key ingest admits, and vice versa.
        assert!(config.admits_target(ForgeKind::Jira, "FACTORY"));
        assert!(!config.admits_target(ForgeKind::Jira, "OTHER"));
        let obs = scope_for_forge(&config, &shared, ForgeKind::Obs);
        assert!(obs.admits("devel:foo/foo"));
        assert!(obs.admits("FACTORY"));
        let github = scope_for_forge(&config, &shared, ForgeKind::GitHub);
        assert!(github.admits("owner/repo"));
        let bugwarden = scope_for_forge(&config, &shared, ForgeKind::Bugwarden);
        assert!(bugwarden.admits("product/component"));
        let redmine = scope_for_forge(&config, &shared, ForgeKind::Redmine);
        assert!(redmine.admits("openSUSE Factory"));
    }

    #[test]
    fn scope_for_forge_empty_listed_list_admits_nothing() {
        // A Listed scope with an empty list admits nothing —
        // the poll scope and the ingest admission agree, so an empty
        // jira_projects cannot poll broad while ingest drops.
        let config = Config::default();
        let shared = watch_scope(&config);
        let jira = scope_for_forge(&config, &shared, ForgeKind::Jira);
        assert!(jira.repositories.is_empty());
        assert!(!jira.admits("FACTORY"));
        assert!(!jira.admits("OTHER"));
        assert!(!jira.admits(""));
        assert!(!config.admits_target(ForgeKind::Jira, "FACTORY"));
        assert!(!config.admits_target(ForgeKind::Jira, "OTHER"));
        assert!(!config.admits_target(ForgeKind::Jira, ""));
    }

    /// Temp queue path for the poll tests, unique per thread.
    /// Shares the construction with `queue::tests::tmp_path` (pid +
    /// thread id + counter + clock) via `queue::unique_tmp_path`,
    /// keeping the `poll-<name>` label.
    fn tmp_poll_path(name: &str) -> String {
        crate::queue::unique_tmp_path(&format!("poll-{name}"))
    }

    #[test]
    fn poll_and_ingest_with_tokens_polls_configured_forges() {
        // The tokens are passed in explicitly, so the covered path
        // never depends on ambient environment: with tokens, both
        // forges poll live off the fake and their items ingest.
        let (config, http) = token_poll_fixture();
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("tokens-live");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(true);
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &token_map("github.com", "tok-github"),
            &token_map("gitlab.com", "tok-gitlab"),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.polled_forges, 2);
        assert_eq!(summary.skipped_not_configured, 0);
        assert_eq!(summary.items, 2);
        assert_eq!(summary.upserted, 2);
        assert_eq!(summary.marked_terminal, 0);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn poll_and_ingest_keeps_gitlab_record_open_when_a_row_has_no_path() {
        // A GitLab row that lost its references carries no
        // derivable project path, so the ingest cannot key it:
        // its poll reports truncated, the forge never enters the
        // complete set, and the sweep never runs on it — the
        // record the row belongs to stays open.
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("gitlab-no-path");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = live();
        let (config, http) = token_poll_fixture();
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &token_map("github.com", "tok-github"),
            &token_map("gitlab.com", "tok-gitlab"),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.upserted, 2);
        // The second cycle lists the same merge request without
        // its references: the row enters the poll with an empty
        // target and no key.
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "octocat"}"#)
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            .with(
                "https://gitlab.com/api/v4/user",
                r#"{"username": "octocat"}"#,
            )
            .with(
                "https://gitlab.com/api/v4/merge_requests?state=opened&scope=all&per_page=100",
                r#"[{"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": []}]"#,
            );
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &token_map("github.com", "tok-github"),
            &token_map("gitlab.com", "tok-gitlab"),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.polled_forges, 2);
        // The empty-target row is dropped by the poll before
        // counting, so only the GitHub item arrives; the GitLab
        // poll still reports truncated, and the truncation — not
        // the dropped row — is what blocks the sweep.
        assert_eq!(summary.items, 1);
        assert_eq!(summary.truncated_forges, 1);
        assert_eq!(summary.skipped_unknown, 0);
        assert_eq!(summary.skipped_out_of_scope, 0);
        assert_eq!(summary.upserted, 0);
        assert_eq!(summary.updated, 1);
        assert_eq!(summary.marked_terminal, 0);
        let review = ReviewQueue::new(&mut queue);
        assert_eq!(
            review
                .record("gitlab.com", "gitlab:group/project!7")
                .unwrap()
                .status,
            "open"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn poll_and_ingest_ingests_bugs_with_packages_list_configured() {
        // The OBS package list never filters bugs: the core passes
        // the broad scope to bugwarden (the quicksearch is the bug
        // scope), and the ingest applies only the exclusions check
        // on the component name — so a bug ingests even with a
        // packages list configured.
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("bug-packages");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = live();
        let config = load_config_text(
            "forges:\n  - bugwarden\nbugzilla_search: product:openSUSE Tumbleweed\nbugzilla_assignees:\n  - alice@example.com\npackages:\n  - openSUSE:Factory/somepkg\n",
        )
        .unwrap();
        let http = FakeHttpClient::new().with(
            "https://bugzilla.opensuse.org/rest/bug?quicksearch=product%3AopenSUSE%20Tumbleweed&include_fields=id,summary,status,creator,assigned_to,product,component&bug_status=UNCONFIRMED,CONFIRMED,IN_PROGRESS,REOPENED&limit=101&assigned_to=alice%40example.com",
            r#"{"bugs": [{"id": 1234567, "summary": "crash in foo", "status": "CONFIRMED", "creator": "reporter@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"}]}"#,
        );
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.polled_forges, 1);
        assert_eq!(summary.items, 1);
        assert_eq!(summary.upserted, 1);
        assert_eq!(summary.skipped_out_of_scope, 0);
        let review = ReviewQueue::new(&mut queue);
        let stored = review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap();
        assert_eq!(stored.backend, "bugwarden");
        assert_eq!(stored.title, "crash in foo");
        assert_eq!(stored.author, "reporter@example.com");
        assert_eq!(stored.status, "open");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn poll_and_ingest_retires_bug_a_complete_bugwarden_poll_no_longer_lists() {
        // End-to-end retirement through the sweep leg: cycle 1
        // delivers the bug, cycle 2 delivers a complete bugwarden
        // poll without it (the bug closed, so the open-statuses
        // poll never lists it) -- the sweep marks its record
        // terminal. The re-check arm is covered through the
        // tested seam instead:
        // discover_folds_in_the_bugwarden_recheck_report.
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = format!(
            "{}/freshcrab-test-poll-bug-retire-{}.json",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        );
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = live();
        let config = load_config_text(
            "forges:\n  - bugwarden\nbugzilla_search: product:openSUSE Tumbleweed\nbugzilla_assignees:\n  - alice@example.com\n",
        )
        .unwrap();
        let url = "https://bugzilla.opensuse.org/rest/bug?quicksearch=product%3AopenSUSE%20Tumbleweed&include_fields=id,summary,status,creator,assigned_to,product,component&bug_status=UNCONFIRMED,CONFIRMED,IN_PROGRESS,REOPENED&limit=101&assigned_to=alice%40example.com";
        let http = FakeHttpClient::new().with(
            url,
            r#"{"bugs": [{"id": 1234567, "summary": "crash in foo", "status": "CONFIRMED", "creator": "reporter@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"}]}"#,
        );
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.upserted, 1);
        assert_eq!(summary.marked_terminal, 0);
        // Cycle 2: the bug closed, so the complete poll no longer lists it.
        let http = FakeHttpClient::new().with(url, r#"{"bugs": []}"#);
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.marked_terminal, 1);
        let review = ReviewQueue::new(&mut queue);
        assert_eq!(
            review
                .record("bugzilla.opensuse.org", "bugzilla:1234567")
                .unwrap()
                .status,
            "terminal"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn poll_and_ingest_with_tokens_skips_unconfigured_forges() {
        // Without tokens both forges read unconfigured and poll
        // nothing.
        let (config, http) = token_poll_fixture();
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("tokens-inert");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(true);
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.polled_forges, 0);
        assert_eq!(summary.skipped_not_configured, 2);
        assert_eq!(summary.items, 0);
        assert_eq!(summary.upserted, 0);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    /// The Jira search URL the configured source requests, from the
    /// one shared JQL definition: a wiring that rebuilt the shape
    /// would request a different URL and fail here.
    fn jira_search_url() -> String {
        "https://example.atlassian.net/rest/api/3/search/jql?jql=%28issuetype%20%3D%20Bug%29%20AND%20project%20IN%20%28FACTORY%29%20AND%20statusCategory%20%21%3D%20Done%20AND%20assignee%20IN%20%28%22557058%3Af14b7e17-b5c0-4a14-bbae-37296b8c50a0%22%29&fields=key,summary,status,assignee,reporter,project,issuetype&maxResults=100"
            .to_string()
    }

    /// One Jira issue in the search answer, in the shape the poll
    /// maps: the key, an open status, the configured assignee and
    /// project.
    fn jira_search_body() -> String {
        r#"{"issues": [{"key": "FACTORY-1", "fields": {"summary": "summary of FACTORY-1", "status": {"name": "Open", "statusCategory": {"key": "new"}}, "assignee": {"accountId": "557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0", "displayName": "Ann Assignee"}, "reporter": {"accountId": "reporter-id", "displayName": "Rex Porter"}, "project": {"key": "FACTORY"}, "issuetype": {"name": "Bug"}}}], "isLast": true}"#.to_string()
    }

    /// The configured Jira selection, as a config text: the base
    /// fragment, the assignee accountIds, the project keys, and the
    /// instance base URL.
    fn jira_config_text() -> &'static str {
        "forges:\n  - jira\njira_search: issuetype = Bug\njira_assignees:\n  - 557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\njira_projects:\n  - FACTORY\njira_base_url: https://example.atlassian.net\n"
    }

    /// The (`JIRA_USER`, `JIRA_TOKEN`) pair the wiring passes
    /// through to the source.
    fn jira_test_credentials() -> Option<(String, String)> {
        Some(("jira@example.com".to_string(), "api-token".to_string()))
    }

    #[test]
    fn jira_credentials_from_needs_the_full_pair() {
        // A half-configured pair reads as no credential: only the
        // full (`JIRA_USER`, `JIRA_TOKEN`) pair authenticates, so
        // a source with one half missing reports NotConfigured
        // instead of polling with a missing half.
        assert_eq!(
            crate::sources::jira::jira_credentials_from(
                Some("jira@example.com".to_string()),
                Some("api-token".to_string())
            ),
            Some(("jira@example.com".to_string(), "api-token".to_string()))
        );
        assert_eq!(
            crate::sources::jira::jira_credentials_from(Some("jira@example.com".to_string()), None),
            None
        );
        assert_eq!(
            crate::sources::jira::jira_credentials_from(None, Some("api-token".to_string())),
            None
        );
        assert_eq!(
            crate::sources::jira::jira_credentials_from(None, None),
            None
        );
    }

    #[test]
    fn poll_and_ingest_with_tokens_polls_jira_when_configured() {
        // The credentials pass through to the source: the poll
        // reads through Basic auth (never a plain GET) off the
        // fake, and the Jira arm polls live. The item is ingested:
        // its target is the project key, which names no package,
        // so the ingest scope gate admits it on the Jira arm
        // (a configured `jira_projects` key), not the shared
        // repository check — and the record carries the Jira base
        // URL, so its browse link resolves.
        let config = load_config_text(jira_config_text()).unwrap();
        let http = FakeHttpClient::new().with(&jira_search_url(), &jira_search_body());
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("jira-live");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = live();
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &HostTokens::new(),
            &HostTokens::new(),
            jira_test_credentials(),
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.polled_forges, 1);
        assert_eq!(summary.items, 1);
        assert_eq!(summary.skipped_out_of_scope, 0);
        assert_eq!(summary.upserted, 1);
        assert!(http.gets().is_empty());
        assert_eq!(http.authed_gets(), vec![jira_search_url()]);
        let review = ReviewQueue::new(&mut queue);
        let record = review
            .record("jira", "jira:FACTORY-1")
            .expect("polled Jira issue ingested");
        assert_eq!(record.instance_url, "https://example.atlassian.net");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn poll_and_ingest_with_tokens_jira_without_credentials_is_inert() {
        // Without the credential the Jira arm registers inert:
        // nothing is polled, and the poll report names the gap.
        let config = load_config_text(jira_config_text()).unwrap();
        let http = FakeHttpClient::new();
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("jira-inert");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = live();
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.polled_forges, 0);
        assert_eq!(summary.skipped_not_configured, 1);
        assert_eq!(summary.items, 0);
        assert!(http.authed_gets().is_empty());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn auth_breaker_trip_latches_the_shared_broker_state() {
        // The breaker latch is daemon-shared for brokers: a trip
        // latches the shared state every running broker
        // checks before presenting, a clear releases it, and
        // a restored trip latches on sharing.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state.clone());
        assert!(!state.auth_latched());
        breaker.trip(1000, FP, "rejected".to_string());
        assert!(state.auth_latched());
        let snapshot = breaker.latch_snapshot();
        assert!(breaker.clear_proved(snapshot));
        assert!(!state.auth_latched());
        breaker.trip(2000, FP, "rejected".to_string());
        let restored_state = Arc::new(crate::worker_broker::BrokerState::default());
        breaker.set_broker_state(restored_state.clone());
        assert!(restored_state.auth_latched());
    }

    #[test]
    fn dry_drain_hold_save_failure_holds_flip_until_saved() {
        // The hold must persist before the dry gate turns:
        // a failed save holds the flip, the retry saves even
        // though the drain then counts zero newly held, and
        // only then may the flip proceed.
        let dir = crate::test_support::test_tempdir().unwrap();
        let store = dir.path().join("queue.json");
        let path = store.to_str().unwrap();
        let live = DryRun::new(false);
        let mut queue = Queue::open(path).unwrap();
        let mut entry = crate::queue::QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &crate::target::Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        entry.pending_filing = Some(crate::queue::PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:alice:branches:devel:languages:python".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: "Update foo to 2.0".to_string(),
            changes_entry: String::new(),
            cves: Vec::new(),
            tree: "a".repeat(64),
            identity: Default::default(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        });
        queue
            .add(entry, crate::queue::DedupChecks::none(), &live)
            .unwrap();
        queue.save(&live).unwrap();
        // Break the store: the save cannot land.
        std::fs::remove_file(&store).unwrap();
        std::fs::create_dir(&store).unwrap();
        assert!(
            !persist_dry_drain_hold(&mut queue, &live, None, false),
            "flip proceeded on an unsaved hold"
        );
        assert!(queue.find("foo").unwrap().testing, "hold stands in memory");
        assert!(
            !persist_dry_drain_hold(&mut queue, &live, None, true),
            "retry proceeded while the store still fails"
        );
        std::fs::remove_dir(&store).unwrap();
        assert!(
            persist_dry_drain_hold(&mut queue, &live, None, true),
            "retry did not save the standing hold"
        );
        let saved = std::fs::read_to_string(&store).unwrap();
        assert!(saved.contains("\"testing\": true"), "{saved}");
    }

    #[test]
    fn cycle_clamp_publishes_restriction_before_drain_hold_save() {
        // The daemon clamps the boundary at cycle start, then
        // filing-alias lookup and drain-hold persistence run
        // before the cycle gate reset: the restriction must
        // bind running brokers from the clamp, through a
        // paused/failed drain-hold save, and survive the
        // reset storing a stale live cycle gate.
        let live = Config {
            dry_run: false,
            report_only: false,
            kill_switch: false,
            testing: false,
            ..Config::default()
        };
        let boundary = SharedModeBoundary::new(&live, None, None);
        let state = Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let mut current = live.clone();
        let reloaded = Config {
            dry_run: true,
            ..live.clone()
        };
        assert!(clamp_cycle_config(
            &boundary,
            &state,
            &mut current,
            Ok(reloaded)
        ));
        assert!(current.dry_run);
        assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
        // The drain-hold save cannot land (store is a
        // directory): the flip holds, and the broker gate
        // stays restricted while it retries.
        let dir = crate::test_support::test_tempdir().unwrap();
        let store = dir.path().join("queue.json");
        let mut queue = Queue::open(store.to_str().unwrap()).unwrap();
        queue.save(&DryRun::new(false)).unwrap();
        std::fs::remove_file(&store).unwrap();
        std::fs::create_dir(&store).unwrap();
        assert!(!persist_dry_drain_hold(
            &mut queue,
            &DryRun::new(false),
            None,
            true
        ));
        assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
        state.set_gate(crate::live_gate::LiveGate::Live);
        assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
        // A failed reload enforces the ratcheted boundary on
        // the last good config and publishes it the same way.
        let dry_boundary = SharedModeBoundary::new(
            &Config {
                dry_run: true,
                ..live.clone()
            },
            None,
            None,
        );
        let state = Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let mut current = live;
        assert!(!clamp_cycle_config(
            &dry_boundary,
            &state,
            &mut current,
            Err(crate::config::ConfigError("broken".into()))
        ));
        assert!(current.dry_run);
        assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
    }

    #[test]
    fn repology_prefetch_attempt_gate_success_failure_panic() {
        // The prefetch gate is the shared mode boundary,
        // checked before every attempt including the first:
        // dry over live and kill pause with no download, dry
        // over shadow downloads into the shadow, a flip an
        // API reload ratchets binds the next attempt without
        // a daemon cycle publishing it, and failure/panic
        // back off longer than the success recheck.
        use crate::collectors::repology::dump_for_state_dir;
        use crate::collectors::repology_dump::{
            DUMP_BASE_URL, DUMP_LATEST_FILE, PREFETCH_FAILURE_BACKOFF, PREFETCH_RECHECK_INTERVAL,
        };
        let sql = "COPY repology.packages (repo, family, subrepo, name, effname, version, origversion, versionclass, maintainers, category, comment, homepage, licenses, downloads, flags, shadow, verfixed, flavors, extrafields) FROM stdin;\ndebian\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\nfedora\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\n\\.\n";
        let body = zstd::stream::encode_all(sql.as_bytes(), 3).unwrap();
        let dump_url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let boundary = |dry_run: bool, kill_switch: bool| {
            SharedModeBoundary::new(
                &Config {
                    dry_run,
                    kill_switch,
                    report_only: false,
                    testing: false,
                    ..Config::default()
                },
                None,
                None,
            )
        };
        // Dry over live pauses the first attempt: no
        // download into the live namespace.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new().with_bytes(&dump_url, 200, body.clone());
        let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
        let (attempt, sleep) = repology_prefetch_attempt(
            &dump.prefetch_handle(),
            &http,
            &boundary(true, false),
            false,
        );
        assert_eq!(attempt, PrefetchAttempt::Paused);
        assert_eq!(sleep, PREFETCH_RECHECK_INTERVAL);
        assert_eq!(http.gets().len(), 0);
        assert!(!dir.path().join("repology-dump.sql.zst").exists());
        // Live over live succeeds and rechecks; the second
        // attempt reads the warmed map with no new download.
        let live_boundary = boundary(false, false);
        let (attempt, sleep) =
            repology_prefetch_attempt(&dump.prefetch_handle(), &http, &live_boundary, false);
        assert_eq!(attempt, PrefetchAttempt::Succeeded);
        assert_eq!(sleep, PREFETCH_RECHECK_INTERVAL);
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        let (attempt, _) =
            repology_prefetch_attempt(&dump.prefetch_handle(), &http, &live_boundary, false);
        assert_eq!(attempt, PrefetchAttempt::Succeeded);
        assert_eq!(http.gets().len(), 1);
        // An API-side reload ratcheting dry binds the next
        // attempt at once, with no cycle gate publish.
        let api_boundary = live_boundary.clone();
        let mut reloaded = Config {
            dry_run: true,
            report_only: false,
            kill_switch: false,
            testing: false,
            ..Config::default()
        };
        api_boundary.clamp_reload(&mut reloaded);
        let (attempt, _) =
            repology_prefetch_attempt(&dump.prefetch_handle(), &http, &live_boundary, false);
        assert_eq!(attempt, PrefetchAttempt::Paused);
        assert_eq!(http.gets().len(), 1);
        // Dry over shadow downloads into the shadow only;
        // the kill switch pauses even there.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new().with_bytes(&dump_url, 200, body.clone());
        let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), true);
        let (attempt, _) =
            repology_prefetch_attempt(&dump.prefetch_handle(), &http, &boundary(true, true), true);
        assert_eq!(attempt, PrefetchAttempt::Paused);
        assert_eq!(http.gets().len(), 0);
        let (attempt, _) =
            repology_prefetch_attempt(&dump.prefetch_handle(), &http, &boundary(true, false), true);
        assert_eq!(attempt, PrefetchAttempt::Succeeded);
        assert!(
            dir.path()
                .join("repology.dry-run")
                .join("repology-dump.sql.zst")
                .exists()
        );
        assert!(!dir.path().join("repology-dump.sql.zst").exists());
        // A failed attempt backs off longer than a recheck.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new();
        let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
        let (attempt, sleep) = repology_prefetch_attempt(
            &dump.prefetch_handle(),
            &http,
            &boundary(false, false),
            false,
        );
        assert_eq!(attempt, PrefetchAttempt::Failed);
        assert_eq!(sleep, PREFETCH_FAILURE_BACKOFF);
        // A panicking attempt is caught and backs off the
        // same way; the thread loop survives it.
        struct PanicHttp;
        impl crate::http::HttpClient for PanicHttp {
            fn get(&self, _url: &str) -> Result<String, crate::http::HttpError> {
                panic!("boom")
            }
            fn post(
                &self,
                _url: &str,
                _body: &str,
                _auth: Option<(&str, &str)>,
            ) -> Result<String, crate::http::HttpError> {
                panic!("boom")
            }
            fn get_stream(
                &self,
                _url: &str,
                _range_from: Option<u64>,
            ) -> Result<crate::http::StreamedGet, crate::http::HttpError> {
                panic!("boom")
            }
        }
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new();
        let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
        let (attempt, sleep) = repology_prefetch_attempt(
            &dump.prefetch_handle(),
            &PanicHttp,
            &boundary(false, false),
            false,
        );
        assert_eq!(attempt, PrefetchAttempt::Failed);
        assert_eq!(sleep, PREFETCH_FAILURE_BACKOFF);
    }

    #[test]
    fn repology_prefetch_spawn_failure_leaves_lookups_deferred() {
        // A spawn failure is reported, not fatal: the daemon
        // runs with Repology deferred and never downloads
        // in-cycle.
        use crate::collectors::repology::dump_for_state_dir;
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new();
        let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
        let boundary = SharedModeBoundary::new(
            &Config {
                dry_run: false,
                kill_switch: false,
                report_only: false,
                testing: false,
                ..Config::default()
            },
            None,
            None,
        );
        let spawned =
            spawn_repology_dump_prefetch_with(dump.prefetch_handle(), boundary, false, |_run| {
                Err(std::io::Error::other("no threads"))
            });
        assert!(!spawned);
        let err = dump.lookup("tmux").unwrap_err();
        assert!(err.to_string().contains("deferred"), "{err}");
        assert_eq!(http.gets().len(), 0);
    }

    #[test]
    fn broker_auth_latch_trips_the_breaker_on_sync() {
        // A broker thread latching the shared state stops
        // daemon stages at the next sync point; a tripped
        // breaker's probe stands, and clearing releases both.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state.clone());
        state.trip_auth_latch();
        breaker.sync_broker_auth_latch(
            &state,
            1000,
            FP,
            crate::worker_broker::GenerationStamp::UNPUBLISHED,
        );
        assert!(breaker.is_tripped());
        assert!(breaker.blocks(1000, FP).is_some());
        let snapshot = breaker.latch_snapshot();
        assert!(breaker.clear_proved(snapshot));
        assert!(!state.auth_latched());
        assert!(!breaker.is_tripped());
    }

    #[test]
    fn broker_auth_latch_rotation_before_sync_keeps_the_probe() {
        // The broker rejected the old credential; the
        // credential rotated before the next cycle. The
        // cycle publishes the rotated generation before its
        // sync, releasing the latch bound to the rejected
        // generation instead of tripping the breaker on the
        // new fingerprint and blocking its probe.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state.clone());
        state.set_credential_generation(FP, None);
        state.trip_auth_latch();
        assert!(state.auth_latched());
        let stamp = state.set_credential_generation(FP_OTHER, None);
        breaker.sync_broker_auth_latch(&state, 1000, FP_OTHER, stamp);
        assert!(!breaker.is_tripped(), "rotated credential charged");
        assert!(breaker.blocks(1000, FP_OTHER).is_none());
        assert!(!state.auth_latched(), "stale latch stands");
        // The same generation still trips on sync.
        state.trip_auth_latch();
        breaker.sync_broker_auth_latch(&state, 1000, FP_OTHER, stamp);
        assert!(breaker.is_tripped());
        assert!(breaker.blocks(1000, FP_OTHER).is_some());
        // A rotation after the trip permits the probe and
        // the latch no longer refuses the new generation.
        state.set_credential_generation(FP, None);
        assert!(!state.auth_latched());
        assert!(breaker.blocks(1000, FP).is_none());
    }

    #[test]
    fn broker_auth_latch_current_rejection_replaces_stale_trip() {
        // The breaker tripped on A, the credential rotated to
        // B, and B was rejected before the sync: the stale A
        // trip must not swallow B's rejection — `blocks` for B
        // reads the stored fingerprint, so an A trip left
        // standing would present the refused B again.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state.clone());
        state.set_credential_generation(FP, None);
        breaker.trip(1000, FP, "obs rejected".to_string());
        let stamp = state.set_credential_generation(FP_OTHER, None);
        state.trip_auth_latch();
        breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
        assert_eq!(breaker.tripped_fingerprint(), Some(FP_OTHER));
        assert!(
            breaker.blocks(2000, FP_OTHER).is_some(),
            "current-generation rejection ignored behind a stale trip"
        );
    }

    #[test]
    fn broker_auth_latch_late_stale_rejection_keeps_current_latch() {
        // A late rejection bound to the rotated-away
        // generation arrives after the current generation's
        // rejection latched: it must not erase the current
        // refusal, or the sync releases the stale latch and
        // the refused credential is presented again.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state.clone());
        let stamp = state.set_credential_generation(FP_OTHER, None);
        state.trip_auth_latch_for(Some(FP_OTHER));
        state.trip_auth_latch_for(Some(FP));
        assert!(state.auth_latched(), "current latch erased by a stale one");
        breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
        assert!(
            breaker.blocks(2000, FP_OTHER).is_some(),
            "current-generation rejection erased by a late stale rejection"
        );
    }

    #[test]
    fn broker_auth_latch_sync_does_not_refresh_unchanged_trip() {
        // Re-syncing the same rejection must not re-arm the
        // probe interval: the trip stands from its first
        // sync, so the probe still opens one interval after
        // it, not one interval after the latest sync.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state.clone());
        let stamp = state.set_credential_generation(FP, None);
        state.trip_auth_latch();
        breaker.sync_broker_auth_latch(&state, 1000, FP, stamp);
        breaker.sync_broker_auth_latch(&state, 1000 + AUTH_BREAKER_PROBE_SECONDS - 1, FP, stamp);
        assert!(
            breaker
                .blocks(1000 + AUTH_BREAKER_PROBE_SECONDS, FP)
                .is_none(),
            "unchanged trip refreshed by a later sync"
        );
    }

    #[test]
    fn broker_auth_latch_sync_binds_the_supplied_state() {
        // The sync reads the latch from the supplied state, so
        // the trip it causes must judge that same state's
        // epoch: a breaker never bound to the state (the test
        // cycle wrapper's fresh state) must not treat the same
        // rejection as new on every sync and refresh the probe
        // interval each time.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        let stamp = state.set_credential_generation(FP, None);
        state.trip_auth_latch();
        breaker.sync_broker_auth_latch(&state, 1000, FP, stamp);
        breaker.sync_broker_auth_latch(&state, 1000 + AUTH_BREAKER_PROBE_SECONDS - 1, FP, stamp);
        assert!(
            breaker
                .blocks(1000 + AUTH_BREAKER_PROBE_SECONDS, FP)
                .is_none(),
            "same rejection retripped on the second sync"
        );
        // The supplied state is the bound state: the probe
        // snapshot and clear judge its latch.
        let snapshot = breaker.latch_snapshot();
        assert!(snapshot.is_some(), "sync left the state unbound");
        assert!(breaker.clear_proved(snapshot));
        assert!(!state.auth_latched());
    }

    #[test]
    fn broker_auth_latch_sync_to_other_state_judges_its_standing_rejection() {
        // Binding the supplied state must not mirror the
        // tripped fingerprint over a rejection already
        // standing there: that rejection is new evidence and
        // re-arms the probe interval, even on the fingerprint
        // the breaker already tripped on.
        let bound = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(bound.clone());
        breaker.trip(1000, FP, "rejected".to_string());
        let supplied = Arc::new(crate::worker_broker::BrokerState::default());
        let stamp = supplied.set_credential_generation(FP, None);
        supplied.trip_auth_latch();
        let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
        breaker.sync_broker_auth_latch(&supplied, probe_at, FP, stamp);
        assert!(
            breaker.blocks(probe_at, FP).is_some(),
            "fresh rejection on the supplied state swallowed by the bind mirror"
        );
        // The same rejection synced again does not refresh.
        breaker.sync_broker_auth_latch(
            &supplied,
            probe_at + AUTH_BREAKER_PROBE_SECONDS - 1,
            FP,
            stamp,
        );
        assert!(
            breaker
                .blocks(probe_at + AUTH_BREAKER_PROBE_SECONDS, FP)
                .is_none(),
            "unchanged rejection refreshed by a later sync"
        );
    }

    #[test]
    fn broker_auth_latch_sync_never_downgrades_an_unknown_latch() {
        // An unknown-generation latch on the supplied state
        // fails closed against every generation: neither the
        // bind nor the sync trip may rebind it to the current
        // fingerprint, or a rotation would release it.
        let supplied = Arc::new(crate::worker_broker::BrokerState::default());
        let stamp = supplied.set_credential_generation(FP, None);
        supplied.trip_auth_latch_for(None);
        let mut breaker = AuthBreaker::default();
        breaker.trip(1000, FP, "rejected".to_string());
        breaker.sync_broker_auth_latch(&supplied, 1000, FP, stamp);
        assert!(supplied.auth_latched());
        supplied.set_credential_generation(FP_OTHER, None);
        assert!(
            supplied.auth_latched(),
            "unknown latch downgraded to the old fingerprint and released by rotation"
        );
        breaker.sync_broker_auth_latch(&supplied, 2000, FP_OTHER, stamp);
        assert!(
            breaker.blocks(2000, FP_OTHER).is_some(),
            "unknown latch did not trip the breaker on the rotated credential"
        );
    }

    #[test]
    fn broker_auth_latch_mirror_after_rotation_is_epoch_stable() {
        // The breaker tripped on FP and the credential
        // rotated: syncing the rotated fingerprint releases
        // the FP latch and must not mirror FP back on every
        // sync (stale-release, re-mirror, epoch churn). The
        // epoch stands across unchanged syncs, and rotating
        // back mirrors FP without refreshing the trip.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state.clone());
        state.set_credential_generation(FP, None);
        breaker.trip(1000, FP, "rejected".to_string());
        let stamp = state.set_credential_generation(FP_OTHER, None);
        breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
        assert!(!state.auth_latched());
        assert!(breaker.blocks(2000, FP_OTHER).is_none());
        let snapshot = state.auth_latch_snapshot();
        breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
        breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
        assert_eq!(
            state.auth_latch_snapshot(),
            snapshot,
            "unchanged syncs churned the latch epoch"
        );
        // Rotating back mirrors the tripped fingerprint at
        // that sync; the probe interval is not refreshed.
        let stamp = state.set_credential_generation(FP, None);
        let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
        breaker.sync_broker_auth_latch(&state, probe_at, FP, stamp);
        assert!(state.auth_latched(), "rotated-back credential not latched");
        assert!(
            breaker.blocks(probe_at, FP).is_none(),
            "mirror refreshed the trip"
        );
    }

    #[test]
    fn broker_auth_latch_mirror_over_stale_latch_does_not_refresh() {
        // The breaker tripped on FP; a stale latch bound to
        // the rotated-away generation stands in the state.
        // Syncing FP mirrors the trip over the stale latch:
        // the final latch refuses FP, and the mirror is the
        // breaker's own trip, so the probe interval is not
        // refreshed.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let stamp = state.set_credential_generation(FP, None);
        state.trip_auth_latch_for(Some(FP_OTHER));
        let mut breaker = AuthBreaker::default();
        breaker.trip(1000, FP, "rejected".to_string());
        let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
        breaker.sync_broker_auth_latch(&state, probe_at, FP, stamp);
        assert!(state.auth_latched(), "mirrored rejection not latched");
        assert!(
            breaker.blocks(probe_at, FP).is_none(),
            "mirror over a stale latch refreshed the trip"
        );
        // The mirrored epoch reads as seen on the next sync.
        breaker.sync_broker_auth_latch(
            &state,
            probe_at + AUTH_BREAKER_PROBE_SECONDS - 1,
            FP,
            stamp,
        );
        assert!(
            breaker
                .blocks(probe_at + AUTH_BREAKER_PROBE_SECONDS, FP)
                .is_none(),
            "mirrored rejection re-tripped on the next sync"
        );
    }

    #[test]
    fn broker_auth_latch_snapshot_from_other_state_clears_nothing() {
        // A snapshot carries its state's identity: syncing a
        // different state whose fresh rejection lands at a
        // coincident epoch must not let the old snapshot
        // clear it.
        let state_a = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state_a.clone());
        state_a.set_credential_generation(FP, None);
        breaker.trip(1000, FP, "rejected".to_string());
        let snapshot = breaker.latch_snapshot();
        let state_b = Arc::new(crate::worker_broker::BrokerState::default());
        let stamp = state_b.set_credential_generation(FP, None);
        state_b.trip_auth_latch();
        breaker.sync_broker_auth_latch(&state_b, 1000 + AUTH_BREAKER_PROBE_SECONDS, FP, stamp);
        assert!(
            !breaker.clear_proved(snapshot),
            "cross-state snapshot cleared the fresh rejection"
        );
        assert!(state_b.auth_latched());
        assert!(breaker.is_tripped());
    }

    #[test]
    fn broker_auth_latch_resetting_bound_state_keeps_seen_epoch() {
        // Re-setting the already-bound state is not a switch:
        // an unchanged rejection must not read as new at the
        // next sync and refresh the probe interval.
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state.clone());
        let stamp = state.set_credential_generation(FP, None);
        state.trip_auth_latch();
        breaker.sync_broker_auth_latch(&state, 1000, FP, stamp);
        breaker.set_broker_state(state.clone());
        let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
        breaker.sync_broker_auth_latch(&state, probe_at, FP, stamp);
        assert!(
            breaker.blocks(probe_at, FP).is_none(),
            "re-setting the bound state refreshed the trip"
        );
    }

    #[test]
    fn auth_breaker_blocks_same_credentials_until_probe_or_change() {
        let mut breaker = AuthBreaker::default();
        assert!(breaker.blocks(1_000, FP).is_none());
        breaker.trip(1_000, FP, "obs rejected".to_string());
        // Same credentials: blocked, reason surfaced.
        assert_eq!(breaker.blocks(1_060, FP), Some("obs rejected"));
        assert_eq!(
            breaker.blocks(1_000 + AUTH_BREAKER_PROBE_SECONDS - 1, FP),
            Some("obs rejected")
        );
        // Probe interval elapsed: one probe cycle allowed.
        assert!(
            breaker
                .blocks(1_000 + AUTH_BREAKER_PROBE_SECONDS, FP)
                .is_none()
        );
        // Changed credentials probe immediately.
        assert!(breaker.blocks(1_060, FP_OTHER).is_none());
        // A fresh rejection on the probe re-arms from the probe.
        breaker.trip(
            1_000 + AUTH_BREAKER_PROBE_SECONDS,
            FP,
            "still bad".to_string(),
        );
        assert_eq!(
            breaker.blocks(1_000 + AUTH_BREAKER_PROBE_SECONDS + 60, FP),
            Some("still bad")
        );
        // Success clears.
        let snapshot = breaker.latch_snapshot();
        assert!(breaker.clear_proved(snapshot));
        assert!(breaker.blocks(2_000, FP).is_none());
    }

    #[test]
    fn auth_breaker_probe_is_consumed_by_retrip() {
        let mut breaker = AuthBreaker::default();
        breaker.trip(0, FP, "bad".to_string());
        assert!(breaker.is_tripped());
        // Probe allowed after the interval, then consumed:
        assert!(breaker.blocks(AUTH_BREAKER_PROBE_SECONDS, FP).is_none());
        breaker.retrip(AUTH_BREAKER_PROBE_SECONDS, FP);
        assert_eq!(
            breaker.blocks(AUTH_BREAKER_PROBE_SECONDS + 60, FP),
            Some("bad")
        );
    }

    #[test]
    fn auth_breaker_probe_other_consumes_only_same_fingerprint() {
        let mut breaker = AuthBreaker::default();
        assert!(!breaker.probe_consumed_by_other(FP));
        breaker.trip(1000, FP, "rejected".to_string());
        assert!(breaker.probe_consumed_by_other(FP));
        // Rotated credentials: an Other failure never tested
        // them, so the probe is not consumed against them.
        assert!(!breaker.probe_consumed_by_other(FP_OTHER));
        assert!(breaker.blocks(1000, FP).is_some());
        assert!(breaker.blocks(1000, FP_OTHER).is_none());
    }

    #[test]
    fn auth_breaker_persists_across_restart() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        // Missing file: closed breaker.
        assert!(!AuthBreaker::load(&path, 1000, &|_| FP.to_string()).is_tripped());
        let mut breaker = AuthBreaker::default();
        breaker.trip(1000, FP, "rejected".to_string());
        breaker.save(&path).unwrap();
        let restored = AuthBreaker::load(&path, 1000, &|_| FP.to_string());
        assert!(restored.is_tripped());
        assert_eq!(restored.tripped_fingerprint(), Some(FP));
        // The saved state restored as-is: same salt, and no
        // quarantine a fail-safe load would have created.
        assert_eq!(restored.salt(), breaker.salt());
        assert!(
            !dir.path()
                .join("queue.json.auth-breaker.json.corrupt")
                .exists(),
            "valid persisted state must restore, not fail safe"
        );
        assert!(restored.blocks(1000, FP).is_some());
        assert!(
            restored
                .blocks(1000 + AUTH_BREAKER_PROBE_SECONDS, FP)
                .is_none()
        );
        // Clearing removes the state file.
        let mut restored = restored;
        let snapshot = restored.latch_snapshot();
        assert!(restored.clear_proved(snapshot));
        restored.save(&path).unwrap();
        assert!(!path.exists());
        assert!(!AuthBreaker::load(&path, 1000, &|_| FP.to_string()).is_tripped());
    }

    #[test]
    fn auth_breaker_dry_load_merges_live_trip_into_shadow_only() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue = dir.path().join("queue.json");
        let queue = queue.to_str().unwrap();
        let live_path = auth_breaker_state_path(queue);
        let shadow_path = crate::dry_run::shadow_path(&live_path);
        // Live tripped, no shadow yet: dry load adopts the trip
        // into the shadow file, live bytes untouched.
        let mut live = AuthBreaker::default();
        live.trip(1000, FP, "rejected".to_string());
        live.save(&live_path).unwrap();
        let live_bytes = std::fs::read(&live_path).unwrap();
        let (breaker, path) = AuthBreaker::load_for_mode(queue, true, 2000, &|_| FP.to_string());
        assert_eq!(path, shadow_path);
        assert!(breaker.blocks(2000, FP).is_some());
        assert!(shadow_path.exists());
        assert_eq!(std::fs::read(&live_path).unwrap(), live_bytes);
        // A later shadow trip for a different credential does
        // not discard the live trip for the current one.
        let mut shadow = AuthBreaker::default();
        shadow.trip(3000, FP_OTHER, "shadow rejected".to_string());
        shadow.save(&shadow_path).unwrap();
        let (breaker, _) = AuthBreaker::load_for_mode(queue, true, 4000, &|_| FP.to_string());
        assert_eq!(breaker.tripped_fingerprint(), Some(FP));
        // Later live trip for the current credential wins over
        // the older shadow trip for it.
        let mut shadow = AuthBreaker::default();
        shadow.trip(3000, FP, "shadow rejected".to_string());
        shadow.save(&shadow_path).unwrap();
        let mut live = AuthBreaker::default();
        live.trip(5000, FP, "rejected again".to_string());
        live.save(&live_path).unwrap();
        let (breaker, _) = AuthBreaker::load_for_mode(queue, true, 6000, &|_| FP.to_string());
        assert_eq!(breaker.tripped_fingerprint(), Some(FP));
        assert!(breaker.blocks(6000, FP).is_some());
    }

    #[test]
    fn auth_breaker_dry_load_current_credential_trip_beats_later_other() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue = dir.path().join("queue.json");
        let queue = queue.to_str().unwrap();
        let live_path = auth_breaker_state_path(queue);
        let shadow_path = crate::dry_run::shadow_path(&live_path);
        // Shadow tripped for the current credential; live later
        // tripped for a different one. Later-wins would discard
        // the current credential's trip and re-present it.
        let mut shadow = AuthBreaker::default();
        shadow.trip(1000, FP, "shadow rejected".to_string());
        shadow.save(&shadow_path).unwrap();
        let mut live = AuthBreaker::default();
        live.trip(2000, FP_OTHER, "live rejected".to_string());
        live.save(&live_path).unwrap();
        let (breaker, _) = AuthBreaker::load_for_mode(queue, true, 2500, &|_| FP.to_string());
        assert_eq!(breaker.tripped_fingerprint(), Some(FP));
        assert!(breaker.blocks(2500, FP).is_some());
    }

    #[test]
    fn auth_breaker_dry_load_corrupt_live_fails_safe_without_quarantining_live() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue = dir.path().join("queue.json");
        let queue = queue.to_str().unwrap();
        let live_path = auth_breaker_state_path(queue);
        std::fs::write(&live_path, "not json").unwrap();
        let (breaker, shadow_path) =
            AuthBreaker::load_for_mode(queue, true, 5000, &|_| FP.to_string());
        assert!(breaker.blocks(5000, FP).is_some());
        assert!(shadow_path.exists(), "fail-safe trip persists to shadow");
        // Live corrupt file untouched, no live quarantine.
        assert_eq!(std::fs::read_to_string(&live_path).unwrap(), "not json");
        assert!(
            !dir.path()
                .join("queue.json.auth-breaker.json.corrupt")
                .exists()
        );
    }

    #[test]
    fn auth_breaker_dry_load_corrupt_shadow_quarantines_shadow_only() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue = dir.path().join("queue.json");
        let queue = queue.to_str().unwrap();
        let live_path = auth_breaker_state_path(queue);
        let shadow_path = crate::dry_run::shadow_path(&live_path);
        std::fs::write(&shadow_path, "not json").unwrap();
        let (breaker, _) = AuthBreaker::load_for_mode(queue, true, 5000, &|_| FP.to_string());
        assert!(breaker.blocks(5000, FP).is_some());
        assert!(!live_path.exists(), "dry load never creates live state");
        let shadow_quarantine = dir
            .path()
            .join("queue.json.auth-breaker.json.dry-run.corrupt");
        assert_eq!(
            std::fs::read_to_string(&shadow_quarantine).unwrap(),
            "not json"
        );
    }

    #[test]
    fn poll_ok_with_noted_rejection_does_not_clear_breaker() {
        let _ = crate::error::take_auth_rejection();
        let mut breaker = AuthBreaker::default();
        breaker.trip(1000, FP, "rejected".to_string());
        crate::error::note_auth_rejection("enrichment rejected".to_string());
        let snapshot = breaker.latch_snapshot();
        clear_breaker_after_poll(&mut breaker, snapshot);
        assert!(breaker.is_tripped(), "poll Ok cleared a noted rejection");
        // The note survives for the pipeline auth stop.
        assert!(crate::error::auth_rejection_noted());
        let _ = crate::error::take_auth_rejection();
        let snapshot = breaker.latch_snapshot();
        clear_breaker_after_poll(&mut breaker, snapshot);
        assert!(!breaker.is_tripped());
    }

    #[test]
    fn poll_ok_does_not_clear_a_broker_latch_that_landed_during_the_poll() {
        // A broker rejection landing while the poll runs is
        // newer evidence than the poll: the poll success
        // clears only the rejection that stood before it, and
        // the boundary sync re-arms the breaker on the latch
        // instead of presenting the refused credential again
        // in the same cycle.
        let _ = crate::error::take_auth_rejection();
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut breaker = AuthBreaker::default();
        breaker.set_broker_state(state.clone());
        state.set_credential_generation(FP, None);
        breaker.trip(1000, FP, "rejected".to_string());
        let snapshot = breaker.latch_snapshot();
        // The broker presents the same credential during the
        // poll and is refused again.
        state.trip_auth_latch_for(Some(FP));
        clear_breaker_after_poll(&mut breaker, snapshot);
        assert!(
            state.auth_latched(),
            "poll Ok erased a broker latch that landed during the poll"
        );
        assert!(breaker.is_tripped(), "poll Ok cleared the breaker");
        let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
        breaker.sync_broker_auth_latch(
            &state,
            probe_at,
            FP,
            crate::worker_broker::GenerationStamp::UNPUBLISHED,
        );
        assert!(
            breaker.blocks(probe_at, FP).is_some(),
            "refused credential re-presented after the boundary sync"
        );
    }

    #[test]
    fn auth_breaker_malformed_state_fails_safe_and_quarantines() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        std::fs::write(&path, "not json").unwrap();
        let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        // Tripped for the current fingerprint, not open.
        assert!(breaker.blocks(5000, FP).is_some());
        // The rotten file is quarantined and a valid tripped
        // state written back: a restart loads tripped, never
        // closed-and-re-presenting.
        let quarantine = dir.path().join("queue.json.auth-breaker.json.corrupt");
        assert_eq!(std::fs::read_to_string(&quarantine).unwrap(), "not json");
        let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(restored.blocks(5000, FP).is_some());
        assert_eq!(restored.tripped_fingerprint(), Some(FP));
    }

    #[test]
    fn auth_breaker_interrupted_fail_safe_write_stays_blocked_on_restart() {
        // The interrupted-write boundary: the malformed state is
        // quarantined but the replacement write fails (full disk,
        // exit between the steps). The original must still be at
        // the state path, so a restart fails safe again instead
        // of seeing NotFound and re-presenting the same rejected
        // credentials with an open breaker.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        std::fs::write(&path, "not json").unwrap();
        crate::atomic::FAIL_RENAME.set(Some(path.clone()));
        let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(crate::atomic::FAIL_RENAME.take().is_none());
        assert!(breaker.blocks(5000, FP).is_some());
        // Restart after the failed replacement write: unchanged
        // credentials stay blocked.
        let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(
            restored.blocks(5000, FP).is_some(),
            "restart after an interrupted fail-safe write opened the breaker"
        );
        assert_eq!(restored.tripped_fingerprint(), Some(FP));
    }

    #[test]
    fn auth_breaker_orphan_quarantine_fails_safe_on_restart() {
        // A quarantine with no state file is the residue of a
        // fail-safe interrupted before the replacement landed
        // (or left by a version that renamed the original away):
        // restart must fail safe, never read it as a clear.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        let quarantine = dir.path().join("queue.json.auth-breaker.json.corrupt");
        std::fs::write(&quarantine, "not json").unwrap();
        let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(breaker.blocks(5000, FP).is_some());
        // The valid tripped state is written back, so the next
        // restart loads it directly and stays blocked.
        let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(restored.blocks(5000, FP).is_some());
        assert_eq!(restored.tripped_fingerprint(), Some(FP));
    }

    #[test]
    #[cfg(unix)]
    fn auth_breaker_dangling_symlink_state_fails_safe_on_restart() {
        // A dangling symlink at the state path reads as NotFound
        // through the link, but something is there: it must fail
        // safe like malformed state, never open the breaker and
        // re-present rejected credentials.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        std::os::unix::fs::symlink(dir.path().join("missing-target"), &path).unwrap();
        let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(breaker.blocks(5000, FP).is_some());
        assert_eq!(breaker.tripped_fingerprint(), Some(FP));
        // The valid tripped state replaces the symlink itself, so
        // a restart loads it directly and stays blocked.
        assert!(!path.symlink_metadata().unwrap().file_type().is_symlink());
        let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(restored.blocks(5000, FP).is_some());
        assert_eq!(restored.tripped_fingerprint(), Some(FP));
    }

    #[test]
    #[cfg(unix)]
    fn auth_breaker_dangling_symlink_quarantine_fails_safe_on_restart() {
        // The quarantine sibling of the dangling-symlink state:
        // a dangling symlink at the quarantine path is still a
        // quarantine, so a missing state beside it fails safe.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        let quarantine = dir.path().join("queue.json.auth-breaker.json.corrupt");
        std::os::unix::fs::symlink(dir.path().join("missing-target"), &quarantine).unwrap();
        let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(breaker.blocks(5000, FP).is_some());
        assert_eq!(breaker.tripped_fingerprint(), Some(FP));
    }

    #[test]
    fn auth_breaker_legitimate_clear_does_not_revive_quarantine() {
        // Clearing after a successful poll removes the quarantine
        // with the state: the orphan check must not revive a
        // breaker the credentials have since cleared.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        let quarantine = dir.path().join("queue.json.auth-breaker.json.corrupt");
        std::fs::write(&path, "not json").unwrap();
        let mut breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(quarantine.exists());
        let snapshot = breaker.latch_snapshot();
        assert!(breaker.clear_proved(snapshot));
        breaker.save(&path).unwrap();
        assert!(!path.exists());
        assert!(!quarantine.exists());
        assert!(!AuthBreaker::load(&path, 5000, &|_| FP.to_string()).is_tripped());
    }

    #[test]
    fn auth_breaker_unreadable_state_stays_blocked_on_restart() {
        // Unreadable, not malformed: a directory at the state
        // path cannot be copied to the quarantine nor replaced
        // by the atomic write, and it must still be there on
        // restart — renaming it away would leave NotFound and
        // an open breaker.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        std::fs::create_dir(&path).unwrap();
        let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(breaker.blocks(5000, FP).is_some());
        let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(restored.blocks(5000, FP).is_some());
    }

    #[test]
    fn auth_breaker_future_tripped_at_clamps_to_now() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        std::fs::write(
            &path,
            serde_json::json!({"tripped_at": 9_999_999_999u64, "fingerprint": FP, "salt": "000102030405060708090a0b0c0d0e0f"}).to_string(),
        )
        .unwrap();
        let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(breaker.blocks(5000, FP).is_some());
        // The saved state restored as-is (clamped, not
        // fail-safe): same salt, no quarantine.
        assert_eq!(breaker.tripped_fingerprint(), Some(FP));
        assert_eq!(
            breaker.salt(),
            &[0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        assert!(
            !dir.path()
                .join("queue.json.auth-breaker.json.corrupt")
                .exists(),
            "valid persisted state must restore, not fail safe"
        );
        // One probe interval from now, not from the future stamp.
        assert!(
            breaker
                .blocks(5000 + AUTH_BREAKER_PROBE_SECONDS - 1, FP)
                .is_some()
        );
        assert!(
            breaker
                .blocks(5000 + AUTH_BREAKER_PROBE_SECONDS, FP)
                .is_none()
        );
    }

    #[test]
    fn auth_breaker_save_failure_is_an_error() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("missing-dir").join("state.json");
        let mut breaker = AuthBreaker::default();
        breaker.trip(1000, FP, "rejected".to_string());
        assert!(breaker.save(&path).is_err());
    }

    #[test]
    fn credential_fingerprint_value_is_pinned() {
        // The fingerprint is persisted in the auth-breaker
        // state and compared across restarts and toolchain
        // upgrades, so its value for fixed inputs is pinned:
        // an algorithm or encoding change must be a deliberate
        // edit here, never a silent flip that makes a restored
        // breaker probe rejected credentials as if rotated.
        // The v3 domain separator is the deliberate break: v2
        // hashed every geectl variable by name, so a shadowed
        // scope's rotation flipped it; v3 hashes only the
        // winning credential's descriptor and source
        // variables. A tripped breaker probes once on upgrade,
        // like a probe-interval expiry.
        let vars = vec![
            (
                std::ffi::OsString::from("GEECTL_OBS_USERNAME"),
                std::ffi::OsString::from("alice"),
            ),
            (
                std::ffi::OsString::from("GITHUB_TOKEN"),
                std::ffi::OsString::from("tok-123"),
            ),
        ];
        let files = vec![
            None,
            Some(b"instance: obs\n".to_vec()),
            Some(b"forges:\n  - github\n".to_vec()),
        ];
        let salt: [u8; 16] = std::array::from_fn(|index| index as u8);
        assert_eq!(
            credential_fingerprint_of(&vars, &files, &salt),
            "d0ca145b1b40457e2ebd583e4ffc44346b724e7c2f02caf0a04a648a9b6e5e53"
        );
        // A different salt is a different fingerprint for the
        // same credentials: the persisted digest differs per
        // install.
        let other_salt: [u8; 16] = std::array::from_fn(|index| 0xffu8 - index as u8);
        assert_ne!(
            credential_fingerprint_of(&vars, &files, &salt),
            credential_fingerprint_of(&vars, &files, &other_salt)
        );
        // Field boundaries are unambiguous and a missing file
        // differs from an empty one.
        let split_a = vec![(
            std::ffi::OsString::from("GITHUB_TOKEN"),
            std::ffi::OsString::from("ab"),
        )];
        let split_b = vec![(
            std::ffi::OsString::from("GITHUB_TOKENa"),
            std::ffi::OsString::from("b"),
        )];
        assert_ne!(
            credential_fingerprint_of(&split_a, &[], &salt),
            credential_fingerprint_of(&split_b, &[], &salt)
        );
        assert_ne!(
            credential_fingerprint_of(&vars, &[None], &salt),
            credential_fingerprint_of(&vars, &[Some(Vec::new())], &salt)
        );
    }

    #[test]
    fn credential_fingerprint_tracks_selection_not_ui_writes() {
        // A priority/scope write (the UI mutations) must not flip
        // the fingerprint: only credential-relevant selection
        // does, or every UI write re-probes rejected credentials.
        let salt: [u8; 16] = std::array::from_fn(|index| 7u8 + index as u8);
        let base = load_config_text("forges:\n  - obs\n  - github\n").unwrap();
        let first = credential_fingerprint(&base, &salt);
        let ui_write = load_config_text(
            "forges:\n  - github\n  - obs\npackages:\n  - foo\nexclusions:\n  - bar\n\
             priority_overrides:\n  - foo:security\nconcurrency: 9\nkill_switch: true\n",
        )
        .unwrap();
        assert_eq!(first, credential_fingerprint(&ui_write, &salt));
        for changed in [
            "forges:\n  - obs:api.example.org\n  - github\n",
            "forges:\n  - obs\n",
            "forges:\n  - obs\n  - github\nmaintenance_gitea_host: pool\n",
            "forges:\n  - obs\n  - github\njira_base_url: https://example.atlassian.net\n",
            "forges:\n  - obs\n  - github\nredmine_base_url: https://progress.example.org\n",
        ] {
            let config = load_config_text(changed).unwrap();
            assert_ne!(first, credential_fingerprint(&config, &salt), "{changed}");
        }
    }

    #[test]
    fn credential_env_name_covers_every_credential_source() {
        for name in [
            "GITHUB_TOKEN",
            "GITHUB_TOKEN_GHE_EXAMPLE_COM",
            "GITLAB_TOKEN",
            "GITLAB_TOKEN_GITLAB_EXAMPLE_ORG",
            "JIRA_USER",
            "JIRA_TOKEN",
            "BUGZILLA_API_KEY",
            "REDMINE_API_KEY",
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "FRESHCRAB_DISCORD_WEBHOOK_URL",
            "FRESHCRAB_SLACK_WEBHOOK_URL",
        ] {
            assert!(is_credential_env_name(name), "{name}");
        }
        // Geectl names are selected by descriptor, never by
        // name: a shadowed scope's variable must not flip the
        // fingerprint.
        for name in [
            "PATH",
            "HOME",
            "GITHUB_TOKENIZER",
            "FRESHCRAB_DRY_RUN",
            "GEECTL_OBS_USERNAME",
            "GEECTL_OBS_PASSWORD_FILE",
            "GEECTL_GITEA_TOKEN",
        ] {
            assert!(!is_credential_env_name(name), "{name}");
        }
    }

    #[test]
    fn descriptor_fingerprint_bytes_track_scope_form_and_source() {
        // The descriptor identity flips the fingerprint on a
        // scope, form, or source change, and is stable for the
        // same descriptor.
        let basic = test_descriptor(
            geectl::auth::CredentialForm::ObsBasic,
            "GEECTL_OBS_PASSWORD",
            geectl::auth::CredentialScope::Plain,
        );
        let bytes =
            descriptor_fingerprint_bytes("obs", "default", "https://api.opensuse.org", &basic);
        assert_eq!(
            bytes,
            descriptor_fingerprint_bytes("obs", "default", "https://api.opensuse.org", &basic)
        );
        let bearer = test_descriptor(
            geectl::auth::CredentialForm::ObsBearer,
            "GEECTL_OBS_APIKEY",
            geectl::auth::CredentialScope::Plain,
        );
        assert_ne!(
            bytes,
            descriptor_fingerprint_bytes("obs", "default", "https://api.opensuse.org", &bearer)
        );
        let alias_basic = test_descriptor(
            geectl::auth::CredentialForm::ObsBasic,
            "GEECTL_OBS_PASSWORD_SUSE",
            geectl::auth::CredentialScope::Alias("suse".to_string()),
        );
        assert_ne!(
            bytes,
            descriptor_fingerprint_bytes("obs", "suse", "https://api.suse.example", &alias_basic)
        );
    }

    #[test]
    fn descriptor_file_fingerprint_inputs_hash_the_companion_private_key() {
        // A public-key file signs with its companion private
        // key (or the agent): adding or replacing the companion
        // with the same `.pub` file must flip the fingerprint
        // inputs, or a tripped breaker never re-probes that
        // rotation. Absent companion reads `None`, so existence
        // flips it too.
        let dir = crate::test_support::test_tempdir().unwrap();
        let public = dir.path().join("obs-key.pub");
        std::fs::write(&public, "ssh-ed25519 AAAA alice@host\n").unwrap();
        let descriptor: ResolvedCredential = serde_json::from_value(serde_json::json!({
            "version": 1,
            "effective_scope": "plain",
            "winning_form": "obs-signature",
            "source_var": {"name": "GEECTL_OBS_SSH_KEY", "origin": "caller-supplied"},
            "username_var": {"name": "GEECTL_OBS_USERNAME", "origin": "caller-supplied"},
            "file_path": public.to_str().unwrap(),
            "key_fingerprint": null,
            "key_kind": "public-key-file",
        }))
        .unwrap();
        let absent = descriptor_file_fingerprint_inputs(&descriptor);
        assert_eq!(
            absent,
            vec![Some(b"ssh-ed25519 AAAA alice@host\n".to_vec()), None]
        );
        let companion = dir.path().join("obs-key");
        std::fs::write(&companion, "private-one").unwrap();
        let present = descriptor_file_fingerprint_inputs(&descriptor);
        assert_eq!(present[1], Some(b"private-one".to_vec()));
        assert_ne!(absent, present);
        std::fs::write(&companion, "private-two").unwrap();
        assert_ne!(present, descriptor_file_fingerprint_inputs(&descriptor));
    }

    #[test]
    fn auth_breaker_legacy_unsalted_state_fails_safe() {
        // A pre-salt state file (numeric unsalted fingerprint)
        // is not trusted: the breaker re-trips for the current
        // credentials under a fresh salt and quarantines it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        std::fs::write(
            &path,
            serde_json::json!({"tripped_at": 1000, "fingerprint": 42}).to_string(),
        )
        .unwrap();
        let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
        assert!(breaker.blocks(5000, FP).is_some());
        assert_eq!(breaker.tripped_fingerprint(), Some(FP));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"salt\""), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn auth_breaker_malformed_fingerprint_fails_safe() {
        // A persisted fingerprint is a SHA-256 hex digest: exactly
        // 64 lowercase hex characters. Anything else beside a valid
        // salt — truncated, overlong, uppercase, non-hex — is
        // malformed state, never a credential rotation: the
        // breaker fails safe for the current fingerprint instead
        // of probing early on the mismatch.
        let current = "a".repeat(64);
        for fingerprint in [
            "abc123".to_string(),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            String::new(),
        ] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("queue.json.auth-breaker.json");
            std::fs::write(
                &path,
                serde_json::json!({
                    "tripped_at": 1000,
                    "fingerprint": fingerprint,
                    "salt": "00112233445566778899aabbccddeeff",
                })
                .to_string(),
            )
            .unwrap();
            let breaker = AuthBreaker::load(&path, 5000, &|_| current.clone());
            assert!(
                breaker.blocks(5000, &current).is_some(),
                "fingerprint {fingerprint:?} must fail safe, not probe"
            );
            assert_eq!(breaker.tripped_fingerprint(), Some(current.as_str()));
        }
        // A well-formed digest beside its salt restores as-is.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        std::fs::write(
            &path,
            serde_json::json!({
                "tripped_at": 4900,
                "fingerprint": current,
                "salt": "00112233445566778899aabbccddeeff",
            })
            .to_string(),
        )
        .unwrap();
        let breaker = AuthBreaker::load(&path, 5000, &|_| "b".repeat(64));
        assert!(breaker.blocks(5000, &current).is_some());
        assert_eq!(breaker.tripped_fingerprint(), Some(current.as_str()));
    }

    #[test]
    fn poll_and_ingest_with_tokens_auth_rejection_stops_the_poll() {
        // A rotated GitHub token is a loud failure, never a skip:
        // the poll stops, nothing is ingested — not even the
        // healthy forges' items — and the error names the forge.
        let config =
            load_config_text("forges:\n  - github\ngithub_repos:\n  - geckonia/freshcrab\n")
                .unwrap();
        let http = FakeHttpClient::new()
            .with_bearer(
                "https://api.github.com/user",
                "tok-github",
                r#"{"login": "octocat"}"#,
            )
            .with_bearer(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                "tok-github",
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("tokens-rejected");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(true);
        let err = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &token_map("github.com", "tok-rotated"),
            &HostTokens::new(),
            None,
            &Metrics::new(),
        )
        .unwrap_err();
        assert!(
            matches!(err, PollError::AuthRejected(_)),
            "auth rejection must classify for the circuit breaker: {err}"
        );
        let err = err.to_string();
        assert!(err.contains("github"), "{err}");
        assert!(err.contains("token rejected"), "{err}");
        assert!(err.contains("nothing was ingested"), "{err}");
        // Nothing ingested: the polled PR never became a record.
        let review = ReviewQueue::new(&mut queue);
        assert!(
            review
                .record("github.com", "github:geckonia/freshcrab#12")
                .is_none()
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn poll_and_ingest_with_tokens_polls_two_github_hosts_with_different_tokens() {
        // Two GitHub hosts poll with their own tokens: both hosts'
        // items ingest, keyed by host, so the same repo on two
        // hosts is two records.
        let (config, http) = two_github_hosts_fixture();
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("two-github-hosts");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(true);
        let mut github_tokens = HostTokens::new();
        github_tokens.insert("github.com".to_string(), Some("tok-default".to_string()));
        github_tokens.insert("ghe.example.com".to_string(), Some("tok-ghe".to_string()));
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &github_tokens,
            &HostTokens::new(),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.polled_forges, 2);
        assert_eq!(summary.skipped_not_configured, 0);
        assert_eq!(summary.skipped_down, 0);
        assert_eq!(summary.items, 2);
        assert_eq!(summary.upserted, 2);
        let review = ReviewQueue::new(&mut queue);
        assert_eq!(
            review
                .record("github.com", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "open"
        );
        assert_eq!(
            review
                .record("ghe.example.com", "github:geckonia/freshcrab#34")
                .unwrap()
                .status,
            "open"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn poll_and_ingest_with_tokens_second_host_without_token_is_inert_not_down() {
        // A second host with no token registers inert, not down:
        // the default host still polls and the gap is named as
        // unconfigured, never as a forge outage.
        let (config, http) = two_github_hosts_fixture();
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("second-host-inert");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(true);
        let mut github_tokens = HostTokens::new();
        github_tokens.insert("github.com".to_string(), Some("tok-default".to_string()));
        github_tokens.insert("ghe.example.com".to_string(), None);
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &github_tokens,
            &HostTokens::new(),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.polled_forges, 1);
        assert_eq!(summary.skipped_not_configured, 1);
        assert_eq!(summary.skipped_down, 0);
        assert_eq!(summary.items, 1);
        assert_eq!(summary.upserted, 1);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn poll_and_ingest_with_tokens_plain_token_serves_default_host_only() {
        // The map carries only the default host: the plain token
        // polls it, and the second host — absent from the map —
        // reads unconfigured rather than borrowing the plain token.
        let (config, http) = two_github_hosts_fixture();
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let path = tmp_poll_path("plain-token-default");
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(true);
        let github_tokens = token_map("github.com", "tok-default");
        let summary = poll_and_ingest_with_tokens(
            &geectl_http,
            &http,
            &config,
            &mut queue,
            &dry_run,
            &github_tokens,
            &HostTokens::new(),
            None,
            &Metrics::new(),
        )
        .unwrap();
        assert_eq!(summary.polled_forges, 1);
        assert_eq!(summary.skipped_not_configured, 1);
        assert_eq!(summary.skipped_down, 0);
        assert_eq!(summary.items, 1);
        assert_eq!(summary.upserted, 1);
        let review = ReviewQueue::new(&mut queue);
        assert_eq!(
            review
                .record("github.com", "github:geckonia/freshcrab#12")
                .unwrap()
                .status,
            "open"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    fn two_github_hosts_fixture() -> (Config, FakeHttpClient) {
        let config = load_config_text(
            "forges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - geckonia/freshcrab\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/freshcrab\n",
        )
        .unwrap();
        let http = FakeHttpClient::new()
            .with_bearer(
                "https://api.github.com/user",
                "tok-default",
                r#"{"login": "octocat"}"#,
            )
            .with_bearer(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                "tok-default",
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            .with_bearer(
                "https://ghe.example.com/api/v3/user",
                "tok-ghe",
                r#"{"login": "octocat"}"#,
            )
            .with_bearer(
                "https://ghe.example.com/api/v3/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                "tok-ghe",
                r#"[{"number": 34, "title": "fix the other thing", "state": "open", "user": {"login": "bob"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        (config, http)
    }

    fn token_poll_fixture() -> (Config, FakeHttpClient) {
        let config = load_config_text(
            "forges:\n  - github\n  - gitlab\ngithub_repos:\n  - geckonia/freshcrab\n",
        )
        .unwrap();
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "octocat"}"#)
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            .with(
                "https://gitlab.com/api/v4/user",
                r#"{"username": "octocat"}"#,
            )
            .with(
                "https://gitlab.com/api/v4/merge_requests?state=opened&scope=all&per_page=100",
                r#"[{"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!7"}}]"#,
            );
        (config, http)
    }

    #[test]
    fn fold_poll_outcomes_counts_truncation() {
        let outcomes = vec![
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "default".to_string(),
                outcome: PollOutcome::Polled {
                    count: 3,
                    truncated: true,
                },
            },
            ForgePoll {
                forge: ForgeKind::Gitea,
                instance: "default".to_string(),
                outcome: PollOutcome::Polled {
                    count: 1,
                    truncated: false,
                },
            },
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "other".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Gitea,
                instance: "other".to_string(),
                outcome: PollOutcome::SkippedNotConfigured {
                    reason: "no client".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Bugwarden,
                instance: "other".to_string(),
                outcome: PollOutcome::SkippedWrongResponse {
                    reason: "malformed".to_string(),
                },
            },
        ];
        assert_eq!(
            fold_poll_outcomes(&outcomes),
            OutcomeCounts {
                polled: 2,
                skipped_down: 1,
                skipped_not_configured: 1,
                skipped_wrong_response: 1,
                truncated: 1,
            }
        );
        // The same outcomes build the down set: the down OBS
        // instance and the malformed Bugwarden instance, in
        // registry order; the polled and
        // unconfigured forges are never in it.
        let down = DownSet::from_outcomes(&outcomes);
        assert_eq!(
            down.matching(ForgeKind::Obs, "other"),
            Some((ForgeKind::Obs, "other".to_string()))
        );
        assert_eq!(
            down.matching(ForgeKind::Bugwarden, "other"),
            Some((ForgeKind::Bugwarden, "other".to_string()))
        );
        assert_eq!(down.matching(ForgeKind::Obs, "default"), None);
        assert_eq!(down.matching(ForgeKind::Gitea, "other"), None);
    }

    #[test]
    fn effective_dry_run_override_wins_over_config() {
        assert!(effective_dry_run(Some(true), false));
        assert!(!effective_dry_run(Some(false), true));
        assert!(effective_dry_run(None, true));
        assert!(!effective_dry_run(None, false));
    }

    #[test]
    fn dry_run_reload_engages_the_gate_over_a_live_namespace() {
        // Live startup, config reload turns dry-run on (the
        // mode boundary allows toward-safe): the gate engages
        // so nothing files and no live state is written, even
        // though the store stays the live fork until restart.
        let dry_run = DryRun::new(false);
        assert!(apply_dry_run_reload(&dry_run, true, false));
        assert!(dry_run.enabled());
        // Ratchet: a later flip back is refused, gate holds.
        assert!(!apply_dry_run_reload(&dry_run, false, false));
        assert!(dry_run.enabled());
        // No change is a no-op in both namespaces.
        assert!(!apply_dry_run_reload(&dry_run, true, true));
        let live = DryRun::new(false);
        assert!(!apply_dry_run_reload(&live, false, false));
        assert!(live.live());
    }

    #[test]
    fn auth_breaker_persist_refuses_a_mode_namespace_mismatch() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let live_path = dir.path().join("queue.json.auth-breaker.json");
        let shadow_path = crate::dry_run::shadow_path(&live_path);
        let mut breaker = AuthBreaker::default();
        breaker.trip(100, "fp", "rejected".to_string());
        // Dry gate over the live namespace (dry-on reload):
        // the live breaker file is neither written nor cleared.
        std::fs::write(&live_path, "live-bytes").unwrap();
        assert!(!persist_auth_breaker(
            &breaker,
            &live_path,
            &DryRun::new(true)
        ));
        assert_eq!(std::fs::read_to_string(&live_path).unwrap(), "live-bytes");
        let snapshot = breaker.latch_snapshot();
        assert!(breaker.clear_proved(snapshot));
        assert!(!persist_auth_breaker(
            &breaker,
            &live_path,
            &DryRun::new(true)
        ));
        assert_eq!(std::fs::read_to_string(&live_path).unwrap(), "live-bytes");
        // Live gate over the shadow namespace never clears it.
        std::fs::write(&shadow_path, "shadow-bytes").unwrap();
        assert!(!persist_auth_breaker(
            &breaker,
            &shadow_path,
            &DryRun::new(false)
        ));
        assert_eq!(
            std::fs::read_to_string(&shadow_path).unwrap(),
            "shadow-bytes"
        );
        // Matching namespaces persist as before.
        breaker.trip(200, "fp", "rejected".to_string());
        assert!(persist_auth_breaker(
            &breaker,
            &shadow_path,
            &DryRun::new(true)
        ));
        assert!(
            std::fs::read_to_string(&shadow_path)
                .unwrap()
                .contains("\"tripped_at\":200")
        );
        assert!(persist_auth_breaker(
            &breaker,
            &live_path,
            &DryRun::new(false)
        ));
    }

    /// Write a queue store file directly, bypassing the lock — the
    /// shape a hand edit or a restore leaves behind.
    fn write_store(dir: &Path, packages: &[&str]) {
        let entries: Vec<serde_json::Value> = packages
            .iter()
            .map(|p| {
                serde_json::json!({
                    "package": p,
                    "factory_version": "1.0",
                    "upstream_version": "1.1",
                    "source": "repology",
                    "status": "pending",
                    "target": "factory",
                    "kind": "routine",
                    "created_at": "100",
                    "updated_at": "100",
                })
            })
            .collect();
        let store = serde_json::json!({
            "entries": entries,
            "reviews": [],
            "pool_stamps": [],
            "cleanup_last_run_unix": null,
        });
        std::fs::write(
            dir.join("queue.json"),
            serde_json::to_string_pretty(&store).unwrap(),
        )
        .unwrap();
    }

    fn queued_entry(queue: &mut Queue, package: &str) {
        // The helper serves live and shadow queues; the mode
        // must match the store namespace.
        let mode = DryRun::new(queue.is_shadow());
        queue
            .add(
                QueueEntry::new(
                    package,
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &mode,
            )
            .unwrap();
    }

    #[test]
    fn maybe_reload_queue_retires_only_externally_removed_worker_receivers() {
        use crate::worker_log;
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let id = "reload-parked";
        let pending = "reload-in-flight";
        // ShortWorkdirs: the worker-log socket addresses must
        // fit sockaddr_un however long the checkout path is;
        // the queue store itself stays in the test tempdir.
        let mount_dir = crate::test_support::ShortWorkdir::new("mount");
        let mount = mount_dir.path().to_path_buf();
        let pending_dir = crate::test_support::ShortWorkdir::new("pending");
        assert!(worker_log::listen(&mount, id));
        assert!(worker_log::listen(pending_dir.path(), pending));
        queued_entry(&mut queue, "foo");
        queue
            .record_spawn_for(
                "foo",
                "",
                crate::queue::SpawnRecord::new(id, "cid", "worker", mount.to_str().unwrap()),
                &live(),
            )
            .unwrap();
        queue.save(&live()).unwrap();
        let sample = |id: &str| {
            worker_log::samples()
                .into_iter()
                .find(|(key, _)| key == id)
                .unwrap()
                .1
        };
        maybe_reload_queue(&mut queue, true, &live());
        assert!(!sample(id).stopped);
        assert!(!sample(pending).stopped);

        // A separate CLI changes only the persisted record, never this process's registry.
        let mut disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        disk["entries"][0]["spawn_record"] = serde_json::Value::Null;
        std::fs::write(&path, "{").unwrap();
        maybe_reload_queue(&mut queue, true, &live());
        assert!(!sample(id).stopped);
        std::fs::write(&path, serde_json::to_vec(&disk).unwrap()).unwrap();
        maybe_reload_queue(&mut queue, false, &live());
        maybe_reload_queue(&mut queue, true, &DryRun::new(true));
        assert!(!sample(id).stopped);
        assert!(queue.find("foo").unwrap().spawn_record.is_some());
        worker_log::send(&mount, Some("build"));
        maybe_reload_queue(&mut queue, true, &live());
        assert!(queue.find("foo").unwrap().spawn_record.is_none());
        let retired = sample(id);
        assert!(retired.stopped);
        assert_eq!(retired.finished_for.as_ref().unwrap().0, "foo");
        assert_eq!(retired.events.back().unwrap().step, "build");
        assert!(!sample(pending).stopped);
        worker_log::abandon(id);
        worker_log::abandon(pending);
    }

    #[test]
    fn maybe_reload_queue_reloads_on_clean_live_save() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queued_entry(&mut queue, "foo");
        queue.save(&live()).unwrap();
        // An external edit adds an entry behind the daemon's back.
        write_store(dir.path(), &["foo", "external"]);
        maybe_reload_queue(&mut queue, true, &live());
        assert!(queue.find("foo").is_some());
        assert!(queue.find("external").is_some());
    }

    #[test]
    fn maybe_reload_queue_skips_when_previous_save_failed() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        // No save: the entry exists only in memory.
        queued_entry(&mut queue, "unsaved");
        write_store(dir.path(), &["external"]);
        maybe_reload_queue(&mut queue, false, &live());
        assert!(queue.find("unsaved").is_some());
        assert!(queue.find("external").is_none());
    }

    #[test]
    fn maybe_reload_queue_adopts_shadow_writes_in_dry_run() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let dry = DryRun::new(true);
        let mut queue = Queue::open_for_mode(path.to_str().unwrap(), &dry).unwrap();
        queued_entry(&mut queue, "simulated");
        queue.save(&dry).unwrap();
        // A CLI shadow write lands in the shadow file; the daemon
        // reload adopts it instead of overwriting it.
        let shadow = dir.path().join("queue.json.dry-run");
        let mut external = Queue::open_read(shadow.to_str().unwrap()).unwrap();
        queued_entry(&mut external, "external");
        external.save_if_unmodified(&dry).unwrap();
        maybe_reload_queue(&mut queue, true, &dry);
        assert!(queue.find("external").is_some());
        assert!(!path.exists(), "live store never written");
    }

    #[test]
    fn obs_build_failure_cycle_publishes_finished_reloads_and_saves_breaker() {
        // A per-cycle OBS rebuild failure presents nothing, but
        // the cycle still ends: the dashboard publishes it
        // finished (not in progress until credential resolution
        // heals), an external queue edit reloads, and a tripped
        // breaker's save retries instead of waiting for a cycle
        // that can build a client.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queued_entry(&mut queue, "foo");
        queue.save(&live()).unwrap();
        let state = Arc::new(ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: Arc::new(Mutex::new(observer_in(dir.path(), 1_000_000, 1_000_000))),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: "config.yaml".to_string(),
            queue_path: path.to_str().unwrap().to_string(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        // Seed a prior successful poll: the OBS-unavailable
        // cycle below must retain its counters, not clear them.
        let prior_poll_at = now_unix() - 60;
        let releaser_audit = state.load_releaser_audit(lock_queue(&state.queue).is_shadow());
        state.publish(
            &lock_queue(&state.queue),
            &lock_observer(&state.observer),
            Some(PollAttempt::succeeded(
                prior_poll_at,
                PollSummary {
                    items: 7,
                    polled_forges: 2,
                    upserted: 3,
                    ..Default::default()
                },
            )),
            CycleStatus::default(),
            releaser_audit,
        );
        let cycle_started = now_unix();
        state.mark_cycle_started(cycle_started);
        assert!(state.read_published().unwrap().cycle.in_progress);
        // An external edit lands behind the daemon's back, and
        // the tripped breaker has not been persisted yet.
        write_store(dir.path(), &["foo", "external"]);
        let breaker_path = auth_breaker_state_path(path.to_str().unwrap());
        let mut auth_breaker = AuthBreaker::default();
        auth_breaker.trip(cycle_started, FP, "rejected".to_string());
        assert!(!breaker_path.exists());

        let (done, finished) = std::sync::mpsc::channel();
        let worker = Arc::clone(&state);
        let path = breaker_path.clone();
        let cycle = std::thread::spawn(move || {
            let queue = lock_queue(&worker.queue);
            finish_cycle_without_obs_client(
                &worker,
                queue,
                true,
                &live(),
                None,
                cycle_started,
                &auth_breaker,
                &path,
                false,
            );
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("failed cycle deadlocked");
        cycle.join().unwrap();

        let published = state.read_published().unwrap();
        assert!(!published.cycle.in_progress);
        assert_eq!(published.cycle.started_at, Some(cycle_started));
        assert!(published.cycle.finished_at.is_some());
        // An ordinary OBS-unavailable cycle publishes the
        // skipped reason as the latest outcome and retains the
        // prior successful counters with their own timestamp.
        let poll = published.poll.clone().expect("poll state published");
        assert_eq!(poll.latest.outcome, PollLatestOutcome::Skipped);
        assert_eq!(
            poll.latest.reason.as_deref(),
            Some("OBS client unavailable")
        );
        assert!(poll.latest.at >= cycle_started);
        let success = poll.last_success.as_ref().expect("prior success retained");
        assert_eq!(success.at, prior_poll_at);
        assert_eq!(success.counters.items, 7);
        assert_eq!(success.counters.polled_forges, 2);
        assert_eq!(success.counters.upserted, 3);
        assert!(
            published
                .snapshot
                .entries
                .iter()
                .any(|entry| entry.package == "external")
        );
        assert!(lock_queue(&state.queue).find("external").is_some());
        assert!(breaker_path.exists());
        assert!(AuthBreaker::load(&breaker_path, cycle_started, &|_| FP.to_string()).is_tripped());
        // A requested wake that also cannot build the OBS
        // client records no poll attempt. Re-seed the old-dated
        // prior success first: against the ordinary cycle's
        // just-stamped skipped state, recording the same skip
        // again within the same second would be invisible, so
        // equality there would not pin the guard.
        let releaser_audit = state.load_releaser_audit(lock_queue(&state.queue).is_shadow());
        state.publish(
            &lock_queue(&state.queue),
            &lock_observer(&state.observer),
            Some(PollAttempt::succeeded(
                prior_poll_at,
                PollSummary {
                    items: 7,
                    polled_forges: 2,
                    upserted: 3,
                    ..Default::default()
                },
            )),
            CycleStatus::default(),
            releaser_audit,
        );
        let seeded_poll = state.read_published().unwrap().poll.unwrap();
        {
            let queue = lock_queue(&state.queue);
            let auth_breaker = AuthBreaker::load(&breaker_path, cycle_started, &|_| FP.to_string());
            finish_cycle_without_obs_client(
                &state,
                queue,
                true,
                &live(),
                None,
                cycle_started + 1,
                &auth_breaker,
                &breaker_path,
                true,
            );
        }
        let published = state.read_published().unwrap();
        assert!(!published.cycle.in_progress);
        assert_eq!(published.cycle.started_at, Some(cycle_started + 1));
        assert_eq!(published.poll.as_ref(), Some(&seeded_poll));
        let mut queue = state
            .queue
            .try_lock()
            .expect("next cycle can take the queue");
        state.mark_cycle_started(cycle_started + 1);
        state.watch_cycle(&mut queue, true);
        assert!(queue.on_progress.is_some());
        assert!(state.read_published().unwrap().cycle.in_progress);
    }

    /// The `now` for the hygiene wiring tests.
    const HYGIENE_NOW: u64 = 1_700_000_000;

    /// The config for the hygiene wiring tests: a weekly timer.
    /// The swept project comes from the stubbed membership lookup
    /// (bob maintains home:alice); `hygiene_projects` is the
    /// exclusion list now, so it stays empty here.
    fn hygiene_config() -> Config {
        load_config_text("cleanup_interval_hours: 168\n").unwrap()
    }

    /// An OBS client over a fake, with credentials (the sweeps fail
    /// closed without them).
    fn obs_with_creds(http: &FakeHttpClient) -> SshObsClient<'_> {
        crate::test_support::test_obs_client_as(http, "bob")
    }

    /// `home:alice` meta: one obsolete repository
    /// (openSUSE_Leap_15.6, path target gone) and two live ones.
    fn alice_meta() -> String {
        concat!(
            // bob maintains the project: the membership lookup
            // reads the role from this meta, so the stub names him
            // maintainer — the sweeps read repositories only.
            "<project name=\"home:alice\">",
            "<person userid=\"bob\" role=\"maintainer\"/>",
            "<repository name=\"openSUSE_Leap_15.6\">",
            "<path project=\"openSUSE:Leap:15.6\" repository=\"standard\"/>",
            "<arch>x86_64</arch></repository>",
            "<repository name=\"openSUSE_Leap_15.5\">",
            "<path project=\"openSUSE:Leap:15.5\" repository=\"standard\"/>",
            "<arch>x86_64</arch></repository>",
            "<repository name=\"openSUSE_Tumbleweed\">",
            "<path project=\"openSUSE:Factory\" repository=\"snapshot\"/>",
            "<arch>x86_64</arch></repository>",
            "</project>"
        )
        .to_string()
    }

    /// Build results for `home:alice`: `broken` failed in every
    /// repository, x86_64.
    fn alice_results() -> String {
        let mut out = String::from("<resultlist state=\"abc\">");
        for repo in [
            "openSUSE_Leap_15.6",
            "openSUSE_Leap_15.5",
            "openSUSE_Tumbleweed",
        ] {
            out.push_str("<result project=\"home:alice\" repository=\"");
            out.push_str(repo);
            out.push_str(
                "\" arch=\"x86_64\" code=\"published\" state=\"published\" dirty=\"false\">",
            );
            out.push_str("<status package=\"broken\" code=\"failed\"/></result>");
        }
        out.push_str("</resultlist>");
        out
    }

    /// The job-history URL for `broken` in `repo`.
    fn jobhist_url(repo: &str) -> String {
        format!(
            "https://api.opensuse.org/build/home:alice/{repo}/x86_64/_jobhistory?package=broken&limit=200"
        )
    }

    /// One old failed job, no success in the threshold.
    fn jobhist_xml(endtime: u64) -> String {
        format!(
            "<jobhistlist><jobhist repository=\"r\" arch=\"x86_64\" package=\"p\" \
            endtime=\"{endtime}\" code=\"failed\"/></jobhistlist>"
        )
    }

    /// The accepted-submit-request search URL for `broken` (the
    /// never-integrated check).
    fn accepted_search_url() -> String {
        "https://api.opensuse.org/search/request?match=source%5B%40package%3D%27broken%27%5D%20and%20state%5B%40name%3D%27accepted%27%5D%20and%20action%5B%40type%3D%27submit%27%5D"
            .to_string()
    }

    /// The delete URL geectl builds for the hygiene delete (see
    /// `tests/test_hygiene.rs` for the encoding).
    const DELETE_URL: &str = "https://api.opensuse.org/source/home:alice/broken?comment=freshcrab%20hygiene%3A%20long-broken%20package%2C%20never%20integrated%20%28no%20successful%20build%20in%2090%20days%29";

    /// The open-requests search URL geectl builds for the delete
    /// pre-check.
    fn open_requests_url() -> String {
        let http = FakeHttpClient::new();
        let obs = obs_with_creds(&http);
        obs.package_requests_search_url("home:alice", "broken")
            .unwrap()
    }
    /// The devel-package search URL the delete guard reads
    /// (search_packages_by_devel_package): the packages naming
    /// home:alice/broken as their devel package. No geectl URL
    /// builder exists for it, so the URL is literal — it must match
    /// the match expression geectl builds.
    fn devel_package_search_url() -> String {
        "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Aalice%27%20and%20devel%2F%40package%3D%27broken%27"
            .to_string()
    }

    /// Canned OBS responses for a hygiene sweep of `home:alice`.
    fn hygiene_http() -> FakeHttpClient {
        let cutoff = HYGIENE_NOW - BROKEN_DURATION_SECS;
        FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory></directory>",
            )
            .with(
                // The membership lookup for bob: no groups, one
                // maintained project (home:alice). The search page
                // is short, so the paged read stops after it.
                "https://api.opensuse.org/group?login=bob",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"1\"><project name=\"home:alice\"><title>home:alice</title></project></collection>",
            )
            .with(
                "https://api.opensuse.org/source/home:alice/_meta",
                &alice_meta(),
            )
            .with(
                "https://api.opensuse.org/source/home:alice",
                "<directory><entry name=\"broken\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/build/home:alice/_result?multibuild=1&locallink=1",
                &alice_results(),
            )
            .with(
                &jobhist_url("openSUSE_Leap_15.6"),
                &jobhist_xml(cutoff - 1000),
            )
            .with(
                &jobhist_url("openSUSE_Leap_15.5"),
                &jobhist_xml(cutoff - 1000),
            )
            .with(
                &jobhist_url("openSUSE_Tumbleweed"),
                &jobhist_xml(cutoff - 1000),
            )
            .with(
                &accepted_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with(
                // The delete guard refuses deleting a package that is
                // the devel package of another package; empty means
                // broken is nobody's devel package, so the delete
                // proceeds.
                &devel_package_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with(
                // The delete-rdeps judge: clear on every
                // repository cell of home:alice on a judged
                // arch (the Leap repositories included, not
                // only the Tumbleweed one).
                "https://api.opensuse.org/build/home:alice/openSUSE_Tumbleweed/x86_64/_builddepinfo?view=revpkgnames&package=broken",
                "<builddepinfo/>",
            )
            .with(
                "https://api.opensuse.org/build/home:alice/openSUSE_Leap_15.6/x86_64/_builddepinfo?view=revpkgnames&package=broken",
                "<builddepinfo/>",
            )
            .with(
                "https://api.opensuse.org/build/home:alice/openSUSE_Leap_15.5/x86_64/_builddepinfo?view=revpkgnames&package=broken",
                "<builddepinfo/>",
            )
            .with(
                // The delete guard also unions the Factory
                // devel-packages index; broken is recorded there with
                // no devel project, so the union finds nothing and
                // the delete proceeds.
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "broken\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/_meta",
                concat!(
                    "<project name=\"openSUSE:Leap:15.6\">",
                    "<repository name=\"ports\">",
                    "<path project=\"openSUSE:Leap:15.6\" repository=\"ports\"/>",
                    "<arch>x86_64</arch></repository></project>"
                ),
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.5/_meta",
                concat!(
                    "<project name=\"openSUSE:Leap:15.5\">",
                    "<repository name=\"standard\">",
                    "<path project=\"openSUSE:Leap:15.5\" repository=\"standard\"/>",
                    "<arch>x86_64</arch></repository></project>"
                ),
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                concat!(
                    "<project name=\"openSUSE:Factory\">",
                    "<repository name=\"snapshot\">",
                    "<path project=\"openSUSE:Factory\" repository=\"snapshot\"/>",
                    "<arch>x86_64</arch></repository></project>"
                ),
            )
    }

    /// The shared fixture, but with the Leap 15.6 target project
    /// 404ing: the obsolete repository's reason is ambiguous, so
    /// it must be notified but never enforced.
    fn hygiene_http_ambiguous() -> FakeHttpClient {
        hygiene_http().with_status(
            "https://api.opensuse.org/source/openSUSE:Leap:15.6/_meta",
            404,
            "",
        )
    }

    /// Notify the seeded due entries with their first-seen time as
    /// fingerprint and flush, the way the qualification cycle did —
    /// the hold gate enforces only delivered notifications. The
    /// reasons must be the exact ones the sweep produces for the
    /// fixture (the package's `stale_reason`, the repository's
    /// notified reason with its path target): the reason is part
    /// of the dedup key, so a mismatched reason would not match
    /// the hold's rebuilt event. `flush_dry` is the mode to flush
    /// with: live sends (delivered), dry only notes (never sent).
    /// The package evidence the fixture sweep produces for
    /// `broken`: the stale reason the hold rebuilds — the
    /// notified reason a seeded first-seen record must carry, or
    /// the entry re-qualifies on changed evidence instead of
    /// going due.
    fn seeded_stale() -> crate::cleanup::QualifiedStale {
        crate::cleanup::QualifiedStale {
            project: "home:alice".to_string(),
            package: "broken".to_string(),
            in_factory: false,
            failures: vec![
                crate::hygiene::RepoFailure {
                    repository: "openSUSE_Leap_15.6".to_string(),
                    codes: vec!["failed".to_string()],
                    last_success_unix: None,
                },
                crate::hygiene::RepoFailure {
                    repository: "openSUSE_Leap_15.5".to_string(),
                    codes: vec!["failed".to_string()],
                    last_success_unix: None,
                },
            ],
        }
    }

    fn seeded_package_reason() -> String {
        stale_reason(&seeded_stale())
    }

    fn notify_seeded(queue: &mut Queue, seen: u64, repo_reason: &str, flush_dry: &DryRun) {
        // The package reason is built with the same helper the
        // sweep uses, so a wording change in `stale_reason` does
        // not silently mismatch the hold's rebuilt event.
        let stale = seeded_stale();
        assert!(queue.notifier().notify(&NotifyEvent::hygiene_package(
            "home:alice",
            "broken",
            &stale_reason(&stale),
            seen
        )));
        assert!(queue.notifier().notify(&NotifyEvent::hygiene_repository(
            "home:alice",
            "openSUSE_Leap_15.6",
            repo_reason,
            seen
        )));
        queue.notifier().flush(flush_dry);
    }

    #[test]
    fn cleanup_disabled_notifier_records_no_first_seen() {
        // A disabled notifier records nothing, so with no
        // notification channel configured nothing becomes due and
        // nothing is enforced — the grace period must never run
        // for an entry the maintainer was not told about.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue.set_notifier(Notifier::with_urls(
            None,
            None,
            Arc::new(FakeHttpClient::new()),
        ));
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
        );
        assert!(queue.hygiene_first_seen().is_empty());
    }

    #[test]
    fn cleanup_enabled_notifier_records_first_seen_and_notifies() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, client) = test_notifier();
        queue.set_notifier(notifier);
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
        );
        let first_seen = queue.hygiene_first_seen();
        assert_eq!(first_seen.len(), 2);
        assert_eq!(
            first_seen.get("pkg:home:alice/broken"),
            Some(&HygieneFirstSeen {
                first_seen: HYGIENE_NOW,
                notified_reason: seeded_package_reason(),
            })
        );
        assert_eq!(
            first_seen.get("repo:home:alice/openSUSE_Leap_15.6"),
            Some(&HygieneFirstSeen {
                first_seen: HYGIENE_NOW,
                notified_reason: "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                    .to_string(),
            })
        );
        // The notifications were recorded: flushing sends them to
        // both channels.
        queue.notifier().flush(&live());
        let posted = client.posted();
        assert!(
            posted
                .iter()
                .any(|(_, body)| body.contains("home:alice/broken"))
        );
        assert!(
            posted
                .iter()
                .any(|(_, body)| body.contains("home:alice/openSUSE_Leap_15.6"))
        );
    }

    #[test]
    fn cleanup_clears_first_seen_for_enforced_entries() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        // Both entries are due: first seen more than a grace
        // period ago.
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        // The notifications were delivered at first-seen time: the
        // hold gate enforces only delivered notifications.
        notify_seeded(
            &mut queue,
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
            &live(),
        );
        let http = hygiene_http()
            .with(
                &open_requests_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_delete(DELETE_URL, "<status code=\"ok\"/>")
            .with_put(
                "https://api.opensuse.org/source/home:alice/_meta",
                "<status code=\"ok\"/>",
            );
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::Live.may_act(),
            &live(),
        );
        // Both landed, so their first-seen records are cleared: a
        // stale sweep read cannot re-attempt the deletes.
        assert!(queue.hygiene_first_seen().is_empty());
        assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
        assert_eq!(http.puts().len(), 1);
    }

    #[test]
    fn cleanup_not_due_records_no_trigger() {
        // Neither the timer nor the threshold is due, so no trigger
        // fires: the run records no trigger, sweeps nothing, and
        // leaves the last-run time alone.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue.set_cleanup_last_run(Some(HYGIENE_NOW - 1000), &live());
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        let run = run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
        );
        assert_eq!(run.trigger, None);
        assert!(!run.swept);
        assert_eq!(run.newly_qualified, 0);
        assert_eq!(run.due, 0);
        assert_eq!(run.held, 0);
        assert_eq!(run.prev_last_run, Some(HYGIENE_NOW - 1000));
        assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW - 1000));
    }

    #[test]
    fn cleanup_failed_project_resolution_records_trigger() {
        // The timer is due but no project can be resolved: the run
        // records the trigger that fired, sweeps nothing, and leaves
        // the last-run time alone — the caller can tell a trigger
        // fired from a run where nothing was due.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        // No canned membership responses: the lookup fails at the
        // group directory, so the resolution fails closed and
        // nothing is swept.
        let http = FakeHttpClient::new();
        let obs = obs_with_creds(&http);
        let config = load_config_text("cleanup_interval_hours: 168\n").unwrap();
        let run = run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
        );
        assert_eq!(run.trigger, Some(CleanupTrigger::Timer));
        assert!(!run.swept);
        assert_eq!(run.newly_qualified, 0);
        assert_eq!(run.due, 0);
        assert_eq!(run.prev_last_run, None);
        assert_eq!(queue.cleanup_last_run(), None);
    }

    #[test]
    fn cleanup_defers_after_live_to_dry_reload_until_shadow() {
        // Live-to-dry reload: the gate is dry over the live
        // fork, so cleanup scheduling state (last run,
        // failure backoff) cannot advance in the live store.
        // The sweep defers until a restart opens the shadow
        // instead of re-sweeping OBS every cycle on an
        // overdue timer, success or failure alike.
        for failing in [false, true] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("queue.json");
            let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
            let (notifier, _client) = test_notifier();
            queue.set_notifier(notifier);
            let http = if failing {
                hygiene_http().with_status("https://api.opensuse.org/source/home:alice", 500, "")
            } else {
                hygiene_http()
            };
            let obs = obs_with_creds(&http);
            let config = hygiene_config();
            let dry_run = DryRun::new(false);
            assert!(apply_dry_run_reload(&dry_run, true, queue.is_shadow()));
            for cycle in 0..2 {
                let run = run_cleanup_if_due(
                    &obs,
                    &config,
                    &mut queue,
                    path.to_str().unwrap(),
                    HYGIENE_NOW + cycle * 60,
                    crate::live_gate::LiveGate::ReportOnly.may_act(),
                    &dry_run,
                );
                assert_eq!(run.trigger, None, "failing={failing} cycle={cycle}");
                assert!(!run.swept, "failing={failing} cycle={cycle}");
            }
            assert!(
                http.gets().is_empty(),
                "failing={failing}: {:?}",
                http.gets()
            );
            assert!(
                http.authed_gets().is_empty(),
                "failing={failing}: {:?}",
                http.authed_gets()
            );
            assert_eq!(queue.cleanup_last_run(), None);
            assert_eq!(queue.cleanup_failure_count(), 0);
            assert_eq!(queue.cleanup_retry_after(), None);
            assert!(queue.hygiene_first_seen().is_empty());
        }
    }

    #[test]
    fn manual_runs_when_timer_and_threshold_not_due() {
        // The manual trigger is always due: a starter run sweeps
        // even when the timer just ran and the store is under
        // threshold. The run still counts as a run: it sets the
        // last-run time, so the daemon's timer restarts from it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        // An older last-run: the timer is not due, and the
        // assertion below can only pass when the manual run
        // actually advances the last-run time to now.
        queue.set_cleanup_last_run(Some(HYGIENE_NOW - 1000), &live());
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
        let run = run_cleanup_manual(
            &obs,
            &mut queue,
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
            &projects,
        );
        assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
        assert_eq!(run.newly_qualified, 2);
        assert_eq!(run.due, 0);
        assert!(run.execution.deleted_packages.is_empty());
        assert_eq!(queue.hygiene_first_seen().len(), 2);
        assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW));
    }

    #[test]
    fn manual_enforces_the_cli_project_not_the_config_project() {
        // The --project override selects the swept project: the
        // config excludes home:alice, but the CLI names it, so the
        // sweep runs in home:alice. If the body re-resolved with
        // empty overrides it would sweep nothing (the exclusion
        // would empty the lookup result) and report nothing
        // qualified — a live run would then enforce nowhere.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config =
            load_config_text("cleanup_interval_hours: 168\nhygiene_projects:\n  - home:alice\n")
                .unwrap();
        let projects =
            resolve_hygiene_projects_for_obs(&config, &["home:alice".to_string()], &obs).unwrap();
        assert_eq!(projects, vec!["home:alice".to_string()]);
        let run = run_cleanup_manual(
            &obs,
            &mut queue,
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
            &projects,
        );
        assert!(run.swept);
        assert_eq!(run.newly_qualified, 2);
        assert_eq!(queue.hygiene_first_seen().len(), 2);
    }

    #[test]
    fn manual_failed_sweep_reports_not_run() {
        // A sweep that fails (OBS 500) is not a successful empty
        // run: swept is false, the report says ran false, and
        // nothing is recorded or timed — the failure backs off
        // instead of retrying the full sweep next cycle.
        // The failure is on the package listing, not the project
        // meta: the lookup reads the meta too, so a 500 there
        // would fail the resolution instead of the sweep.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        let http =
            hygiene_http().with_status("https://api.opensuse.org/source/home:alice", 500, "");
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
        let run = run_cleanup_manual(
            &obs,
            &mut queue,
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
            &projects,
        );
        assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
        assert!(!run.swept);
        assert_eq!(run.newly_qualified, 0);
        assert_eq!(run.due, 0);
        assert!(queue.hygiene_first_seen().is_empty());
        assert_eq!(queue.cleanup_last_run(), None);
        assert_eq!(queue.cleanup_failure_count(), 1);
        assert_eq!(
            queue.cleanup_retry_after(),
            Some(HYGIENE_NOW + crate::cleanup::CLEANUP_FAILURE_BACKOFF_BASE_SECS)
        );
        let report = EnforcementReport::from_run(&run, true);
        assert!(!report.ran);
        // The manual starter saves even when the sweep failed:
        // the backoff the run recorded must reach disk, or the
        // automatic triggers re-run the failing sweep every
        // cycle. Reloaded from disk, the retry-after stands.
        assert!(save_after_cleanup(&mut queue, &live(), &run));
        let reloaded = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert_eq!(reloaded.cleanup_failure_count(), 1);
        assert_eq!(
            reloaded.cleanup_retry_after(),
            Some(HYGIENE_NOW + crate::cleanup::CLEANUP_FAILURE_BACKOFF_BASE_SECS)
        );
    }

    #[test]
    fn record_cleanup_failure_backoff_persists_through_save() {
        // A resolution failure before sweeping (the manual
        // starter's shape) arms the same backoff, and the
        // save persists it; a failed save would restore the
        // previous backoff through the run's prev fields.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let run = record_cleanup_failure(&mut queue, HYGIENE_NOW, CleanupTrigger::Manual, &live());
        assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
        assert!(!run.swept);
        assert_eq!(run.prev_backoff, CleanupBackoff::cleared());
        assert!(save_after_cleanup(&mut queue, &live(), &run));
        let reloaded = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert_eq!(reloaded.cleanup_failure_count(), 1);
        assert_eq!(
            reloaded.cleanup_retry_after(),
            Some(HYGIENE_NOW + crate::cleanup::CLEANUP_FAILURE_BACKOFF_BASE_SECS)
        );
    }

    #[test]
    fn manual_live_enforces_due_entries() {
        // A live manual run enforces due entries through the same
        // body as the daemon triggers: deletes and removals land,
        // first-seen records clear.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        notify_seeded(
            &mut queue,
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
            &live(),
        );
        let http = hygiene_http()
            .with(
                &open_requests_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_delete(DELETE_URL, "<status code=\"ok\"/>")
            .with_put(
                "https://api.opensuse.org/source/home:alice/_meta",
                "<status code=\"ok\"/>",
            );
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
        let run = run_cleanup_manual(
            &obs,
            &mut queue,
            HYGIENE_NOW,
            crate::live_gate::LiveGate::Live.may_act(),
            &live(),
            &projects,
        );
        assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
        assert_eq!(run.due, 2);
        assert_eq!(
            run.execution.deleted_packages,
            vec!["pkg:home:alice/broken".to_string()]
        );
        assert_eq!(
            run.execution.removed_repositories,
            vec!["repo:home:alice/openSUSE_Leap_15.6".to_string()]
        );
        assert!(queue.hygiene_first_seen().is_empty());
        assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
        assert_eq!(http.puts().len(), 1);
    }

    #[test]
    fn manual_holds_due_entries_with_undelivered_notifications() {
        // Both entries are due by grace, but their notifications
        // were never delivered (no notify, no flush): the manual
        // run sweeps, holds both, and enforces nothing — the sweep
        // ran, so the report says ran with held 2, not an empty
        // success. The held entries keep first-seen.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        let http = hygiene_http()
            .with(
                &open_requests_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_delete(DELETE_URL, "<status code=\"ok\"/>")
            .with_put(
                "https://api.opensuse.org/source/home:alice/_meta",
                "<status code=\"ok\"/>",
            );
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
        let run = run_cleanup_manual(
            &obs,
            &mut queue,
            HYGIENE_NOW,
            crate::live_gate::LiveGate::Live.may_act(),
            &live(),
            &projects,
        );
        assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
        assert!(run.swept);
        assert_eq!(run.held, 2);
        assert_eq!(run.due, 0);
        assert!(run.execution.deleted_packages.is_empty());
        assert!(run.execution.removed_repositories.is_empty());
        assert!(http.deletes().is_empty());
        assert!(http.puts().is_empty());
        assert_eq!(queue.hygiene_first_seen().len(), 2);
    }

    #[test]
    fn manual_dry_run_skips_enforcement() {
        // A dry manual run lists the due entries instead of
        // executing them: first-seen records stay, so the entries
        // are still due when live.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        notify_seeded(
            &mut queue,
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
            &live(),
        );
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
        let run = run_cleanup_manual(
            &obs,
            &mut queue,
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
            &projects,
        );
        assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
        assert_eq!(run.due, 2);
        assert_eq!(run.execution.skipped_dry_run.len(), 2);
        assert_eq!(queue.hygiene_first_seen().len(), 2);
        assert!(http.deletes().is_empty());
        assert!(http.puts().is_empty());
    }

    #[test]
    fn rollback_hygiene_first_seen_drops_only_the_given_keys() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            1000,
            String::new(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "pkg:home:alice/other".to_string(),
            1000,
            String::new(),
            &live(),
        );
        rollback_hygiene_first_seen(
            &mut queue,
            &[("pkg:home:alice/broken".to_string(), None)],
            &live(),
        );
        assert!(
            !queue
                .hygiene_first_seen()
                .contains_key("pkg:home:alice/broken")
        );
        assert!(
            queue
                .hygiene_first_seen()
                .contains_key("pkg:home:alice/other")
        );
    }

    #[test]
    fn rollback_hygiene_first_seen_restores_replaced_record() {
        // The entry was first-seen long ago for old evidence; the
        // run re-qualified it on new evidence, replacing the
        // record. A failed save must put the old record back, not
        // drop the entry's history: the old notification was
        // already delivered, and dropping it would restart the
        // grace and re-notify from scratch.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            1000,
            "long-broken in openSUSE_Tumbleweed (failed) (no successful build in 90 days), never integrated"
                .to_string(),
         &live(),
);
        let replaced = queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            2000,
            "long-broken in openSUSE_Slowroll (failed), openSUSE_Tumbleweed (failed) (no successful build in 90 days), never integrated"
                .to_string(),
         &live(),
);
        rollback_hygiene_first_seen(
            &mut queue,
            &[("pkg:home:alice/broken".to_string(), replaced)],
            &live(),
        );
        assert_eq!(
            queue
                .hygiene_first_seen()
                .get("pkg:home:alice/broken"),
            Some(&HygieneFirstSeen {
                first_seen: 1000,
                notified_reason: "long-broken in openSUSE_Tumbleweed (failed) (no successful build in 90 days), never integrated"
                    .to_string(),
            })
        );
    }

    #[test]
    fn cleanup_failed_entries_keep_first_seen() {
        // Both entries are due but the enforcement fails (no
        // canned delete or meta write): the first-seen records
        // stay, so the next trigger retries them.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        // The notifications were delivered at first-seen time: the
        // hold gate enforces only delivered notifications.
        notify_seeded(
            &mut queue,
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
            &live(),
        );
        let http = hygiene_http().with(
            &open_requests_url(),
            "<collection matches=\"0\"></collection>",
        );
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::Live.may_act(),
            &live(),
        );
        assert_eq!(queue.hygiene_first_seen().len(), 2);
        // Enforcement was genuinely attempted (and failed): the
        // delete and the meta write were both tried.
        assert!(!http.deletes().is_empty());
        assert!(!http.puts().is_empty());
    }

    #[test]
    fn cleanup_dry_run_keeps_first_seen_for_due_entries() {
        // Due entries in a dry run are listed, not executed: their
        // first-seen records stay, so they are still due when live.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        // The notifications were delivered at first-seen time: the
        // hold gate enforces only delivered notifications.
        notify_seeded(
            &mut queue,
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
            &live(),
        );
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
        );
        assert_eq!(queue.hygiene_first_seen().len(), 2);
        assert!(http.deletes().is_empty());
        assert!(http.puts().is_empty());
    }

    #[test]
    fn cleanup_dry_run_note_does_not_satisfy_live_hold() {
        // A dry-run preview is not a delivery: entries noted in
        // dry cycles and then run live — a dry-to-live config flip
        // mid-run — are held, not enforced, until a live send
        // lands them in `sent`.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        // Noted in a dry cycle, never sent to any channel.
        notify_seeded(
            &mut queue,
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
            &DryRun::new(true),
        );
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::Live.may_act(),
            &live(),
        );
        assert_eq!(queue.hygiene_first_seen().len(), 2);
        assert!(http.deletes().is_empty());
        assert!(http.puts().is_empty());
    }

    #[test]
    fn cleanup_dry_run_hold_counts_noted_entries() {
        // A dry-run preview counts toward the hold when
        // enforcement is dry itself: entries noted in a dry cycle
        // are listed, not held, so the hold does not re-queue
        // them. (The live run is the mirror image: a note never
        // satisfies a live hold — see
        // `cleanup_dry_run_note_does_not_satisfy_live_hold`.)
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        // Noted in a dry cycle, never sent to any channel.
        notify_seeded(
            &mut queue,
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
            &DryRun::new(true),
        );
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
        );
        // Listed (dry run), not held: first-seen kept, nothing
        // enforced, and nothing re-queued — a held entry would
        // have been re-notified into pending.
        assert_eq!(queue.hygiene_first_seen().len(), 2);
        assert!(http.deletes().is_empty());
        assert!(http.puts().is_empty());
        assert_eq!(queue.notifier().pending_len(), 0);
    }

    #[test]
    fn cleanup_reason_flip_holds_until_new_evidence_delivered() {
        // An entry told one reason and then swept with another is
        // held until the new evidence is delivered: the maintainer
        // was told the repo was a candidate, not the evidence that
        // actually triggers the delete. The package, whose evidence
        // did not change, is enforced while the repository holds.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        let seen = HYGIENE_NOW - CLEANUP_GRACE_SECS - 1;
        let ambiguous_repo_reason = format!(
            "{} (path openSUSE:Leap:15.6/standard)",
            crate::hygiene::AMBIGUOUS_TARGET_PROJECT_REASON
        );
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            seen,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            seen,
            ambiguous_repo_reason.clone(),
            &live(),
        );
        // Delivered under the ambiguous reason.
        notify_seeded(&mut queue, seen, &ambiguous_repo_reason, &live());
        // The target project is now visible but the repository is
        // missing: the reason flips to the definitive one.
        let http = hygiene_http()
            .with(
                &open_requests_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_delete(DELETE_URL, "<status code=\"ok\"/>")
            .with_put(
                "https://api.opensuse.org/source/home:alice/_meta",
                "<status code=\"ok\"/>",
            );
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::Live.may_act(),
            &live(),
        );
        // The package delete was attempted; the repository removal
        // was not — its evidence changed and was never delivered.
        assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
        assert!(http.puts().is_empty());
        assert!(
            queue
                .hygiene_first_seen()
                .contains_key("repo:home:alice/openSUSE_Leap_15.6")
        );
    }

    #[test]
    fn save_after_cleanup_flushes_and_keeps_first_seen_on_success() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, client) = test_notifier();
        queue.set_notifier(notifier);
        assert!(queue.notifier().notify(&NotifyEvent::hygiene_package(
            "home:alice",
            "broken",
            "long-broken",
            HYGIENE_NOW
        )));
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW,
            String::new(),
            &live(),
        );
        // The cleanup run set the last-run time before the save, so
        // the save persists it.
        queue.set_cleanup_last_run(Some(HYGIENE_NOW), &live());
        assert!(save_after_cleanup(
            &mut queue,
            &live(),
            &CleanupRun {
                newly_recorded: vec![("pkg:home:alice/broken".to_string(), None)],
                prev_last_run: Some(1000),
                prev_backoff: CleanupBackoff::cleared(),
                trigger: None,
                swept: true,
                auth_rejected: None,
                held: 0,
                newly_qualified: 0,
                due: 0,
                execution: ExecutionReport::default()
            }
        ));
        assert!(!client.posted().is_empty());
        assert!(
            queue
                .hygiene_first_seen()
                .contains_key("pkg:home:alice/broken")
        );
        // The save kept the last-run time the run set.
        assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW));
    }

    #[test]
    fn finish_cycle_saves_when_the_poll_or_pipeline_failed() {
        let _clock = crate::observer::PinnedToday::pin();
        // A filed forward whose inline save failed leaves the
        // filed decision in memory only: the cycle-end flush must
        // not report clean without persisting it, or the next
        // cycle's reload drops the decision and the forward
        // refiles.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        queue.save(&live()).unwrap();
        queue.record_decision(
            DecisionRecord {
                package: "foo".to_string(),
                decision: "filed".to_string(),
                landed_id: Some("1400001".to_string()),
                at: now_iso(),
                instance: String::new(),
            },
            &live(),
        );
        let run = CleanupRun::not_run(&queue, None);
        assert!(finish_cycle(&mut queue, &live(), &run, true, true, false));
        // The rescue save landed the mutation: the next cycle's
        // reload keeps it.
        queue.load().unwrap();
        assert_eq!(queue.decisions().len(), 1);
        assert_eq!(queue.decisions()[0].package, "foo");
        assert_eq!(queue.decisions()[0].decision, "filed");
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn finish_cycle_reports_dirty_when_the_rescue_save_fails() {
        // The rescue save fails too: the cycle must report dirty,
        // so the next cycle keeps the in-memory queue instead of
        // reloading from disk and dropping the mutation.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue.save(&live()).unwrap();
        queue.record_decision(
            DecisionRecord {
                package: "foo".to_string(),
                decision: "filed".to_string(),
                landed_id: Some("1400001".to_string()),
                at: now_iso(),
                instance: String::new(),
            },
            &live(),
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let run = CleanupRun::not_run(&queue, None);
        assert!(!finish_cycle(&mut queue, &live(), &run, true, true, false));
        // The mutation is still in memory for the next cycle.
        assert_eq!(queue.decisions().len(), 1);
    }

    #[test]
    fn finish_cycle_flushes_without_saving_when_nothing_failed() {
        // The flush shortcut stays: with no mid-cycle failure the
        // poll ingest, dispatcher, and submitter already saved
        // every mutation of theirs, so the cycle-end save would
        // persist nothing and its failure path would discard the
        // submitter's notifications for filings that already
        // landed.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        queue.save(&live()).unwrap();
        queue.record_decision(
            DecisionRecord {
                package: "foo".to_string(),
                decision: "filed".to_string(),
                landed_id: Some("1400001".to_string()),
                at: now_iso(),
                instance: String::new(),
            },
            &live(),
        );
        let run = CleanupRun::not_run(&queue, None);
        assert!(finish_cycle(&mut queue, &live(), &run, true, false, false));
        // The flush persisted nothing: the reload drops the
        // unsaved in-memory mutation, as before.
        queue.load().unwrap();
        assert!(queue.decisions().is_empty());
    }

    #[test]
    fn finish_cycle_saves_when_the_last_cycle_record_changed() {
        // A changed last-cycle dispatch record forces the
        // cycle-end save even when nothing else in the cycle
        // mutated the store: the status view reads the record
        // from the file, so a skipped save would leave it
        // reading the cycle before.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = tmp_queue(dir.path());
        queue.save(&live()).unwrap();
        let changed = queue.record_last_cycle_dispatch(
            now_unix(),
            std::collections::BTreeMap::from([(
                "obs/default".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 0,
                    cap_stopped: 0,
                },
            )]),
            &live(),
        );
        assert!(changed);
        let run = CleanupRun::not_run(&queue, None);
        assert!(finish_cycle(&mut queue, &live(), &run, true, false, true));
        // The save landed the record: the reload keeps it.
        queue.load().unwrap();
        let record = queue
            .last_cycle_dispatch()
            .expect("last-cycle record persisted");
        assert_eq!(record.by_forge.len(), 1);
        assert_eq!(
            record
                .by_forge
                .get("obs/default")
                .expect("obs/default counts")
                .dispatched,
            1
        );
    }

    #[test]
    fn pipeline_by_forge_line_names_an_empty_cycle() {
        // An empty cycle logs a line too: the store records the
        // pass, so the log must say the pass dispatched nothing
        // instead of saying nothing at all.
        assert_eq!(
            pipeline_by_forge_line(&std::collections::BTreeMap::new()),
            "pipeline by forge: none dispatched or skipped"
        );
        let by_forge = std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 2,
                skipped: 1,
                cap_stopped: 0,
            },
        )]);
        assert_eq!(
            pipeline_by_forge_line(&by_forge),
            "pipeline by forge: obs/default dispatched 2 skipped 1 cap-stopped 0"
        );
    }

    #[test]
    fn save_after_cleanup_rolls_back_first_seen_on_failure() {
        // Force the save to fail: the queue path becomes a
        // directory, so the atomic rename fails.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, client) = test_notifier();
        queue.set_notifier(notifier);
        assert!(queue.notifier().notify(&NotifyEvent::hygiene_package(
            "home:alice",
            "broken",
            "long-broken",
            HYGIENE_NOW
        )));
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW,
            String::new(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "pkg:home:alice/other".to_string(),
            HYGIENE_NOW,
            String::new(),
            &live(),
        );
        // The save creates the file, so remove it first.
        queue.set_cleanup_last_run(Some(1000), &live());
        queue.save(&live()).unwrap();
        // The cleanup run set the last-run time before the save.
        queue.set_cleanup_last_run(Some(HYGIENE_NOW), &live());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(!save_after_cleanup(
            &mut queue,
            &live(),
            &CleanupRun {
                newly_recorded: vec![("pkg:home:alice/broken".to_string(), None)],
                prev_last_run: Some(1000),
                prev_backoff: CleanupBackoff::cleared(),
                trigger: None,
                swept: true,
                auth_rejected: None,
                held: 0,
                newly_qualified: 0,
                due: 0,
                execution: ExecutionReport::default()
            }
        ));
        // The pending event was discarded, not sent, and only the
        // recorded key was rolled back.
        assert!(client.posted().is_empty());
        assert!(
            !queue
                .hygiene_first_seen()
                .contains_key("pkg:home:alice/broken")
        );
        assert!(
            queue
                .hygiene_first_seen()
                .contains_key("pkg:home:alice/other")
        );
        // A failed save restores the last-run time the run
        // replaced, so the next cycle's timer is still due.
        assert_eq!(queue.cleanup_last_run(), Some(1000));
        let _ = std::fs::remove_dir(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.to_str().unwrap()));
    }

    #[test]
    fn save_after_cleanup_restores_replaced_record_on_failure() {
        // The run re-qualified an entry on new evidence, replacing
        // a record that was already notified and saved. A failed
        // save must put the old record back, not drop the entry's
        // history: the old notification was already delivered, and
        // dropping it would restart the grace and re-notify from
        // scratch.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, client) = test_notifier();
        queue.set_notifier(notifier);
        assert!(queue.notifier().notify(&NotifyEvent::hygiene_package(
            "home:alice",
            "broken",
            "long-broken",
            HYGIENE_NOW
        )));
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            1000,
            "old reason".to_string(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "pkg:home:alice/other".to_string(),
            HYGIENE_NOW,
            String::new(),
            &live(),
        );
        // The save creates the file, so remove it first.
        queue.set_cleanup_last_run(Some(1000), &live());
        queue.save(&live()).unwrap();
        // The cleanup run set the last-run time before the save, so
        // the save persists it.
        queue.set_cleanup_last_run(Some(HYGIENE_NOW), &live());
        // The run re-qualified the entry on new evidence, replacing
        // the saved record.
        let replaced = queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW,
            "new reason".to_string(),
            &live(),
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(!save_after_cleanup(
            &mut queue,
            &live(),
            &CleanupRun {
                newly_recorded: vec![("pkg:home:alice/broken".to_string(), replaced)],
                prev_last_run: Some(1000),
                prev_backoff: CleanupBackoff::cleared(),
                trigger: None,
                swept: true,
                auth_rejected: None,
                held: 0,
                newly_qualified: 0,
                due: 0,
                execution: ExecutionReport::default()
            }
        ));
        // The pending event was discarded, not sent, and the
        // replaced record was restored.
        assert_eq!(queue.notifier().pending_len(), 0);
        assert!(client.posted().is_empty());
        assert_eq!(
            queue.hygiene_first_seen().get("pkg:home:alice/broken"),
            Some(&HygieneFirstSeen {
                first_seen: 1000,
                notified_reason: "old reason".to_string(),
            })
        );
        assert!(
            queue
                .hygiene_first_seen()
                .contains_key("pkg:home:alice/other")
        );
        // A failed save restores the last-run time the run
        // replaced, so the next cycle's timer is still due.
        assert_eq!(queue.cleanup_last_run(), Some(1000));
        let _ = std::fs::remove_dir(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.to_str().unwrap()));
    }

    #[test]
    fn save_after_cleanup_restores_nonzero_backoff_on_failure() {
        // A queue already carrying a failure backoff: the run
        // changes both the retry deadline and the failure count,
        // the save fails, and both previous values come back —
        // not the default None/0 a fresh queue would restore.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue.set_cleanup_backoff(
            CleanupBackoff::failed(5000, std::num::NonZeroU32::new(3).unwrap()),
            &live(),
        );
        queue.set_cleanup_last_run(Some(1000), &live());
        queue.save(&live()).unwrap();
        // The run re-armed the backoff and advanced the timer.
        queue.set_cleanup_backoff(
            CleanupBackoff::failed(9999, std::num::NonZeroU32::new(4).unwrap()),
            &live(),
        );
        queue.set_cleanup_last_run(Some(HYGIENE_NOW), &live());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(!save_after_cleanup(
            &mut queue,
            &live(),
            &CleanupRun {
                newly_recorded: Vec::new(),
                prev_last_run: Some(1000),
                prev_backoff: CleanupBackoff::failed(5000, std::num::NonZeroU32::new(3).unwrap(),),
                trigger: Some(CleanupTrigger::Timer),
                swept: false,
                auth_rejected: None,
                held: 0,
                newly_qualified: 0,
                due: 0,
                execution: ExecutionReport::default()
            }
        ));
        assert_eq!(queue.cleanup_retry_after(), Some(5000));
        assert_eq!(queue.cleanup_failure_count(), 3);
        assert_eq!(queue.cleanup_last_run(), Some(1000));
        let _ = std::fs::remove_dir(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.to_str().unwrap()));
    }

    #[test]
    fn cleanup_last_run_survives_reload_after_save() {
        // The last-run time is set before the cycle's save, so the
        // save persists it and the next cycle's reload reads it
        // back: setting it only in memory after the save would be
        // reverted by the reload and the timer would fire every
        // cycle.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        let http = hygiene_http();
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        let run = run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::ReportOnly.may_act(),
            &live(),
        );
        assert_eq!(run.prev_last_run, None);
        assert!(save_after_cleanup(&mut queue, &live(), &run));
        assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW));
        // The next cycle reloads the store from disk: the last-run
        // time and the first-seen records survive it.
        maybe_reload_queue(&mut queue, true, &live());
        assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW));
        assert_eq!(queue.hygiene_first_seen().len(), 2);
    }

    #[test]
    fn cleanup_holds_due_entries_with_undelivered_notifications() {
        // Both entries are due by grace, but their notifications
        // were never delivered (no notify, no flush): enforcement
        // is held, not run — a failing webhook must never let the
        // grace period run untold. The held entries
        // keep first-seen, and their notifications are re-queued
        // for this cycle's flush.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, client) = test_notifier();
        queue.set_notifier(notifier);
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        let http = hygiene_http()
            .with(
                &open_requests_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_delete(DELETE_URL, "<status code=\"ok\"/>")
            .with_put(
                "https://api.opensuse.org/source/home:alice/_meta",
                "<status code=\"ok\"/>",
            );
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::Live.may_act(),
            &live(),
        );
        // Nothing was enforced: no delete, no meta write.
        assert!(http.deletes().is_empty());
        assert!(http.puts().is_empty());
        assert_eq!(queue.hygiene_first_seen().len(), 2);
        // The held notifications were re-queued: flushing sends
        // them, so the next trigger enforces once delivered.
        queue.notifier().flush(&live());
        let posted = client.posted();
        assert!(
            posted
                .iter()
                .any(|(_, body)| body.contains("home:alice/broken"))
        );
        assert!(
            posted
                .iter()
                .any(|(_, body)| body.contains("home:alice/openSUSE_Leap_15.6"))
        );
    }

    #[test]
    fn cleanup_ambiguous_repo_is_notified_but_never_enforced() {
        // The target project 404s: the obsolete repository is
        // notified once but never enforced, even past grace and
        // with its notification delivered — a visibility or
        // permission regression must never delete a live
        // repository.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        let seen = HYGIENE_NOW - CLEANUP_GRACE_SECS - 1;
        let ambiguous_repo_reason = format!(
            "{} (path openSUSE:Leap:15.6/standard)",
            crate::hygiene::AMBIGUOUS_TARGET_PROJECT_REASON
        );
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            seen,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            seen,
            ambiguous_repo_reason.clone(),
            &live(),
        );
        notify_seeded(&mut queue, seen, &ambiguous_repo_reason, &live());
        let http = hygiene_http_ambiguous()
            .with(
                &open_requests_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_delete(DELETE_URL, "<status code=\"ok\"/>")
            .with_put(
                "https://api.opensuse.org/source/home:alice/_meta",
                "<status code=\"ok\"/>",
            );
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::Live.may_act(),
            &live(),
        );
        // The package landed; the repository was never attempted.
        assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
        assert!(http.puts().is_empty());
        assert_eq!(queue.hygiene_first_seen().len(), 1);
        assert!(
            queue
                .hygiene_first_seen()
                .contains_key("repo:home:alice/openSUSE_Leap_15.6")
        );
    }

    #[test]
    fn cleanup_missing_package_is_already_gone() {
        // The package was deleted out from under the sweep: the
        // delete 404s, and that is already-gone, not a failure —
        // the entry's first-seen record is cleared instead of
        // being kept for retry.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        let seen = HYGIENE_NOW - CLEANUP_GRACE_SECS - 1;
        queue.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            seen,
            seeded_package_reason(),
            &live(),
        );
        queue.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            seen,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            &live(),
        );
        notify_seeded(
            &mut queue,
            seen,
            "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
            &live(),
        );
        let http = hygiene_http()
            .with(
                &open_requests_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_delete_status(DELETE_URL, 404, "")
            .with_put(
                "https://api.opensuse.org/source/home:alice/_meta",
                "<status code=\"ok\"/>",
            );
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        run_cleanup_if_due(
            &obs,
            &config,
            &mut queue,
            path.to_str().unwrap(),
            HYGIENE_NOW,
            crate::live_gate::LiveGate::Live.may_act(),
            &live(),
        );
        // The delete was attempted and the package was already
        // gone; both entries landed, so no first-seen remains.
        assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
        assert_eq!(http.puts().len(), 1);
        assert!(queue.hygiene_first_seen().is_empty());
    }
}
