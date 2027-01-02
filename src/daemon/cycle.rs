use super::*;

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

impl std::error::Error for PollError {}

/// Circuit breaker for rejected credentials. Tripped by an auth
/// rejection, it blocks every forge-touching stage (poll,
/// pipeline, cleanup) while the credential fingerprint is
/// unchanged, until one probe cycle after
/// [`AUTH_BREAKER_PROBE_SECONDS`]. A changed fingerprint (rotated
/// token, changed forge/instance selection) probes immediately. The fingerprint is
/// a hash of credential material; it is never logged.
#[derive(Debug)]
pub struct AuthBreaker {
    pub(crate) tripped: Option<TrippedAuth>,
    /// Random salt for the credential fingerprint, persisted
    /// with the tripped state so a restart recomputes the same
    /// fingerprint for the same credentials. The salt makes the
    /// persisted SHA-256 digest differ per install, defeating
    /// precomputation across installs; it is change detection,
    /// not password storage — the salt sits beside the digest,
    /// so a state-file reader can still test credential guesses
    /// against it, and the state file's `0600` mode is the
    /// barrier against other local users reading it.
    pub(crate) salt: [u8; 16],
    /// The daemon-shared broker state the trip latches: a
    /// breaker trip refuses every running broker's next
    /// credential presentation, not only the next cycle's.
    pub(crate) broker_state: Option<std::sync::Arc<crate::worker_broker::BrokerState>>,
    /// The latch epoch this breaker last judged: a sync
    /// re-arms only on a newer rejection, never refreshes
    /// the trip an unchanged latch already caused.
    pub(crate) seen_latch_epoch: u64,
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
pub(crate) fn new_breaker_salt() -> [u8; 16] {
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

pub(crate) fn salt_hex(salt: &[u8; 16]) -> String {
    salt.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Parse a persisted salt: exactly the 32 lowercase hex
/// characters [`salt_hex`] writes. Anything else is malformed
/// state and the caller fails safe.
pub(crate) fn salt_from_hex(text: &str) -> Option<[u8; 16]> {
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
pub(crate) fn is_fingerprint(text: &str) -> bool {
    crate::digest::is_lower_hex_digest(text, 64)
}

#[derive(Debug)]
pub(crate) struct TrippedAuth {
    pub(crate) fingerprint: String,
    pub(crate) tripped_at: u64,
    pub(crate) reason: String,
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
    pub(crate) fn parse_state(text: &str) -> Result<(u64, String, [u8; 16]), String> {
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
    pub(crate) fn restored(tripped_at: u64, fingerprint: String, salt: [u8; 16], now: u64) -> Self {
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
    pub(crate) fn load_readonly(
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
    pub(crate) fn fail_safe(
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
pub(crate) fn quarantine_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut quarantine = path.as_os_str().to_os_string();
    quarantine.push(".corrupt");
    std::path::PathBuf::from(quarantine)
}

/// Remove one auth-breaker state file; already-gone is success.
/// A removal fsyncs the parent directory before returning, so
/// the clear's quarantine removal is durable before the state
/// removal starts (see [`AuthBreaker::save`]); the fsync
/// failure policy is [`crate::atomic::sync_parent_dir`]'s.
pub(crate) fn remove_state_file(path: &std::path::Path, what: &str) -> Result<(), String> {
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

pub(crate) fn default_obs_binding(
    geectl_http: &UreqClient,
) -> Result<(SshObsClient<'_>, String), String> {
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
pub(crate) fn is_credential_env_name(name: &str) -> bool {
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
pub(crate) fn is_token_env_name(name: &str, token_env: &str) -> bool {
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
pub(crate) fn credential_selection(config: &Config) -> Vec<u8> {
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
pub(crate) fn credential_fingerprint(config: &Config, salt: &[u8; 16]) -> String {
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
            for entry in &scan.unscannable {
                files.push(Some(
                    format!("unscannable:{}:{}", entry.alias, entry.reason).into_bytes(),
                ));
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
pub(crate) fn descriptor_fingerprint_bytes(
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
pub(crate) fn descriptor_file_fingerprint_inputs(
    descriptor: &ResolvedCredential,
) -> Vec<Option<Vec<u8>>> {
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
pub(crate) fn credential_fingerprint_of(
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
    /// terminal by the sweep: absent from the cycle's complete
    /// poll (the ref left the server or the watch), or a listed
    /// GitLab record outside the watch scope.
    pub marked_terminal: usize,
}

/// Why the ingest sweep retires a record: absence from a
/// complete poll, or a listed GitLab target outside the watch
/// scope. Carried through the sweep so the log names the
/// actual reason — a listed record is not "no longer listed".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetirementReason {
    Absent,
    OutOfScope,
}

impl RetirementReason {
    pub(crate) fn log_phrase(self) -> &'static str {
        match self {
            RetirementReason::Absent => "is no longer listed",
            RetirementReason::OutOfScope => "is outside the watch scope",
        }
    }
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
pub(crate) fn ingest_handle_parts(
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

pub(crate) fn ingest_key(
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
pub(crate) fn item_is_open(item: &SourceItem) -> bool {
    if item.forge == ForgeKind::Bugwarden {
        return crate::sources::bugwarden::is_open_status(&item.status);
    }
    if item.forge == ForgeKind::Jira {
        return crate::sources::jira::is_open_category_key(&item.status);
    }
    item.status == "open" || item.status == "opened"
}

/// Ingest one poll's items into the review queue: each submission
/// becomes or refreshes a record keyed by (instance alias,
/// reference), `binding: None` until `discover()` fills it in;
/// acting stages refuse binding-less records. Status follows the
/// item (`open`/`opened` stays open, else terminal), and either
/// `discover()` or the upsert re-opens a record the server shows
/// open, so either order converges. Existing records keep their
/// binding and classification.
///
/// A GitHub/GitLab/Bugwarden/Jira/Redmine record absent from a
/// complete, untruncated poll is marked terminal; `complete_polls`
/// names the (forge, alias) pairs that polled completely, and an
/// absent record is never retired on an incomplete read. The
/// delivered set holds every keyable polled item before ingest
/// filters, so a listed-but-skipped item stays open — except a
/// listed GitLab item outside the shared watch scope, whose
/// record retires on that fresh scope evidence (the global
/// GitLab poll is its only retirement read; it has no by-id
/// re-check leg). A GitLab row with no derivable project path
/// makes its poll truncated. Bugs become binding-less,
/// triage-only records, retired by the same sweep. Other
/// out-of-scope items are skipped at ingest only and still
/// count as delivered (bug scope is `Config::watched_bug`); the
/// scope-retirement split is stated in `docs/review-queue.md`. The
/// ingest saves the queue.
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
pub(crate) fn ingest_poll_items_with_vars(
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
    // The acting scope prepared once: watch scopes and the
    // active queue entries' packages fold here, so the ingest
    // check asks per item and reads the same bound-work
    // predicate the acting stage reads.
    let action_scope =
        crate::review_queue::PreparedReviewActionScope::new(config, review.store.entries());
    let mut delivered: HashSet<(String, String)> = HashSet::new();
    // Listed GitLab items the shared watch scope no longer
    // covers: fresh per-item scope evidence, so their records
    // retire even when the global poll truncated — absence
    // needs a complete poll, a listed out-of-scope target does
    // not. Human-decided and escalated records are spared at
    // the sweep below, like every scope retirement.
    let mut listed_out_of_scope: HashSet<(String, String)> = HashSet::new();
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
        // Repository forges also count bound work
        // (`admits_bound_target`, the acting scope's predicate):
        // a pending or in-progress entry binding the package is
        // involvement, so a listed target the acting stage
        // would process is admitted and refreshed here instead
        // of retiring below on the scope evidence.
        let scope = &action_scope.scopes[&item.forge];
        let in_scope = match item.forge {
            ForgeKind::Obs | ForgeKind::Gitea | ForgeKind::GitLab => {
                scope.admits_bound_target(&item.target, &action_scope.active_packages[&item.forge])
            }
            _ => scope.admits_target(&item.target),
        };
        if !in_scope {
            if item.forge == ForgeKind::GitLab
                && let Some((instance, reference, _)) = &key
            {
                listed_out_of_scope.insert((instance.clone(), identity_reference(reference)));
            }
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
        // The polled target rides on the record: scope
        // judges it while the record has no binding or
        // snapshot — tracker records never gain either, and
        // Bugzilla/Redmine references name only an id.
        record.ingest_target = item.target.clone();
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
    // Redmine record a complete poll did not list left the
    // server or the poll-level watch. The delivered set keys on
    // (instance, reference), the record key, and holds every
    // polled item the ingest can key, including ones the
    // ingest-side filters skipped, so a GitLab rename retires
    // the old-path record while the new-path one upserts above,
    // and a listed-but-excluded item never retires its record —
    // except a listed GitLab item outside the shared watch
    // scope (`listed_out_of_scope`): GitLab polls globally and
    // has no by-id re-check leg, so without this leg a narrowed
    // scope would strand its record open forever, unlike
    // OBS/Gitea (re-check) and Bugzilla (by-id re-check). The
    // split across the three legs is stated once in
    // `docs/review-queue.md` (Scope retirement). A GitLab row
    // with no derivable project path has no key; its poll
    // reports truncated, so the forge is absent from
    // `complete_polls` and the absence sweep skips it.
    let missing: Vec<(String, String, RetirementReason)> = review
        .entries()
        .iter()
        .filter_map(|record| {
            if record.status == "terminal" {
                return None;
            }
            // A human-decided or escalated record is never
            // swept: the decision is final (`record_human_decision`
            // already terminalizes it) and an escalation is the
            // human surface — neither retires on absence or on
            // scope narrowing alone, the same protection the
            // OBS/Gitea re-check applies. Only fresh server state
            // showing the ref closed or gone retires one.
            if record.human_decision.is_some() || record.escalation_reason.is_some() {
                return None;
            }
            let forge = match ForgeKind::from_str(record.backend.as_str()) {
                Ok(forge) if forge.is_swept_on_absence() => forge,
                _ => return None,
            };
            let key = (
                record.instance.clone(),
                identity_reference(&record.reference),
            );
            // A listed out-of-scope GitLab record retires on
            // the fresh scope evidence alone, complete poll or
            // not; every other retirement here is absence from
            // a complete poll.
            if forge == ForgeKind::GitLab && listed_out_of_scope.contains(&key) {
                return Some((
                    record.instance.clone(),
                    record.reference.clone(),
                    RetirementReason::OutOfScope,
                ));
            }
            if !complete_polls
                .iter()
                .any(|(poll_forge, instance)| *poll_forge == forge && instance == &record.instance)
            {
                return None;
            }
            if delivered.contains(&key) {
                return None;
            }
            Some((
                record.instance.clone(),
                record.reference.clone(),
                RetirementReason::Absent,
            ))
        })
        .collect();
    for (instance, reference, reason) in missing {
        if review.mark_terminal(&instance, &reference) {
            report.marked_terminal += 1;
            eprintln!(
                "ingest: {reference} on {instance} {}: marked terminal",
                reason.log_phrase()
            );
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
pub(crate) fn client_labels(instance: &Instance, forge: &str) -> Vec<String> {
    crate::review_queue::client_labels(instance, forge)
}

/// The (forge, label) keys one instance contributes to
/// `label_to_alias`, for the arms whose clients built. A label is
/// the URL host, the geectl alias, or the forge name for the default
/// instance — the same labels `client_for` resolves per forge. An
/// arm that did not build contributes nothing: its labels must not
/// claim the map, or a second instance at the same host would lose
/// its own forge's entries first-wins to an instance that cannot
/// serve them.
pub(crate) fn built_label_keys(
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
pub(crate) fn descriptors_by_forge_url(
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
/// drop every non-Jira poll item. Jira polls in a scope of just
/// its keys (`scope_for_forge`).
/// Bare package names are updater entries, not repositories, so
/// they name no repository here — but a list of only bare names
/// is not the broad opt-in: it admits no repository target, and
/// `scope_for_forge` reads that distinction for the OBS/Gitea
/// arms. The ingest filter still applies the exact predicate,
/// exclusions included, which the scope's exact match cannot
/// express.
pub(crate) fn watch_scope(config: &Config) -> PollScope {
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
/// GitHub polls its configured repos only, so it polls in the
/// broad scope over that configured list. GitLab has no
/// configured project list: it polls the instance-wide open
/// list (`scope=all`) in the shared scope and ingest admits
/// the shared watch scope plus bound work — on an empty
/// `packages` list without the broad opt-in that admits only
/// targets a pending or in-progress entry binds, and the poll
/// is the retirement read that retires listed out-of-scope
/// records (and, when complete, absent ones). Jira polls in
/// a scope of just its configured project keys — the shared
/// scope would admit no Jira issue (a bare key never equals a
/// `project/package` target), and folding the keys into the
/// shared scope would narrow it to Jira keys only. The GitLab
/// poll lists the instance-wide open list under every package
/// list shape: ingest is its filter (the shared watch scope
/// plus bound work), and the listed rows are the retirement
/// evidence, so a poll scope naming only the qualified
/// `packages` entries would filter bound work a bare selector
/// admits and let the absence sweep terminalize it, and would
/// manufacture absence for listed out-of-scope records instead
/// of retiring them on the listed row. The OBS/Gitea
/// arms poll in the shared watch scope, naming only the
/// qualified entries that can admit a target there
/// (`Config::qualified_entries_for`) — a bare-only list, every
/// qualified entry excluded, a nested GitLab path, or an
/// OBS-only colon entry on the Gitea arm admits nothing, and
/// the poll searches nothing instead of global-searching every
/// cycle for rows ingest drops. An empty `packages` list polls
/// globally only on the explicit broad opt-in
/// (`watch_all_packages: true`); without it the scope is the
/// involvement scope and the OBS/Gitea poll searches nothing —
/// maintained targets arrive through the incoming poll and
/// queued repositories through review discovery. Known
/// OBS/Gitea records still re-check by id in review discovery,
/// so no record strands.
pub(crate) fn scope_for_forge(config: &Config, shared: &PollScope, forge: ForgeKind) -> PollScope {
    match config.forge_scope(forge) {
        ForgeScope::ExclusionsOnly | ForgeScope::ExclusionsOnlyWholeName => PollScope::default(),
        ForgeScope::Listed(projects) => PollScope::listed(projects),
        ForgeScope::Shared if matches!(forge, ForgeKind::Obs | ForgeKind::Gitea) => {
            if config.packages.is_empty() {
                if config.watch_all_packages {
                    // The explicit broad opt-in: exclusions
                    // filter at ingest, the global search lists.
                    return shared.clone();
                }
                // The involvement scope: no global search.
                // The incoming poll escalates what the acting
                // login owns; review discovery searches the
                // queued repositories and re-checks known
                // records by id.
                return PollScope::admit_none(shared.limit);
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
        // GitLab: the instance-wide listing, bounded by the
        // shared limit; ingest filters and retires (above).
        ForgeScope::Shared => PollScope {
            repositories: Vec::new(),
            limit: shared.limit,
            admit_none: false,
        },
    }
}

/// What one poll's per-forge outcomes add up to, for the cycle
/// summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OutcomeCounts {
    /// Forges that polled.
    pub(crate) polled: usize,
    /// Forges skipped because they are down.
    pub(crate) skipped_down: usize,
    /// Forges skipped because they are not configured.
    pub(crate) skipped_not_configured: usize,
    /// Forges skipped because they answered with a malformed
    /// response (their items wait; the other forges still polled).
    pub(crate) skipped_wrong_response: usize,
    /// Forges whose poll truncated: the row limit reached, an
    /// unkeyable row, an unreadable repo, or the page cap.
    pub(crate) truncated: usize,
}

/// Fold one poll's per-forge outcomes into the summary counts. A
/// truncated poll may omit open items, never a complete list — it
/// is counted here so the cycle log says the poll was partial
/// instead of silently ingesting a partial list as if it were the
/// whole list.
pub(crate) fn fold_poll_outcomes(outcomes: &[ForgePoll]) -> OutcomeCounts {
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
pub(crate) fn hosts_for(config: &Config, forge: ForgeKind) -> Vec<String> {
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
pub(crate) fn poll_and_ingest_with_tokens(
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
    for entry in &scan.unscannable {
        eprintln!(
            "instance {} is unscannable ({}): its forges are not polled",
            crate::notify::strip_newlines(&entry.alias),
            crate::notify::strip_newlines(&entry.reason)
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
        if instance.obs_credentials.is_some() {
            match crate::review_queue::build_arm_client(instance, ForgeKind::Obs, geectl_http) {
                Ok(crate::review_queue::ArmClient::Obs(obs)) => {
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
                Ok(crate::review_queue::ArmClient::Gitea(_)) => unreachable!(),
                Err(e) => eprintln!(
                    "cannot build the OBS client for {} ({e}): its OBS arm is not polled",
                    instance.alias
                ),
            }
        }
        if instance.gitea_credentials.is_some() {
            match crate::review_queue::build_arm_client(instance, ForgeKind::Gitea, geectl_http) {
                Ok(crate::review_queue::ArmClient::Gitea(gitea)) => {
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
                Ok(crate::review_queue::ArmClient::Obs(_)) => unreachable!(),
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
pub(crate) fn rollback_hygiene_first_seen(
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
                    record.held_never_enforce,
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
            queue.set_hygiene_unrecorded(run.prev_unrecorded, dry_run);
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
pub(crate) fn hold_undelivered_due(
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
    /// The qualified-but-unrecorded counts the run replaced
    /// (the caller restores them when the save fails, like
    /// `prev_last_run`).
    pub prev_unrecorded: crate::queue::HygieneUnrecorded,
    /// Qualified entries this run could not record a
    /// notification for, all causes (see
    /// `HygieneUnrecorded`).
    pub unrecorded_qualified: usize,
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
    pub(crate) fn not_run(queue: &Queue, trigger: Option<CleanupTrigger>) -> Self {
        CleanupRun {
            newly_recorded: Vec::new(),
            prev_last_run: queue.cleanup_last_run(),
            prev_backoff: queue.cleanup_backoff(),
            prev_unrecorded: queue.hygiene_unrecorded(),
            unrecorded_qualified: 0,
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
    /// Qualified entries whose notification was not
    /// recorded (notifier disabled, notify trust human, or
    /// duplicate): still qualifying, never in grace.
    pub unrecorded_qualified: usize,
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
            unrecorded_qualified: run.unrecorded_qualified,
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
            unrecorded_qualified: 0,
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
pub(crate) fn run_cleanup_triggered(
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
    let prev_unrecorded = queue.hygiene_unrecorded();
    let mut unrecorded = crate::queue::HygieneUnrecorded::default();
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
                match queue.notifier().notify_outcome(&event) {
                    NotifyOutcome::Recorded => {
                        let replaced = queue.set_hygiene_first_seen(
                            entry.key.clone(),
                            now,
                            entry.reason.clone(),
                            entry.held_never_enforce,
                            dry_run,
                        );
                        newly_recorded.push((entry.key.clone(), replaced));
                    }
                    NotifyOutcome::Disabled => {
                        unrecorded.notifier_disabled += 1;
                        eprintln!(
                            "cleanup: notifier disabled, cannot notify about {} — first-seen not recorded, entry will not be enforced",
                            entry.key
                        );
                    }
                    NotifyOutcome::SuppressedByTrust => {
                        unrecorded.notify_suppressed += 1;
                        eprintln!(
                            "cleanup: notify trust is human, notification about {} suppressed — first-seen not recorded, entry will not be enforced",
                            entry.key
                        );
                    }
                    NotifyOutcome::Duplicate => {
                        unrecorded.duplicate += 1;
                        eprintln!(
                            "cleanup: {} already notified, first-seen not recorded",
                            entry.key
                        );
                    }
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
            // The completed sweep's qualified-but-unrecorded
            // counts replace the previous sweep's whole, so
            // the published hygiene state names entries still
            // qualifying outside the findings instead of
            // reading clean over them.
            queue.set_hygiene_unrecorded(unrecorded, dry_run);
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
        prev_unrecorded,
        unrecorded_qualified: if swept { unrecorded.total() } else { 0 },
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
pub(crate) fn maybe_reload_queue(queue: &mut Queue, queue_clean: bool, dry_run: &DryRun) -> bool {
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
