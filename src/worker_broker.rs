//! Daemon-mediated OBS operations for the opencode worker.
//!
//! The worker container holds no OBS credential, no geectl config
//! and no agent socket. It holds a per-run broker token: a scoped
//! credential that authorizes only the typed operations below,
//! only for the assignment the daemon stamped at spawn (plan arm,
//! instance URL, package, devel project, branch project, release
//! project), and only until the run deadline: no new operation
//! starts after the deadline or after the broker is stopped,
//! while an operation already executing runs to completion. The
//! daemon serves the operations over a Unix
//! socket in the per-run workdir and executes them with its own
//! credentials through geectl's typed library. A request carries
//! no project or package coordinates of its own: every operation
//! resolves its target from the stamped scope, so a compromised
//! or prompt-injected worker cannot name another project, file a
//! submit request, or read the daemon credential.

use crate::digest::is_gate_tree_key;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The broker socket file name inside the per-run workdir. The
/// workdir mounts at `/work` in the container, so the worker
/// reaches the socket at `/work/.obs-broker`.
pub const BROKER_SOCKET_FILE: &str = ".obs-broker";
/// The environment variable naming the broker socket path inside
/// the worker container.
pub const BROKER_SOCKET_ENV: &str = "FRESHCRAB_OBS_BROKER";
/// The environment variable carrying the per-run broker token
/// inside the worker container.
pub const BROKER_TOKEN_ENV: &str = "FRESHCRAB_OBS_BROKER_TOKEN";
/// The checkout directory name inside the per-run workdir: the
/// broker checks the branch package out under it and commits
/// from it, so the worker edits plain files and never holds a
/// credential-bearing working-copy record of its own.
pub const CHECKOUT_DIR: &str = "checkout";
/// The download directory name inside the per-run workdir for
/// built RPMs the broker fetches for rpmcrab validation.
pub const RPMS_DIR: &str = "rpms";

/// The largest broker request the daemon reads. The largest
/// legitimate request carries a prjconf candidate; 1 MiB is
/// generous headroom and bounds what a worker can make the
/// daemon allocate.
const MAX_REQUEST_BYTES: u64 = 1_048_576;
/// The total bound on reading one broker request line. The
/// worker writes its one request immediately on connect, so
/// a peer that sends nothing (or drips) must not hold the
/// single serial broker thread until the run deadline.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest broker response the client reads. A build log
/// tail is capped at 4 MiB by geectl; 8 MiB covers its JSON
/// escaping.
const MAX_RESPONSE_BYTES: u64 = 8_388_608;

/// Which plan arm a broker scope was stamped for. The arm is
/// explicit authorization state: branch vs maintenance-branch is
/// decided from it, never inferred from which project fields are
/// present — a git-maintained Leap plan carries a release project
/// as its specified-repository baseline and must not gain the OBS
/// maintenance branch from that presence. The OBS arm is the SLE
/// 12/15 incident arm: SLE 12/15 are supported and still use OBS
/// Maintenance workflows, so Leap 15.6 reaching end-of-life
/// removes Leap's use of the arm, not the arm's merit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrokerArm {
    /// Factory: branch from the devel project.
    Factory,
    /// SLE 12/15 OBS incident: maintenance-branch into the
    /// branch project, specified repository against the proven
    /// SLE update project. No Leap release stamps this arm.
    SleObs,
    /// Leap maintained on Gitea: no OBS branch operation at all;
    /// the release project is only the specified-repository
    /// baseline.
    LeapGitea,
}

/// The assignment a broker token authorizes, stamped by the
/// daemon at spawn from the plan and the resolved instance.
/// Operations resolve every coordinate from this scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerScope {
    pub run_id: String,
    pub package: String,
    /// The plan arm this scope authorizes (see [`BrokerArm`]).
    pub arm: BrokerArm,
    /// The devel project a Factory branch comes from. `Some`
    /// exactly on the Factory arm.
    pub devel_project: Option<String>,
    /// The package name in the devel project (a rename can make
    /// it differ from `package`).
    pub devel_package: Option<String>,
    /// The per-submission branch project every write targets.
    pub branch_project: String,
    /// The package name in the branch project the gate stamp
    /// identity capture reads: the devel package on the
    /// Factory arm (a rename lands under its devel name), the
    /// maintained instance's target package on the SLE OBS
    /// arm, the entry package on the Gitea arm.
    pub branch_package: String,
    /// The fork the Gitea arm's stamp identity reads, stamped
    /// at spawn from the pool resolution and the Gitea login.
    /// `Some` exactly on the Leap Gitea arm.
    pub gitea_fork: Option<GiteaForkScope>,
    /// The release project a maintenance candidate builds
    /// against, for the specified-repository operations: the
    /// Leap project on the Gitea arm, the proven SLE update
    /// project on the SLE OBS arm. `Some` exactly on those arms.
    pub release_project: Option<String>,
    /// The resolved instance alias: it selects the alias-scoped
    /// Gitea transport credential when `instance_alias_configured`
    /// is set; the URL selects the OBS server.
    pub instance_alias: String,
    /// True when the alias is literally configured in geectl's
    /// `[instances]` table. The synthesized `default` reads no
    /// alias variables, so its Gitea transport resolves from the
    /// plain scope instead.
    pub instance_alias_configured: bool,
    /// True when the resolved instance is the filing (default)
    /// instance: only then may the plain Gitea transport
    /// credential scope supply the token or key when the alias
    /// scope carries none. A configured `default` alias is the
    /// default instance too; a non-default instance never
    /// receives the plain scope.
    pub instance_is_default: bool,
    /// The OBS API URL the daemon resolved for this run. Empty
    /// means the daemon's configured default URL.
    pub obs_url: String,
    /// The operating mode stamped at dispatch (see
    /// `crate::live_gate`): a mutating operation is judged by
    /// the more restrictive of this stamp and the daemon's
    /// current gate, so a flip toward safe refuses new
    /// mutations and a flip toward live never upgrades the run.
    /// `None` on scopes stamped before the field existed: those
    /// judge by the current gate alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<crate::live_gate::LiveGate>,
}

/// The daemon-wide broker state shared by every running
/// broker: the current operating gate and the daemon-shared
/// auth latch. One instance lives in the daemon (shared with
/// the API thread and the auth breaker); a config reload or a
/// breaker trip updates it, and every broker thread reads it
/// before starting an operation, so a safe flip or a rejected
/// credential binds workers already running instead of only
/// the next dispatch. Tests construct isolated instances.
///
/// The auth latch is one state machine with one transition
/// API on this type: publish, resolve, trip, snapshot-clear
/// and sync. No caller clears the latch unconditionally, and
/// no rejection binds a generation captured before the
/// credential it presented was resolved.
#[derive(Debug)]
pub struct BrokerState {
    /// Process-unique identity: a latch snapshot carries it,
    /// so a clear can never land on a different state's latch
    /// whose epoch merely coincides.
    id: u64,
    /// The daemon cycle's gate: the one publication that may
    /// loosen (a held dry flip forcing the kill switch for
    /// one cycle releases when the hold persists).
    cycle_gate: AtomicU8,
    /// The restriction published beside the cycle gate (an
    /// API reload's boundary ratchet): tighten-only, so a
    /// cycle reset storing a stale boundary read can never
    /// overwrite a clamp that landed after the read. The
    /// boundary ratchets toward safe for the process
    /// lifetime, so the restriction never loosens either.
    restriction: AtomicU8,
    /// The trust restriction published beside the gate
    /// restriction: the boundary's ratcheted trust
    /// surfaces, tighten-only by the safer-merge, so a
    /// mid-cycle trust flip toward human/audit binds the
    /// running cycle's filings and acts the same way a
    /// gate flip does. Seeded all-agent (the merge
    /// identity): only a published flip tightens it. The
    /// releaser surface is never published here — the
    /// audited operator switch may move it toward live,
    /// which a tighten-only restriction would strand; it
    /// keeps its switch-generation mechanism instead.
    trust_restriction: Mutex<crate::config::TrustSettings>,
    auth: Mutex<BrokerAuth>,
}

/// Recomputes the daemon credential generation from the
/// current credential sources. The daemon publishes it with
/// each cycle's generation, so a broker resolving a rotated
/// credential mid-cycle binds its rejection to the generation
/// it actually presented, in the same identity space the
/// breaker syncs against.
pub type CredentialGenerationResolver = Arc<dyn Fn() -> String + Send + Sync>;

/// The sequence stamp of one credential-generation
/// publication or resolution. Stamps order evidence: a sync
/// carrying an older stamp than the published generation
/// judges a stale fingerprint and must not release a latch
/// bound to the newer resolved generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GenerationStamp {
    sequence: u64,
}

impl GenerationStamp {
    /// No publication yet: older than every real stamp.
    pub const UNPUBLISHED: Self = GenerationStamp { sequence: 0 };
}

/// One broker credential resolution's generation evidence:
/// the generation recomputed after the credential resolved
/// (`None` when no resolver is published: unknown evidence,
/// fails closed) and the stamp ordering it against the
/// daemon's cycle publication.
#[derive(Debug, Clone)]
pub struct ResolvedGeneration {
    generation: Option<String>,
    stamp: GenerationStamp,
}

/// A snapshot of the auth latch at one instant. A clear
/// carrying it lands only when the latch is unchanged since
/// the snapshot: a rejection landing after it is newer
/// evidence and stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthLatchSnapshot {
    epoch: u64,
    state_id: u64,
}

#[derive(Default)]
struct BrokerAuth {
    /// The credential generation last published or resolved
    /// (its salted fingerprint), with the stamp that ordered
    /// it. A rejection binds to the generation that was
    /// presented, so a rotation between the rejection and
    /// the breaker sync is never charged with the old
    /// credential's refusal. `None` generation is unknown
    /// evidence and fails closed.
    generation: Option<String>,
    generation_stamp: GenerationStamp,
    /// The generation a latched rejection is bound to:
    /// `None` outer is unlatched, `Some(None)` is a rejection
    /// with no recorded generation (fails closed).
    latched: Option<Option<String>>,
    /// The Gitea counterpart: a rejected Gitea token bound
    /// to its credential generation, same shape as `latched`.
    /// Separate so the slot itself refuses only
    /// Gitea-presenting operations; the boundary sync still
    /// trips the daemon breaker on it. The fingerprint
    /// covers both backends, so one rotation releases both.
    gitea_latched: Option<Option<String>>,
    /// Bumped on every latch transition, so a snapshot-clear
    /// or a breaker sync can tell a newer rejection from the
    /// one it already judged.
    epoch: u64,
    sequence: u64,
    resolver: Option<CredentialGenerationResolver>,
}

impl Default for GenerationStamp {
    fn default() -> Self {
        Self::UNPUBLISHED
    }
}

impl std::fmt::Debug for BrokerAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerAuth")
            .field("generation", &self.generation)
            .field("generation_stamp", &self.generation_stamp)
            .field("latched", &self.latched)
            .field("gitea_latched", &self.gitea_latched)
            .field("epoch", &self.epoch)
            .field("resolver", &self.resolver.is_some())
            .finish()
    }
}

/// What a breaker sync found in the auth latch, decided
/// under one guard so a rejection landing during the sync
/// is never erased by it. Each arm carries the latch epoch
/// it judged, so the breaker re-arms on a newer rejection
/// and never refreshes an unchanged one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthLatchSync {
    /// No rejection latched.
    Unlatched { epoch: u64 },
    /// The latch bound a rotated-away generation and was
    /// released: the current credential was never rejected,
    /// so its immediate probe stands.
    StaleReleased { epoch: u64 },
    /// The breaker mirror installed the current rejection
    /// over an empty or stale latch: the final latch refuses
    /// the current generation, but the rejection is the
    /// breaker's own trip mirrored back, not fresh evidence,
    /// so the breaker must not re-trip on it.
    MirroredRejected { epoch: u64 },
    /// A rejection binds the current generation, binds the
    /// newer resolved generation a stale sync fingerprint
    /// predates, or carries no recorded generation and fails
    /// closed: the latch stands for the breaker to trip on.
    CurrentRejected { epoch: u64 },
}

impl Default for BrokerState {
    fn default() -> Self {
        Self::new(crate::live_gate::LiveGate::Live)
    }
}

impl BrokerState {
    pub fn new(gate: crate::live_gate::LiveGate) -> Self {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        BrokerState {
            id: NEXT_ID.fetch_add(1, Ordering::SeqCst),
            cycle_gate: AtomicU8::new(gate.rank()),
            restriction: AtomicU8::new(crate::live_gate::LiveGate::Live.rank()),
            trust_restriction: Mutex::new(crate::config::TrustSettings::all_agent()),
            auth: Mutex::new(BrokerAuth::default()),
        }
    }

    fn auth(&self) -> std::sync::MutexGuard<'_, BrokerAuth> {
        // A poisoned latch still holds its state; serving
        // the last state beats dropping the refusal.
        self.auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Record the daemon cycle's gate: the cycle reset is
    /// the one publication that may loosen its own component
    /// (a held dry flip forcing the kill switch for one
    /// cycle releases when the hold persists), so only the
    /// daemon loop calls this; every other publisher
    /// tightens. Loosening the cycle component never erases
    /// a published restriction, whatever order a reset and
    /// an API clamp race in.
    pub fn set_gate(&self, gate: crate::live_gate::LiveGate) {
        self.cycle_gate.store(gate.rank(), Ordering::SeqCst);
    }

    /// Publish a restriction beside the cycle gate,
    /// tighten-only: a publisher that only observed the
    /// boundary (an API reload) never erases a stricter
    /// gate the daemon cycle forced locally, and the cycle
    /// reset never erases the restriction.
    pub fn tighten_gate(&self, gate: crate::live_gate::LiveGate) {
        self.restriction.fetch_min(gate.rank(), Ordering::SeqCst);
    }

    /// Publish the boundary restriction whole — gate and
    /// trust surfaces together, tighten-only: the one
    /// publication every config-reload path makes, so a
    /// trust flip toward human/audit binds the running
    /// cycle beside the gate flip instead of only the
    /// next cycle's snapshot. The releaser surface is
    /// held at agent in the restriction (see the field):
    /// its operator switch moves it both ways under its
    /// own generation check.
    pub fn tighten(&self, gate: crate::live_gate::LiveGate, trust: crate::config::TrustSettings) {
        self.tighten_gate(gate);
        let mut restriction = self
            .trust_restriction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut trust = trust;
        trust.releaser = crate::config::TrustMode::Agent;
        *restriction = restriction.safer(trust);
    }

    /// The published trust restriction: the safer-merge
    /// of every boundary trust a reload published.
    pub fn trust_restriction(&self) -> crate::config::TrustSettings {
        *self
            .trust_restriction
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A cycle snapshot's trust held to the published
    /// restriction: the trust a running cycle acts under
    /// right now, whatever its snapshot says.
    pub fn effective_trust(
        &self,
        snapshot: crate::config::TrustSettings,
    ) -> crate::config::TrustSettings {
        snapshot.safer(self.trust_restriction())
    }

    /// A capability token held to the published gate and
    /// trust restriction together: the one tightening
    /// every acting boundary applies, so no boundary can
    /// bind the gate flip and miss the trust flip.
    pub fn restrict_may_act(&self, may_act: crate::live_gate::MayAct) -> crate::live_gate::MayAct {
        may_act
            .restrict(self.gate())
            .restrict_trust(self.trust_restriction())
    }

    /// The gate a broker authorizes under: the more
    /// restrictive of the cycle gate and the published
    /// restriction, combined at authorization so neither
    /// publisher can overwrite the other.
    pub fn gate(&self) -> crate::live_gate::LiveGate {
        crate::live_gate::LiveGate::most_restrictive(
            crate::live_gate::LiveGate::from_rank(self.cycle_gate.load(Ordering::SeqCst)),
            crate::live_gate::LiveGate::from_rank(self.restriction.load(Ordering::SeqCst)),
        )
    }

    /// Publish the credential generation the daemon presents
    /// this cycle, with the resolver a broker recomputes it
    /// through after resolving a credential. A latch bound
    /// to an older generation releases: the rotated
    /// credential was never rejected, so its immediate probe
    /// stands. Returns the publication stamp the cycle's
    /// boundary syncs carry.
    pub fn set_credential_generation(
        &self,
        generation: &str,
        resolver: Option<CredentialGenerationResolver>,
    ) -> GenerationStamp {
        let mut auth = self.auth();
        auth.sequence += 1;
        let stamp = GenerationStamp {
            sequence: auth.sequence,
        };
        let mut released = 0;
        let BrokerAuth {
            latched,
            gitea_latched,
            ..
        } = &mut *auth;
        for slot in [latched, gitea_latched] {
            if slot
                .as_ref()
                .is_some_and(|latched| latched.as_deref().is_some_and(|bound| bound != generation))
            {
                *slot = None;
                released += 1;
            }
        }
        auth.epoch += released;
        auth.generation = Some(generation.to_string());
        auth.generation_stamp = stamp;
        auth.resolver = resolver;
        stamp
    }

    /// The generation evidence for one resolved credential:
    /// recomputed through the published resolver after the
    /// credential resolved, never the cycle's published
    /// generation captured before resolution. A rotation
    /// landing between resolution and recomputation binds
    /// the newer generation, which fails closed; the reverse
    /// order would bind the stale generation and release the
    /// refused credential at the next publish.
    pub fn resolve_credential_generation(&self) -> ResolvedGeneration {
        let (resolver, stamp) = {
            let mut auth = self.auth();
            auth.sequence += 1;
            (
                auth.resolver.clone(),
                GenerationStamp {
                    sequence: auth.sequence,
                },
            )
        };
        ResolvedGeneration {
            generation: resolver.map(|resolve| resolve()),
            stamp,
        }
    }

    /// Latch the daemon-shared auth refusal for the
    /// currently published generation: a rejected credential
    /// is presented by no broker again until the breaker
    /// clears on a successful probe or the credential
    /// rotates. Returns the latch epoch after the transition.
    pub fn trip_auth_latch(&self) -> u64 {
        let mut auth = self.auth();
        let generation = auth.generation.clone();
        Self::trip_auth_latch_locked(&mut auth, generation.as_deref())
    }

    /// Latch the refusal bound to one credential generation
    /// (`None`: unknown, fails closed against every
    /// generation until cleared). A late rejection bound to
    /// a rotated-away generation never overwrites a refusal
    /// that binds the published generation: erasing the
    /// current refusal would let the breaker sync release
    /// the stale latch and present the refused credential
    /// again. Returns the latch epoch after the transition.
    pub fn trip_auth_latch_for(&self, generation: Option<&str>) -> u64 {
        Self::trip_auth_latch_locked(&mut self.auth(), generation)
    }

    /// Latch a broker rejection bound to the generation its
    /// resolved credential presented. The resolved generation
    /// becomes the published one when its stamp is at least
    /// the standing publication's, so later brokers refuse
    /// locally and a boundary sync on the stale cycle
    /// fingerprint keeps the latch; a late rejection from an
    /// earlier resolution never regresses the publication
    /// past a newer resolved generation. Returns the latch
    /// epoch after the transition.
    pub fn trip_auth_latch_for_resolved(&self, resolved: &ResolvedGeneration) -> u64 {
        let mut auth = self.auth();
        if let Some(generation) = &resolved.generation
            && resolved.stamp >= auth.generation_stamp
        {
            auth.generation = Some(generation.clone());
            auth.generation_stamp = resolved.stamp;
        }
        Self::trip_auth_latch_locked(&mut auth, resolved.generation.as_deref())
    }

    fn trip_auth_latch_locked(auth: &mut BrokerAuth, generation: Option<&str>) -> u64 {
        let published = auth.generation.clone();
        if Self::trip_slot_locked(&mut auth.latched, published.as_deref(), generation) {
            auth.epoch += 1;
        }
        auth.epoch
    }

    /// One latch slot's trip transition, shared by the OBS
    /// and Gitea slots so their binding rules cannot drift.
    /// Returns whether the epoch bumps.
    fn trip_slot_locked(
        slot: &mut Option<Option<String>>,
        published: Option<&str>,
        generation: Option<&str>,
    ) -> bool {
        // An unknown-generation latch fails closed against
        // every generation until cleared: a bound rejection
        // never downgrades it to that generation, or a later
        // rotation would release a refusal that was never
        // proven to bind the rotated-away credential. A fresh
        // unknown rejection still bumps the epoch, so a probe
        // clear cannot erase it.
        if matches!(slot, Some(None)) && generation.is_some() {
            return true;
        }
        // The standing latch binds unless it is proven stale
        // against the published generation; the incoming
        // rejection binds only when it is proven current (or
        // carries no generation and fails closed).
        let standing_binds = match slot {
            None => false,
            Some(None) => true,
            Some(Some(bound)) => published.is_none_or(|published| published == bound),
        };
        let incoming_binds = match generation {
            None => true,
            Some(bound) => published == Some(bound),
        };
        if standing_binds && !incoming_binds {
            return false;
        }
        *slot = Some(generation.map(str::to_string));
        true
    }

    /// Latch `generation` only when no latch stands: the
    /// breaker mirror into a newly bound state. A standing
    /// latch is newer evidence than the mirror and stands
    /// unjudged for the next sync; overwriting it would
    /// destroy the epoch that distinguishes a fresh
    /// rejection from one already judged. Returns the latch
    /// epoch after the mirror, or `None` when a latch stood.
    pub fn trip_auth_latch_for_if_unlatched(&self, generation: Option<&str>) -> Option<u64> {
        let mut auth = self.auth();
        if auth.latched.is_some() {
            return None;
        }
        auth.latched = Some(generation.map(str::to_string));
        auth.epoch += 1;
        Some(auth.epoch)
    }

    /// Snapshot the latch before a probe: the clear after
    /// the probe carries it, so only the rejection that
    /// stood before the probe can clear.
    pub fn auth_latch_snapshot(&self) -> AuthLatchSnapshot {
        AuthLatchSnapshot {
            epoch: self.auth().epoch,
            state_id: self.id,
        }
    }

    /// Clear the latch only when it is unchanged since
    /// `snapshot`: a rejection landing after the snapshot is
    /// newer evidence than the probe that proved the old
    /// credential and stands for the boundary sync. Returns
    /// the latch epoch after the clear, or `None` when the
    /// latch changed and nothing cleared.
    pub fn clear_auth_latch_if_unchanged(&self, snapshot: AuthLatchSnapshot) -> Option<u64> {
        if snapshot.state_id != self.id {
            return None;
        }
        let mut auth = self.auth();
        if auth.epoch != snapshot.epoch {
            return None;
        }
        // The probe proved the credential generation; the
        // Gitea latch releases with the OBS one so recovery
        // is one bounded re-presentation that re-latches if
        // the token is still rejected, never a retry loop.
        if auth.latched.is_some() || auth.gitea_latched.is_some() {
            auth.latched = None;
            auth.gitea_latched = None;
            auth.epoch += 1;
        }
        Some(auth.epoch)
    }

    /// Whether the latch refuses the currently published
    /// generation: a latch bound to an older generation
    /// never refuses the rotated credential.
    pub fn auth_latched(&self) -> bool {
        let auth = self.auth();
        match &auth.latched {
            None => false,
            Some(None) => true,
            Some(Some(bound)) => auth
                .generation
                .as_deref()
                .is_none_or(|generation| generation == bound),
        }
    }

    /// Latch a Gitea rejection bound to the generation its
    /// resolved credential presented, mirroring
    /// [`BrokerState::trip_auth_latch_for_resolved`] for the
    /// Gitea slot: an unknown-generation latch fails closed
    /// and is never downgraded, a late rejection bound to a
    /// rotated-away generation never overwrites a refusal
    /// binding the published generation.
    pub fn trip_gitea_auth_latch_for_resolved(&self, resolved: &ResolvedGeneration) {
        let mut auth = self.auth();
        if let Some(generation) = &resolved.generation
            && resolved.stamp >= auth.generation_stamp
        {
            auth.generation = Some(generation.clone());
            auth.generation_stamp = resolved.stamp;
        }
        let published = auth.generation.clone();
        if Self::trip_slot_locked(
            &mut auth.gitea_latched,
            published.as_deref(),
            resolved.generation.as_deref(),
        ) {
            auth.epoch += 1;
        }
    }

    /// Whether the Gitea latch refuses the currently
    /// published generation.
    pub fn gitea_auth_latched(&self) -> bool {
        let auth = self.auth();
        match &auth.gitea_latched {
            None => false,
            Some(None) => true,
            Some(Some(bound)) => auth
                .generation
                .as_deref()
                .is_none_or(|generation| generation == bound),
        }
    }

    /// Sync the latch against the current credential
    /// generation under one guard: a latch bound to a
    /// rotated-away generation is compare-and-cleared, so a
    /// current-generation rejection landing during the sync
    /// is preserved and reported instead of erased by an
    /// unconditional clear. A sync whose stamp predates the
    /// published generation judges a stale fingerprint: a
    /// latch bound to that newer resolved generation is a
    /// current rejection, never a stale release.
    pub fn sync_auth_latch(&self, current: &str, stamp: GenerationStamp) -> AuthLatchSync {
        self.sync_auth_latch_mirroring(current, stamp, None)
    }

    /// [`BrokerState::sync_auth_latch`] plus the breaker
    /// mirror under the same guard: when no current
    /// rejection stands (unlatched, or a stale latch just
    /// released) and the breaker already tripped on
    /// `mirror`, the latch takes the tripped generation so
    /// brokers refuse it without waiting for a fresh
    /// rejection. A standing current rejection is never
    /// mirrored over: its epoch is the evidence that it is
    /// new. A mirror that lands reports
    /// [`AuthLatchSync::MirroredRejected`], so the caller
    /// describes the final latched state without re-tripping
    /// on its own mirror. The returned epoch is the latch
    /// epoch after any mirror.
    pub fn sync_auth_latch_mirroring(
        &self,
        current: &str,
        stamp: GenerationStamp,
        mirror: Option<&str>,
    ) -> AuthLatchSync {
        // Mirror only the current generation: a tripped
        // fingerprint the credential rotated away from binds
        // nothing brokers present now, and re-latching it on
        // every sync churns the epoch (stale-release, then
        // mirror, forever) without refusing anything. A
        // rotation back re-mirrors at that sync.
        let mirror = mirror.filter(|mirror| *mirror == current);
        let mut auth = self.auth();
        // Both slots judge: a current Gitea rejection reports
        // like a current OBS one, so the breaker trips and
        // its probe interval bounds re-presentation. Without
        // this a Gitea-only latch reads unlatched here and
        // the next routine successful poll clear releases
        // it, re-presenting the rejected token every cycle.
        let slot_current = |slot: &Option<Option<String>>| match slot {
            None => false,
            Some(None) => true,
            Some(Some(bound)) => {
                bound == current
                    || (auth.generation.as_deref() == Some(bound.as_str())
                        && stamp < auth.generation_stamp)
            }
        };
        if slot_current(&auth.latched) || slot_current(&auth.gitea_latched) {
            return AuthLatchSync::CurrentRejected { epoch: auth.epoch };
        }
        // No current rejection: stale slots release, the
        // breaker mirror installs into the OBS slot.
        let mut released = false;
        let BrokerAuth {
            latched,
            gitea_latched,
            ..
        } = &mut *auth;
        for slot in [latched, gitea_latched] {
            if slot.is_some() {
                *slot = None;
                released = true;
            }
        }
        if let Some(mirror) = mirror {
            auth.latched = Some(Some(mirror.to_string()));
            auth.epoch += 1;
            AuthLatchSync::MirroredRejected { epoch: auth.epoch }
        } else if released {
            auth.epoch += 1;
            AuthLatchSync::StaleReleased { epoch: auth.epoch }
        } else {
            AuthLatchSync::Unlatched { epoch: auth.epoch }
        }
    }
}

/// A stamped name segment: never a path. The checkout path
/// derivation percent-encodes `:`/`%`, so a separator in a
/// stamped name would be the one way a coordinate could still
/// walk out of the checkout root.
fn plain_name_segment(value: &str) -> bool {
    !value.trim().is_empty()
        && value != "."
        && value != ".."
        && !value.contains(['/', '\\'])
        && !value.chars().any(char::is_control)
}

/// A stamped package name: one plain segment.
fn plain_package_name(value: &str) -> bool {
    plain_name_segment(value)
}

/// A stamped project name: colon-separated plain segments,
/// never a path and never an empty segment.
fn plain_project_name(value: &str) -> bool {
    value.split(':').all(plain_name_segment)
}

impl BrokerScope {
    /// Validate the scope before a token is minted: an
    /// incomplete scope fails the spawn closed instead of
    /// spawning a worker whose broker can only refuse.
    pub fn validate(&self) -> Result<(), String> {
        if self.run_id.trim().is_empty() {
            return Err("worker broker scope has no run id".to_string());
        }
        if !plain_package_name(&self.package) {
            return Err("worker broker scope package is not a plain package name".to_string());
        }
        if !plain_project_name(&self.branch_project) {
            return Err(
                "worker broker scope branch project is not a plain project name".to_string(),
            );
        }
        if !plain_package_name(&self.branch_package) {
            return Err(
                "worker broker scope branch package is not a plain package name".to_string(),
            );
        }
        match (&self.arm, &self.gitea_fork) {
            (BrokerArm::LeapGitea, Some(fork)) => {
                if !plain_package_name(&fork.owner)
                    || !plain_package_name(&fork.repo)
                    || !plain_package_name(&fork.branch)
                {
                    return Err("worker broker scope Gitea fork is not plain names".to_string());
                }
            }
            (BrokerArm::LeapGitea, None) => {
                return Err(
                    "worker broker scope is a Leap Gitea arm with no fork stamped".to_string(),
                );
            }
            (_, Some(_)) => {
                return Err(
                    "worker broker scope carries a Gitea fork on a non-Gitea arm".to_string(),
                );
            }
            (_, None) => {}
        }
        if self.instance_alias.trim().is_empty() {
            return Err("worker broker scope has no instance alias".to_string());
        }
        // The synthesized alias exists only for the default
        // instance: a non-default scope without a configured
        // alias has no strict transport scope to resolve, and
        // falling back to the plain scope would forward the
        // default instance's credential to another instance.
        if !self.instance_alias_configured && !self.instance_is_default {
            return Err(
                "worker broker scope is a non-default instance with no configured alias"
                    .to_string(),
            );
        }
        if !self.obs_url.is_empty() {
            // The broker presents the daemon credential to this
            // URL: https only, http solely for a loopback
            // instance, and never userinfo in the URL itself.
            // Whitespace/backslash spellings refuse before the
            // parser normalizes them away.
            if self
                .obs_url
                .chars()
                .any(|c| c.is_whitespace() || c == '\\' || c.is_control())
            {
                return Err(
                    "worker broker scope instance URL carries whitespace or a backslash"
                        .to_string(),
                );
            }
            // The explicit `http(s)://` delimiter is required
            // before the raw authority is read: WHATWG accepts
            // special-scheme URLs without a literal `://`
            // (`https:/@host` parses as https with host
            // `host`), and `raw_authority` assumes that
            // separator, so a single-slash spelling with empty
            // userinfo would pass both checks.
            let lower = self.obs_url.to_ascii_lowercase();
            if !(lower.starts_with("http://") || lower.starts_with("https://")) {
                return Err("worker broker scope instance URL is not an http(s) URL".to_string());
            }
            let parsed = url::Url::parse(&self.obs_url).map_err(|_| {
                "worker broker scope instance URL is not an http(s) URL".to_string()
            })?;
            // An empty raw authority is hostless however the
            // parser collapses the slashes (`https:///path`
            // parses with host `path`).
            if crate::url::raw_authority(&self.obs_url).is_empty() {
                return Err("worker broker scope instance URL names no host".to_string());
            }
            // The raw authority's `@` is the userinfo evidence:
            // `https://@host` parses with an empty username.
            if crate::url::raw_authority(&self.obs_url).contains('@')
                || !parsed.username().is_empty()
                || parsed.password().is_some()
            {
                return Err("worker broker scope instance URL carries userinfo".to_string());
            }
            // The host must name an instance: hostless,
            // dot-only and unspecified hosts refuse.
            let loopback = match parsed.host() {
                Some(url::Host::Domain(name)) => {
                    let name = name.trim_end_matches('.');
                    if name.is_empty() {
                        return Err("worker broker scope instance URL names no host".to_string());
                    }
                    // Bare localhost only: a localhost
                    // subdomain is not proof of loopback on
                    // every resolver.
                    name.eq_ignore_ascii_case("localhost")
                }
                Some(url::Host::Ipv4(ip)) => {
                    if ip.is_unspecified() {
                        return Err("worker broker scope instance URL names no host".to_string());
                    }
                    ip.is_loopback()
                }
                Some(url::Host::Ipv6(ip)) => {
                    if ip.is_unspecified() {
                        return Err("worker broker scope instance URL names no host".to_string());
                    }
                    ip.is_loopback()
                }
                None => {
                    return Err("worker broker scope instance URL names no host".to_string());
                }
            };
            match parsed.scheme() {
                "https" => {}
                "http" if loopback => {}
                "http" => {
                    return Err(
                        "worker broker scope instance URL is http, not https (http is loopback only)"
                            .to_string(),
                    );
                }
                _ => {
                    return Err(
                        "worker broker scope instance URL is not an http(s) URL".to_string()
                    );
                }
            }
        }
        // The arm and the project fields must agree exactly: a
        // scope carrying both a devel and a release project would
        // authorize both branch operations, whatever the plan was.
        match self.arm {
            BrokerArm::Factory => {
                let Some(devel) = &self.devel_project else {
                    return Err(
                        "worker broker scope is a Factory arm with no devel project".to_string()
                    );
                };
                if !plain_project_name(devel) || devel == &self.branch_project {
                    return Err(
                        "worker broker scope devel project is not a plain project distinct from the branch project"
                            .to_string(),
                    );
                }
                if self.release_project.is_some() {
                    return Err(
                        "worker broker scope is a Factory arm carrying a release project"
                            .to_string(),
                    );
                }
            }
            BrokerArm::SleObs | BrokerArm::LeapGitea => {
                if self.devel_project.is_some() || self.devel_package.is_some() {
                    return Err(
                        "worker broker scope is a maintenance arm carrying a devel project"
                            .to_string(),
                    );
                }
                let Some(release) = &self.release_project else {
                    return Err(
                        "worker broker scope is a maintenance arm with no release project"
                            .to_string(),
                    );
                };
                if !plain_project_name(release) || release == &self.branch_project {
                    return Err(
                        "worker broker scope release project is not a plain project distinct from the branch project"
                            .to_string(),
                    );
                }
                // The SLE arm's baseline is the proven SLE
                // update project, never a Leap project: a Leap
                // release project stamped on it is a scope that
                // disagrees with its arm.
                if self.arm == BrokerArm::SleObs && !crate::target::is_sle_update_project(release) {
                    return Err(
                        "worker broker scope is an SLE OBS arm whose release project is not an SLE 12/15 update project"
                            .to_string(),
                    );
                }
            }
        }
        if let Some(devel_package) = &self.devel_package
            && !plain_package_name(devel_package)
        {
            return Err(
                "worker broker scope devel package is not a plain package name".to_string(),
            );
        }
        Ok(())
    }
}

/// The fork branch a Leap Gitea run's gate stamp identity
/// captures: the fork owner (the Gitea login), the pool repo
/// name, and the conventional fix branch. Stamped by the
/// daemon at spawn; the worker names none of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GiteaForkScope {
    pub owner: String,
    pub repo: String,
    pub branch: String,
}

/// Which project a read operation targets, resolved from the
/// scope. The worker selects a role, never a project name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScopeProject {
    Branch,
    Devel,
    Release,
}

/// One typed OBS operation the worker may request. The set is
/// the brief's OBS surface and nothing else: no submit request,
/// no delete, no project or package creation outside the
/// stamped branch project, no credential read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BrokerOp {
    /// Branch the devel package into the branch project with
    /// the source repositories (Factory plans).
    Branch,
    /// Branch the package as a maintenance incident into the
    /// branch project (SLE OBS-arm plans only).
    MaintenanceBranch,
    /// Read the branch project's prjconf.
    PrjconfShow,
    /// Set the branch project's prjconf to the candidate.
    /// Geectl validates the candidate and refuses a concurrent
    /// change; the broker adds no write path of its own.
    PrjconfSet { config: String },
    /// Check the branch package out under the workdir checkout
    /// directory.
    Checkout,
    /// Commit the checkout working copy to the branch project.
    /// The local service gate never runs daemon-side: it would
    /// execute worker-controlled scripts in the daemon. The
    /// worker runs the precommit gate in its container, where
    /// it needs no credential; server services still run.
    Commit { message: String },
    /// The revision-bound build display for the branch package.
    BuildDisplay { revision: String },
    /// The build log tail for one branch cell.
    BuildLog {
        repository: String,
        arch: String,
        #[serde(default)]
        flavor: Option<String>,
    },
    /// Rebuild one branch cell.
    Rebuild { repository: String, arch: String },
    /// Download the built RPMs of one succeeded branch cell
    /// into the workdir RPM directory.
    DownloadRpms { repository: String, arch: String },
    /// List the repositories of a scoped project.
    ListRepositories { project: ScopeProject },
    /// Add the specified repository (derived from the release
    /// project's `standard`) to the branch project when absent.
    /// The definition is derived daemon-side; the worker cannot
    /// name a repository, a path, or an architecture.
    EnsureSpecifiedRepository,
    /// List the source files of a scoped project package with
    /// their md5s and the package's unexpanded srcmd5.
    SourceFiles { project: ScopeProject },
    /// Capture the gate stamp identity for the stamped tree:
    /// the expanded srcmd5 of the branch package (OBS arms,
    /// bracket-read daemon-side) or the fork head commit
    /// (Gitea arm), as the `gate-stamp-identity` leaf's JSON
    /// document. The worker names only the tree it stamped;
    /// every coordinate resolves from the scope.
    GateStampIdentity { tree: String },
}

impl BrokerOp {
    /// Whether the operation mutates OBS state: branch,
    /// maintenance-branch, prjconf-set, commit, rebuild and
    /// ensure-specified-repository write to the forge; the
    /// rest read (checkout and download-rpms write only the
    /// per-run workdir). A safe gate refuses mutating
    /// operations and lets reads and completion stand.
    pub fn mutating(&self) -> bool {
        matches!(
            self,
            BrokerOp::Branch
                | BrokerOp::MaintenanceBranch
                | BrokerOp::PrjconfSet { .. }
                | BrokerOp::Commit { .. }
                | BrokerOp::Rebuild { .. }
                | BrokerOp::EnsureSpecifiedRepository
        )
    }

    /// The operation name, for logs and refusals.
    pub fn name(&self) -> &'static str {
        match self {
            BrokerOp::Branch => "branch",
            BrokerOp::MaintenanceBranch => "maintenance-branch",
            BrokerOp::PrjconfShow => "prjconf-show",
            BrokerOp::PrjconfSet { .. } => "prjconf-set",
            BrokerOp::Checkout => "checkout",
            BrokerOp::Commit { .. } => "commit",
            BrokerOp::BuildDisplay { .. } => "build-display",
            BrokerOp::BuildLog { .. } => "build-log",
            BrokerOp::Rebuild { .. } => "rebuild",
            BrokerOp::DownloadRpms { .. } => "download-rpms",
            BrokerOp::ListRepositories { .. } => "list-repositories",
            BrokerOp::EnsureSpecifiedRepository => "ensure-specified-repository",
            BrokerOp::SourceFiles { .. } => "source-files",
            BrokerOp::GateStampIdentity { .. } => "gate-stamp-identity",
        }
    }
}

/// A repository or architecture name from the worker: a plain
/// OBS name, never a path. Geectl validates again; this check
/// keeps a separator out of every daemon-side path the name
/// could reach.
fn valid_cell_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && !value.contains("..")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
}

/// Authorize one operation against the stamped scope. Pure:
/// every refusal here happens before any credential is
/// resolved or any request is made.
pub fn authorize(scope: &BrokerScope, op: &BrokerOp) -> Result<(), String> {
    scope.validate()?;
    match op {
        BrokerOp::Branch => {
            if scope.arm != BrokerArm::Factory {
                return Err(
                    "branch is not authorized for this run: the plan is not a Factory plan"
                        .to_string(),
                );
            }
        }
        BrokerOp::MaintenanceBranch => {
            if scope.arm != BrokerArm::SleObs {
                return Err(
                    "maintenance-branch is not authorized for this run: the plan is not an SLE OBS incident plan"
                        .to_string(),
                );
            }
        }
        BrokerOp::PrjconfSet { config } => {
            if config.len() > 512 * 1024 {
                return Err("prjconf candidate exceeds the broker size bound".to_string());
            }
        }
        BrokerOp::Commit { message } => {
            if message.trim().is_empty() {
                return Err("commit needs a non-empty message".to_string());
            }
            if message.len() > 16 * 1024 {
                return Err("commit message exceeds the broker size bound".to_string());
            }
        }
        BrokerOp::BuildDisplay { revision } => {
            if revision.is_empty()
                || revision.len() > 128
                || !revision.chars().all(|c| c.is_ascii_alphanumeric())
            {
                return Err("build-display revision is not a plain revision token".to_string());
            }
        }
        BrokerOp::BuildLog {
            repository,
            arch,
            flavor,
        } => {
            if !valid_cell_name(repository) || !valid_cell_name(arch) {
                return Err("build-log cell names are not plain OBS names".to_string());
            }
            if let Some(flavor) = flavor
                && !valid_cell_name(flavor)
            {
                return Err("build-log flavor is not a plain OBS name".to_string());
            }
        }
        BrokerOp::Rebuild { repository, arch } | BrokerOp::DownloadRpms { repository, arch } => {
            if !valid_cell_name(repository) || !valid_cell_name(arch) {
                return Err(format!("{} cell names are not plain OBS names", op.name()));
            }
        }
        BrokerOp::ListRepositories { project } | BrokerOp::SourceFiles { project } => match project
        {
            ScopeProject::Branch => {}
            ScopeProject::Devel if scope.arm == BrokerArm::Factory => {}
            ScopeProject::Release if scope.arm != BrokerArm::Factory => {}
            ScopeProject::Devel => {
                return Err(format!(
                    "{} of the devel project is not authorized for this run",
                    op.name()
                ));
            }
            ScopeProject::Release => {
                return Err(format!(
                    "{} of the release project is not authorized for this run",
                    op.name()
                ));
            }
        },
        BrokerOp::EnsureSpecifiedRepository => {
            if scope.arm == BrokerArm::Factory {
                return Err(
                    "ensure-specified-repository is not authorized for this run: the plan is not a maintenance plan"
                        .to_string(),
                );
            }
        }
        BrokerOp::GateStampIdentity { tree } => {
            if !is_gate_tree_key(tree) {
                return Err("gate-stamp-identity tree is not a gate tree key".to_string());
            }
        }
        BrokerOp::PrjconfShow | BrokerOp::Checkout => {}
    }
    Ok(())
}

/// Authorize one operation against the stamped scope and the
/// daemon's current gate: a mutating operation refuses when
/// the effective gate (the more restrictive of the dispatch
/// stamp and the current gate) is kill, dry-run or
/// report-only. Reads stand under every gate, so a worker can
/// finish and report after the brake lands.
pub fn authorize_at(
    scope: &BrokerScope,
    op: &BrokerOp,
    current: crate::live_gate::LiveGate,
) -> Result<(), String> {
    authorize(scope, op)?;
    let effective = crate::live_gate::LiveGate::effective(scope.mode, current);
    if op.mutating() && !effective.may_mutate() {
        return Err(format!(
            "{} refused: the effective gate is {}; mutating OBS operations do not start under a safe gate",
            op.name(),
            effective.as_str()
        ));
    }
    Ok(())
}

/// The operation executor seam: the production executor runs
/// geectl's typed library with the daemon credential; tests
/// substitute a fake that records operations.
pub trait BrokerOps: Send {
    fn execute(&mut self, scope: &BrokerScope, op: &BrokerOp) -> Result<serde_json::Value, String>;
}

/// One broker request on the wire. Debug redacts the token:
/// it is the run's broker credential and must not reach a log.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerRequest {
    token: String,
    op: BrokerOp,
}

impl std::fmt::Debug for BrokerRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerRequest")
            .field("token", &"[redacted]")
            .field("op", &self.op)
            .finish()
    }
}

/// One broker response on the wire.
#[derive(Debug, Serialize, Deserialize)]
struct BrokerResponse {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Mint a per-run broker token: 32 random bytes, hex encoded.
/// The token is the worker's only OBS-adjacent credential and
/// authorizes nothing outside this run's broker.
pub fn mint_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("cannot open the randomness source for a broker token: {e}"))?;
    file.read_exact(&mut bytes)
        .map_err(|e| format!("cannot read randomness for a broker token: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The identity of a socket file (device + inode), so a broker
/// only ever removes the socket it bound: a replacement broker
/// for the same run rebinds the same path, and the replaced
/// broker's stop/exit must not unlink the replacement's socket.
type SocketId = (u64, u64);

pub(crate) fn socket_id(path: &Path) -> Option<SocketId> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

/// Remove `path` only when it is still the socket `id` names.
pub(crate) fn remove_own_socket(path: &Path, id: Option<SocketId>) {
    if id.is_some() && socket_id(path) == id {
        let _ = std::fs::remove_file(path);
    }
}

/// Verify `path` is a real directory contained in `workdir`:
/// every component from the workdir down is a directory and not
/// a symlink, and the canonical path stays under the canonical
/// workdir. The workdir is worker-writable from container
/// start, so a pre-planted `checkout -> /elsewhere` or
/// `rpms -> /elsewhere` symlink must refuse before any
/// daemon-side write follows it out of the per-run workdir.
/// The check runs immediately before each daemon-side write;
/// the shared writable filesystem leaves a check-then-write
/// race a path-based library call cannot close, which the
/// runbook states as residual.
fn verify_contained_dir(workdir: &Path, path: &Path) -> Result<(), String> {
    let relative = path.strip_prefix(workdir).map_err(|_| {
        format!(
            "{} is not inside the run workdir {}; refusing",
            path.display(),
            workdir.display()
        )
    })?;
    let mut current = workdir.to_path_buf();
    for component in relative.components() {
        current.push(component);
        let meta = std::fs::symlink_metadata(&current).map_err(|e| {
            format!(
                "cannot stat {} inside the run workdir: {e}; refusing",
                current.display()
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "{} is not a real directory inside the run workdir (symlink or non-directory); refusing daemon-side writes through it",
                current.display()
            ));
        }
    }
    let canonical_workdir = std::fs::canonicalize(workdir).map_err(|e| {
        format!(
            "cannot canonicalize the run workdir {}: {e}; refusing",
            workdir.display()
        )
    })?;
    let canonical = std::fs::canonicalize(path)
        .map_err(|e| format!("cannot canonicalize {}: {e}; refusing", path.display()))?;
    if !canonical.starts_with(&canonical_workdir) {
        return Err(format!(
            "{} resolves outside the run workdir {}; refusing",
            path.display(),
            workdir.display()
        ));
    }
    Ok(())
}

/// Create one daemon-owned directory inside the workdir (the
/// checkout root, the encoded project directory under it, the
/// RPM download directory) before the container starts, or
/// verify the one already there: every component of the
/// relative path is created daemon-side and verified in turn,
/// so a pre-planted symlink or file at any component — the
/// intermediate encoded project segment included — refuses
/// instead of receiving daemon-side writes through it.
fn ensure_broker_dir(workdir: &Path, relative: &Path) -> Result<PathBuf, String> {
    let mut current = workdir.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(part) = component else {
            return Err(format!(
                "broker directory {} is not a plain relative path; refusing",
                relative.display()
            ));
        };
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current).map_err(|e| {
                    format!(
                        "cannot create the broker directory {}: {e}",
                        current.display()
                    )
                })?;
            }
            Err(e) => {
                return Err(format!(
                    "cannot stat the broker directory {}: {e}",
                    current.display()
                ));
            }
        }
        verify_contained_dir(workdir, &current)?;
    }
    Ok(current)
}

/// The encoded project directory a scope's checkout lands
/// under, relative to the workdir: `checkout/<encoded
/// project>`, derived through geectl's `checkout_target` so
/// the daemon creates and verifies the same intermediate
/// directory the checkout writes under.
fn checkout_parent_relative(scope: &BrokerScope) -> Result<PathBuf, String> {
    let target = geectl::working_copy::checkout_target(
        Path::new(CHECKOUT_DIR),
        &scope.branch_project,
        &scope.package,
    )
    .map_err(|e| e.to_string())?;
    target
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "checkout target has no project directory".to_string())
}

/// How long abandon waits for an in-flight broker operation
/// to quiesce before reporting the run unconfirmed: long
/// enough for a normal OBS write to land, short enough that
/// a stuck operation parks resolution for the next cycle
/// instead of holding the queue lock.
pub const BROKER_QUIESCE_TIMEOUT: Duration = Duration::from_secs(5);

/// One broker's serving state: the stop flag, the generation
/// abandon bumps so a request read before the abandon never
/// starts executing after it, and the in-flight operation
/// count abandon quiesces on.
#[derive(Debug, Default)]
struct BrokerServing {
    stop: AtomicBool,
    generation: AtomicU64,
    in_flight: AtomicUsize,
}

impl BrokerServing {
    fn request_stop(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Begin one operation: count it in flight FIRST, then
    /// recheck the stop flag, the accepted generation and
    /// the deadline. The order closes the abandon race: an
    /// abandon either bumps the generation before the
    /// recheck (this bails and uncounts) or quiesces on a
    /// count that already includes this operation. Checking
    /// first and counting after would let abandon read zero
    /// in between and clear the record beside the mutation.
    fn begin(
        &self,
        generation: u64,
        started: Instant,
        deadline: Duration,
    ) -> Option<InFlightGuard<'_>> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        if self.stop.load(Ordering::SeqCst)
            || self.generation.load(Ordering::SeqCst) != generation
            || started.elapsed() >= deadline
        {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(InFlightGuard(self))
    }

    /// Wait bounded for in-flight operations to finish.
    /// True when quiesced (none executing).
    fn quiesce(&self, timeout: Duration) -> bool {
        let started = Instant::now();
        while self.in_flight.load(Ordering::SeqCst) > 0 {
            if started.elapsed() >= timeout {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }
}

/// One executing operation's in-flight count, released on
/// drop: a panic in the executor unwinds through the guard,
/// so the count never leaks and abandon never waits on an
/// operation that already died.
struct InFlightGuard<'a>(&'a BrokerServing);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A running broker: the serving state and the socket path.
/// The serving thread exits at the run deadline, on `stop`,
/// or when the socket file is removed.
pub struct BrokerHandle {
    serving: Arc<BrokerServing>,
    socket_path: PathBuf,
    socket_id: Option<SocketId>,
}

impl BrokerHandle {
    /// Stop serving and remove the socket file. Idempotent.
    /// An operation already executing runs to completion;
    /// the run-id `abandon` is the one quiescing interface.
    pub fn stop(&self) {
        self.serving.request_stop();
        remove_own_socket(&self.socket_path, self.socket_id);
    }
}

/// Lock a registry mutex, recovering from poison: the
/// registry is plain data and a panic while holding it must
/// not turn register/abandon into silent no-ops — abandon
/// stopping the proxy/broker is the security-relevant path.
pub(crate) fn lock_recovering<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

/// Live brokers by run id, so collect and abandon paths can
/// stop a run's broker without holding the handle.
type BrokerRegistry = Mutex<Vec<(String, Arc<BrokerServing>, PathBuf, Option<SocketId>)>>;
static BROKERS: BrokerRegistry = Mutex::new(Vec::new());

/// Register a broker under its run id. A broker already
/// registered for the run is stopped first and stays
/// registered while an operation is still executing on it:
/// abandon must stop and quiesce every broker the run ever
/// had, never only the newest.
pub fn register(run_id: &str, handle: &BrokerHandle) {
    // A poisoned registry cannot record the broker, and an
    // unregistered broker would authorize operations no
    // abandon can quiesce: stop it instead of serving it.
    let Ok(mut brokers) = BROKERS.lock() else {
        handle.stop();
        return;
    };
    let mut already_registered = false;
    brokers.retain(|(id, serving, path, socket)| {
        if id != run_id {
            return true;
        }
        if Arc::ptr_eq(serving, &handle.serving) {
            already_registered = true;
            return true;
        }
        serving.request_stop();
        remove_own_socket(path, *socket);
        // Keep the stopped broker visible while an operation
        // is still executing: in_flight and abandon must
        // quiesce it, never confirm beside it. A quiescent
        // stopped entry prunes here instead of accumulating:
        // begin() after the stop bails uncounted, so no
        // operation can start on it again.
        serving.in_flight.load(Ordering::SeqCst) > 0
    });
    if !already_registered {
        brokers.push((
            run_id.to_string(),
            Arc::clone(&handle.serving),
            handle.socket_path.clone(),
            handle.socket_id,
        ));
    }
}

/// Whether a broker is registered for the run: the queue's
/// merged-away capture keys on it, so a spawn whose worker-log
/// receiver never registered still stops its broker when a
/// merge or reload drops it.
pub(crate) fn registered(run_id: &str) -> bool {
    // A poisoned registry proves nothing: fail closed, so a
    // merged-away run keeps its capture instead of reading
    // as never registered.
    BROKERS
        .lock()
        .map_or(true, |brokers| brokers.iter().any(|(id, ..)| id == run_id))
}

/// Stop and forget one run's broker, waiting bounded for an
/// in-flight operation to quiesce. Returns true when no
/// operation is executing (including unknown runs: a daemon
/// restart orphans the socket, and the worker then fails
/// closed at its next broker call). False means a mutation
/// may still be executing: the caller keeps the run's record
/// and retries resolution instead of clearing beside it.
/// The registry lock drops before the wait, so other runs'
/// brokers stay reachable while this one quiesces.
pub fn abandon(run_id: &str) -> bool {
    abandon_with_timeout(run_id, BROKER_QUIESCE_TIMEOUT)
}

/// Nonblocking `abandon`: stop serving and report whether
/// the run is already quiesced, without waiting out the
/// quiesce bound. The save-path retry of an unconfirmed
/// abandon uses this, so every successful save does not
/// add the bound per stuck run; the caller keeps the
/// registry entry and log receiver until a retry
/// confirms, exactly like an unconfirmed `abandon`.
pub(crate) fn try_abandon(run_id: &str) -> bool {
    abandon_with_timeout(run_id, Duration::ZERO)
}

pub fn abandon_with_timeout(run_id: &str, timeout: Duration) -> bool {
    let mut stopped = Vec::new();
    // A poisoned registry proves nothing about in-flight
    // operations: fail closed (unconfirmed), never read the
    // lock failure as an empty registry that quiesced.
    let Ok(brokers) = BROKERS.lock() else {
        eprintln!("broker registry lock poisoned: abandon of run {run_id} unconfirmed");
        return false;
    };
    for (id, serving, path, socket) in brokers.iter() {
        if id == run_id {
            serving.request_stop();
            remove_own_socket(path, *socket);
            stopped.push(Arc::clone(serving));
        }
    }
    drop(brokers);
    let quiesced = stopped.iter().all(|serving| serving.quiesce(timeout));
    if quiesced {
        // Forget only once quiesced: an unconfirmed abandon
        // keeps the registry entry, so a resolution retry
        // quiesces the same in-flight operation instead of
        // reading an empty registry as resolved.
        let Ok(mut brokers) = BROKERS.lock() else {
            eprintln!("broker registry lock poisoned: abandon of run {run_id} unconfirmed");
            return false;
        };
        brokers.retain(|(id, serving, ..)| {
            !(id == run_id && stopped.iter().any(|s| Arc::ptr_eq(s, serving)))
        });
    }
    quiesced
}

/// Whether a broker operation is executing for the run: the
/// queue's spawn-clear funnel checks before taking the
/// record, so a clear never lands beside a mutation.
pub fn in_flight(run_id: &str) -> bool {
    // A poisoned registry proves nothing: fail closed.
    BROKERS.lock().map_or(true, |brokers| {
        brokers
            .iter()
            .any(|(id, serving, ..)| id == run_id && serving.in_flight.load(Ordering::SeqCst) > 0)
    })
}

/// Serve and register a test broker for `run_id` in `dir`:
/// the shared fixture for pins that a clear path stops the
/// run's broker (the token call fails) or keeps it (the call
/// still answers). Returns the handle, the socket path, and
/// the token.
#[cfg(test)]
pub(crate) fn serve_test_broker(dir: &Path, run_id: &str) -> (BrokerHandle, PathBuf, &'static str) {
    struct TestOps;
    impl BrokerOps for TestOps {
        fn execute(
            &mut self,
            _scope: &BrokerScope,
            op: &BrokerOp,
        ) -> Result<serde_json::Value, String> {
            Ok(serde_json::json!({"op": op.name()}))
        }
    }
    std::fs::create_dir_all(dir).unwrap();
    let scope = BrokerScope {
        run_id: run_id.to_string(),
        package: "foo".to_string(),
        arm: BrokerArm::Factory,
        devel_project: Some("devel:languages:python".to_string()),
        devel_package: Some("foo".to_string()),
        branch_project: "home:me:branches:foo-2.0".to_string(),
        branch_package: "foo".to_string(),
        gitea_fork: None,
        release_project: None,
        instance_alias: "default".to_string(),
        instance_alias_configured: false,
        instance_is_default: true,
        obs_url: "https://api.opensuse.org".to_string(),
        mode: Some(crate::live_gate::LiveGate::Live),
    };
    let handle = serve(
        dir,
        scope,
        "token-1".to_string(),
        Duration::from_secs(30),
        Box::new(TestOps),
    )
    .unwrap();
    register(run_id, &handle);
    (handle, dir.join(BROKER_SOCKET_FILE), "token-1")
}

/// Serve and register a test broker whose operation blocks
/// until released: the fixture for pins that a busy broker
/// defers a clear instead of aborting the loop around it.
/// Returns the handle, socket, token, and the started /
/// release flags.
#[cfg(test)]
pub(crate) fn serve_slow_test_broker(
    dir: &Path,
    run_id: &str,
) -> (
    BrokerHandle,
    PathBuf,
    &'static str,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    struct SlowOps {
        started: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }
    impl BrokerOps for SlowOps {
        fn execute(
            &mut self,
            _scope: &BrokerScope,
            op: &BrokerOp,
        ) -> Result<serde_json::Value, String> {
            self.started.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(30);
            while !self.release.load(Ordering::SeqCst) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(serde_json::json!({"op": op.name()}))
        }
    }
    std::fs::create_dir_all(dir).unwrap();
    let scope = BrokerScope {
        run_id: run_id.to_string(),
        package: "foo".to_string(),
        arm: BrokerArm::Factory,
        devel_project: Some("devel:languages:python".to_string()),
        devel_package: Some("foo".to_string()),
        branch_project: "home:me:branches:foo-2.0".to_string(),
        branch_package: "foo".to_string(),
        gitea_fork: None,
        release_project: None,
        instance_alias: "default".to_string(),
        instance_alias_configured: false,
        instance_is_default: true,
        obs_url: "https://api.opensuse.org".to_string(),
        mode: Some(crate::live_gate::LiveGate::Live),
    };
    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let handle = serve(
        dir,
        scope,
        "token-1".to_string(),
        Duration::from_secs(60),
        Box::new(SlowOps {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        }),
    )
    .unwrap();
    register(run_id, &handle);
    (
        handle,
        dir.join(BROKER_SOCKET_FILE),
        "token-1",
        started,
        release,
    )
}

/// Bind and serve one run's broker in the workdir with an
/// isolated broker state seeded from the scope stamp: the
/// test and one-shot form. The daemon serves through
/// `serve_with_state` so a reload flip binds the broker.
pub fn serve(
    workdir: &Path,
    scope: BrokerScope,
    token: String,
    deadline: Duration,
    ops: Box<dyn BrokerOps>,
) -> Result<BrokerHandle, String> {
    let state = Arc::new(BrokerState::new(
        scope.mode.unwrap_or(crate::live_gate::LiveGate::Live),
    ));
    serve_with_state(workdir, scope, token, deadline, ops, state)
}

/// Bind and serve one run's broker in the workdir, reading
/// the daemon's shared gate/auth state before every
/// operation. Binding fails the spawn closed: a worker
/// without its broker has no OBS path at all, and spawning
/// it would only strand the run.
pub fn serve_with_state(
    workdir: &Path,
    scope: BrokerScope,
    token: String,
    deadline: Duration,
    mut ops: Box<dyn BrokerOps>,
    state: Arc<BrokerState>,
) -> Result<BrokerHandle, String> {
    scope.validate()?;
    if token.trim().is_empty() {
        return Err(
            "worker OBS broker token is empty; refusing to serve an unauthenticated broker"
                .to_string(),
        );
    }
    // The checkout, encoded project and download directories
    // are daemon-created before the container starts, so the
    // worker never gets to plant the first entry at any of
    // those names; every later daemon-side write re-verifies
    // containment (see `verify_contained_dir`).
    ensure_broker_dir(workdir, &checkout_parent_relative(&scope)?)?;
    ensure_broker_dir(workdir, Path::new(RPMS_DIR))?;
    let socket_path = workdir.join(BROKER_SOCKET_FILE);
    let _ = std::fs::remove_file(&socket_path);
    // The host workdir can exceed sockaddr_un even though the
    // in-container /work path is short: Linux binds through
    // /proc/self/fd, other platforms bind directly and fail
    // closed when the address does not fit.
    #[cfg(target_os = "linux")]
    let directory = std::fs::File::open(workdir).map_err(|e| {
        format!(
            "cannot open the run workdir {} for the worker OBS broker: {e}",
            workdir.display()
        )
    })?;
    #[cfg(target_os = "linux")]
    let bind_path = {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!(
            "/proc/self/fd/{}/{BROKER_SOCKET_FILE}",
            directory.as_raw_fd()
        ))
    };
    #[cfg(not(target_os = "linux"))]
    let bind_path = socket_path.clone();
    let listener = UnixListener::bind(&bind_path).map_err(|e| {
        format!(
            "cannot bind the worker OBS broker socket {}: {e}",
            socket_path.display()
        )
    })?;
    if let Err(e) = listener.set_nonblocking(true) {
        let _ = std::fs::remove_file(&socket_path);
        return Err(format!(
            "cannot set the worker OBS broker socket nonblocking: {e}"
        ));
    }
    // Owner-only: the token is the authorization, and the socket
    // needs no wider reach than the worker's own uid. A chmod
    // failure fails the spawn closed instead of silently
    // leaving the wider umask mode.
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) =
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_file(&socket_path);
            return Err(format!(
                "cannot set the worker OBS broker socket {} owner-only: {e}",
                socket_path.display()
            ));
        }
    }
    let bound_id = socket_id(&socket_path);
    let serving = Arc::new(BrokerServing::default());
    let thread_serving = Arc::clone(&serving);
    let thread_path = socket_path.clone();
    std::thread::Builder::new()
        .name(format!("worker-broker-{}", scope.run_id))
        .spawn(move || {
            #[cfg(target_os = "linux")]
            let _directory = directory;
            let started = Instant::now();
            while !thread_serving.stop.load(Ordering::SeqCst) && started.elapsed() < deadline {
                match listener.accept() {
                    Ok((stream, _)) => {
                        handle_connection(
                            stream,
                            &scope,
                            &token,
                            ops.as_mut(),
                            &thread_serving,
                            &state,
                            started,
                            deadline,
                        );
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
            remove_own_socket(&thread_path, bound_id);
        })
        .map_err(|e| {
            remove_own_socket(&socket_path, bound_id);
            format!("cannot spawn the worker OBS broker thread: {e}")
        })?;
    Ok(BrokerHandle {
        serving,
        socket_path,
        socket_id: bound_id,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_connection(
    stream: UnixStream,
    scope: &BrokerScope,
    token: &str,
    ops: &mut dyn BrokerOps,
    serving: &BrokerServing,
    state: &BrokerState,
    started: Instant,
    deadline: Duration,
) {
    // The generation this connection was accepted under: an
    // abandon during the request read bumps it, and the
    // operation then never starts.
    let generation = serving.generation.load(Ordering::SeqCst);
    // The listener is nonblocking so the serve loop can poll
    // the stop flag and the deadline, and on macOS an accepted
    // socket inherits that mode: a request read issued before
    // the client's first bytes arrive then fails with
    // WouldBlock instead of waiting, and a response write can
    // fail the same way under backpressure. Restore blocking
    // mode on the accepted socket and bound both directions
    // with socket timeouts, so the read waits for the request
    // and a stalled peer cannot hold the broker thread past
    // the timeout. A socket that cannot be configured this
    // way is dropped without executing anything: an unbounded
    // or would-block read must never run an operation.
    if stream.set_nonblocking(false).is_err()
        || stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .is_err()
        || stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .is_err()
    {
        return;
    }
    let response = match read_request(
        &stream,
        serving,
        generation,
        started,
        deadline,
        REQUEST_READ_TIMEOUT,
    ) {
        Ok(request) => {
            if !crate::digest::constant_time_eq(request.token.as_bytes(), token.as_bytes()) {
                BrokerResponse {
                    ok: false,
                    result: None,
                    error: Some("broker token refused".to_string()),
                }
            } else if let Some(_in_flight) = serving.begin(generation, started, deadline) {
                // Counted in flight before the stop/generation
                // recheck inside `begin`, and held by the guard
                // for the whole execution (a panic releases
                // it): abandon quiesces on this count, so
                // orphan resolution never clears the record
                // while a mutation is still landing. The gate
                // authorizes here, immediately before
                // execution, so a flip during the request read
                // refuses the mutation.
                let result = authorize_at(scope, &request.op, state.gate())
                    .and_then(|()| ops.execute(scope, &request.op));
                match result {
                    Ok(result) => BrokerResponse {
                        ok: true,
                        result: Some(result),
                        error: None,
                    },
                    Err(error) => BrokerResponse {
                        ok: false,
                        result: None,
                        error: Some(error),
                    },
                }
            } else {
                // The stop, an abandon generation bump, or
                // the deadline landed during the request
                // read: the operation never starts, and
                // `begin` already uncounted it. An operation
                // already executing is not cancelled; it
                // runs to completion under its guard.
                BrokerResponse {
                    ok: false,
                    result: None,
                    error: Some(
                        "broker token expired or broker stopped before the operation started"
                            .to_string(),
                    ),
                }
            }
        }
        Err(error) => BrokerResponse {
            ok: false,
            result: None,
            error: Some(error),
        },
    };
    if let Ok(text) = serde_json::to_string(&response) {
        let mut writer = &stream;
        let _ = writer.write_all(text.as_bytes());
        let _ = writer.write_all(b"\n");
    }
}

/// Read one broker request line under the run deadline, the
/// stop flag, the abandon generation and a dedicated total
/// read bound, re-judged between bounded reads: a silent or
/// slow-drip peer cannot hold the single broker thread past
/// the read bound (let alone the run deadline), and an
/// abandon during the read ends it instead of quiescing
/// behind a read that never completes. The socket read
/// timeout (250 ms) is the poll cadence; a timeout with no
/// byte is not an error until the total bound expires.
fn read_request(
    stream: &UnixStream,
    serving: &BrokerServing,
    generation: u64,
    started: Instant,
    deadline: Duration,
    read_timeout: Duration,
) -> Result<BrokerRequest, String> {
    let read_started = Instant::now();
    let mut reader = stream;
    let mut line = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if read_started.elapsed() >= read_timeout {
            return Err("broker request read timed out".to_string());
        }
        if serving.stop.load(Ordering::SeqCst)
            || serving.generation.load(Ordering::SeqCst) != generation
            || started.elapsed() >= deadline
        {
            return Err(
                "broker token expired or broker stopped before the operation started".to_string(),
            );
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                line.extend_from_slice(&chunk[..read]);
                if line.len() as u64 > MAX_REQUEST_BYTES {
                    return Err("broker request exceeds the size bound".to_string());
                }
                if line.contains(&b'\n') {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(format!("cannot read the broker request: {e}")),
        }
    }
    if line.is_empty() {
        return Err("empty broker request".to_string());
    }
    serde_json::from_slice(&line).map_err(|e| format!("broker request does not parse: {e}"))
}

/// Call the broker from the worker: one operation per
/// connection, the token from the environment. A missing
/// socket or token fails closed with the remediation, never a
/// fallback to a credential the worker does not hold.
pub fn call(op: &BrokerOp) -> Result<serde_json::Value, String> {
    let socket = std::env::var(BROKER_SOCKET_ENV).map_err(|_| {
        format!(
            "{BROKER_SOCKET_ENV} is not set: this process is not a brokered worker run, and no OBS credential is available to it"
        )
    })?;
    let token = std::env::var(BROKER_TOKEN_ENV).map_err(|_| {
        format!("{BROKER_TOKEN_ENV} is not set: the scoped broker credential is missing")
    })?;
    call_at(Path::new(&socket), &token, op)
}

/// Call the broker at an explicit socket with an explicit
/// token: the client seam tests drive.
pub fn call_at(socket: &Path, token: &str, op: &BrokerOp) -> Result<serde_json::Value, String> {
    if token.trim().is_empty() {
        return Err("scoped broker credential is empty; refusing to call the broker".to_string());
    }
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        format!(
            "cannot reach the worker OBS broker at {}: {e}; the daemon broker is gone (restart or run end), so OBS operations fail closed",
            socket.display()
        )
    })?;
    let request = BrokerRequest {
        token: token.to_string(),
        op: op.clone(),
    };
    let text = serde_json::to_string(&request)
        .map_err(|e| format!("cannot serialize the broker request: {e}"))?;
    stream
        .write_all(text.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .map_err(|e| format!("cannot send the broker request: {e}"))?;
    let mut reader = BufReader::new(stream.take(MAX_RESPONSE_BYTES + 1));
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the broker response: {e}"))?;
    if line.len() as u64 > MAX_RESPONSE_BYTES {
        return Err("broker response exceeds the size bound".to_string());
    }
    let response: BrokerResponse =
        serde_json::from_str(&line).map_err(|e| format!("broker response does not parse: {e}"))?;
    if response.ok {
        Ok(response.result.unwrap_or(serde_json::Value::Null))
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "broker operation refused".to_string()))
    }
}

/// The production broker executor: geectl's typed library with
/// the daemon credential, resolved per operation for the
/// stamped instance URL so a rotated credential reaches a
/// long-running worker the same way it reaches the daemon
/// cycle. No operation resolves a credential for any other
/// URL, and none returns credential material to the worker.
pub struct GeectlBrokerOps {
    workdir_host: PathBuf,
    /// The daemon-wide gate/auth state: the auth latches here
    /// are daemon-shared and bound to the credential
    /// generation, so one broker's rejection (or the daemon
    /// breaker's trip) stops every running broker presenting
    /// the credential, and a rotation or breaker clear
    /// releases every broker again. No per-broker latch: a
    /// local boolean never resets and would refuse forever
    /// after the credential is fixed.
    state: Arc<BrokerState>,
}

impl GeectlBrokerOps {
    pub fn new(workdir_host: PathBuf) -> Self {
        Self::with_state(workdir_host, Arc::new(BrokerState::default()))
    }

    pub fn with_state(workdir_host: PathBuf, state: Arc<BrokerState>) -> Self {
        Self {
            workdir_host,
            state,
        }
    }

    fn checkout_root(&self) -> PathBuf {
        self.workdir_host.join(CHECKOUT_DIR)
    }

    /// The one checkout path derivation, shared by the checkout
    /// result, the brief (through that result) and commit:
    /// geectl's `checkout_target`, which percent-encodes `:`/`%`
    /// in each segment. A branch project is
    /// `home:<user>:branches:<pkg>-<version>` by construction,
    /// so a raw join names a directory checkout never creates.
    fn checkout_path(&self, scope: &BrokerScope) -> Result<PathBuf, String> {
        geectl::working_copy::checkout_target(
            &self.checkout_root(),
            &scope.branch_project,
            &scope.package,
        )
        .map_err(|e| e.to_string())
    }

    /// Verify containment for a checkout before any
    /// daemon-side write: the checkout root and the encoded
    /// project directory under it are daemon-created or
    /// verified component by component (a pre-planted symlink
    /// at the intermediate segment refuses here, before
    /// geectl writes through it), no planted `.git` sits at
    /// the workdir, checkout root or project directory (its
    /// config is what daemon git would discover), and the
    /// checkout target itself does not already exist in any
    /// form, dangling symlink included. Returns the derived
    /// checkout path.
    fn prepare_checkout(&self, scope: &BrokerScope) -> Result<PathBuf, String> {
        let parent_relative = checkout_parent_relative(scope)?;
        let parent = ensure_broker_dir(&self.workdir_host, &parent_relative)?;
        for planted in [
            self.workdir_host.join(".git"),
            self.checkout_root().join(".git"),
            parent.join(".git"),
        ] {
            if planted.symlink_metadata().is_ok() {
                return Err(format!(
                    "{} exists in the run workdir; refusing a daemon-side checkout over a planted git directory",
                    planted.display()
                ));
            }
        }
        let path = self.checkout_path(scope)?;
        if path.symlink_metadata().is_ok() {
            return Err(format!(
                "checkout target {} already exists; refusing",
                path.display()
            ));
        }
        Ok(path)
    }
}

/// Record an OBS authentication failure for the broker latch
/// and render the error for the worker. Only OBS authentication
/// latches the OBS slot: a Gitea transport credential problem
/// latches its own slot, so git-transport errors pass through
/// [`note_gitea_auth`] or [`note_transport_auth`] instead.
fn note_obs_auth(auth_failed: &std::cell::Cell<bool>, error: geectl::error::GeectlError) -> String {
    note_auth(auth_failed, &error);
    error.to_string()
}

/// Record a Gitea authentication failure for the Gitea latch:
/// a rejected token is presented once, then Gitea-presenting
/// operations refuse locally until the credential rotates or
/// the breaker clears, instead of a looping worker
/// re-presenting it until the run deadline.
fn note_gitea_auth(
    gitea_failed: &std::cell::Cell<bool>,
    error: geectl::error::GeectlError,
) -> String {
    note_auth(gitea_failed, &error);
    error.to_string()
}

/// Record a checkout/commit authentication failure: the
/// operation presents both credentials and the error kind
/// does not attribute it to one side, so both slots latch
/// (fail closed) rather than neither.
fn note_transport_auth(
    auth_failed: &std::cell::Cell<bool>,
    gitea_failed: &std::cell::Cell<bool>,
    error: geectl::error::GeectlError,
) -> String {
    note_auth(auth_failed, &error);
    note_auth(gitea_failed, &error);
    error.to_string()
}

fn note_auth(failed: &std::cell::Cell<bool>, error: &geectl::error::GeectlError) {
    if matches!(
        error.kind(),
        geectl::error::ErrorKind::AuthFailed | geectl::error::ErrorKind::MissingCredentials
    ) {
        failed.set(true);
    }
}

/// The SSH-only policy at the broker's resolution boundary:
/// the broker re-resolves the daemon credential per operation,
/// so enumeration's gate does not cover it. A refused form
/// (password, API key, bare key, blank username, none) is
/// never presented and latches the broker like any OBS
/// authentication failure, so later operations refuse locally
/// instead of re-resolving the same refused credential.
fn policy_checked_obs_credentials(
    credentials: geectl::auth::Credentials,
    auth_failed: &std::cell::Cell<bool>,
) -> Result<geectl::auth::Credentials, String> {
    match crate::credential_policy::obs_credential_refusal(&credentials) {
        Some(refusal) => {
            auth_failed.set(true);
            Err(refusal)
        }
        None => Ok(credentials),
    }
}

/// One scoped execution's resolved inputs: the daemon OBS
/// client, the effective instance URL, and the daemon config
/// (file form for instance/transport resolution, effective
/// form for the commit gate). Resolved once per operation so
/// no arm re-reads the config file mid-operation.
struct ScopedExecution<'a> {
    http: &'a dyn geectl::http::HttpClient,
    client: &'a crate::credential_policy::SshObsClient<'a>,
    instance_url: &'a str,
    file_config: &'a geectl::config::Config,
    config: &'a geectl::config::Config,
}

/// The owned form [`scoped_client`] resolves.
struct ScopedClient<'a> {
    client: crate::credential_policy::SshObsClient<'a>,
    instance_url: String,
    file_config: geectl::config::Config,
    config: geectl::config::Config,
}

/// The daemon OBS client for one scoped operation, with the
/// effective instance URL it was built for. The URL is the
/// stamped one; an empty stamp reads the configured default,
/// exactly as the daemon's own default client resolves it. The
/// effective URL is returned so checkout/commit can bind the
/// worker-writable checkout record to it even when the stamp
/// itself was empty. Config-load failures are not
/// authentication presentations and do not latch; credential
/// resolution failures and SSH-only policy refusals do.
fn scoped_client<'a>(
    http: &'a geectl::http::UreqClient,
    scope: &BrokerScope,
    auth_failed: &std::cell::Cell<bool>,
) -> Result<ScopedClient<'a>, String> {
    let file_config = geectl::config::load_config().map_err(|e| e.to_string())?;
    let effective = geectl::config::effective_config(&file_config).map_err(|e| e.to_string())?;
    let default_url = effective
        .config
        .obs_url
        .as_deref()
        .unwrap_or(geectl::obs::OBS_API_BASE);
    let url = if scope.obs_url.is_empty() {
        default_url
    } else {
        scope.obs_url.as_str()
    };
    let credentials =
        geectl::auth::EnvObsAuth::credentials_for_url(url, default_url, &file_config.instances)
            .map_err(|e| note_obs_auth(auth_failed, e))?;
    let credentials = policy_checked_obs_credentials(credentials, auth_failed)?;
    let client =
        crate::credential_policy::SshObsClient::with_base_and_credentials(http, url, credentials)
            .map_err(|e| e.to_string())?;
    Ok(ScopedClient {
        client,
        instance_url: url.to_string(),
        file_config,
        config: effective.config,
    })
}

/// The server-derived scmsync URL of the stamped branch
/// package, read with the daemon credential: `None` for an
/// OBS-native package. Checkout and commit derive the git
/// destination from this, never from the worker-writable
/// checkout record. An authentication failure here is an OBS
/// failure and latches.
fn server_scmsync(
    client: &crate::credential_policy::SshObsClient,
    scope: &BrokerScope,
    auth_failed: &std::cell::Cell<bool>,
) -> Result<Option<String>, String> {
    let meta = client
        .package_meta(&scope.branch_project, &scope.package)
        .map_err(|e| note_obs_auth(auth_failed, e))?;
    client
        .package_scmsync(meta.scmsync, &scope.branch_project, &scope.package)
        .map_err(|e| note_obs_auth(auth_failed, e))
}

/// The daemon Gitea transport credential for a git-backed
/// checkout or commit, when one is configured. The token
/// stays daemon-side; git receives it through geectl's scoped
/// header environment, never through the worker.
struct GiteaTransport {
    token: Option<geectl::auth::SecretValue>,
    url: String,
    ssh_key: Option<PathBuf>,
}

/// Map resolved Gitea credentials onto the transport shape:
/// a Bearer token and/or an SSH key path. The key is additive
/// (it authenticates an SSH origin; an http(s) origin still
/// needs the token), matching geectl's own working-copy
/// credential shape.
fn transport_from_credentials(
    token: Option<geectl::auth::Credentials>,
    key: geectl::auth::Credentials,
    url: String,
) -> Option<GiteaTransport> {
    let token = match token {
        Some(geectl::auth::Credentials::Bearer { token }) => Some(token),
        _ => None,
    };
    let ssh_key = match key {
        geectl::auth::Credentials::SshKey { path } => Some(path),
        _ => None,
    };
    if token.is_none() && ssh_key.is_none() {
        return None;
    }
    Some(GiteaTransport {
        token,
        url,
        ssh_key,
    })
}

/// True when the scmsync clone URL (geectl's typed
/// derivation, fragment and query already stripped) and the
/// configured Gitea URL name the same scheme, host and port,
/// so the token scoped to the Gitea URL is the token for that
/// destination.
fn token_covers_clone_url(gitea_url: &str, clone_url: &str) -> bool {
    let (Ok(gitea), Ok(clone)) = (url::Url::parse(gitea_url), url::Url::parse(clone_url)) else {
        return false;
    };
    gitea.scheme() == clone.scheme()
        && gitea.host_str() == clone.host_str()
        && gitea.port_or_known_default() == clone.port_or_known_default()
}

/// True when the plain Gitea credential scope may supply this
/// scope's transport credential: only the default instance
/// reads the plain scope, whether its alias is configured or
/// synthesized. A non-default instance resolves strictly from
/// its alias scope; the plain credential is never forwarded
/// to it.
fn plain_scope_allowed(scope: &BrokerScope) -> bool {
    scope.instance_is_default
}

/// Resolve the Gitea token for the stamped instance at
/// `url`: the alias's own token when the alias is configured
/// in `[instances]`, with the plain scope as fallback only
/// for the default instance (configured or synthesized) —
/// never the plain credential for another instance. Shared
/// by the git transport and the stamp identity head read,
/// so both present the same credential scope.
fn gitea_token(
    scope: &BrokerScope,
    file_config: &geectl::config::Config,
    url: &str,
    gitea_failed: &std::cell::Cell<bool>,
) -> Result<Option<geectl::auth::Credentials>, String> {
    let plain_token = |url: &str| {
        geectl::auth::EnvGiteaAuth::credentials_for_url_optional(url, url, &file_config.instances)
            .map_err(|e| note_gitea_auth(gitea_failed, e))
    };
    if scope.instance_alias_configured {
        match geectl::auth::EnvGiteaAuth::credentials_for_instance_optional(
            &scope.instance_alias,
            &file_config.instances,
        )
        .map_err(|e| note_gitea_auth(gitea_failed, e))?
        {
            Some(token) => Ok(Some(token)),
            // A configured default alias with only the plain
            // token set still resolves: the plain scope is the
            // default instance's own. A non-default alias
            // never falls back.
            None if plain_scope_allowed(scope) => plain_token(url),
            None => Ok(None),
        }
    } else {
        plain_token(url)
    }
}

/// Resolve the Gitea transport credential for the stamped
/// instance: the alias's own token and SSH key when the alias
/// is configured in `[instances]`, with the plain scope as
/// fallback only for the default instance (configured or
/// synthesized) — never the plain credential for another
/// instance. A token that does not cover the server-derived
/// scmsync clone URL is dropped rather than presented out of
/// scope. Authentication failures here latch the Gitea
/// slot (see `note_gitea_auth`), never the OBS slot.
fn gitea_transport(
    scope: &BrokerScope,
    scmsync: Option<&str>,
    file_config: &geectl::config::Config,
    gitea_url: Option<&str>,
    gitea_failed: &std::cell::Cell<bool>,
) -> Result<Option<GiteaTransport>, String> {
    let Some(scmsync) = scmsync else {
        return Ok(None);
    };
    // The destination derivation refuses a non-http(s)
    // scmsync like the clone gate, before any credential
    // resolves for it.
    let destination =
        geectl::working_copy::scmsync_destination(scmsync).map_err(|e| e.to_string())?;
    let url = gitea_url
        .map(str::to_string)
        .unwrap_or_else(|| geectl::config::DEFAULT_GITEA_URL.to_string());
    let token = gitea_token(scope, file_config, &url, gitea_failed)?
        .filter(|_| token_covers_clone_url(&url, &destination.clone_url));
    let key = if scope.instance_alias_configured {
        // Geectl's per-instance key resolution falls back to
        // the plain key for any alias; the descriptor names
        // the scope that supplied it, and a plain-scope key
        // is dropped for a non-default instance, like the
        // token.
        match geectl::auth::GiteaSshKey::credentials_and_descriptor_for_instance(
            &scope.instance_alias,
            &file_config.instances,
        )
        .map_err(|e| note_gitea_auth(gitea_failed, e))?
        {
            Some((key, descriptor))
                if descriptor.effective_scope().is_plain() && !plain_scope_allowed(scope) =>
            {
                let _ = key;
                geectl::auth::Credentials::None
            }
            Some((key, _)) => key,
            None => geectl::auth::Credentials::None,
        }
    } else {
        use geectl::auth::AuthProvider;
        geectl::auth::GiteaSshKey
            .credentials()
            .map_err(|e| note_gitea_auth(gitea_failed, e))?
    };
    Ok(transport_from_credentials(token, key, url))
}

/// Run a git command reading at most `limit` bytes of stdout:
/// the checkout is worker-writable, so the size bound must
/// bound the allocation, not just refuse after collecting an
/// unbounded listing. Stderr is drained (a full pipe must not
/// deadlock the child) and kept only up to a small cap for the
/// refusal message. Output past the limit kills the child and
/// refuses.
fn bounded_git_output(
    command: &mut std::process::Command,
    limit: usize,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), BoundedGitError> {
    use std::io::Read as _;
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(BoundedGitError::Spawn)?;
    let mut stdout = child.stdout.take().expect("stdout piped");
    let mut stderr = child.stderr.take().expect("stderr piped");
    let stderr_thread = std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stderr.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    let room = 8192usize.saturating_sub(kept.len());
                    kept.extend_from_slice(&chunk[..read.min(room)]);
                }
            }
        }
        kept
    });
    let mut out = Vec::new();
    let read = stdout.by_ref().take(limit as u64 + 1).read_to_end(&mut out);
    if read.is_err() || out.len() > limit {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stderr_thread.join();
        return Err(match read {
            Err(e) => BoundedGitError::Spawn(e),
            Ok(_) => BoundedGitError::Exceeded,
        });
    }
    let status = child.wait().map_err(BoundedGitError::Spawn)?;
    let err = stderr_thread.join().unwrap_or_default();
    Ok((status, out, err))
}

enum BoundedGitError {
    Spawn(std::io::Error),
    Exceeded,
}

/// The `safe.directory` value for one broker git read: the
/// exact checkout being read, canonicalized. The checkout
/// may be owned by the worker/container uid, and the
/// scrubbed environment plus `/dev/null` global config
/// carry no operator `safe.directory`, so without this git
/// refuses the read as dubious ownership. Exact path only,
/// never a wildcard: the broker allowlists the config keys
/// it acts on and neutralizes the executable surfaces for
/// the read, so trusting this one directory grants nothing
/// beyond reading it.
fn safe_directory_arg(dir: &Path) -> String {
    let path = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    format!("safe.directory={}", path.display())
}

/// Read the checkout's local git config entries through git
/// itself (the dedicated parser), includes not followed, with
/// the environment scrubbed of repository redirection and the
/// executable config surfaces neutralized for the read. The
/// config is worker-writable; the listing is read under a
/// size bound that caps the allocation.
fn git_config_entries(dir: &Path) -> Result<Vec<(String, String)>, String> {
    let mut command = std::process::Command::new("git");
    crate::live_executor::scrub_child_env(&mut command);
    command
        .args(["-c", &safe_directory_arg(dir)])
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "credential.helper=",
            "-c",
            "core.askPass=",
            "config",
            "--local",
            "--no-includes",
            "--list",
            "-z",
        ])
        .current_dir(dir)
        // The scrubbed env carries no GIT_* redirection; the
        // global/system config surfaces are closed too, so a
        // daemon HOME config cannot steer the read.
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0");
    let (status, stdout, stderr) =
        bounded_git_output(&mut command, 1_048_576).map_err(|e| match e {
            BoundedGitError::Spawn(e) => format!("cannot read the checkout git config: {e}"),
            BoundedGitError::Exceeded => {
                "checkout git config exceeds the broker size bound; refusing".to_string()
            }
        })?;
    if !status.success() {
        return Err(format!(
            "cannot read the checkout git config: {}",
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    let mut entries = Vec::new();
    for chunk in stdout.split(|b| *b == 0) {
        if chunk.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(chunk);
        match text.split_once('\n') {
            Some((key, value)) => entries.push((key.to_string(), value.to_string())),
            None => entries.push((text.into_owned(), String::new())),
        }
    }
    Ok(entries)
}

/// The checkout's current branch name, or a refusal on a
/// detached HEAD: a broker commit pushes a branch, and the
/// branch it pushes is part of the destination binding.
fn git_current_branch(dir: &Path) -> Result<String, String> {
    let mut command = std::process::Command::new("git");
    crate::live_executor::scrub_child_env(&mut command);
    command
        .args(["-c", &safe_directory_arg(dir)])
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "symbolic-ref",
            "--quiet",
            "--short",
            "HEAD",
        ])
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0");
    // The branch name comes from the worker-writable checkout:
    // read it under the same allocation bound as the config.
    let (status, stdout, _stderr) =
        bounded_git_output(&mut command, 8192).map_err(|e| match e {
            BoundedGitError::Spawn(e) => format!("cannot read the checkout branch: {e}"),
            BoundedGitError::Exceeded => {
                "checkout branch exceeds the broker size bound; refusing".to_string()
            }
        })?;
    if !status.success() {
        return Err(
            "checkout HEAD is detached; refusing to commit without a branch binding".to_string(),
        );
    }
    Ok(String::from_utf8_lossy(&stdout).trim().to_string())
}

/// One git config key the broker allows in a checkout it
/// commits from daemon-side. Everything else refuses: the
/// config is worker-writable, and keys outside this set name
/// executables (fsmonitor, sshCommand, gitProxy, credential
/// helpers, filter/diff/merge drivers, askpass, pager/editor),
/// rewrites (url insteadOf, includes), or transports the
/// stamped destination never called for. An allowlist, not a
/// denylist: a key geectl's checkout does not write has no
/// business steering the daemon's git.
fn allowed_git_config_key(key: &str) -> bool {
    matches!(
        key,
        "core.repositoryformatversion"
            | "core.filemode"
            | "core.bare"
            | "core.logallrefupdates"
            | "core.symlinks"
            | "core.ignorecase"
            | "core.precomposeunicode"
            | "core.autocrlf"
            | "core.eol"
            | "user.name"
            | "user.email"
            | "init.defaultbranch"
            | "remote.origin.url"
            | "remote.origin.pushurl"
            | "remote.origin.fetch"
    ) || key.starts_with("geectl.")
        || (key.starts_with("branch.") && (key.ends_with(".remote") || key.ends_with(".merge")))
}

/// The config allowlist alone, judged before any geectl
/// entry point touches the worker-writable checkout:
/// `open_for` runs daemon-side git, and a config naming a
/// filter/diff driver or proxy must refuse before that,
/// not after. The destination binding re-judges the same
/// entries through here, so the two cannot drift.
fn verify_git_config_allowlist(entries: &[(String, String)]) -> Result<(), String> {
    for (key, value) in entries {
        if !allowed_git_config_key(key) {
            return Err(format!(
                "checkout git config carries {key}, which the broker does not allow in a checkout it commits from; refusing"
            ));
        }
        if key == "core.bare" && value.eq_ignore_ascii_case("true") {
            return Err("checkout git config is bare; refusing to commit".to_string());
        }
    }
    Ok(())
}

/// Bind a checkout's git config to the server-derived
/// destination before a daemon-side commit. For a git-backed
/// package the only remote is `origin`, its fetch and push
/// URLs are exactly the scmsync clone URL, its fetch refspec
/// is the standard one, and the current branch's upstream is
/// that origin's tracked branch — a repointed origin or
/// upstream refuses, so the daemon credential can only push
/// where the stamped branch package's scmsync names. For an
/// OBS-native package no remote may exist at all. The clone
/// URL, tracked branch and pin come from geectl's typed
/// scmsync derivation — the same one checkout executes — so
/// every scmsync shape (fragment branch, `trackingbranch`
/// query, empty fragment, query plus fragment) binds the
/// destination checkout actually cloned. A scmsync pinning a
/// commit, or naming no branch at all, refuses: neither
/// names a branch the push can be bound to.
fn verify_git_destination(
    entries: &[(String, String)],
    current_branch: Option<&str>,
    expected_scmsync: Option<&str>,
) -> Result<(), String> {
    verify_git_config_allowlist(entries)?;
    let values = |wanted: &str| -> Vec<&str> {
        entries
            .iter()
            .filter(|(key, _)| key == wanted)
            .map(|(_, value)| value.as_str())
            .collect()
    };
    let Some(scmsync) = expected_scmsync else {
        if entries.iter().any(|(key, _)| {
            key.starts_with("remote.") || (key.starts_with("branch.") && key.ends_with(".remote"))
        }) {
            return Err(
                "checkout git config names a remote, but the stamped branch package is OBS-native; refusing to commit"
                    .to_string(),
            );
        }
        return Ok(());
    };
    let destination =
        geectl::working_copy::scmsync_destination(scmsync).map_err(|e| e.to_string())?;
    if let Some(pin) = &destination.pinned_sha {
        return Err(format!(
            "stamped branch package scmsync pins commit {pin}; a pinned checkout has no branch to push to, refusing to commit"
        ));
    }
    let Some(expected_branch) = destination.tracked_branch.as_deref() else {
        return Err(
            "stamped branch package scmsync names no branch to bind the push to; refusing to commit"
                .to_string(),
        );
    };
    let clone_url = destination.clone_url.as_str();
    if values("remote.origin.url") != [clone_url] {
        return Err(
            "checkout origin does not name the stamped branch package's scmsync repository; refusing to commit"
                .to_string(),
        );
    }
    if values("remote.origin.pushurl")
        .iter()
        .any(|url| *url != clone_url)
    {
        return Err(
            "checkout origin push URL does not name the stamped branch package's scmsync repository; refusing to commit"
                .to_string(),
        );
    }
    if values("remote.origin.fetch")
        .iter()
        .any(|spec| *spec != "+refs/heads/*:refs/remotes/origin/*")
    {
        return Err(
            "checkout origin fetch refspec is not the standard one; refusing to commit".to_string(),
        );
    }
    for (key, value) in entries {
        if key.starts_with("branch.") && key.ends_with(".remote") && value != "origin" {
            return Err(
                "checkout branch upstream names a remote other than origin; refusing to commit"
                    .to_string(),
            );
        }
    }
    let Some(current) = current_branch else {
        return Err(
            "checkout HEAD is detached; refusing to commit without a branch binding".to_string(),
        );
    };
    let merge_key = format!("branch.{current}.merge");
    let remote_key = format!("branch.{current}.remote");
    if values(&remote_key) != ["origin"]
        || values(&merge_key) != [format!("refs/heads/{expected_branch}").as_str()]
    {
        return Err(format!(
            "checkout upstream is not origin/{expected_branch}, the stamped branch package's scmsync branch; refusing to commit"
        ));
    }
    Ok(())
}

/// Refuse a checkout `.git` carrying indirection the daemon's
/// git would follow out of the workdir: a `commondir`/`gitdir`
/// pointer, an object alternates file (host objects pulled
/// into the commit), or any symlink under `.git`. The walk is
/// bounded; a package checkout's `.git` is small. Hooks are
/// not refused here: a legitimate checkout carries the
/// operator template's hooks, and every daemon git
/// invocation pins `core.hooksPath=/dev/null` (the config
/// allowlist refuses a planted hooksPath before geectl runs),
/// so a planted hook never executes daemon-side.
fn verify_git_dir(checkout: &Path) -> Result<(), String> {
    let git_dir = checkout.join(".git");
    for pointer in ["commondir", "gitdir"] {
        if git_dir.join(pointer).exists() {
            return Err(format!(
                "checkout .git carries a {pointer} pointer; refusing daemon-side git over it"
            ));
        }
    }
    let alternates = git_dir.join("objects").join("info").join("alternates");
    if alternates.exists() {
        return Err(
            "checkout .git carries an object alternates file; refusing daemon-side git over it"
                .to_string(),
        );
    }
    let mut stack = vec![git_dir];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| format!("cannot read {}: {e}; refusing", dir.display()))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| format!("cannot read {}: {e}; refusing", dir.display()))?;
            seen += 1;
            if seen > 100_000 {
                return Err("checkout .git exceeds the broker walk bound; refusing".to_string());
            }
            let file_type = entry
                .file_type()
                .map_err(|e| format!("cannot stat {}: {e}; refusing", entry.path().display()))?;
            if file_type.is_symlink() {
                return Err(format!(
                    "checkout .git carries a symlink at {}; refusing daemon-side git over it",
                    entry.path().display()
                ));
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(())
}

fn live() -> geectl::obs::DryRun {
    geectl::obs::DryRun::new(false)
}

fn scoped_project(scope: &BrokerScope, project: ScopeProject) -> Result<&str, String> {
    match project {
        ScopeProject::Branch => Ok(scope.branch_project.as_str()),
        ScopeProject::Devel => scope
            .devel_project
            .as_deref()
            .ok_or_else(|| "this run has no devel project".to_string()),
        ScopeProject::Release => scope
            .release_project
            .as_deref()
            .ok_or_else(|| "this run has no release project".to_string()),
    }
}

impl BrokerOps for GeectlBrokerOps {
    fn execute(&mut self, scope: &BrokerScope, op: &BrokerOp) -> Result<serde_json::Value, String> {
        // Defense in depth: the serving loop authorizes before
        // dispatch, and the executor refuses out-of-scope
        // operations itself, so no caller can reach geectl
        // with an unauthorized operation.
        authorize_at(scope, op, self.state.gate())?;
        if let Some(refusal) = self.auth_refusal(scope, op) {
            return Err(refusal);
        }
        let auth_failed = std::cell::Cell::new(false);
        let result = self.execute_inner(scope, op, &auth_failed);
        // The guarded OBS client notes rejections on this
        // long-lived broker thread; drain the note with the
        // operation that noted it. Cross-operation refusal
        // is the generation-bound daemon latch, so a stale
        // note must not refuse a rotated credential through
        // the guard forever.
        let _ = crate::error::take_auth_rejection();
        result
    }
}

impl GeectlBrokerOps {
    /// The local refusal for a latched credential, if any:
    /// the OBS latch refuses every operation (each resolves
    /// the OBS credential first), the Gitea latch only
    /// checkout, commit and the Gitea stamp read — including
    /// an OBS-backend checkout/commit, which presents no
    /// token but fails closed rather than guessing the
    /// backend before the server read. Pure OBS operations
    /// are unaffected by the Gitea latch.
    fn auth_refusal(&self, scope: &BrokerScope, op: &BrokerOp) -> Option<String> {
        if self.state.auth_latched() {
            return Some(
                "broker authentication failed earlier; refusing further OBS operations without presenting the credential again"
                    .to_string(),
            );
        }
        let presents_gitea = matches!(op, BrokerOp::Checkout | BrokerOp::Commit { .. })
            || (matches!(op, BrokerOp::GateStampIdentity { .. })
                && scope.arm == BrokerArm::LeapGitea);
        if presents_gitea && self.state.gitea_auth_latched() {
            return Some(
                "broker Gitea authentication failed earlier; refusing further Gitea operations without presenting the token again"
                    .to_string(),
            );
        }
        None
    }

    fn execute_inner(
        &mut self,
        scope: &BrokerScope,
        op: &BrokerOp,
        auth_failed: &std::cell::Cell<bool>,
    ) -> Result<serde_json::Value, String> {
        let http = geectl::http::UreqClient::new(geectl::http::Timeout::default())
            .map_err(|e| e.to_string())?;
        let scoped = match scoped_client(&http, scope, auth_failed) {
            Ok(scoped) => scoped,
            Err(e) => {
                // A resolution or policy refusal latches like
                // a presented rejection, bound to the
                // generation recomputed after the resolution
                // attempt.
                if auth_failed.get() {
                    self.latch_resolved_auth_failure();
                }
                return Err(e);
            }
        };
        self.execute_resolved(
            scope,
            op,
            &ScopedExecution {
                http: &http,
                client: &scoped.client,
                instance_url: &scoped.instance_url,
                file_config: &scoped.file_config,
                config: &scoped.config,
            },
        )
    }

    /// Execute one authorized operation whose credential is
    /// already resolved: the generation evidence is
    /// recomputed here, after resolution and before
    /// presentation, so a rejection binds the generation
    /// actually presented. The one latch transition for a
    /// presented rejection; a resolution refusal latches
    /// through `latch_resolved_auth_failure`.
    fn execute_resolved(
        &mut self,
        scope: &BrokerScope,
        op: &BrokerOp,
        execution: &ScopedExecution,
    ) -> Result<serde_json::Value, String> {
        let resolved = self.state.resolve_credential_generation();
        let auth_failed = std::cell::Cell::new(false);
        let gitea_failed = std::cell::Cell::new(false);
        let result = self.execute_with_client(scope, op, execution, &auth_failed, &gitea_failed);
        // Daemon-shared: every other running broker refuses
        // locally from here, and the daemon breaker reads
        // the same latch. Both slots bind the generation
        // actually presented, so rotation releases them.
        if auth_failed.get() {
            self.state.trip_auth_latch_for_resolved(&resolved);
        }
        if gitea_failed.get() {
            // The Gitea credential resolves inside the arms,
            // after the OBS generation capture: recompute
            // after presentation so a rotation in that window
            // binds the generation actually presented (or a
            // newer one, failing closed), never the stale
            // capture a publish would release.
            let resolved = self.state.resolve_credential_generation();
            self.state.trip_gitea_auth_latch_for_resolved(&resolved);
        }
        let _ = crate::error::take_auth_rejection();
        result
    }

    /// Latch a credential resolution or policy refusal bound
    /// to the generation recomputed after the attempt.
    fn latch_resolved_auth_failure(&mut self) {
        let resolved = self.state.resolve_credential_generation();
        self.state.trip_auth_latch_for_resolved(&resolved);
    }

    /// Execute one authorized operation against the resolved
    /// scoped client. Split from credential/config resolution
    /// so the operation arms run in tests against a fake OBS
    /// transport with a fixed config.
    fn execute_with_client(
        &mut self,
        scope: &BrokerScope,
        op: &BrokerOp,
        execution: &ScopedExecution,
        auth_failed: &std::cell::Cell<bool>,
        gitea_failed: &std::cell::Cell<bool>,
    ) -> Result<serde_json::Value, String> {
        let client = execution.client;
        let instance_url = execution.instance_url;
        let branch = scope.branch_project.as_str();
        let package = scope.package.as_str();
        match op {
            BrokerOp::Branch => {
                let devel = scope
                    .devel_project
                    .as_deref()
                    .ok_or_else(|| "this run has no devel project".to_string())?;
                let devel_package = scope.devel_package.as_deref().unwrap_or(package);
                let options = geectl::obs::BranchOptions {
                    target_project: Some(branch.to_string()),
                    target_package: Some(package.to_string()),
                    add_repositories: true,
                    ..geectl::obs::BranchOptions::default()
                };
                let result = client
                    .branch_package(
                        devel,
                        devel_package,
                        &options,
                        &live(),
                        geectl::obs::DevelGuardBypass::Enforce,
                    )
                    .map_err(|e| note_obs_auth(auth_failed, e))?
                    .ok_or_else(|| "branch returned no result in live mode".to_string())?;
                if result.target_project != branch || result.target_package != package {
                    return Err(format!(
                        "branch landed in {}/{} instead of the stamped {branch}/{package}",
                        result.target_project, result.target_package
                    ));
                }
                Ok(serde_json::json!({
                    "source_project": result.source_project,
                    "source_package": result.source_package,
                    "target_project": result.target_project,
                    "target_package": result.target_package,
                }))
            }
            BrokerOp::MaintenanceBranch => {
                let options = geectl::obs::MaintenanceBranchOptions::new()
                    .with_target_project(branch)
                    .map_err(|e| e.to_string())?;
                let result = client
                    .maintenance_branch(package, &options, &live())
                    .map_err(|e| note_obs_auth(auth_failed, e))?
                    .ok_or_else(|| {
                        "maintenance branch returned no result in live mode".to_string()
                    })?;
                if result.target_project != branch
                    || result
                        .target_package
                        .as_deref()
                        .is_some_and(|landed| landed != package)
                {
                    return Err(format!(
                        "maintenance branch landed in {}/{:?} instead of the stamped {branch}/{package}",
                        result.target_project, result.target_package
                    ));
                }
                Ok(serde_json::json!({
                    "target_project": result.target_project,
                    "target_package": result.target_package,
                }))
            }
            BrokerOp::PrjconfShow => {
                let config = client
                    .project_config(branch)
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                Ok(serde_json::json!({"project": branch, "config": config}))
            }
            BrokerOp::PrjconfSet { config } => {
                let result = client
                    .set_project_config(branch, config, &live())
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                if result.project != branch {
                    return Err(format!(
                        "prjconf set landed on {} instead of the stamped {branch}",
                        result.project
                    ));
                }
                Ok(serde_json::json!({
                    "project": result.project,
                    "applied": result.applied,
                    "changed": result.changed,
                }))
            }
            BrokerOp::Checkout => {
                // Containment first, before the server read:
                // the checkout root and encoded project
                // directory are daemon-created at spawn and
                // re-verified here, so a worker-planted
                // intermediate symlink or planted parent `.git`
                // refuses before any daemon-side write.
                let expected_path = self.prepare_checkout(scope)?;
                // The git destination is server-derived before
                // checkout, so the transport credential resolves
                // for the stamped instance and that destination,
                // and the landed record is verified against it.
                // This OBS read is also the latch gate: an OBS
                // authentication failure latches here, and the
                // checkout's own transport auth failure latches
                // both slots (see `note_transport_auth`).
                let expected_scmsync = server_scmsync(client, scope, auth_failed)?;
                let transport = gitea_transport(
                    scope,
                    expected_scmsync.as_deref(),
                    execution.file_config,
                    execution.config.gitea_url.as_deref(),
                    gitea_failed,
                )?;
                let auth = transport.as_ref().map(|t| geectl::working_copy::GiteaAuth {
                    token: t.token.as_ref(),
                    url: t.url.as_str(),
                    ssh_key: t.ssh_key.as_deref(),
                });
                let wc = geectl::working_copy::checkout(
                    client.as_obs(),
                    branch,
                    package,
                    None,
                    &self.checkout_root(),
                    auth.as_ref(),
                    &live(),
                )
                .map_err(|e| note_transport_auth(auth_failed, gitea_failed, e))?
                .ok_or_else(|| "checkout returned no working copy in live mode".to_string())?;
                if wc.project != branch || wc.package != package {
                    return Err(format!(
                        "checkout landed on {}/{} instead of the stamped {branch}/{package}",
                        wc.project, wc.package
                    ));
                }
                if wc.apiurl.trim_end_matches('/') != instance_url.trim_end_matches('/') {
                    return Err(format!(
                        "checkout record names instance {} instead of the stamped {}; refusing",
                        wc.apiurl, instance_url
                    ));
                }
                if wc.scmsync_url != expected_scmsync {
                    return Err(
                        "checkout record scmsync does not name the stamped branch package's server-derived scmsync; refusing"
                            .to_string(),
                    );
                }
                if wc.root != expected_path {
                    return Err(format!(
                        "checkout landed at {} instead of the derived {}; refusing",
                        wc.root.display(),
                        expected_path.display()
                    ));
                }
                verify_contained_dir(&self.workdir_host, &wc.root)?;
                let relative = wc
                    .root
                    .strip_prefix(&self.workdir_host)
                    .map_err(|_| "checkout root is outside the run workdir".to_string())?;
                Ok(serde_json::json!({
                    "project": wc.project,
                    "package": wc.package,
                    // The in-container path of the one derived
                    // checkout directory (percent-encoded
                    // segments): the brief edits the path this
                    // result prints, never a fabricated join.
                    "path": format!("/work/{}", relative.display()),
                }))
            }
            BrokerOp::Commit { message } => {
                let path = self.checkout_path(scope)?;
                verify_contained_dir(&self.workdir_host, &path)?;
                verify_contained_dir(&self.workdir_host, &path.join(".git"))?;
                verify_git_dir(&path)?;
                // Config allowlist before open_for: geectl's
                // git does not neutralize config-defined
                // filter/diff drivers or proxy settings, so a
                // planted executable surface refuses before
                // any daemon-side git runs over the checkout.
                let entries = git_config_entries(&path)?;
                verify_git_config_allowlist(&entries)?;
                let mut wc = geectl::working_copy::open_for(client.as_obs(), &path)
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                if wc.project != branch || wc.package != package {
                    return Err(format!(
                        "checkout record names {}/{} instead of the stamped {branch}/{package}; refusing to commit",
                        wc.project, wc.package
                    ));
                }
                // The checkout record lives in the worker-writable
                // workdir: its API URL must still name the
                // effective stamped instance (the configured
                // default when the stamp is empty), and the
                // effective URL is what commit receives, never
                // the record's copy.
                if wc.apiurl.trim_end_matches('/') != instance_url.trim_end_matches('/') {
                    return Err(format!(
                        "checkout record names instance {} instead of the stamped {}; refusing to commit",
                        wc.apiurl, instance_url
                    ));
                }
                if wc.pr_ref.is_some() || wc.pr_head_repo.is_some() || wc.pr_head_branch.is_some() {
                    return Err(
                        "checkout record names a pull request; a broker checkout never does, refusing to commit"
                            .to_string(),
                    );
                }
                // The destination binding: the backend, the
                // recorded scmsync, the origin and the upstream
                // are all re-derived or verified against the
                // server's scmsync for the stamped branch
                // package, because every one of them lives in
                // worker-writable state. This OBS read is the
                // latch gate; the commit's own transport auth
                // failure latches both slots.
                let expected_scmsync = server_scmsync(client, scope, auth_failed)?;
                let backend_matches = matches!(
                    (&expected_scmsync, wc.backend),
                    (Some(_), geectl::working_copy::Backend::Git)
                        | (None, geectl::working_copy::Backend::Obs)
                );
                if !backend_matches || wc.scmsync_url != expected_scmsync {
                    return Err(
                        "checkout record backend/scmsync does not match the stamped branch package's server-derived scmsync; refusing to commit"
                            .to_string(),
                    );
                }
                let current_branch = match &expected_scmsync {
                    Some(_) => Some(git_current_branch(&path)?),
                    None => None,
                };
                verify_git_destination(
                    &entries,
                    current_branch.as_deref(),
                    expected_scmsync.as_deref(),
                )?;
                let transport = gitea_transport(
                    scope,
                    expected_scmsync.as_deref(),
                    execution.file_config,
                    execution.config.gitea_url.as_deref(),
                    gitea_failed,
                )?;
                let auth = transport.as_ref().map(|t| geectl::working_copy::GiteaAuth {
                    token: t.token.as_ref(),
                    url: t.url.as_str(),
                    ssh_key: t.ssh_key.as_deref(),
                });
                // The checkout stayed worker-writable through
                // the network window: re-read and re-judge
                // config and branch immediately before
                // daemon-side git runs.
                verify_contained_dir(&self.workdir_host, &path)?;
                verify_contained_dir(&self.workdir_host, &path.join(".git"))?;
                verify_git_dir(&path)?;
                let fresh_entries = git_config_entries(&path)?;
                verify_git_config_allowlist(&fresh_entries)?;
                let fresh_branch = match &expected_scmsync {
                    Some(_) => Some(git_current_branch(&path)?),
                    None => None,
                };
                verify_git_destination(
                    &fresh_entries,
                    fresh_branch.as_deref(),
                    expected_scmsync.as_deref(),
                )?;
                let report = geectl::working_copy::commit(
                    &mut wc,
                    Some(client.as_obs()),
                    instance_url,
                    execution.config,
                    message,
                    // The local gate executes worker-controlled
                    // scripts; it runs in the worker container,
                    // never in the daemon. Server services run.
                    geectl::working_copy::ServiceSkips {
                        local: true,
                        server: false,
                    },
                    true,
                    false,
                    auth.as_ref(),
                    &live(),
                    geectl::obs::DevelGuardBypass::Enforce,
                )
                .map_err(|e| note_transport_auth(auth_failed, gitea_failed, e))?
                .ok_or_else(|| "commit returned no report in live mode".to_string())?;
                // The committed unexpanded srcmd5 from
                // the commit report itself: exact for an
                // OBS-native landing, null for a
                // git-backed commit whose OBS sync has
                // not landed yet (source-files re-reads
                // it once it has), never a head read-back
                // that could name a stale or foreign
                // revision.
                let srcmd5 = report
                    .landed
                    .as_obs()
                    .map(|(_rev, srcmd5)| srcmd5.to_string());
                Ok(serde_json::json!({
                    "files": report.files,
                    "unstaged": report.unstaged,
                    "open_requests": report.open_requests,
                    "srcmd5": srcmd5,
                }))
            }
            BrokerOp::BuildDisplay { revision } => {
                let display = client
                    .build_display(branch, package, revision)
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                if display.project != branch || display.package != package {
                    return Err(format!(
                        "build display landed on {}/{} instead of the stamped {branch}/{package}",
                        display.project, display.package
                    ));
                }
                let rows: Vec<serde_json::Value> = display
                    .rows
                    .iter()
                    .map(|row| {
                        serde_json::json!({
                            "repository": row.repository,
                            "arch": row.arch,
                            "flavor": row.flavor,
                            "package": row.package,
                            "state": row.state,
                            "revision_bound": row.revision_bound,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "project": display.project,
                    "package": display.package,
                    "revision": display.revision,
                    "expanded_srcmd5": display.expanded_srcmd5,
                    "incomplete": display.incomplete,
                    "rows": rows,
                }))
            }
            BrokerOp::BuildLog {
                repository,
                arch,
                flavor,
            } => {
                let log_package = match flavor {
                    Some(flavor) => format!("{package}:{flavor}"),
                    None => package.to_string(),
                };
                let query = geectl::obs::BuildLogQuery {
                    last: true,
                    ..geectl::obs::BuildLogQuery::default()
                };
                let log = client
                    .build_log(branch, &log_package, repository, arch, &query)
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                match log {
                    Some((text, truncated)) => Ok(serde_json::json!({
                        "text": text,
                        "truncated": truncated,
                    })),
                    None => Err(format!(
                        "no build log for {branch}/{log_package} {repository}/{arch}"
                    )),
                }
            }
            BrokerOp::Rebuild { repository, arch } => {
                client
                    .rebuild_package(branch, repository, arch, package, &live())
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                Ok(serde_json::json!({
                    "project": branch,
                    "package": package,
                    "repository": repository,
                    "arch": arch,
                }))
            }
            BrokerOp::DownloadRpms { repository, arch } => {
                let binaries = client
                    .list_binaries(branch, Some(package), repository, arch)
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                // Validate every name before downloading any:
                // an unsafe or duplicate name refuses the whole
                // operation, never a partial download. A
                // pre-planted destination (symlink or file)
                // refuses too; geectl's exclusive creation is
                // the backstop, not the check.
                let mut names: Vec<&str> = Vec::new();
                for binary in &binaries {
                    if !binary.name.ends_with(".rpm") {
                        continue;
                    }
                    if !geectl::download::is_safe_download_name(&binary.name) {
                        return Err(format!(
                            "binary name {:?} is not a safe download name; refusing",
                            binary.name
                        ));
                    }
                    if names.contains(&binary.name.as_str()) {
                        return Err(format!(
                            "binary name {:?} is listed twice; refusing",
                            binary.name
                        ));
                    }
                    names.push(binary.name.as_str());
                }
                if names.is_empty() {
                    return Err(format!(
                        "no RPMs to download for {branch}/{package} {repository}/{arch}"
                    ));
                }
                let dest_dir = ensure_broker_dir(&self.workdir_host, Path::new(RPMS_DIR))?;
                for name in &names {
                    let dest = dest_dir.join(name);
                    if dest.symlink_metadata().is_ok() {
                        return Err(format!(
                            "download destination {} already exists; refusing",
                            dest.display()
                        ));
                    }
                }
                let mut downloaded = Vec::new();
                for name in &names {
                    // Re-verify containment immediately before
                    // each daemon-side write.
                    verify_contained_dir(&self.workdir_host, &dest_dir)?;
                    let dest = dest_dir.join(name);
                    client
                        .download_binary_to_file(branch, package, repository, arch, name, &dest)
                        .map_err(|e| note_obs_auth(auth_failed, e))?;
                    downloaded.push(name.to_string());
                }
                Ok(serde_json::json!({
                    "path": format!("/work/{RPMS_DIR}"),
                    "files": downloaded,
                }))
            }
            BrokerOp::ListRepositories { project } => {
                let project = scoped_project(scope, *project)?;
                let repositories = client
                    .list_repositories(project)
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                let rows: Vec<serde_json::Value> = repositories
                    .iter()
                    .map(|repo| {
                        serde_json::json!({
                            "name": repo.name,
                            "arch": repo.arch,
                            "paths": repo.paths.iter().map(|(p, r)| {
                                serde_json::json!({"project": p, "repository": r})
                            }).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({"project": project, "repositories": rows}))
            }
            BrokerOp::EnsureSpecifiedRepository => {
                let release = scope
                    .release_project
                    .as_deref()
                    .ok_or_else(|| "this run has no release project".to_string())?;
                let name = release.replace(':', "_");
                let release_repositories = client
                    .list_repositories(release)
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                let standard = release_repositories
                    .iter()
                    .find(|repo| repo.name == "standard")
                    .ok_or_else(|| {
                        format!("release project {release} carries no standard repository")
                    })?;
                if standard.arch.is_empty() {
                    return Err(format!(
                        "release project {release} standard repository carries no architectures"
                    ));
                }
                let expected = geectl::obs::Repository {
                    name: name.clone(),
                    arch: standard.arch.clone(),
                    paths: vec![(release.to_string(), "standard".to_string())],
                    rebuild: None,
                    block: None,
                    linkedbuild: None,
                    downloads: Vec::new(),
                    release_targets: Vec::new(),
                    hostsystem: Vec::new(),
                };
                let branch_repositories = client
                    .list_repositories(branch)
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                if let Some(actual) = branch_repositories.iter().find(|r| r.name == name) {
                    let mut actual_arch = actual.arch.clone();
                    let mut expected_arch = expected.arch.clone();
                    actual_arch.sort();
                    expected_arch.sort();
                    if actual_arch == expected_arch
                        && actual.paths == expected.paths
                        && actual.rebuild.is_none()
                        && actual.block.is_none()
                        && actual.linkedbuild.is_none()
                        && actual.downloads.is_empty()
                        && actual.release_targets.is_empty()
                        && actual.hostsystem.is_empty()
                    {
                        return Ok(serde_json::json!({
                            "project": branch,
                            "repository": name,
                            "added": false,
                        }));
                    }
                    return Err(format!(
                        "branch project {branch} repository {name} does not carry the specified definition; refusing to overwrite it"
                    ));
                }
                client
                    .add_repository(branch, &expected, false, &live())
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                Ok(serde_json::json!({
                    "project": branch,
                    "repository": name,
                    "added": true,
                }))
            }
            BrokerOp::SourceFiles { project } => {
                let project = scoped_project(scope, *project)?;
                let package = match project {
                    p if Some(p) == scope.devel_project.as_deref() => {
                        scope.devel_package.as_deref().unwrap_or(package)
                    }
                    _ => package,
                };
                let listing = client
                    .list_files(project, package, None, false)
                    .map_err(|e| note_obs_auth(auth_failed, e))?;
                let files: Vec<serde_json::Value> = listing
                    .entries
                    .iter()
                    .map(|file| {
                        serde_json::json!({
                            "name": file.name,
                            "md5": file.md5.clone().unwrap_or_else(|| "-".to_string()),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "project": project,
                    "package": package,
                    // The unexpanded srcmd5 of the listed
                    // package: the revision build-display
                    // binds to, so workers never parse
                    // checkout internals for it.
                    "srcmd5": listing.srcmd5,
                    "files": files,
                }))
            }
            BrokerOp::GateStampIdentity { tree } => {
                // The typed capture, daemon-side: the worker
                // names only the tree it stamped, and every
                // coordinate resolves from the stamped scope —
                // the branch project/package on the OBS arms,
                // the fork on the Gitea arm. An unproven
                // identity is the capture document with its
                // reason, never a guessed identity; the
                // worker escalates on it like the leaf's
                // exit 3.
                let capture = match scope.arm {
                    BrokerArm::Factory | BrokerArm::SleObs => {
                        crate::gate_identity::capture_obs_stamp_identity(
                            branch,
                            &scope.branch_package,
                            tree,
                            &mut |expand| {
                                let read = if expand {
                                    client.list_files_expanded(branch, &scope.branch_package, None)
                                } else {
                                    client.list_files(branch, &scope.branch_package, None, false)
                                };
                                read.inspect_err(|e| {
                                    // Latch like every OBS
                                    // read; the capture
                                    // carries the error
                                    // itself as its reason.
                                    if matches!(
                                        e.kind(),
                                        geectl::error::ErrorKind::AuthFailed
                                            | geectl::error::ErrorKind::MissingCredentials
                                    ) {
                                        auth_failed.set(true);
                                    }
                                })
                            },
                        )
                    }
                    BrokerArm::LeapGitea => {
                        let fork = scope
                            .gitea_fork
                            .as_ref()
                            .ok_or_else(|| "this run has no Gitea fork stamped".to_string())?;
                        let url = execution
                            .config
                            .gitea_url
                            .clone()
                            .unwrap_or_else(|| geectl::config::DEFAULT_GITEA_URL.to_string());
                        match gitea_token(scope, execution.file_config, &url, gitea_failed) {
                            Ok(Some(token)) => {
                                match geectl::gitea::GiteaClient::with_base(
                                    execution.http,
                                    &url,
                                    token,
                                ) {
                                    Ok(gitea) => {
                                        crate::gate_identity::capture_gitea_stamp_identity(
                                            &fork.owner,
                                            &fork.repo,
                                            &fork.branch,
                                            &mut || {
                                                gitea
                                                    .branch_head(
                                                        &fork.owner,
                                                        &fork.repo,
                                                        &fork.branch,
                                                    )
                                                    .inspect_err(|e| {
                                                        // Latch like
                                                        // every Gitea
                                                        // presentation;
                                                        // the capture
                                                        // carries the
                                                        // error itself.
                                                        note_auth(gitea_failed, e);
                                                    })
                                            },
                                        )
                                    }
                                    Err(e) => {
                                        note_auth(gitea_failed, &e);
                                        crate::gate_identity::StampIdentityCapture::unproven(
                                            format!(
                                                "cannot build the Gitea client for the stamp identity read: {e}"
                                            ),
                                        )
                                    }
                                }
                            }
                            Ok(None) => {
                                crate::gate_identity::StampIdentityCapture::unproven(
                                    "no Gitea token resolves for this run's instance to read the fork head"
                                        .to_string(),
                                )
                            }
                            Err(e) => {
                                crate::gate_identity::StampIdentityCapture::unproven(format!(
                                    "cannot resolve the Gitea token for the stamp identity read: {e}"
                                ))
                            }
                        }
                    }
                };
                serde_json::to_value(&capture).map_err(|e| e.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests;
