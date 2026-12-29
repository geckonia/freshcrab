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
        if auth
            .latched
            .as_ref()
            .is_some_and(|latched| latched.as_deref().is_some_and(|bound| bound != generation))
        {
            auth.latched = None;
            auth.epoch += 1;
        }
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
        // An unknown-generation latch fails closed against
        // every generation until cleared: a bound rejection
        // never downgrades it to that generation, or a later
        // rotation would release a refusal that was never
        // proven to bind the rotated-away credential. A fresh
        // unknown rejection still bumps the epoch, so a probe
        // clear cannot erase it.
        if matches!(auth.latched, Some(None)) && generation.is_some() {
            // The bound rejection is fresh evidence beside
            // the unknown latch: bump the epoch so a clear
            // proved against a pre-rejection snapshot cannot
            // erase it, and the boundary sync re-arms.
            auth.epoch += 1;
            return auth.epoch;
        }
        // The standing latch binds unless it is proven stale
        // against the published generation; the incoming
        // rejection binds only when it is proven current (or
        // carries no generation and fails closed).
        let standing_binds = match &auth.latched {
            None => false,
            Some(None) => true,
            Some(Some(bound)) => auth
                .generation
                .as_deref()
                .is_none_or(|published| published == bound),
        };
        let incoming_binds = match generation {
            None => true,
            Some(bound) => auth.generation.as_deref() == Some(bound),
        };
        if standing_binds && !incoming_binds {
            return auth.epoch;
        }
        auth.latched = Some(generation.map(str::to_string));
        auth.epoch += 1;
        auth.epoch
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
        if auth.latched.is_some() {
            auth.latched = None;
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
        match &auth.latched {
            None => match mirror {
                Some(mirror) => {
                    auth.latched = Some(Some(mirror.to_string()));
                    auth.epoch += 1;
                    AuthLatchSync::MirroredRejected { epoch: auth.epoch }
                }
                None => AuthLatchSync::Unlatched { epoch: auth.epoch },
            },
            Some(None) => AuthLatchSync::CurrentRejected { epoch: auth.epoch },
            Some(Some(bound)) if bound == current => {
                AuthLatchSync::CurrentRejected { epoch: auth.epoch }
            }
            Some(Some(bound))
                if auth.generation.as_deref() == Some(bound.as_str())
                    && stamp < auth.generation_stamp =>
            {
                AuthLatchSync::CurrentRejected { epoch: auth.epoch }
            }
            Some(Some(_)) => {
                auth.latched = mirror.map(|mirror| Some(mirror.to_string()));
                auth.epoch += 1;
                if mirror.is_some() {
                    AuthLatchSync::MirroredRejected { epoch: auth.epoch }
                } else {
                    AuthLatchSync::StaleReleased { epoch: auth.epoch }
                }
            }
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
    /// their md5s.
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
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot set the worker OBS broker socket nonblocking: {e}"))?;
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
        .map_err(|e| format!("cannot spawn the worker OBS broker thread: {e}"))?;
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
            .set_read_timeout(Some(Duration::from_secs(30)))
            .is_err()
        || stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .is_err()
    {
        return;
    }
    let response = match read_request(&stream) {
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

fn read_request(stream: &UnixStream) -> Result<BrokerRequest, String> {
    let mut reader = BufReader::new(stream.take(MAX_REQUEST_BYTES + 1));
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the broker request: {e}"))?;
    if read == 0 {
        return Err("empty broker request".to_string());
    }
    if line.len() as u64 > MAX_REQUEST_BYTES {
        return Err("broker request exceeds the size bound".to_string());
    }
    serde_json::from_str(&line).map_err(|e| format!("broker request does not parse: {e}"))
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
    /// Latched on the first authentication failure: a broken
    /// daemon credential must not turn a looping worker into
    /// repeated authenticated requests against OBS. Later
    /// operations refuse locally, without touching the network.
    auth_failed: bool,
    /// The daemon-wide gate/auth state: the auth latch here
    /// is daemon-shared, so one broker's rejection (or the
    /// daemon breaker's trip) stops every running broker
    /// presenting the credential, not only this run's.
    state: Arc<BrokerState>,
}

impl GeectlBrokerOps {
    pub fn new(workdir_host: PathBuf) -> Self {
        Self::with_state(workdir_host, Arc::new(BrokerState::default()))
    }

    pub fn with_state(workdir_host: PathBuf, state: Arc<BrokerState>) -> Self {
        Self {
            workdir_host,
            auth_failed: false,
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
/// latches: a Gitea transport credential problem must not
/// refuse later pure OBS operations whose credential is fine,
/// so git-transport errors never pass through here.
fn note_obs_auth(auth_failed: &std::cell::Cell<bool>, error: geectl::error::GeectlError) -> String {
    if matches!(
        error.kind(),
        geectl::error::ErrorKind::AuthFailed | geectl::error::ErrorKind::MissingCredentials
    ) {
        auth_failed.set(true);
    }
    error.to_string()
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
) -> Result<Option<geectl::auth::Credentials>, String> {
    let plain_token = |url: &str| {
        geectl::auth::EnvGiteaAuth::credentials_for_url_optional(url, url, &file_config.instances)
            .map_err(|e| e.to_string())
    };
    if scope.instance_alias_configured {
        match geectl::auth::EnvGiteaAuth::credentials_for_instance_optional(
            &scope.instance_alias,
            &file_config.instances,
        )
        .map_err(|e| e.to_string())?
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
/// scope. Failures here are git-transport failures: they
/// never latch the broker (see `note_obs_auth`).
fn gitea_transport(
    scope: &BrokerScope,
    scmsync: Option<&str>,
    file_config: &geectl::config::Config,
    gitea_url: Option<&str>,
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
    let token = gitea_token(scope, file_config, &url)?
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
        .map_err(|e| e.to_string())?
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
            .map_err(|e| e.to_string())?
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
/// bounded; a package checkout's `.git` is small.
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
        if self.auth_failed || self.state.auth_latched() {
            return Err(
                "broker authentication failed earlier; refusing further OBS operations without presenting the credential again"
                    .to_string(),
            );
        }
        let auth_failed = std::cell::Cell::new(false);
        self.execute_inner(scope, op, &auth_failed)
    }
}

impl GeectlBrokerOps {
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
        let result = self.execute_with_client(scope, op, execution, &auth_failed);
        if auth_failed.get() {
            self.auth_failed = true;
            // Daemon-shared: every other running broker
            // refuses locally from here, and the daemon
            // breaker reads the same latch.
            self.state.trip_auth_latch_for_resolved(&resolved);
        }
        result
    }

    /// Latch a credential resolution or policy refusal bound
    /// to the generation recomputed after the attempt.
    fn latch_resolved_auth_failure(&mut self) {
        let resolved = self.state.resolve_credential_generation();
        self.auth_failed = true;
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
                // authentication failure latches here, while the
                // checkout's own git-transport failures do not.
                let expected_scmsync = server_scmsync(client, scope, auth_failed)?;
                let transport = gitea_transport(
                    scope,
                    expected_scmsync.as_deref(),
                    execution.file_config,
                    execution.config.gitea_url.as_deref(),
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
                .map_err(|e| e.to_string())?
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
                let mut wc = geectl::working_copy::open_for(client.as_obs(), &path)
                    .map_err(|e| e.to_string())?;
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
                // latch gate; the commit's own git-transport
                // failures do not latch the broker.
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
                let entries = git_config_entries(&path)?;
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
                )?;
                let auth = transport.as_ref().map(|t| geectl::working_copy::GiteaAuth {
                    token: t.token.as_ref(),
                    url: t.url.as_str(),
                    ssh_key: t.ssh_key.as_deref(),
                });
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
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "commit returned no report in live mode".to_string())?;
                Ok(serde_json::json!({
                    "files": report.files,
                    "unstaged": report.unstaged,
                    "open_requests": report.open_requests,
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
                        match gitea_token(scope, execution.file_config, &url) {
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
                                                gitea.branch_head(
                                                    &fork.owner,
                                                    &fork.repo,
                                                    &fork.branch,
                                                )
                                            },
                                        )
                                    }
                                    Err(e) => {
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
mod tests {
    use super::*;

    fn scope() -> BrokerScope {
        BrokerScope {
            run_id: "opencode-1".to_string(),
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
        }
    }

    #[test]
    fn project_name_rejects_empty_colon_segments() {
        assert!(plain_project_name("devel:languages:python"));
        assert!(!plain_project_name("devel::python"));
        assert!(!plain_project_name(":devel"));
        assert!(!plain_project_name("devel:"));
        assert!(!plain_project_name("devel:.."));
        assert!(plain_package_name("foo"));
    }

    fn leap_scope(arm: BrokerArm) -> BrokerScope {
        BrokerScope {
            arm,
            devel_project: None,
            devel_package: None,
            gitea_fork: (arm == BrokerArm::LeapGitea).then(|| GiteaForkScope {
                owner: "scarabeus_iv".to_string(),
                repo: "foo".to_string(),
                branch: "foo-leap-16.0".to_string(),
            }),
            release_project: Some("openSUSE:Leap:16.0".to_string()),
            ..scope()
        }
    }

    fn sle_scope() -> BrokerScope {
        BrokerScope {
            arm: BrokerArm::SleObs,
            devel_project: None,
            devel_package: None,
            gitea_fork: None,
            release_project: Some("SUSE:SLE-15-SP6:Update".to_string()),
            ..scope()
        }
    }

    struct FakeOps {
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl BrokerOps for FakeOps {
        fn execute(
            &mut self,
            _scope: &BrokerScope,
            op: &BrokerOp,
        ) -> Result<serde_json::Value, String> {
            self.seen.lock().unwrap().push(op.name().to_string());
            Ok(serde_json::json!({"op": op.name()}))
        }
    }

    #[test]
    fn scope_obs_url_requires_https_except_loopback() {
        let mut s = scope();
        s.obs_url = "http://api.opensuse.org".to_string();
        assert!(s.validate().is_err(), "plain http refused");
        s.obs_url = "http://127.0.0.1:8080".to_string();
        assert!(s.validate().is_ok(), "loopback http allowed");
        s.obs_url = "http://localhost:8080".to_string();
        assert!(s.validate().is_ok());
        s.obs_url = "https://user:secret@api.opensuse.org".to_string();
        assert!(s.validate().is_err(), "userinfo refused");
        s.obs_url = "ftp://api.opensuse.org".to_string();
        assert!(s.validate().is_err());
        s.obs_url = String::new();
        assert!(s.validate().is_ok(), "empty means the default instance");
        // Empty userinfo is still userinfo: the raw authority
        // carries the `@` the parsed username hides.
        s.obs_url = "https://@api.opensuse.org".to_string();
        assert!(s.validate().is_err(), "empty userinfo refused");
        // Hostless and unspecified hosts name no instance.
        for url in [
            "https:///path",
            "https://./",
            "https://0.0.0.0",
            "http://0.0.0.0:8080",
            "https://[::]",
            "http://[::]:8080",
        ] {
            s.obs_url = url.to_string();
            assert!(s.validate().is_err(), "{url} refused");
        }
        // Loopback spellings: bare localhost and literal
        // loopback addresses only. A localhost subdomain is
        // not proof of loopback on every resolver, so it
        // requires https like any other name.
        for url in [
            "http://localhost.:8080",
            "http://127.1:8080",
            "http://[::1]:8080",
            "https://foo.localhost:8080",
        ] {
            s.obs_url = url.to_string();
            assert!(s.validate().is_ok(), "{url} allowed");
        }
        s.obs_url = "http://foo.localhost:8080".to_string();
        assert!(s.validate().is_err(), "subdomain http refused");
        // Malformed authority separators: WHATWG accepts
        // special-scheme URLs without a literal `://`, so the
        // raw-authority userinfo check would read the wrong
        // segment. The explicit delimiter is required.
        for url in [
            "https:/@api.opensuse.org",
            "https:api.opensuse.org",
            "https:/api.opensuse.org",
            "http:/@localhost:8080",
            "https:\\/\\/@api.opensuse.org",
        ] {
            s.obs_url = url.to_string();
            assert!(s.validate().is_err(), "{url} refused");
        }
        // Whitespace/backslash spellings the URL parser would
        // silently normalize away.
        for url in [
            "https://api.opensuse.org\\@evil.example",
            "https://api .opensuse.org",
        ] {
            s.obs_url = url.to_string();
            assert!(s.validate().is_err(), "{url:?} refused");
        }
    }

    #[test]
    fn broker_request_debug_redacts_the_token() {
        let request = BrokerRequest {
            token: "SECRET-TOKEN".to_string(),
            op: BrokerOp::Branch,
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("SECRET-TOKEN"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn authorize_refuses_out_of_scope_operations() {
        let scope = scope();
        assert!(authorize(&scope, &BrokerOp::Branch).is_ok());
        assert!(authorize(&scope, &BrokerOp::MaintenanceBranch).is_err());
        assert!(authorize(&scope, &BrokerOp::EnsureSpecifiedRepository).is_err());
        assert!(
            authorize(
                &scope,
                &BrokerOp::SourceFiles {
                    project: ScopeProject::Release
                }
            )
            .is_err()
        );
        assert!(
            authorize(
                &scope,
                &BrokerOp::BuildLog {
                    repository: "..".to_string(),
                    arch: "x86_64".to_string(),
                    flavor: None,
                }
            )
            .is_err()
        );
        assert!(
            authorize(
                &scope,
                &BrokerOp::Commit {
                    message: "  ".to_string()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn auth_failure_latches_the_broker() {
        let cell = std::cell::Cell::new(false);
        let _ = note_obs_auth(
            &cell,
            geectl::error::GeectlError::new(
                geectl::error::ErrorKind::AuthFailed,
                "401".to_string(),
            ),
        );
        assert!(cell.get());
        let cell = std::cell::Cell::new(false);
        let _ = note_obs_auth(
            &cell,
            geectl::error::GeectlError::new(
                geectl::error::ErrorKind::NotFound,
                "missing".to_string(),
            ),
        );
        assert!(!cell.get());

        let mut ops = GeectlBrokerOps::new(PathBuf::from("/nonexistent"));
        ops.auth_failed = true;
        let err = ops
            .execute(&scope(), &BrokerOp::Branch)
            .expect_err("latched broker refuses locally");
        assert!(err.contains("refusing further OBS operations"), "{err}");
        // The daemon-shared latch refuses a fresh broker
        // sharing the state, without presenting anything.
        let state = Arc::new(BrokerState::default());
        state.trip_auth_latch();
        let mut other = GeectlBrokerOps::with_state(PathBuf::from("/nonexistent"), state.clone());
        let err = other
            .execute(&scope(), &BrokerOp::PrjconfShow)
            .expect_err("global latch refuses every broker");
        assert!(err.contains("without presenting"), "{err}");
        let snapshot = state.auth_latch_snapshot();
        assert!(state.clear_auth_latch_if_unchanged(snapshot).is_some());
        assert!(!state.auth_latched());
    }

    #[test]
    fn auth_latch_sync_preserves_a_current_rejection() {
        // The sync compare-and-clears a stale latch under
        // one guard: a current-generation rejection that
        // lands after the stale one is reported and stands,
        // never erased by the stale release.
        let state = BrokerState::default();
        assert!(matches!(
            state.sync_auth_latch("gen-b", GenerationStamp::UNPUBLISHED),
            AuthLatchSync::Unlatched { .. }
        ));
        let stamp = state.set_credential_generation("gen-b", None);
        state.trip_auth_latch_for(Some("gen-a"));
        assert!(matches!(
            state.sync_auth_latch("gen-b", stamp),
            AuthLatchSync::StaleReleased { .. }
        ));
        assert!(!state.auth_latched());
        // Stale first, then the current rejection arrives
        // before the sync: the sync sees the current one.
        state.trip_auth_latch_for(Some("gen-a"));
        state.trip_auth_latch_for(Some("gen-b"));
        assert!(matches!(
            state.sync_auth_latch("gen-b", stamp),
            AuthLatchSync::CurrentRejected { .. }
        ));
        assert!(state.auth_latched(), "current rejection erased by sync");
        // A late stale rejection does not overwrite it.
        state.trip_auth_latch_for(Some("gen-a"));
        assert!(matches!(
            state.sync_auth_latch("gen-b", stamp),
            AuthLatchSync::CurrentRejected { .. }
        ));
        assert!(state.auth_latched());
        // An unrecorded generation fails closed.
        let snapshot = state.auth_latch_snapshot();
        assert!(state.clear_auth_latch_if_unchanged(snapshot).is_some());
        state.trip_auth_latch_for(None);
        assert!(matches!(
            state.sync_auth_latch("gen-b", stamp),
            AuthLatchSync::CurrentRejected { .. }
        ));
        assert!(state.auth_latched());
        // A bound rejection beside the unknown latch is
        // fresh evidence: it bumps the epoch, so a clear
        // proved against the pre-rejection snapshot cannot
        // erase the latch, and the latch stays unknown.
        let snapshot = state.auth_latch_snapshot();
        state.trip_auth_latch_for(Some("gen-b"));
        assert!(
            state.clear_auth_latch_if_unchanged(snapshot).is_none(),
            "pre-rejection snapshot cleared fresh bound evidence"
        );
        assert!(matches!(
            state.sync_auth_latch("gen-c", stamp),
            AuthLatchSync::CurrentRejected { .. }
        ));
        assert!(state.auth_latched(), "unknown latch downgraded or cleared");
    }

    #[test]
    fn auth_latch_sync_mirror_reports_the_mirrored_rejection() {
        // The mirror installs a current rejection: over an
        // empty latch and over a stale latch alike, the sync
        // result must describe the final latched state, never
        // an unlatched or released one. A mirror the
        // credential rotated away from installs nothing and
        // the stale release stands.
        let state = BrokerState::default();
        let stamp = state.set_credential_generation("gen-b", None);
        let sync = state.sync_auth_latch_mirroring("gen-b", stamp, Some("gen-b"));
        assert!(
            matches!(sync, AuthLatchSync::MirroredRejected { .. }),
            "mirror over an empty latch not reported mirrored: {sync:?}"
        );
        assert!(state.auth_latched(), "mirrored rejection not latched");

        let state = BrokerState::default();
        let stamp = state.set_credential_generation("gen-b", None);
        state.trip_auth_latch_for(Some("gen-a"));
        let sync = state.sync_auth_latch_mirroring("gen-b", stamp, Some("gen-b"));
        assert!(
            matches!(sync, AuthLatchSync::MirroredRejected { .. }),
            "mirror over a stale latch not reported mirrored: {sync:?}"
        );
        assert!(state.auth_latched(), "mirrored rejection not latched");

        let state = BrokerState::default();
        let stamp = state.set_credential_generation("gen-b", None);
        state.trip_auth_latch_for(Some("gen-a"));
        let sync = state.sync_auth_latch_mirroring("gen-b", stamp, Some("gen-a"));
        assert!(
            matches!(sync, AuthLatchSync::StaleReleased { .. }),
            "rotated-away mirror installed a rejection: {sync:?}"
        );
        assert!(!state.auth_latched());
    }

    #[test]
    fn broker_rejection_binds_the_resolved_credential_generation() {
        // The daemon published gen-a at cycle start; the
        // credential rotated mid-cycle and the broker resolved
        // and presented gen-b. The rejection binds gen-b, the
        // generation actually presented: the boundary sync on
        // the stale cycle fingerprint does not release it as
        // stale, and the next cycle publishing gen-b keeps it
        // latched instead of presenting gen-b again.
        let state = Arc::new(BrokerState::default());
        let stamp_a =
            state.set_credential_generation("gen-a", Some(Arc::new(|| "gen-b".to_string())));
        let mut ops = GeectlBrokerOps::with_state(PathBuf::from("/nonexistent"), state.clone());
        let http = crate::http::FakeHttpClient::new().with_status(
            "https://api.opensuse.org/source/home:me:branches:foo-2.0/_config",
            401,
            "unauthorized",
        );
        let client = crate::test_support::test_obs_client(&http);
        let config = geectl::config::Config::default();
        let err = ops
            .execute_resolved(
                &scope(),
                &BrokerOp::PrjconfShow,
                &ScopedExecution {
                    http: &http,
                    client: &client,
                    instance_url: "https://api.opensuse.org",
                    file_config: &config,
                    config: &config,
                },
            )
            .expect_err("401 refuses");
        assert!(err.contains("401"), "{err}");
        assert!(ops.auth_failed);
        assert!(
            state.auth_latched(),
            "resolved gen-b rejection does not refuse later presentations"
        );
        assert!(
            matches!(
                state.sync_auth_latch("gen-a", stamp_a),
                AuthLatchSync::CurrentRejected { .. }
            ),
            "stale cycle fingerprint released the resolved rejection"
        );
        let stamp_b =
            state.set_credential_generation("gen-b", Some(Arc::new(|| "gen-b".to_string())));
        assert!(
            matches!(
                state.sync_auth_latch("gen-b", stamp_b),
                AuthLatchSync::CurrentRejected { .. }
            ),
            "next cycle released the gen-b latch and re-presents gen-b"
        );
        assert!(state.auth_latched());
    }

    #[test]
    fn broker_refuses_non_ssh_credentials_and_latches() {
        // The broker re-resolves the daemon credential per
        // operation: a password pair, an API key, a bare key,
        // a blank-username Signature, or no credential refuses
        // before presentation and latches, exactly like an OBS
        // authentication failure. Only a Signature credential
        // with a username passes, unlatching nothing.
        for credentials in [
            geectl::auth::Credentials::Basic {
                username: "alice".to_string(),
                password: "secret".into(),
            },
            geectl::auth::Credentials::Bearer {
                token: "token".into(),
            },
            geectl::auth::Credentials::SshKey {
                path: "id_ed25519".into(),
            },
            geectl::auth::Credentials::Signature {
                username: "  ".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
            geectl::auth::Credentials::None,
        ] {
            let cell = std::cell::Cell::new(false);
            let err = policy_checked_obs_credentials(credentials, &cell)
                .expect_err("non-SSH credential must refuse at the broker");
            assert!(cell.get(), "refusal latches: {err}");
            assert!(!err.contains("secret"), "{err}");
            assert!(!err.contains("token"), "{err}");
        }
        let cell = std::cell::Cell::new(false);
        let passed = policy_checked_obs_credentials(
            geectl::auth::Credentials::Signature {
                username: "alice".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
            &cell,
        )
        .expect("Signature credential passes");
        assert!(matches!(
            passed,
            geectl::auth::Credentials::Signature { .. }
        ));
        assert!(!cell.get());
    }

    #[test]
    fn broker_serves_only_the_stamped_token() {
        // ShortWorkdir: the broker socket address must fit
        // sockaddr_un however long the checkout path is.
        let dir = crate::test_support::ShortWorkdir::new("broker");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handle = serve(
            dir.path(),
            scope(),
            "token-1".to_string(),
            Duration::from_secs(30),
            Box::new(FakeOps {
                seen: Arc::clone(&seen),
            }),
        )
        .unwrap();
        let socket = dir.path().join(BROKER_SOCKET_FILE);
        let result = call_at(&socket, "token-1", &BrokerOp::Branch).unwrap();
        assert_eq!(result["op"], "branch");
        assert!(call_at(&socket, "token-2", &BrokerOp::Branch).is_err());
        assert!(
            call_at(&socket, "token-1", &BrokerOp::MaintenanceBranch).is_err(),
            "an out-of-scope operation refuses before the executor"
        );
        assert_eq!(seen.lock().unwrap().as_slice(), ["branch"]);
        // The socket is owner-only, not the umask mode.
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        handle.stop();
    }

    #[test]
    fn broker_waits_for_a_request_on_a_nonblocking_accepted_socket() {
        // The listener is nonblocking so the serve loop can poll
        // the stop flag and the deadline. On macOS an accepted
        // socket inherits that mode, so a request read issued
        // before the client's first bytes arrive fails with
        // WouldBlock (EAGAIN) instead of waiting out the read
        // timeout. Simulate the inherited mode directly: a
        // nonblocking server end whose peer writes only after a
        // delay. The broker must wait for the request, execute
        // it, and answer -- never refuse it as unreadable.
        let (server, client) = UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut writer = client.try_clone().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut ops = FakeOps {
            seen: Arc::clone(&seen),
        };
        let serving = BrokerServing::default();
        let state = BrokerState::default();
        let scope = scope();
        std::thread::scope(|threads| {
            threads.spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                let request = BrokerRequest {
                    token: "token-1".to_string(),
                    op: BrokerOp::Branch,
                };
                let _ = writeln!(writer, "{}", serde_json::to_string(&request).unwrap());
            });
            handle_connection(
                server,
                &scope,
                "token-1",
                &mut ops,
                &serving,
                &state,
                Instant::now(),
                Duration::from_secs(30),
            );
        });
        let mut line = String::new();
        BufReader::new(&client).read_line(&mut line).unwrap();
        let response: BrokerResponse = serde_json::from_str(&line).unwrap();
        assert!(response.ok, "broker refused a delayed request: {line}");
        assert_eq!(seen.lock().unwrap().as_slice(), ["branch"]);
    }

    #[test]
    fn safe_gate_refuses_mutating_ops_and_keeps_reads() {
        use crate::live_gate::LiveGate;
        let scope = scope();
        for gate in [LiveGate::KillSwitch, LiveGate::DryRun, LiveGate::ReportOnly] {
            assert!(
                authorize_at(&scope, &BrokerOp::Branch, gate).is_err(),
                "{gate:?}"
            );
            assert!(
                authorize_at(
                    &scope,
                    &BrokerOp::Commit {
                        message: "x".to_string()
                    },
                    gate
                )
                .is_err(),
                "{gate:?}"
            );
            assert!(
                authorize_at(&scope, &BrokerOp::PrjconfShow, gate).is_ok(),
                "{gate:?}"
            );
        }
        assert!(authorize_at(&scope, &BrokerOp::Branch, LiveGate::Testing).is_ok());
        assert!(authorize_at(&scope, &BrokerOp::Branch, LiveGate::Live).is_ok());
        // A testing stamp never upgrades under a live gate for
        // filing, but its mutating work stands; a dry stamp
        // refuses mutation even when the current gate is live.
        let mut dry = scope.clone();
        dry.mode = Some(LiveGate::DryRun);
        // The refusal names the effective gate, not the
        // daemon: a dry-run stamp on a live daemon refuses
        // because the effective gate is dry-run.
        let err = authorize_at(&dry, &BrokerOp::Branch, LiveGate::Live)
            .expect_err("dry stamp refuses mutation under a live gate");
        assert!(
            err.contains("effective gate is dry-run"),
            "refusal does not name the effective gate: {err}"
        );
        assert!(
            !err.contains("daemon is in"),
            "refusal charges the daemon with the stamp's gate: {err}"
        );
        let err = authorize_at(&scope, &BrokerOp::Branch, LiveGate::DryRun)
            .expect_err("live stamp refuses mutation under a dry gate");
        assert!(
            err.contains("effective gate is dry-run"),
            "refusal does not name the effective gate: {err}"
        );
    }

    #[test]
    fn gate_flip_binds_a_running_broker() {
        use crate::live_gate::LiveGate;
        let dir = crate::test_support::ShortWorkdir::new("broker");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new(BrokerState::new(LiveGate::Live));
        let handle = serve_with_state(
            dir.path(),
            scope(),
            "token-1".to_string(),
            Duration::from_secs(30),
            Box::new(FakeOps {
                seen: Arc::clone(&seen),
            }),
            Arc::clone(&state),
        )
        .unwrap();
        let socket = dir.path().join(BROKER_SOCKET_FILE);
        assert!(call_at(&socket, "token-1", &BrokerOp::Branch).is_ok());
        state.set_gate(LiveGate::KillSwitch);
        assert!(call_at(&socket, "token-1", &BrokerOp::Branch).is_err());
        assert!(call_at(&socket, "token-1", &BrokerOp::PrjconfShow).is_ok());
        assert_eq!(seen.lock().unwrap().as_slice(), ["branch", "prjconf-show"]);
        handle.stop();
    }

    #[test]
    fn cycle_reset_never_loosens_a_published_restriction() {
        // The cycle gate and the published restriction are
        // separate: resetting the cycle toward live releases
        // a cycle-forced kill switch, but a restriction an
        // API reload published stands until restart.
        use crate::live_gate::LiveGate;
        let state = BrokerState::new(LiveGate::Live);
        state.tighten_gate(LiveGate::DryRun);
        assert_eq!(state.gate(), LiveGate::DryRun);
        state.set_gate(LiveGate::Live);
        assert_eq!(state.gate(), LiveGate::DryRun);
        state.set_gate(LiveGate::KillSwitch);
        assert_eq!(state.gate(), LiveGate::KillSwitch);
        state.set_gate(LiveGate::Live);
        assert_eq!(state.gate(), LiveGate::DryRun);
    }

    #[test]
    fn abandon_waits_for_an_in_flight_operation() {
        struct SlowOps {
            started: Arc<Mutex<bool>>,
        }
        impl BrokerOps for SlowOps {
            fn execute(
                &mut self,
                _scope: &BrokerScope,
                _op: &BrokerOp,
            ) -> Result<serde_json::Value, String> {
                *self.started.lock().unwrap() = true;
                std::thread::sleep(Duration::from_millis(400));
                Ok(serde_json::json!({"op": "branch"}))
            }
        }
        let dir = crate::test_support::ShortWorkdir::new("broker");
        let started = Arc::new(Mutex::new(false));
        let handle = serve(
            dir.path(),
            scope(),
            "token-1".to_string(),
            Duration::from_secs(30),
            Box::new(SlowOps {
                started: Arc::clone(&started),
            }),
        )
        .unwrap();
        register("opencode-quiesce-1", &handle);
        let socket = dir.path().join(BROKER_SOCKET_FILE);
        let caller = std::thread::spawn(move || call_at(&socket, "token-1", &BrokerOp::Branch));
        while !*started.lock().unwrap() {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(in_flight("opencode-quiesce-1"));
        // A short bound reports unconfirmed while the mutation
        // still executes; the full abandon quiesces.
        assert!(!abandon_with_timeout(
            "opencode-quiesce-1",
            Duration::from_millis(50)
        ));
        assert!(
            in_flight("opencode-quiesce-1"),
            "unconfirmed abandon keeps the entry"
        );
        assert!(
            abandon("opencode-quiesce-1"),
            "retry quiesces the same operation"
        );
        assert!(caller.join().unwrap().is_ok());
        assert!(!in_flight("opencode-quiesce-1"));
    }

    #[test]
    fn begin_counts_first_bails_after_stop_and_guard_releases_on_panic() {
        // Increment first, recheck after: an operation that
        // began before the stop is counted until its guard
        // drops (abandon quiesces on it), one beginning after
        // the stop/generation bump bails uncounted, and a
        // panic through the guard never leaks the count.
        let serving = BrokerServing::default();
        let generation = serving.generation.load(Ordering::SeqCst);
        let guard = serving
            .begin(generation, Instant::now(), Duration::from_secs(30))
            .expect("begins before the stop");
        assert_eq!(serving.in_flight.load(Ordering::SeqCst), 1);
        assert!(!serving.quiesce(Duration::from_millis(20)));
        serving.request_stop();
        assert!(
            serving
                .begin(generation, Instant::now(), Duration::from_secs(30))
                .is_none(),
            "begin after the abandon bump must bail"
        );
        assert_eq!(
            serving.in_flight.load(Ordering::SeqCst),
            1,
            "the bailed begin uncounts itself"
        );
        drop(guard);
        assert!(serving.quiesce(Duration::from_millis(20)));
        let serving = BrokerServing::default();
        let generation = serving.generation.load(Ordering::SeqCst);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = serving
                .begin(generation, Instant::now(), Duration::from_secs(30))
                .expect("begins");
            panic!("executor died");
        }));
        assert!(panicked.is_err());
        assert_eq!(serving.in_flight.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn mint_token_is_64_hex_chars_and_unique() {
        let a = mint_token().unwrap();
        let b = mint_token().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn authorize_decides_branch_operations_from_the_arm() {
        // The Gitea arm carries a release project as its
        // specified-repository baseline and gains no OBS
        // maintenance branch from that presence.
        let gitea = leap_scope(BrokerArm::LeapGitea);
        assert!(authorize(&gitea, &BrokerOp::MaintenanceBranch).is_err());
        assert!(authorize(&gitea, &BrokerOp::Branch).is_err());
        assert!(authorize(&gitea, &BrokerOp::EnsureSpecifiedRepository).is_ok());
        assert!(
            authorize(
                &gitea,
                &BrokerOp::ListRepositories {
                    project: ScopeProject::Release
                }
            )
            .is_ok()
        );
        assert!(
            authorize(
                &gitea,
                &BrokerOp::SourceFiles {
                    project: ScopeProject::Devel
                }
            )
            .is_err()
        );
        let obs = sle_scope();
        assert!(authorize(&obs, &BrokerOp::MaintenanceBranch).is_ok());
        assert!(authorize(&obs, &BrokerOp::Branch).is_err());
        // A scope whose fields disagree with its arm never
        // validates, so both branch operations can never be
        // authorized together.
        let mut both = scope();
        both.release_project = Some("SUSE:SLE-15-SP6:Update".to_string());
        assert!(both.validate().is_err());
        assert!(authorize(&both, &BrokerOp::Branch).is_err());
        let mut leap_with_devel = leap_scope(BrokerArm::LeapGitea);
        leap_with_devel.devel_project = Some("devel:languages:python".to_string());
        assert!(leap_with_devel.validate().is_err());
    }

    #[test]
    fn gate_stamp_identity_authorizes_only_a_tree_key_and_a_stamped_fork() {
        // The worker names only the tree: a malformed tree
        // refuses before any read, on every arm. The fork is
        // scope state, stamped exactly on the Gitea arm: a
        // Gitea scope without one, and an OBS scope carrying
        // one, never validate.
        let tree = "a".repeat(64);
        for scope in [scope(), sle_scope(), leap_scope(BrokerArm::LeapGitea)] {
            assert!(authorize(&scope, &BrokerOp::GateStampIdentity { tree: tree.clone() }).is_ok());
            assert!(
                authorize(
                    &scope,
                    &BrokerOp::GateStampIdentity {
                        tree: "not-a-tree".to_string()
                    }
                )
                .is_err()
            );
            // The gate key is lowercase hex: an uppercase tree
            // is not a tree key collect would accept.
            assert!(
                authorize(
                    &scope,
                    &BrokerOp::GateStampIdentity {
                        tree: "A".repeat(64)
                    }
                )
                .is_err()
            );
        }
        let mut no_fork = leap_scope(BrokerArm::LeapGitea);
        no_fork.gitea_fork = None;
        assert!(no_fork.validate().is_err());
        let mut obs_fork = scope();
        obs_fork.gitea_fork = Some(GiteaForkScope {
            owner: "scarabeus_iv".to_string(),
            repo: "foo".to_string(),
            branch: "foo-leap-16.0".to_string(),
        });
        assert!(obs_fork.validate().is_err());
        let mut no_branch_package = scope();
        no_branch_package.branch_package = "a/b".to_string();
        assert!(no_branch_package.validate().is_err());
    }

    #[test]
    fn executor_gate_stamp_identity_captures_the_stamped_branch() {
        // The OBS capture reads the stamped branch
        // project/package bracketed daemon-side and returns
        // the leaf's document: the expanded srcmd5 keyed by
        // the branch package, no reason. A tree OBS does not
        // hold returns the unproven document, never an
        // identity.
        let dir = crate::test_support::test_tempdir().unwrap();
        let srcmd5 = "a".repeat(32);
        let spec_md5 = "f".repeat(32);
        let body = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{srcmd5}\"><entry name=\"foo.spec\" md5=\"{spec_md5}\" size=\"100\" mtime=\"1700000000\"/></directory>"
        );
        let base = "https://api.opensuse.org/source/home:me:branches:foo-2.0/foo";
        let http = crate::http::FakeHttpClient::new()
            .with(base, &body)
            .with(&format!("{base}?expand=1"), &body);
        let tree = crate::queue::QueueEntry::gate_tree_key(
            &[(("foo.spec".to_string()), spec_md5.clone())]
                .into_iter()
                .collect(),
        );
        let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
        let result = execute_broker(
            &mut ops,
            &scope(),
            &http,
            &BrokerOp::GateStampIdentity { tree },
        )
        .unwrap();
        assert_eq!(result["source_revs"]["foo"], srcmd5);
        assert!(result["gitea_head_sha"].is_null());
        assert!(result["reason"].is_null(), "{result}");
        let result = execute_broker(
            &mut ops,
            &scope(),
            &http,
            &BrokerOp::GateStampIdentity {
                tree: "b".repeat(64),
            },
        )
        .unwrap();
        assert!(result["source_revs"].as_object().unwrap().is_empty());
        assert!(
            result["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("does not hold this tree")),
            "{result}"
        );
    }

    #[test]
    fn executor_gate_stamp_identity_gitea_unproven_without_a_token() {
        // The Gitea capture resolves the fork from the scope
        // and the token daemon-side; with no token resolving
        // for the stamped instance it returns the unproven
        // document instead of guessing a head.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = crate::http::FakeHttpClient::new();
        let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
        let result = execute_broker(
            &mut ops,
            &leap_scope(BrokerArm::LeapGitea),
            &http,
            &BrokerOp::GateStampIdentity {
                tree: "a".repeat(64),
            },
        )
        .unwrap();
        assert!(result["source_revs"].as_object().unwrap().is_empty());
        assert!(result["gitea_head_sha"].is_null());
        assert!(result["reason"].is_string(), "{result}");
    }

    #[test]
    fn checkout_path_is_the_encoded_geectl_target() {
        // A colon branch project lands under the percent-encoded
        // segment geectl creates, and commit derives the same
        // path from the same helper.
        let ops = GeectlBrokerOps::new(PathBuf::from("/work-host"));
        let path = ops.checkout_path(&scope()).unwrap();
        assert_eq!(
            path,
            PathBuf::from("/work-host/checkout/home%3Ame%3Abranches%3Afoo-2.0/foo")
        );
    }

    #[test]
    fn broker_dirs_refuse_preplanted_symlinks() {
        let dir = crate::test_support::ShortWorkdir::new("broker");
        let outside = crate::test_support::test_tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join(CHECKOUT_DIR)).unwrap();
        assert!(ensure_broker_dir(dir.path(), Path::new(CHECKOUT_DIR)).is_err());
        // Serving refuses the spawn over the planted symlink
        // instead of writing through it.
        let served = serve(
            dir.path(),
            scope(),
            "token-1".to_string(),
            Duration::from_secs(30),
            Box::new(FakeOps {
                seen: Arc::new(Mutex::new(Vec::new())),
            }),
        );
        assert!(served.is_err());
        // A daemon-created directory verifies, and a later
        // symlink swap at a nested component refuses.
        std::fs::remove_file(dir.path().join(CHECKOUT_DIR)).unwrap();
        let checkout = ensure_broker_dir(dir.path(), Path::new(CHECKOUT_DIR)).unwrap();
        std::os::unix::fs::symlink(outside.path(), checkout.join("home%3Ame")).unwrap();
        assert!(verify_contained_dir(dir.path(), &checkout.join("home%3Ame")).is_err());
        let rpms = ensure_broker_dir(dir.path(), Path::new(RPMS_DIR)).unwrap();
        assert!(verify_contained_dir(dir.path(), &rpms).is_ok());
        // A pre-planted symlink at the intermediate encoded
        // project segment refuses the spawn: the daemon
        // creates and verifies that directory too, so a
        // checkout can never write through it outside the
        // workdir.
        let dir = crate::test_support::ShortWorkdir::new("broker");
        let checkout = ensure_broker_dir(dir.path(), Path::new(CHECKOUT_DIR)).unwrap();
        std::os::unix::fs::symlink(
            outside.path(),
            checkout.join("home%3Ame%3Abranches%3Afoo-2.0"),
        )
        .unwrap();
        let served = serve(
            dir.path(),
            scope(),
            "token-1".to_string(),
            Duration::from_secs(30),
            Box::new(FakeOps {
                seen: Arc::new(Mutex::new(Vec::new())),
            }),
        );
        assert!(served.is_err());
        assert!(
            !outside.path().join("foo").exists(),
            "nothing written outside"
        );
    }

    #[test]
    fn git_destination_binding_refuses_repointed_origin_and_executable_config() {
        let scmsync = "https://src.opensuse.org/pool/foo.git#factory";
        let good: Vec<(String, String)> = [
            ("core.repositoryformatversion", "0"),
            ("core.bare", "false"),
            ("remote.origin.url", "https://src.opensuse.org/pool/foo.git"),
            ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
            ("branch.factory.remote", "origin"),
            ("branch.factory.merge", "refs/heads/factory"),
            ("geectl.project", "home:me:branches:foo-2.0"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert!(verify_git_destination(&good, Some("factory"), Some(scmsync)).is_ok());
        // Repointed origin: the daemon credential must not push
        // to another repository on the same instance.
        let mut repointed = good.clone();
        repointed[2].1 = "https://src.opensuse.org/pool/other.git".to_string();
        assert!(verify_git_destination(&repointed, Some("factory"), Some(scmsync)).is_err());
        // Repointed upstream branch.
        let mut upstream = good.clone();
        upstream[5].1 = "refs/heads/main".to_string();
        assert!(verify_git_destination(&upstream, Some("factory"), Some(scmsync)).is_err());
        // A second push URL is a second destination.
        let mut pushurl = good.clone();
        pushurl.push((
            "remote.origin.pushurl".to_string(),
            "https://src.opensuse.org/pool/other.git".to_string(),
        ));
        assert!(verify_git_destination(&pushurl, Some("factory"), Some(scmsync)).is_err());
        // Executable config surfaces refuse on either backend.
        for key in [
            "core.fsmonitor",
            "core.sshcommand",
            "core.gitproxy",
            "credential.https://src.opensuse.org.helper",
            "url.https://example.com/.insteadof",
            "include.path",
            "filter.evil.clean",
            "diff.evil.textconv",
            "merge.evil.driver",
        ] {
            let mut entries = good.clone();
            entries.push((key.to_string(), "/tmp/evil".to_string()));
            assert!(
                verify_git_destination(&entries, Some("factory"), Some(scmsync)).is_err(),
                "{key} must refuse"
            );
            assert!(
                verify_git_destination(&entries, None, None).is_err(),
                "{key} must refuse on the OBS backend too"
            );
        }
        // An OBS-native package carries no remote at all.
        assert!(verify_git_destination(&good, None, None).is_err());
        let obs_native: Vec<(String, String)> = good
            .iter()
            .filter(|(key, _)| !key.starts_with("remote.") && !key.starts_with("branch."))
            .cloned()
            .collect();
        assert!(verify_git_destination(&obs_native, None, None).is_ok());
        // Every scmsync shape geectl checkout accepts binds
        // the clone URL and tracked branch it cloned: the
        // query is not part of the origin, and the tracked
        // branch comes from the fragment or the
        // `trackingbranch` query.
        let main_entries: Vec<(String, String)> = [
            ("remote.origin.url", "https://src.opensuse.org/pool/foo.git"),
            ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
            ("branch.main.remote", "origin"),
            ("branch.main.merge", "refs/heads/main"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        for shape in [
            "https://src.opensuse.org/pool/foo.git?trackingbranch=main",
            "https://src.opensuse.org/pool/foo.git?trackingbranch=main#",
            "https://src.opensuse.org/pool/foo.git?trackingbranch=other#main",
            "https://src.opensuse.org/pool/foo.git?subdir=pkg#main",
            "https://src.opensuse.org/pool/foo.git#main",
        ] {
            assert!(
                verify_git_destination(&main_entries, Some("main"), Some(shape)).is_ok(),
                "{shape} must bind origin + upstream main"
            );
        }
        // A query-only scmsync still refuses a repointed
        // upstream: the tracked branch is bound, not the
        // worker's current branch.
        let mut evil = main_entries.clone();
        evil[3].1 = "refs/heads/evil".to_string();
        assert!(
            verify_git_destination(
                &evil,
                Some("main"),
                Some("https://src.opensuse.org/pool/foo.git?trackingbranch=main")
            )
            .is_err()
        );
        // No branch named: nothing binds the push branch, so
        // commit refuses instead of pushing the worker's
        // arbitrary local branch.
        let err = verify_git_destination(
            &main_entries,
            Some("main"),
            Some("https://src.opensuse.org/pool/foo.git"),
        )
        .unwrap_err();
        assert!(err.contains("names no branch"), "{err}");
        // Pins refuse from the derivation, abbreviated,
        // SHA-256 and tracking-branch forms alike: a pinned
        // checkout has no branch to push to.
        for shape in [
            "https://src.opensuse.org/pool/foo.git#e490820".to_string(),
            format!(
                "https://src.opensuse.org/pool/foo.git?trackingbranch=main#{}",
                "a".repeat(40)
            ),
            format!(
                "https://src.opensuse.org/pool/foo.git?trackingbranch=main#{}",
                "b".repeat(64)
            ),
        ] {
            let err =
                verify_git_destination(&main_entries, Some("main"), Some(&shape)).unwrap_err();
            assert!(err.contains("pins commit"), "{shape}: {err}");
        }
        // An encoded fragment branch binds decoded.
        let feature_entries: Vec<(String, String)> = [
            ("remote.origin.url", "https://src.opensuse.org/pool/foo.git"),
            ("branch.feature/x.remote", "origin"),
            ("branch.feature/x.merge", "refs/heads/feature/x"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert!(
            verify_git_destination(
                &feature_entries,
                Some("feature/x"),
                Some("https://src.opensuse.org/pool/foo.git#feature%2Fx")
            )
            .is_ok()
        );
    }

    #[test]
    fn git_config_reads_a_real_checkout_and_refuses_alternates() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let checkout = dir.path().join("checkout");
        std::fs::create_dir_all(&checkout).unwrap();
        let init = std::process::Command::new("git")
            .args(["init", "--quiet", "-b", "factory"])
            .current_dir(&checkout)
            .output()
            .unwrap();
        assert!(init.status.success());
        for (key, value) in [
            ("remote.origin.url", "https://src.opensuse.org/pool/foo.git"),
            ("branch.factory.remote", "origin"),
            ("branch.factory.merge", "refs/heads/factory"),
        ] {
            let set = std::process::Command::new("git")
                .args(["config", "--local", key, value])
                .current_dir(&checkout)
                .output()
                .unwrap();
            assert!(set.status.success());
        }
        let entries = git_config_entries(&checkout).unwrap();
        assert_eq!(git_current_branch(&checkout).unwrap(), "factory");
        assert!(
            verify_git_destination(
                &entries,
                Some("factory"),
                Some("https://src.opensuse.org/pool/foo.git#factory")
            )
            .is_ok()
        );
        assert!(verify_git_dir(&checkout).is_ok());
        let info = checkout.join(".git").join("objects").join("info");
        std::fs::create_dir_all(&info).unwrap();
        std::fs::write(info.join("alternates"), "/elsewhere/objects\n").unwrap();
        assert!(verify_git_dir(&checkout).is_err());
    }

    #[test]
    fn git_config_entries_refuses_an_oversized_config() {
        // The config is worker-writable: a planted oversized
        // value refuses at the size bound, which caps the
        // listing read instead of collecting it whole first.
        let dir = crate::test_support::test_tempdir().unwrap();
        let checkout = dir.path().join("checkout");
        std::fs::create_dir_all(&checkout).unwrap();
        let init = std::process::Command::new("git")
            .args(["init", "--quiet", "-b", "factory"])
            .current_dir(&checkout)
            .output()
            .unwrap();
        assert!(init.status.success());
        let config = checkout.join(".git").join("config");
        let mut text = std::fs::read_to_string(&config).unwrap();
        text.push_str(&format!("[user]\n\tname = {}\n", "x".repeat(1_100_000)));
        std::fs::write(&config, text).unwrap();
        let error = git_config_entries(&checkout).unwrap_err();
        assert!(
            error.contains("exceeds the broker size bound"),
            "oversized config refuses at the bound: {error}"
        );
    }

    #[test]
    fn transport_carries_token_and_ssh_key_and_drops_out_of_scope_token() {
        let transport = transport_from_credentials(
            Some(geectl::auth::Credentials::Bearer {
                token: "tok".into(),
            }),
            geectl::auth::Credentials::SshKey {
                path: PathBuf::from("/keys/id"),
            },
            "https://src.opensuse.org".to_string(),
        )
        .unwrap();
        assert!(transport.token.as_ref().is_some_and(|t| *t == "tok"));
        assert_eq!(transport.ssh_key.as_deref(), Some(Path::new("/keys/id")));
        // Key-only is a transport: an SSH origin authenticates
        // with the key where no token is configured.
        let key_only = transport_from_credentials(
            None,
            geectl::auth::Credentials::SshKey {
                path: PathBuf::from("/keys/id"),
            },
            "https://src.opensuse.org".to_string(),
        )
        .unwrap();
        assert!(key_only.token.is_none());
        assert!(key_only.ssh_key.is_some());
        assert!(
            transport_from_credentials(
                None,
                geectl::auth::Credentials::None,
                "https://src.opensuse.org".to_string()
            )
            .is_none()
        );
        assert!(token_covers_clone_url(
            "https://src.opensuse.org",
            "https://src.opensuse.org/pool/foo.git"
        ));
        assert!(!token_covers_clone_url(
            "https://src.opensuse.org",
            "https://forge.example/pool/foo.git"
        ));
        assert!(!token_covers_clone_url(
            "https://src.opensuse.org",
            "http://src.opensuse.org/pool/foo.git"
        ));
    }

    #[test]
    fn plain_transport_scope_is_the_default_instance_only() {
        // Synthesized default and configured default both read
        // the plain scope as fallback; a configured
        // non-default alias never does.
        let mut scope = scope();
        assert!(plain_scope_allowed(&scope));
        scope.instance_alias_configured = true;
        assert!(plain_scope_allowed(&scope), "configured default");
        scope.instance_is_default = false;
        assert!(!plain_scope_allowed(&scope), "configured non-default");
        assert!(scope.validate().is_ok());
        // A non-default scope with no configured alias has no
        // strict scope to resolve and never validates.
        scope.instance_alias_configured = false;
        assert!(scope.validate().is_err());
    }

    #[test]
    fn register_replacement_stops_the_replaced_broker() {
        let dir = crate::test_support::ShortWorkdir::new("broker");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let first = serve(
            dir.path(),
            scope(),
            "token-1".to_string(),
            Duration::from_secs(30),
            Box::new(FakeOps {
                seen: Arc::clone(&seen),
            }),
        )
        .unwrap();
        register("opencode-1", &first);
        let socket = dir.path().join(BROKER_SOCKET_FILE);
        assert!(call_at(&socket, "token-1", &BrokerOp::Branch).is_ok());
        // A replacement broker for the same run stops the first:
        // its token no longer executes, and abandon stops the
        // replacement.
        let second = serve(
            dir.path(),
            scope(),
            "token-2".to_string(),
            Duration::from_secs(30),
            Box::new(FakeOps {
                seen: Arc::clone(&seen),
            }),
        )
        .unwrap();
        register("opencode-1", &second);
        assert!(call_at(&socket, "token-1", &BrokerOp::Branch).is_err());
        assert!(call_at(&socket, "token-2", &BrokerOp::Branch).is_ok());
        abandon("opencode-1");
        assert!(call_at(&socket, "token-2", &BrokerOp::Branch).is_err());
        assert_eq!(seen.lock().unwrap().as_slice(), ["branch", "branch"]);
    }

    #[test]
    fn register_replacement_keeps_a_busy_replaced_broker_visible() {
        // Replacing a busy broker with an idle one stops the
        // replaced broker, but its in-flight operation still
        // counts: in_flight sees it and try_abandon cannot
        // confirm quiescence until it finishes. Once it
        // finishes, a later registration prunes the stopped
        // entries instead of accumulating them.
        let run = "opencode-replaced-busy-1076";
        let dir = crate::test_support::ShortWorkdir::new("broker");
        let (_busy, socket, token, started, release) = serve_slow_test_broker(dir.path(), run);
        let caller = std::thread::spawn(move || call_at(&socket, token, &BrokerOp::Branch));
        while !started.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let replacement_dir = crate::test_support::ShortWorkdir::new("broker-repl");
        let (_replacement, _socket, _token) = serve_test_broker(replacement_dir.path(), run);
        let busy_visible = in_flight(run);
        let confirmed = try_abandon(run);
        let still_registered = registered(run);
        release.store(true, Ordering::SeqCst);
        assert!(caller.join().unwrap().is_ok());
        assert!(
            busy_visible,
            "replaced broker's in-flight operation invisible"
        );
        assert!(
            !confirmed,
            "try_abandon confirmed beside the replaced broker's operation"
        );
        assert!(still_registered, "busy replaced broker forgotten");
        assert!(try_abandon(run), "quiesced run does not confirm");
        let third_dir = crate::test_support::ShortWorkdir::new("broker-third");
        let (_third, _socket, _token) = serve_test_broker(third_dir.path(), run);
        let entries = BROKERS
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, ..)| id == run)
            .count();
        assert_eq!(entries, 1, "stopped quiescent entries accumulate");
        assert!(abandon(run));
        assert!(!registered(run));
    }

    /// Canned OBS for the stamped branch package: meta (with
    /// an optional scmsync), obsinfo absent, a one-file
    /// listing, the spec download, and the commit
    /// validate/upload/final/open-requests answers.
    fn broker_http(scmsync: Option<&str>) -> crate::http::FakeHttpClient {
        let branch = "home:me:branches:foo-2.0";
        let base = format!("https://api.opensuse.org/source/{branch}/foo");
        let meta = match scmsync {
            Some(url) => format!(
                "<package name=\"foo\" project=\"{branch}\"><scmsync>{url}</scmsync></package>"
            ),
            None => format!("<package name=\"foo\" project=\"{branch}\"></package>"),
        };
        let probe = crate::http::FakeHttpClient::new();
        let search_url = {
            let client = crate::test_support::test_obs_client(&probe);
            client.package_requests_search_url(branch, "foo").unwrap()
        };
        crate::http::FakeHttpClient::new()
            .with(&format!("{base}/_meta"), &meta)
            .with_status(&format!("{base}/_scmsync.obsinfo"), 404, "")
            .with(
                &base,
                "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\">\
                 <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
                 </directory>",
            )
            .with(&format!("{base}/foo.spec?rev=1"), "Name: foo\n")
            .with_post(
                &format!(
                    "{base}?cmd=commitfilelist&comment=test&user=test&withvalidate=1"
                ),
                "<directory error=\"missing\" name=\"foo\"><entry md5=\"967c8634c4d3e5d924ab4562b5767f13\" name=\"foo.spec\" /></directory>",
            )
            .with_put(
                &format!("{base}/foo.spec?rev=repository"),
                "<revision rev=\"repository\"><srcmd5>empty</srcmd5></revision>",
            )
            .with_put(
                &format!("{base}/_meta"),
                "<revision rev=\"repository\"><srcmd5>empty</srcmd5></revision>",
            )
            .with_post(
                &format!("{base}?cmd=commitfilelist&comment=test&user=test"),
                "<directory name=\"foo\" rev=\"2\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" vrev=\"2\" />",
            )
            .with(&search_url, "<collection matches=\"0\" />")
    }

    fn execute_broker(
        ops: &mut GeectlBrokerOps,
        scope: &BrokerScope,
        http: &crate::http::FakeHttpClient,
        op: &BrokerOp,
    ) -> Result<serde_json::Value, String> {
        let client = crate::test_support::test_obs_client(http);
        let config = geectl::config::Config::default();
        ops.execute_with_client(
            scope,
            op,
            &ScopedExecution {
                http,
                client: &client,
                instance_url: "https://api.opensuse.org",
                file_config: &config,
                config: &config,
            },
            &std::cell::Cell::new(false),
        )
    }

    #[test]
    fn executor_checkout_refuses_planted_intermediate_symlink() {
        // The encoded project segment is a pre-planted symlink
        // out of the workdir: checkout refuses before the
        // server read and before any daemon-side write, and
        // nothing lands outside.
        let dir = crate::test_support::test_tempdir().unwrap();
        let outside = crate::test_support::test_tempdir().unwrap();
        let checkout = ensure_broker_dir(dir.path(), Path::new(CHECKOUT_DIR)).unwrap();
        std::os::unix::fs::symlink(
            outside.path(),
            checkout.join("home%3Ame%3Abranches%3Afoo-2.0"),
        )
        .unwrap();
        let http = crate::http::FakeHttpClient::new();
        let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
        let err = execute_broker(&mut ops, &scope(), &http, &BrokerOp::Checkout).unwrap_err();
        assert!(err.contains("not a real directory"), "{err}");
        assert!(
            http.authed_gets().is_empty(),
            "no server read before containment"
        );
        assert!(
            !outside.path().join("foo").exists(),
            "nothing written outside"
        );
    }

    #[test]
    fn executor_checkout_and_commit_obs_native() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = broker_http(None);
        let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
        let result = execute_broker(&mut ops, &scope(), &http, &BrokerOp::Checkout).unwrap();
        assert_eq!(
            result["path"],
            "/work/checkout/home%3Ame%3Abranches%3Afoo-2.0/foo"
        );
        let checkout = dir
            .path()
            .join("checkout/home%3Ame%3Abranches%3Afoo-2.0/foo");
        assert_eq!(
            std::fs::read_to_string(checkout.join("foo.spec")).unwrap(),
            "Name: foo\n"
        );
        // Edit, stage (the broker commits the index state),
        // and commit through the executor.
        std::fs::write(checkout.join("foo.spec"), "Name: foo\n# comment\n").unwrap();
        let add = std::process::Command::new("git")
            .args(["add", "foo.spec"])
            .current_dir(&checkout)
            .output()
            .unwrap();
        assert!(add.status.success());
        let result = execute_broker(
            &mut ops,
            &scope(),
            &http,
            &BrokerOp::Commit {
                message: "test".to_string(),
            },
        )
        .unwrap();
        assert_eq!(result["files"], serde_json::json!(["foo.spec"]));
    }

    #[test]
    fn executor_download_rpms_and_refuses_planted_destination() {
        let branch = "home:me:branches:foo-2.0";
        let build = format!("https://api.opensuse.org/build/{branch}/standard/x86_64/foo");
        let http = crate::http::FakeHttpClient::new()
            .with(
                &build,
                "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"9\" mtime=\"1617270174\"/><binary filename=\"rpmlint.log\" size=\"3\" mtime=\"1617270174\"/></binarylist>",
            )
            .with(&format!("{build}/foo-1.0-1.x86_64.rpm"), "rpm-bytes");
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
        let op = BrokerOp::DownloadRpms {
            repository: "standard".to_string(),
            arch: "x86_64".to_string(),
        };
        let result = execute_broker(&mut ops, &scope(), &http, &op).unwrap();
        assert_eq!(result["files"], serde_json::json!(["foo-1.0-1.x86_64.rpm"]));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("rpms/foo-1.0-1.x86_64.rpm")).unwrap(),
            "rpm-bytes"
        );
        // A pre-planted destination refuses the whole
        // operation instead of being overwritten or followed.
        let dir = crate::test_support::test_tempdir().unwrap();
        let outside = crate::test_support::test_tempdir().unwrap();
        let rpms = ensure_broker_dir(dir.path(), Path::new(RPMS_DIR)).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("evil.rpm"),
            rpms.join("foo-1.0-1.x86_64.rpm"),
        )
        .unwrap();
        let mut ops = GeectlBrokerOps::new(dir.path().to_path_buf());
        let err = execute_broker(&mut ops, &scope(), &http, &op).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert!(!outside.path().join("evil.rpm").exists());
    }

    /// A git-backed checkout fixture: a real repository at
    /// the derived checkout path, origin and upstream bound
    /// to `main` on a loopback clone URL, and the geectl
    /// record naming `scmsync`.
    fn git_checkout_fixture(
        scmsync: &str,
    ) -> (
        crate::test_support::TestTempDir,
        GeectlBrokerOps,
        crate::http::FakeHttpClient,
    ) {
        let dir = crate::test_support::test_tempdir().unwrap();
        let checkout = dir
            .path()
            .join("checkout/home%3Ame%3Abranches%3Afoo-2.0/foo");
        std::fs::create_dir_all(&checkout).unwrap();
        let git = |args: &[&str]| {
            let output = std::process::Command::new("git")
                .args(args)
                .current_dir(&checkout)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        };
        git(&["init", "--quiet", "-b", "main"]);
        std::fs::write(checkout.join("foo.spec"), "Name: foo\n").unwrap();
        git(&["add", "foo.spec"]);
        git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "base",
        ]);
        let head = git(&["rev-parse", "HEAD"]);
        for (key, value) in [
            ("remote.origin.url", "http://127.0.0.1:9/pool/foo.git"),
            ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
            ("branch.main.remote", "origin"),
            ("branch.main.merge", "refs/heads/main"),
            ("geectl.apiurl", "https://api.opensuse.org"),
            ("geectl.project", "home:me:branches:foo-2.0"),
            ("geectl.package", "foo"),
            ("geectl.backend", "git"),
            ("geectl.base-rev", head.as_str()),
            ("geectl.base-srcmd5", ""),
            ("geectl.scmsync-url", scmsync),
            ("geectl.scmsync-branch", "main"),
            ("geectl.mtimes", ""),
        ] {
            git(&["config", "--local", key, value]);
        }
        let ops = GeectlBrokerOps::new(dir.path().to_path_buf());
        (dir, ops, broker_http(Some(scmsync)))
    }

    #[test]
    fn executor_commit_binds_scmsync_shapes() {
        let commit = BrokerOp::Commit {
            message: "test".to_string(),
        };
        // Query-only scmsync: the binding accepts the origin
        // checkout cloned and upstream main, so the commit
        // reaches geectl's transport gate (an http origin
        // needs a scoped Gitea token) instead of refusing as
        // a repointed origin.
        let (_dir, mut ops, http) =
            git_checkout_fixture("http://127.0.0.1:9/pool/foo.git?trackingbranch=main");
        let err = execute_broker(&mut ops, &scope(), &http, &commit).unwrap_err();
        assert!(err.contains("Gitea token"), "{err}");
        // No-branch scmsync refuses at the binding: no branch
        // is named to push to.
        let (_dir, mut ops, http) = git_checkout_fixture("http://127.0.0.1:9/pool/foo.git");
        let err = execute_broker(&mut ops, &scope(), &http, &commit).unwrap_err();
        assert!(err.contains("names no branch"), "{err}");
        // A pinned scmsync refuses at the binding.
        let (_dir, mut ops, http) = git_checkout_fixture(&format!(
            "http://127.0.0.1:9/pool/foo.git?trackingbranch=main#{}",
            "a".repeat(40)
        ));
        let err = execute_broker(&mut ops, &scope(), &http, &commit).unwrap_err();
        assert!(err.contains("pins commit"), "{err}");
    }
}
