//! The exact-tree pool route: whether a Leap pool PR may open
//! or update for the exact tree and base of HEAD, bound to the
//! pool-stamp record in the single queue store. The parent
//! module re-exports the production names (and, under
//! cfg(test), PoolGateInput and pool_stamp_key), so callers
//! keep the crate::gates spelling.

use crate::dry_run::DryRun;
use crate::provenance::EvidenceProvenance;
use crate::queue::{GateBuild, Queue, QueueEntry};

/// Why a pool PR may not open: the skill's refusal set, plus the
/// no-double-filing refusals. No production path constructs one
/// yet: the daemon evaluates none of the local-worktree guards
/// and the forge-side refusals need the gateway pull-request
/// search read (see [`pool_gate_input`]), so the variants are
/// test-only until that read exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolRefusal {
    /// The worktree is dirty.
    #[cfg(test)]
    DirtyWorktree,
    /// HEAD is detached.
    #[cfg(test)]
    DetachedHead,
    /// LFS objects are unsmudged.
    #[cfg(test)]
    UnsmudgedLfs,
    /// The clone lives under /tmp.
    #[cfg(test)]
    CloneUnderTmp,
    /// HEAD is not on top of `origin/<base>`.
    #[cfg(test)]
    HeadNotOnBase,
    /// HEAD is stacked on more than one of your open PRs.
    #[cfg(test)]
    HeadStackedOnMultiplePrs,
    /// The host architecture is one the PR project does not build.
    #[cfg(test)]
    HostArchNotBuilt,
    /// Someone else already has an open PR on the base.
    #[cfg(test)]
    OtherOpenPrOnBase,
    /// You already have two open PRs on the base.
    #[cfg(test)]
    TwoOwnOpenPrs,
}

impl PoolRefusal {
    /// The refusal, as the gate reports it.
    pub fn as_str(&self) -> &'static str {
        #[cfg(not(test))]
        match *self {}
        #[cfg(test)]
        match self {
            PoolRefusal::DirtyWorktree => "dirty worktree",
            PoolRefusal::DetachedHead => "detached HEAD",
            PoolRefusal::UnsmudgedLfs => "unsmudged LFS",
            PoolRefusal::CloneUnderTmp => "clone under /tmp",
            PoolRefusal::HeadNotOnBase => "HEAD not on top of origin/<base>",
            PoolRefusal::HeadStackedOnMultiplePrs => {
                "HEAD stacked on more than one of your open PRs"
            }
            PoolRefusal::HostArchNotBuilt => "host arch the PR project does not build",
            PoolRefusal::OtherOpenPrOnBase => "someone else's open PR on the base",
            PoolRefusal::TwoOwnOpenPrs => "two of your open PRs on the base",
        }
    }
}

/// The input to the exact-tree pool gate: HEAD's exact tree and
/// base, whether they carry a GREEN build and a PASS review, whether
/// one of your PRs is already open on the base, and the refusal set
/// as found.
///
/// The stamp key is part of the contract: `build_green` and
/// `review_pass` are the verdicts stored under [`pool_stamp_key`]
/// for this tree and base — read from the pool-stamp record the
/// daemon core holds in the single store (see
/// [`pool_gate_input`]), never caller-supplied, and
/// [`pool_route`] persists nothing itself. A `true` that was not
/// read from that stamp is caller misuse: the route would open a
/// PR on an unproven tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolGateInput {
    /// HEAD's exact tree: the gate stamp's tree key (the gate.sh
    /// sha256-over-md5s key), the exact-tree identity the daemon
    /// holds.
    pub tree: String,
    /// The filed PR base: the pool branch the target resolves
    /// (e.g. `slfo-1.2` for a `leap-16.0` entry) — never the
    /// entry's target, which names the release, not the branch
    /// the PR lands on.
    pub base: String,
    /// True when HEAD's exact tree has a GREEN build for this base.
    pub build_green: bool,
    /// True when HEAD's exact tree has a PASS review for this base.
    pub review_pass: bool,
    /// Who stands behind the build/review verdicts, read from
    /// the pool-stamp record. `unknown` never routes, however
    /// green the verdicts read.
    pub provenance: EvidenceProvenance,
    /// True when one of your PRs is already open on the base (so
    /// the route updates it instead of opening a new one).
    pub own_open_pr_on_base: bool,
    /// The refusals found (empty when none).
    pub refusals: Vec<PoolRefusal>,
}

impl PoolGateInput {
    /// The stamp key this route is bound to: [`pool_stamp_key`]
    /// over this input's tree and base.
    #[cfg(test)]
    pub fn stamp_key(&self) -> String {
        pool_stamp_key(&self.tree, &self.base)
    }
}

/// Where the exact-tree pool gate routes. There is no merge arm:
/// the route opens or updates a PR and never merges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolRoute {
    /// Open a new PR for HEAD's exact tree and base.
    Open,
    /// Update the already-open own PR on the base. Unsupported
    /// today: the worker files via create and the Update arm
    /// falls through to it — the update path needs the gateway
    /// to expose a pull-request search/update API first (see
    /// [`pool_gate_input`]).
    Update,
    /// The gate is not met: no GREEN build + PASS review for
    /// HEAD's exact tree and base yet.
    NotReady {
        /// Whether the build is GREEN for this tree and base.
        build_green: bool,
        /// Whether the review is PASS for this tree and base.
        review_pass: bool,
    },
    /// A refusal from the refusal set blocks the route.
    Refused { reasons: Vec<PoolRefusal> },
}

/// The stamp key for a pool gate: `<tree>-<base>`, where `tree`
/// is the gate stamp's tree key — the exact-tree identity the
/// daemon holds (the `gate.sh` sha256-over-md5s key), not a git
/// tree hash: the daemon has no git tree hash, and a key over one
/// could never match a record the daemon wrote. A different key
/// from the gate.sh tree key alone (which carries no base), not
/// the same record: the pool stamp binds the tree's verdicts to
/// one base.
pub fn pool_stamp_key(tree: &str, base: &str) -> String {
    format!("{tree}-{base}")
}

/// Route a Leap pool PR through the exact-tree gate: the PR opens
/// only with a GREEN build + PASS review for HEAD's exact tree and
/// base; the route opens (no own PR on the base) or updates (one
/// own open PR on the base) the PR and never merges. An empty tree
/// or base fails closed to `NotReady`: the stamp key needs both
/// halves, so no verdict can be read from a stamp for it. A refusal
/// from the refusal set blocks the route outright. The build and
/// review verdicts are the ones stored under the input's
/// [`pool_stamp_key`] in the pool-stamp store (see
/// [`pool_gate_input`]); this function only routes on them.
pub fn pool_route(input: &PoolGateInput) -> PoolRoute {
    if !input.refusals.is_empty() {
        return PoolRoute::Refused {
            reasons: input.refusals.clone(),
        };
    }
    // An empty tree or base proves nothing: the stamp key is
    // `<tree>-<base>`, so a route on an empty half would open a PR
    // on verdicts read from no stamp at all. Fail closed.
    if input.tree.is_empty()
        || input.base.is_empty()
        || !input.provenance.is_known()
        || !input.build_green
        || !input.review_pass
    {
        return PoolRoute::NotReady {
            build_green: input.build_green,
            review_pass: input.review_pass,
        };
    }
    if input.own_open_pr_on_base {
        PoolRoute::Update
    } else {
        PoolRoute::Open
    }
}

/// Bind an entry's gate stamp to a pool base in the pool-stamp
/// store: record the pool stamp for `pool_stamp_key(stamp.tree, base)`
/// from the stamp's build (GREEN only for a `log`/`obs` kind — an
/// invalid kind, including one hand-edited into the store, reads
/// not-green) and review (PASS) sub-records. A carried build still
/// proves the build half: it was recorded for the same tree except
/// `.changes`, which does not affect the build (the review, unlike
/// the build, is never carried). The worker calls this at filing
/// time, when the filed base is resolved from the pool target, and
/// then routes on the store record via [`pool_gate_input`]: the
/// route trusts no stamp the store does not hold, and the same gate
/// stamp never yields proof for another base — each base binds
/// under its own key. False when the entry carries no gate stamp
/// (no proof for the tree at all), and false — binding nothing,
/// replacing nothing — when the stamp's provenance is
/// inconsistent: a deferred-grading stamp carries no adversarial
/// digest, so its evidence was never judged, and an unjudged
/// completion must not downgrade a pool stamp a graded run bound
/// for the same tree and base. A stamp without the build or the
/// review binds `false` for that half, so the route reads NotReady.
/// Re-binding replaces the verdicts for the key; a red run drops
/// the gate stamp, so a later tree binds under a new key and the
/// old pool stamp is never read again. In dry-run the record
/// lands in the shadow preview only.
pub fn record_pool_stamp_from_gate(
    queue: &mut Queue,
    entry: &QueueEntry,
    base: &str,
    dry_run: &DryRun,
) -> bool {
    let Some(stamp) = entry.gate_stamp.as_ref() else {
        return false;
    };
    if !stamp.provenance_consistent() {
        return false;
    }
    let build_green = stamp
        .build
        .as_ref()
        .is_some_and(|build| GateBuild::is_valid_kind(&build.kind) && build.provenance.is_known());
    let review_pass = stamp
        .review
        .as_ref()
        .is_some_and(|review| review.verdict == "PASS" && review.provenance.is_known());
    // The pool bind reads the one shared derivation the
    // submitter's stored leg reads (`GateStamp::derived_provenance`):
    // a missing or unattributed build or review sub-record, or
    // an unattributed RPM sub-record, binds unknown here too,
    // so the pool gate never routes on evidence the filing leg
    // refuses. An inconsistent stamp never reaches the bind:
    // it returns above, binding and replacing nothing.
    let provenance = stamp.derived_provenance();
    let key = pool_stamp_key(&stamp.tree, base);
    queue
        .record_pool_stamp(&key, build_green, review_pass, provenance, dry_run)
        .is_ok()
}

/// Derive the exact-tree pool-gate input from the pool-stamp
/// record for this tree and base: the tree is the gate stamp's
/// tree key, the build and review verdicts are the ones stored
/// under [`pool_stamp_key`]. None when the entry
/// carries no gate stamp, or when the store holds no pool stamp
/// for the key: no record means no proof for this tree and base,
/// so the route cannot be read from it. The worker binds the
/// record first, at filing time when the filed base is resolved
/// — see [`record_pool_stamp_from_gate`].
///
/// `own_open_pr_on_base` is caller knowledge, not stamp state:
/// the worker passes false — no own PR known open — because the
/// gateway exposes no pull-request search to ask. A route that
/// opens when one is already open fails at the create: geectl
/// maps the create's 409 to `AlreadyExists`, and the submitter
/// escalates it as a duplicate for human triage instead of
/// filing twice (see `is_open_gitea_pr_duplicate` in
/// `crate::submitter`). The Update arm — updating the already-open
/// own PR instead of opening a new one — needs that search read;
/// until the gateway exposes it, the route only ever opens.
/// The input carries no refusals: the daemon evaluates none of
/// the skill's local-worktree guards (there is no worktree), and
/// the forge-side refusals (another open PR on the base, two of
/// your own) need the same search read.
pub fn pool_gate_input(
    queue: &Queue,
    entry: &QueueEntry,
    base: &str,
    own_open_pr_on_base: bool,
) -> Option<PoolGateInput> {
    let stamp = entry.gate_stamp.as_ref()?;
    let pool = queue.pool_stamp(&pool_stamp_key(&stamp.tree, base))?;
    Some(PoolGateInput {
        tree: stamp.tree.clone(),
        base: base.to_string(),
        build_green: pool.build_green,
        review_pass: pool.review_pass,
        provenance: pool.provenance,
        own_open_pr_on_base,
        refusals: Vec::new(),
    })
}
