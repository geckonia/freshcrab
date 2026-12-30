//! Review-action budget: the shared per-run and per-day caps
//! for review actions, per kind and in total, the canary gate
//! state the verification pass records on the budget, the
//! live-arm sets, pacing, and the cap table the status view and
//! the budget panel render. The parent module owns the stages
//! that spend against the budget; tests stay in the parent.

use super::{CanaryAction, InstanceScan, ReviewAction, ReviewQueue, ReviewRecord};
use crate::config::Config;
use crate::queue::{is_today, now_unix};
use geectl::pull_request::PullRequestBackend;
use std::collections::HashSet;

/// The shared per-run and per-day budget for review actions
/// (comments, request-changes, and trivial-fix follow-ups): the
/// concurrency and daily SR caps govern SR filing only, so a PR
/// flood could otherwise spam comments and reviews and exhaust
/// the forge limits. One budget is shared across the acting
/// stages in a run (main creates it and passes it to them), with
/// pacing between posts and a stop after repeated failures — and
/// with per-kind caps inside the totals, so one kind cannot
/// spend the whole budget. Interior mutability so the budget can
/// be shared as `&ActionBudget` through the arm drivers.
pub struct ActionBudget {
    /// The total per-run cap; `None` means unlimited.
    per_run_limit: Option<usize>,
    /// The total per-day cap; `None` means unlimited.
    per_day_limit: Option<usize>,
    /// The per-kind per-run caps, in `ReviewActionKind` order;
    /// `None` means unlimited for that kind.
    per_kind_run_limits: [Option<usize>; 4],
    /// The per-kind per-day caps, in `ReviewActionKind` order;
    /// `None` means unlimited for that kind.
    per_kind_day_limits: [Option<usize>; 4],
    canary_size: usize,
    delay_ms: u64,
    used_this_run: std::cell::Cell<usize>,
    used_this_run_by_kind: [std::cell::Cell<usize>; 4],
    consecutive_failures: std::cell::Cell<usize>,
    /// Whether this run verified the canary of each kind, per
    /// (instance, backend) arm holding a canary record: set by
    /// the acting stage's verification pass, so the kind
    /// continues to its cap once every holding arm verified. A
    /// fresh budget starts unverified; a kind whose canary never
    /// verifies stays paused.
    canary_verified_arms: std::cell::RefCell<HashSet<(usize, String, String)>>,
    /// The (instance, backend) arms this run enumerates, once a
    /// stage driver installs them: a canary action on an arm
    /// outside the set can never verify — the instance left the
    /// config, so no arm runs for it — and the kind must not
    /// pause on it for the rest of the day. None until a driver
    /// installs the set: without it every holding arm counts,
    /// like before.
    live_arms: std::cell::RefCell<Option<HashSet<(String, String)>>>,
    /// The direct-forge (GitHub/GitLab) arms registered beside
    /// the geectl live set: `set_live_arms` replaces only the
    /// geectl set, so a direct canary never reads as retired
    /// when a geectl stage installs its enumeration, and a
    /// retired geectl arm still retires on the next scan.
    direct_live_arms: std::cell::RefCell<HashSet<(String, String)>>,
    /// Retired arms already noted this run, per (kind, instance,
    /// backend): the note prints once per run, not once per
    /// stage driver.
    pub(super) retired_arms_noted: std::cell::RefCell<HashSet<(usize, String, String)>>,
    /// The (instance, backend) arms this run cannot verify: the
    /// arm carries credentials, so `set_live_arms` counts it live,
    /// but its client failed to build, so no verification pass
    /// ever re-reads its canary. A canary action on such an arm
    /// neither consumes the canary slot nor pauses the kind — the
    /// arm cannot verify this run, and its stage reports the
    /// failed build when `run_arms` reaches it.
    unverifiable_arms: std::cell::RefCell<HashSet<(String, String)>>,
}

/// The pacing delay between two posted actions.
const REVIEW_ACTION_PACING_MS: u64 = 250;
/// Stop the arm after this many consecutive failed actions.
const MAX_CONSECUTIVE_ACTION_FAILURES: usize = 3;

/// One kind of review action the budget caps: comment,
/// request-changes, or trivial-fix follow-up. The kind is the
/// action name recorded in `ReviewAction.action`, so the per-day
/// kind count reads the same history the total reads — no second
/// store. Distinct from `ReviewStage`: the accept stage posts a
/// comment AND seeds a grace, so its action kind is `Accept`,
/// not `Comment` — the canary must prove the grace landed, not
/// just the comment (see `verify_canary_action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewActionKind {
    Comment,
    RequestChanges,
    FollowUp,
    Accept,
}

impl ReviewActionKind {
    /// The action name, as recorded in `ReviewAction.action`.
    pub fn name(&self) -> &'static str {
        match self {
            ReviewActionKind::Comment => "comment",
            ReviewActionKind::RequestChanges => "request-changes",
            ReviewActionKind::FollowUp => "follow-up",
            ReviewActionKind::Accept => "accept",
        }
    }

    /// The index of the kind's per-run counter.
    pub(super) fn index(&self) -> usize {
        match self {
            ReviewActionKind::Comment => 0,
            ReviewActionKind::RequestChanges => 1,
            ReviewActionKind::FollowUp => 2,
            ReviewActionKind::Accept => 3,
        }
    }

    /// The config's day cap for this kind, or None when
    /// unlimited. The one kind-to-day-cap mapping: the cap table
    /// and the action budget both read it, so a new kind or a
    /// renamed config field lands once.
    pub fn day_cap(&self, config: &Config) -> Option<usize> {
        match self {
            ReviewActionKind::Comment => config.max_comment_actions_per_day.map(|cap| cap as usize),
            ReviewActionKind::RequestChanges => config
                .max_request_changes_actions_per_day
                .map(|cap| cap as usize),
            ReviewActionKind::FollowUp => {
                config.max_follow_up_actions_per_day.map(|cap| cap as usize)
            }
            ReviewActionKind::Accept => config.max_accept_actions_per_day.map(|cap| cap as usize),
        }
    }

    /// The config's run cap for this kind, or None when
    /// unlimited. The one kind-to-run-cap mapping: the action
    /// budget reads it, so a new kind or a renamed config field
    /// lands once — the mirror of `day_cap`.
    pub fn run_cap(&self, config: &Config) -> Option<usize> {
        match self {
            ReviewActionKind::Comment => config.max_comment_actions_per_run.map(|cap| cap as usize),
            ReviewActionKind::RequestChanges => config
                .max_request_changes_actions_per_run
                .map(|cap| cap as usize),
            ReviewActionKind::FollowUp => {
                config.max_follow_up_actions_per_run.map(|cap| cap as usize)
            }
            ReviewActionKind::Accept => config.max_accept_actions_per_run.map(|cap| cap as usize),
        }
    }
}

/// Today's landed review actions, per kind, read from the
/// records' `action_history`: the same count `can_spend`
/// enforces against, so the status view and the budget can never
/// disagree about "today". The UTC day is the one `is_today`
/// reads; an unparsable timestamp counts as today's, so the cap
/// fails closed, like the retention rule keeps unparsable
/// `updated_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TodayActionUsage {
    /// All landed actions today, every kind.
    pub total: usize,
    /// Landed actions today per kind, indexed by
    /// `ReviewActionKind::index`.
    pub by_kind: [usize; 4],
}

impl TodayActionUsage {
    /// Landed actions of `kind` today.
    pub fn count(&self, kind: ReviewActionKind) -> usize {
        self.by_kind[kind.index()]
    }
}

/// Count landed review actions over `records` on the UTC day
/// containing `now`: the dated half of `today_action_usage`.
/// The budget panel reads this at the queue snapshot's stamp,
/// so its caps and the snapshot's frozen daily SR count share
/// one budget date instead of straddling midnight.
pub fn today_action_usage_at(records: &[ReviewRecord], now: u64) -> TodayActionUsage {
    let mut usage = TodayActionUsage::default();
    for action in records
        .iter()
        .flat_map(|r| r.action_history.iter())
        .filter(|a| is_today(&a.at, now))
    {
        usage.total += 1;
        for kind in [
            ReviewActionKind::Comment,
            ReviewActionKind::RequestChanges,
            ReviewActionKind::FollowUp,
            ReviewActionKind::Accept,
        ] {
            if action.action == kind.name() {
                usage.by_kind[kind.index()] += 1;
            }
        }
    }
    usage
}

/// Count today's landed review actions over `records`: the
/// per-kind counts the budget caps and the status view shows,
/// from the one `action_history` every landed action writes —
/// no second store, no second window. An action whose name is
/// none of the three kinds still counts in the total, like
/// `can_spend` counted it before this helper existed.
pub fn today_action_usage(records: &[ReviewRecord]) -> TodayActionUsage {
    today_action_usage_at(records, now_unix())
}

/// One row of the review-action cap table: a kind's landed
/// actions today against its day cap. The shared row type: the
/// status view and the budget panel both render these rows, so
/// the kind list, the cap lookup, and the cap-reached rule live
/// in one builder, not one per surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionCapRow {
    /// The kind name, as recorded in `ReviewAction.action`.
    pub kind: &'static str,
    /// Landed actions of this kind today.
    pub used: usize,
    /// The config's day cap for this kind; `None` means unlimited.
    pub day_cap: Option<usize>,
    /// True when the kind is at (or over) its day cap.
    pub cap_reached: bool,
}

/// The review-action cap table for today: one row per kind plus
/// the total across kinds, built from `today_action_usage`
/// against the config's per-kind and total day caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionCapSummary {
    /// One row per kind, in `ReviewActionKind` order.
    pub rows: [ActionCapRow; 4],
    /// All landed actions today, every kind.
    pub total_used: usize,
    /// The config's total day cap across kinds; `None` means unlimited.
    pub total_cap: Option<usize>,
    /// True when the total is at (or over) its day cap.
    pub total_reached: bool,
}

/// Render an optional cap for display: the value, formatted,
/// or `unlimited` when the cap is unset. The one `unlimited`
/// fallback: the review-action caps, the budget month/today/
/// pacing lines in both surfaces, and the money lines all read
/// it, so the wording changes once.
pub fn format_cap_with<T>(cap: Option<T>, format: impl FnOnce(T) -> String) -> String {
    cap.map_or("unlimited".to_string(), format)
}

/// Render a review-action cap for display: the number, or
/// `unlimited` when the cap is unset — the same wording the
/// budget section uses for the month caps.
pub fn format_cap(cap: Option<usize>) -> String {
    format_cap_with(cap, |cap| cap.to_string())
}

/// True when a cap binds: the used count reached the cap, or the
/// cap is unset and never binds. The one cap-reached rule: the
/// cap table, the cap-hit reason, and the SR-slot predicate all
/// read it, so a boundary change lands once.
pub fn cap_reached(cap: Option<usize>, used: usize) -> bool {
    cap.is_some_and(|cap| used >= cap)
}

/// Build the review-action cap table for today: the 4-kind list,
/// the config cap lookup, the kind name, and the `used >=
/// day_cap` cap-reached rule — once, for the status view and the
/// budget panel. A fifth `ReviewActionKind` or a changed cap rule
/// lands here, and both surfaces follow.
pub fn action_cap_rows(usage: &TodayActionUsage, config: &Config) -> ActionCapSummary {
    let rows = [
        ReviewActionKind::Comment,
        ReviewActionKind::RequestChanges,
        ReviewActionKind::FollowUp,
        ReviewActionKind::Accept,
    ]
    .map(|kind| {
        let day_cap = kind.day_cap(config);
        let used = usage.count(kind);
        ActionCapRow {
            kind: kind.name(),
            used,
            day_cap,
            cap_reached: cap_reached(day_cap, used),
        }
    });
    let total_cap = config.max_review_actions_per_day.map(|cap| cap as usize);
    ActionCapSummary {
        rows,
        total_used: usage.total,
        total_cap,
        total_reached: cap_reached(total_cap, usage.total),
    }
}

/// The reason the cap-then-canary gate stops one more action
/// of a kind: a binding cap, or a pending canary.
#[derive(Debug, PartialEq, Eq)]
pub enum GateHit {
    /// A cap binds: the reason `cap_hit_reason` names.
    Cap(&'static str),
    /// The kind's canary is outstanding and unverified this run.
    CanaryPending,
}

/// True when the arm runs this run: it is in the installed live
/// set, or no live set is installed yet and every arm counts. The
/// live set is what `set_live_arms` installs from the stage
/// driver's enumeration — an (instance, backend) pair whose
/// instance carries credentials for that backend — and every
/// live-arm read answers through this one predicate: the canary
/// gate, the candidate window, and the retired-arm note. A dropped
/// arm can never count in one place and not another.
fn arm_is_live(live: Option<&HashSet<(String, String)>>, instance: &str, backend: &str) -> bool {
    live.is_none_or(|live| live.contains(&(instance.to_string(), backend.to_string())))
}

impl ActionBudget {
    /// The production budget from the loaded config: the totals,
    /// per-kind caps and canary size come from `config.yaml`
    /// (`Config`), defaulting to 25 actions per run, 100 per day —
    /// with per-kind caps of 15 comments, 10 request-changes,
    /// and 5 follow-ups per run (60/40/20 per day) — and a canary
    /// of 3, with 250 ms pacing between posts.
    pub fn from_config(config: &Config) -> Self {
        Self::from_config_with_delay(config, REVIEW_ACTION_PACING_MS)
    }

    /// The production budget with the default limits: the same
    /// values `from_config` reads from an empty config.
    pub fn new() -> Self {
        Self::from_config(&Config::default())
    }

    /// A budget for tests: the default limits, no pacing delay.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests() -> Self {
        Self::from_config_with_delay(&Config::default(), 0)
    }

    /// A budget for tests with a chosen per-run limit: the default
    /// per-day limit and per-kind caps, no pacing delay. A one-unit
    /// budget lets a test pin whether a dry-run plan spends — a
    /// spending plan exhausts it, a free one leaves room for the
    /// next action.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests_with_run_limit(per_run_limit: usize) -> Self {
        let mut budget = Self::for_tests();
        budget.per_run_limit = Some(per_run_limit);
        budget
    }

    /// Today's actions from the queue's history, with the record
    /// they landed on, the record's position in the queue, and
    /// the action's position in that record's history: the shared
    /// day-window read for the per-day counts and the canary
    /// selection. An unparsable timestamp counts as today's, so
    /// the cap fails closed, like the retention rule keeps
    /// unparsable `updated_at`.
    fn today_actions<'a>(
        &self,
        queue: &'a ReviewQueue,
    ) -> Vec<(usize, usize, &'a ReviewRecord, &'a ReviewAction)> {
        let now = now_unix();
        let mut actions = Vec::new();
        for (position, record) in queue.entries().iter().enumerate() {
            for (index, action) in record.action_history.iter().enumerate() {
                if is_today(&action.at, now) {
                    actions.push((position, index, record, action));
                }
            }
        }
        actions
    }

    /// Today's action counts from the queue's history: the total
    /// and the per-kind counts, this UTC day.
    fn today_counts(&self, queue: &ReviewQueue) -> (usize, [usize; 4]) {
        // One counting implementation for the cap checks and the
        // status view: `today_action_usage` reads the same
        // day-window over the same history.
        let usage = today_action_usage(queue.entries());
        (
            usage.total,
            [
                usage.count(ReviewActionKind::Comment),
                usage.count(ReviewActionKind::RequestChanges),
                usage.count(ReviewActionKind::FollowUp),
                usage.count(ReviewActionKind::Accept),
            ],
        )
    }

    /// True when the kind's canary is outstanding this UTC day:
    /// at least the first `canary_size` actions of the kind on
    /// live arms landed today, so the kind pauses until a run
    /// verifies them. At least, not exactly: a count above the
    /// canary — the config shrank it after the actions landed,
    /// or the history predates the canary — is outstanding too,
    /// so a kind that already passed its canary unverified still
    /// pauses until the first actions verify. A retired arm's
    /// action never consumes the canary slot: the window is
    /// chosen over live actions, so the live arm's first action
    /// is the canary. Once the kind acts past the canary the
    /// gate re-arms on the next run: verification past the
    /// canary is once per run, not once per day, so every run
    /// re-reads the first actions before acting further — a
    /// canary record's lifecycle after it verifies (merge, close)
    /// still verifies on the re-read. The count cannot be spent
    /// past without verification: the arms never record an
    /// adoption while the kind's canary is pending. A canary size
    /// of zero means no canary: the kind never pauses on it. The
    /// count comes from the queue's action history, like the
    /// per-day cap, over live arms only once the run installed
    /// them.
    pub(crate) fn canary_outstanding(&self, kind: ReviewActionKind, queue: &ReviewQueue) -> bool {
        if self.canary_size == 0 {
            return false;
        }
        self.canary_candidates(kind, queue).len() >= self.canary_size
    }

    /// True when the kind's canary is outstanding and some arm
    /// holding one of the first `canary_size` actions has not
    /// verified it yet this run: the kind spends nothing further
    /// until every holding arm's verification re-read marks its
    /// own records verified. An arm holding only actions past
    /// the canary window neither verifies nor unblocks: only a
    /// holding arm's pass sets its key, so a vacuous pass can
    /// never mark the kind verified. A count above the canary
    /// stays pending until the first actions verify: the arms
    /// never record an adoption while the kind's canary is
    /// pending, so the only way past it is a verified spend.
    pub(crate) fn canary_pending(&self, kind: ReviewActionKind, queue: &ReviewQueue) -> bool {
        // One history read, not two: the candidates are the
        // canary once at least `canary_size` of them landed
        // today, so the outstanding check and the action list
        // come from the same read.
        if self.canary_size == 0 {
            return false;
        }
        let mut candidates = self.canary_candidates(kind, queue);
        if candidates.len() < self.canary_size {
            return false;
        }
        // The verified check reads the canary window only: an
        // arm holding only actions past the first `canary_size`
        // never marks — `verify_canary` reads the same window —
        // so it must not block either, or the kind stays pending
        // forever once the window verifies.
        candidates.truncate(self.canary_size);
        let verified = self.canary_verified_arms.borrow();
        let live = self.effective_live_arms();
        candidates.iter().any(|(_, _, _, a)| {
            // A canary action on an arm this run does not
            // enumerate never verifies and never blocks: the
            // instance left the config, so no arm runs for it.
            // Without an installed live set every holding arm
            // counts, like before.
            if !arm_is_live(live.as_ref(), &a.instance, &a.backend) {
                return false;
            }
            !verified.contains(&(kind.index(), a.instance.clone(), a.backend.clone()))
        })
    }

    /// Record this run's verdict on one arm's share of the kind's
    /// canary: true when the arm's verification re-read found
    /// every canary action it holds landed cleanly, false when
    /// any failed. The stage sets it from its own verification
    /// pass, per arm; a fresh budget starts unverified.
    pub(crate) fn set_canary_verified(
        &self,
        kind: ReviewActionKind,
        instance: &str,
        backend: &str,
        verified: bool,
    ) {
        let key = (kind.index(), instance.to_string(), backend.to_string());
        if verified {
            self.canary_verified_arms.borrow_mut().insert(key);
        } else {
            self.canary_verified_arms.borrow_mut().remove(&key);
        }
    }

    /// True when this run already verified the kind's canary on
    /// the arm: the joined driver pass marks it, so the stage's
    /// own pass does not re-read the same actions.
    pub(super) fn canary_arm_verified(
        &self,
        kind: ReviewActionKind,
        instance: &str,
        backend: &str,
    ) -> bool {
        self.canary_verified_arms.borrow().contains(&(
            kind.index(),
            instance.to_string(),
            backend.to_string(),
        ))
    }

    /// Install this run's live arms from the stage driver's
    /// enumeration: every (instance, backend) pair the scan
    /// names that carries credentials for that backend. An
    /// instance with no usable credentials on a backend has no
    /// live arm there — the stage driver skips that arm, so no
    /// run ever re-reads its canary — and an unscannable
    /// instance has no live arm on either backend. A
    /// canary action on a dropped arm is noted once per run: the
    /// kind no longer pauses on it, and the note names the arm
    /// so the retirement is visible. An arm whose client fails to
    /// build stays live here — the joined verification pass marks
    /// it unverifiable (see `verify_canary_on_scan`), so its
    /// canary neither consumes the slot nor pauses the kind.
    pub fn set_live_arms(&self, scan: &InstanceScan, queue: &ReviewQueue) {
        let mut live: HashSet<(String, String)> = HashSet::new();
        for instance in &scan.instances {
            if instance.obs_credentials.is_some() {
                live.insert((
                    instance.alias.clone(),
                    PullRequestBackend::Obs.as_str().to_string(),
                ));
            }
            if instance.gitea_credentials.is_some() {
                live.insert((
                    instance.alias.clone(),
                    PullRequestBackend::Gitea.as_str().to_string(),
                ));
            }
        }
        for kind in [
            ReviewActionKind::Comment,
            ReviewActionKind::RequestChanges,
            ReviewActionKind::FollowUp,
            ReviewActionKind::Accept,
        ] {
            // Unfiltered on purpose: see `canary_actions_unfiltered`.
            for action in self.canary_actions_unfiltered(kind, queue) {
                let key = (
                    kind.index(),
                    action.instance.clone(),
                    action.backend.clone(),
                );
                if !arm_is_live(Some(&live), &action.instance, &action.backend)
                    && !self
                        .direct_live_arms
                        .borrow()
                        .contains(&(action.instance.clone(), action.backend.clone()))
                    && self.retired_arms_noted.borrow_mut().insert(key)
                {
                    eprintln!(
                        "review queue: ignoring {} canary on retired arm {} ({}) — no arm runs there this run",
                        kind.name(),
                        action.instance,
                        action.backend
                    );
                }
            }
        }
        *self.live_arms.borrow_mut() = Some(live);
    }

    /// Register the direct-forge arms beside the geectl live
    /// set on the same shared budget.
    pub fn add_live_arms(&self, arms: &[(String, String)]) {
        self.direct_live_arms
            .borrow_mut()
            .extend(arms.iter().cloned());
    }

    /// The effective live set: the geectl enumeration unioned
    /// with the registered direct arms. None (every arm
    /// counts) only when no geectl driver installed a set and
    /// no direct arm registered.
    fn effective_live_arms(&self) -> Option<HashSet<(String, String)>> {
        let direct = self.direct_live_arms.borrow();
        match self.live_arms.borrow().as_ref() {
            Some(live) => {
                let mut set = live.clone();
                set.extend(direct.iter().cloned());
                Some(set)
            }
            None if direct.is_empty() => None,
            None => Some(direct.clone()),
        }
    }

    /// Mark one arm as unable to verify this run: its client
    /// failed to build, so no verification pass can re-read its
    /// canary. The joined pass calls this for every arm whose
    /// client failed to build (see `verify_canary_on_scan`); the
    /// gate then treats the arm like one this run does not enumerate.
    pub(crate) fn mark_arm_unverifiable(&self, instance: &str, backend: &str) {
        self.unverifiable_arms
            .borrow_mut()
            .insert((instance.to_string(), backend.to_string()));
    }

    /// The kind's canary this UTC day: the first `canary_size`
    /// actions of the kind on arms this run enumerates, earliest
    /// first. An unparsable timestamp sorts earliest, so an
    /// action with no usable time is in the canary rather than
    /// past it. Same-second actions order by the record's
    /// position in the queue and the action's position in that
    /// record's history — the queue's insertion order, the
    /// closest the history carries to landing order — never by
    /// the reference string. Empty when the canary size is zero
    /// or no action of the kind landed today.
    pub(crate) fn canary_actions(
        &self,
        kind: ReviewActionKind,
        queue: &ReviewQueue,
    ) -> Vec<CanaryAction> {
        self.take_canary_actions(self.canary_candidates(kind, queue))
    }

    /// The first `canary_size` actions from a candidate list,
    /// earliest first; empty when the canary size is zero.
    fn take_canary_actions(
        &self,
        mut actions: Vec<(u64, usize, usize, CanaryAction)>,
    ) -> Vec<CanaryAction> {
        if self.canary_size == 0 {
            return Vec::new();
        }
        actions.truncate(self.canary_size);
        actions
            .into_iter()
            .map(|(_, _, _, action)| action)
            .collect()
    }

    /// The kind's canary this UTC day without the live-arm
    /// filter: the first `canary_size` actions of the kind,
    /// earliest first, whatever arm holds them. The retired-note
    /// loop in `set_live_arms` reads this, not `canary_actions`:
    /// the filtered window hides an action on an arm in neither
    /// the old nor the new live set, so on a repeat call it would
    /// miss its one-per-run note. The gate never reads this: its
    /// window stays live-only, so a retired arm's action never
    /// consumes the canary slot.
    fn canary_actions_unfiltered(
        &self,
        kind: ReviewActionKind,
        queue: &ReviewQueue,
    ) -> Vec<CanaryAction> {
        self.take_canary_actions(self.canary_candidates_filtered(kind, queue, false))
    }

    /// The kind's canary candidates this UTC day: its actions on
    /// arms this run enumerates, earliest first, before the
    /// canary size truncates them. A retired arm's action never
    /// consumes the canary slot: the window is chosen over live
    /// actions, so the live arm's first action is the canary. An
    /// arm whose client failed to build drops out the same way.
    /// Without an installed live set every arm counts, like
    /// before.
    fn canary_candidates(
        &self,
        kind: ReviewActionKind,
        queue: &ReviewQueue,
    ) -> Vec<(u64, usize, usize, CanaryAction)> {
        self.canary_candidates_filtered(kind, queue, true)
    }

    /// The kind's canary candidates this UTC day, with or without
    /// the live-arm filter: the gate reads them filtered, so a
    /// retired arm's action — and an arm whose client failed to
    /// build — never consumes the canary slot; the retired-note
    /// loop reads them unfiltered, so an action on an arm in
    /// neither live set still gets its one-per-run note.
    fn canary_candidates_filtered(
        &self,
        kind: ReviewActionKind,
        queue: &ReviewQueue,
        filter_live: bool,
    ) -> Vec<(u64, usize, usize, CanaryAction)> {
        let mut actions: Vec<(u64, usize, usize, CanaryAction)> = Vec::new();
        for (position, index, record, action) in self.today_actions(queue) {
            if action.action != kind.name() {
                continue;
            }
            // A planned shadow action never landed: it counts
            // toward caps, never toward the canary.
            if ReviewQueue::is_planned_action_id(&action.id) {
                continue;
            }
            if filter_live {
                let live = self.effective_live_arms();
                if !arm_is_live(live.as_ref(), &record.instance, &record.backend) {
                    continue;
                }
                // An arm whose client failed to build cannot verify
                // this run: its action neither consumes the canary
                // slot nor pauses the kind (see
                // `mark_arm_unverifiable`).
                if self
                    .unverifiable_arms
                    .borrow()
                    .contains(&(record.instance.clone(), record.backend.clone()))
                {
                    continue;
                }
            }
            actions.push((
                action.at.parse::<u64>().unwrap_or(0),
                position,
                index,
                CanaryAction {
                    instance: record.instance.clone(),
                    reference: record.reference.clone(),
                    backend: record.backend.clone(),
                    id: action.id.clone(),
                    fingerprint: action.fingerprint.clone(),
                },
            ));
        }
        actions.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        actions
    }

    fn from_config_with_delay(config: &Config, delay_ms: u64) -> Self {
        ActionBudget {
            per_run_limit: config.max_review_actions_per_run.map(|cap| cap as usize),
            per_day_limit: config.max_review_actions_per_day.map(|cap| cap as usize),
            per_kind_run_limits: [
                ReviewActionKind::Comment.run_cap(config),
                ReviewActionKind::RequestChanges.run_cap(config),
                ReviewActionKind::FollowUp.run_cap(config),
                ReviewActionKind::Accept.run_cap(config),
            ],
            per_kind_day_limits: [
                ReviewActionKind::Comment.day_cap(config),
                ReviewActionKind::RequestChanges.day_cap(config),
                ReviewActionKind::FollowUp.day_cap(config),
                ReviewActionKind::Accept.day_cap(config),
            ],
            canary_size: config.review_canary_size as usize,
            delay_ms,
            used_this_run: std::cell::Cell::new(0),
            used_this_run_by_kind: [
                std::cell::Cell::new(0),
                std::cell::Cell::new(0),
                std::cell::Cell::new(0),
                std::cell::Cell::new(0),
            ],
            consecutive_failures: std::cell::Cell::new(0),
            canary_verified_arms: std::cell::RefCell::new(HashSet::new()),
            live_arms: std::cell::RefCell::new(None),
            direct_live_arms: std::cell::RefCell::new(HashSet::new()),
            retired_arms_noted: std::cell::RefCell::new(HashSet::new()),
            unverifiable_arms: std::cell::RefCell::new(HashSet::new()),
        }
    }

    /// True when another action of `kind` may be spent: no cap
    /// binds it (`cap_hit_reason` returns None) and the kind's
    /// canary — the first `canary_size` actions of the kind per
    /// UTC day — already verified this run (see
    /// `canary_pending`). The per-day counts come from the
    /// queue's action history, this UTC day; an unparsable
    /// timestamp counts as today's, so the cap fails closed,
    /// like the retention rule keeps unparsable `updated_at`.
    pub fn can_spend(&self, kind: ReviewActionKind, queue: &ReviewQueue) -> bool {
        self.gate(kind, queue).is_none()
    }

    /// The cap-then-canary gate for one more action of `kind`: a
    /// binding cap stops it first, then a pending canary. None
    /// when the action may be spent. The same two checks
    /// `can_spend` answers, in the same order, so a cap-hit never
    /// pays for a canary history read.
    pub fn gate(&self, kind: ReviewActionKind, queue: &ReviewQueue) -> Option<GateHit> {
        if let Some(reason) = self.cap_hit_reason(kind, queue) {
            return Some(GateHit::Cap(reason));
        }
        if self.canary_pending(kind, queue) {
            return Some(GateHit::CanaryPending);
        }
        None
    }

    /// The reason another action of `kind` may not be spent, or
    /// None when the budget still has room: the kind's per-run
    /// cap, then the total per-run cap — both cheap in-run
    /// counters, checked before the history read — then the
    /// kind's per-day cap, then the total per-day cap. The kind
    /// is what the stage acts on, so its bound is the actionable
    /// reason when several bind at once, except the total run
    /// cap: it precedes the day caps because it costs no scan,
    /// so when it and a kind day cap bind together the run
    /// reason wins. The stage records this reason with the skip,
    /// so a cap-hit names the bound that stopped it.
    /// The canary is not a cap: a pending canary leaves the
    /// reason None while `can_spend` is false, so the stage
    /// skips the record as canary_stopped through the canary
    /// check instead of counting a cap-hit. The adoption
    /// deferral is separate — the canary gate before the
    /// lock, which never records an adoption while the canary
    /// is pending.
    pub fn cap_hit_reason(
        &self,
        kind: ReviewActionKind,
        queue: &ReviewQueue,
    ) -> Option<&'static str> {
        if cap_reached(
            self.per_kind_run_limits[kind.index()],
            self.used_this_run_by_kind[kind.index()].get(),
        ) {
            return Some(match kind {
                ReviewActionKind::Comment => "comment cap reached (per run)",
                ReviewActionKind::RequestChanges => "request-changes cap reached (per run)",
                ReviewActionKind::FollowUp => "follow-up cap reached (per run)",
                ReviewActionKind::Accept => "accept cap reached (per run)",
            });
        }
        if cap_reached(self.per_run_limit, self.used_this_run.get()) {
            return Some("review action budget exhausted (per run)");
        }
        let (today, by_kind) = self.today_counts(queue);
        if cap_reached(
            self.per_kind_day_limits[kind.index()],
            by_kind[kind.index()],
        ) {
            return Some(match kind {
                ReviewActionKind::Comment => "comment cap reached (per day)",
                ReviewActionKind::RequestChanges => "request-changes cap reached (per day)",
                ReviewActionKind::FollowUp => "follow-up cap reached (per day)",
                ReviewActionKind::Accept => "accept cap reached (per day)",
            });
        }
        if cap_reached(self.per_day_limit, today) {
            return Some("review action budget exhausted (per day)");
        }
        None
    }

    /// The per-run cap for `kind` actions (from config);
    /// `None` means unlimited.
    pub fn per_kind_run_limit(&self, kind: ReviewActionKind) -> Option<usize> {
        self.per_kind_run_limits[kind.index()]
    }

    /// The per-day cap for `kind` actions (from config);
    /// `None` means unlimited.
    pub fn per_kind_day_limit(&self, kind: ReviewActionKind) -> Option<usize> {
        self.per_kind_day_limits[kind.index()]
    }

    /// The total per-run cap for all kinds together (from config);
    /// `None` means unlimited.
    pub fn per_run_limit(&self) -> Option<usize> {
        self.per_run_limit
    }

    /// The total per-day cap for all kinds together (from config);
    /// `None` means unlimited.
    pub fn per_day_limit(&self) -> Option<usize> {
        self.per_day_limit
    }

    /// Actions of `kind` spent this run so far.
    pub(crate) fn used_this_run(&self, kind: ReviewActionKind) -> usize {
        self.used_this_run_by_kind[kind.index()].get()
    }

    /// Record a spent action of `kind` (a posted comment,
    /// request-changes review, or follow-up write): the per-run
    /// total and the kind's per-run count grow, and the failure
    /// streak resets.
    pub fn spend(&self, kind: ReviewActionKind) {
        self.used_this_run.set(self.used_this_run.get() + 1);
        let used_kind = &self.used_this_run_by_kind[kind.index()];
        used_kind.set(used_kind.get() + 1);
        self.consecutive_failures.set(0);
    }

    /// Record a failed action. True when the failure streak hit
    /// the threshold: the arm stops, so a broken forge or a
    /// systematic refusal does not burn the run on retries.
    pub fn note_failed(&self) -> bool {
        let failures = self.consecutive_failures.get() + 1;
        self.consecutive_failures.set(failures);
        failures >= MAX_CONSECUTIVE_ACTION_FAILURES
    }

    /// Sleep the pacing delay before the next post. A no-op when
    /// the delay is zero (tests).
    pub fn pace(&self) {
        if self.delay_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(self.delay_ms));
        }
    }
}

impl Default for ActionBudget {
    fn default() -> Self {
        Self::new()
    }
}
