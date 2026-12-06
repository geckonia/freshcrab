//! Daemon pre-submit gates (issue #42): the packaging skill's
//! `gate.sh` check list and stamp semantics, reimplemented as
//! daemon-side checks recorded in the single queue store.
//!
//! What transfers is the check list and the exact-tree binding;
//! what does not transfer is the shell / `osc`-CLI / local-state
//! execution shape. The checks run in the daemon (the worker that
//! owns each check records its outcome here); this module defines
//! the checks, evaluates a run into a verdict, and records the
//! verdict against the entry's [`GateStamp`](crate::queue::GateStamp)
//! through the existing `QueueEntry` API (`record_gate_green`,
//! `record_gate_review`, `record_gate_build`, `record_gate_rpms`,
//! `drop_gate_stamp`) — it reimplements none of that. The queue
//! area owns all record fields; this module computes verdicts and
//! the daemon core wires them into the store.
//!
//! The check list is the skill's 16 red-able checks, in `gate.sh`
//! order — `target`, `tracked`, `skill-scripts`, `parse-surface`
//! (never red), `source_validator`, `download_files`, `rpmspec`,
//! `prep`, `spec-cleaner`, `changelog-validate`, `changes-guard`,
//! `changes-range` (note only), `build-summary`, `spec-notices`,
//! `spec-header`, `spec-comments`, `patch-tags`, `changes-entry`.
//! Two checks the old 18-check inventory carried are gone, and the
//! inventory is pinned to the merged skill state (skill PR #193
//! head `0e8a9cf`, re-derived from `gate.sh` there, not from the
//! `a6b1841` inventory): `changes-patches` left in #193 — the
//! patch-mention rule is now rule V4 (`PatchesMentionedInChangelog`)
//! of `geectl changelog validate`, judged by that leaf with target
//! args — and `source-binaries` left
//! in skill commit `69f0708` with the gate's `--rpms` flow: a
//! shipped prebuilt binary is refused by the RPM check over the
//! built RPMs, which is the stamp's separable RPM-check
//! sub-record, not a gate check.
//! A gate that ends UNKNOWN-not-red (host limits: `rpmspec` and
//! `%prep` execute package code, so without an OS-enforced sandbox
//! on the host they end UNKNOWN) surfaces as "not proven on this
//! host" and is never read as proven. Only a run in which every
//! red-able check passed is GREEN: a red-able check that ends
//! Unknown, Skipped, or Note — or that the run never recorded at
//! all — leaves the run NOT-PROVEN, just as `gate.sh` reddens a
//! skipped check instead of reading it green.
//!
//! The exact-tree gate is the named replacement gate for the Leap
//! `pool/` pull requests the reviewer queue currently leaves
//! human-reviewed: a pool PR opens only with a GREEN build + PASS
//! review for HEAD's exact tree and base, and the route opens or
//! updates a PR and never merges.
//!
//! The pool route trusts no stamp this module builds: there is no
//! pool-stamp record here, and [`pool_route`] persists nothing. The
//! daemon core must persist a pool-stamp record keyed by
//! [`pool_stamp_key`] before the route can be trusted —
//! `build_green` and `review_pass` are verdicts read from that
//! stamp, and a `true` not read from it is caller misuse (see
//! [`PoolGateInput`]). Until the core owns that record, the route
//! is a pure routing decision over caller-supplied verdicts, not
//! proof the tree is proven.

use crate::queue::QueueEntry;
use std::collections::BTreeMap;

/// One pre-submit check, by the skill's spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateCheck {
    /// The target is a real target (Factory / Leap).
    Target,
    /// The package is tracked (in scope, not excluded).
    Tracked,
    /// The skill scripts the run needs are present and pinned.
    SkillScripts,
    /// The source validator passes on the sources.
    SourceValidator,
    /// The download_files service output is sound.
    DownloadFiles,
    /// `rpmspec` parses the spec (runs package code: sandboxed, or
    /// UNKNOWN on a host without a sandbox).
    Rpmspec,
    /// `%prep` runs (runs package code: sandboxed, or UNKNOWN on a
    /// host without a sandbox).
    Prep,
    /// spec-cleaner in full mode is clean.
    SpecCleaner,
    /// The `.changes` entries validate (`geectl changelog validate`).
    ChangelogValidate,
    /// The `.changes` guard (one entry per SR, net change) passes.
    ChangesGuard,
    /// The build summary is clean (only with a build log).
    BuildSummary,
    /// The spec notices (rpmlint notices in the spec) are sound.
    SpecNotices,
    /// The spec header is sound.
    SpecHeader,
    /// The spec comments are sound.
    SpecComments,
    /// The patch tags are sound.
    PatchTags,
    /// The `.changes` entry describes the net change.
    ChangesEntry,
    /// The parse surface (always rc 0, never red).
    ParseSurface,
    /// The changes range (a note, never red).
    ChangesRange,
}

impl GateCheck {
    /// The skill's spelling of the check.
    pub fn name(&self) -> &'static str {
        match self {
            GateCheck::Target => "target",
            GateCheck::Tracked => "tracked",
            GateCheck::SkillScripts => "skill-scripts",
            GateCheck::SourceValidator => "source_validator",
            GateCheck::DownloadFiles => "download_files",
            GateCheck::Rpmspec => "rpmspec",
            GateCheck::Prep => "prep",
            GateCheck::SpecCleaner => "spec-cleaner",
            GateCheck::ChangelogValidate => "changelog-validate",
            GateCheck::ChangesGuard => "changes-guard",
            GateCheck::BuildSummary => "build-summary",
            GateCheck::SpecNotices => "spec-notices",
            GateCheck::SpecHeader => "spec-header",
            GateCheck::SpecComments => "spec-comments",
            GateCheck::PatchTags => "patch-tags",
            GateCheck::ChangesEntry => "changes-entry",
            GateCheck::ParseSurface => "parse-surface",
            GateCheck::ChangesRange => "changes-range",
        }
    }

    /// True when the check can turn a run RED: the 16 checks. The
    /// other two never redden a run — `parse-surface` always
    /// passes, `changes-range` is a note only.
    pub fn is_red_able(&self) -> bool {
        !matches!(self, GateCheck::ParseSurface | GateCheck::ChangesRange)
    }

    /// The full check list, in the skill's (`gate.sh`) order:
    /// `parse-surface` runs 4th, right after `skill-scripts`, and
    /// `changes-range` runs as a note right after `changes-guard`.
    pub fn all() -> Vec<GateCheck> {
        vec![
            GateCheck::Target,
            GateCheck::Tracked,
            GateCheck::SkillScripts,
            GateCheck::ParseSurface,
            GateCheck::SourceValidator,
            GateCheck::DownloadFiles,
            GateCheck::Rpmspec,
            GateCheck::Prep,
            GateCheck::SpecCleaner,
            GateCheck::ChangelogValidate,
            GateCheck::ChangesGuard,
            GateCheck::ChangesRange,
            GateCheck::BuildSummary,
            GateCheck::SpecNotices,
            GateCheck::SpecHeader,
            GateCheck::SpecComments,
            GateCheck::PatchTags,
            GateCheck::ChangesEntry,
        ]
    }
}

/// The outcome of one check in a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// The check passed.
    Pass,
    /// The check failed: the run is RED. Only a red-able check may
    /// report this — a Fail on `parse-surface` or `changes-range`
    /// is caller misuse and still reddens the run (fail-closed).
    Fail { reason: String },
    /// The check could not be proven on this host (host limits:
    /// no sandbox for `rpmspec` / `%prep`). UNKNOWN, not red — but
    /// the run is not GREEN either: it is not proven on this host.
    Unknown { reason: String },
    /// An informational note: never red, never proof.
    Note { detail: String },
    /// The check did not apply (e.g. `build-summary` without a
    /// build log). Never red, never proof.
    Skipped { reason: String },
}

impl CheckOutcome {
    /// True when the outcome fails the check.
    pub fn is_fail(&self) -> bool {
        matches!(self, CheckOutcome::Fail { .. })
    }

    /// True when the check could not be proven on this host.
    pub fn is_unknown(&self) -> bool {
        matches!(self, CheckOutcome::Unknown { .. })
    }
}

/// The verdict of a gate run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateVerdict {
    /// Every red-able check passed and nothing is unknown: the tree
    /// is proven.
    Green,
    /// At least one check failed, naming the failed checks.
    Red { failed: Vec<GateCheck> },
    /// No check failed, but at least one red-able check is not
    /// proven — unknown, skipped, noted, or missing from the run —
    /// naming them: "not proven on this host", never read as
    /// proven.
    NotProven { unproven: Vec<GateCheck> },
}

impl GateVerdict {
    /// True only for GREEN: the tree is proven. A NotProven run is
    /// never proven, however few checks are unproven.
    pub fn is_proven(&self) -> bool {
        matches!(self, GateVerdict::Green)
    }

    /// The verdict line spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            GateVerdict::Green => "GREEN",
            GateVerdict::Red { .. } => "RED",
            GateVerdict::NotProven { .. } => "NOT-PROVEN",
        }
    }
}

/// One gate run: the per-check outcomes and the verdict they give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRun {
    /// The per-check outcomes, in check order.
    pub results: Vec<(GateCheck, CheckOutcome)>,
    /// The verdict the outcomes give.
    pub verdict: GateVerdict,
}

impl GateRun {
    /// The checks that are not proven, by name — the "not proven
    /// on this host" list for the verdict line: the run's
    /// `NotProven` checks, in check order (an empty list unless the
    /// verdict is NOT-PROVEN).
    pub fn unproven_checks(&self) -> Vec<&'static str> {
        match &self.verdict {
            GateVerdict::NotProven { unproven } => {
                unproven.iter().map(|check| check.name()).collect()
            }
            _ => Vec::new(),
        }
    }

    /// The checks that failed, by name.
    pub fn failed_checks(&self) -> Vec<&'static str> {
        self.results
            .iter()
            .filter(|(_, outcome)| outcome.is_fail())
            .map(|(check, _)| check.name())
            .collect()
    }
}

/// Evaluate a run's per-check outcomes into a verdict. Any Fail
/// reddens the run (fail-closed: a Fail on a never-red check
/// reddens it too). Otherwise the run is GREEN only when every
/// red-able check is present and passed: a red-able check that ends
/// Unknown, Skipped, or Note — or that the run never recorded at
/// all — leaves it NOT-PROVEN, naming the checks that are not
/// proven. Notes and skips on the two never-red checks
/// (`parse-surface`, `changes-range`) never redden a run and never
/// prove it. A duplicated check is malformed input — the run
/// records each check once, and the completeness check below reads
/// the first match, so a duplicated check would make the verdict
/// depend on which copy came first: divergent copies `[(Target,
/// Pass), (Target, Unknown)]` would read GREEN on an unproven
/// tree. The guard keys on the check alone, whatever the outcomes,
/// and fails closed to NOT-PROVEN, naming the duplicated checks,
/// never GREEN.
pub fn evaluate_gate(results: Vec<(GateCheck, CheckOutcome)>) -> GateRun {
    // A duplicated check is malformed input, not two recordings:
    // fail closed before the Fail scan, so a duplicated check is
    // NOT-PROVEN even when the duplicated outcome is a Fail. The
    // guard keys on the check alone: divergent copies with
    // different outcomes are still one check recorded twice.
    let mut seen: Vec<GateCheck> = Vec::new();
    let mut duplicated: Vec<GateCheck> = Vec::new();
    for (check, _) in &results {
        if seen.contains(check) {
            if !duplicated.contains(check) {
                duplicated.push(*check);
            }
        } else {
            seen.push(*check);
        }
    }
    if !duplicated.is_empty() {
        return GateRun {
            results,
            verdict: GateVerdict::NotProven {
                unproven: duplicated,
            },
        };
    }
    let failed: Vec<GateCheck> = results
        .iter()
        .filter(|(_, outcome)| outcome.is_fail())
        .map(|(check, _)| *check)
        .collect();
    if !failed.is_empty() {
        return GateRun {
            results,
            verdict: GateVerdict::Red { failed },
        };
    }
    // Completeness: the full red-able set must be present and
    // passed. A missing check proves nothing — an empty run, or a
    // run that never recorded a check, is NOT-PROVEN, never GREEN.
    let unproven: Vec<GateCheck> = GateCheck::all()
        .into_iter()
        .filter(|check| check.is_red_able())
        .filter(|check| {
            !matches!(
                results.iter().find(|(c, _)| c == check),
                Some((_, CheckOutcome::Pass))
            )
        })
        .collect();
    if !unproven.is_empty() {
        return GateRun {
            results,
            verdict: GateVerdict::NotProven { unproven },
        };
    }
    GateRun {
        results,
        verdict: GateVerdict::Green,
    }
}

/// What a gate run did to an entry's stamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateRecord {
    /// The run was GREEN: the tree is stamped.
    Stamped,
    /// The run was RED: the stamp is dropped.
    Dropped,
    /// The run left the stamp untouched: not proven (never stamped
    /// GREEN, never deleted), or a GREEN run over a tree with
    /// nothing tracked.
    LeftUntouched,
}

/// Record a gate run against an entry, through the existing
/// `QueueEntry` stamp API. GREEN stamps the exact tree;
/// RED drops the stamp; NOT-PROVEN leaves it untouched — an
/// unproven run is not a verdict on the tree, so it neither
/// stamps nor deletes.
pub fn record_gate_run(
    entry: &mut QueueEntry,
    files: BTreeMap<String, String>,
    run: &GateRun,
) -> GateRecord {
    match &run.verdict {
        GateVerdict::Green => {
            if entry.record_gate_green(files) {
                GateRecord::Stamped
            } else {
                GateRecord::LeftUntouched
            }
        }
        GateVerdict::Red { .. } => {
            if entry.drop_gate_stamp() {
                GateRecord::Dropped
            } else {
                GateRecord::LeftUntouched
            }
        }
        GateVerdict::NotProven { .. } => GateRecord::LeftUntouched,
    }
}

/// Why a pool PR may not open: the skill's refusal set, plus the
/// no-double-filing refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolRefusal {
    /// The worktree is dirty.
    DirtyWorktree,
    /// HEAD is detached.
    DetachedHead,
    /// LFS objects are unsmudged.
    UnsmudgedLfs,
    /// The clone lives under /tmp.
    CloneUnderTmp,
    /// HEAD is not on top of `origin/<base>`.
    HeadNotOnBase,
    /// HEAD is stacked on more than one of your open PRs.
    HeadStackedOnMultiplePrs,
    /// The host architecture is one the PR project does not build.
    HostArchNotBuilt,
    /// Someone else already has an open PR on the base.
    OtherOpenPrOnBase,
    /// You already have two open PRs on the base.
    TwoOwnOpenPrs,
}

impl PoolRefusal {
    /// The refusal, as the gate reports it.
    pub fn as_str(&self) -> &'static str {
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
/// for this tree and base — the caller reads them from the stamp
/// the daemon core persists in the single store (the queue area
/// owns the record fields) and [`pool_route`] persists nothing
/// itself. A `true` that was not read from that stamp is caller
/// misuse: the route would open a PR on an unproven tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolGateInput {
    /// HEAD's exact tree hash.
    pub tree: String,
    /// The base (a `leap-16.x` base).
    pub base: String,
    /// True when HEAD's exact tree has a GREEN build for this base.
    pub build_green: bool,
    /// True when HEAD's exact tree has a PASS review for this base.
    pub review_pass: bool,
    /// True when one of your PRs is already open on the base (so
    /// the route updates it instead of opening a new one).
    pub own_open_pr_on_base: bool,
    /// The refusals found (empty when none).
    pub refusals: Vec<PoolRefusal>,
}

impl PoolGateInput {
    /// The stamp key this route is bound to: [`pool_stamp_key`]
    /// over this input's tree and base.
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
    /// Update the already-open own PR on the base.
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

/// The stamp key for a pool gate: the full git tree hash plus the
/// base, `<tree>-<base>` — a different stamp scheme from the
/// `gate.sh` sha256-over-md5s key, not the same store.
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
/// [`PoolGateInput::stamp_key`]; the caller persists the stamp,
/// this function only routes on it.
pub fn pool_route(input: &PoolGateInput) -> PoolRoute {
    if !input.refusals.is_empty() {
        return PoolRoute::Refused {
            reasons: input.refusals.clone(),
        };
    }
    // An empty tree or base proves nothing: the stamp key is
    // `<tree>-<base>`, so a route on an empty half would open a PR
    // on verdicts read from no stamp at all. Fail closed.
    if input.tree.is_empty() || input.base.is_empty() || !input.build_green || !input.review_pass {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn all_pass() -> Vec<(GateCheck, CheckOutcome)> {
        GateCheck::all()
            .into_iter()
            .map(|check| (check, CheckOutcome::Pass))
            .collect()
    }

    fn with_outcome(
        results: &mut [(GateCheck, CheckOutcome)],
        check: GateCheck,
        outcome: CheckOutcome,
    ) {
        let position = results.iter().position(|(c, _)| *c == check).unwrap();
        results[position].1 = outcome;
    }

    #[test]
    fn all_pass_is_green_and_proven() {
        let run = evaluate_gate(all_pass());
        assert_eq!(run.verdict, GateVerdict::Green);
        assert!(run.verdict.is_proven());
        assert!(run.unproven_checks().is_empty());
        assert!(run.failed_checks().is_empty());
    }

    #[test]
    fn a_duplicated_pair_is_not_proven_never_green() {
        // A duplicated check is malformed input: the run records
        // each check once, so the evaluation fails closed to
        // NOT-PROVEN, naming the duplicated check — never GREEN,
        // whatever the duplicated outcome is.
        let mut results = all_pass();
        results.push((GateCheck::Target, CheckOutcome::Pass));
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::Target]
            }
        );
        assert!(!run.verdict.is_proven());
        // A divergent duplicate is malformed input too: the
        // first-match scan would otherwise read the Pass copy and
        // report GREEN on an unproven tree.
        let mut results = all_pass();
        results.push((
            GateCheck::Target,
            CheckOutcome::Unknown {
                reason: "not proven on this host".to_string(),
            },
        ));
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::Target]
            }
        );
        assert!(!run.verdict.is_proven());
        // A duplicated Fail pair is malformed input too: the run
        // is NOT-PROVEN rather than RED.
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::SpecCleaner,
            CheckOutcome::Fail {
                reason: "spec-cleaner output differs".to_string(),
            },
        );
        results.push((
            GateCheck::SpecCleaner,
            CheckOutcome::Fail {
                reason: "spec-cleaner output differs".to_string(),
            },
        ));
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::SpecCleaner]
            }
        );
    }

    #[test]
    fn one_fail_is_red() {
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::SpecCleaner,
            CheckOutcome::Fail {
                reason: "spec-cleaner output differs".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::Red {
                failed: vec![GateCheck::SpecCleaner]
            }
        );
        assert!(!run.verdict.is_proven());
        assert_eq!(run.failed_checks(), vec!["spec-cleaner"]);
    }

    #[test]
    fn unknown_is_not_proven_not_red() {
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::Rpmspec,
            CheckOutcome::Unknown {
                reason: "no sandbox on this host".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::Rpmspec]
            }
        );
        assert!(!run.verdict.is_proven());
        assert_eq!(run.unproven_checks(), vec!["rpmspec"]);
        assert!(run.failed_checks().is_empty());
    }

    #[test]
    fn fail_beats_unknown() {
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::Rpmspec,
            CheckOutcome::Unknown {
                reason: "no sandbox on this host".to_string(),
            },
        );
        with_outcome(
            &mut results,
            GateCheck::Prep,
            CheckOutcome::Fail {
                reason: "%prep failed".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert!(matches!(run.verdict, GateVerdict::Red { .. }));
    }

    #[test]
    fn note_on_a_never_red_check_stays_green() {
        // A note on changes-range is its normal outcome: it never
        // reddens a run, and with every red-able check passed the
        // run is GREEN.
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::ChangesRange,
            CheckOutcome::Note {
                detail: "3 entries".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(run.verdict, GateVerdict::Green);
    }

    #[test]
    fn skip_on_a_red_able_check_is_not_proven() {
        // A skip on a red-able check proves nothing: build-summary
        // without a build log leaves the run NOT-PROVEN, never
        // GREEN — gate.sh reddens a skipped check for the same
        // reason.
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::BuildSummary,
            CheckOutcome::Skipped {
                reason: "no build log".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::BuildSummary]
            }
        );
        assert!(!run.verdict.is_proven());
        assert_eq!(run.unproven_checks(), vec!["build-summary"]);
    }

    #[test]
    fn note_on_a_red_able_check_is_not_proven() {
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::SpecCleaner,
            CheckOutcome::Note {
                detail: "deviation named".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::SpecCleaner]
            }
        );
        assert!(!run.verdict.is_proven());
    }

    #[test]
    fn a_partial_run_is_not_proven_never_green() {
        // An empty run proves nothing, and neither does a run that
        // never recorded one red-able check.
        let run = evaluate_gate(Vec::new());
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: GateCheck::all()
                    .into_iter()
                    .filter(|c| c.is_red_able())
                    .collect()
            }
        );
        let mut results = all_pass();
        results.retain(|(c, _)| *c != GateCheck::Prep);
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::Prep]
            }
        );
        assert!(!run.verdict.is_proven());
    }

    #[test]
    fn fail_on_a_never_red_check_still_reddens() {
        // Fail-closed: a Fail outcome on parse-surface is caller
        // misuse, and the run must not read GREEN on it.
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::ParseSurface,
            CheckOutcome::Fail {
                reason: "caller error".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert!(matches!(run.verdict, GateVerdict::Red { .. }));
    }

    #[test]
    fn check_list_is_the_skills_sixteen_plus_two() {
        let all = GateCheck::all();
        assert_eq!(all.len(), 18);
        assert_eq!(all.iter().filter(|c| c.is_red_able()).count(), 16);
        assert!(!GateCheck::ParseSurface.is_red_able());
        assert!(!GateCheck::ChangesRange.is_red_able());
        // The order is gate.sh's: parse-surface runs 4th, right
        // after skill-scripts, and changes-range runs as a note
        // right after changes-guard.
        assert_eq!(all[3], GateCheck::ParseSurface);
        assert_eq!(all[9], GateCheck::ChangelogValidate);
        assert_eq!(
            all.iter()
                .position(|c| *c == GateCheck::ChangesRange)
                .unwrap(),
            all.iter()
                .position(|c| *c == GateCheck::ChangesGuard)
                .unwrap()
                + 1
        );
        // The two checks the old inventory carried are gone:
        // `changes-patches` is rule V4 of `changelog-validate`
        // now, and `source-binaries` left with the gate's --rpms
        // flow — neither name survives in the list.
        assert!(!all.iter().any(|c| c.name() == "changes-patches"));
        assert!(!all.iter().any(|c| c.name() == "source-binaries"));
    }

    fn gate_files() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "foo.spec".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
            (
                "foo.changes".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
        ])
    }

    #[test]
    fn record_green_stamps_red_drops_not_proven_leaves() {
        use crate::queue::QueueEntry;
        use crate::queue::UpdateKind;
        use crate::target::Target;
        let mut entry = QueueEntry::new(
            "foo",
            "1.0",
            "1.1",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let run = evaluate_gate(all_pass());
        assert_eq!(
            record_gate_run(&mut entry, gate_files(), &run),
            GateRecord::Stamped
        );
        assert!(entry.gate_stamp.is_some());

        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::Rpmspec,
            CheckOutcome::Unknown {
                reason: "no sandbox on this host".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            record_gate_run(&mut entry, gate_files(), &run),
            GateRecord::LeftUntouched
        );
        assert!(entry.gate_stamp.is_some());

        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::Target,
            CheckOutcome::Fail {
                reason: "bad target".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            record_gate_run(&mut entry, gate_files(), &run),
            GateRecord::Dropped
        );
        assert!(entry.gate_stamp.is_none());
    }

    #[test]
    fn pool_route_opens_updates_or_refuses() {
        let base = PoolGateInput {
            tree: "abc123".to_string(),
            base: "leap-16.0".to_string(),
            build_green: true,
            review_pass: true,
            own_open_pr_on_base: false,
            refusals: vec![],
        };
        assert_eq!(pool_route(&base), PoolRoute::Open);
        let update = PoolGateInput {
            own_open_pr_on_base: true,
            ..base.clone()
        };
        assert_eq!(pool_route(&update), PoolRoute::Update);
        let not_ready = PoolGateInput {
            review_pass: false,
            ..base.clone()
        };
        assert_eq!(
            pool_route(&not_ready),
            PoolRoute::NotReady {
                build_green: true,
                review_pass: false
            }
        );
        let refused = PoolGateInput {
            refusals: vec![PoolRefusal::DirtyWorktree],
            ..base.clone()
        };
        assert_eq!(
            pool_route(&refused),
            PoolRoute::Refused {
                reasons: vec![PoolRefusal::DirtyWorktree]
            }
        );
        // An empty tree or base proves nothing: the route fails
        // closed to NotReady even with GREEN build + PASS review.
        let empty_tree = PoolGateInput {
            tree: String::new(),
            ..base.clone()
        };
        assert_eq!(
            pool_route(&empty_tree),
            PoolRoute::NotReady {
                build_green: true,
                review_pass: true
            }
        );
        let empty_base = PoolGateInput {
            base: String::new(),
            ..base.clone()
        };
        assert_eq!(
            pool_route(&empty_base),
            PoolRoute::NotReady {
                build_green: true,
                review_pass: true
            }
        );
    }

    #[test]
    fn pool_stamp_key_is_tree_plus_base() {
        assert_eq!(pool_stamp_key("abc123", "leap-16.0"), "abc123-leap-16.0");
    }

    #[test]
    fn pool_gate_input_carries_its_stamp_key() {
        let input = PoolGateInput {
            tree: "abc123".to_string(),
            base: "leap-16.0".to_string(),
            build_green: true,
            review_pass: true,
            own_open_pr_on_base: false,
            refusals: vec![],
        };
        assert_eq!(input.stamp_key(), "abc123-leap-16.0");
    }
}
