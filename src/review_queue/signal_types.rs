//! The signal snapshot types: the confidence signals read for one
//! review record (build, review, diff, validator, author, package
//! and server state), stored as JSON on the record, and the review
//! queue error type. The parent module owns the readers that fill
//! the snapshot and the ruleset that classifies it; tests stay in
//! the parent.

use super::ObsStampInputs;
use crate::queue::now_iso;
use serde::{Deserialize, Serialize};

/// The signal snapshot: the confidence signals read for one
/// review record, stored as JSON on the record. Report-only: the
/// snapshot describes the submission; it changes no review state and
/// files nothing. A failed read is never green: the failing signal
/// reads `unknown` and the failure is named in `read_errors`, so the
/// item goes to the human tier instead of being silently
/// skipped. Unknown fields default on load, like the record itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalSnapshot {
    /// When the signals were read (epoch seconds, like `updated_at`).
    #[serde(default)]
    pub read_at: String,
    /// The per-run freshness token of the refresh that read this
    /// snapshot (see `refresh_signals`): classification only
    /// trusts a snapshot whose token matches the current run, so
    /// a failed refresh can never hand an old clean snapshot to
    /// the ruleset. Empty for snapshots written before the token
    /// existed.
    #[serde(default)]
    pub freshness: String,
    /// The target repository and branch the signals were read for
    /// (the PR's target at read time): refresh re-checks the watch
    /// scope from these before storing, so a retargeted PR stops
    /// refreshing instead of carrying stale in-scope signals.
    /// Empty for snapshots written before they were recorded.
    #[serde(default)]
    pub target_repository: String,
    #[serde(default)]
    pub target_branch: Option<String>,
    #[serde(default)]
    pub build: BuildSignal,
    #[serde(default)]
    pub review: ReviewSignal,
    #[serde(default)]
    pub diff: DiffSignal,
    #[serde(default)]
    pub author: AuthorSignal,
    #[serde(default)]
    pub package: PackageSignal,
    #[serde(default)]
    pub server: ServerSignal,
    /// The validator signal: the validator registry run over the
    /// submission's file sets. `status` is `clean` | `warnings` |
    /// `errors` | `unknown` | `not-applicable`. Unknown for snapshots
    /// written before the signal existed, so an unread check never
    /// reads as clean; `not-applicable` for records the validator
    /// never runs over (Gitea).
    #[serde(default)]
    pub validator: ValidatorSignal,
    /// Signal reads that failed, in the form `signal: error`.
    #[serde(default)]
    pub read_errors: Vec<String>,
    /// The OBS stamp-key inputs held at this refresh (see
    /// `ObsStampInputs`), or None when they are not held: a
    /// Gitea record, a failed or refused capture, or a snapshot
    /// written before inputs were held. The router re-derives the
    /// OBS key from these and defers the record when they are
    /// absent or the key differs — never a faked re-derivation.
    /// Blanked from the classification fingerprint (see
    /// `scrubbed_snapshot`): the held inputs refresh every cycle,
    /// and the fingerprint is the classification identity, not
    /// the routing check.
    #[serde(default)]
    pub stamp_inputs: Option<ObsStampInputs>,
    /// How many actions the OBS request carries. One for a
    /// single-action request and for snapshots written before
    /// multi-action reads existed; a multi-action snapshot
    /// carries its per-action diff bindings below, and
    /// classification refuses auto-acts on a multi-action
    /// snapshot without them.
    #[serde(
        default = "default_action_count",
        skip_serializing_if = "is_single_action"
    )]
    pub action_count: usize,
    /// The per-action diff bindings of a multi-action OBS
    /// request, in server order: each action's source and
    /// target repositories with the exact srcmd5s its diff
    /// was computed from and against. Empty for a
    /// single-action request. The comment and
    /// request-changes arms re-read the per-action diffs
    /// before acting and skip when any binding moved, so an
    /// auto-act never lands on a target revision the signals
    /// did not judge.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_diffs: Vec<ActionDiffBinding>,
    /// Every action's target repository, in server order,
    /// preserved even when the snapshot is unknown (a failed
    /// per-action diff read, a mixed-action request): the
    /// gate indexes a record under every package it targets,
    /// so an unknown multi-action snapshot never hides a
    /// later action's package behind the bound one. Empty
    /// for snapshots written before this field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_targets: Vec<String>,
}

fn default_action_count() -> usize {
    1
}

fn is_single_action(count: &usize) -> bool {
    *count <= 1
}

/// One action's diff binding: the endpoints its per-action
/// diff names, with the exact source and target srcmd5s the
/// diff was computed from and against. A target srcmd5 is
/// `None` only for a brand-new target package, where the
/// diff renders no old side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionDiffBinding {
    pub source_repository: String,
    #[serde(default)]
    pub source_srcmd5: Option<String>,
    pub target_repository: String,
    #[serde(default)]
    pub target_srcmd5: Option<String>,
}

impl SignalSnapshot {
    /// A snapshot where every signal is unknown: used when the
    /// record cannot be read at all (its ref does not parse, or the
    /// `show` fails). The failures are named, never silent.
    pub fn unknown(read_errors: Vec<String>) -> Self {
        SignalSnapshot {
            read_at: now_iso(),
            freshness: String::new(),
            target_repository: String::new(),
            target_branch: None,
            build: BuildSignal::unknown(None),
            review: ReviewSignal::unknown(None),
            diff: DiffSignal::unknown(None),
            author: AuthorSignal {
                author: String::new(),
                is_own_filing: None,
                is_package_maintainer: None,
                first_time_submitter: None,
            },
            package: PackageSignal {
                package: String::new(),
                is_excluded: None,
                is_core: None,
                is_security: None,
                cve_ids: Vec::new(),
            },
            server: ServerSignal::unknown(),
            validator: ValidatorSignal::unknown(None),
            read_errors,
            stamp_inputs: None,
            action_count: 1,
            action_diffs: Vec::new(),
            action_targets: Vec::new(),
        }
    }
}

/// The build-status signal: the build of the request's current
/// sources, on Tumbleweed and Leap 16, x86_64 and aarch64. `status`
/// is `all_green` | `any_failed` | `building` | `unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSignal {
    #[serde(default = "default_unknown")]
    pub status: String,
    /// The per-cell build codes behind `status`, one per
    /// (repository, arch, flavor) cell the signal read.
    #[serde(default)]
    pub cells: Vec<BuildCell>,
    /// The target (devel) package's build status, same vocabulary
    /// as `status`: a failure the devel project already has is not
    /// the submitter's.
    #[serde(default = "default_unknown")]
    pub target_status: String,
    /// Why the target status is `unknown`, when it is: a failed
    /// target read is named here, never silent.
    #[serde(default)]
    pub target_reason: Option<String>,
    /// Why the status is `unknown`, when it is.
    #[serde(default)]
    pub reason: Option<String>,
}

impl BuildSignal {
    pub fn unknown(reason: Option<String>) -> Self {
        BuildSignal {
            status: "unknown".to_string(),
            cells: Vec::new(),
            target_status: "unknown".to_string(),
            target_reason: None,
            reason,
        }
    }
}

impl Default for BuildSignal {
    fn default() -> Self {
        Self::unknown(None)
    }
}

fn default_unknown() -> String {
    "unknown".to_string()
}

/// One (project, repository, arch, flavor) cell of the
/// build-status signal: the main package or one multibuild
/// flavor. The project is part of the cell identity:
/// `standard` is the Tumbleweed arm only in a Factory
/// project or in `openSUSE:Tumbleweed` itself; a home, devel
/// or subproject `standard` is its own repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildCell {
    /// The project the cell was read from. Empty for cells
    /// written before the field existed; an empty project
    /// earns no `standard`-as-Tumbleweed credit.
    #[serde(default)]
    pub project: String,
    pub repository: String,
    pub arch: String,
    /// The multibuild flavor identity: `""` for the main
    /// package, `":flavor"` for a flavor cell. Empty for cells
    /// written before the field existed.
    #[serde(default)]
    pub flavor: String,
    pub code: String,
    /// True when the cell is marked for re-scheduling: its state
    /// may already be stale, so a `succeeded` here is not green
    /// evidence. False for cells written before the flag existed.
    #[serde(default)]
    pub dirty: bool,
    /// The repository's own state (`published`, `broken`, ...):
    /// `published`, `unpublished`, `building` and `publishing`
    /// are settled evidence for the package code in the cell
    /// (the shared allowlist; building/publishing are aggregate
    /// activity from other packages); a `broken` or
    /// `excluded` repository is OBS-side state and carries no
    /// build evidence either way. Empty for cells written
    /// before the field existed, which is unsettled evidence.
    #[serde(default)]
    pub repository_code: String,
}

/// The review-state signal: the reviews on the submission.
/// `state` is `approved` | `changes_requested` | `asked_pending` |
/// `none` | `unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewSignal {
    #[serde(default = "default_unknown")]
    pub state: String,
    /// One entry per review, in server order.
    #[serde(default)]
    pub reviews: Vec<ReviewEntry>,
    /// The head commit the reviews were read at (the PR's source
    /// commit). Recorded for future use; the state does not
    /// re-check it, because no commit is carried on a
    /// review and approvals persist across pushes. None for
    /// snapshots written before the head was recorded.
    #[serde(default)]
    pub head_commit: Option<String>,
    /// Why the state is `unknown`, when it is.
    #[serde(default)]
    pub reason: Option<String>,
}

impl ReviewSignal {
    pub fn unknown(reason: Option<String>) -> Self {
        ReviewSignal {
            state: "unknown".to_string(),
            reviews: Vec::new(),
            head_commit: None,
            reason,
        }
    }
}

impl Default for ReviewSignal {
    fn default() -> Self {
        Self::unknown(None)
    }
}

/// One review on the submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewEntry {
    pub reviewer: String,
    pub state: String,
    /// When the review was given (the server timestamp, as geectl
    /// reads it). None for snapshots written before the field
    /// existed, or when the server carries none. Together with
    /// the reviewer, the review-event id, and the head commit the
    /// review was read at, this is the approval's event key (see
    /// the approval evidence on the record).
    #[serde(default)]
    pub when: Option<String>,
    /// The server-side review-event id (`ReviewOpinion.event_id`):
    /// the Gitea review id. None on OBS, whose reviews carry no
    /// id, and for snapshots written before the field existed.
    #[serde(default)]
    pub event_id: Option<i64>,
    /// The head the verdict was submitted against, when the
    /// source carries it (GitHub `commit_id`). None when the
    /// server sent none, or for snapshots written before the
    /// field existed. Absent fields stay absent on the wire: a
    /// legacy snapshot without the key must serialize without it,
    /// or the first re-serialization flips its fingerprint (see
    /// `classification_fingerprint`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_id: Option<String>,
}

/// One check's latest run on a record: the check name, the
/// publishing app, the collapsed per-run state, when it finished,
/// and the server-side run id. The mirror of `ReviewEntry` for
/// checks — a check is not a reviewer, so it carries its own
/// entry shape instead of reusing the reviewer field. The entry
/// is keyed by (name, publisher): the same name from two
/// publishers is two entries, never one hiding the other — and a
/// run with no publisher is its own entry, keyed by the run
/// itself, so two unknown publishers never collapse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckEntry {
    pub name: String,
    /// The publishing app's slug (`github-actions`); empty for
    /// runs that carried no app, and for snapshots written
    /// before the field existed.
    #[serde(default)]
    pub app: String,
    pub state: String,
    /// When the run finished (the server timestamp). None for a
    /// run that has not finished, or when the server carries none.
    #[serde(default)]
    pub when: Option<String>,
    /// The server-side check-run id. None for snapshots written
    /// before the field existed.
    #[serde(default)]
    pub event_id: Option<i64>,
}

/// The diff-scope signal: what the submission changes, parsed from
/// the diff text (git-style or OBS plain text). `version_bump_only`
/// is true only when the diff touches nothing but the spec
/// (version/release lines) and the changelog (a new entry).
/// `trivial_only` is true only when the diff touches nothing but
/// the changelog (`.changes` files), names no CVE, changed no
/// tarball contents, and hit no parse cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSignal {
    /// The files the diff touches, in diff order.
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub spec_changed: bool,
    #[serde(default)]
    pub version_bump_only: bool,
    #[serde(default)]
    pub patches_changed: bool,
    /// Files the diff adds.
    #[serde(default)]
    pub new_files: Vec<String>,
    #[serde(default)]
    pub changelog_changed: bool,
    /// The new version, when the diff bumps the spec's `Version:`.
    /// A diff adding several `Version:` lines (a multi-action
    /// request, several specs) carries the worst of them: a
    /// pre-release outranks a leading-v version, which outranks
    /// a clean one, so a clean first action cannot mask a later
    /// action's escalate rule.
    #[serde(default)]
    pub new_version: Option<String>,
    /// The CVE ids the added changelog lines name.
    #[serde(default)]
    pub cve_ids: Vec<String>,
    /// True when the diff changed tarball contents the parser
    /// skipped uninspected (a `++++++` tarball marker): the
    /// change is not just a version bump, and the skipped files
    /// are recorded here instead of silently dropped. False for
    /// snapshots written before the flag existed.
    #[serde(default)]
    pub tarball_changed: bool,
    /// True when the diff hit a parse cap (lines or files) and
    /// the tail went uninspected: the signal is a lower bound,
    /// never a clean bill. False for snapshots written before
    /// the flag existed.
    #[serde(default)]
    pub truncated: bool,
    /// True when the diff is trivial-only: it touches nothing but
    /// the changelog (`.changes` files), names no CVE, changed no
    /// tarball contents, and hit no parse cap. Derived in
    /// `parse_diff` from the same fields; a truncated diff is
    /// never trivial-only, since the uninspected tail may hold
    /// anything. False for snapshots written before the flag
    /// existed.
    #[serde(default)]
    pub trivial_only: bool,
    /// The bounded diff-text checks that fired, in fixed
    /// order: `patch-not-in-changes`,
    /// `changes-not-insertion-only`, `set-badness`,
    /// `check-weakened`, `patch-source-in-conditional`,
    /// `changelog-claim-unmatched`. Each is positive text
    /// evidence from the diff itself (added or removed lines,
    /// never parsed or executed); an empty list is no
    /// finding, not a clean bill — checks needing the full
    /// file set (patch declared vs applied, orphan sources,
    /// signature against the keyring) are the validator
    /// registry's, over the file sets it already reads.
    /// Empty for snapshots written before the field existed,
    /// and absent on the wire when empty so a legacy
    /// snapshot's fingerprint does not flip on re-serialize.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_checks: Vec<String>,
    /// Why the diff is empty, when it is (the diff could not be read).
    #[serde(default)]
    pub reason: Option<String>,
}

impl DiffSignal {
    pub fn unknown(reason: Option<String>) -> Self {
        DiffSignal {
            files: Vec::new(),
            spec_changed: false,
            version_bump_only: false,
            patches_changed: false,
            new_files: Vec::new(),
            changelog_changed: false,
            new_version: None,
            cve_ids: Vec::new(),
            tarball_changed: false,
            truncated: false,
            trivial_only: false,
            text_checks: Vec::new(),
            reason,
        }
    }
}

impl Default for DiffSignal {
    fn default() -> Self {
        Self::unknown(None)
    }
}
/// One validator finding: a registry rule's verdict on the
/// submission. `severity` is `error` | `warning`, the registry's
/// own vocabulary; `rule` is the registry rule id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorFinding {
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub message: String,
}

/// The validator signal: the validator registry run over the
/// submission's file sets. `status` is `clean` | `warnings` |
/// `errors` | `unknown` | `not-applicable`. The status comes from
/// the findings, in order: `unknown` when the run never happened
/// (the fetch failed or the run errored, named in `reason`),
/// `errors` when any finding is an error, `warnings` when any
/// finding is a warning (or has an unrecognized severity) and none
/// is an error, `clean` only when there are no findings at all.
/// `not-applicable` is not a run outcome at all: a record the
/// validator never runs over (Gitea) carries it, so it matches no
/// validator rule and falls through to the build rules. Skipped
/// rules never change the status on their own: a run that could
/// not run some rules still reports the status its findings
/// support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSignal {
    #[serde(default = "default_unknown")]
    pub status: String,
    /// The rule ids of the findings, in registry order,
    /// deduplicated.
    #[serde(default)]
    pub rules: Vec<String>,
    /// The findings, in registry order, for the record and for
    /// comment rendering.
    #[serde(default)]
    pub findings: Vec<ValidatorFinding>,
    /// The rules the run could not run, verbatim from the registry.
    #[serde(default)]
    pub skipped: Vec<String>,
    /// Why the status is `unknown`, when it is — never silent.
    #[serde(default)]
    pub reason: Option<String>,
    /// The expanded revisions the file sets were read at (the
    /// `srcmd5` the listings were pinned to). None when the
    /// corresponding side was not read.
    #[serde(default)]
    pub source_srcmd5: Option<String>,
    #[serde(default)]
    pub target_srcmd5: Option<String>,
}

impl ValidatorSignal {
    /// A signal for a run that never happened: the fetch failed
    /// or the run errored. The reason is named, never silent.
    pub fn unknown(reason: Option<String>) -> Self {
        ValidatorSignal {
            status: "unknown".to_string(),
            rules: Vec::new(),
            findings: Vec::new(),
            skipped: Vec::new(),
            reason,
            source_srcmd5: None,
            target_srcmd5: None,
        }
    }

    /// A signal for a run that never completed, keeping the
    /// stamps already read: the revisions are provenance even
    /// when the run failed after the listings were read.
    pub fn unknown_with_stamps(
        reason: Option<String>,
        source_srcmd5: Option<String>,
        target_srcmd5: Option<String>,
    ) -> Self {
        ValidatorSignal {
            status: "unknown".to_string(),
            rules: Vec::new(),
            findings: Vec::new(),
            skipped: Vec::new(),
            reason,
            source_srcmd5,
            target_srcmd5,
        }
    }

    /// A signal for a record the validator never runs over
    /// (Gitea): no run exists for it, so the status matches no
    /// validator rule and the record falls through to the build
    /// rules. Distinct from `unknown`, which is an OBS run that
    /// never graded and escalates for a human.
    pub fn not_applicable() -> Self {
        ValidatorSignal {
            status: "not-applicable".to_string(),
            rules: Vec::new(),
            findings: Vec::new(),
            skipped: Vec::new(),
            reason: None,
            source_srcmd5: None,
            target_srcmd5: None,
        }
    }

    /// A clean run: no findings. The stamps name the revisions
    /// the file sets were read at, when they were read.
    pub fn clean(source_srcmd5: Option<String>, target_srcmd5: Option<String>) -> Self {
        ValidatorSignal {
            status: "clean".to_string(),
            rules: Vec::new(),
            findings: Vec::new(),
            skipped: Vec::new(),
            reason: None,
            source_srcmd5,
            target_srcmd5,
        }
    }

    /// Build the signal from a registry run: the status is
    /// derived from the findings (errors dominate warnings,
    /// warnings dominate clean); `rules` carries the finding
    /// rule ids in order, deduplicated. Skipped rules are
    /// recorded but never change the status on their own. A
    /// finding with an unrecognized severity is fail-closed:
    /// it yields warnings, never clean — clean requires no
    /// findings at all.
    pub fn from_findings(
        findings: Vec<ValidatorFinding>,
        skipped: Vec<String>,
        source_srcmd5: Option<String>,
        target_srcmd5: Option<String>,
    ) -> Self {
        let status = if findings.iter().any(|f| f.severity == "error") {
            "errors"
        } else if !findings.is_empty() {
            // Warnings, and any finding with an unrecognized
            // severity: a finding is evidence something fired,
            // so it never reads as clean.
            "warnings"
        } else {
            "clean"
        }
        .to_string();
        let mut rules: Vec<String> = Vec::new();
        for finding in &findings {
            if !rules.contains(&finding.rule) {
                rules.push(finding.rule.clone());
            }
        }
        ValidatorSignal {
            status,
            rules,
            findings,
            skipped,
            reason: None,
            source_srcmd5,
            target_srcmd5,
        }
    }

    /// [`ValidatorSignal::from_findings`] with evidence the
    /// run could not judge (source-policy and unjudged-rule
    /// unknowns alike, named in the reason as recorded):
    /// a definite error still dominates and keeps its
    /// status, but clean and warnings never stand over
    /// unjudged evidence — the status is `unknown` with
    /// the unknowns as its reason, findings and recorded
    /// skips retained. An empty unknown list is exactly
    /// `from_findings`.
    pub fn from_findings_and_unknowns(
        findings: Vec<ValidatorFinding>,
        skipped: Vec<String>,
        unknowns: &[String],
        source_srcmd5: Option<String>,
        target_srcmd5: Option<String>,
    ) -> Self {
        let mut signal = Self::from_findings(findings, skipped, source_srcmd5, target_srcmd5);
        if !unknowns.is_empty() && signal.status != "errors" {
            signal.status = "unknown".to_string();
            signal.reason = Some(format!("unjudged: {}", unknowns.join("; ")));
        }
        signal
    }
}

impl Default for ValidatorSignal {
    fn default() -> Self {
        Self::unknown(None)
    }
}

/// The author-trust signal: the submission author. `is_own_filing`
/// is true for freshcrab's own filings (matched by `sr_id`).
/// `is_package_maintainer` is `Some` on the OBS arm (read via
/// geectl's `ObsClient::maintainers` for the target package) and
/// `None` on Gitea or when the read fails. `first_time_submitter`
/// is `None` (unknown): it needs the author's submission history,
/// which the signal readers do not read. The bools are `Option` so a failed
/// read is unknown, never a false claim.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorSignal {
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub is_own_filing: Option<bool>,
    #[serde(default)]
    pub is_package_maintainer: Option<bool>,
    #[serde(default)]
    pub first_time_submitter: Option<bool>,
}

/// The package-risk signal: the target package. `is_excluded` is
/// true for the config's exclusions (hand-maintained or special
/// packages). `is_core` is `None` (unknown): no core-package list
/// lives in the config. `is_security` is true when the submission
/// names CVE ids. The bools are `Option` so a failed read is
/// unknown, never a false claim.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSignal {
    #[serde(default)]
    pub package: String,
    #[serde(default)]
    pub is_excluded: Option<bool>,
    #[serde(default)]
    pub is_core: Option<bool>,
    #[serde(default)]
    pub is_security: Option<bool>,
    #[serde(default)]
    pub cve_ids: Vec<String>,
}

/// The server-state signal: the submission's state on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSignal {
    #[serde(default = "default_unknown")]
    pub status: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub mergeable: Option<bool>,
}

impl ServerSignal {
    pub fn unknown() -> Self {
        ServerSignal {
            status: "unknown".to_string(),
            draft: false,
            mergeable: None,
        }
    }
}

impl Default for ServerSignal {
    fn default() -> Self {
        Self::unknown()
    }
}

/// What kind of review-queue failure an error is, where a
/// caller must branch on it: a stale prepared action is a
/// conflict (409), everything else a bad request. Typed,
/// so editing the message text cannot change the status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewQueueErrorKind {
    Other,
    StalePrepared,
}

/// Error from review-queue operations.
#[derive(Debug)]
pub struct ReviewQueueError(pub String, pub ReviewQueueErrorKind);

impl std::fmt::Display for ReviewQueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "review queue error: {}", self.0)
    }
}

impl std::error::Error for ReviewQueueError {}

impl ReviewQueueError {
    pub fn new(message: String) -> Self {
        ReviewQueueError(message, ReviewQueueErrorKind::Other)
    }

    /// A stale prepared action: the revision no longer
    /// binds the standing preparation.
    pub fn stale_prepared(message: String) -> Self {
        ReviewQueueError(message, ReviewQueueErrorKind::StalePrepared)
    }

    pub fn is_stale_prepared(&self) -> bool {
        self.1 == ReviewQueueErrorKind::StalePrepared
    }

    /// True when this error is a ruleset load failure: the
    /// only errors `Ruleset::load` / `Ruleset::load_text`
    /// produce carry one of these two prefixes, and no other
    /// construction site uses them. The pipeline uses this to
    /// tell a stage that died on the ruleset (the published
    /// classification health degrades) from a stage that
    /// failed for its own reasons (the health stands).
    pub fn is_ruleset_load(&self) -> bool {
        self.0.starts_with("cannot read ruleset file") || self.0.starts_with("invalid ruleset file")
    }
}
