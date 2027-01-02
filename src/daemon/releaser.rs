//! The autonomous releaser decision source: one bounded
//! pass per daemon cycle.
//!
//! The source is deliberately narrow. It reads the acting
//! login's own open single-action submit requests and, where
//! several stand for one target project and package, sources
//! a supersede decision for each older request in favour of
//! the newest. Accept, decline, and accept-staging stay
//! human decisions: the pass refuses every decision kind
//! except supersede before any forge contact, so no daemon
//! cycle can accept, decline, or merge anything. The other
//! kinds (rebuild and the staging-workflow decisions) stay
//! operator-sourced; no deterministic daemon trigger for
//! them is wired here.
//!
//! Every sourced decision runs the existing releaser path
//! ([`crate::releaser::run_decision`]): the configured
//! `releaser_mode` judged under the operating gate's caps,
//! the decision's required gates judged from forge reads,
//! and the outcome appended to the audit trail. Disabled
//! sources nothing and contacts no forge. A decision the
//! trail already records under the same mode is not recorded
//! again — a would-do or executed record stands for that
//! mode, and a refusal stands for a day — so an idle cycle
//! neither spams the trail nor re-executes. At most
//! [`MAX_AUTONOMOUS_DECISIONS_PER_CYCLE`] decisions run per
//! cycle, and a truncated request search sources nothing:
//! a partial page cannot prove which request is newest.

use std::collections::BTreeMap;
use std::path::Path;

use crate::config::Config;
use crate::credential_policy::SshObsClient;
use crate::live_gate::LiveGate;
use crate::releaser::{
    DecisionOutcome, ModeCap, ReleaserDecision, ReleaserForge, ReleaserMode, load_audit_records,
    run_decision,
};

/// Decisions one cycle may run: the blast-radius bound on
/// the autonomous source, whatever the backlog holds.
pub(crate) const MAX_AUTONOMOUS_DECISIONS_PER_CYCLE: usize = 10;

/// The request-search page the source reads. A full page is
/// truncated evidence and sources nothing.
const SEARCH_LIMIT: usize = 500;

/// How long a recorded refusal stands before the source
/// retries the same decision under the same mode.
const REFUSAL_RETRY_SECONDS: u64 = 24 * 60 * 60;

/// One open single-action submit request, reduced to the
/// legs the source judges: who filed it and where it lands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenSubmit {
    pub(crate) id: u64,
    pub(crate) creator: String,
    pub(crate) target_project: String,
    pub(crate) target_package: String,
}

/// Source supersede decisions from `open`: the acting
/// login's own requests only, grouped by target project and
/// package, the newest (highest id) superseding each older
/// one. A configured package scope filters by target
/// package and exclusions always filter; an empty scope
/// leaves the acting-login bound as the scope. Decisions
/// order by the superseded id and cap at `cap`.
pub(crate) fn supersede_decisions(
    open: &[OpenSubmit],
    acting_login: &str,
    packages: &[String],
    exclusions: &[String],
    cap: usize,
) -> Vec<ReleaserDecision> {
    let mut by_target: BTreeMap<(&str, &str), Vec<u64>> = BTreeMap::new();
    for request in open {
        if request.creator != acting_login
            || exclusions
                .iter()
                .any(|name| name == &request.target_package)
            || (!packages.is_empty()
                && !packages.iter().any(|name| name == &request.target_package))
        {
            continue;
        }
        let ids = by_target
            .entry((&request.target_project, &request.target_package))
            .or_default();
        if !ids.contains(&request.id) {
            ids.push(request.id);
        }
    }
    let mut decisions = Vec::new();
    for ids in by_target.values_mut() {
        if ids.len() < 2 {
            continue;
        }
        ids.sort_unstable();
        let newest = *ids.last().expect("group of two or more");
        for older in &ids[..ids.len() - 1] {
            decisions.push(ReleaserDecision::Supersede {
                request: older.to_string(),
                superseded_by: newest.to_string(),
            });
        }
    }
    decisions.sort_by_key(|decision| match decision {
        ReleaserDecision::Supersede { request, .. } => request.parse::<u64>().unwrap_or(u64::MAX),
        _ => u64::MAX,
    });
    decisions.truncate(cap);
    decisions
}

/// What one autonomous pass did, for the cycle log.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct AutonomousReport {
    pub(crate) recorded: usize,
    pub(crate) duplicates: usize,
    pub(crate) refused_kinds: usize,
    pub(crate) errors: Vec<String>,
}

/// Whether the trail already stands for `decision` under
/// `mode` at `now`: a would-do or executed record stands
/// for the mode, a refusal stands for
/// [`REFUSAL_RETRY_SECONDS`].
fn already_recorded(
    records: &[crate::releaser::AuditRecord],
    mode: ReleaserMode,
    decision: &ReleaserDecision,
    now: u64,
) -> bool {
    records.iter().any(|record| {
        record.mode == mode
            && &record.decision == decision
            && match record.outcome {
                DecisionOutcome::WouldDo { .. } | DecisionOutcome::Executed { .. } => true,
                DecisionOutcome::Refused { .. } => {
                    now.saturating_sub(record.recorded_at) < REFUSAL_RETRY_SECONDS
                }
            }
    })
}

/// Run sourced `decisions` through the releaser path under
/// `mode`: supersede only, deduplicated against the audit
/// trail at `audit_path`, each outcome recorded by
/// [`run_decision`] with its gates. A human kind (accept,
/// decline, accept-staging) or any other non-supersede kind
/// refuses here, before forge contact and unrecorded: the
/// autonomous source never carries it. An unreadable trail
/// sources nothing, fail-closed.
pub(crate) fn run_autonomous_decisions(
    audit_path: &Path,
    now: u64,
    mode: ReleaserMode,
    mode_cap: Option<ModeCap>,
    decisions: Vec<ReleaserDecision>,
    forge: &dyn ReleaserForge,
) -> AutonomousReport {
    let mut report = AutonomousReport::default();
    if mode == ReleaserMode::Disabled {
        return report;
    }
    let mut records = match load_audit_records(audit_path) {
        Ok(records) => records,
        Err(error) => {
            report.errors.push(error);
            return report;
        }
    };
    for decision in decisions {
        if !matches!(decision, ReleaserDecision::Supersede { .. }) {
            report.refused_kinds += 1;
            continue;
        }
        if already_recorded(&records, mode, &decision, now) {
            report.duplicates += 1;
            continue;
        }
        match run_decision(audit_path, now, mode, mode_cap, decision, Some(forge)) {
            Ok(record) => {
                report.recorded += 1;
                records.push(record);
            }
            Err(error) => report.errors.push(error),
        }
    }
    report
}

/// One daemon cycle's autonomous releaser pass: resolve the
/// effective mode, and unless it is disabled read the
/// acting login's open submit requests, source supersede
/// decisions, and run them. Every failure is a logged
/// report, never a cycle failure: the pass retries next
/// cycle and the queue stages already ran.
pub(crate) fn run_autonomous_releaser_pass(
    obs: &SshObsClient,
    config: &Config,
    gate: LiveGate,
    queue_path: &str,
    shadow: bool,
    now: u64,
) -> AutonomousReport {
    let (mode, mode_cap) = gate.releaser_mode(config.releaser_mode, true);
    let mut report = AutonomousReport::default();
    if mode == ReleaserMode::Disabled {
        return report;
    }
    let Some(acting_login) = obs.acting_login() else {
        report
            .errors
            .push("the OBS credential names no acting login".to_string());
        return report;
    };
    let search = geectl::obs::RequestSearch::new()
        .creators(vec![acting_login.clone()])
        .states(vec![
            geectl::obs::RequestState::New,
            geectl::obs::RequestState::Review,
        ])
        .types(vec!["submit".to_string()])
        .limit(SEARCH_LIMIT);
    let found = match obs.search_requests(&search) {
        Ok(found) => found,
        Err(error) => {
            report
                .errors
                .push(format!("request search failed: {error}"));
            return report;
        }
    };
    if found.len() >= SEARCH_LIMIT {
        report.errors.push(format!(
            "request search truncated at {SEARCH_LIMIT}: sourcing nothing this cycle"
        ));
        return report;
    }
    // Re-judge every leg client-side: a search page carrying
    // a foreign creator, a settled state, or a multi-action
    // or non-submit request sources nothing for that row.
    let open: Vec<OpenSubmit> = found
        .iter()
        .filter(|request| {
            request.creator == acting_login
                && matches!(
                    request.state.name,
                    geectl::obs::RequestState::New | geectl::obs::RequestState::Review
                )
        })
        .filter_map(|request| match request.actions.as_slice() {
            [
                geectl::obs::RequestAction::Submit {
                    source_package,
                    target_project: Some(target_project),
                    target_package,
                    ..
                },
            ] => Some(OpenSubmit {
                id: request.id,
                creator: request.creator.clone(),
                target_project: target_project.clone(),
                target_package: target_package
                    .clone()
                    .unwrap_or_else(|| source_package.clone()),
            }),
            _ => None,
        })
        .collect();
    let decisions = supersede_decisions(
        &open,
        &acting_login,
        &config.packages,
        &config.exclusions,
        MAX_AUTONOMOUS_DECISIONS_PER_CYCLE,
    );
    let audit_path = crate::releaser::audit_path_for_mode(queue_path, shadow);
    run_autonomous_decisions(&audit_path, now, mode, mode_cap, decisions, obs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn open(id: u64, creator: &str, target_project: &str, target_package: &str) -> OpenSubmit {
        OpenSubmit {
            id,
            creator: creator.to_string(),
            target_project: target_project.to_string(),
            target_package: target_package.to_string(),
        }
    }

    fn supersede(request: &str, by: &str) -> ReleaserDecision {
        ReleaserDecision::Supersede {
            request: request.to_string(),
            superseded_by: by.to_string(),
        }
    }

    #[test]
    fn newest_own_duplicate_supersedes_each_older() {
        let open = vec![
            open(10, "alice", "devel:tools", "foo"),
            open(12, "alice", "devel:tools", "foo"),
            open(11, "alice", "devel:tools", "foo"),
            // A foreign creator, another target, and a lone
            // request source nothing.
            open(13, "bob", "devel:tools", "foo"),
            open(14, "alice", "openSUSE:Factory", "foo"),
            open(15, "alice", "devel:tools", "bar"),
            // A duplicate row for one id counts once.
            open(12, "alice", "devel:tools", "foo"),
        ];
        assert_eq!(
            supersede_decisions(&open, "alice", &[], &[], 10),
            vec![supersede("10", "12"), supersede("11", "12")]
        );
    }

    #[test]
    fn scope_and_exclusions_filter_and_cap_bounds() {
        let open: Vec<OpenSubmit> = (1..=30)
            .map(|id| open(id, "alice", "devel:tools", "foo"))
            .chain([
                open(40, "alice", "devel:tools", "baz"),
                open(41, "alice", "devel:tools", "baz"),
            ])
            .collect();
        // Excluded package sources nothing; the cap bounds
        // the rest.
        let decisions = supersede_decisions(
            &open,
            "alice",
            &[],
            &["baz".to_string()],
            MAX_AUTONOMOUS_DECISIONS_PER_CYCLE,
        );
        assert_eq!(decisions.len(), MAX_AUTONOMOUS_DECISIONS_PER_CYCLE);
        assert_eq!(decisions[0], supersede("1", "30"));
        // A configured scope naming another package sources
        // nothing for foo.
        assert!(supersede_decisions(&open, "alice", &["qux".to_string()], &[], 10).is_empty());
    }

    #[test]
    fn effective_mode_caps_like_the_operator_path() {
        assert_eq!(
            LiveGate::KillSwitch.releaser_mode(ReleaserMode::Live, true),
            (ReleaserMode::Disabled, Some(ModeCap::KillSwitch))
        );
        assert_eq!(
            LiveGate::DryRun.releaser_mode(ReleaserMode::Live, true),
            (ReleaserMode::DryRun, Some(ModeCap::GlobalDryRun))
        );
        assert_eq!(
            LiveGate::ReportOnly.releaser_mode(ReleaserMode::Live, true),
            (ReleaserMode::DryRun, Some(ModeCap::ReportOnly))
        );
        assert_eq!(
            LiveGate::Testing.releaser_mode(ReleaserMode::Live, true),
            (ReleaserMode::DryRun, Some(ModeCap::Testing))
        );
        assert_eq!(
            LiveGate::Live.releaser_mode(ReleaserMode::Live, true),
            (ReleaserMode::Live, None)
        );
        assert_eq!(
            LiveGate::Live.releaser_mode(ReleaserMode::Disabled, true),
            (ReleaserMode::Disabled, None)
        );
    }

    /// A fake forge: every request reads `review`, and
    /// executions record instead of writing anywhere. This
    /// is the local proof surface — no live instance is
    /// contacted.
    #[derive(Default)]
    struct FakeForge {
        executed: RefCell<Vec<ReleaserDecision>>,
        states: std::collections::HashMap<String, String>,
    }

    impl ReleaserForge for FakeForge {
        fn request_state(&self, request: &str) -> Result<String, String> {
            Ok(self
                .states
                .get(request)
                .cloned()
                .unwrap_or_else(|| "review".to_string()))
        }
        fn rebuild_target(
            &self,
            _project: &str,
            _package: &str,
            _repository: &str,
            _arch: &str,
        ) -> Result<bool, String> {
            Ok(true)
        }
        fn accept_gates(&self, _request: &str) -> Vec<crate::releaser::GateVerdict> {
            Vec::new()
        }
        fn staging_gates(&self, _decision: &ReleaserDecision) -> Vec<crate::releaser::GateVerdict> {
            Vec::new()
        }
        fn execute_decision(&self, decision: &ReleaserDecision) -> Result<(), String> {
            self.executed.borrow_mut().push(decision.clone());
            Ok(())
        }
    }

    #[test]
    fn human_kinds_refuse_before_forge_contact() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let audit = dir.path().join("releaser-audit.jsonl");
        let forge = FakeForge::default();
        let report = run_autonomous_decisions(
            &audit,
            1_000,
            ReleaserMode::Live,
            None,
            vec![
                ReleaserDecision::Accept {
                    request: "10".to_string(),
                },
                ReleaserDecision::Decline {
                    request: "10".to_string(),
                    reason: "no".to_string(),
                },
                ReleaserDecision::AcceptStaging {
                    workflow_project: "openSUSE:Factory".to_string(),
                    staging: "openSUSE:Factory:Staging:A".to_string(),
                },
                ReleaserDecision::Rebuild {
                    project: "devel:tools".to_string(),
                    package: "foo".to_string(),
                    repository: "standard".to_string(),
                    arch: "x86_64".to_string(),
                },
            ],
            &forge,
        );
        assert_eq!(report.refused_kinds, 4);
        assert_eq!(report.recorded, 0);
        assert!(forge.executed.borrow().is_empty());
        assert!(!audit.exists(), "a refused kind records nothing");
    }

    #[test]
    fn dry_run_would_does_live_executes_and_dedupe_holds() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let audit = dir.path().join("releaser-audit.jsonl");
        let forge = FakeForge::default();
        let decisions = vec![supersede("10", "12")];
        // Disabled records and executes nothing.
        let report = run_autonomous_decisions(
            &audit,
            1_000,
            ReleaserMode::Disabled,
            None,
            decisions.clone(),
            &forge,
        );
        assert_eq!(report, AutonomousReport::default());
        assert!(!audit.exists());
        // Dry-run records the would-do, writes nothing.
        let report = run_autonomous_decisions(
            &audit,
            1_000,
            ReleaserMode::DryRun,
            Some(ModeCap::GlobalDryRun),
            decisions.clone(),
            &forge,
        );
        assert_eq!(report.recorded, 1);
        assert!(forge.executed.borrow().is_empty());
        // The same mode again deduplicates.
        let report = run_autonomous_decisions(
            &audit,
            2_000,
            ReleaserMode::DryRun,
            Some(ModeCap::GlobalDryRun),
            decisions.clone(),
            &forge,
        );
        assert_eq!(report.duplicates, 1);
        assert_eq!(report.recorded, 0);
        // Live is a new mode for the trail: it executes the
        // gate-passing decision once, then deduplicates.
        let report = run_autonomous_decisions(
            &audit,
            3_000,
            ReleaserMode::Live,
            None,
            decisions.clone(),
            &forge,
        );
        assert_eq!(report.recorded, 1);
        assert_eq!(*forge.executed.borrow(), decisions);
        let report =
            run_autonomous_decisions(&audit, 4_000, ReleaserMode::Live, None, decisions, &forge);
        assert_eq!(report.duplicates, 1);
        assert_eq!(forge.executed.borrow().len(), 1);
        let records = load_audit_records(&audit).unwrap();
        assert_eq!(records.len(), 2);
        assert!(matches!(
            records[0].outcome,
            DecisionOutcome::WouldDo { .. }
        ));
        assert!(matches!(
            records[1].outcome,
            DecisionOutcome::Executed { .. }
        ));
    }

    #[test]
    fn a_refusal_stands_a_day_then_retries() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let audit = dir.path().join("releaser-audit.jsonl");
        // The superseding request is settled: its gate
        // fails and the live decision refuses, unexecuted.
        let mut forge = FakeForge::default();
        forge
            .states
            .insert("12".to_string(), "declined".to_string());
        let decisions = vec![supersede("10", "12")];
        let report = run_autonomous_decisions(
            &audit,
            1_000,
            ReleaserMode::Live,
            None,
            decisions.clone(),
            &forge,
        );
        assert_eq!(report.recorded, 1);
        assert!(forge.executed.borrow().is_empty());
        // Within the day the refusal stands.
        let report = run_autonomous_decisions(
            &audit,
            1_000 + REFUSAL_RETRY_SECONDS - 1,
            ReleaserMode::Live,
            None,
            decisions.clone(),
            &forge,
        );
        assert_eq!(report.duplicates, 1);
        // After it, the source retries and records again.
        let report = run_autonomous_decisions(
            &audit,
            1_000 + REFUSAL_RETRY_SECONDS,
            ReleaserMode::Live,
            None,
            decisions,
            &forge,
        );
        assert_eq!(report.recorded, 1);
        assert_eq!(load_audit_records(&audit).unwrap().len(), 2);
    }
}
