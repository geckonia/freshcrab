use super::*;
use crate::discovery::{GateKind, dispatch_gate};
use crate::http::FakeHttpClient;
use crate::queue::UpdateKind;
use crate::review_queue::{ReviewBinding, ReviewRecord};
use crate::target::Target;
use crate::waits::{BuildWaitVerdict, judge_build};
use geectl::auth::Credentials;
use std::collections::BTreeSet;

fn tmp_path() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}/freshcrab-test-pipeline-gate-{}-{:?}-{n}-{nanos}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id(),
        std::thread::current().id()
    )
}

#[test]
fn fold_submitter_report_counts_filings_in_the_stdout_json() {
    // The dispatcher files nothing anymore: the stdout JSON
    // must carry the submitter's filings, not filed: 0 with
    // the start-of-run cap remaining.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 2,
        filed: 0,
        planned: 1,
        skipped: 1,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 1,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 2,
                skipped: 1,
                cap_stopped: 0,
            },
        )]),
        outcomes: vec![
            crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "pending-filing".to_string(),
                reason: "submit request ready to file".to_string(),
                sr_id: None,
                forward: false,
            },
            crate::dispatcher::DispatchEntryOutcome {
                package: "bar".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "pending-filing".to_string(),
                reason: "submit request ready to file".to_string(),
                sr_id: None,
                forward: false,
            },
        ],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 1,
        direct_planned: 0,
        direct_skipped: 1,
        direct_held: 0,
        forwards_evaluated: 1,
        forwards_filed: 1,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::from([("obs/default".to_string(), 1)]),
        outcomes: vec![
            crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "filed".to_string(),
                reason: "1400001".to_string(),
                sr_id: Some("1400001".to_string()),
                forward: false,
            },
            crate::submitter::SubmitterEntryOutcome {
                package: "bar".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "escalated".to_string(),
                reason: "submit request already open for bar".to_string(),
                sr_id: None,
                forward: false,
            },
            crate::submitter::SubmitterEntryOutcome {
                package: "baz".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "filed".to_string(),
                reason: "1400002".to_string(),
                sr_id: Some("1400002".to_string()),
                forward: true,
            },
        ],
        direct_waiting_nits: 0,
        escalated: 1,
    };
    fold_submitter_report(&mut report, &submitter, Some(7));
    assert_eq!(report.dispatched, 2);
    assert_eq!(report.filed, 2);
    assert_eq!(report.planned, 1);
    assert_eq!(report.skipped, 2);
    // The per-forge map follows the totals through the fold.
    assert_eq!(
        report
            .dispatch_by_forge
            .values()
            .map(|c| c.skipped)
            .sum::<usize>(),
        2
    );
    assert_eq!(
        report
            .dispatch_by_forge
            .values()
            .map(|c| c.dispatched)
            .sum::<usize>(),
        2
    );
    assert_eq!(report.escalated, 1);
    // The fold carries the stuck count through: a parked entry
    // is neither filed nor escalated, so the fold must not
    // drop it or count it twice.
    assert_eq!(report.stuck, 1);
    assert_eq!(report.cap_remaining, Some(7));
    // A direct filing replaces the dispatcher's pending-filing
    // outcome for the same package; a forward filing appends.
    assert_eq!(report.outcomes.len(), 3);
    let foo = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "foo")
        .expect("foo outcome");
    assert_eq!(foo.outcome, "filed");
    assert_eq!(foo.sr_id.as_deref(), Some("1400001"));
    let bar = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "bar")
        .expect("bar outcome");
    assert_eq!(bar.outcome, "escalated");
    let baz = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "baz")
        .expect("baz outcome");
    assert_eq!(baz.outcome, "filed");
    assert_eq!(baz.sr_id.as_deref(), Some("1400002"));
    assert!(
        baz.forward,
        "the forward filing keeps its marker through the fold"
    );
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(json.contains("\"filed\":2"), "{json}");
    assert!(json.contains("\"cap_remaining\":7"), "{json}");
    assert!(json.contains("\"sr_id\":\"1400001\""), "{json}");
}

#[test]
fn fold_submitter_report_replaces_only_the_same_leg_row() {
    // One package with a dispatcher row on two legs: the
    // submitter's filing for one leg must replace that leg's
    // row and take back that leg's count — matching by package
    // only replaces the first row and takes back the wrong
    // leg's skipped count, so the per-forge map attributes
    // the remaining skip to the filed leg.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 2,
        filed: 0,
        planned: 0,
        skipped: 2,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([
            (
                "obs/instance-a".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 1,
                    cap_stopped: 0,
                },
            ),
            (
                "obs/instance-b".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 1,
                    cap_stopped: 0,
                },
            ),
        ]),
        outcomes: vec![
            crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-a".to_string(),
                outcome: "skipped".to_string(),
                reason: "cap stop".to_string(),
                sr_id: None,
                forward: false,
            },
            crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-b".to_string(),
                outcome: "skipped".to_string(),
                reason: "cap stop".to_string(),
                sr_id: None,
                forward: false,
            },
        ],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 1,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "instance-b".to_string(),
            outcome: "filed".to_string(),
            reason: "1400001".to_string(),
            sr_id: Some("1400001".to_string()),
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(7));
    assert_eq!(report.skipped, 1);
    assert_eq!(report.filed, 1);
    // The instance-a skip survives: its row and its count.
    let a = report
        .outcomes
        .iter()
        .find(|outcome| outcome.instance == "instance-a")
        .expect("instance-a outcome");
    assert_eq!(a.outcome, "skipped");
    assert_eq!(
        report
            .dispatch_by_forge
            .get("obs/instance-a")
            .expect("obs/instance-a counts")
            .skipped,
        1
    );
    assert_eq!(
        report
            .dispatch_by_forge
            .get("obs/instance-b")
            .expect("obs/instance-b counts")
            .skipped,
        0
    );
    let b = report
        .outcomes
        .iter()
        .find(|outcome| outcome.instance == "instance-b")
        .expect("instance-b outcome");
    assert_eq!(b.outcome, "filed");
    assert_eq!(b.sr_id.as_deref(), Some("1400001"));
}

#[test]
fn fold_submitter_report_fallback_never_takes_another_legs_count() {
    // One package with a dispatcher row on two legs: the
    // submitter's filing for a third leg matches neither row,
    // so the package-only fallback must not take back the
    // first row's count — the outcome appends instead, and
    // both legs keep their rows and their counts.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 2,
        filed: 0,
        planned: 0,
        skipped: 2,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([
            (
                "obs/instance-a".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 1,
                    cap_stopped: 0,
                },
            ),
            (
                "obs/instance-b".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 1,
                    cap_stopped: 0,
                },
            ),
        ]),
        outcomes: vec![
            crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-a".to_string(),
                outcome: "skipped".to_string(),
                reason: "cap stop".to_string(),
                sr_id: None,
                forward: false,
            },
            crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-b".to_string(),
                outcome: "skipped".to_string(),
                reason: "cap stop".to_string(),
                sr_id: None,
                forward: false,
            },
        ],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 1,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "instance-c".to_string(),
            outcome: "filed".to_string(),
            reason: "1400001".to_string(),
            sr_id: Some("1400001".to_string()),
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(7));
    // Both dispatcher skips survive: their rows and counts.
    assert_eq!(report.skipped, 2);
    assert_eq!(report.filed, 1);
    assert_eq!(report.outcomes.len(), 3);
    assert_eq!(
        report
            .dispatch_by_forge
            .get("obs/instance-a")
            .expect("obs/instance-a counts")
            .skipped,
        1
    );
    assert_eq!(
        report
            .dispatch_by_forge
            .get("obs/instance-b")
            .expect("obs/instance-b counts")
            .skipped,
        1
    );
    let filed = report
        .outcomes
        .iter()
        .find(|outcome| outcome.outcome == "filed")
        .expect("filed outcome");
    assert_eq!(filed.instance, "instance-c");
    assert_eq!(filed.sr_id.as_deref(), Some("1400001"));
}

#[test]
fn fold_submitter_report_legless_outcome_supersedes_the_packages_only_row() {
    // One package with a single dispatcher row: a legless
    // outcome still supersedes that row — it carries no leg
    // key, so there is no other leg it could belong to.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 1,
        filed: 0,
        planned: 0,
        skipped: 1,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/instance-a".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 1,
                skipped: 1,
                cap_stopped: 0,
            },
        )]),
        outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "instance-a".to_string(),
            outcome: "skipped".to_string(),
            reason: "cap stop".to_string(),
            sr_id: None,
            forward: false,
        }],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 1,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: String::new(),
            instance: String::new(),
            outcome: "filed".to_string(),
            reason: "1400001".to_string(),
            sr_id: Some("1400001".to_string()),
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(7));
    assert_eq!(report.skipped, 0);
    assert_eq!(report.filed, 1);
    assert_eq!(report.outcomes.len(), 1);
    let filed = &report.outcomes[0];
    assert_eq!(filed.outcome, "filed");
    assert_eq!(filed.sr_id.as_deref(), Some("1400001"));
    // The leg's dispatched count stays: the entry was handed
    // to the worker, only its skip was taken back.
    let counts = report
        .dispatch_by_forge
        .get("obs/instance-a")
        .expect("obs/instance-a counts");
    assert_eq!(counts.skipped, 0);
    assert_eq!(counts.dispatched, 1);
}

#[test]
fn fold_submitter_report_legged_outcome_with_one_row_appends() {
    // One package with a single dispatcher row: the
    // submitter's filing for another leg must not supersede
    // that row — the row is a real event on another leg, so
    // the outcome appends and both rows keep their counts.
    // A second same-package filing would otherwise take back
    // the filed count and undercount two filings to one row.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 1,
        filed: 0,
        planned: 0,
        skipped: 1,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/instance-a".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 1,
                skipped: 1,
                cap_stopped: 0,
            },
        )]),
        outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "instance-a".to_string(),
            outcome: "skipped".to_string(),
            reason: "cap stop".to_string(),
            sr_id: None,
            forward: false,
        }],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 1,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "instance-b".to_string(),
            outcome: "filed".to_string(),
            reason: "1400001".to_string(),
            sr_id: Some("1400001".to_string()),
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(7));
    // The instance-a skip survives: its row and its count.
    assert_eq!(report.skipped, 1);
    assert_eq!(report.filed, 1);
    assert_eq!(report.outcomes.len(), 2);
    let skipped = report
        .outcomes
        .iter()
        .find(|outcome| outcome.instance == "instance-a")
        .expect("instance-a outcome");
    assert_eq!(skipped.outcome, "skipped");
    assert_eq!(
        report
            .dispatch_by_forge
            .get("obs/instance-a")
            .expect("obs/instance-a counts")
            .skipped,
        1
    );
    let filed = report
        .outcomes
        .iter()
        .find(|outcome| outcome.instance == "instance-b")
        .expect("instance-b outcome");
    assert_eq!(filed.outcome, "filed");
    assert_eq!(filed.sr_id.as_deref(), Some("1400001"));
    // A second same-package filing for a third leg appends
    // too: two filings count as two, and the instance-a skip
    // survives both folds instead of being taken back twice.
    let second = crate::submitter::SubmitterReport {
        direct_filed: 1,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "instance-c".to_string(),
            outcome: "filed".to_string(),
            reason: "1400002".to_string(),
            sr_id: Some("1400002".to_string()),
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &second, Some(7));
    assert_eq!(report.skipped, 1);
    assert_eq!(report.filed, 2);
    assert_eq!(report.outcomes.len(), 3);
    let skipped = report
        .outcomes
        .iter()
        .find(|outcome| outcome.instance == "instance-a")
        .expect("instance-a outcome");
    assert_eq!(skipped.outcome, "skipped");
    let second_filed = report
        .outcomes
        .iter()
        .find(|outcome| outcome.instance == "instance-c")
        .expect("instance-c outcome");
    assert_eq!(second_filed.outcome, "filed");
    assert_eq!(second_filed.sr_id.as_deref(), Some("1400002"));
}

#[test]
fn fold_submitter_report_legless_outcome_with_two_rows_appends() {
    // An outcome that carries no leg key still supersedes the
    // dispatcher's row for its package when that row is the
    // only one — with rows on two legs the outcome appends
    // instead of guessing which row it supersedes.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 2,
        filed: 0,
        planned: 0,
        skipped: 2,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([
            (
                "obs/instance-a".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 1,
                    cap_stopped: 0,
                },
            ),
            (
                "obs/instance-b".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 1,
                    cap_stopped: 0,
                },
            ),
        ]),
        outcomes: vec![
            crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-a".to_string(),
                outcome: "skipped".to_string(),
                reason: "cap stop".to_string(),
                sr_id: None,
                forward: false,
            },
            crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-b".to_string(),
                outcome: "skipped".to_string(),
                reason: "cap stop".to_string(),
                sr_id: None,
                forward: false,
            },
        ],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 1,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: String::new(),
            instance: String::new(),
            outcome: "filed".to_string(),
            reason: "1400001".to_string(),
            sr_id: Some("1400001".to_string()),
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(7));
    // Both dispatcher skips survive: the legless outcome
    // guesses no row.
    assert_eq!(report.skipped, 2);
    assert_eq!(report.filed, 1);
    assert_eq!(report.outcomes.len(), 3);
}

#[test]
fn fold_submitter_report_prunes_a_zero_count_per_forge_entry() {
    // A superseded skip takes its count back with its row: when
    // that was the leg's only count, the per-forge entry goes
    // away instead of lingering as `dispatched 0 skipped 0` —
    // a zero entry would render counts where both the log line
    // and the status view have a none branch for an empty map.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 1,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/instance-a".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 0,
                skipped: 1,
                cap_stopped: 0,
            },
        )]),
        outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "instance-a".to_string(),
            outcome: "skipped".to_string(),
            reason: "cap stop".to_string(),
            sr_id: None,
            forward: false,
        }],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 0,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 1,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "instance-a".to_string(),
            outcome: "held".to_string(),
            reason: "testing".to_string(),
            sr_id: None,
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(7));
    assert_eq!(report.skipped, 0);
    assert_eq!(report.held, 1);
    assert!(
        !report.dispatch_by_forge.contains_key("obs/instance-a"),
        "zero-count entry lingers: {:?}",
        report.dispatch_by_forge
    );
    // The map sums still equal the totals: nothing counted
    // twice, nothing lost with the pruned entry.
    assert_eq!(
        report
            .dispatch_by_forge
            .values()
            .map(|counts| counts.skipped)
            .sum::<usize>(),
        report.skipped
    );
}

#[test]
fn fold_submitter_report_counts_held_filings() {
    // A held filing replaces the dispatcher's pending-filing
    // outcome for the same package and counts once, in held.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 1,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 1,
                skipped: 0,
                cap_stopped: 0,
            },
        )]),
        outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "pending-filing".to_string(),
            reason: "submit request ready to file".to_string(),
            sr_id: None,
            forward: false,
        }],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 0,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 1,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "held".to_string(),
            reason: "testing mode: filing held for human review".to_string(),
            sr_id: None,
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(10));
    assert_eq!(report.held, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.cap_remaining, Some(10));
    assert_eq!(report.outcomes.len(), 1);
    let foo = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "foo")
        .expect("foo outcome");
    assert_eq!(foo.outcome, "held");
    assert_eq!(foo.sr_id, None);
}

#[test]
fn fold_submitter_report_counts_waiting_nits_as_stuck() {
    // A GO-with-nits filing parked for the fix loop
    // replaces the dispatcher's pending-filing outcome for the
    // same package and counts once, in stuck.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 1,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 1,
                skipped: 0,
                cap_stopped: 0,
            },
        )]),
        outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "pending-filing".to_string(),
            reason: "submit request ready to file".to_string(),
            sr_id: None,
            forward: false,
        }],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 0,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "stuck".to_string(),
            reason: "OCR GO carries 1 nit for foo".to_string(),
            sr_id: None,
            forward: false,
        }],
        direct_waiting_nits: 1,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(10));
    assert_eq!(report.stuck, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.cap_remaining, Some(10));
    assert_eq!(report.outcomes.len(), 1);
    let foo = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "foo")
        .expect("foo outcome");
    assert_eq!(foo.outcome, "stuck");
    assert_eq!(foo.sr_id, None);
}

#[test]
fn fold_submitter_report_counts_held_forwards() {
    // A held forward is appended as a forward row (never
    // replacing a dispatch row for the package) and counts in
    // held alongside the held direct filings.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 1,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 1,
                skipped: 0,
                cap_stopped: 0,
            },
        )]),
        outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "pending-filing".to_string(),
            reason: "submit request ready to file".to_string(),
            sr_id: None,
            forward: false,
        }],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 0,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 1,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "bar".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "held".to_string(),
            reason: "testing mode: forward held for human review".to_string(),
            sr_id: None,
            forward: true,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(10));
    assert_eq!(report.held, 1);
    assert_eq!(report.outcomes.len(), 2);
    let bar = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "bar")
        .expect("bar outcome");
    assert_eq!(bar.outcome, "held");
    assert!(
        bar.forward,
        "the held forward keeps its marker through the fold"
    );
    // The direct row is untouched: a forward never replaces it.
    let foo = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "foo")
        .expect("foo outcome");
    assert_eq!(foo.outcome, "pending-filing");
    assert!(!foo.forward);
}

#[test]
fn fold_submitter_report_counts_a_cap_skip_then_hold_once() {
    // A package the dispatcher cap-skipped and the submitter
    // then held (a stale pending filing on a testing-marked
    // entry) counts once, in held: the held row supersedes the
    // skipped row, so the skipped count goes back too.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 1,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(0),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 0,
                skipped: 1,
                cap_stopped: 0,
            },
        )]),
        outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "skipped".to_string(),
            reason: "daily SR cap reached".to_string(),
            sr_id: None,
            forward: false,
        }],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 0,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 1,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "held".to_string(),
            reason: "testing mode: filing held for human review".to_string(),
            sr_id: None,
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(0));
    assert_eq!(report.skipped, 0);
    // The superseded skipped row's count leaves the map with it.
    assert_eq!(
        report
            .dispatch_by_forge
            .values()
            .map(|c| c.skipped)
            .sum::<usize>(),
        0
    );
    assert_eq!(report.held, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "held");
}

#[test]
fn dispatch_report_stdout_json_carries_a_failed_save() {
    // A failed discovery or delta-watch save rides the
    // stdout JSON: the one-shot path fails the run on it, so
    // the flag must be in the printed report.
    let report = crate::dispatcher::DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 0,
        escalated: 0,
        save_failed: true,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(0),
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes: Vec::new(),
    };
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(json.contains("\"save_failed\":true"), "{json}");
}

#[test]
fn fold_submitter_report_counts_a_backoff_skip_once() {
    // The dispatcher skips a backoff entry pre-worker and the
    // submitter skips its pending filing again: one event, one
    // row — the folded skipped count must be 1, not 2.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 1,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 0,
                skipped: 1,
                cap_stopped: 0,
            },
        )]),
        outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "skipped".to_string(),
            reason: "retry backoff until 1799999999".to_string(),
            sr_id: None,
            forward: false,
        }],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 0,
        direct_planned: 0,
        direct_skipped: 1,
        direct_held: 0,
        forwards_evaluated: 0,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::from([("obs/default".to_string(), 1)]),
        outcomes: vec![crate::submitter::SubmitterEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "skipped".to_string(),
            reason: "retry backoff until 1799999999".to_string(),
            sr_id: None,
            forward: false,
        }],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(10));
    assert_eq!(report.skipped, 1);
    // One event, one row, one per-forge count.
    assert_eq!(
        report
            .dispatch_by_forge
            .values()
            .map(|c| c.skipped)
            .sum::<usize>(),
        1
    );
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
}

#[test]
fn fold_submitter_report_splits_cap_stops_out_of_skipped() {
    // Cap stops are counted apart from `skipped` in the totals:
    // a `jq` consumer of the stdout JSON must see cap
    // exhaustion, not a skip. Both stages record the direct cap
    // stop as a `cap-stopped` row now, and the fold counts it
    // once via the take-back.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 1,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 1,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(0),
        dispatch_by_forge: std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 1,
                skipped: 0,
                cap_stopped: 1,
            },
        )]),
        outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
            package: "foo".to_string(),
            forge: "obs".to_string(),
            instance: "default".to_string(),
            outcome: "cap-stopped".to_string(),
            reason: "daily SR cap reached".to_string(),
            sr_id: None,
            forward: false,
        }],
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 0,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 2,
        forwards_filed: 0,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 1,
        cap_stopped_by_forge: std::collections::BTreeMap::from([("obs/default".to_string(), 3)]),
        forwards_cap_stopped: 2,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![
            crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "cap-stopped".to_string(),
                reason: "daily SR cap reached".to_string(),
                sr_id: None,
                forward: false,
            },
            crate::submitter::SubmitterEntryOutcome {
                package: "bar".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "cap-stopped".to_string(),
                reason: "daily SR cap reached".to_string(),
                sr_id: None,
                forward: true,
            },
            crate::submitter::SubmitterEntryOutcome {
                package: "baz".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "cap-stopped".to_string(),
                reason: "daily SR cap reached".to_string(),
                sr_id: None,
                forward: true,
            },
        ],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(0));
    // The direct cap stop is the same event both stages
    // recorded, so it counts once; the two forward cap stops
    // count apart from skipped. Nothing is a skip anymore.
    assert_eq!(report.skipped, 0);
    assert_eq!(report.cap_stopped, 3);
    assert_eq!(report.cap_remaining, Some(0));
    assert_eq!(report.outcomes.len(), 3);
    assert_eq!(
        report
            .dispatch_by_forge
            .get("obs/default")
            .expect("obs/default counts")
            .cap_stopped,
        3,
        "per-forge cap-stopped sum must equal the cap-stopped total"
    );
    let json = serde_json::to_string(&report).expect("serialize");
    assert!(json.contains("\"cap_stopped\":3"), "{json}");
    assert!(json.contains("\"skipped\":0"), "{json}");
}

#[test]
fn fold_submitter_report_keeps_a_forward_row_beside_a_direct_row() {
    // A package with both a direct filing and a forward filing,
    // the forward listed first: the direct outcome must replace
    // the dispatcher's row for the package (none here — the
    // pending filing survived from an earlier run), never the
    // forward row, or the forward marker is dropped with it.
    // The fold upholds "forward appended, never replacing"
    // whatever order the submitter listed the outcomes in.
    let mut report = crate::dispatcher::DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(10),
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes: Vec::new(),
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 1,
        direct_planned: 0,
        direct_skipped: 0,
        direct_held: 0,
        forwards_evaluated: 1,
        forwards_filed: 1,
        forwards_planned: 0,
        forwards_skipped: 0,
        direct_cap_stopped: 0,
        cap_stopped_by_forge: std::collections::BTreeMap::new(),
        forwards_cap_stopped: 0,
        forwards_held: 0,
        skipped_by_forge: std::collections::BTreeMap::new(),
        outcomes: vec![
            crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "filed".to_string(),
                reason: "1400002".to_string(),
                sr_id: Some("1400002".to_string()),
                forward: true,
            },
            crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "filed".to_string(),
                reason: "1400001".to_string(),
                sr_id: Some("1400001".to_string()),
                forward: false,
            },
        ],
        direct_waiting_nits: 0,
        escalated: 0,
    };
    fold_submitter_report(&mut report, &submitter, Some(7));
    assert_eq!(report.filed, 2);
    assert_eq!(report.outcomes.len(), 2);
    let direct = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "foo" && !outcome.forward)
        .expect("direct row");
    assert_eq!(direct.outcome, "filed");
    assert_eq!(direct.sr_id.as_deref(), Some("1400001"));
    let forward = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "foo" && outcome.forward)
        .expect("forward row keeps its marker through the fold");
    assert_eq!(forward.outcome, "filed");
    assert_eq!(forward.sr_id.as_deref(), Some("1400002"));
}

/// An OBS client over canned reads for package `foo`: devel
/// `devel:foo/foo` at Version 1.0, a scmsync devel project,
/// and no reviewer role.
fn gate_obs() -> &'static crate::credential_policy::SshObsClient<'static> {
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
            "Name: foo\nVersion: 1.0\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
            "",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    Box::leak(Box::new(crate::test_support::test_obs_client(http)))
}

/// An OBS client over canned reads for Factory package `foo`
/// whose package has no devel project: the `_meta` carries no
/// `<devel>` element, so the devel lookup reads `Ok(None)`.
fn no_devel_gate_obs() -> &'static crate::credential_policy::SshObsClient<'static> {
    let http = FakeHttpClient::new().with(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
        "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title></package>",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    Box::leak(Box::new(crate::test_support::test_obs_client(http)))
}

/// An OBS client whose devel lookup fails: the `_meta` read
/// answers 500, so the devel lookup reads `Err`.
fn broken_gate_obs() -> &'static crate::credential_policy::SshObsClient<'static> {
    let http = FakeHttpClient::new().with_status(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
        500,
        "boom",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    Box::leak(Box::new(crate::test_support::test_obs_client(http)))
}

/// An HTTP client whose `_meta` read fails with a transient
/// error for the first `failures` calls, then answers the
/// canned devel meta: the devel lookup's test double.
struct FlakyMetaHttp {
    calls: std::sync::Mutex<usize>,
    failures: usize,
}

impl geectl::http::HttpClient for FlakyMetaHttp {
    fn get(&self, _url: &str) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn get_with(
        &self,
        _url: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        if *calls <= self.failures {
            return Err(GeectlError::new(ErrorKind::NetworkError, "flaky 500"));
        }
        Ok("<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:foo\" package=\"foo\"/></package>".to_string())
    }

    // The write methods are never called by the devel read
    // path; they fail like `get` so a misuse reads as a
    // network error, never a silent success.
    fn post(
        &self,
        _url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn post_json(&self, _url: &str, _body: &str) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn post_json_with(
        &self,
        _url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn put_json_with(
        &self,
        _url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn patch_json_with(
        &self,
        _url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn post_text(
        &self,
        _url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn put(
        &self,
        _url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn put_file(
        &self,
        _url: &str,
        _path: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn delete(
        &self,
        _url: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }

    fn delete_json_with(
        &self,
        _url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, GeectlError> {
        Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
    }
}

#[test]
fn devel_lookup_single_attempt_no_outer_retry() {
    // The `_meta` read fails transiently: no freshcrab-side
    // retry re-issues it (geectl's client is the one retry
    // layer, and this fake sits below it), so the lookup
    // errors after exactly one call.
    let http = FlakyMetaHttp {
        calls: std::sync::Mutex::new(0),
        failures: 1,
    };
    let http: &'static FlakyMetaHttp = Box::leak(Box::new(http));
    let obs = crate::test_support::test_obs_client(http);
    assert!(devel_project_lookup(&obs, "openSUSE:Factory", "foo").is_err());
    assert_eq!(*http.calls.lock().unwrap(), 1);
}

#[test]
fn devel_lookup_resolves_devel_pair() {
    // A clean `_meta` read resolves the devel pair in one
    // call.
    let http = FlakyMetaHttp {
        calls: std::sync::Mutex::new(0),
        failures: 0,
    };
    let http: &'static FlakyMetaHttp = Box::leak(Box::new(http));
    let obs = crate::test_support::test_obs_client(http);
    let found = devel_project_lookup(&obs, "openSUSE:Factory", "foo").unwrap();
    assert_eq!(
        found,
        Some(geectl::obs::DevelRecord {
            project: "devel:foo".to_string(),
            package: "foo".to_string(),
            source: geectl::obs::DevelSource::ObsMeta,
        })
    );
    assert_eq!(*http.calls.lock().unwrap(), 1);
}

fn discovery_record(bucket_c: Vec<ReviewerDiscoveryBucketItem>) -> ReviewerDiscoveryRecord {
    discovery_record_buckets(Vec::new(), Vec::new(), bucket_c, Vec::new(), Vec::new())
}

fn discovery_record_buckets(
    bucket_a: Vec<ReviewerDiscoveryBucketItem>,
    bucket_b: Vec<ReviewerDiscoveryBucketItem>,
    bucket_c: Vec<ReviewerDiscoveryBucketItem>,
    bucket_github: Vec<ReviewerDiscoveryBucketItem>,
    bucket_gitlab: Vec<ReviewerDiscoveryBucketItem>,
) -> ReviewerDiscoveryRecord {
    ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "api".to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            bucket_a,
            bucket_b,
            bucket_c,
            bucket_github,
            bucket_gitlab,
            ..Default::default()
        }],
    }
}

fn discovery_record_buckets_by_host(
    bucket_github_by_host: std::collections::BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>>,
    bucket_gitlab_by_host: std::collections::BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>>,
) -> ReviewerDiscoveryRecord {
    ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "api".to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            bucket_github_by_host,
            bucket_gitlab_by_host,
            ..Default::default()
        }],
    }
}

/// A credentialed OBS client over the `gate_obs` canned reads
/// plus canned raw-request reads: `show_request` refuses
/// unauthenticated calls before any request, so the record
/// reads need authenticated credentials. Each `(id, xml)`
/// pair cans `GET /request/{id}?withhistory=1`.
fn gate_obs_with_requests(
    requests: &[(&str, &str)],
) -> &'static crate::credential_policy::SshObsClient<'static> {
    let mut http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
            "Name: foo\nVersion: 1.0\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
            "",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
        );
    for (id, xml) in requests {
        http = http.with(
            &format!("https://api.opensuse.org/request/{id}?withhistory=1"),
            xml,
        );
    }
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    Box::leak(Box::new(crate::test_support::test_obs_client_as(
        http,
        "freshcrab",
    )))
}

/// A credentialed OBS client over the renamed-devel canned
/// reads (Factory `foo` → devel `devel:foo/foo-renamed` at
/// Version 1.0, scmsync devel project) plus canned raw-request
/// reads, as [`gate_obs_with_requests`].
fn renamed_gate_obs_full(
    requests: &[(&str, &str)],
) -> &'static crate::credential_policy::SshObsClient<'static> {
    let mut http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo-renamed/foo-renamed.spec",
            "Name: foo-renamed\nVersion: 1.0\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo-renamed/foo-renamed.changes",
            "",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo-renamed/_meta",
            "<package name=\"foo-renamed\" project=\"devel:foo\"><title>foo-renamed</title></package>",
        );
    for (id, xml) in requests {
        http = http.with(
            &format!("https://api.opensuse.org/request/{id}?withhistory=1"),
            xml,
        );
    }
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    Box::leak(Box::new(crate::test_support::test_obs_client_as(
        http,
        "freshcrab",
    )))
}

/// A raw single-submit OBS request, as `obs_request` returns
/// it: one submit action from `source` to `target`.
fn single_submit_request(id: u64, creator: &str, source: &str, target: &str) -> String {
    format!(
        "<request id=\"{id}\" creator=\"{creator}\"><action type=\"submit\"><source package=\"foo\" project=\"{source}\" /><target package=\"foo\" project=\"{target}\" /></action><state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"{creator}\" /></request>"
    )
}

/// A raw OBS request with a submit action plus a second
/// (delete) action: not a clean update in flight.
fn multi_action_request() -> String {
    "<request id=\"125\" creator=\"alice\"><action type=\"submit\"><source package=\"foo\" project=\"home:alice\" /><target package=\"foo\" project=\"devel:foo\" /></action><action type=\"delete\"><target project=\"deleteme\" /></action><state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>"
        .to_string()
}

fn obs_record(reference: &str, instance: &str, author: &str, target: &str) -> ReviewRecord {
    let mut record = ReviewRecord::new(
        reference,
        instance,
        "obs",
        "update foo",
        author,
        Some(ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            target_repository: target.to_string(),
            ..Default::default()
        }),
    );
    // A refreshed record carries a snapshot naming its
    // target; a record without one is an always-candidate.
    let mut snapshot = crate::review_queue::SignalSnapshot::unknown(Vec::new());
    snapshot.target_repository = target.to_string();
    snapshot.action_targets = vec![target.to_string()];
    record.signal_snapshot = Some(serde_json::to_value(snapshot).unwrap());
    record
}

fn gitea_record(reference: &str, instance: &str, author: &str, target: &str) -> ReviewRecord {
    ReviewRecord::new(
        reference,
        instance,
        "gitea",
        "contributor fix",
        author,
        Some(ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            target_repository: target.to_string(),
            ..Default::default()
        }),
    )
}

/// A complete discovery record with no instances: discovery
/// ran and found nothing pending anywhere.
fn empty_discovery_record() -> ReviewerDiscoveryRecord {
    ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: Vec::new(),
    }
}

fn gate_entry(factory: &str, upstream: &str) -> QueueEntry {
    QueueEntry::new(
        "foo",
        factory,
        upstream,
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    )
}

#[test]
fn gate_reviews_index_candidates_in_record_order_with_always_candidates() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(obs_record(
        "obs:1",
        "api",
        "alice",
        "openSUSE:Factory/other",
    ));
    queue
        .reviews_mut()
        .push(obs_record("obs:2", "api", "alice", "devel:foo/foo"));
    // An unparsable target and an unbound record are
    // always-candidates: the gate reads them live on
    // every call.
    queue
        .reviews_mut()
        .push(obs_record("obs:3", "api", "alice", "malformed"));
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:4",
        "api",
        "obs",
        "update foo",
        "alice",
        None,
    ));
    queue
        .reviews_mut()
        .push(obs_record("obs:5", "api", "alice", "openSUSE:Factory/foo"));
    let mut index = PreparedGateReviews::prepare(&queue);
    // Record order, other packages excluded, always
    // candidates included.
    assert_eq!(index.candidates(&queue, "foo", "foo"), vec![1, 2, 3, 4]);
    assert_eq!(index.candidates(&queue, "other", "other"), vec![0, 2, 3]);
    // A record appended after preparation indexes on the
    // next call instead of hiding behind the index.
    queue
        .reviews_mut()
        .push(obs_record("obs:6", "api", "alice", "devel:foo/bar"));
    assert_eq!(index.candidates(&queue, "foo", "bar"), vec![1, 2, 3, 4, 5]);
    // Records moved under the index rebuild it on the
    // next call: the swapped-in foo record leads the
    // candidates and the swapped-out other record drops.
    queue.reviews_mut().swap(0, 4);
    assert_eq!(index.candidates(&queue, "foo", "foo"), vec![0, 1, 2, 3]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gate_reviews_index_multi_action_record_candidates_for_every_target() {
    // A record bound to foo whose snapshot binds a second
    // action targeting bar is a gate candidate for bar
    // too, not only for its binding package.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let mut record = obs_record("obs:1", "api", "alice", "devel:foo/foo");
    let mut snapshot = crate::review_queue::SignalSnapshot::unknown(Vec::new());
    snapshot.action_diffs = vec![
        crate::review_queue::ActionDiffBinding {
            source_repository: "home:alice/foo".to_string(),
            source_srcmd5: None,
            target_repository: "devel:foo/foo".to_string(),
            target_srcmd5: None,
        },
        crate::review_queue::ActionDiffBinding {
            source_repository: "home:alice/bar".to_string(),
            source_srcmd5: None,
            target_repository: "devel:bar/bar".to_string(),
            target_srcmd5: None,
        },
    ];
    record.signal_snapshot = Some(serde_json::to_value(snapshot).unwrap());
    queue.reviews_mut().push(record);
    let mut index = PreparedGateReviews::prepare(&queue);
    assert_eq!(index.candidates(&queue, "foo", "foo"), vec![0]);
    assert_eq!(index.candidates(&queue, "bar", "bar"), vec![0]);
    assert!(index.candidates(&queue, "baz", "baz").is_empty());
    // An unknown snapshot preserving every action target
    // (failed per-action diff read) still candidates the
    // non-bound package; no snapshot at all is an
    // always-candidate the gate live-reads.
    let mut unknown = obs_record("obs:2", "api", "alice", "devel:bar/bar");
    let mut snapshot = crate::review_queue::SignalSnapshot::unknown(vec!["x".to_string()]);
    snapshot.action_targets = vec!["devel:foo/foo".to_string(), "devel:bar/bar".to_string()];
    unknown.signal_snapshot = Some(serde_json::to_value(snapshot).unwrap());
    queue.reviews_mut().push(unknown);
    let mut no_snapshot = obs_record("obs:3", "api", "alice", "devel:bar/bar");
    no_snapshot.signal_snapshot = None;
    queue.reviews_mut().push(no_snapshot);
    let mut index = PreparedGateReviews::prepare(&queue);
    assert_eq!(index.candidates(&queue, "foo", "foo"), vec![0, 1, 2]);
    assert_eq!(index.candidates(&queue, "baz", "baz"), vec![2]);
    // An unknown snapshot with read errors and no action
    // targets (request read failed, or written before
    // targets were preserved) cannot prove completeness:
    // always a candidate. A binding-less snapshot-less
    // record likewise.
    let mut failed = obs_record("obs:4", "api", "alice", "devel:bar/bar");
    let snapshot = crate::review_queue::SignalSnapshot::unknown(vec!["x".to_string()]);
    failed.signal_snapshot = Some(serde_json::to_value(snapshot).unwrap());
    queue.reviews_mut().push(failed);
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:5", "api", "obs", "update", "alice", None,
    ));
    let mut index = PreparedGateReviews::prepare(&queue);
    assert_eq!(index.candidates(&queue, "baz", "baz"), vec![2, 3, 4]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gate_reviews_index_rebuilds_after_duplicate_boundary_insert() {
    // Duplicate boundary key: the last two records share
    // (instance, reference), so inserting a targeting
    // record at the front leaves a record with the boundary
    // key at the old boundary position. Boundary-only
    // shift detection reads that as append-only and the
    // inserted record hides behind the index: every foo
    // record must still be a candidate.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue
        .reviews_mut()
        .push(obs_record("obs:1", "api", "alice", "devel:foo/foo"));
    queue
        .reviews_mut()
        .push(obs_record("obs:2", "api", "alice", "devel:foo/foo"));
    queue.reviews_mut().push(obs_record(
        "obs:3",
        "api",
        "alice",
        "openSUSE:Factory/other",
    ));
    queue.reviews_mut().push(obs_record(
        "obs:3",
        "api",
        "alice",
        "openSUSE:Factory/other",
    ));
    let mut index = PreparedGateReviews::prepare(&queue);
    queue
        .reviews_mut()
        .insert(0, obs_record("obs:0", "api", "alice", "devel:foo/foo"));
    assert_eq!(index.candidates(&queue, "foo", "foo"), vec![0, 1, 2]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn git_failure_affected_packages_unions_named_and_factory_wide_failures() {
    let failure = |packages: &[&str]| crate::hygiene::GitScopeFailure {
        project: "devel:foo".to_string(),
        packages: packages.iter().map(|name| name.to_string()).collect(),
        error: "offline".to_string(),
    };
    let factory = vec!["foo".to_string(), "bar".to_string()];
    let named = failure(&["baz"]);
    let nameless = failure(&[]);
    // A failure naming packages affects those; a failure
    // naming none affects the whole Factory list.
    let affected = git_failure_affected_packages([&named, &nameless], Some(&factory));
    assert_eq!(
        affected,
        std::collections::HashSet::from(["foo", "bar", "baz"])
    );
    // With no Factory list known, a nameless failure
    // affects nothing it cannot name.
    let affected = git_failure_affected_packages([&nameless], None);
    assert!(affected.is_empty());
    let affected = git_failure_affected_packages([&named], None);
    assert_eq!(affected, std::collections::HashSet::from(["baz"]));
}

#[test]
fn gate_input_returns_auth_error_when_the_forge_rejects_credentials() {
    // Rotated credentials must abort the run, never gate/skip
    // every package with a green exit: an AuthFailed forge
    // read returns `GateError::Auth` instead of an input
    // error. The counterfactual is the 500 client above — a
    // non-auth failure still returns Ok with the devel error
    // chained into `input_errors`, so the gate CheckFaileds
    // the one package and the batch continues. The read that
    // proves it is the per-record request read: it runs on the
    // instance's credentialed client, so a 401 there is an
    // auth rejection, while the devel lookup is a public read
    // whose 401 is only a network error.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(obs_record(
        "obs:42",
        "api",
        "scarabeusiv",
        "openSUSE:Factory/foo",
    ));
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
            "Name: foo\nVersion: 1.0\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
            "",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
        )
        .with_status(
            "https://api.opensuse.org/request/42?withhistory=1",
            401,
            "unauthorized",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let obs: &'static crate::credential_policy::SshObsClient<'static> = Box::leak(Box::new(
        crate::test_support::test_obs_client_as(http, "freshcrab"),
    ));
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert("api".to_string(), obs);
    let source = PipelineGateSource::new(
        obs,
        identities,
        Some(empty_discovery_record()),
        instance_obs,
        None,
    );
    let err = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap_err();
    assert!(
        err.is_auth(),
        "an auth failure must return GateError::Auth, got: {err}"
    );
}

#[test]
fn gate_input_keeps_the_discovery_error_on_early_devel_returns() {
    // Reviewer discovery failed this run (no record) and the
    // devel lookup returns early: the discovery error pushed
    // above must survive in `input_errors` on both early
    // returns, so CheckFailed keeps full context instead of
    // only the devel half.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    // No devel project: the Ok(None) arm.
    let source = PipelineGateSource::new(
        no_devel_gate_obs(),
        InstanceIdentities::new(),
        None,
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("reviewer discovery: no record")),
        "input_errors was: {:?}",
        input.input_errors
    );
    // Devel lookup fails: the Err arm chains both errors.
    let source = PipelineGateSource::new(
        broken_gate_obs(),
        InstanceIdentities::new(),
        None,
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("reviewer discovery: no record")),
        "input_errors was: {:?}",
        input.input_errors
    );
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("devel project lookup failed")),
        "input_errors was: {:?}",
        input.input_errors
    );
}

#[test]
fn gate_input_early_returns_name_the_package() {
    // Every early GateInput return names the package it
    // gates: a nameless input cannot be matched back to the
    // queued entry, so its fail-closed error would attach to
    // nothing. The no-devel return also carries
    // devel_scmsync Some(false) (no devel project, not an
    // unread one) and keeps the discovery error as its only
    // input error; the failed-lookup return chains both
    // errors and leaves devel_scmsync unread.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    // No OBS client for the entry's instance.
    let mut tagged = gate_entry("1.9", "2.0");
    tagged.instance = "missing".to_string();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        None,
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &tagged).unwrap();
    assert_eq!(input.package, "foo");
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("no OBS client")),
        "input_errors was: {:?}",
        input.input_errors
    );
    // No devel project: the scope resolution records none.
    let resolutions: std::collections::BTreeMap<String, Option<(String, String)>> =
        [("foo".to_string(), None)].into_iter().collect();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        None,
        std::collections::HashMap::new(),
        Some("default".to_string()),
    )
    .with_devel_resolutions(resolutions);
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert_eq!(input.package, "foo");
    assert_eq!(input.devel_scmsync, Some(false));
    assert_eq!(
        input.input_errors.len(),
        1,
        "input_errors was: {:?}",
        input.input_errors
    );
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("reviewer discovery: no record")),
        "input_errors was: {:?}",
        input.input_errors
    );
    // Devel lookup fails.
    let source = PipelineGateSource::new(
        broken_gate_obs(),
        InstanceIdentities::new(),
        None,
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert_eq!(input.package, "foo");
    assert_eq!(input.devel_scmsync, None);
    assert_eq!(
        input.input_errors.len(),
        2,
        "input_errors was: {:?}",
        input.input_errors
    );
}

#[test]
fn gate_reads_the_merged_default_record_not_the_split_pair() {
    // The merged discovery record for the default dual-forge
    // config is one `default` instance with both legs known:
    // the gate scoped to filing alias `default` finds no
    // discovery error and can proceed. The counterfactual is
    // the pre-merge shape — two `default` records, each
    // UNKNOWN on its missing arm — which fails every package
    // closed on the pair.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let merged = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-04T00:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "default".to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            ..Default::default()
        }],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(merged),
        std::collections::HashMap::new(),
        Some("default".to_string()),
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(
        !input
            .input_errors
            .iter()
            .any(|e| e.contains("reviewer discovery")),
        "input_errors was: {:?}",
        input.input_errors
    );
    // The counterfactual: the split pair fails closed.
    let split = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-04T00:00:00Z".to_string(),
        instances: vec![
            ReviewerDiscoveryInstance {
                alias: "default".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Unknown("no acting identity on the Gitea arm".to_string()),
                ..Default::default()
            },
            ReviewerDiscoveryInstance {
                alias: "default".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Unknown("no acting identity on the OBS arm".to_string()),
                gitea_leg: LegOutcome::Known,
                ..Default::default()
            },
        ],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(split),
        std::collections::HashMap::new(),
        Some("default".to_string()),
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("reviewer discovery: gitea leg not known on instance default")),
        "input_errors was: {:?}",
        input.input_errors
    );
}

#[test]
fn gate_input_passes_listed_unknown_items_and_fails_unlisted_ones() {
    // A listed unknown with a stable reason is a recorded
    // known-unknown: it does not fail the gate. An unlisted
    // unknown still fails closed — and so does a listed
    // unknown whose reason this run is transient: the
    // transient read may succeed next run, so it keeps
    // failing until the item is reclassified. The list keys
    // on "{alias}:{handle}".
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = gate_entry("1.9", "2.0");
    let record = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-14T15:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "default".to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            unknown_items: vec![
                StoredUnknownItem {
                    handle: "obs:59129".to_string(),
                    reason: "target repository is not project/package".to_string(),
                },
                StoredUnknownItem {
                    handle: "obs:99999".to_string(),
                    reason: "detail budget reached".to_string(),
                },
            ],
            ..Default::default()
        }],
    };
    // Only obs:59129 listed: the gate fails on obs:99999.
    let listed: BTreeSet<(String, String)> = [(
        "default".to_string(),
        UnknownItemRecord::key_for("default", "obs:59129"),
    )]
    .into_iter()
    .collect();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record.clone()),
        std::collections::HashMap::new(),
        Some("default".to_string()),
    )
    .with_listed_unknowns(listed);
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("1 unknown item(s)")),
        "input_errors was: {:?}",
        input.input_errors
    );
    assert!(
        input.input_errors.iter().any(|e| e.contains("obs:99999")),
        "input_errors was: {:?}",
        input.input_errors
    );
    // Both listed: the stable obs:59129 is exempt, but the
    // transient obs:99999 still fails — listing exempts only
    // a stable reason, never a transient re-read.
    let listed: BTreeSet<(String, String)> = [
        (
            "default".to_string(),
            UnknownItemRecord::key_for("default", "obs:59129"),
        ),
        (
            "default".to_string(),
            UnknownItemRecord::key_for("default", "obs:99999"),
        ),
    ]
    .into_iter()
    .collect();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("default".to_string()),
    )
    .with_listed_unknowns(listed);
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("1 unknown item(s)")),
        "input_errors was: {:?}",
        input.input_errors
    );
    assert!(
        input.input_errors.iter().any(|e| e.contains("obs:99999")),
        "input_errors was: {:?}",
        input.input_errors
    );
    assert!(
        !input.input_errors.iter().any(|e| e.contains("obs:59129")),
        "input_errors was: {:?}",
        input.input_errors
    );
}

#[test]
fn gate_input_still_fails_a_failed_leg_with_listed_unknowns() {
    // The listed-unknown exemption covers unknown items only:
    // an UNKNOWN leg still fails the gate closed.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = gate_entry("1.9", "2.0");
    let record = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-14T15:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "default".to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Unknown("search failed".to_string()),
            unknown_items: vec![StoredUnknownItem {
                handle: "obs:59129".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            ..Default::default()
        }],
    };
    let listed: BTreeSet<(String, String)> = [(
        "default".to_string(),
        UnknownItemRecord::key_for("default", "obs:59129"),
    )]
    .into_iter()
    .collect();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("default".to_string()),
    )
    .with_listed_unknowns(listed);
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("reviewer discovery: gitea leg not known on instance default")),
        "input_errors was: {:?}",
        input.input_errors
    );
    assert!(
        !input
            .input_errors
            .iter()
            .any(|e| e.contains("unknown item(s)")),
        "input_errors was: {:?}",
        input.input_errors
    );
}

#[test]
fn gate_multi_slash_binding_target_fails_closed() {
    // A stored binding with a multi-slash target (`a/b/c`,
    // a hand edit or a corrupt queue file — no forge emits a
    // second slash) must fail the gate closed, not be silently
    // skipped: the loose last-segment parse read `c`, which
    // matches neither the queued package nor its devel name,
    // so the record dropped out of the in-flight check and
    // the gate filed over it. The strict split reads it as
    // unparsable, like a target naming no package at all.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue
        .reviews_mut()
        .push(obs_record("obs:1", "default", "alice", "a/b/c"));
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        Some("default".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|error| error.contains("unparsable target repository for review record obs:1")),
        "expected the unparsable-target error, got {:?}",
        input.input_errors
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn filing_alias_for_prefers_the_filing_url_over_production() {
    // Two distinct identities: a custom default plus a
    // configured production instance. The filing alias is
    // the instance at the URL the pipeline files to — the
    // custom default when that is the effective obs_url —
    // never production by default, or untagged work, gate
    // reads, and the submitter login resolve to the wrong
    // instance's credentials.
    let instances = vec![
        Instance {
            alias: "default".to_string(),
            alias_configured: false,
            url: "https://api.suse.example".to_string(),
            obs_credentials: None,
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        },
        Instance {
            alias: "production".to_string(),
            alias_configured: true,
            url: "https://api.opensuse.org".to_string(),
            obs_credentials: None,
            gitea_credentials: None,
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        },
    ];
    assert_eq!(
        filing_alias_for(&instances, "https://api.suse.example").as_deref(),
        Some("default")
    );
    assert_eq!(
        filing_alias_for(&instances, "https://api.opensuse.org").as_deref(),
        Some("production")
    );
    assert_eq!(
        filing_alias_for(&instances, "https://api.example.invalid").as_deref(),
        None
    );
}

#[test]
fn gate_input_fails_closed_for_a_tagged_entry_with_no_client() {
    // A tagged entry whose instance has no client fails the
    // gate closed for that entry: the preflight reads must
    // never run on the default client, or the gate would
    // judge another instance's devel state as this entry's.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert("default".to_string(), gate_obs());
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        instance_obs,
        Some("default".to_string()),
    );
    let mut entry = gate_entry("1.9", "2.0");
    entry.instance = "missing".to_string();
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|error| error.contains("no OBS client for instance \"missing\"")),
        "expected the missing-client error, got {:?}",
        input.input_errors
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn client_username_resolves_per_instance_logins() {
    // The acting login is each instance's own username (Basic
    // or Signature credentials carry one):
    // the default instance falls back to the pipeline's own
    // (default) client, and any other instance without a
    // client has no login — its records read as foreign,
    // never as the default user's.
    let http = FakeHttpClient::new();
    let root = crate::credential_policy::SshObsClient::with_base_and_credentials(
        &http,
        "https://api.opensuse.org",
        geectl::auth::Credentials::Signature {
            username: "root-user".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let suse = crate::credential_policy::SshObsClient::with_base_and_credentials(
        &http,
        "https://api.suse.example",
        geectl::auth::Credentials::Signature {
            username: "suse-user".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert("suse".to_string(), &suse);
    let source = PipelineGateSource::new(
        &root,
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        instance_obs,
        Some("default".to_string()),
    );
    assert_eq!(source.client_username("suse").as_deref(), Some("suse-user"));
    assert_eq!(
        source.client_username("default").as_deref(),
        Some("root-user")
    );
    assert_eq!(source.client_username("missing"), None);
}

#[test]
fn gate_input_fails_closed_on_an_orphaned_filing_instance() {
    // The carried-forward UNKNOWN entry for a removed filing
    // instance fails the gate closed: the gate reads the
    // orphan as UNKNOWN, never as "nothing pending" from its
    // (discarded) buckets.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let discovery = ReviewerDiscoveryRecord {
        recorded_at: "2026-12-10T00:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "api".to_string(),
            user: String::new(),
            obs_leg: LegOutcome::Unknown("instance removed from the config: its records are orphaned and their last-known buckets are discarded".to_string()),
            gitea_leg: LegOutcome::Unknown("instance removed from the config: its records are orphaned and their last-known buckets are discarded".to_string()),
            github_leg: LegOutcome::Unknown("instance removed from the config: its records are orphaned and their last-known buckets are discarded".to_string()),
            gitlab_leg: LegOutcome::Unknown("instance removed from the config: its records are orphaned and their last-known buckets are discarded".to_string()),
            unknown_items: vec![StoredUnknownItem {
                handle: String::new(),
                reason: "instance removed from the config: its records are orphaned and their last-known buckets are discarded"
                    .to_string(),
            }],
            ..Default::default()
        }],
        unresolved_devel_packages: Vec::new(),
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(discovery),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|error| error.contains("leg not known on instance api")),
        "gate must fail closed on the orphaned filing instance, got {:?}",
        input.input_errors
    );
    let verdict = dispatch_gate(input).unwrap();
    assert_eq!(verdict.kind, GateKind::CheckFailed);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn gate_input_includes_bucket_c_contributor_prs() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(discovery_record(vec![ReviewerDiscoveryBucketItem {
            reference: "gitea:devel/foo#7".to_string(),
            package: "foo".to_string(),
        }])),
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert_eq!(
        input.contributor_incoming,
        vec!["gitea:devel/foo#7".to_string()]
    );
    let verdict = dispatch_gate(input).unwrap();
    assert_eq!(verdict.kind, GateKind::Incoming);
}

#[test]
fn gate_input_includes_github_contributor_items() {
    // A GitHub contributor item for the package gates INCOMING
    // like a bucket-C Gitea PR: it is a contributor's submission
    // awaiting the user's review.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(discovery_record_buckets(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![ReviewerDiscoveryBucketItem {
                reference: "github:geckonia/freshcrab#7".to_string(),
                package: "foo".to_string(),
            }],
            Vec::new(),
        )),
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert_eq!(
        input.contributor_incoming,
        vec!["github:geckonia/freshcrab#7".to_string()]
    );
    let verdict = dispatch_gate(input).unwrap();
    assert_eq!(verdict.kind, GateKind::Incoming);
}

#[test]
fn gate_input_includes_gitlab_contributor_items() {
    // A GitLab contributor item for the package gates INCOMING
    // like a bucket-C Gitea PR: it is a contributor's submission
    // awaiting the user's review.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(discovery_record_buckets(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![ReviewerDiscoveryBucketItem {
                reference: "gitlab:group/sub/foo!7".to_string(),
                package: "foo".to_string(),
            }],
        )),
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert_eq!(
        input.contributor_incoming,
        vec!["gitlab:group/sub/foo!7".to_string()]
    );
    let verdict = dispatch_gate(input).unwrap();
    assert_eq!(verdict.kind, GateKind::Incoming);
}

#[test]
fn gate_input_includes_secondary_host_github_contributor_items() {
    // A GitHub contributor item bucketed solely on a
    // secondary host gates INCOMING: the per-host bucket
    // maps chain into the gate, not only the primary
    // host's single field.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let mut github_by_host: std::collections::BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>> =
        std::collections::BTreeMap::new();
    github_by_host.insert(
        "ghe.example.com".to_string(),
        vec![ReviewerDiscoveryBucketItem {
            reference: "github:geckonia/other#5".to_string(),
            package: "foo".to_string(),
        }],
    );
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(discovery_record_buckets_by_host(
            github_by_host,
            std::collections::BTreeMap::new(),
        )),
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert_eq!(
        input.contributor_incoming,
        vec!["github:geckonia/other#5".to_string()]
    );
    let verdict = dispatch_gate(input).unwrap();
    assert_eq!(verdict.kind, GateKind::Incoming);
}

#[test]
fn gate_input_includes_secondary_host_gitlab_contributor_items() {
    // A GitLab contributor item bucketed solely on a
    // secondary host gates INCOMING, as for GitHub.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let mut gitlab_by_host: std::collections::BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>> =
        std::collections::BTreeMap::new();
    gitlab_by_host.insert(
        "gitlab.example.org".to_string(),
        vec![ReviewerDiscoveryBucketItem {
            reference: "gitlab:group/other!8".to_string(),
            package: "foo".to_string(),
        }],
    );
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(discovery_record_buckets_by_host(
            std::collections::BTreeMap::new(),
            gitlab_by_host,
        )),
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert_eq!(
        input.contributor_incoming,
        vec!["gitlab:group/other!8".to_string()]
    );
    let verdict = dispatch_gate(input).unwrap();
    assert_eq!(verdict.kind, GateKind::Incoming);
}

#[test]
fn gate_input_dedupes_primary_host_contributor_items() {
    // A primary-host item sits in both its single field
    // and its per-host map entry: it gates INCOMING once,
    // not twice in the reason.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let item = ReviewerDiscoveryBucketItem {
        reference: "github:geckonia/freshcrab#7".to_string(),
        package: "foo".to_string(),
    };
    let mut record = discovery_record_buckets(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![item.clone()],
        Vec::new(),
    );
    record.instances[0]
        .bucket_github_by_host
        .insert("github.com".to_string(), vec![item]);
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert_eq!(
        input.contributor_incoming,
        vec!["github:geckonia/freshcrab#7".to_string()]
    );
    let verdict = dispatch_gate(input).unwrap();
    assert_eq!(verdict.kind, GateKind::Incoming);
}

#[test]
fn gate_input_ignores_other_package_github_gitlab_items() {
    // A GitHub or GitLab contributor item for another package
    // does not gate this filing: the package filter applies to
    // the forge buckets like it does to buckets A, B and C.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(discovery_record_buckets(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![ReviewerDiscoveryBucketItem {
                reference: "github:geckonia/bar#7".to_string(),
                package: "bar".to_string(),
            }],
            vec![ReviewerDiscoveryBucketItem {
                reference: "gitlab:group/sub/bar!7".to_string(),
                package: "bar".to_string(),
            }],
        )),
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(input.contributor_incoming.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}

#[test]
fn gate_github_gitlab_contributor_on_other_instance_does_not_gate_filing() {
    // A GitHub or GitLab contributor item on a non-filing
    // instance must not INCOMING-gate a filing on the first:
    // the instance filter applies to the forge buckets like it
    // does to buckets A, B and C.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let record = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "other".to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            bucket_github: vec![ReviewerDiscoveryBucketItem {
                reference: "github:geckonia/freshcrab#7".to_string(),
                package: "foo".to_string(),
            }],
            bucket_gitlab: vec![ReviewerDiscoveryBucketItem {
                reference: "gitlab:group/sub/foo!7".to_string(),
                package: "foo".to_string(),
            }],
            ..Default::default()
        }],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(input.contributor_incoming.is_empty());
    assert!(input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}

#[test]
fn bucket_items_uses_the_strict_split_for_targets() {
    // A retargeted `a/b/c` target stores `""` (the fail-closed
    // encoding the gate matches to every package), never the
    // loose last segment `c` — the gate would match `c` to the
    // wrong package and file over it. A well-formed target
    // still stores its package, and a target naming no package
    // stores `""` too.
    use geectl::pull_request::{PullRequestEndpoint, PullRequestRef, PullRequestStatus};
    let summary =
        |reference: PullRequestRef, repository: &str| geectl::pull_request::PullRequestSummary {
            reference,
            title: String::new(),
            author: String::new(),
            status: PullRequestStatus::Open,
            source: PullRequestEndpoint {
                repository: String::new(),
                branch: None,
                commit: None,
            },
            target: PullRequestEndpoint {
                repository: repository.to_string(),
                branch: None,
                commit: None,
            },
            action_count: 1,
        };
    let items = bucket_items(
        ForgeKind::Obs,
        &[
            summary(PullRequestRef::Obs(1), "devel:foo/foo"),
            summary(PullRequestRef::Obs(2), "a/b/c"),
            summary(PullRequestRef::Obs(3), "devel:foo"),
        ],
    );
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].package, "foo");
    assert_eq!(items[1].package, "");
    assert_eq!(items[2].package, "");
}

#[test]
fn review_bucket_items_reads_the_last_segment() {
    // A nested GitLab path stores its project, not the empty
    // fail-closed package the strict split would give it: the
    // gate matches the item to its project only. A two-segment
    // target reads the same as before, and an unparsable
    // target still stores "".
    let row = |target: &str| ReviewRow {
        handle: "gitlab:gitlab.example.com:42!7".to_string(),
        author: "alice".to_string(),
        target: target.to_string(),
        reference: "gitlab:group/sub/project!7".to_string(),
        status: "opened".to_string(),
        asked_direct: Vec::new(),
        asked_teams: Vec::new(),
        assignees: Vec::new(),
    };
    let items = review_bucket_items(
        ForgeKind::GitLab,
        &[
            row("group/sub/project"),
            row("geckonia/freshcrab"),
            row("not-a-target"),
        ],
    );
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].package, "project");
    assert_eq!(items[1].package, "freshcrab");
    assert_eq!(items[2].package, "");
}

#[test]
fn gate_input_includes_empty_package_bucket_items() {
    // A bucket item whose target was unparsable (empty package)
    // cannot be proven irrelevant, so it gates like a match:
    // filing over it would submit on top of an unknown
    // in-flight update.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(discovery_record(vec![ReviewerDiscoveryBucketItem {
            reference: "gitea:devel/foo#7".to_string(),
            package: "".to_string(),
        }])),
        std::collections::HashMap::new(),
        None,
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert_eq!(
        input.contributor_incoming,
        vec!["gitea:devel/foo#7".to_string()]
    );
    let verdict = dispatch_gate(input).unwrap();
    assert_eq!(verdict.kind, GateKind::Incoming);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

/// An OBS client over canned reads for Factory package `foo`
/// whose devel package is renamed: devel `devel:foo/foo-renamed`
/// with a failed build cell for the renamed name. The client
/// carries a Signature credential: the build-results read
/// refuses unauthenticated calls before any request.
fn renamed_gate_obs() -> &'static crate::credential_policy::SshObsClient<'static> {
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
        )
        .with(
            "https://api.opensuse.org/build/devel:foo/_result?package=foo-renamed&multibuild=1",
            "<resultlist state=\"abc\"><result project=\"devel:foo\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\" dirty=\"false\"><status package=\"foo-renamed\" code=\"failed\"/></result></resultlist>",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    Box::leak(Box::new(crate::test_support::test_obs_client_as(
        http,
        "freshcrab",
    )))
}

#[test]
fn build_results_judges_a_renamed_devel_package() {
    let source = PipelineGateSource::new(
        renamed_gate_obs(),
        InstanceIdentities::new(),
        None,
        std::collections::HashMap::new(),
        None,
    );
    let (results, build_package) = source.build_results(&gate_entry("1.9", "2.0")).unwrap();
    assert_eq!(build_package, "foo-renamed");
    assert_eq!(results.project, "devel:foo");
    assert_eq!(results.results.results.len(), 1);
    assert_eq!(
        results.results.results[0].statuses[0].package,
        "foo-renamed"
    );
    assert_eq!(results.results.results[0].statuses[0].code, "failed");
    // Judged on the devel name the matrix settles Failed: the
    // dispatcher waits instead of filing.
    let (verdict, _) = judge_build(&results, &build_package, None, 1000);
    assert_eq!(verdict, BuildWaitVerdict::Failed);
    // The counterfactual: the Factory name finds no cells in
    // the matrix and reads NoAnswer; filing on that reading
    // would proceed on the failed devel build.
    let (verdict, _) = judge_build(&results, "foo", None, 1000);
    assert_eq!(verdict, BuildWaitVerdict::NoAnswer);
}

#[test]
fn gate_scope_follows_the_entry_instance() {
    // A tagged entry gates only on its own instance's buckets:
    // the filing alias scopes unlabeled entries only. The
    // counterfactual scopes every entry to the filing
    // instance — another instance's
    // contributor items then INCOMING-gated a filing on the
    // first.
    let source = PipelineGateSource::new(
        renamed_gate_obs(),
        InstanceIdentities::new(),
        None,
        std::collections::HashMap::new(),
        Some("suse".to_string()),
    );
    let mut tagged = gate_entry("1.9", "2.0");
    tagged.instance = "production".to_string();
    assert!(source.instance_in_gate_scope(&tagged, "production"));
    assert!(!source.instance_in_gate_scope(&tagged, "suse"));
    let unlabeled = gate_entry("1.9", "2.0");
    assert!(source.instance_in_gate_scope(&unlabeled, "suse"));
    assert!(!source.instance_in_gate_scope(&unlabeled, "production"));
    // No filing alias and no tag: everything is in scope.
    let unscoped = PipelineGateSource::new(
        renamed_gate_obs(),
        InstanceIdentities::new(),
        None,
        std::collections::HashMap::new(),
        None,
    );
    assert!(unscoped.instance_in_gate_scope(&unlabeled, "production"));
}

/// Landed compares devel against the upstream version: devel
/// at 1.0 with upstream at 1.0 already holds the update, even
/// though Factory still sits at 1.9.
#[test]
fn gate_landed_compares_devel_to_upstream() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "1.0"))
        .unwrap();
    assert!(input.landed);
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::LandedStop);
}

#[test]
fn gate_landed_when_devel_is_newer_than_candidate() {
    // Devel spec is 1.0 (gate_obs), candidate upstream is
    // 0.9: devel already past the candidate reads landed,
    // never a downgrade dispatch.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("0.8", "0.9"))
        .unwrap();
    assert!(input.landed, "devel newer than candidate must read landed");
}

/// The normal pre-update state — devel at 1.0, Factory at 1.0,
/// upstream at 2.0 — has not landed: comparing against the
/// Factory version would STOP every package.
#[test]
fn gate_not_landed_when_devel_matches_factory_only() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.0", "2.0"))
        .unwrap();
    assert!(!input.landed);
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}

/// A bucket item names its devel package: with a renamed
/// devel package the item still gates INCOMING.
#[test]
fn gate_contributor_match_uses_devel_name_too() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let source = PipelineGateSource::new(
        renamed_gate_obs_full(&[]),
        InstanceIdentities::new(),
        Some(discovery_record(vec![ReviewerDiscoveryBucketItem {
            reference: "gitea:devel/foo#7".to_string(),
            package: "foo-renamed".to_string(),
        }])),
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert_eq!(
        input.contributor_incoming,
        vec!["gitea:devel/foo#7".to_string()]
    );
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Incoming);
}

#[test]
fn cached_due_only_gates_the_matching_factory_work() {
    let request = single_submit_request(123, "alice", "home:alice", "devel:foo");
    for (instance, target, destination, hold) in [
        ("api", "devel:foo/foo", Some("alias"), false),
        ("api", "devel:foo/foo", Some("foo"), true),
        ("api", "devel:foo/foo-renamed", Some("foo"), true),
        ("other", "devel:foo/foo", Some("foo"), false),
        ("api", "old:project/foo", Some("foo"), false),
        ("api", "devel:foo/foo", None, true),
        ("api", "old:project/foo", None, false),
    ] {
        let mut queue = Queue::open(&tmp_path()).unwrap();
        let mut record = obs_record("obs:123", instance, "alice", target);
        record.verdict_role = "own-change".into();
        record.forward_verdict = Some("DUE".into());
        let mut value = serde_json::to_value(record).unwrap();
        if let Some(name) = destination {
            value["forward_factory_package"] = name.into();
        }
        queue
            .reviews_mut()
            .push(serde_json::from_value(value).unwrap());
        let requests = [("123", request.as_str())];
        let obs = if target.ends_with("/foo-renamed") {
            renamed_gate_obs_full(&requests)
        } else {
            gate_obs_with_requests(&requests)
        };
        let source = PipelineGateSource::new(
            obs,
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::from([("api".into(), obs)]),
            Some("api".into()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert_eq!(input.stranded_forward, hold, "{target} {destination:?}");
        assert_eq!(
            dispatch_gate(input).unwrap().kind == GateKind::Proceed,
            !hold
        );
    }
}

/// A review record targeting the renamed devel package still
/// gates: filtering on the Factory name only drops it before
/// any branch, and a duplicate could file over it.
#[test]
fn gate_review_records_match_renamed_devel_target() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(obs_record(
        "obs:123",
        "api",
        "scarabeusiv",
        "devel:foo/foo-renamed",
    ));
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
    let request = single_submit_request(123, "scarabeusiv", "home:scarabeusiv", "devel:foo");
    let obs = renamed_gate_obs_full(&[("123", request.as_str())]);
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert("api".to_string(), obs);
    let source = PipelineGateSource::new(
        obs,
        identities,
        Some(empty_discovery_record()),
        instance_obs,
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert_eq!(input.own_incoming, vec!["obs:123".to_string()]);
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Stop);
}

/// A request with more than one action fails the gate closed
/// instead of being silently skipped: its shape is unknown,
/// never "not an update in flight".
#[test]
fn gate_multi_action_request_fails_closed() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue
        .reviews_mut()
        .push(obs_record("obs:125", "api", "alice", "devel:foo/foo"));
    let request = multi_action_request();
    let obs = gate_obs_with_requests(&[("125", request.as_str())]);
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert("api".to_string(), obs);
    let source = PipelineGateSource::new(
        obs,
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        instance_obs,
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(!input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
}

#[test]
fn gate_partial_discovery_on_other_instance_proceeds() {
    // Partial discovery fails closed only on the filing
    // instance: the "other" instance's unknown leg means its
    // buckets are incomplete, not this package's filing state —
    // the filing instance ("api") is whole, so the gate
    // proceeds.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let record = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![
            ReviewerDiscoveryInstance {
                alias: "api".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                ..Default::default()
            },
            ReviewerDiscoveryInstance {
                alias: "other".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Unknown("search failed".to_string()),
                gitea_leg: LegOutcome::Known,
                unknown_items: vec![StoredUnknownItem {
                    handle: "obs:1".to_string(),
                    reason: "detail read failed".to_string(),
                }],
                ..Default::default()
            },
        ],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.0", "2.0"))
        .unwrap();
    assert!(
        input.input_errors.is_empty(),
        "non-filing partiality blocked the filing: {:?}",
        input.input_errors
    );
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}

#[test]
fn gate_partial_discovery_on_filing_instance_fails_closed() {
    // The counterfactual: the same partial leg on the filing
    // instance itself still fails closed — the gate must not
    // file on unknown buckets where the SR goes.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let record = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![
            ReviewerDiscoveryInstance {
                alias: "api".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Unknown("search failed".to_string()),
                gitea_leg: LegOutcome::Known,
                unknown_items: vec![StoredUnknownItem {
                    handle: "obs:1".to_string(),
                    reason: "detail read failed".to_string(),
                }],
                ..Default::default()
            },
            ReviewerDiscoveryInstance {
                alias: "other".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                ..Default::default()
            },
        ],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(!input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
}

#[test]
fn gate_unresolved_devel_package_fails_closed_only_for_that_package() {
    // A package whose devel name could not be resolved this
    // run fails closed on its own: the scope may have dropped
    // its contributor rows. Every other package is unaffected
    // — the failure does not degrade the whole batch.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let record = ReviewerDiscoveryRecord {
        unresolved_devel_packages: vec!["foo".to_string()],
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "api".to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            ..Default::default()
        }],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|error| error.contains("devel name for foo could not be resolved")),
        "expected the unresolved-devel error, got {:?}",
        input.input_errors
    );
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    let other = source
        .gate_input(&queue, "bar", &gate_entry("1.9", "2.0"))
        .unwrap();
    // (The fake has no canned devel lookup for bar, so the
    // gate reports that separately — the point here is only
    // that the unresolved-devel failure does not leak onto
    // an unrelated package.)
    assert!(
        !other
            .input_errors
            .iter()
            .any(|error| error.contains("could not be resolved")),
        "an unrelated package must not inherit the failure: {:?}",
        other.input_errors
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn gate_contributor_on_other_instance_does_not_gate_filing() {
    // A contributor item on a non-filing instance must not
    // INCOMING-gate a filing on the first: the gate files on
    // one instance, and the other instance's buckets are that
    // instance's state.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let record = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "other".to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            bucket_a: vec![ReviewerDiscoveryBucketItem {
                reference: "obs:9".to_string(),
                package: "foo".to_string(),
            }],
            ..Default::default()
        }],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(input.contributor_incoming.is_empty());
    assert!(input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}

#[test]
fn gate_review_record_on_other_instance_does_not_gate_filing() {
    // An open record on a non-filing instance must not
    // STOP-gate a filing on the first: the record is that
    // instance's state, and the gate never even reads its
    // request — no client for the other instance is needed.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue
        .reviews_mut()
        .push(obs_record("obs:124", "other", "alice", "devel:foo/foo"));
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
    identities.insert("other".to_string(), (Some("mallory".to_string()), None));
    let source = PipelineGateSource::new(
        gate_obs(),
        identities,
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(input.foreign_in_flight.is_empty());
    assert!(input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}

#[test]
fn gate_gitea_identity_unproven_on_other_instance_does_not_fail_filing() {
    // An unresolved Gitea identity on a non-filing instance
    // must not CheckFailed every filing on the first: the
    // record is skipped by the instance filter before the
    // identity is ever consulted.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(gitea_record(
        "gitea:devel/foo#9",
        "other",
        "alice",
        "devel:foo/foo",
    ));
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}

#[test]
fn gate_unparsable_target_review_record_fails_closed() {
    // A review record whose target names no package cannot be
    // classified: it fails the gate closed instead of being
    // silently skipped — filing over it would submit on top
    // of an unknown in-flight update.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue
        .reviews_mut()
        .push(obs_record("obs:126", "api", "alice", "openSUSE:Factory"));
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(
        input
            .input_errors
            .iter()
            .any(|e| e.contains("unparsable target repository")),
        "input_errors was: {:?}",
        input.input_errors
    );
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
}

/// The OBS identity is scoped per instance: `scarabeusiv` on
/// `api` does not make a record by that login on `other` the
/// user's own — it reads as foreign in flight. This reads
/// with filing_alias None (all-instance reads); with a
/// filing alias
/// the other-instance record is skipped by the instance
/// filter, not partitioned.
#[test]
fn gate_obs_identity_is_scoped_per_instance() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(obs_record(
        "obs:124",
        "other",
        "scarabeusiv",
        "devel:foo/foo",
    ));
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
    identities.insert("other".to_string(), (Some("mallory".to_string()), None));
    let request = single_submit_request(124, "scarabeusiv", "home:scarabeusiv", "devel:foo");
    let obs = gate_obs_with_requests(&[("124", request.as_str())]);
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert("api".to_string(), obs);
    // The record lives on `other`, so the gate reads request 124
    // on the `other` client; the one canned client stands in
    // for both instances here.
    instance_obs.insert("other".to_string(), obs);
    let source = PipelineGateSource::new(
        obs,
        identities,
        Some(empty_discovery_record()),
        instance_obs,
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(input.own_incoming.is_empty());
    assert_eq!(input.foreign_in_flight, vec!["obs:124".to_string()]);
}

#[test]
fn gate_exempts_listed_stable_unknowns_but_not_transient_ones() {
    // A fresh unknown whose key is listed and whose reason is
    // stable is a known-unknown and does not fail the gate —
    // the reason need not be the one it listed with, only
    // stable: the item is still unclassifiable for a stable
    // reason. An unlisted unknown fails, and a listed item
    // failing transiently this run fails too — the list
    // records the stable classification, not a blanket pass.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let mut record = empty_discovery_record();
    record.instances.push(ReviewerDiscoveryInstance {
        alias: "api".to_string(),
        user: String::new(),
        obs_leg: LegOutcome::Known,
        gitea_leg: LegOutcome::Known,
        github_leg: LegOutcome::Known,
        gitlab_leg: LegOutcome::Known,
        unknown_items: vec![
            // Listed, but failing for a different stable
            // reason than it listed with: still exempt.
            StoredUnknownItem {
                handle: "obs:1".to_string(),
                reason: "unrecognized review target part: \"group foo\"".to_string(),
            },
            StoredUnknownItem {
                handle: "obs:2".to_string(),
                reason: "detail budget reached".to_string(),
            },
            StoredUnknownItem {
                handle: "obs:3".to_string(),
                reason: "target repository is not project/package".to_string(),
            },
        ],
        ..Default::default()
    });
    let listed: std::collections::BTreeSet<(String, String)> = [
        (
            "api".to_string(),
            UnknownItemRecord::key_for("api", "obs:1"),
        ),
        (
            "api".to_string(),
            UnknownItemRecord::key_for("api", "obs:2"),
        ),
    ]
    .into_iter()
    .collect();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    )
    .with_listed_unknowns(listed);
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.0", "2.0"))
        .unwrap();
    assert_eq!(input.input_errors.len(), 1);
    assert!(input.input_errors[0].contains("2 unknown item(s)"));
    assert!(input.input_errors[0].contains("obs:2: detail budget reached"));
    assert!(!input.input_errors[0].contains("obs:1"));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gate_exempts_listed_unknowns_only_for_the_owning_instance() {
    // Instance `a` reporting handle `b:obs:1` keys as
    // `a:b:obs:1`, while `a:b`'s listed `obs:1` keys as
    // `a%3Ab:obs:1` — the keys differ, and the exemption
    // compares the owning alias exactly besides, so `a`'s
    // item still fails the gate while `a:b`'s stays exempt.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let mut record = empty_discovery_record();
    record.instances.push(ReviewerDiscoveryInstance {
        alias: "a".to_string(),
        user: String::new(),
        obs_leg: LegOutcome::Known,
        gitea_leg: LegOutcome::Known,
        github_leg: LegOutcome::Known,
        gitlab_leg: LegOutcome::Known,
        unknown_items: vec![StoredUnknownItem {
            handle: "b:obs:1".to_string(),
            reason: "target repository is not project/package".to_string(),
        }],
        ..Default::default()
    });
    let listed: std::collections::BTreeSet<(String, String)> = [(
        "a:b".to_string(),
        UnknownItemRecord::key_for("a:b", "obs:1"),
    )]
    .into_iter()
    .collect();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("a".to_string()),
    )
    .with_listed_unknowns(listed);
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.0", "2.0"))
        .unwrap();
    assert_eq!(input.input_errors.len(), 1);
    assert!(input.input_errors[0].contains("1 unknown item(s)"));
    assert!(input.input_errors[0].contains("b:obs:1"));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gate_reuses_the_discovery_scope_devel_resolution() {
    // The discovery scope already resolved every queued
    // package's devel name on the filing instance this run:
    // the gate reuses that resolution instead of re-reading
    // it, and a second gate evaluation of the same
    // (instance, package) issues no second read either — the
    // per-run cache covers the explicit devel read and the
    // landed check reads the version from the spec already
    // fetched, never a second devel lookup.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
            "Name: foo\nVersion: 1.0\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
            "",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = gate_entry("1.0", "2.0");
    let factory_meta = "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta";
    // With the scope's resolution the gate never reads the
    // Factory meta, across two evaluations.
    let mut resolutions = std::collections::BTreeMap::new();
    resolutions.insert(
        "foo".to_string(),
        Some(("devel:foo".to_string(), "foo".to_string())),
    );
    let source = PipelineGateSource::new(
        obs,
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    )
    .with_devel_resolutions(resolutions);
    let _ = source.gate_input(&queue, "foo", &entry).unwrap();
    let _ = source.gate_input(&queue, "foo", &entry).unwrap();
    // The meta read is credentialed in geectl 0.4.0, so it
    // lands in authed_gets, not gets.
    assert!(!http.authed_gets().iter().any(|url| url == factory_meta));
    // Without it, the Factory meta is read once for both
    // evaluations — the per-run cache, not one read per call.
    let source = PipelineGateSource::new(
        obs,
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let _ = source.gate_input(&queue, "foo", &entry).unwrap();
    let _ = source.gate_input(&queue, "foo", &entry).unwrap();
    assert_eq!(
        http.authed_gets()
            .iter()
            .filter(|url| *url == factory_meta)
            .count(),
        1
    );
    let _ = std::fs::remove_file(&path);
}

/// An OBS client over canned reads for Factory package `foo`
/// whose devel spec body is the caller's: the landed check's
/// macro-`Version:` case reads the version from this spec.
fn gate_obs_with_spec(spec: &str) -> &'static crate::credential_policy::SshObsClient<'static> {
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
            spec,
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
            "",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    Box::leak(Box::new(crate::test_support::test_obs_client(http)))
}

#[test]
fn gate_landed_reads_the_macro_expanded_spec_version() {
    // The landed check reads the version from the devel spec
    // through the canonical macro-expanded parser, not
    // geectl's literal read: a `Version: %{version}` resolves
    // against the spec's own `%define`, so a spec whose
    // define names the upstream version reads landed, and
    // one whose define names another version does not.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = gate_entry("1.0", "2.0");
    let matching = gate_obs_with_spec("Name: foo\n%define version 2.0\nVersion: %{version}\n");
    let source = PipelineGateSource::new(
        matching,
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(input.landed, "errors: {:?}", input.input_errors);
    let other = gate_obs_with_spec("Name: foo\n%define version 1.5\nVersion: %{version}\n");
    let source = PipelineGateSource::new(
        other,
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source.gate_input(&queue, "foo", &entry).unwrap();
    assert!(!input.landed, "errors: {:?}", input.input_errors);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn gate_landed_judges_devel_epoch() {
    // Epoch 1 at devel 0.9 has landed past candidate 2.0;
    // epoch zero at 0.9 has not; a guarded epoch is an
    // input error, never a dispatch.
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let entry = gate_entry("0.8", "2.0");
    for (spec, landed, input_error) in [
        ("Name: foo\nEpoch: 1\nVersion: 0.9\n", true, false),
        ("Name: foo\nEpoch: 0\nVersion: 0.9\n", false, false),
        (
            "Name: foo\n%if 0%{?suse_version}\nEpoch: 1\n%endif\nVersion: 0.9\n",
            false,
            true,
        ),
    ] {
        let source = PipelineGateSource::new(
            gate_obs_with_spec(spec),
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert_eq!(input.landed, landed, "{spec}: {:?}", input.input_errors);
        assert_eq!(
            input
                .input_errors
                .iter()
                .any(|error| error.contains("cannot judge EVR")),
            input_error,
            "{spec}: {:?}",
            input.input_errors
        );
    }
    let _ = std::fs::remove_file(&path);
}

/// The Gitea identity is scoped per instance: `alice` on `api`
/// does not prove a record by that login on `other` is the
/// user's own, and with a scmsync devel project the unproven
/// ownership fails the gate closed instead of passing PROCEED.
#[test]
fn gate_gitea_identity_is_scoped_per_instance() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(gitea_record(
        "gitea:devel/foo#9",
        "other",
        "alice",
        "devel:foo/foo",
    ));
    let mut identities = InstanceIdentities::new();
    identities.insert(
        "api".to_string(),
        (Some("scarabeusiv".to_string()), Some("alice".to_string())),
    );
    let source = PipelineGateSource::new(
        gate_obs(),
        identities.clone(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(input.own_prs.is_empty());
    assert!(!input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    // The same record on `api`, where `alice` is the resolved
    // Gitea identity, is own: no error, and the gate STOPs.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(gitea_record(
        "gitea:devel/foo#9",
        "api",
        "alice",
        "devel:foo/foo",
    ));
    let source = PipelineGateSource::new(
        gate_obs(),
        identities,
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(input.input_errors.is_empty());
    assert_eq!(input.own_prs, vec!["gitea:devel/foo#9".to_string()]);
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Stop);
}

/// A partial reviewer-discovery record fails the gate closed:
/// empty buckets from an UNKNOWN leg with unreadable items are
/// not "nothing pending".
#[test]
fn gate_partial_discovery_fails_closed() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let incomplete = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![ReviewerDiscoveryInstance {
            alias: "api".to_string(),
            user: "scarabeusiv".to_string(),
            obs_leg: LegOutcome::Unknown("search failed".to_string()),
            gitea_leg: LegOutcome::Known,
            unknown_items: vec![StoredUnknownItem {
                handle: "obs:1".to_string(),
                reason: "detail read failed".to_string(),
            }],
            ..Default::default()
        }],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(incomplete),
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(!input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
}

/// The same numeric OBS request id on two instances is two
/// requests: each is read on its own instance's client, never
/// both on the filing instance's. The two request 42s differ in
/// shape — a single submit on `api`, a multi-action request on
/// `other` — so a filing-client read of both misjudges the
/// other record as a clean single submit instead of failing
/// it closed. Observed with filing_alias None (all-instance
/// reads): with a filing alias the other-instance record is
/// skipped by the instance filter.
#[test]
fn gate_obs_request_reads_per_instance() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(obs_record(
        "obs:42",
        "api",
        "scarabeusiv",
        "openSUSE:Factory/foo",
    ));
    queue
        .reviews_mut()
        .push(obs_record("obs:42", "other", "alice", "devel:foo/foo"));
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
    identities.insert("other".to_string(), (Some("mallory".to_string()), None));
    // The filing (api) instance's request 42 is a clean single
    // submit: outgoing. The other instance's request 42 carries
    // a second action, so its record fails closed and never
    // reads as foreign in flight.
    let api_request =
        single_submit_request(42, "scarabeusiv", "home:scarabeusiv", "openSUSE:Factory");
    let other_request = multi_action_request();
    let api_obs = gate_obs_with_requests(&[("42", api_request.as_str())]);
    let other_http = FakeHttpClient::new().with(
        "https://api.example.org/request/42?withhistory=1",
        other_request.as_str(),
    );
    let other_http: &'static FakeHttpClient = Box::leak(Box::new(other_http));
    let other_obs = Box::leak(Box::new(
        crate::credential_policy::SshObsClient::with_base_and_credentials(
            other_http,
            "https://api.example.org",
            Credentials::Signature {
                username: "freshcrab".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap(),
    ));
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert("api".to_string(), api_obs);
    instance_obs.insert("other".to_string(), other_obs);
    let source = PipelineGateSource::new(
        api_obs,
        identities,
        Some(empty_discovery_record()),
        instance_obs,
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert_eq!(input.outgoing, vec!["obs:42".to_string()]);
    assert!(input.foreign_in_flight.is_empty());
    assert!(!input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
}

/// A package missing from devel (its spec 404s) is not landed
/// and does not fail the gate: the 404 is a fact, like the
/// spec/.changes read below it — the package proceeds to the
/// worker instead of blocking dispatch.
#[test]
fn gate_new_package_missing_from_devel_proceeds() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
            404,
            "not found",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
            "",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    let source = PipelineGateSource::new(
        obs,
        InstanceIdentities::new(),
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(!input.landed);
    assert!(input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}

/// A total reviewer-discovery failure fails the gate closed:
/// with no record the contributor buckets are unknown, so the
/// gate cannot PROCEED — it CheckFaileds instead of reading
/// the empty buckets as "nothing pending".
#[test]
fn gate_without_a_discovery_record_fails_closed() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        None,
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(!input.input_errors.is_empty());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
}

/// An unknown leg for the filing instance fails the gate
/// closed: when no instance matches the filing URL, reviewer
/// discovery records the filing instance as an unknown
/// synthetic instance, and the gate must fail closed on it --
/// never PROCEED over state it never read. The record here is
/// built by hand: a real "default" leg plus an unknown
/// "production" leg.
#[test]
fn gate_fails_closed_on_unknown_production_filing_instance() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let record = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![
            ReviewerDiscoveryInstance {
                alias: "default".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                ..Default::default()
            },
            unknown_discovery_instance(
                "production",
                "no production OBS instance in the geectl config: reviewer state there was never read",
            ),
        ],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        None,
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(
        input.input_errors.iter().any(|e| e.contains("production")),
        "input_errors was: {:?}",
        input.input_errors
    );
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
}

/// The same unknown leg, but the gate is scoped to a filing
/// alias naming another instance: a non-filing instance's
/// outage must not gate the filing — the gate proceeds on the
/// filing instance's own known state, and the unknown leg's
/// contributor rows are that instance's state, not this
/// filing's.
#[test]
fn gate_proceeds_despite_an_unknown_non_filing_instance() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let record = ReviewerDiscoveryRecord {
        unresolved_devel_packages: Vec::new(),
        recorded_at: "2026-12-02T00:00:00Z".to_string(),
        instances: vec![
            ReviewerDiscoveryInstance {
                alias: "default".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                ..Default::default()
            },
            unknown_discovery_instance(
                "production",
                "no production OBS instance in the geectl config: reviewer state there was never read",
            ),
        ],
    };
    let source = PipelineGateSource::new(
        gate_obs(),
        InstanceIdentities::new(),
        Some(record),
        std::collections::HashMap::new(),
        Some("default".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    assert!(
        input.input_errors.is_empty(),
        "the non-filing production leg must not error the gate, got {:?}",
        input.input_errors
    );
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}

/// The reviewer-role self-filter is scoped to the filing
/// instance: a login that is the user on another instance
/// never proves a role holder on the filing instance is self.
#[test]
fn gate_reviewer_role_filter_is_filing_instance_scoped() {
    let path = tmp_path();
    let queue = Queue::open(&path).unwrap();
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
    identities.insert("other".to_string(), (Some("martin".to_string()), None));
    // "martin" holds the reviewer role on the filing devel
    // project — but is the user only on `other`, so the role
    // still counts: the flattened filter would drop him.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
            "Name: foo\nVersion: 1.0\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
            "",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><person userid=\"martin\" role=\"reviewer\"/><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    let source = PipelineGateSource::new(
        obs,
        identities,
        Some(empty_discovery_record()),
        std::collections::HashMap::new(),
        Some("api".to_string()),
    );
    let input = source
        .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
        .unwrap();
    match &input.reviewer_role {
        ReviewerRoleRead::Present(detail) => {
            assert!(detail.contains("martin"), "role detail was: {detail}");
        }
        other => panic!("reviewer role read as {other:?}, want Present(martin)"),
    }
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
}
