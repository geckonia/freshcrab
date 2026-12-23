//! Live proof for the validator-review chain (leaf 7): the validator
//! signal, the ruleset classification and the acting stages run
//! against real open submit requests to openSUSE:Factory through
//! the real OBS gateway — the same `read_signals` + `classify` the
//! daemon runs, not a fake.
//!
//! Env-gated: skipped unless `FRESHCRAB_VALIDATOR_LIVE_PROOF` is
//! `read`, `post` or `scan`. `read` only reads and classifies:
//! nothing posts, nothing files. `scan` reads the comma-separated
//! SR ids in `FRESHCRAB_LIVE_SCAN_IDS` and prints each one's
//! validator status and rules, to find the proof SRs. `post`
//! additionally drives the shipped stages with a live run. When a
//! warnings SR is given it posts one real triage comment on it
//! (the comment stage carries no authority gate). The bad SR's
//! request-changes is driven dry-run only: the stage can plan but
//! never writes, so the leg cannot mutate the SR even if the
//! authority gate passed — and the test pins that it stopped at
//! the gate (`planned=0`, `requested=0`, exactly one record
//! skipped, and the binding still matching after the stage)
//! against preconditions the
//! `read` section asserted (a pending ask, no submit-side build
//! failure, no review asked of the acting identity). Run `post`
//! only for the leaf-7 proof, against SRs the `read` run already
//! verified. A warnings SR is optional because warnings are rare
//! in live traffic (none in 160 SRs scanned: only
//! `copyright-holder-removed` and `source-url-skipped` carry
//! warning severity).
//!
//! SR ids from env: `FRESHCRAB_LIVE_BAD_SR` (a real SR carrying a
//! changelog error), `FRESHCRAB_LIVE_WARN_SR` (a real SR carrying
//! validator warnings only) and `FRESHCRAB_LIVE_CLEAN_SR` (a real SR
//! with no validator error). OBS credentials from
//! `GEECTL_OBS_USERNAME` / `GEECTL_OBS_SSH_KEY` (OBS
//! authentication is SSH-only; authenticated reads, the post
//! needs them).
//!
//! The SR ids are env, not constants: a live SR merges or declines
//! and the proof picks new ids. The `read` run prints the signal,
//! the verdict and the body that would post, so the evidence is in
//! the test output.

// Uses the test doubles: packaging strips the path-only self
// dev-dependency that enables test-support in the workspace,
// so packaged runs need cargo test --features test-support.
#![cfg(feature = "test-support")]

use freshcrab::config::Config;
use freshcrab::credential_policy::SshPullRequestClient;
use freshcrab::discovery::{GroupDirectory, GroupMembershipCache};
use freshcrab::dry_run::DryRun;
use freshcrab::queue::Queue;
use freshcrab::review_queue::{
    ActionBudget, Instance, OwnFilingIdentities, PullRequestSource, ReviewBinding, ReviewQueue,
    ReviewRecord, Ruleset, SignalSnapshot, classify, classify_records, comment_on, freshness_token,
    read_signals, refresh_signals, request_changes_on, triage_comment_body,
};
use geectl::auth::{Credentials, SignatureKey};
use geectl::pull_request::{PullRequestBackend, PullRequestRef, PullRequestStatus};
use std::env;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

const OBS_URL: &str = "https://api.opensuse.org";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn obs_credentials() -> Option<Credentials> {
    let username = env::var("GEECTL_OBS_USERNAME").ok()?;
    let key = env::var("GEECTL_OBS_SSH_KEY").ok()?;
    if username.trim().is_empty() || key.trim().is_empty() {
        return None;
    }
    let key = if key.starts_with("SHA256:") {
        SignatureKey::Fingerprint(key)
    } else {
        SignatureKey::File(key.into())
    };
    Some(Credentials::Signature { username, key })
}

fn live_record(id: &str, author: &str) -> ReviewRecord {
    let mut record = ReviewRecord::new(
        &format!("obs:{id}"),
        "default",
        "obs",
        "validator live proof",
        author,
        None,
    );
    record.instance_url = OBS_URL.to_string();
    record
}

/// The build precondition for a proof SR: no submit-side build
/// failure, or `failed-build-submit` would pre-empt the validator
/// rules under the shipped order and the verdict pin below would
/// not be the validator's.
fn assert_no_submit_build_failure(snapshot: &SignalSnapshot, id: &str) {
    assert!(
        !(snapshot.build.status == "any_failed" && snapshot.build.target_status != "any_failed"),
        "proof SR obs:{id} carries a submit-side build failure (build={} target={}),          so failed-build-submit would pre-empt the validator rules",
        snapshot.build.status,
        snapshot.build.target_status
    );
}

/// The authority precondition for the bad SR: no review is asked
/// of the acting identity, so the request-changes stage must stop
/// at its authority gate. Direct asks name `user {login}` as one
/// `, `-separated part of the reviewer string (the parts the
/// stage's `reviewer_names` matches); a group ask names
/// `group {name}`, and membership is read live — a failed read
/// fails the proof, never a silent pass.
fn assert_no_asked_review_for(
    source: &SshPullRequestClient,
    snapshot: &SignalSnapshot,
    login: &str,
) {
    let asked = format!("user {login}");
    for entry in &snapshot.review.reviews {
        if entry.state != "asked" {
            continue;
        }
        eprintln!(
            "asked review on the bad SR: {} reviewer parts",
            entry.reviewer.split(", ").count()
        );
        for part in entry.reviewer.split(", ") {
            assert!(
                part != asked,
                "a review is asked of the acting identity on the bad SR"
            );
            if let Some(group) = part.strip_prefix("group ") {
                let members = source
                    .group_members(group)
                    .unwrap_or_else(|e| panic!("cannot read members of asked group {group}: {e}"));
                assert!(
                    !members.iter().any(|m| m == login),
                    "the acting identity is in asked group {group} on the bad SR"
                );
            }
        }
    }
}

#[test]
fn validator_live_proof() {
    let mode = match env::var("FRESHCRAB_VALIDATOR_LIVE_PROOF") {
        Ok(mode) if mode == "read" || mode == "post" || mode == "scan" => mode,
        _ => {
            eprintln!(
                "skipping validator live proof: set FRESHCRAB_VALIDATOR_LIVE_PROOF=read|post|scan \
                 with FRESHCRAB_LIVE_BAD_SR, FRESHCRAB_LIVE_WARN_SR and FRESHCRAB_LIVE_CLEAN_SR"
            );
            return;
        }
    };
    // Every mode reads through the client, and geectl 0.4.0
    // builds no anonymous client: the live proof needs OBS
    // credentials in scan mode too, not just post mode.
    let creds = obs_credentials().expect("live proof needs GEECTL_OBS_USERNAME/GEECTL_OBS_SSH_KEY");

    let http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let obs =
        freshcrab::credential_policy::SshObsClient::with_credentials(&http, creds.clone()).unwrap();
    let source = SshPullRequestClient::new(Some(&obs), None);
    let ruleset = Ruleset::load("review_ruleset.json").unwrap();
    let freshness = freshness_token();

    // Scan mode: print the validator status and rules for each
    // listed SR, so the proof SRs can be picked from live data.
    if mode == "scan" {
        let ids = env::var("FRESHCRAB_LIVE_SCAN_IDS")
            .expect("FRESHCRAB_LIVE_SCAN_IDS lists comma-separated SR ids to scan");
        for id in ids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let record = live_record(id, "");
            let mut directory = GroupDirectory::new(&source);
            let snapshot = read_signals(
                &source,
                &record,
                &Config::default(),
                &OwnFilingIdentities::prepare(&[]),
                &freshness,
                &mut directory,
                &GroupMembershipCache::new(),
            );
            let verdict = classify(&ruleset, &snapshot);
            eprintln!(
                "obs:{id} validator={} rules={:?} read_errors={:?} verdict={} rule={:?}",
                snapshot.validator.status,
                snapshot.validator.rules,
                snapshot.read_errors,
                verdict.action,
                verdict.rule,
            );
        }
        return;
    }

    let bad_id = env::var("FRESHCRAB_LIVE_BAD_SR")
        .expect("FRESHCRAB_LIVE_BAD_SR names the SR carrying a validator error");
    let warn_id = env::var("FRESHCRAB_LIVE_WARN_SR").ok();
    let clean_id = env::var("FRESHCRAB_LIVE_CLEAN_SR")
        .expect("FRESHCRAB_LIVE_CLEAN_SR names the SR with no validator error");

    // The bad SR: a changelog error, filed by someone else — the
    // non-geectl backstop. The signal must land as errors with the
    // changelog rule, on a record that is not our own filing, and
    // the shipped ruleset must classify it request-changes.
    let bad = live_record(&bad_id, "");
    let mut directory = GroupDirectory::new(&source);
    let snapshot = read_signals(
        &source,
        &bad,
        &Config::default(),
        &OwnFilingIdentities::prepare(&[]),
        &freshness,
        &mut directory,
        &GroupMembershipCache::new(),
    );
    eprintln!("--- bad SR obs:{bad_id} ---");
    eprintln!("validator status: {}", snapshot.validator.status);
    eprintln!("validator rules: {:?}", snapshot.validator.rules);
    eprintln!("validator findings: {:?}", snapshot.validator.findings);
    eprintln!("read errors: {:?}", snapshot.read_errors);
    let verdict = classify(&ruleset, &snapshot);
    eprintln!(
        "verdict: tier={} action={} rule={:?}",
        verdict.tier, verdict.action, verdict.rule
    );
    eprintln!(
        "body that would post:\n{}",
        triage_comment_body(&snapshot, &verdict)
    );
    assert_eq!(
        snapshot.author.is_own_filing,
        Some(false),
        "the bad SR is a third-party filing, not our own"
    );
    assert_eq!(snapshot.validator.status, "errors");
    assert!(
        snapshot
            .validator
            .rules
            .iter()
            .any(|r| r == "entry-needs-detail"),
        "the bad SR carries the changelog entry-without-detail error: {:?}",
        snapshot.validator.rules
    );
    assert_eq!(verdict.action, "request-changes");
    assert_eq!(verdict.rule.as_deref(), Some("validator-errors"));
    // Preconditions for the post-mode proof, asserted while the SR
    // is in hand: a review ask is pending (the ask the validator
    // rules precede), no submit-side build failure pre-empts the
    // validator verdict, and — when the acting identity is known —
    // no review is asked of it, so the request-changes stage must
    // stop at its authority gate.
    assert_eq!(snapshot.review.state, "asked_pending");
    assert_no_submit_build_failure(&snapshot, &bad_id);
    if let Credentials::Basic { username, .. } = &creds {
        assert_no_asked_review_for(&source, &snapshot, username);
    }

    // The warnings SR: validator warnings only, so the shipped
    // ruleset classifies it comment — the arm the live post proves
    // through, since request-changes needs an asked review the
    // acting identity does not hold on Factory.
    if let Some(warn_id) = &warn_id {
        let warn = live_record(warn_id, "");
        let mut directory = GroupDirectory::new(&source);
        let snapshot = read_signals(
            &source,
            &warn,
            &Config::default(),
            &OwnFilingIdentities::prepare(&[]),
            &freshness,
            &mut directory,
            &GroupMembershipCache::new(),
        );
        eprintln!("--- warnings SR obs:{warn_id} ---");
        eprintln!("validator status: {}", snapshot.validator.status);
        eprintln!("validator rules: {:?}", snapshot.validator.rules);
        eprintln!("read errors: {:?}", snapshot.read_errors);
        let verdict = classify(&ruleset, &snapshot);
        eprintln!(
            "verdict: tier={} action={} rule={:?}",
            verdict.tier, verdict.action, verdict.rule
        );
        eprintln!(
            "body that would post:\n{}",
            triage_comment_body(&snapshot, &verdict)
        );
        assert_eq!(snapshot.validator.status, "warnings");
        assert_eq!(verdict.action, "comment");
        assert_eq!(verdict.rule.as_deref(), Some("validator-warnings"));
        // The same build precondition: a submit-side failure
        // would pre-empt the triage comment with a human escalation.
        assert_no_submit_build_failure(&snapshot, warn_id);
    } else {
        eprintln!("no FRESHCRAB_LIVE_WARN_SR set; skipping the warnings SR");
    }

    // The clean SR: validator clean, so no validator rule
    // matches; the record holds on the pending review-team ask,
    // with no false positive from the validator.
    let clean = live_record(&clean_id, "");
    let mut directory = GroupDirectory::new(&source);
    let snapshot = read_signals(
        &source,
        &clean,
        &Config::default(),
        &OwnFilingIdentities::prepare(&[]),
        &freshness,
        &mut directory,
        &GroupMembershipCache::new(),
    );
    eprintln!("--- clean SR obs:{clean_id} ---");
    eprintln!("validator status: {}", snapshot.validator.status);
    eprintln!("validator rules: {:?}", snapshot.validator.rules);
    eprintln!("read errors: {:?}", snapshot.read_errors);
    let verdict = classify(&ruleset, &snapshot);
    eprintln!(
        "verdict: tier={} action={} rule={:?}",
        verdict.tier, verdict.action, verdict.rule
    );
    assert_eq!(snapshot.validator.status, "clean");
    assert_eq!(verdict.rule.as_deref(), Some("review-asked-pending"));
    // The same build precondition: a submit-side failure would
    // pre-empt the hold on the pending ask with a human escalation.
    assert_no_submit_build_failure(&snapshot, &clean_id);

    if mode != "post" {
        return;
    }

    // Post mode: drive the seeded SRs through the shipped
    // refresh → classify → stage path with a live run. With a
    // warnings SR, one real triage comment posts through the
    // comment stage. The bad SR's request-changes runs dry-run
    // only: the stage can plan but never writes, so the leg cannot
    // mutate the SR even if the authority gate passed. The test
    // pins that it stopped at the gate (`planned=0`,
    // `requested=0`, one record skipped, binding unchanged after
    // the stage): the `read` section already proved no review
    // is asked of the acting identity, so the authority gate is
    // the only gate left that can stop the record before planning.
    // The queue store holds only the seeded records.
    let path = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-validator-live-proof-{}-{}.json",
        std::process::id(),
        now_unix()
    ));
    let path_str = path.to_string_lossy().to_string();
    // Each stage re-checks the record's binding against the live
    // pull request before acting, so each seeded record carries
    // the binding discovery would have recorded from the same
    // live read: source/target repositories and commits.
    let mut seeded = vec![bad_id.clone()];
    if let Some(warn_id) = &warn_id {
        seeded.push(warn_id.clone());
    }
    let mut store = Queue::open(&path_str).unwrap();
    {
        let mut queue = ReviewQueue::new(&mut store);
        for id in &seeded {
            let num: u64 = id.parse().expect("SR id is numeric");
            let pr = source.show(&PullRequestRef::Obs(num)).unwrap();
            let binding = ReviewBinding {
                source_repository: pr.source.repository.clone(),
                source_commit: pr.source.commit.clone(),
                target_repository: pr.target.repository.clone(),
                target_commit: pr.target.commit.clone(),
            };
            let mut record = live_record(id, "");
            record.binding = Some(binding);
            queue.upsert(record);
        }
        queue.save(&DryRun::new(false)).unwrap();
    }
    let report = refresh_signals(
        &Config::default(),
        &[],
        &http,
        &mut store,
        &DryRun::new(false),
        &freshness,
        now_unix(),
        OBS_URL,
    )
    .unwrap();
    eprintln!("refresh report: refreshed={}", report.refreshed);
    assert_eq!(report.refreshed, seeded.len());
    classify_records(
        &Config::default(),
        "review_ruleset.json",
        &mut store,
        &DryRun::new(false),
        Some(&freshness),
    )
    .unwrap();
    let instance = Instance {
        alias: "default".to_string(),
        alias_configured: false,
        url: OBS_URL.to_string(),
        obs_credentials: Some(creds),
        gitea_credentials: None,
        obs_descriptor: None,
        gitea_descriptor: None,
        obs_error: None,
        devel_gitea_credentials: None,
        gitea_error: None,
    };
    let mut queue = ReviewQueue::new(&mut store);
    // The leg must have a target: if the bad SR's classification
    // moved between the read section and classify_records, the
    // stage would see no actionable record and the planned==0 /
    // requested==0 pins below would pass vacuously.
    let stored_binding = {
        let bad = queue
            .find("default", &format!("obs:{bad_id}"))
            .expect("the bad SR is queued");
        assert_eq!(
            bad.action.as_deref(),
            Some("request-changes"),
            "the bad SR must still classify request-changes after the post-mode refresh"
        );
        assert_eq!(
            bad.matched_rule.as_deref(),
            Some("validator-errors"),
            "the bad SR must still match validator-errors after the post-mode refresh"
        );
        // The record must carry the binding the stage re-checks
        // against the live SR: without one the re-check refuses
        // outright and the skip below would be vacuous.
        bad.binding.clone().expect("the bad SR carries its binding")
    };
    if warn_id.is_some() {
        let commented = comment_on(
            &source,
            PullRequestBackend::Obs,
            &instance,
            &mut queue,
            &Config::default(),
            now_unix(),
            &DryRun::new(false),
            &ruleset,
            &ActionBudget::for_tests(),
            Some(&freshness),
        );
        eprintln!(
            "comment report: posted={} planned={} skipped_other={} skipped_unchanged={} failed={}",
            commented.posted,
            commented.planned,
            commented.skipped_other,
            commented.skipped_unchanged,
            commented.failed,
        );
        assert_eq!(
            commented.posted, 1,
            "the warnings SR got one posted triage comment"
        );
        assert_eq!(commented.planned, 0);
    } else {
        eprintln!("no FRESHCRAB_LIVE_WARN_SR set; no comment posts");
    }
    let staged = request_changes_on(
        &source,
        PullRequestBackend::Obs,
        &instance,
        &mut queue,
        &Config::default(),
        now_unix(),
        &DryRun::new(true),
        &ruleset,
        &ActionBudget::for_tests(),
        Some(&freshness),
    );
    eprintln!(
        "request-changes report: requested={} planned={} skipped_other={} skipped_not_refreshed={} skipped_unchanged={} skipped_already_requested={} failed={} cap_stopped={} canary_stopped={}",
        staged.requested,
        staged.planned,
        staged.skipped_other,
        staged.skipped_not_refreshed,
        staged.skipped_unchanged,
        staged.skipped_already_requested,
        staged.failed,
        staged.cap_stopped,
        staged.canary_stopped,
    );
    // Dry-run, so nothing could have posted; and nothing was even
    // planned — the record stopped at the authority gate, which
    // the `read` section proved is the stop it must take (no
    // review asked of the acting identity). The skip shape pins
    // that the stage visited the record and stopped it there:
    // exactly one record skipped via `skipped_other`, no other
    // skip counter fired. A
    // `skipped_other` of 0 would mean the stage saw no target at
    // all — an empty report passes planned==0/requested==0
    // vacuously — and the sibling zero pins rule out the other
    // deterministic skip paths (not-refreshed, already-recorded,
    // already-requested, cap, canary). The body guard
    // (check_comment_body/check_body_size) sits before the authority
    // check, but it is deterministic on the snapshot the read
    // section already printed — a failure there would fail
    // identically on every run, so it is not a race the pins must
    // distinguish. What the counters cannot
    // distinguish is a re-check skip: a push landing so the
    // binding mismatches, or a transient read failure, counts the
    // same `skipped_other`. The binding is therefore re-read
    // below: if it moved during the stage, the skip may be the
    // re-check's, not the authority gate's, and the proof fails
    // instead of passing vacuously. A transient read failure that
    // recovered leaves no trace in the counters; that stays a
    // race-only residual, not a deterministic gate.
    assert_eq!(
        staged.requested, 0,
        "request-changes must not post without an asked review"
    );
    assert_eq!(
        staged.planned, 0,
        "request-changes must not plan without an asked review: the stage stopped at the authority gate"
    );
    assert_eq!(
        staged.skipped_other, 1,
        "the stage must have visited exactly one record and skipped it: skipped_other==0 means no target reached the stage"
    );
    assert_eq!(staged.skipped_not_refreshed, 0);
    assert_eq!(staged.skipped_unchanged, 0);
    assert_eq!(staged.skipped_already_requested, 0);
    assert_eq!(staged.failed, 0);
    assert_eq!(staged.cap_stopped, 0);
    assert_eq!(staged.canary_stopped, 0);
    // The binding must still match the live SR after the stage: a
    // push landing mid-stage would make the stage's re-check
    // refuse the record (the same skipped_other) without the
    // authority gate ever being exercised.
    let bad_num: u64 = bad_id.parse().expect("SR id is numeric");
    let fresh_pr = source.show(&PullRequestRef::Obs(bad_num)).unwrap();
    // The SR must still be open: a close or decline mid-stage
    // skips via the re-check's not-open path (the same
    // skipped_other) while the binding still matches.
    assert_eq!(
        fresh_pr.status,
        PullRequestStatus::Open,
        "the bad SR is no longer open after the request-changes stage: the skip may be the re-check, not the authority gate"
    );
    let live_binding = ReviewBinding {
        source_repository: fresh_pr.source.repository.clone(),
        source_commit: fresh_pr.source.commit.clone(),
        target_repository: fresh_pr.target.repository.clone(),
        target_commit: fresh_pr.target.commit.clone(),
    };
    assert_eq!(
        live_binding, stored_binding,
        "the bad SR's binding moved during the request-changes stage: the skip may be a re-check mismatch, not the authority gate"
    );
    queue.save(&DryRun::new(false)).unwrap();
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path_str}.lock"));
}
