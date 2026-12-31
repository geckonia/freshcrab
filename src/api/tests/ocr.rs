use super::*;
use crate::api::ocr;
use crate::queue::VerdictProof;
use crate::worker::{OcrFinding, OcrGrade, OcrVerdict, ocr_no_go_handoff};

fn detail(entry: &QueueEntry) -> (serde_json::Value, String) {
    detail_with_config(entry, &canned_config())
}

fn detail_with_config(entry: &QueueEntry, config: &Config) -> (serde_json::Value, String) {
    let mut snapshot = canned_snapshot();
    snapshot.entries = vec![entry.clone()];
    let response = |path| {
        let response = route_test(&get(path), &snapshot, config);
        assert_eq!(response.status, 200);
        response.body
    };
    let json: serde_json::Value =
        serde_json::from_str(&response("/api/item?kind=updater&package=foo")).unwrap();
    // The item page renders the daemon-computed OCR view plus
    // the redacted full record; pin both halves here, where
    // classification and redaction live. The UI crate pins the
    // page assembly from the DTO.
    let mut html = String::new();
    ocr::View::new(entry).render(&mut html);
    html.push_str("<details><summary>Full record (store-read)</summary>");
    html.push_str(&escape_html(&Response::pretty_json(&served_entry(
        entry, config,
    ))));
    assert_eq!(json["kind"], "updater");
    assert_eq!(json["item"]["package"], "foo");
    assert!(html.contains(json["ocr"]["binding"].as_str().unwrap()));
    assert!(html.contains(json["ocr"]["verdict"].as_str().unwrap()));
    assert!(html.find("OCR Findings").unwrap() < html.find("Full record").unwrap());
    assert_eq!(snapshot.entries[0], *entry);
    (json, html)
}

fn graded(entry: &mut QueueEntry, findings: Vec<OcrFinding>) {
    let tree = entry.pending_filing.as_ref().unwrap().tree.clone();
    let make = if findings.iter().any(|f| f.grade == OcrGrade::Low) {
        OcrVerdict::no_go
    } else {
        OcrVerdict::go_with_nits
    };
    entry.ocr_verdict = Some(make(tree, "<grader>".into(), None, "now".into(), findings).unwrap());
}

fn finding(grade: OcrGrade, evidence: &str) -> OcrFinding {
    OcrFinding {
        file: "a<b>.spec".into(),
        line: 42,
        evidence: evidence.into(),
        grade,
    }
}

fn stamped_entry() -> QueueEntry {
    let mut entry = test_entry("foo", UpdateKind::Routine);
    assert!(entry.record_gate_green_stamped(
        BTreeMap::from([("foo.spec".into(), "a".repeat(32))]),
        crate::provenance::EvidenceProvenance::Attested,
        crate::test_support::attested_gate_checks()
    ));
    assert!(
        entry.record_gate_identity(&crate::queue::StampIdentity::obs(
            "delta",
            crate::test_support::TEST_SOURCE_SRCMD5,
        ))
    );
    entry.pending_filing = Some(PendingFiling {
        tree: entry.gate_stamp.as_ref().unwrap().tree.clone(),
        identity: crate::queue::StampIdentity {
            source_revs: [(
                "delta".to_string(),
                crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
            )]
            .into_iter()
            .collect(),
            gitea_head_sha: None,
        },
        ..test_filing()
    });
    entry
}

#[test]
fn proof_tracks_filing_and_stamp_without_authorizing_the_tree() {
    let mut entry = stamped_entry();
    // A creation time no finished run can match: the item page
    // renders a finished worker run by (package, instance,
    // created_at), and a matching run from another test would
    // render its worker log panel (with a script tag) into this
    // page. Live entries share the current epoch second, and the
    // crash fixtures use 1000, so this entry gets its own second.
    entry.created_at = "1234567890".to_string();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    let old = serde_json::to_value(&entry).unwrap();
    assert!(old.get("blocked_ocr").is_none());
    let mut entry: QueueEntry = serde_json::from_value(old).unwrap();
    assert_eq!(detail(&entry).0["ocr"]["verdict"], "Missing");
    graded(&mut entry, vec![]);
    assert!(detail(&entry).1.contains("Unverifiable"));
    assert!(
        entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
    );
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        &"e".repeat(64),
        crate::provenance::EvidenceProvenance::Attested
    ));
    let (json, html) = detail(&entry);
    assert_eq!(json["ocr"]["tree"], tree);
    assert_eq!(
        json["ocr"]["verdict"],
        "GO · attested · daemon grader required"
    );
    assert_eq!(json["item"], serde_json::to_value(&entry).unwrap());
    assert!(html.contains("Stored stamp matches"));
    let panel = html.split_once("</article>").unwrap().0;
    assert!(panel.contains("<wbr>"));
    assert!(panel.replace("<wbr>", "").contains(&tree));
    assert!(html.contains("&lt;grader&gt;"));
    graded(
        &mut entry,
        vec![
            finding(OcrGrade::Nit, "first"),
            finding(OcrGrade::Nit, "<script>bad()</script>"),
        ],
    );
    let (json, html) = detail(&entry);
    assert_eq!(
        json["ocr"]["verdict"],
        "GO · attested · daemon grader required"
    );
    assert_eq!(json["ocr"]["findings"][1]["line"], 42);
    assert_eq!(html.matches("Line 42").count(), 2);
    assert_eq!(html.matches("a&lt;b&gt;.spec</code>").count(), 1);
    let panel = html.split_once("</article>").unwrap().0;
    assert!(
        panel
            .replace("<wbr>", "")
            .contains("&lt;script&gt;bad()&lt;/script&gt;")
    );
    assert!(!html.contains("<script>"));
    assert_eq!(
        entry.ocr_verdict_proof(entry.pending_filing.as_ref().unwrap()),
        VerdictProof::AttestedGo { nits: true }
    );
    entry.ocr_waiver_decision = Some(HandoffDecision::new(
        &entry.ocr_review_fingerprint().unwrap(),
        "approve",
        "operator",
        None,
        None,
    ));
    // A waiver cannot waive the daemon grader: an attested
    // GO with nits stays qualified even when waived.
    assert_eq!(
        detail(&entry).0["ocr"]["verdict"],
        "GO · attested · daemon grader required"
    );
    entry.pending_filing.as_mut().unwrap().tree = "replacement".into();
    let (json, html) = detail(&entry);
    assert_eq!(json["ocr"]["tree"], tree);
    assert_eq!(json["ocr"]["verdict"], "Unproved · recorded GO");
    assert!(html.contains("Tree mismatch · superseded review"));
    assert!(!html.contains("Stored stamp matches"));
    assert_eq!(
        entry.ocr_verdict_proof(entry.pending_filing.as_ref().unwrap()),
        VerdictProof::WrongTree
    );
}

#[test]
fn unbound_go_is_qualified_even_when_the_ocr_leg_matches() {
    let assert_unproved = |entry: &QueueEntry| {
        let (json, html) = detail(entry);
        assert_eq!(json["ocr"]["verdict"], "Unproved · recorded GO");
        assert!(html.contains("<strong>Unproved · recorded GO</strong>"));
        assert_eq!(json["item"]["ocr_verdict"]["verdict"], "Go");
    };
    let mut entry = proved_entry();
    graded(&mut entry, vec![]);
    let mut active = entry.clone();
    active.spawn_record = Some(crate::queue::SpawnRecord::new(
        "run-2", "id", "worker", "workdir",
    ));
    assert_unproved(&active);
    assert_eq!(
        active.ocr_verdict_proof(active.pending_filing.as_ref().unwrap()),
        VerdictProof::AttestedGo { nits: false }
    );

    let mut invalid = entry.clone();
    invalid.pending_filing.as_mut().unwrap().tree = "invalid".into();
    invalid.gate_stamp.as_mut().unwrap().tree = "invalid".into();
    graded(&mut invalid, vec![]);
    assert_unproved(&invalid);
    entry.gate_stamp.as_mut().unwrap().build = None;
    assert_unproved(&entry);
    graded(&mut entry, vec![finding(OcrGrade::Nit, "nit")]);
    assert_unproved(&entry);
    entry.ocr_waiver_decision = Some(HandoffDecision::new(
        &entry.ocr_review_fingerprint().unwrap(),
        "approve",
        "operator",
        None,
        None,
    ));
    assert_unproved(&entry);
    let filing = entry.pending_filing.take().unwrap();
    assert!(entry.ocr_nits_waived(&filing));
    assert_eq!(
        entry.ocr_verdict_proof(&filing),
        VerdictProof::AttestedGo { nits: true }
    );
    assert_unproved(&entry);
}

#[test]
fn a_new_spawn_does_not_inherit_the_previous_review() {
    let mut entry = test_entry("foo", UpdateKind::Routine);
    entry.pending_filing = Some(test_filing());
    graded(&mut entry, vec![finding(OcrGrade::Low, "old blocker")]);
    entry.pending_filing = None;
    entry.spawn_record = Some(crate::queue::SpawnRecord::new(
        "run-2", "id", "worker", "workdir",
    ));
    let (json, html) = detail(&entry);
    assert!(html.contains("Previous run"));
    assert_eq!(json["ocr"]["tree"], "abc123");
    assert!(!html.contains("Stored stamp matches"));
}

#[test]
fn security_review_does_not_follow_a_routine_refresh() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = crate::test_support::tmp_queue(dir.path());
    let live = crate::dry_run::DryRun::new(false);
    let mut entry = test_entry("foo", UpdateKind::Security);
    entry.pending_filing = Some(test_filing());
    graded(&mut entry, vec![finding(OcrGrade::Nit, "old excerpt")]);
    let previous = entry.ocr_verdict.clone();
    queue.add(entry, DedupChecks::none(), &live).unwrap();
    queue.mark_filed("foo", "1400001", &live).unwrap();
    let mut routine = test_entry("foo", UpdateKind::Routine);
    routine.upstream_version = "1.2".into();
    queue
        .add(routine, DedupChecks::none(), &live)
        .unwrap()
        .unwrap();
    let refreshed = queue.find("foo").unwrap();
    assert_eq!(refreshed.kind, UpdateKind::Routine);
    let (json, html) = detail(refreshed);
    assert!(!html.contains("old excerpt"));
    assert!(!json.to_string().contains("old excerpt"));
    assert_eq!(json["ocr"]["verdict"], "Missing");
    assert!(json["item"]["ocr_verdict"].is_null());

    // Older stores may already have refreshed under the previous policy.
    let mut legacy = refreshed.clone();
    legacy.ocr_verdict = previous;
    let (json, html) = detail(&legacy);
    assert!(!html.contains("old excerpt"));
    assert!(!json.to_string().contains("old excerpt"));
}

#[test]
fn legacy_escalation_is_scrubbed_in_queue_and_item_views() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = crate::test_support::tmp_queue(dir.path());
    let live = crate::dry_run::DryRun::new(false);
    queue
        .add(
            test_entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    let ask = "OCR NO-GO on tree abc: sample excerpt";
    let handoff = HandoffRecord::new(
        HandoffKind::Llm,
        "collect",
        HandoffProgress::default(),
        Vec::new(),
        ask,
        "",
        1,
        "worker",
        None,
    )
    .with_options(vec![ask.into()]);
    queue
        .escalate_with_handoff("foo", ask, Some(handoff), &live)
        .unwrap();
    let entry = queue.find("foo").unwrap();
    let (json, html) = detail(entry);
    assert!(!html.contains("sample excerpt"));
    assert!(!json.to_string().contains("sample excerpt"));
    let mut snapshot = canned_snapshot();
    snapshot.entries = vec![entry.clone()];
    for path in ["/api/queue", "/api/state"] {
        let response = route_test(&get(path), &snapshot, &canned_config());
        assert_eq!(response.status, 200);
        assert!(!response.body.contains("sample excerpt"));
    }
}

fn retained_review_crash() -> (QueueEntry, Config) {
    let mut entry = proved_entry();
    graded(&mut entry, vec![finding(OcrGrade::Low, "old excerpt")]);
    entry.pending_filing = None;
    crate::pipeline::tests::crash_after_review(entry)
}

#[test]
fn crash_log_survives_a_retained_review_without_releasing_findings() {
    let (entry, config) = retained_review_crash();
    let pointer = &entry.handoff.as_ref().unwrap().evidence;
    assert!(pointer.ends_with("/agent-log.txt"));
    let (json, html) = detail_with_config(&entry, &config);
    assert_eq!(json["ocr"]["verdict"], "BLOCK");
    assert_eq!(json["ocr"]["findings"][0]["evidence"], "[withheld]");
    assert!(!html.contains("old excerpt"));
    assert!(!json.to_string().contains("old excerpt"));
    assert_eq!(json["item"]["handoff"]["evidence"], *pointer);
    assert!(json["item"]["handoff"].get("crash_log_run_id").is_none());
    assert!(html.contains(pointer));
    let mut fallback = entry.clone();
    let handoff = fallback.handoff.as_mut().unwrap();
    handoff.crash_log_run_id = Some("opencode-123456-42-0".into());
    handoff.evidence = "/tmp/opencode-123456-42-0/agent-log.txt".into();
    assert!(
        detail_with_config(&fallback, &config)
            .1
            .contains("/tmp/opencode-123456-42-0/agent-log.txt")
    );
}

#[test]
fn crash_log_exception_requires_independent_provenance_and_safe_evidence() {
    let (entry, config) = retained_review_crash();
    let withheld = |entry: &QueueEntry, config: &Config| {
        let evidence = &entry.handoff.as_ref().unwrap().evidence;
        let (json, html) = detail_with_config(entry, config);
        assert_eq!(json["item"]["handoff"]["evidence"], "[withheld]");
        assert!(!html.contains(evidence));
        assert!(!json.to_string().contains(evidence));
    };
    withheld(&entry, &canned_config());
    let mut legacy = entry.clone();
    legacy.handoff.as_mut().unwrap().crash_log_run_id = None;
    withheld(&legacy, &config);
    for run in ["old-excerpt", "../logs", "opencode-1-2-3-extra"] {
        let mut changed = entry.clone();
        let handoff = changed.handoff.as_mut().unwrap();
        handoff.crash_log_run_id = Some(run.into());
        handoff.evidence = format!("/tmp/{run}/agent-log.txt");
        withheld(&changed, &config);
    }
    let mut review = entry.clone();
    review.handoff.as_mut().unwrap().step = crate::queue::OCR_REVIEW_STEP.into();
    withheld(&review, &config);
    let mut security = entry.clone();
    security.kind = UpdateKind::Security;
    withheld(&security, &config);
    let handoff = entry.handoff.as_ref().unwrap();
    let run = handoff.crash_log_run_id.as_ref().unwrap();
    for text in [
        "unmarked excerpt".into(),
        format!("OCR NO-GO: {}", handoff.evidence),
        format!("/elsewhere/{run}/agent-log.txt"),
        "/tmp/other-run/agent-log.txt".into(),
        format!("{}\nextra", handoff.evidence),
    ] {
        let mut changed = entry.clone();
        changed.handoff.as_mut().unwrap().evidence = text;
        withheld(&changed, &config);
    }
    for root in [
        "/tmp/private",
        "/tmp/../logs",
        "relative",
        "/tmp/logs\nextra",
    ] {
        let mut changed = entry.clone();
        let mut cfg = config.clone();
        cfg.agent.as_mut().unwrap().workdir_root = root.into();
        changed.handoff.as_mut().unwrap().evidence = format!("{root}/{run}/agent-log.txt");
        withheld(&changed, &cfg);
    }
}

#[test]
fn nonstandard_handoff_cannot_repeat_ocr_evidence_in_raw_views() {
    let mut entry = proved_entry();
    graded(&mut entry, vec![finding(OcrGrade::Low, "ordinary finding")]);
    entry.handoff = Some(HandoffRecord::new(
        HandoffKind::Llm,
        "collect",
        HandoffProgress::default(),
        vec!["OCR NO-GO: sample attempt".into(), "build".into()],
        "retry?",
        "sample evidence",
        1,
        "worker",
        None,
    ));
    let (json, html) = detail(&entry);
    assert!(!html.contains("sample "));
    assert!(!json.to_string().contains("sample "));
    assert_eq!(json["item"]["handoff"]["tried"][1], "build");
    entry.blocked_ocr = Some(crate::worker::OcrSummary::blocked(
        entry.ocr_verdict.as_ref().unwrap(),
    ));
    entry.ocr_verdict = None;
    entry.pending_filing = None;
    let (json, html) = detail(&entry);
    assert!(!html.contains("sample "));
    assert!(!json.to_string().contains("sample "));
}

#[test]
fn recorded_decision_copies_are_scrubbed_in_raw_views() {
    let mut entry = test_entry("foo", UpdateKind::Routine);
    let text = "OCR NO-GO: sample excerpt";
    let mut event =
        crate::queue::QueueEvent::now("foo", "", "pending", "pending", "decision", "worker");
    event.next = Some(text.into());
    entry.events.push(event);
    entry.handoff_decision = Some(HandoffDecision::new("ask", text, "operator", None, None));
    entry.graduation_decision = Some(HandoffDecision::new(
        text, "approve", "operator", None, None,
    ));
    let (json, html) = detail(&entry);
    assert!(!html.contains("sample excerpt"));
    assert!(!json.to_string().contains("sample excerpt"));
    assert_eq!(json["item"]["graduation_decision"]["decision"], "approve");
}

#[test]
fn provenance_gap_binding_names_provenance_not_missing_proof() {
    let mut entry = stamped_entry();
    entry.created_at = "1234567891".to_string();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    assert!(
        entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
    );
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        &"e".repeat(64),
        crate::provenance::EvidenceProvenance::Attested
    ));
    // Build and review proof are both present; the stored leg
    // fails only on the unattributed RPM sub-record, so the
    // binding names provenance, never missing build/review proof.
    assert!(entry.record_gate_rpms("/tmp/rpms"));
    graded(&mut entry, vec![]);
    let (json, _html) = detail(&entry);
    assert_eq!(
        json["ocr"]["binding"],
        "Unverifiable · unattributed or inconsistent evidence provenance"
    );
}

#[test]
fn moved_tree_block_is_not_a_superseded_review() {
    let entry = crate::pipeline::tests::collect_moved_tree_block("web-moved-block");
    let (json, html) = detail(&entry);
    assert_eq!(json["ocr"]["verdict"], "BLOCK");
    assert_eq!(json["ocr"]["tree"], "a".repeat(64));
    assert_eq!(json["ocr"]["findings"][0]["evidence"], "[withheld]");
    assert!(json["item"]["ocr_verdict"].is_null());
    assert!(json["item"]["pending_filing"].is_null());
    assert_eq!(
        json["ocr"]["binding"],
        "Tree mismatch · blocked tree differs from stored stamp, no pending filing"
    );
    assert!(!html.contains("superseded review"));
    assert!(!html.contains("private details"));
}

#[test]
fn matching_stamp_does_not_override_a_block() {
    let mut entry = proved_entry();
    graded(&mut entry, vec![finding(OcrGrade::Low, "blocker")]);
    let (json, html) = detail(&entry);
    assert_eq!(json["ocr"]["verdict"], "BLOCK");
    assert_eq!(
        json["ocr"]["binding"],
        "Stored stamp matches the filing tree"
    );
    assert!(!html.contains("Stored proof matches"));
    assert_eq!(
        entry.ocr_verdict_proof(entry.pending_filing.as_ref().unwrap()),
        VerdictProof::NoGo
    );
}

#[test]
fn block_withholds_evidence_including_handoff_and_escalation_copies() {
    let mut entry = test_entry("foo", UpdateKind::Security);
    entry.pending_filing = Some(test_filing());
    let secret = "PRIVATE_EVIDENCE";
    let mut low = finding(OcrGrade::Low, secret);
    low.file.clear();
    low.line = 0;
    graded(&mut entry, vec![low, finding(OcrGrade::Nit, secret)]);
    let verdict = entry.ocr_verdict.as_ref().unwrap();
    entry.handoff = Some(ocr_no_go_handoff(&entry, verdict, "home:me"));
    entry.escalation_reason = Some(format!("OCR NO-GO on tree abc123: foo.spec:1 {secret}"));
    entry.pending_filing = None;
    let (json, html) = detail(&entry);
    assert_eq!(json["ocr"]["verdict"], "BLOCK");
    assert!(html.contains("Unknown file"));
    assert!(html.contains("Unknown line"));
    assert!(html.contains("[withheld]"));
    assert!(!html.contains(secret));
    assert!(!json.to_string().contains(secret));
    assert!(entry.handoff.unwrap().evidence.contains(secret));
}

#[test]
fn bound_daemon_go_labels_proven_beside_attested_stamp() {
    // The stamp stays attested (unjudged legs); the bound
    // daemon-grader verdict itself is proven, and the label
    // names the verdict provenance, never the stamp's.
    let mut entry = proved_entry();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
        crate::provenance::EvidenceProvenance::Proven
    ));
    entry.ocr_verdict = Some(crate::test_support::daemon_go_verdict(&entry));
    assert_eq!(
        entry.evidence_provenance(),
        crate::provenance::EvidenceProvenance::Attested
    );
    assert_eq!(detail(&entry).0["ocr"]["verdict"], "GO \u{b7} proven");
}

fn proved_entry() -> QueueEntry {
    let mut entry = stamped_entry();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    assert!(
        entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
    );
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        &"e".repeat(64),
        crate::provenance::EvidenceProvenance::Attested
    ));
    entry
}

fn assert_withheld(entry: &QueueEntry) {
    let (json, html) = detail(entry);
    assert_eq!(json["ocr"]["findings"][0]["evidence"], "[withheld]");
    assert_eq!(
        json["item"]["ocr_verdict"]["findings"][0]["evidence"],
        "[withheld]"
    );
    assert!(!html.contains("sample excerpt"));
    assert!(!json.to_string().contains("sample excerpt"));
}

#[test]
fn malformed_review_keys_never_release_evidence() {
    for tree in [String::new(), "  ".into(), "a".repeat(257), "a".repeat(63)] {
        let mut entry = proved_entry();
        entry.pending_filing.as_mut().unwrap().tree = tree.clone();
        entry.gate_stamp.as_mut().unwrap().tree = tree;
        graded(&mut entry, vec![finding(OcrGrade::Low, "sample excerpt")]);
        assert_withheld(&entry);
        assert!(detail(&entry).1.contains("Unverifiable"));
        entry.handoff = Some(ocr_no_go_handoff(
            &entry,
            entry.ocr_verdict.as_ref().unwrap(),
            "home:me",
        ));
        entry.pending_filing = None;
        assert_withheld(&entry);
    }
}

#[test]
fn only_proved_routine_filings_show_unmarked_evidence() {
    let mut entry = proved_entry();
    graded(&mut entry, vec![finding(OcrGrade::Low, "sample excerpt")]);
    assert!(detail(&entry).1.contains("sample excerpt"));
    for kind in [UpdateKind::Security, UpdateKind::Hotfix] {
        let mut restricted = entry.clone();
        restricted.kind = kind;
        assert_withheld(&restricted);
    }
    let mut restricted = entry.clone();
    restricted
        .pending_filing
        .as_mut()
        .unwrap()
        .cves
        .push("CVE-2026-12345".into());
    assert_withheld(&restricted);
    entry.gate_stamp.as_mut().unwrap().build = None;
    assert_withheld(&entry);
    entry.handoff = Some(ocr_no_go_handoff(
        &entry,
        entry.ocr_verdict.as_ref().unwrap(),
        "home:me",
    ));
    entry.pending_filing = None;
    assert_withheld(&entry);
    for marker in ["credential", "passwd", "API key", "private", "internal"] {
        let mut entry = proved_entry();
        graded(
            &mut entry,
            vec![finding(OcrGrade::Nit, &format!("sample excerpt {marker}"))],
        );
        assert_withheld(&entry);
    }
}

#[test]
fn withhold_marked_evidence_before_clipping_even_on_routine_items() {
    let mut entry = proved_entry();
    graded(
        &mut entry,
        vec![finding(
            OcrGrade::Nit,
            &format!("sample excerpt{} [REDACTED]", "a".repeat(1200)),
        )],
    );
    assert_withheld(&entry);
}

#[test]
fn clipped_block_retains_a_low_and_a_valid_raw_record() {
    let mut entry = proved_entry();
    let mut findings = vec![finding(OcrGrade::Nit, &"界".repeat(500)); 60];
    findings.push(finding(OcrGrade::Low, "last blocker"));
    graded(&mut entry, findings);
    let (json, html) = detail(&entry);
    assert_eq!(json["ocr"]["truncated"], true);
    assert!(html.contains("Review truncated"));
    assert!(html.contains("last blocker"));
    assert!(!html.contains(&"界".repeat(400)));
    let raw: QueueEntry = serde_json::from_value(json["item"].clone()).unwrap();
    assert_eq!(raw.ocr_verdict.unwrap().findings().len(), 50);
}
