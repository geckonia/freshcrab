use super::changes::{
    forward_ownership, set_submitter_retry, strip_proven_dead_package_maintainers,
};
use super::filing::{exit_testing_hold, record_direct_filed};
use super::forward::is_open_maintenance_incident_duplicate;
use super::*;
use crate::obs_gateway::FakeObsGateway;
use crate::queue::EntryMembership;
use crate::queue::{DedupChecks, HandoffDecision, HandoffKind, HandoffProgress, HandoffRecord};
use crate::target::Target;
use crate::worker::{OcrFinding, OcrGrade};
use geectl::obs::{SourceUpdate, parse_request};

fn test_queue() -> Queue {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = format!(
        "{}/freshcrab-submitter-test-queue-{}-{n}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id()
    );
    Queue::open(&path).expect("test queue")
}

use crate::test_support::live;

fn config(daily_sr_cap: Option<u32>) -> Config {
    // Submitter tests judge live filing: report-only would
    // drain at the LiveGate and file nothing.
    Config {
        daily_sr_cap,
        report_only: false,
        ..Config::default()
    }
}

#[test]
fn hold_unresolved_forward_requires_a_bare_eligible_name() {
    // The bound name a forward resolves through is a bare
    // package name: an empty or slash-containing membership
    // name is never eligible, even under the broad package
    // list with a valid unexcluded target.
    let hold = |packages: &[&str], exclusions: &[&str], membership: Option<&[&str]>| -> bool {
        let config = Config {
            packages: packages.iter().map(|name| name.to_string()).collect(),
            exclusions: exclusions.iter().map(|name| name.to_string()).collect(),
            ..Config::default()
        };
        let scope = config.prepare_scope(ForgeKind::Obs);
        let membership: Option<std::collections::BTreeSet<String>> =
            membership.map(|names| names.iter().map(|name| name.to_string()).collect());
        let facts = ForwardMembershipFacts::prepare(&config, &scope, membership.as_ref());
        let mut record = crate::review_queue::ReviewRecord::new(
            "obs:1001",
            "default",
            "obs",
            "Update foo to 2.0",
            "alice",
            None,
        );
        hold_unresolved_forward(
            &mut record,
            &scope,
            &facts,
            "devel:languages:python/foo",
            membership.as_ref(),
        );
        record.testing_mapping_hold
    };
    // Broad packages: only a bare unexcluded member holds.
    assert!(!hold(&[], &[], Some(&["a/b"])));
    assert!(!hold(&[], &[], Some(&[""])));
    assert!(hold(&[], &[], Some(&["bar"])));
    assert!(!hold(&[], &["bar"], Some(&["bar"])));
    assert!(!hold(&[], &[], Some(&[])));
    // A package list naming neither target nor member: the
    // member must be a configured bare package.
    assert!(hold(&["bar"], &[], Some(&["bar"])));
    assert!(!hold(&["bar"], &[], Some(&["baz"])));
    assert!(!hold(&["a/b"], &[], Some(&["a/b"])));
    // A package list naming the target: a bare member holds,
    // a slash member does not.
    assert!(hold(&["devel:languages:python/foo"], &[], Some(&["bar"])));
    assert!(!hold(&["devel:languages:python/foo"], &[], Some(&["a/b"])));
    // No membership: the target alone, or a bare configured
    // package, holds; a slash configured entry does not.
    assert!(hold(&[], &[], None));
    assert!(hold(&["bar"], &[], None));
    assert!(!hold(&["a/b"], &[], None));
    assert!(!hold(&[""], &[], None));
    // An excluded target package never holds.
    assert!(!hold(&[], &["foo"], Some(&["bar"])));
    assert!(!hold(&["bar"], &["foo"], None));
}

fn forward_candidate() -> ForwardCandidate {
    ForwardCandidate {
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        factory_package: "foo".to_string(),
        mapping: MappingCheck::Unconfirmed,
        devel_project: "devel:languages:python".to_string(),
        binding_head: None,
        fingerprint: String::new(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    }
}

#[test]
fn resolve_destination_swallows_not_found_only_beside_an_alias() {
    // The primary mapping read may answer NotFound only
    // when an alias name carries the destination instead:
    // with no alias the failure propagates, and with an
    // alias the destination resolves through it.
    let queue = test_queue();
    let reviews = ReviewIndex::prepare(&queue);
    let mut gateway = FakeObsGateway::new();
    gateway.factory_packages_for_devel = Ok(Vec::new());
    gateway.devel_project = Err(GeectlError::new(ErrorKind::NotFound, "no devel"));
    let mut candidate = forward_candidate();
    assert!(
        candidate
            .resolve_destination(&queue, &reviews, &gateway)
            .is_err(),
        "a NotFound primary mapping with no alias is an error, not a resolution"
    );
    gateway.factory_packages_for_devel = Ok(vec!["bar".to_string()]);
    gateway.devel_project_by_key.insert(
        "bar".to_string(),
        ("devel:languages:python".to_string(), "foo".to_string()),
    );
    let mut candidate = forward_candidate();
    assert!(matches!(
        candidate.resolve_destination(&queue, &reviews, &gateway),
        Ok(ForwardMapping::Resolved)
    ));
    assert_eq!(candidate.factory_package, "bar");
    assert!(candidate.mapping == MappingCheck::Confirmed);
}

#[test]
fn resolve_destination_mismatch_is_unresolved_when_a_name_answers_back() {
    // A primary mapping naming another devel project is
    // unresolved, not wrong-devel, whenever the Factory
    // side answers back for this package — a name listed
    // for the devel project, or a rename recorded on the
    // review record — each leg alone.
    let mut gateway = FakeObsGateway::new();
    gateway.devel_project = Ok(Some(("other:project".to_string(), "foo".to_string())));
    // A listed name, no recorded rename.
    gateway.factory_packages_for_devel = Ok(vec!["foo".to_string()]);
    let queue = test_queue();
    let reviews = ReviewIndex::prepare(&queue);
    let mut candidate = forward_candidate();
    assert!(matches!(
        candidate.resolve_destination(&queue, &reviews, &gateway),
        Ok(ForwardMapping::Unresolved)
    ));
    // A recorded rename, no listed name.
    gateway.factory_packages_for_devel = Ok(Vec::new());
    let mut queue = test_queue();
    let mut record = forward_record();
    record.testing_factory_package = Some("bar".to_string());
    queue.reviews_mut().push(record);
    let reviews = ReviewIndex::prepare(&queue);
    let mut candidate = forward_candidate();
    assert!(matches!(
        candidate.resolve_destination(&queue, &reviews, &gateway),
        Ok(ForwardMapping::Unresolved)
    ));
    // Neither leg: the mismatch is wrong-devel.
    let queue = test_queue();
    let reviews = ReviewIndex::prepare(&queue);
    let mut candidate = forward_candidate();
    assert!(matches!(
        candidate.resolve_destination(&queue, &reviews, &gateway),
        Ok(ForwardMapping::WrongDevel)
    ));
}

#[test]
fn matches_devel_without_a_mapping_needs_both_legs() {
    // No mapping answers only for the candidate's own name
    // while the mapping is still unconfirmed: a confirmed
    // mapping or another factory name never matches on
    // absence alone.
    let mut candidate = forward_candidate();
    assert!(candidate.matches_devel("foo", None));
    assert!(!candidate.matches_devel("bar", None));
    candidate.mapping = MappingCheck::Confirmed;
    assert!(!candidate.matches_devel("foo", None));
    assert!(candidate.matches_devel(
        "bar",
        Some(&("devel:languages:python".to_string(), "foo".to_string()))
    ));
    assert!(!candidate.matches_devel(
        "bar",
        Some(&("other:project".to_string(), "foo".to_string()))
    ));
    assert!(!candidate.matches_devel(
        "bar",
        Some(&("devel:languages:python".to_string(), "bar".to_string()))
    ));
}

#[test]
fn forward_source_needs_obs_backend_and_own_change_role() {
    // Each leg alone refuses: an own-change record on
    // another backend, and an OBS record in another role,
    // name no forward source at any status.
    let record = forward_record();
    assert_eq!(
        forward_source(&record),
        Some(("devel:languages:python", "foo"))
    );
    let mut other_backend = forward_record();
    other_backend.backend = "gitea".to_string();
    assert_eq!(forward_source(&other_backend), None);
    assert_eq!(forward_source_any_status(&other_backend), None);
    let mut other_role = forward_record();
    other_role.verdict_role = "review".to_string();
    assert_eq!(forward_source(&other_role), None);
    assert_eq!(forward_source_any_status(&other_role), None);
    // Status gates only the eligible-status form.
    let mut escalated = forward_record();
    escalated.status = "escalated".to_string();
    assert_eq!(forward_source(&escalated), None);
    assert_eq!(
        forward_source_any_status(&escalated),
        Some(("devel:languages:python", "foo"))
    );
}

#[test]
fn forward_candidates_embargo_legs_each_exclude_alone() {
    // A config embargo marking alone, and an embargoed
    // entry for the candidate package alone, each keep the
    // forward out; an embargoed entry for another package
    // does not.
    let dry = live();
    let embargoed_entry = |package: &str| {
        let mut entry = QueueEntry::new(
            package,
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        entry.embargoed = true;
        entry
    };
    let candidates = |queue: &Queue, config_embargoed: &[&str]| {
        let config_embargoed: std::collections::BTreeSet<&str> =
            config_embargoed.iter().copied().collect();
        forward_candidates(queue, "default", 1_000_000, &config_embargoed)
    };
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    assert_eq!(candidates(&queue, &[]).len(), 1);
    assert!(
        candidates(&queue, &["foo"]).is_empty(),
        "a config embargo marking alone excludes the forward"
    );
    queue
        .add(embargoed_entry("bar"), DedupChecks::none(), &dry)
        .expect("queue add");
    let found = candidates(&queue, &[]);
    assert_eq!(found.len(), 1, "another package's embargo excludes nothing");
    assert_eq!(found[0].package, "foo");
    queue
        .add(embargoed_entry("foo"), DedupChecks::none(), &dry)
        .expect("queue add");
    assert!(
        candidates(&queue, &[]).is_empty(),
        "an embargoed entry for the package alone excludes the forward"
    );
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

/// A stamped entry for `foo`: a GREEN gate stamp (build `obs` +
/// PASS review) over `gate_files`.
fn stamped_entry() -> QueueEntry {
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    let files = gate_files();
    assert!(entry.record_gate_green_stamped(
        files,
        crate::provenance::EvidenceProvenance::Attested,
        crate::test_support::attested_gate_checks()
    ));
    assert!(
        entry.record_gate_identity(&crate::queue::StampIdentity::obs(
            "foo",
            crate::test_support::TEST_SOURCE_SRCMD5,
        ))
    );
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    assert!(
        entry.record_gate_build_stamped("obs", crate::provenance::EvidenceProvenance::Attested)
    );
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
        crate::provenance::EvidenceProvenance::Proven
    ));
    entry
}

fn submit_filing(tree: String) -> PendingFiling {
    submit_filing_for("foo", tree)
}

fn submit_filing_for(package: &str, tree: String) -> PendingFiling {
    PendingFiling {
        kind: "submit".to_string(),
        source_project: "home:alice:branches:devel:languages:python".to_string(),
        source_packages: vec![package.to_string()],
        target_project: "devel:languages:python".to_string(),
        target_releaseproject: None,
        description: format!("Update {package} to 2.0"),
        changes_entry: "- Update to 2.0".to_string(),
        cves: Vec::new(),
        tree,
        identity: crate::queue::StampIdentity {
            source_revs: [(
                package.to_string(),
                crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
            )]
            .into_iter()
            .collect(),
            gitea_head_sha: None,
        },
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

#[test]
fn filed_payloads_clean_up_branch_on_acceptance() {
    // OBS deletes the source branch package (and its project
    // when it was the last package) on acceptance when the
    // payload carries cleanup; both filing kinds must carry it.
    let submit =
        build_submit_payload(&submit_filing("tree".to_string()), Some("home:alice")).unwrap();
    assert_eq!(submit.source_update(), SourceUpdate::Cleanup);
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        crate::queue::UpdateKind::Routine,
    );
    // The proven maintenance target is a fixture input.
    let incident = build_maintenance_payload(
        &entry,
        &maintenance_obs_filing("tree".to_string()),
        "fixture:Maintenance",
    )
    .unwrap();
    assert_eq!(incident.source_update(), Some(SourceUpdate::Cleanup));
}

#[test]
fn maintenance_cleanup_refuses_foreign_source() {
    // Cleanup deletes the source on acceptance and applies to
    // home projects only: a filing naming a foreign source
    // refuses instead of deleting someone else's branch.
    let mut filing = maintenance_obs_filing("tree".to_string());
    filing.source_project = "devel:languages:python".to_string();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        crate::queue::UpdateKind::Routine,
    );
    let err = build_maintenance_payload(&entry, &filing, "fixture:Maintenance").unwrap_err();
    assert!(err.contains("cleanup"), "{err}");
}

#[test]
fn submit_cleanup_refuses_foreign_source() {
    // Cleanup deletes the source on acceptance and the direct
    // submit source is the per-submission home branch: a
    // filing naming a devel project, another user's home
    // branch, or a shared top-level home refuses instead of
    // deleting that source (or masking a wrong source behind
    // a silent no-cleanup filing).
    for source in [
        "devel:languages:python",
        "home:someoneelse:branches:foo",
        "home:alice",
    ] {
        let mut filing = submit_filing("tree".to_string());
        filing.source_project = source.to_string();
        let err = build_submit_payload(&filing, Some("home:alice")).unwrap_err();
        assert!(err.contains("cleanup"), "{source}: {err}");
    }
}

#[test]
fn embargoed_entry_filing_refuses_redacted() {
    let dry = live();
    let mut queue = test_queue();
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "1.9",
        "leap-cves",
        &Target::Leap {
            version: "15.6".to_string(),
        },
        crate::queue::UpdateKind::Security,
    )
    .with_embargoed(true);
    entry.pending_filing = Some(submit_filing("tree".to_string()));
    queue.add(entry.clone(), DedupChecks::none(), &dry).unwrap();
    let gateway = FakeObsGateway::new();
    let filing = entry.pending_filing.clone().unwrap();
    match file_pending_filing(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &entry,
        &filing,
        None,
        &dry,
    ) {
        FileOutcome::Held { reason } => {
            assert_eq!(reason, crate::queue::EMBARGO_HOLD_REASON);
            assert!(!reason.contains("CVE"));
        }
        _ => panic!("expected Held"),
    }
}

#[test]
fn embargo_hold_fires_on_each_single_marking() {
    // Each embargo marking alone holds the filing: the
    // entry's own mark, a config marking for the package, an
    // embargoed queue entry for the same package, and a
    // shared-devel alias of a marked name. An embargoed
    // entry for another package holds nothing.
    let dry = live();
    let entry_for = |embargoed: bool| {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        entry.embargoed = embargoed;
        entry
    };
    let marked_config = |package: &str| {
        let mut cfg = config(Some(10));
        cfg.leap_cves = vec![crate::config::LeapCve {
            package: package.to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: true,
        }];
        cfg
    };
    // The filing sources `bar`, so the alias leg reads the
    // gateway aliases, never the source name itself.
    let filing = submit_filing_for("bar", "tree".to_string());
    let held = |queue: &mut Queue, cfg: &Config, gateway: &FakeObsGateway, entry: &QueueEntry| {
        matches!(
            file_pending_filing(queue, gateway, cfg, entry, &filing, None, &dry),
            FileOutcome::Held { reason } if reason == crate::queue::EMBARGO_HOLD_REASON
        )
    };
    // The entry's own mark alone.
    assert!(held(
        &mut test_queue(),
        &config(Some(10)),
        &FakeObsGateway::new(),
        &entry_for(true)
    ));
    // A config marking for the package alone.
    assert!(held(
        &mut test_queue(),
        &marked_config("foo"),
        &FakeObsGateway::new(),
        &entry_for(false)
    ));
    // An embargoed queue entry for the same package alone
    // (the Leap sibling of the clean Factory entry).
    let mut queue = test_queue();
    let mut sibling = entry_for(true);
    sibling.target = Target::Leap {
        version: "15.6".to_string(),
    };
    queue.add(sibling, DedupChecks::none(), &dry).unwrap();
    assert!(held(
        &mut queue,
        &config(Some(10)),
        &FakeObsGateway::new(),
        &entry_for(false)
    ));
    // A shared-devel alias of a marked name alone.
    let mut gateway = FakeObsGateway::new();
    gateway.factory_packages_for_devel = Ok(vec!["baz".to_string(), "bar2".to_string()]);
    assert!(held(
        &mut test_queue(),
        &marked_config("baz"),
        &gateway,
        &entry_for(false)
    ));
    // An embargoed entry for another package holds nothing:
    // the filing passes the embargo check and stops at the
    // lock take (the entry is not in the queue).
    let mut queue = test_queue();
    let mut other = entry_for(true);
    other.package = "other".to_string();
    queue.add(other, DedupChecks::none(), &dry).unwrap();
    match file_pending_filing(
        &mut queue,
        &FakeObsGateway::new(),
        &config(Some(10)),
        &entry_for(false),
        &filing,
        None,
        &dry,
    ) {
        FileOutcome::Skipped { reason } => {
            assert!(reason.contains("cannot take the filing lock"), "{reason}");
        }
        _ => panic!("expected Skipped past the embargo check"),
    }
}

#[test]
fn renamed_forward_to_embargoed_factory_name_holds() {
    // Candidate construction keys on the devel alias; the
    // resolved Factory name carries the embargo marking.
    // Evaluation must hold on the resolved name.
    let dry = live();
    let mut queue = test_queue();
    let mut candidate = refusal_candidate();
    candidate.package = "foo-devel".to_string();
    candidate.factory_package = "foo".to_string();
    let mut cfg = config(Some(10));
    cfg.leap_cves = vec![crate::config::LeapCve {
        package: "foo".to_string(),
        cve: "CVE-2026-12345".to_string(),
        embargoed: true,
    }];
    let gateway = FakeObsGateway::new();
    let outcome = evaluate_forward_for_record(&mut queue, &gateway, &cfg, &candidate, &dry)
        .expect("forward evaluation");
    assert!(matches!(outcome, ForwardOutcome::Done));
}

#[test]
fn shared_devel_alias_forward_and_filing_hold() {
    // `foo` embargo-marked; `foo2` is the other Factory
    // alias of `devel:bar/bar`. A forward naming foo2 and
    // a submit filing sourcing `bar` both carry the
    // embargoed tree: both hold.
    let dry = live();
    let mut queue = test_queue();
    let mut candidate = refusal_candidate();
    candidate.package = "bar".to_string();
    candidate.factory_package = "foo2".to_string();
    candidate.devel_project = "devel:bar".to_string();
    let mut cfg = config(Some(10));
    cfg.leap_cves = vec![crate::config::LeapCve {
        package: "foo".to_string(),
        cve: "CVE-2026-12345".to_string(),
        embargoed: true,
    }];
    let mut gateway = FakeObsGateway::new();
    gateway.factory_packages_for_devel = Ok(vec!["foo".to_string(), "foo2".to_string()]);
    let outcome = evaluate_forward_for_record(&mut queue, &gateway, &cfg, &candidate, &dry)
        .expect("forward evaluation");
    assert!(matches!(outcome, ForwardOutcome::Done));
    let mut filing = submit_filing_for("bar", "tree".to_string());
    filing.target_project = "devel:bar".to_string();
    assert!(embargo_alias_hold(
        &queue,
        &cfg,
        &gateway,
        &filing,
        Some("foo2")
    ));
    // No marking standing: no hold.
    assert!(!embargo_alias_hold(
        &queue,
        &config(Some(10)),
        &gateway,
        &filing,
        Some("foo2")
    ));
    // Maintenance filing under the unmarked alias holds
    // through the entry package's devel identity.
    let mut maint = filing.clone();
    maint.kind = "maintenance-gitea".to_string();
    let mut gateway = gateway;
    gateway.devel_project = Ok(Some(("devel:bar".to_string(), "bar".to_string())));
    assert!(embargo_alias_hold(
        &queue,
        &cfg,
        &gateway,
        &maint,
        Some("foo2")
    ));
}

#[test]
fn sle_routing_refusal_judges_membership() {
    let entry_for = |target: Target| {
        QueueEntry::new(
            "bash",
            "1.9",
            "2.0",
            "repology",
            &target,
            crate::queue::UpdateKind::Routine,
        )
    };
    // NotSle: the community route stands.
    let gateway = crate::test_support::FakeObsGateway::new();
    assert_eq!(
        sle_routing_refusal(&gateway, &entry_for(Target::Factory)).unwrap(),
        None
    );
    // SLE-base on Leap 16.0 with no recorded
    // OBS:UpdateProject (the live SLE GA shape): refused,
    // no guessed SLE update target named, proof read spent
    // on the SLE project.
    let mut gateway = crate::test_support::FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    let reason = sle_routing_refusal(
        &gateway,
        &entry_for(Target::Leap {
            version: "16.0".to_string(),
        }),
    )
    .unwrap()
    .expect("SLE-base filing refuses");
    assert!(reason.contains("records no OBS:UpdateProject"), "{reason}");
    assert!(!reason.contains("maintenance incident to"), "{reason}");
    assert_eq!(
        gateway.sle_membership_calls(),
        vec![("openSUSE:Leap:16.0".to_string(), "bash".to_string())]
    );
    assert_eq!(
        gateway.project_update_project_calls(),
        vec!["SUSE:SLE-15-SP6:GA".to_string()]
    );
    // Proven target: recorded value matches the derived
    // sibling, so the refusal names it and still files
    // nothing.
    let mut gateway = crate::test_support::FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    gateway.project_update_project = Ok(Some("SUSE:SLE-15-SP6:Update".to_string()));
    let reason = sle_routing_refusal(
        &gateway,
        &entry_for(Target::Leap {
            version: "16.0".to_string(),
        }),
    )
    .unwrap()
    .expect("SLE-base filing refuses");
    assert!(
        reason.contains("maintenance incident to SUSE:SLE-15-SP6:Update"),
        "{reason}"
    );
    assert!(reason.contains("files nothing"), "{reason}");
    // A failed proof read is an error, never a refusal
    // judged on the name alone.
    let mut gateway = crate::test_support::FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    gateway.project_update_project = Err(GeectlError::new(
        ErrorKind::ServerError,
        "malformed attribute",
    ));
    assert!(
        sle_routing_refusal(
            &gateway,
            &entry_for(Target::Leap {
                version: "16.0".to_string(),
            }),
        )
        .is_err()
    );
    // SLFO on Leap 16.0: refused, feature request named.
    let mut gateway = crate::test_support::FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::Slfo {
        pseudometa_project: "openSUSE:Leap:16.0:Staging".to_string(),
        pseudometa_package: "dashboard".to_string(),
        packagelist_file: "SLFO_Packagelist.group".to_string(),
    });
    let reason = sle_routing_refusal(
        &gateway,
        &entry_for(Target::Leap {
            version: "16.0".to_string(),
        }),
    )
    .unwrap()
    .expect("SLFO filing refuses");
    assert!(
        reason.contains("https://code.opensuse.org/leap/features/issues"),
        "{reason}"
    );
    // Unjudgeable membership is an error, never None.
    let mut gateway = crate::test_support::FakeObsGateway::new();
    gateway.sle_membership = Err(GeectlError::new(
        ErrorKind::ServerError,
        "malformed OSRT:Config",
    ));
    assert!(
        sle_routing_refusal(
            &gateway,
            &entry_for(Target::Leap {
                version: "16.0".to_string(),
            }),
        )
        .is_err()
    );
}

#[test]
fn pending_filing_sle_branch_outcomes() {
    // The SLE/SLFO re-check in `file_pending_filing` at the
    // outcome level (the helper alone is pinned by
    // `sle_routing_refusal_judges_membership`): an SLE-base
    // verdict is Fatal naming the redirect, a membership
    // read failure is Retryable with the fresh lock's
    // attempt restored, an auth failure stops as
    // AuthFailed; every arm releases the lock and nothing
    // reaches a POST.
    let dry = live();
    let setup = |gateway: FakeObsGateway| {
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        assert_eq!(
            gateway.sle_membership_calls(),
            vec![("openSUSE:Factory".to_string(), "foo".to_string())],
            "the re-check consults the entry target"
        );
        assert!(
            gateway.file_submit_payloads.borrow().is_empty(),
            "no arm reaches the POST"
        );
        let entry = queue.find("foo").expect("entry");
        assert!(entry.lock.is_none(), "the lock is released");
        (outcome, entry.attempts)
    };

    // SLE-base verdict: Fatal with the redirect named; the
    // attempt the fresh lock spent is not restored (the
    // filing was judged and refused, not deferred).
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    let (outcome, attempts) = setup(gateway);
    match outcome {
        FileOutcome::Fatal { reason } => {
            // No recorded OBS:UpdateProject: no guessed
            // incident target is named.
            assert!(reason.contains("records no OBS:UpdateProject"), "{reason}");
            assert!(!reason.contains("maintenance incident to"), "{reason}");
            assert!(reason.contains("SLE workflow"), "{reason}");
        }
        _ => panic!("expected Fatal for an SLE-base verdict"),
    }
    assert_eq!(attempts, 1, "a judged refusal spends the attempt");

    // Membership read failure: Retryable fail-closed, the
    // fresh lock's attempt restored (nothing was judged
    // or attempted).
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Err(GeectlError::new(
        ErrorKind::ServerError,
        "malformed OSRT:Config",
    ));
    let (outcome, attempts) = setup(gateway);
    match outcome {
        FileOutcome::Retryable {
            reason,
            reached_post,
            unresolved,
            validator_refusal_rule: None,
        } => {
            assert!(!reached_post, "the re-check runs before the POST");
            assert!(!unresolved, "a pre-POST failure is never unresolved");
            assert!(
                reason.contains("cannot judge the SLE/SLFO routing for foo"),
                "{reason}"
            );
        }
        _ => panic!("expected Retryable for a membership read failure"),
    }
    assert_eq!(attempts, 0, "the fresh lock's attempt comes back");

    // Auth failure: AuthFailed stops the run, never a
    // retryable deferral.
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Err(GeectlError::new(ErrorKind::AuthFailed, "bad credentials"));
    let (outcome, attempts) = setup(gateway);
    assert!(
        matches!(
            outcome,
            FileOutcome::AuthFailed {
                forge: "OBS",
                unresolved: false
            }
        ),
        "expected AuthFailed for an auth error"
    );
    assert_eq!(attempts, 1, "an auth stop spends the attempt");
}

#[test]
fn maintenance_named_release_project_must_match_entry_target() {
    // The release project derives from the entry target only:
    // a filing naming a different one escalates instead of
    // driving the definition
    // re-verification and the 1:1 baseline from the named
    // (wrong) project, and a kind that does not match the
    // entry target's route escalates the same way.
    let entry_for = |target: Target| {
        QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &target,
            crate::queue::UpdateKind::Routine,
        )
    };
    let leap16 = entry_for(Target::Leap {
        version: "16.0".to_string(),
    });
    let mut filing = maintenance_gitea_filing("tree".to_string());
    assert_eq!(
        maintenance_release_project(&leap16, &filing).unwrap(),
        "openSUSE:Leap:16.0"
    );
    filing.target_releaseproject = Some("openSUSE:Leap:16.0".to_string());
    assert_eq!(
        maintenance_release_project(&leap16, &filing).unwrap(),
        "openSUSE:Leap:16.0"
    );
    filing.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
    let err = maintenance_release_project(&leap16, &filing).unwrap_err();
    assert!(err.contains("openSUSE:Leap:15.6:Update"), "{err}");
    assert!(err.contains("openSUSE:Leap:16.0"), "{err}");

    let leap156 = entry_for(Target::Leap {
        version: "15.6".to_string(),
    });

    // Kind/route mismatches and unmaintained targets name no
    // baseline, whatever the filing names.
    let factory = entry_for(Target::Factory);
    let mut filing = maintenance_gitea_filing("tree".to_string());
    filing.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
    assert!(maintenance_release_project(&factory, &filing).is_err());
    // The SLE incident arm names its proven-shape SLE
    // update project; a Leap-era name or no name escalates.
    let obs = maintenance_obs_filing("tree".into());
    assert_eq!(
        maintenance_release_project(&leap16, &obs).unwrap(),
        "SUSE:SLE-15-SP6:Update"
    );
    let mut legacy = obs.clone();
    legacy.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
    assert!(maintenance_release_project(&leap16, &legacy).is_err());
    legacy.target_releaseproject = None;
    assert!(maintenance_release_project(&leap16, &legacy).is_err());
    assert!(maintenance_release_project(&leap156, &obs).is_err());
    assert!(
        maintenance_release_project(&leap156, &maintenance_gitea_filing("tree".into())).is_err()
    );
}

#[test]
fn judge_sle_filing_rejudges_the_proof_chain() {
    let entry_for = |target: Target| {
        QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &target,
            crate::queue::UpdateKind::Routine,
        )
    };
    let leap16 = entry_for(Target::Leap {
        version: "16.0".to_string(),
    });
    let filing = maintenance_obs_filing("tree".to_string());
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    gateway.project_update_project = Ok(Some("SUSE:SLE-15-SP6:Update".to_string()));
    gateway.maintained_instances = Ok(vec![crate::test_support::sle_15_sp6_instance()]);
    // Every live link proven and the filing matches it.
    assert_eq!(
        judge_sle_filing(&gateway, &leap16, &filing, None).unwrap(),
        None
    );
    // Against a proven maintenance target, the recorded
    // target project must equal it: the matching name
    // passes, a persisted Leap-era name escalates naming
    // both instead of being silently ignored.
    assert_eq!(
        judge_sle_filing(&gateway, &leap16, &filing, Some("fixture:Maintenance")).unwrap(),
        None
    );
    let mut wrong_target = filing.clone();
    wrong_target.target_project = "openSUSE:Maintenance".to_string();
    let reason = judge_sle_filing(
        &gateway,
        &leap16,
        &wrong_target,
        Some("fixture:Maintenance"),
    )
    .unwrap()
    .expect("disagreeing target project escalates");
    assert!(reason.contains("openSUSE:Maintenance"), "{reason}");
    assert!(reason.contains("fixture:Maintenance"), "{reason}");
    // A persisted filing naming a Leap-era release project
    // escalates on the proof, never files on its fields.
    let mut legacy = filing.clone();
    legacy.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
    legacy.target_project = "openSUSE:Maintenance".to_string();
    let reason = judge_sle_filing(&gateway, &leap16, &legacy, None)
        .unwrap()
        .expect("Leap-era filing escalates");
    assert!(reason.contains("SUSE:SLE-15-SP6:Update"), "{reason}");
    // A source that is not the one instance's target
    // escalates.
    let mut moved = filing.clone();
    moved.source_project = "home:scarabeus_iv:branches:foo-2.0".to_string();
    let reason = judge_sle_filing(&gateway, &leap16, &moved, None)
        .unwrap()
        .expect("moved source escalates");
    assert!(reason.contains("maintained instance"), "{reason}");
    // An end-of-life Leap entry files no SLE incident.
    let leap156 = entry_for(Target::Leap {
        version: "15.6".to_string(),
    });
    let reason = judge_sle_filing(&gateway, &leap156, &filing, None)
        .unwrap()
        .expect("15.6 entry escalates");
    assert!(reason.contains("leap-15.6"), "{reason}");
    // No recorded update project: unproven, escalates.
    gateway.project_update_project = Ok(None);
    let reason = judge_sle_filing(&gateway, &leap16, &filing, None)
        .unwrap()
        .expect("unproven update project escalates");
    assert!(reason.contains("records no OBS:UpdateProject"), "{reason}");
}

#[test]
fn file_maintenance_obs_escalates_target_unproven_without_post() {
    // Full live proofs judged, filing matches: production
    // still escalates on the unproven maintenance target
    // and POSTs nothing.
    let dry = live();
    let mut queue = test_queue();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        crate::queue::UpdateKind::Routine,
    );
    let filing = maintenance_obs_filing("tree".to_string());
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    gateway.project_update_project = Ok(Some("SUSE:SLE-15-SP6:Update".to_string()));
    gateway.maintained_instances = Ok(vec![crate::test_support::sle_15_sp6_instance()]);
    match file_maintenance_obs(&mut queue, &gateway, &entry, &filing, true, &dry) {
        FileOutcome::Fatal { reason } => {
            assert!(
                reason.contains("maintenance target is unproven"),
                "{reason}"
            );
            assert!(reason.contains("issues/1168"), "{reason}");
        }
        _ => panic!("expected Fatal"),
    }
    assert!(gateway.file_maintenance_update_calls().is_empty());
}

#[test]
fn maintenance_gitea_named_release_override_escalates() {
    // Exact wrong-baseline shape: a Leap 16.0 entry whose
    // maintenance-gitea filing names the 15.6 update project,
    // with the definition and cells pinned for 15.6:Update.
    // The named project must not drive the judgement: the
    // filing escalates instead of filing on self-consistent
    // wrong-baseline evidence.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    let mut filing = maintenance_gitea_filing(tree);
    filing.source_project = "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string();
    filing.source_packages = vec!["foo.openSUSE_Leap_15.6_Update".to_string()];
    filing.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
        reference: geectl::pull_request::PullRequestRef::Gitea {
            owner: "pool".to_string(),
            repo: "foo".to_string(),
            number: 7,
        },
        superseded: Vec::new(),
        warnings: Vec::new(),
        validator_findings: Vec::new(),
        validator_skipped: Vec::new(),
        provenance: None,
        freshness: None,
    }));
    pin_gitea_builds(&mut gateway);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert!(
        report.outcomes[0]
            .reason
            .contains("openSUSE:Leap:15.6:Update"),
        "{}",
        report.outcomes[0].reason
    );
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
}

#[test]
fn legacy_maintenance_obs_filing_escalates_on_proof_chain_without_intent() {
    // A persisted Leap-era maintenance-obs filing with no
    // recorded action intent escalates end to end on the
    // proof-chain re-judgement and files nothing: the
    // package is not SLE-base, so no SLE incident route
    // stands for its named Leap release project.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    let mut filing = maintenance_gitea_filing(tree);
    filing.kind = "maintenance-obs".to_string();
    filing.target_project = "openSUSE:Leap:15.6:Update".to_string();
    filing.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let gateway = FakeObsGateway::new();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    let reason = &report.outcomes[0].reason;
    assert!(reason.contains("not SLE-base"), "{reason}");
    assert!(reason.contains("no SLE incident route stands"), "{reason}");
    assert!(!reason.contains("unreconciled action intent"), "{reason}");
    // The membership read proves judge_sle_filing ran.
    assert_eq!(
        gateway.sle_membership_calls(),
        vec![("openSUSE:Leap:16.0".to_string(), "foo".to_string())]
    );
    assert!(
        gateway.file_maintenance_update_calls().is_empty(),
        "no maintenance POST"
    );
    assert!(
        gateway.file_submit_payloads.borrow().is_empty(),
        "no submit POST"
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.pending_filing.is_none());
}

#[test]
fn legacy_maintenance_obs_filing_escalates_without_filing() {
    // A persisted Leap-era maintenance-obs filing carrying
    // a recorded action intent from a run that may have
    // POSTed escalates for a human and files nothing: the
    // unreconciled intent escalates before the proof-chain
    // re-judgement (pinned without an intent by
    // `legacy_maintenance_obs_filing_escalates_on_proof_chain_without_intent`),
    // and the intent stays on the entry for reconciliation.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    let mut filing = maintenance_gitea_filing(tree);
    filing.kind = "maintenance-obs".to_string();
    filing.target_project = "openSUSE:Leap:15.6:Update".to_string();
    filing.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    queue
        .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &dry)
        .expect("lock entry");
    queue
        .record_action_intent_for("foo", "", "file maintenance-obs for foo", &dry)
        .expect("record intent");
    let mut gateway = FakeObsGateway::new();
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
        reference: geectl::pull_request::PullRequestRef::Gitea {
            owner: "pool".to_string(),
            repo: "foo".to_string(),
            number: 7,
        },
        superseded: Vec::new(),
        warnings: Vec::new(),
        validator_findings: Vec::new(),
        validator_skipped: Vec::new(),
        provenance: None,
        freshness: None,
    }));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    let reason = &report.outcomes[0].reason;
    assert!(reason.contains("unreconciled action intent"), "{reason}");
    assert!(reason.contains("maintenance incident"), "{reason}");
    assert!(
        gateway.sle_membership_calls().is_empty(),
        "intent escalates before judge_sle_filing"
    );
    assert!(
        gateway.file_maintenance_update_calls().is_empty(),
        "no maintenance POST"
    );
    assert!(
        gateway.file_submit_payloads.borrow().is_empty(),
        "no submit POST"
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.pending_filing.is_none());
    assert_eq!(
        entry.action_intent.as_deref(),
        Some("file maintenance-obs for foo"),
        "the intent stays for human reconciliation"
    );
}

#[test]
fn deferred_routed_fix_checks_factory_scope_before_retry() {
    let mut queue = test_queue();
    crate::review_queue::route_obs_fix(&mut queue, "bar");
    let mut filing = submit_filing_for("bar", "tree".into());
    filing.target_project = "devel:tools".into();
    filing.retry_after = Some("9999999999".into());
    queue
        .record_pending_filing_for("bar", "default", filing, &live())
        .unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.obs_url = geectl::obs::OBS_API_BASE.into();
    gateway.devel_project = Ok(None);
    gateway
        .devel_project_by_key
        .insert("foo".into(), ("devel:tools".into(), "bar".into()));
    let mut retry = |cfg: &Config, name: Option<&str>| {
        let names = name.map(|n| std::collections::BTreeSet::from([n.to_string()]));
        let mut report = SubmitterReport::default();
        run_direct_filings(
            &mut queue,
            &gateway,
            cfg,
            Some("default"),
            &live(),
            crate::live_gate::MayAct::resolve(cfg, &live(), false),
            match names.as_ref() {
                Some(set) => EntryMembership::Maintained(set),
                None => EntryMembership::Unbounded,
            },
            None,
            &mut report,
            &mut ExitDecisions::default(),
        )
        .unwrap();
        report.outcomes[0].reason.starts_with("retry backoff")
    };
    let mut cfg = Config::default();
    assert!(retry(&cfg, Some("foo")));
    assert!(!retry(&cfg, Some("bar")));
    cfg.packages = vec!["foo".into()];
    assert!(retry(&cfg, None));
    cfg.packages = vec!["bar".into()];
    assert!(!retry(&cfg, None));
    cfg.packages = vec!["devel:tools/bar".into()];
    assert!(retry(&cfg, None));
    cfg.exclusions.push("foo".into());
    assert!(!retry(&cfg, None));
}

#[test]
fn excluded_direct_filing_waits_without_holding_a_slot() {
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .unwrap();
    let entry = queue.find("foo").unwrap().clone();
    assert!(queue.reserve_sr_slot(Some(10), &entry));
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let mut cfg = config(Some(10));
    cfg.exclusions.push("foo".into());
    let report = run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).unwrap();
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(queue.sr_slots_remaining(Some(10)), Some(10));
    assert_eq!(
        queue.find("foo").unwrap().pending_filing,
        entry.pending_filing
    );
    cfg.exclusions.clear();
    let report = run_submitter_in_scope(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::Maintained(&Default::default()),
    )
    .unwrap();
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(
        queue.find("foo").unwrap().pending_filing,
        entry.pending_filing
    );
    let report = run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).unwrap();
    assert_eq!(report.direct_filed, 1);
}

fn parity_matrix(project: &str, cells: Vec<(&str, &str, &str)>) -> geectl::obs::BuildResults {
    geectl::obs::BuildResults {
        state: None,
        results: cells
            .into_iter()
            .map(|(repository, arch, code)| geectl::obs::BuildResult {
                project: project.to_string(),
                repository: repository.to_string(),
                arch: arch.to_string(),
                code: "published".to_string(),
                state: "published".to_string(),
                dirty: false,
                details: None,
                statuses: vec![geectl::obs::PackageBuildStatus {
                    package: "foo".to_string(),
                    code: code.to_string(),
                    details: None,
                }],
            })
            .collect(),
    }
}

fn parity_gateway(
    candidate: geectl::obs::BuildResults,
    baseline: geectl::obs::BuildResults,
) -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    gateway.build_results_by_key.insert(
        (
            "home:alice:branches:devel:languages:python".to_string(),
            "foo".to_string(),
        ),
        Ok(candidate),
    );
    gateway.build_results_by_key.insert(
        ("devel:languages:python".to_string(), "foo".to_string()),
        Ok(baseline),
    );
    gateway
}

#[test]
fn candidate_regression_defers_filing_for_determination() {
    // Candidate Leap unresolvable, previous version built
    // there: the filing defers hourly instead of filing,
    // and the pending filing is kept for the retry.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let gateway = parity_gateway(
        parity_matrix(
            "home:alice:branches:devel:languages:python",
            vec![
                ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                ("openSUSE_Leap_16.0", "x86_64", "unresolvable"),
            ],
        ),
        parity_matrix(
            "devel:languages:python",
            vec![
                ("openSUSE_Factory", "x86_64", "succeeded"),
                ("16.0", "x86_64", "succeeded"),
            ],
        ),
    );
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert!(
        report.outcomes[0].reason.contains("build regression"),
        "{}",
        report.outcomes[0].reason
    );
    assert!(queue.find("foo").unwrap().pending_filing.is_some());
}

#[test]
fn pin_moving_after_parity_drops_the_filing_before_post() {
    // The bracket: the stamp check reads the pin current,
    // parity passes, and the source moves before the POST.
    // The filing drops stale and nothing posts — parity
    // evidence for the newer tree must not file the older
    // pinned tree.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let gateway = parity_gateway(
        parity_matrix(
            "home:alice:branches:devel:languages:python",
            vec![
                ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
            ],
        ),
        parity_matrix(
            "devel:languages:python",
            vec![
                ("openSUSE_Factory", "x86_64", "succeeded"),
                ("16.0", "x86_64", "succeeded"),
            ],
        ),
    );
    gateway.source_srcmd5_sequence.borrow_mut().extend([
        Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string()),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
    ]);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert!(
        report.outcomes[0]
            .reason
            .contains("moved past the checked revision"),
        "{}",
        report.outcomes[0].reason
    );
    assert!(
        gateway.file_submit_payloads.borrow().is_empty(),
        "no POST on a moved pin"
    );
}

#[test]
fn candidate_parity_broken_both_versions_files() {
    // Leap unresolvable in both versions is parity: the
    // filing files.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let gateway = parity_gateway(
        parity_matrix(
            "home:alice:branches:devel:languages:python",
            vec![
                ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                ("openSUSE_Leap_16.0", "x86_64", "unresolvable"),
            ],
        ),
        parity_matrix(
            "devel:languages:python",
            vec![
                ("openSUSE_Factory", "x86_64", "succeeded"),
                ("16.0", "x86_64", "unresolvable"),
            ],
        ),
    );
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
}

#[test]
fn candidate_undetermined_and_pending_defer_filing() {
    // Broken candidate with no baseline evidence defers
    // undetermined; a candidate still building defers
    // until it settles. Neither files.
    for (candidate_code, baseline_cells, needle) in [
        (
            "unresolvable",
            vec![("openSUSE_Factory", "x86_64", "succeeded")],
            "parity undetermined",
        ),
        (
            "building",
            vec![
                ("openSUSE_Factory", "x86_64", "succeeded"),
                ("16.0", "x86_64", "succeeded"),
            ],
            "build in flight",
        ),
    ] {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let gateway = parity_gateway(
            parity_matrix(
                "home:alice:branches:devel:languages:python",
                vec![
                    ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                    ("openSUSE_Leap_16.0", "x86_64", candidate_code),
                ],
            ),
            parity_matrix("devel:languages:python", baseline_cells),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{candidate_code}");
        assert!(
            report.outcomes[0].reason.contains(needle),
            "{}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
    }
}

#[test]
fn candidate_no_answer_and_unread_baseline_never_file() {
    // No judged candidate cell (NoAnswer) and a baseline
    // matrix that cannot be read both defer undetermined:
    // the gate stamp proves the tree, never the build.
    for (candidate, baseline, needle) in [
        (
            Ok(parity_matrix(
                "home:alice:branches:devel:languages:python",
                vec![],
            )),
            Ok(parity_matrix("devel:languages:python", vec![])),
            "no build cells",
        ),
        (
            Ok(parity_matrix(
                "home:alice:branches:devel:languages:python",
                vec![("openSUSE_Tumbleweed", "x86_64", "succeeded")],
            )),
            Err(GeectlError::new(ErrorKind::NetworkError, "offline")),
            "baseline build evidence could not be read",
        ),
    ] {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        gateway.build_results_by_key.insert(
            (
                "home:alice:branches:devel:languages:python".to_string(),
                "foo".to_string(),
            ),
            candidate,
        );
        gateway.build_results_by_key.insert(
            ("devel:languages:python".to_string(), "foo".to_string()),
            baseline,
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{needle}");
        assert!(
            report.outcomes[0].reason.contains(needle),
            "{}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
    }
}

fn maintenance_obs_filing(tree: String) -> PendingFiling {
    PendingFiling {
        kind: "maintenance-obs".to_string(),
        source_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
        source_packages: vec!["foo.SUSE_SLE-15-SP6_Update".to_string()],
        target_project: "fixture:Maintenance".to_string(),
        target_releaseproject: Some("SUSE:SLE-15-SP6:Update".to_string()),
        description: "Update foo to 2.0".to_string(),
        changes_entry: "- Update to 2.0".to_string(),
        cves: vec!["CVE-2026-12345".to_string()],
        tree,
        identity: crate::queue::StampIdentity {
            source_revs: [(
                "foo.SUSE_SLE-15-SP6_Update".to_string(),
                crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
            )]
            .into_iter()
            .collect(),
            gitea_head_sha: None,
        },
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

fn maintenance_gitea_filing(tree: String) -> PendingFiling {
    PendingFiling {
        kind: "maintenance-gitea".to_string(),
        source_project: "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
        source_packages: vec!["foo".to_string()],
        target_project: "pool/foo".to_string(),
        target_releaseproject: None,
        description: "Update foo to 2.0".to_string(),
        changes_entry: "- Update to 2.0".to_string(),
        cves: vec!["CVE-2026-12345".to_string()],
        tree,
        identity: crate::queue::StampIdentity {
            source_revs: Default::default(),
            gitea_head_sha: Some(crate::test_support::TEST_GITEA_HEAD_SHA.to_string()),
        },
        gitea_owner: Some("pool".to_string()),
        gitea_repo: Some("foo".to_string()),
        gitea_head: Some("scarabeus_iv:foo-leap-16.0".to_string()),
        gitea_base: Some("slfo-1.2".to_string()),
        gitea_title: Some("Update foo to 2.0".to_string()),
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

fn stamped_entry_for(package: &str) -> QueueEntry {
    let mut entry = QueueEntry::new(
        package,
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    let files = gate_files();
    assert!(entry.record_gate_green_stamped(
        files,
        crate::provenance::EvidenceProvenance::Attested,
        crate::test_support::attested_gate_checks()
    ));
    assert!(
        entry.record_gate_identity(&crate::queue::StampIdentity::obs(
            package,
            crate::test_support::TEST_SOURCE_SRCMD5,
        ))
    );
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    assert!(
        entry.record_gate_build_stamped("obs", crate::provenance::EvidenceProvenance::Attested)
    );
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
        crate::provenance::EvidenceProvenance::Proven
    ));
    entry
}

use crate::test_support::go_verdict;

fn record_verdict(queue: &mut Queue, package: &str, verdict: OcrVerdict, tree: &str, dry: &DryRun) {
    if verdict.is_daemon_proven() {
        queue
            .record_daemon_ocr_verdict(package, "", verdict, tree, dry)
            .expect("record daemon verdict");
    } else {
        queue
            .record_ocr_verdict(package, "", verdict, tree, dry)
            .expect("record verdict");
    }
}

fn record_go_verdict(queue: &mut Queue, package: &str, tree: &str, dry: &DryRun) {
    // The stamped filing's verdict is the daemon grader's,
    // bound to the stamp — the shape the dispatcher records.
    let entry = queue.find(package).expect("entry").clone();
    let verdict = crate::test_support::daemon_go_verdict(&entry);
    record_verdict(queue, package, verdict, tree, dry);
}

fn daemon_nits(queue: &Queue, package: &str) -> OcrVerdict {
    crate::test_support::daemon_nits_verdict(queue.find(package).expect("entry"))
}

fn add_stamped_entry(queue: &mut Queue) -> String {
    // A stamped entry carries the clean GO verdict the
    // dispatcher records beside a filing: the
    // submitter's verdict leg passes, so tests that file a
    // stamped filing exercise the filing, not the verdict.
    // Tests that pin the verdict leg itself build the entry
    // without the verdict (see `add_unjudged_entry`).
    let entry = stamped_entry();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue
        .add(entry, DedupChecks::none(), &live())
        .expect("add entry");
    record_go_verdict(queue, "foo", &tree, &live());
    tree
}

/// A stamped entry with no recorded verdict: the verdict leg
/// pins (absent, mismatched, GO-with-nits, NO-GO) start here.
fn add_unjudged_entry(queue: &mut Queue) -> String {
    let entry = stamped_entry();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue
        .add(entry, DedupChecks::none(), &live())
        .expect("add entry");
    tree
}

fn add_stamped_leap_entry(queue: &mut Queue) -> String {
    let mut entry = stamped_entry();
    entry.target = Target::Leap {
        version: "16.0".to_string(),
    };
    // A Leap entry holds for testing review whatever run
    // files it; the fixture is graduated, so the filing
    // machinery under test files live.
    entry.testing_graduated = true;
    assert!(
        entry.record_gate_identity(&crate::queue::StampIdentity::gitea(
            crate::test_support::TEST_GITEA_HEAD_SHA,
        ))
    );
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue
        .add(entry, DedupChecks::none(), &live())
        .expect("add entry");
    record_go_verdict(queue, "foo", &tree, &live());
    tree
}

fn gitea_build_matrix(
    project: &str,
    repository: &str,
    cells: Vec<(&str, Vec<(&str, &str)>)>,
) -> geectl::obs::BuildResults {
    geectl::obs::BuildResults {
        state: None,
        results: cells
            .into_iter()
            .map(|(arch, statuses)| geectl::obs::BuildResult {
                project: project.to_string(),
                repository: repository.to_string(),
                arch: arch.to_string(),
                code: "published".to_string(),
                state: "published".to_string(),
                dirty: false,
                details: None,
                statuses: statuses
                    .into_iter()
                    .map(|(package, code)| geectl::obs::PackageBuildStatus {
                        package: package.to_string(),
                        code: code.to_string(),
                        details: None,
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// Pin identical 1:1 Leap 16.0 build matrices for the
/// maintenance-gitea leg: candidate branch package against
/// the Leap project package, main and flavor succeeded on
/// x86_64, aarch64 and ppc64le, in production shape: the
/// candidate in the specified repository, the Leap
/// release project in `standard`.
fn pin_gitea_builds(gateway: &mut FakeObsGateway) {
    pin_gitea_repositories(gateway);
    let cells = vec![
        (
            "x86_64",
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        ),
        (
            "aarch64",
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        ),
        (
            "ppc64le",
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        ),
    ];
    gateway.build_results_by_key.insert(
        (
            "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
            "foo".to_string(),
        ),
        Ok(gitea_build_matrix(
            "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo",
            "openSUSE_Leap_16.0",
            cells.clone(),
        )),
    );
    gateway.build_results_by_key.insert(
        ("openSUSE:Leap:16.0".to_string(), "foo".to_string()),
        Ok(gitea_build_matrix("openSUSE:Leap:16.0", "standard", cells)),
    );
}

#[test]
fn maintenance_regression_on_unsampled_arch_defers_filing() {
    // Maintenance is 100% 1:1: ppc64le breaking blocks the
    // pull request even with x86_64/aarch64 green. Exact 1:1
    // files.
    for (ppc_code, filed) in [("unresolvable", 0), ("succeeded", 1)] {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
            reference: geectl::pull_request::PullRequestRef::Gitea {
                owner: "pool".to_string(),
                repo: "foo".to_string(),
                number: 7,
            },
            superseded: Vec::new(),
            warnings: Vec::new(),
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
            provenance: None,
            freshness: None,
        }));
        pin_gitea_builds(&mut gateway);
        gateway.build_results_by_key.insert(
            (
                "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
                "foo".to_string(),
            ),
            Ok(gitea_build_matrix(
                "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo",
                "openSUSE_Leap_16.0",
                vec![
                    (
                        "x86_64",
                        vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
                    ),
                    (
                        "aarch64",
                        vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
                    ),
                    (
                        "ppc64le",
                        vec![("foo", ppc_code), ("foo:flavor", "succeeded")],
                    ),
                ],
            )),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(
            report.direct_filed,
            filed,
            "{ppc_code}: {:?}",
            report
                .outcomes
                .iter()
                .map(|o| o.reason.clone())
                .collect::<Vec<_>>()
        );
        if filed == 0 {
            assert!(
                report.outcomes[0].reason.contains("maintenance regression"),
                "{}",
                report.outcomes[0].reason
            );
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
        }
    }
}

/// Pin the exact specified-repository definitions for the
/// maintenance-gitea fixture.
fn pin_gitea_repositories(gateway: &mut FakeObsGateway) {
    let archs = ["x86_64", "aarch64", "ppc64le"];
    gateway.repositories_by_project.borrow_mut().insert(
        "openSUSE:Leap:16.0".to_string(),
        Ok(vec![crate::test_support::repository(
            "standard",
            &archs,
            &[("openSUSE:Leap:16.0", "standard")],
        )]),
    );
    gateway.repositories_by_project.borrow_mut().insert(
        "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
        Ok(vec![crate::test_support::repository(
            "openSUSE_Leap_16.0",
            &archs,
            &[("openSUSE:Leap:16.0", "standard")],
        )]),
    );
}

#[test]
fn maintenance_filing_reverifies_specified_repository_definition() {
    // Settled exact 1:1 cells are not filing evidence when
    // the candidate repository definition drifted after
    // the worker finished, or was never there (a legacy
    // pending filing): the maintenance arm escalates
    // naming the gap instead of filing on wrong-baseline
    // cells or deferring undetermined hourly forever.
    let submitted = || {
        Ok(Some(geectl::pull_request::Submitted {
            reference: geectl::pull_request::PullRequestRef::Obs(1400002),
            superseded: Vec::new(),
            warnings: Vec::new(),
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
            provenance: None,
            freshness: None,
        }))
    };
    // Definition repointed at Factory.
    {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = submitted();
        pin_gitea_builds(&mut gateway);
        pin_gitea_repositories(&mut gateway);
        gateway.repositories_by_project.borrow_mut().insert(
            "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
            Ok(vec![crate::test_support::repository(
                "openSUSE_Leap_16.0",
                &["x86_64", "aarch64", "ppc64le"],
                &[("openSUSE:Factory", "standard")],
            )]),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert!(
            report.outcomes[0].reason.contains("openSUSE_Leap_16.0"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_none());
        assert!(gateway.file_maintenance_update_calls.borrow().is_empty());
    }
    // Candidate never got the specified repository;
    // stale settled cells do not file.
    {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = submitted();
        pin_gitea_builds(&mut gateway);
        pin_gitea_repositories(&mut gateway);
        gateway.repositories_by_project.borrow_mut().insert(
            "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
            Ok(Vec::new()),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert!(
            report.outcomes[0].reason.contains("openSUSE_Leap_16.0"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_none());
        assert!(gateway.file_maintenance_update_calls.borrow().is_empty());
    }
    // Exact path/archs plus a download-on-demand source
    // is another definition at filing time too.
    {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = submitted();
        pin_gitea_builds(&mut gateway);
        pin_gitea_repositories(&mut gateway);
        let mut repository = crate::test_support::repository(
            "openSUSE_Leap_16.0",
            &["x86_64", "aarch64", "ppc64le"],
            &[("openSUSE:Leap:16.0", "standard")],
        );
        repository.downloads.push(geectl::obs::RepositoryDownload {
            arch: Some("x86_64".to_string()),
            url: "https://example.com/repo".to_string(),
            repotype: Some("rpmmd".to_string()),
            archfilter: None,
            pubkey: None,
            master: None,
        });
        gateway.repositories_by_project.borrow_mut().insert(
            "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
            Ok(vec![repository]),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert!(
            report.outcomes[0].reason.contains("downloads"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_none());
    }
    // Auth reading the definition stops the run; the
    // filing stays pending and nothing files.
    {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = submitted();
        pin_gitea_builds(&mut gateway);
        pin_gitea_repositories(&mut gateway);
        gateway.repositories_by_project.borrow_mut().insert(
            "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
            Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
        );
        let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect_err("auth stops the run");
        assert!(err.to_string().contains("authentication"), "{err}");
        let _ = crate::error::take_auth_rejection();
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
        assert!(gateway.file_maintenance_update_calls.borrow().is_empty());
    }
    // A transient definition read defers hourly, filing
    // kept: it is not a definition gap to escalate.
    {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = submitted();
        pin_gitea_builds(&mut gateway);
        pin_gitea_repositories(&mut gateway);
        gateway.repositories_by_project.borrow_mut().insert(
            "openSUSE:Leap:16.0".to_string(),
            Err(GeectlError::new(ErrorKind::ServerError, "boom")),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 0, "{:?}", report.outcomes);
        assert!(
            queue
                .find("foo")
                .unwrap()
                .pending_filing
                .as_ref()
                .is_some_and(|filing| filing.retry_after.is_some()),
            "transient read defers with backoff"
        );
    }
}

#[test]
fn maintenance_missing_cell_and_no_baseline_defer_filing() {
    // A missing candidate arch and a missing baseline both
    // defer: maintenance never files without exact 1:1.
    for pin_baseline in [true, false] {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        pin_gitea_builds(&mut gateway);
        if pin_baseline {
            // Candidate missing ppc64le.
            gateway.build_results_by_key.insert(
                (
                    "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
                    "foo".to_string(),
                ),
                Ok(gitea_build_matrix(
                    "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo",
                    "openSUSE_Leap_16.0",
                    vec![
                        (
                            "x86_64",
                            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
                        ),
                        (
                            "aarch64",
                            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
                        ),
                    ],
                )),
            );
        } else {
            gateway
                .build_results_by_key
                .remove(&("openSUSE:Leap:16.0".to_string(), "foo".to_string()));
        }
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "pin_baseline={pin_baseline}");
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
    }
}

#[test]
fn maintenance_gitea_without_candidate_source_defers() {
    // No candidate OBS build matrix exists for the filing:
    // it escalates naming the missing candidate evidence
    // instead of deferring undetermined hourly forever.
    // The gate stamp alone never files a maintenance
    // update.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    let mut filing = maintenance_gitea_filing(tree);
    filing.source_project = String::new();
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    gateway.file_maintenance_update = Ok(None);
    pin_gitea_builds(&mut gateway);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_planned, 0);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert!(
        report.outcomes[0]
            .reason
            .contains("missing candidate build evidence"),
        "{}",
        report.outcomes[0].reason
    );
    assert!(
        gateway.build_results_calls.borrow().is_empty(),
        "no matrix judges without a candidate project: {:?}",
        gateway.build_results_calls.borrow()
    );
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
}

#[test]
fn maintenance_gitea_without_leap_baseline_defers() {
    // A maintenance-gitea filing whose entry target is not
    // Leap names no baseline project to compare against:
    // escalate naming the gap, read nothing, never file
    // on the stamp alone or defer undetermined forever.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    assert!(
        entry.record_gate_identity(&crate::queue::StampIdentity::gitea(
            crate::test_support::TEST_GITEA_HEAD_SHA,
        ))
    );
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(entry, DedupChecks::none(), &dry).expect("add");
    record_go_verdict(&mut queue, "foo", &tree, &dry);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    gateway.file_maintenance_update = Ok(None);
    pin_gitea_builds(&mut gateway);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_planned, 0);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert!(
        report.outcomes[0]
            .reason
            .contains("no maintenance baseline project"),
        "{}",
        report.outcomes[0].reason
    );
    assert!(gateway.build_results_calls.borrow().is_empty());
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
}

#[test]
fn maintenance_gitea_judged_exact_1to1_files_and_plans() {
    // Exact 1:1 candidate/baseline matrices, flavor
    // included: the live run files the pull request, the
    // dry run plans it.
    for dry_run in [false, true] {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
            reference: geectl::pull_request::PullRequestRef::Gitea {
                owner: "pool".to_string(),
                repo: "foo".to_string(),
                number: 7,
            },
            superseded: Vec::new(),
            warnings: Vec::new(),
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
            provenance: None,
            freshness: None,
        }));
        pin_gitea_builds(&mut gateway);
        if dry_run {
            gateway.file_maintenance_update = Ok(None);
        }
        let run_dry = DryRun::new(dry_run);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &run_dry,
            false,
        )
        .expect("submitter run");
        if dry_run {
            assert_eq!(report.direct_filed, 0);
            assert_eq!(report.direct_planned, 1);
        } else {
            assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
            assert_eq!(report.direct_planned, 0);
            // The pull request pins the checked head: the
            // options the gateway received carry it, so
            // geectl refuses a fork branch that moved past
            // the stamped tree instead of opening the PR
            // on it.
            let calls = gateway.file_maintenance_update_calls();
            assert_eq!(calls.len(), 1);
            match &calls[0] {
                MaintenanceTarget::Gitea { options, .. } => assert_eq!(
                    options.expected_head_sha.as_deref(),
                    Some(crate::test_support::TEST_GITEA_HEAD_SHA)
                ),
                other => panic!("expected a Gitea target, got {other:?}"),
            }
        }
    }
}

#[test]
fn worker_produced_maintenance_gitea_filing_files_through_submission() {
    // The worker resolves the candidate build project for
    // the Gitea route and carries it in the filing, so the
    // submitter can read the candidate matrix and judge it
    // 1:1 against the Leap baseline instead of deferring
    // forever on missing candidate evidence.
    struct CompletedExecutor;
    impl crate::worker::UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &crate::worker::UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, crate::queue::HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&crate::queue::HandoffDecision>,
        ) -> Result<crate::worker::Execution, String> {
            Ok(crate::worker::Execution::Completed(
                crate::worker::CompletedSteps::all(),
                OcrVerdict::go(
                    "abc123".to_string(),
                    "ocr-run-1".to_string(),
                    Some("ocr-model".to_string()),
                    "2026-12-09T17:30:00Z".to_string(),
                )
                .expect("grader names the OCR run"),
                crate::worker::CompletedEvidence::clean(),
            ))
        }

        fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
            // Fake confirmer: this stub spawns no container,
            // so no orphan stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let dry = live();
    let mut queue = test_queue();
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        crate::queue::UpdateKind::Security,
    );
    entry.cves = vec!["CVE-2026-12345".to_string()];
    // A Leap entry holds for testing review whatever run
    // files it; the fixture is graduated, so the filing
    // machinery under test files live.
    entry.testing_graduated = true;
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let mut gateway = crate::test_support::gateway_for_leap_16_foo();
    let spec = "Name:           foo\nVersion:        1.9\nRelease:        0\nSummary:        Foo test package\nLicense:        MIT\nSource0:        foo-1.9.tar.gz\n\n%description\nFoo test package.\n\n%changelog\n".to_string();
    let branch_changes = "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Backport the upstream fix (Release bump, no version change).\n  * Fix CVE-2026-12345.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string();
    let target_changes = "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string();
    for (owner, branch, changes) in [
        ("scarabeus_iv", "foo-leap-16.0", branch_changes.clone()),
        ("pool", "slfo-1.2", target_changes.clone()),
    ] {
        gateway.gitea_file_by_key.insert(
            (
                owner.to_string(),
                "foo".to_string(),
                branch.to_string(),
                "foo.spec".to_string(),
            ),
            spec.clone(),
        );
        gateway.gitea_file_by_key.insert(
            (
                owner.to_string(),
                "foo".to_string(),
                branch.to_string(),
                "foo.changes".to_string(),
            ),
            changes,
        );
    }
    gateway.gitea_branch_files = Ok(BTreeMap::from([
        ("foo.spec".to_string(), crate::worker::gitea_blob_sha(&spec)),
        (
            "foo.changes".to_string(),
            crate::worker::gitea_blob_sha(&branch_changes),
        ),
        (
            "foo-1.9.tar.gz".to_string(),
            crate::worker::gitea_blob_sha("tarball"),
        ),
    ]));
    // The pool base listing, keyed apart from the fix
    // branch listing: the grader verifies the base
    // snapshot against it.
    gateway.gitea_branch_files_by_key.insert(
        (
            "pool".to_string(),
            "foo".to_string(),
            "slfo-1.2".to_string(),
        ),
        BTreeMap::from([
            ("foo.spec".to_string(), crate::worker::gitea_blob_sha(&spec)),
            (
                "foo.changes".to_string(),
                crate::worker::gitea_blob_sha(&target_changes),
            ),
            (
                "foo-1.9.tar.gz".to_string(),
                crate::worker::gitea_blob_sha("tarball"),
            ),
        ]),
    );
    let executor = CompletedExecutor;
    let worker = crate::worker::Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let filing = match worker.run(&entry, &mut queue) {
        crate::worker::WorkerOutcome::ReadyToFile { plan, filing, .. } => {
            assert_eq!(
                plan.branch_project.as_deref(),
                Some("home:scarabeus_iv:branches:foo-2.0")
            );
            *filing
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    };
    assert_eq!(filing.kind, "maintenance-gitea");
    assert_eq!(
        filing.source_project, "home:scarabeus_iv:branches:foo-2.0",
        "the filing carries the candidate build project"
    );
    let tree = filing.tree.clone();
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    record_go_verdict(&mut queue, "foo", &tree, &dry);
    let cells = vec![
        (
            "x86_64",
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        ),
        (
            "aarch64",
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        ),
        (
            "ppc64le",
            vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
        ),
    ];
    gateway.build_results_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
        ),
        Ok(gitea_build_matrix(
            "home:scarabeus_iv:branches:foo-2.0",
            "openSUSE_Leap_16.0",
            cells.clone(),
        )),
    );
    gateway.build_results_by_key.insert(
        ("openSUSE:Leap:16.0".to_string(), "foo".to_string()),
        Ok(gitea_build_matrix("openSUSE:Leap:16.0", "standard", cells)),
    );
    gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
        reference: geectl::pull_request::PullRequestRef::Gitea {
            owner: "pool".to_string(),
            repo: "foo".to_string(),
            number: 7,
        },
        superseded: Vec::new(),
        warnings: Vec::new(),
        validator_findings: Vec::new(),
        validator_skipped: Vec::new(),
        provenance: None,
        freshness: None,
    }));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    assert!(
        gateway.build_results_calls.borrow().contains(&(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string()
        )),
        "candidate matrix read from the carried project: {:?}",
        gateway.build_results_calls.borrow()
    );
}

#[test]
fn maintenance_gitea_flavor_and_arch_regression_defers() {
    // A flavor regression and an unsampled-arch regression
    // both defer the pull request: maintenance is 100% 1:1
    // on the Gitea arm too.
    for (arch, package) in [("aarch64", "foo:flavor"), ("ppc64le", "foo")] {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(None);
        pin_gitea_builds(&mut gateway);
        let mut cells = vec![
            (
                "x86_64",
                vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
            ),
            (
                "aarch64",
                vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
            ),
            (
                "ppc64le",
                vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
            ),
        ];
        for (cell_arch, statuses) in &mut cells {
            if *cell_arch == arch {
                for (status_package, code) in statuses.iter_mut() {
                    if *status_package == package {
                        *code = "failed";
                    }
                }
            }
        }
        gateway.build_results_by_key.insert(
            (
                "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
                "foo".to_string(),
            ),
            Ok(gitea_build_matrix(
                "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo",
                "openSUSE_Leap_16.0",
                cells,
            )),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{arch} {package}");
        assert_eq!(report.direct_planned, 0, "{arch} {package}");
        assert!(
            report.outcomes[0].reason.contains("maintenance regression"),
            "{arch} {package}: {}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
    }
}

#[test]
fn maintenance_baseline_and_candidate_read_failures() {
    // Baseline auth stops the run; a baseline read failure
    // defers undetermined; a candidate read failure defers;
    // candidate auth stops the run. None files.
    for (leg, kind, stops) in [
        ("baseline", ErrorKind::AuthFailed, true),
        ("baseline", ErrorKind::InternalError, false),
        ("candidate", ErrorKind::InternalError, false),
        ("candidate", ErrorKind::AuthFailed, true),
    ] {
        // Each leg is its own cycle: drain the auth circuit
        // breaker a stopping leg notes.
        let _ = crate::error::take_auth_rejection();
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(None);
        pin_gitea_builds(&mut gateway);
        let key = if leg == "baseline" {
            ("openSUSE:Leap:16.0".to_string(), "foo".to_string())
        } else {
            (
                "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
                "foo".to_string(),
            )
        };
        gateway
            .build_results_by_key
            .insert(key, Err(GeectlError::new(kind, "read failed")));
        let result = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false);
        if stops {
            let err = result.expect_err("an auth failure must fail the run");
            assert_eq!(err.kind(), ErrorKind::AuthFailed, "{leg}");
        } else {
            let report = result.expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{leg}");
            assert_eq!(report.direct_planned, 0, "{leg}");
            assert!(
                queue.find("foo").unwrap().pending_filing.is_some(),
                "{leg} filing kept"
            );
        }
    }
}

#[test]
fn maintenance_second_source_package_parity_defers() {
    // Every source package judges 1:1: the second package
    // regressing on an unsampled arch defers parity even
    // with the first package exact.
    let mut entry = stamped_entry();
    entry.target = Target::Leap {
        version: "16.0".to_string(),
    };
    let mut filing = maintenance_gitea_filing("tree".to_string());
    filing.source_packages.push("bar".to_string());
    let mut gateway = FakeObsGateway::new();
    pin_gitea_builds(&mut gateway);
    gateway.build_results_by_key.insert(
        (
            "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
            "bar".to_string(),
        ),
        Ok(gitea_build_matrix(
            "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo",
            "openSUSE_Leap_16.0",
            vec![
                ("x86_64", vec![("bar", "succeeded")]),
                ("aarch64", vec![("bar", "succeeded")]),
                ("ppc64le", vec![("bar", "unresolvable")]),
            ],
        )),
    );
    gateway.build_results_by_key.insert(
        ("openSUSE:Leap:16.0".to_string(), "bar".to_string()),
        Ok(gitea_build_matrix(
            "openSUSE:Leap:16.0",
            "standard",
            vec![
                ("x86_64", vec![("bar", "succeeded")]),
                ("aarch64", vec![("bar", "succeeded")]),
                ("ppc64le", vec![("bar", "succeeded")]),
            ],
        )),
    );
    match candidate_parity(&gateway, &entry, &filing).expect("parity judgement") {
        CandidateParity::Defer(reason) => {
            assert!(reason.contains("maintenance regression"), "{reason}");
        }
        _ => panic!("second package regression defers parity"),
    }
}

#[test]
fn maintenance_empty_source_packages_defers_undetermined() {
    // No source package names no candidate matrix to judge:
    // both contexts escalate undetermined (the shape check
    // escalates it before parity in the filing path).
    let entry = stamped_entry();
    let gateway = FakeObsGateway::new();
    let mut filing = maintenance_gitea_filing("tree".to_string());
    filing.source_packages.clear();
    match candidate_parity(&gateway, &entry, &filing).expect("parity judgement") {
        CandidateParity::Escalate(reason) => {
            assert!(reason.contains("undetermined"), "{reason}");
        }
        _ => panic!("maintenance escalates on no source package"),
    }
    let mut filing = submit_filing("tree".to_string());
    filing.source_packages.clear();
    match candidate_parity(&gateway, &entry, &filing).expect("parity judgement") {
        CandidateParity::Escalate(reason) => {
            assert!(reason.contains("undetermined"), "{reason}");
        }
        _ => panic!("devel escalates on no source package"),
    }
}

#[test]
fn direct_submit_files_and_marks_done() {
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(report.direct_skipped, 0);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert_eq!(entry.status, "done");
    assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
    assert!(entry.pending_filing.is_none());
    let original = queue.outcomes.obs_submits[0].clone();
    assert_eq!(original.instance, "default");
    assert_eq!(original.id, "1400001");
    assert_eq!(original.at.to_string(), *entry.filed_at.as_ref().unwrap());
    assert_eq!(original.state, crate::outcomes::Filing::Open);
    queue.load().unwrap();
    queue.outcomes.reconcile(&gateway, original.at);
    assert_eq!(
        queue.outcomes.obs_submits[0].state,
        crate::outcomes::Filing::Unknown
    );
    gateway.show_request =
        Ok(parse_request(&accepted_request_xml().replace("1001", "1400001")).unwrap());
    queue.outcomes.reconcile(&gateway, original.at + 86_400);
    queue.save(&dry).unwrap();
    queue.load().unwrap();
    queue.outcomes.reconcile(&gateway, original.at + 86_400);
    assert_eq!(
        queue.outcomes.obs_submits,
        vec![crate::outcomes::Outcome {
            state: crate::outcomes::Filing::Accepted,
            ..original
        }]
    );
}

#[test]
fn filing_cannot_follow_default_to_another_obs_server() {
    use crate::outcomes::Filing;
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &live())
        .unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1001".into(), Vec::new())));
    gateway.show_request = Ok(parse_request(accepted_request_xml()).unwrap());
    run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &live(),
        false,
    )
    .unwrap();
    queue.load().unwrap();
    let mut reassigned = FakeObsGateway::new();
    reassigned.obs_url = "https://other.example.org".into();
    reassigned.show_request = gateway.show_request.clone();
    gateway.by_instance.insert("default".into(), reassigned);
    queue.outcomes.reconcile(&gateway, now_unix());
    assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Unknown);
    let fallback = gateway.by_instance.remove("default").unwrap();
    queue.outcomes.reconcile(&fallback, now_unix());
    assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Unknown);
    queue.outcomes.reconcile(&gateway, now_unix());
    assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Accepted);
}

#[test]
fn root_submit_polls_the_filing_client_without_a_default_alias() {
    for alias in ["other", "default"] {
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &live())
            .unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1001".into(), Vec::new())));
        gateway.show_request = Ok(parse_request(accepted_request_xml()).unwrap());
        let mut other = FakeObsGateway::new();
        other.obs_url = "https://api.other.example.org".into();
        gateway.by_instance.insert(alias.into(), other);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &live(),
            false,
        )
        .unwrap();
        assert_eq!(report.direct_filed, 1);
        queue.load().unwrap();
        queue.outcomes.reconcile(&gateway, now_unix());
        let row = &queue.outcomes.obs_submits[0];
        assert_eq!(row.state, crate::outcomes::Filing::Accepted, "{alias}");
        assert_eq!(row.instance, "");
    }
}

#[test]
fn direct_submit_routes_by_entry_instance() {
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.instance = "suse".to_string();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    let verdict = crate::test_support::daemon_go_verdict(&entry);
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("add entry");
    queue
        .record_daemon_ocr_verdict("foo", "suse", verdict, &tree, &dry)
        .expect("record verdict");
    queue
        .record_pending_filing_for("foo", "suse", submit_filing(tree), &dry)
        .expect("record filing");
    let mut default_gateway = FakeObsGateway::new();
    default_gateway.source_files = Ok(gate_files());
    default_gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let mut suse_gateway = FakeObsGateway::new();
    suse_gateway.source_files = Ok(gate_files());
    suse_gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway
        .by_instance
        .insert("default".to_string(), default_gateway);
    gateway.by_instance.insert("suse".to_string(), suse_gateway);
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert_eq!(entry.status, "done");
    // The filed id is the suse fake's, not the default fake's:
    // the filing went through the entry's instance client.
    assert_eq!(entry.sr_id.as_deref(), Some("1400002"));
    assert_eq!(queue.outcomes.obs_submits[0].instance, "suse");
    assert!(entry.pending_filing.is_none());
}

#[test]
fn direct_submit_escalates_when_the_entry_instance_has_no_client() {
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.instance = "missing".to_string();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("add entry");
    queue
        .record_ocr_verdict("foo", "missing", go_verdict(&tree), &tree, &dry)
        .expect("record verdict");
    queue
        .record_pending_filing_for("foo", "missing", submit_filing(tree), &dry)
        .expect("record filing");
    let mut default_gateway = FakeObsGateway::new();
    default_gateway.source_files = Ok(gate_files());
    default_gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway
        .by_instance
        .insert("default".to_string(), default_gateway);
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    // The filing is dropped and the entry escalated, naming
    // the missing instance; nothing was filed through any
    // client, so no sr id is recorded.
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
    assert!(entry.sr_id.is_none());
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0]
            .reason
            .contains("no OBS client for instance \"missing\""),
        "wrong escalation reason: {}",
        report.outcomes[0].reason
    );
}

#[test]
fn direct_submit_files_with_unlimited_cap() {
    // A 0 daily SR cap is unlimited (None): the live run files
    // the stamped filing instead of stopping at the cap.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(None), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(report.direct_skipped, 0);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert_eq!(entry.status, "done");
    assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
    assert!(entry.pending_filing.is_none());
}

#[test]
fn direct_backoff_filing_releases_reserved_slot() {
    // A filing waiting out its retry backoff holds its
    // dispatch-run cap slot until the submitter decides it:
    // the backoff skip is a decision, so the slot is released
    // before continuing — without the release the slot stays
    // reserved for the rest of the run and the cap stops
    // filings that should file.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let mut filing = submit_filing(tree);
    filing.retry_after = Some((crate::queue::now_unix() + 3600).to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let entry = queue.find("foo").expect("entry").clone();
    assert!(queue.reserve_sr_slot(Some(10), &entry));
    assert_eq!(queue.sr_slots_remaining(Some(10)), Some(9));
    let gateway = FakeObsGateway::new();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0].reason.contains("retry backoff"),
        "the skip names the backoff: {}",
        report.outcomes[0].reason
    );
    assert_eq!(queue.sr_slots_remaining(Some(10)), Some(10));
}

#[test]
fn direct_testing_hold_releases_reserved_slot() {
    // A filing held in testing mode spends none of the daily
    // SR cap: its dispatch-run slot is released before the
    // hold continues, like the backoff skip above.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let entry = queue.find("foo").expect("entry").clone();
    assert!(queue.reserve_sr_slot(Some(10), &entry));
    assert_eq!(queue.sr_slots_remaining(Some(10)), Some(9));
    let gateway = FakeObsGateway::new();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.outcomes[0].outcome, "held");
    assert_eq!(queue.sr_slots_remaining(Some(10)), Some(10));
}

#[test]
fn direct_testing_flip_on_shared_gate_holds_filing() {
    // Live snapshot, testing on the shared gate: the
    // submitter holds the filing instead of filing live
    // under a testing gate.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let gateway = FakeObsGateway::new();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Testing,
    ));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.direct_filed, 0);
    assert!(queue.find("foo").unwrap().testing);
}

#[test]
fn direct_graduated_testing_entry_stops_on_safe_flip() {
    // A graduated entry files in unchanged testing, but a
    // Testing -> kill/report/dry flip on the shared gate
    // drain-holds it like a live filing: graduation
    // releases the testing hold, never the brake.
    for gate in [
        crate::live_gate::LiveGate::KillSwitch,
        crate::live_gate::LiveGate::ReportOnly,
        crate::live_gate::LiveGate::DryRun,
    ] {
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        record_go_verdict(&mut queue, "foo", &tree, &dry);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(gate));
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
            EntryMembership::Unbounded,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{gate:?}");
        assert_eq!(report.direct_held, 1, "{gate:?}");
        assert!(queue.find("foo").unwrap().sr_id.is_none(), "{gate:?}");
    }
    // Unchanged testing on the shared gate binds nothing:
    // the graduated entry still files.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(entry, DedupChecks::none(), &dry).expect("add");
    record_go_verdict(&mut queue, "foo", &tree, &dry);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Testing,
    ));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
}

#[test]
fn direct_auth_latch_on_shared_gate_stops_filing() {
    // A broker auth failure latched the shared state:
    // the submitter presents nothing further and the
    // pending filing stands for the breaker probe.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let gateway = FakeObsGateway::new();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::default());
    state.trip_auth_latch();
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert!(queue.find("foo").unwrap().pending_filing.is_some());
}

#[test]
fn direct_mid_loop_drain_hold_survives_reload_without_forwards() {
    // A safe flip landing while the first filing files
    // drain-holds the remaining filing mid-loop. The hold
    // must persist even when the forward pass then sees
    // nothing left to hold: a reload must not restore the
    // held filing as unheld work.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap().to_string();
    let mut queue = Queue::open(&path).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue.save(&dry).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        flip_state.tighten_gate(crate::live_gate::LiveGate::KillSwitch);
    }));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{report:?}");
    assert_eq!(report.direct_held, 1, "{report:?}");
    assert_eq!(report.forwards_held, 0, "{report:?}");
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let bar = queue.find("bar").expect("bar entry");
    assert!(bar.testing, "mid-loop drain hold lost on reload");
    assert!(bar.pending_filing.is_some(), "held filing stands");
}

#[test]
fn flip_cause_names_gate_and_updater_trust() {
    // A drain caused solely by updater trust reaching
    // human while the gate stays live names both, so
    // the log never reads as a mode flip to live; a
    // gate-only drain and an audit testing flip name
    // the trust beside the gate the same way.
    assert_eq!(
        flip_cause(
            crate::live_gate::LiveGate::Live,
            crate::config::TrustMode::Human
        ),
        "gate live, trust.updater human"
    );
    assert_eq!(
        flip_cause(
            crate::live_gate::LiveGate::KillSwitch,
            crate::config::TrustMode::Agent
        ),
        "gate kill-switch, trust.updater agent"
    );
    assert_eq!(
        flip_cause(
            crate::live_gate::LiveGate::Live,
            crate::config::TrustMode::Audit
        ),
        "gate live, trust.updater audit"
    );
}

#[test]
fn direct_mid_loop_trust_flip_to_human_drain_holds() {
    // A trust.updater flip to human landing while the
    // first filing files drain-holds the remaining
    // filing mid-loop, like a safe gate flip: the
    // published restriction binds the running cycle,
    // not only the next snapshot.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap().to_string();
    let mut queue = Queue::open(&path).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue.save(&dry).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        let trust = crate::config::TrustSettings {
            updater: crate::config::TrustMode::Human,
            ..crate::config::TrustSettings::default()
        };
        flip_state.tighten(crate::live_gate::LiveGate::Live, trust);
    }));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{report:?}");
    assert_eq!(report.direct_held, 1, "{report:?}");
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let bar = queue.find("bar").expect("bar entry");
    assert!(bar.testing, "mid-loop trust drain hold lost on reload");
    assert!(bar.pending_filing.is_some(), "held filing stands");
}

#[test]
fn direct_mid_loop_trust_flip_to_audit_holds_for_approval() {
    // A trust.updater flip to audit landing mid-loop
    // engages the testing hold for the remaining
    // filing: it prepares for the approval click
    // instead of filing under the snapshot's agent
    // trust.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap().to_string();
    let mut queue = Queue::open(&path).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue.save(&dry).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        let trust = crate::config::TrustSettings {
            updater: crate::config::TrustMode::Audit,
            ..crate::config::TrustSettings::default()
        };
        flip_state.tighten(crate::live_gate::LiveGate::Live, trust);
    }));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{report:?}");
    assert_eq!(report.direct_held, 1, "{report:?}");
    let bar = queue.find("bar").expect("bar entry");
    assert!(bar.pending_filing.is_some(), "held filing stands");
}

#[test]
fn direct_mid_loop_flip_beside_auth_latch_still_drain_holds() {
    // A safe flip and an auth latch landing together
    // mid-loop: the flip binds first, so the remaining
    // filing is drain-held and persisted. Stopping on
    // the latch alone would leave it unheld for a
    // restart that lifts the brake before the next
    // cycle drains.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap().to_string();
    let mut queue = Queue::open(&path).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue.save(&dry).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        flip_state.tighten_gate(crate::live_gate::LiveGate::KillSwitch);
        flip_state.trip_auth_latch();
    }));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{report:?}");
    assert_eq!(report.direct_held, 1, "{report:?}");
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let bar = queue.find("bar").expect("bar entry");
    assert!(bar.testing, "drain hold beside auth latch lost on reload");
    assert!(bar.pending_filing.is_some(), "held filing stands");
}

#[test]
fn auth_error_beside_flip_drain_holds_at_exit() {
    // A safe flip landing during an auth-failing filing:
    // the run exits on the auth error and never reaches
    // another boundary check, so the exit drain check
    // holds and persists the remaining filing. Without
    // it a restart lifting the brake could file the
    // remaining work unreviewed.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap().to_string();
    let mut queue = Queue::open(&path).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue.save(&dry).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        flip_state.tighten_gate(crate::live_gate::LiveGate::KillSwitch);
    }));
    let err = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect_err("auth stops the run");
    assert!(err.to_string().contains("authentication"), "{err}");
    let _ = crate::error::take_auth_rejection();
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let bar = queue.find("bar").expect("bar entry");
    assert!(bar.testing, "exit drain hold lost on reload");
    assert!(bar.pending_filing.is_some(), "held filing stands");
}

#[test]
fn auth_error_beside_testing_flip_holds_at_exit() {
    // A Live -> Testing flip during an auth-failing
    // filing: the exit partition marks and persists the
    // remaining filing, like an initial testing run.
    // Without it a flip back to Live before the next
    // testing cycle files it unreviewed.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap().to_string();
    let mut queue = Queue::open(&path).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue.save(&dry).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
    }));
    let err = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect_err("auth stops the run");
    assert!(err.to_string().contains("authentication"), "{err}");
    let _ = crate::error::take_auth_rejection();
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let bar = queue.find("bar").expect("bar entry");
    assert!(bar.testing, "exit testing hold lost on reload");
    assert!(bar.pending_filing.is_some(), "held filing stands");
}

#[test]
fn forward_auth_error_beside_testing_flip_holds_at_exit() {
    // A Live -> Testing flip during an auth-failing
    // forward: the remaining forward is held at exit,
    // a graduated forward is not.
    for graduated in [false, true] {
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = graduated;
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        for reference in ["obs:1001", "obs:1002"] {
            let mut record = forward_record();
            record.reference = reference.to_string();
            record.forward_verdict = Some("DUE".to_string());
            record.signal_snapshot = Some(serde_json::json!({}));
            queue.reviews_mut().push(record);
        }
        let mut gateway = forward_filing_gateway();
        gateway.file_forward = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let flip_state = state.clone();
        *gateway.file_forward_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
        }));
        let result = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            EntryMembership::Unbounded,
            Some(&state),
        );
        assert!(result.is_err(), "auth stops the run: {result:?}");
        let _ = crate::error::take_auth_rejection();
        for record in queue.reviews() {
            assert_eq!(
                record.forward_withheld(),
                !graduated,
                "graduated={graduated} record {record:?}"
            );
        }
    }
}

#[test]
fn auth_error_beside_audit_flip_holds_at_exit() {
    // A trust.updater flip to audit during an
    // auth-failing filing: the run exits on the auth
    // error and never reaches another boundary check,
    // so the exit sweep holds and persists the
    // remaining filing for approval, like a testing
    // flip. Without it a flip back to agent before the
    // next cycle files it unreviewed.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap().to_string();
    let mut queue = Queue::open(&path).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue.save(&dry).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        let trust = crate::config::TrustSettings {
            updater: crate::config::TrustMode::Audit,
            ..crate::config::TrustSettings::default()
        };
        flip_state.tighten(crate::live_gate::LiveGate::Live, trust);
    }));
    let err = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect_err("auth stops the run");
    assert!(err.to_string().contains("authentication"), "{err}");
    let _ = crate::error::take_auth_rejection();
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let bar = queue.find("bar").expect("bar entry");
    assert!(bar.testing, "exit audit hold lost on reload");
    assert!(bar.pending_filing.is_some(), "held filing stands");
}

#[test]
fn forward_auth_error_beside_audit_flip_holds_at_exit() {
    // A trust.updater flip to audit during an
    // auth-failing forward: the remaining forward is
    // held at exit, and graduation does not release
    // it — under audit only the explicit approval
    // does, unlike a testing flip.
    for graduated in [false, true] {
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = graduated;
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        for reference in ["obs:1001", "obs:1002"] {
            let mut record = forward_record();
            record.reference = reference.to_string();
            record.forward_verdict = Some("DUE".to_string());
            record.signal_snapshot = Some(serde_json::json!({}));
            queue.reviews_mut().push(record);
        }
        let mut gateway = forward_filing_gateway();
        gateway.file_forward = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let flip_state = state.clone();
        *gateway.file_forward_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            let trust = crate::config::TrustSettings {
                updater: crate::config::TrustMode::Audit,
                ..crate::config::TrustSettings::default()
            };
            flip_state.tighten(crate::live_gate::LiveGate::Live, trust);
        }));
        let result = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            EntryMembership::Unbounded,
            Some(&state),
        );
        assert!(result.is_err(), "auth stops the run: {result:?}");
        let _ = crate::error::take_auth_rejection();
        for record in queue.reviews() {
            assert!(
                record.forward_withheld(),
                "graduated={graduated} record {record:?}"
            );
        }
    }
}

#[test]
fn forward_mid_loop_trust_flip_to_audit_holds_remaining() {
    // A trust.updater flip to audit landing while the
    // first forward files binds the next candidate at
    // its boundary, like the direct leg: the remaining
    // forward holds for approval instead of filing
    // under the snapshot's agent trust.
    let dry = live();
    let mut queue = test_queue();
    queue
        .add(stamped_entry(), DedupChecks::none(), &dry)
        .expect("add");
    for reference in ["obs:1001", "obs:1002"] {
        let mut record = forward_record();
        record.reference = reference.to_string();
        record.forward_verdict = Some("DUE".to_string());
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
    }
    let gateway = forward_filing_gateway();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_forward_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        let trust = crate::config::TrustSettings {
            updater: crate::config::TrustMode::Audit,
            ..crate::config::TrustSettings::default()
        };
        flip_state.tighten(crate::live_gate::LiveGate::Live, trust);
    }));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 1, "{report:?}");
    assert_eq!(report.forwards_held, 1, "{report:?}");
}

#[test]
fn forward_mid_loop_audit_flip_holds_graduated_candidate_once() {
    // A trust.updater flip to audit landing while the
    // first forward files partitions the remaining
    // forwards once: graduation does not release under
    // audit, so the graduated candidate holds for
    // approval exactly once and the leg terminates. The
    // applied trust snapshot advancing on the flip is
    // what keeps a partition-released candidate from
    // repartitioning on the same flip forever.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    queue.add(entry, DedupChecks::none(), &dry).expect("add");
    for reference in ["obs:1001", "obs:1002"] {
        let mut record = forward_record();
        record.reference = reference.to_string();
        record.forward_verdict = Some("DUE".to_string());
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
    }
    let gateway = forward_filing_gateway();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_forward_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        let trust = crate::config::TrustSettings {
            updater: crate::config::TrustMode::Audit,
            ..crate::config::TrustSettings::default()
        };
        flip_state.tighten(crate::live_gate::LiveGate::Live, trust);
    }));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 1, "{report:?}");
    assert_eq!(report.forwards_held, 1, "{report:?}");
}

#[test]
fn applied_trust_advances_once_and_still_drains_on_tightening() {
    use crate::config::TrustMode;
    let mut applied = AppliedTrust::new(TrustMode::Agent);
    assert_eq!(applied.observe(TrustMode::Agent), BoundaryFlip::None);
    assert_eq!(applied.observe(TrustMode::Audit), BoundaryFlip::TestingHold);
    // The same published restriction binds once: the next
    // boundary sees no flip, so released candidates are
    // evaluated instead of repartitioned forever.
    assert_eq!(applied.observe(TrustMode::Audit), BoundaryFlip::None);
    // A later tightening still drain-holds.
    assert_eq!(applied.observe(TrustMode::Human), BoundaryFlip::DrainHold);
    assert_eq!(applied.observe(TrustMode::Human), BoundaryFlip::None);
    // A snapshot already at audit/human keeps its entry
    // machinery; only reaching human from below drains.
    assert_eq!(
        AppliedTrust::new(TrustMode::Audit).observe(TrustMode::Audit),
        BoundaryFlip::None
    );
    assert_eq!(
        AppliedTrust::new(TrustMode::Human).observe(TrustMode::Human),
        BoundaryFlip::None
    );
}

#[test]
fn exit_sweep_holds_unreached_batch_not_decided_batch() {
    // The exit partition holds a batch filing the legs
    // never reached whole, like the batch leg's own
    // testing hold; a batch the leg already decided
    // (backoff, embargo, cap) stands as decided and is
    // not re-counted by the sweep.
    let dry = live();
    for decided in [false, true] {
        let (mut queue, batch_id) = batch_submit_queue(false);
        assert!(!queue.batch(&batch_id).unwrap().testing);
        let mut decisions = ExitDecisions::default();
        if decided {
            decisions.batch_ineligible.insert(batch_id.clone());
        }
        let mut report = SubmitterReport::default();
        exit_testing_hold(
            &mut queue,
            &config(Some(10)),
            None,
            &dry,
            None,
            &mut report,
            &decisions,
        )
        .expect("exit sweep");
        assert_eq!(
            queue.batch(&batch_id).unwrap().testing,
            !decided,
            "decided={decided}"
        );
        assert_eq!(report.direct_held, usize::from(!decided), "{report:?}");
    }
}

#[test]
fn start_testing_latch_break_holds_at_exit() {
    // Testing already on at entry (a flip landing just
    // before the submitter) with the auth latch tripped:
    // the direct loop breaks at the latch before marking
    // anything, so the exit partition marks and persists
    // the pending filing like a mid-run flip would.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap().to_string();
    let mut queue = Queue::open(&path).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.save(&dry).unwrap();
    let gateway = FakeObsGateway::new();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Testing,
    ));
    state.trip_auth_latch();
    run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let foo = queue.find("foo").expect("foo entry");
    assert!(foo.testing, "start-testing exit hold lost on reload");
    assert!(foo.pending_filing.is_some(), "held filing stands");
}

#[test]
fn testing_exit_sweep_skips_decided_ineligible_filings() {
    // A normal Testing pass already decided these filings:
    // foo outside updater scope, bar still waiting out its
    // backoff. The exit sweep must not mark either held or
    // add a held outcome beside the skipped one.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record foo filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    let mut filing = submit_filing_for("bar", bar_tree);
    filing.retry_after = Some((crate::queue::now_unix() + 3600).to_string());
    queue
        .record_pending_filing("bar", filing, &dry)
        .expect("record bar filing");
    let mut cfg = config(Some(10));
    cfg.exclusions.push("foo".to_string());
    let gateway = FakeObsGateway::new();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, true).expect("submitter run");
    assert_eq!(report.direct_held, 0, "{:?}", report.outcomes);
    assert_eq!(report.direct_skipped, 2, "{:?}", report.outcomes);
    assert!(
        report.outcomes.iter().all(|o| o.outcome == "skipped"),
        "skipped filing also held: {:?}",
        report.outcomes
    );
    assert!(!queue.find("foo").unwrap().testing);
    assert!(!queue.find("bar").unwrap().testing);
}

#[test]
fn testing_exit_sweep_skips_resolved_excluded_forward() {
    // The forward resolves to foo, but the package list
    // names only bar: outside updater scope, skipped, and
    // no testing destination bound. The exit sweep must
    // preserve that eligibility decision instead of
    // treating the unbound destination as an unresolved
    // mapping and holding it.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut cfg = config(Some(10));
    cfg.packages.push("bar".to_string());
    let gateway = forward_filing_gateway();
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, true)
        .expect("submitter run");
    assert_eq!(report.forwards_skipped, 1, "{:?}", report.outcomes);
    assert_eq!(report.forwards_held, 0, "{:?}", report.outcomes);
    assert!(
        !queue.reviews()[0].forward_withheld(),
        "resolved excluded forward held at exit: {:?}",
        queue.reviews()[0]
    );
}

#[test]
fn testing_exit_sweep_skips_unresolved_bound_excluded_forward() {
    // Unresolved mapping, scope excludes the target, no
    // mapping hold — but a stale bound destination stands
    // from an earlier binding. The leg skipped it; the
    // exit sweep must not partition the stale destination
    // into a hold beside the skipped outcome.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    record.testing_factory_package = Some("foo".to_string());
    queue.reviews_mut().push(record);
    let mut cfg = config(Some(10));
    cfg.exclusions.push("foo".to_string());
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(None);
    gateway.factory_packages_for_devel = Ok(vec!["foo".to_string()]);
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, true)
        .expect("submitter run");
    assert_eq!(report.forwards_skipped, 1, "{:?}", report.outcomes);
    assert_eq!(report.forwards_held, 0, "{:?}", report.outcomes);
    assert!(
        !queue.reviews()[0].forward_withheld(),
        "unresolved excluded forward held at exit: {:?}",
        queue.reviews()[0]
    );

    // Same candidate, Live at entry: the flip to Testing
    // lands during the mapping lookup, so the leg judges
    // eligibility with testing still false and writes no
    // hold. The exit sweep must still skip it: the
    // eligibility decision stands whether or not a hold
    // was written beside it.
    let mut queue = test_queue();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    record.testing_factory_package = Some("foo".to_string());
    queue.reviews_mut().push(record);
    let mut cfg = config(Some(10));
    cfg.exclusions.push("foo".to_string());
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(None);
    gateway.factory_packages_for_devel = Ok(vec!["foo".to_string()]);
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.factory_packages_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
    }));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &cfg,
        Some("default"),
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.forwards_skipped, 1, "{:?}", report.outcomes);
    assert_eq!(report.forwards_held, 0, "{:?}", report.outcomes);
    assert!(
        !queue.reviews()[0].forward_withheld(),
        "flip during mapping held the excluded forward at exit: {:?}",
        queue.reviews()[0]
    );
}

#[test]
fn exit_testing_hold_releases_reserved_slot() {
    // Testing at entry with the auth latch tripped: the
    // direct loop breaks before deciding the filing, the
    // exit hold marks it, and its reserved SR slot is
    // released so reported remaining cap is whole again.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let entry = queue.find("foo").expect("entry").clone();
    assert!(queue.reserve_sr_slot(Some(10), &entry));
    assert_eq!(queue.sr_slots_remaining(Some(10)), Some(9));
    let gateway = FakeObsGateway::new();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Testing,
    ));
    state.trip_auth_latch();
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.direct_held, 1, "{:?}", report.outcomes);
    assert!(queue.find("foo").unwrap().testing);
    assert_eq!(
        queue.sr_slots_remaining(Some(10)),
        Some(10),
        "exit-held filing still spends a cap slot"
    );
}

#[test]
fn drain_hold_save_failure_propagates_and_counts_nothing() {
    // The drain hold persists at the drain point: a store
    // failure propagates as the drain-hold error and the
    // report counts no hold that never reached the store.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.save(&dry).unwrap();
    std::fs::remove_dir_all(dir.path()).unwrap();
    let mut report = SubmitterReport::default();
    let err = drain_hold_and_save(&mut queue, &dry, None, &mut report)
        .expect_err("a drain hold that cannot persist must fail");
    assert!(
        err.to_string().contains("cannot save drain hold"),
        "error names the drain hold: {err}"
    );
    assert_eq!(report.direct_held, 0);
    assert_eq!(report.forwards_held, 0);
}

#[test]
fn submitter_drain_hold_counts_and_save_guard() {
    let dry = live();
    // One direct filing and one forward: both counts land
    // in the report.
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut report = SubmitterReport::default();
    let (direct, forwards) = drain_hold_and_save(&mut queue, &dry, None, &mut report).unwrap();
    assert_eq!((direct, forwards), (1, 1));
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.forwards_held, 1);

    // A hold of both kinds persists at the drain point: a
    // broken store fails the drain rather than reporting
    // holds that never reached the store.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    queue.save(&dry).unwrap();
    std::fs::remove_dir_all(dir.path()).unwrap();
    let mut report = SubmitterReport::default();
    let err = drain_hold_and_save(&mut queue, &dry, None, &mut report)
        .expect_err("a drain hold that cannot persist must fail");
    assert!(err.to_string().contains("cannot save drain hold"), "{err}");

    // Nothing to hold: no save is attempted, so a broken
    // store does not fail an empty drain.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue.save(&dry).unwrap();
    std::fs::remove_dir_all(dir.path()).unwrap();
    let mut report = SubmitterReport::default();
    let (direct, forwards) = drain_hold_and_save(&mut queue, &dry, None, &mut report).unwrap();
    assert_eq!((direct, forwards), (0, 0));
}

#[test]
fn submitter_exit_hold_mapping_hold_counts_once() {
    let dry = live();
    let decisions = ExitDecisions {
        direct_ineligible: std::collections::HashSet::new(),
        forward_ineligible: std::collections::HashSet::new(),
        batch_ineligible: std::collections::HashSet::new(),
    };
    // A fresh unresolved-forward mapping hold counts one
    // held forward with its outcome row.
    let mut queue = test_queue();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut report = SubmitterReport::default();
    exit_testing_hold(
        &mut queue,
        &config(Some(10)),
        None,
        &dry,
        None,
        &mut report,
        &decisions,
    )
    .unwrap();
    assert_eq!(report.forwards_held, 1, "{:?}", report.outcomes);
    assert!(queue.reviews()[0].testing_mapping_hold);

    // The same hold already standing is not recounted.
    let mut queue = test_queue();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    record.testing_mapping_hold = true;
    queue.reviews_mut().push(record);
    let mut report = SubmitterReport::default();
    exit_testing_hold(
        &mut queue,
        &config(Some(10)),
        None,
        &dry,
        None,
        &mut report,
        &decisions,
    )
    .unwrap();
    assert_eq!(report.forwards_held, 0, "{:?}", report.outcomes);
    assert!(report.outcomes.is_empty());

    // An unresolved forward with no eligible name takes no
    // mapping hold and counts no held forward.
    let mut queue = test_queue();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut cfg = config(Some(10));
    cfg.exclusions.push("foo".to_string());
    let mut report = SubmitterReport::default();
    exit_testing_hold(&mut queue, &cfg, None, &dry, None, &mut report, &decisions).unwrap();
    assert!(!queue.reviews()[0].testing_mapping_hold);
    assert_eq!(report.forwards_held, 0, "{:?}", report.outcomes);
    assert!(report.outcomes.is_empty());
}

#[test]
fn submitter_record_direct_filed_dry_run_records_no_outcome() {
    // A dry-run submit records no submitted outcome: the
    // outcome ledger only carries live filings.
    let dry = crate::test_support::dry();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let filing = submit_filing(tree);
    let gateway = FakeObsGateway::new();
    let mut entries = EntryIndex::prepare(&queue);
    record_direct_filed(
        &mut queue,
        &mut entries,
        &gateway,
        &Target::Factory,
        "foo",
        "",
        &filing,
        None,
        "1400001",
        None,
        &dry,
    )
    .unwrap();
    assert!(queue.outcomes.obs_submits.is_empty());

    // A live non-submit filing likewise records no
    // submitted outcome.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let mut filing = submit_filing(tree);
    filing.kind = "forward".to_string();
    let gateway = FakeObsGateway::new();
    let mut entries = EntryIndex::prepare(&queue);
    record_direct_filed(
        &mut queue,
        &mut entries,
        &gateway,
        &Target::Factory,
        "foo",
        "",
        &filing,
        None,
        "1400001",
        None,
        &dry,
    )
    .unwrap();
    assert!(queue.outcomes.obs_submits.is_empty());
}

#[test]
fn direct_mid_loop_drain_hold_store_failure_names_the_drain() {
    // A safe flip landing while the first filing is
    // re-read drain-holds the second filing at its
    // boundary, and the hold persists there: with the
    // store broken by the flip, the run fails naming the
    // drain hold, not the end-of-loop outcome save. An
    // unsaved mid-loop drain would break to that later
    // save and fail with its message instead.
    let dry = live();
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue.save(&dry).unwrap();
    // The first filing's tree no longer proves: it drops
    // stale and the loop reaches the second filing.
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(BTreeMap::new());
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    let flip_dir = dir.path().to_path_buf();
    *gateway.source_files_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        flip_state.tighten_gate(crate::live_gate::LiveGate::KillSwitch);
        let _ = std::fs::remove_dir_all(&flip_dir);
    }));
    let err = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect_err("the drain hold cannot persist to a broken store");
    assert!(
        err.to_string().contains("cannot save drain hold"),
        "error names the drain hold: {err}"
    );
}

#[test]
fn direct_no_verdict_refuses_as_stale() {
    // No verdict recorded beside the filing: the submitter
    // refuses it as Stale — the worker rebuilds the filing
    // next cycle, with a verdict.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0].reason.contains("no OCR verdict"),
        "the skip names the missing verdict: {}",
        report.outcomes[0].reason
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "pending");
}

#[test]
fn direct_no_go_refuses_and_escalates_with_findings() {
    // A NO-GO is never Stale: the filing is refused and the
    // entry escalates with the findings attached.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    let verdict = OcrVerdict::no_go(
        tree.clone(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![
            OcrFinding {
                file: "foo.spec".to_string(),
                line: 10,
                evidence: "unresolved macro".to_string(),
                grade: OcrGrade::Low,
            },
            OcrFinding {
                file: "foo.changes".to_string(),
                line: 3,
                evidence: "trailing whitespace".to_string(),
                grade: OcrGrade::Nit,
            },
        ],
    )
    .expect("a Low builds a NO-GO");
    record_verdict(&mut queue, "foo", verdict, &tree, &dry);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0].reason.contains("OCR NO-GO for foo"),
        "the escalation names the verdict: {}",
        report.outcomes[0].reason
    );
    assert!(
        report.outcomes[0].reason.contains("foo.spec:10 (Low)"),
        "the escalation carries the findings: {}",
        report.outcomes[0].reason
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
}

#[test]
fn direct_stamp_proves_tree_no_go_returns_no_go() {
    // The verdict leg pins directly: a NO-GO returns NoGo out
    // of stamp_proves_tree, with the graded findings in the
    // reason — not just through the dispatcher.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    let verdict = OcrVerdict::no_go(
        tree.clone(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![
            OcrFinding {
                file: "foo.spec".to_string(),
                line: 10,
                evidence: "unresolved macro".to_string(),
                grade: OcrGrade::Low,
            },
            OcrFinding {
                file: "foo.changes".to_string(),
                line: 3,
                evidence: "trailing whitespace".to_string(),
                grade: OcrGrade::Nit,
            },
        ],
    )
    .expect("a Low builds a NO-GO");
    record_verdict(&mut queue, "foo", verdict, &tree, &dry);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    let filing = submit_filing(tree);
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    match stamp_proves_tree(&gateway, entry, &filing).expect("proof") {
        StampProof::NoGo(reason) => {
            assert!(
                reason.contains("OCR NO-GO for foo"),
                "the reason names the verdict: {reason}"
            );
            assert!(
                reason.contains("foo.spec:10 (Low)"),
                "the reason carries the findings: {reason}"
            );
        }
        StampProof::Proved => panic!("a NO-GO must not prove the tree"),
        StampProof::Unproved(_) => panic!("a NO-GO is not a failed leg"),
        StampProof::WaitNits(_) => panic!("a NO-GO is not a GO with nits"),
        StampProof::AttestedGo { .. } => panic!("a NO-GO is not an attested GO"),
    }
}

#[test]
fn direct_stamp_proves_tree_stale_reason_names_the_actual_gap() {
    let gateway = FakeObsGateway::new();
    // Consistent attested stamp, build sub-record missing: the
    // stale reason is the generic proof failure, never a
    // provenance claim about a stamp that carries provenance.
    let mut entry = stamped_entry();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    entry.gate_stamp.as_mut().unwrap().build = None;
    let filing = submit_filing(tree.clone());
    match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
        StampProof::Unproved(reason) => {
            assert_eq!(reason, "the gate stamp no longer proves its tree");
        }
        _ => panic!("a missing build leg must not prove the tree"),
    }
    // Build present but unattributed: the reason names the build.
    let mut entry = stamped_entry();
    entry
        .gate_stamp
        .as_mut()
        .unwrap()
        .build
        .as_mut()
        .unwrap()
        .provenance = crate::provenance::EvidenceProvenance::Unknown;
    match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
        StampProof::Unproved(reason) => {
            assert!(
                reason.contains("recorded build carries no provenance"),
                "the reason names the build leg: {reason}"
            );
        }
        _ => panic!("an unattributed build must not prove the tree"),
    }
    // RPM sub-record present but unattributed: named likewise.
    let mut entry = stamped_entry();
    assert!(entry.record_gate_rpms("/tmp/rpms"));
    match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
        StampProof::Unproved(reason) => {
            assert!(
                reason.contains("recorded RPM check carries no provenance"),
                "the reason names the RPM leg: {reason}"
            );
        }
        _ => panic!("an unattributed RPM check must not prove the tree"),
    }
}

#[test]
fn direct_stamp_proves_tree_go_with_nits_returns_wait_nits() {
    // The verdict leg pins directly: a GO with nits returns
    // WaitNits out of stamp_proves_tree, with the nit count in
    // the reason — not just through the dispatcher.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    let verdict = daemon_nits(&queue, "foo");
    record_verdict(&mut queue, "foo", verdict, &tree, &dry);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    let filing = submit_filing(tree);
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    match stamp_proves_tree(&gateway, entry, &filing).expect("proof") {
        StampProof::WaitNits(reason) => {
            assert_eq!(reason, "OCR GO carries 1 nit for foo");
        }
        StampProof::Proved => panic!("a GO with nits must not prove the tree"),
        StampProof::Unproved(_) => panic!("a GO with nits is not a failed leg"),
        StampProof::NoGo(_) => panic!("a GO with nits is not a NO-GO"),
        StampProof::AttestedGo { .. } => panic!("daemon nits are not an attested GO"),
    }
}

#[test]
fn direct_submit_payload_pins_the_checked_revision() {
    // The filing POST pins the checked revision: the payload
    // the gateway receives carries it, so the server files
    // exactly the stamped tree.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    let payloads = gateway.file_submit_payloads.borrow();
    assert_eq!(payloads.len(), 1);
    assert_eq!(
        payloads[0].source_rev(),
        Some(crate::test_support::TEST_SOURCE_SRCMD5)
    );
}

#[test]
fn direct_submit_without_a_pin_drops_as_stale() {
    // A filing recorded before pins existed carries none:
    // it drops as Stale to be rebuilt pinned, never files
    // unpinned.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let mut filing = submit_filing(tree);
    filing.identity.source_revs.clear();
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert!(
        report.outcomes[0]
            .reason
            .contains("no checked revision pin"),
        "{}",
        report.outcomes[0].reason
    );
    assert!(gateway.file_submit_payloads.borrow().is_empty());
    let entry = queue.find("foo").expect("entry");
    assert!(entry.pending_filing.is_none());
}

#[test]
fn direct_submit_moved_source_drops_as_stale_even_when_tree_key_holds() {
    // A `_link` retarget leaves the gate tree key unchanged
    // (the key drops `_link`) but moves the expanded
    // srcmd5: the pin leg drops the filing instead of
    // filing the retargeted tree nobody gated.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    let mut files = gate_files();
    files.insert(
        "_link".to_string(),
        "ffffffffffffffffffffffffffffffff".to_string(),
    );
    gateway.source_files = Ok(files);
    gateway.source_srcmd5 = Some("ffffffffffffffffffffffffffffffff".to_string());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert!(
        report.outcomes[0]
            .reason
            .contains("moved past the checked revision"),
        "{}",
        report.outcomes[0].reason
    );
    assert!(gateway.file_submit_payloads.borrow().is_empty());
}

#[test]
fn direct_submit_malformed_or_extra_pin_drops_as_stale() {
    // A stored pin that is not an expanded srcmd5 digest —
    // or a pin naming a package the filing does not carry —
    // proves nothing, even when the listing echoes the same
    // malformed value: the filing drops to be rebuilt, it
    // never files on a pin nobody can judge.
    for (label, mutate) in [
        ("malformed", 0),
        ("extra", 1),
        ("cross-arm", 2),
        ("extra-package", 3),
    ] {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let mut filing = submit_filing(tree);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        match mutate {
            0 => {
                filing
                    .identity
                    .source_revs
                    .insert("foo".to_string(), "not-a-digest".to_string());
                gateway.source_srcmd5 = Some("not-a-digest".to_string());
            }
            1 => {
                filing.identity.source_revs.insert(
                    "bar".to_string(),
                    crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                );
            }
            2 => {
                filing.identity.gitea_head_sha =
                    Some(crate::test_support::TEST_GITEA_HEAD_SHA.to_string());
            }
            _ => {
                // A submit payload files one source package:
                // a second named package would be silently
                // ignored by the payload builder.
                filing.source_packages.push("bar".to_string());
                filing.identity.source_revs.insert(
                    "bar".to_string(),
                    crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                );
            }
        }
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{label}");
        assert_eq!(report.direct_skipped, 1, "{label}");
        assert!(gateway.file_submit_payloads.borrow().is_empty(), "{label}");
    }
}

#[test]
fn submit_payload_pins_the_checked_revisions() {
    // The submit payload carries the checked revision per
    // package and refuses without one. The Gitea options'
    // checked head is asserted where the filing files
    // (`maintenance_gitea_judged_exact_1to1_files_and_plans`).
    let payload =
        build_submit_payload(&submit_filing("tree".to_string()), Some("home:alice")).unwrap();
    assert_eq!(
        payload.source_rev(),
        Some(crate::test_support::TEST_SOURCE_SRCMD5)
    );
    let mut filing = submit_filing("tree".to_string());
    filing.identity.source_revs.clear();
    let err = build_submit_payload(&filing, Some("home:alice")).unwrap_err();
    assert!(err.contains("no checked revision pin"), "{err}");
    // A malformed pin is not a missing pin: the refusal
    // names the invalid digest so the operator can tell
    // which record needs repair.
    let mut filing = submit_filing("tree".to_string());
    filing
        .identity
        .source_revs
        .insert("foo".to_string(), "not-a-digest".to_string());
    let err = build_submit_payload(&filing, Some("home:alice")).unwrap_err();
    assert!(err.contains("malformed checked revision pin"), "{err}");
    assert!(!err.contains("no checked revision pin"), "{err}");
}

#[test]
fn stamp_proves_tree_judges_the_gitea_head_pin() {
    // The Gitea arm's pin leg, directly: no pin, a malformed
    // pin, an OBS pin on a Gitea filing, a second source
    // package, and a fork branch that moved past the
    // checked head all leave the tree unproved — the filing
    // drops to be rebuilt pinned, never files on an
    // unchecked head. The matching pin proves the tree.
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    let entry = queue.find("foo").expect("entry").clone();
    for (label, mutate, needle) in [
        ("matching", 0, ""),
        ("no pin", 1, "no checked head pin"),
        ("malformed", 2, "malformed checked head pin"),
        ("cross-arm", 3, "carries OBS revision pins"),
        ("extra package", 4, "names 2 source packages"),
        ("moved head", 5, "moved past the checked head"),
    ] {
        let mut filing = maintenance_gitea_filing(tree.clone());
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        match mutate {
            0 => {}
            1 => filing.identity.gitea_head_sha = None,
            2 => filing.identity.gitea_head_sha = Some("not-a-sha".to_string()),
            3 => {
                filing.identity.source_revs.insert(
                    "foo".to_string(),
                    crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                );
            }
            4 => filing.source_packages.push("bar".to_string()),
            _ => gateway.gitea_head_sha = "f".repeat(40),
        }
        match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
            StampProof::Proved => assert_eq!(label, "matching"),
            StampProof::Unproved(reason) => {
                assert_ne!(label, "matching", "the matching pin must prove");
                assert!(reason.contains(needle), "{label}: {reason}");
            }
            StampProof::WaitNits(reason)
            | StampProof::NoGo(reason)
            | StampProof::AttestedGo { reason, .. } => {
                panic!("{label}: verdict leg answered a pin case: {reason}")
            }
        }
    }
}

#[test]
fn stamp_proves_tree_judges_every_source_pin() {
    // The source pin is judged: no pin, a duplicated
    // source package, and a listing carrying no expanded
    // srcmd5 all leave the tree unproved. Pin digests
    // compare case-insensitively, like the listings that
    // carry them.
    let mut queue = test_queue();
    let mut stamped = stamped_entry();
    assert!(
        stamped.record_gate_identity(&crate::queue::StampIdentity {
            source_revs: [(
                "foo".to_string(),
                crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
            ),]
            .into_iter()
            .collect(),
            gitea_head_sha: None,
        })
    );
    let tree = stamped.gate_stamp.as_ref().unwrap().tree.clone();
    queue
        .add(stamped, DedupChecks::none(), &live())
        .expect("add");
    record_go_verdict(&mut queue, "foo", &tree, &live());
    let entry = queue.find("foo").expect("entry").clone();
    let pinned_filing = |tree: String| submit_filing(tree);
    for (label, mutate, needle) in [
        ("matching", 0, ""),
        ("uppercase pins", 1, ""),
        ("pin missing", 2, "no checked revision pin for foo"),
        ("duplicated package", 3, "names 2 source packages"),
        ("no expanded srcmd5", 4, "no expanded srcmd5"),
    ] {
        let mut filing = pinned_filing(tree.clone());
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        match mutate {
            0 => {}
            1 => {
                for pin in filing.identity.source_revs.values_mut() {
                    *pin = pin.to_uppercase();
                }
            }
            2 => {
                filing.identity.source_revs.remove("foo");
            }
            3 => filing.source_packages.push("foo".to_string()),
            _ => gateway.source_srcmd5 = None,
        }
        match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
            StampProof::Proved => {
                assert!(matches!(label, "matching" | "uppercase pins"), "{label}")
            }
            StampProof::Unproved(reason) => {
                assert!(
                    !matches!(label, "matching" | "uppercase pins"),
                    "{label}: {reason}"
                );
                assert!(reason.contains(needle), "{label}: {reason}");
            }
            StampProof::WaitNits(reason)
            | StampProof::NoGo(reason)
            | StampProof::AttestedGo { reason, .. } => {
                panic!("{label}: verdict leg answered a pin case: {reason}")
            }
        }
    }
}

#[test]
fn malformed_gitea_head_empty_login_or_branch_is_malformed() {
    // `login:branch` needs both legs: an empty login or an
    // empty branch is the same malformed head as no colon.
    let entry = stamped_entry();
    for head in [":foo-leap-16.0", "scarabeus_iv:", ":"] {
        let mut filing = maintenance_gitea_filing("tree".to_string());
        filing.gitea_head = Some(head.to_string());
        let reason = malformed_filing_reason(&entry, &filing)
            .unwrap_or_else(|| panic!("{head:?} must be malformed"));
        assert!(reason.contains("malformed head branch"), "{head}: {reason}");
    }
    let filing = maintenance_gitea_filing("tree".to_string());
    assert_eq!(malformed_filing_reason(&entry, &filing), None);
    // A maintenance-obs filing is a live kind: shape alone
    // does not refuse it; the proof chain judges it.
    let obs = maintenance_obs_filing("tree".to_string());
    assert_eq!(malformed_filing_reason(&entry, &obs), None);
    // An emptied filing is malformed, never filable: no
    // description, or a Gitea title present but empty,
    // must not post an empty SR/PR.
    let mut emptied = maintenance_gitea_filing("tree".to_string());
    emptied.description.clear();
    assert!(
        malformed_filing_reason(&entry, &emptied).is_some(),
        "empty description must be malformed"
    );
    let mut titleless = maintenance_gitea_filing("tree".to_string());
    titleless.gitea_title = Some(String::new());
    assert!(
        malformed_filing_reason(&entry, &titleless).is_some(),
        "empty gitea title must be malformed"
    );
    let mut unknown = maintenance_gitea_filing("tree".to_string());
    unknown.kind = "frobnicate".to_string();
    let reason = malformed_filing_reason(&entry, &unknown).expect("unknown kind must be malformed");
    assert!(reason.contains("unknown pending filing kind"), "{reason}");
}

#[test]
fn checked_head_pin_refuses_missing_and_malformed_pins() {
    // The Gitea head pin proves nothing unless it is a
    // commit SHA: missing and malformed are named apart,
    // and neither files unpinned.
    let mut filing = maintenance_gitea_filing("tree".to_string());
    assert_eq!(
        checked_head_pin(&filing, "foo").expect("valid pin"),
        crate::test_support::TEST_GITEA_HEAD_SHA
    );
    filing.identity.gitea_head_sha = Some("not-a-sha".to_string());
    let err = checked_head_pin(&filing, "foo").unwrap_err();
    assert!(err.contains("malformed checked head pin"), "{err}");
    filing.identity.gitea_head_sha = None;
    let err = checked_head_pin(&filing, "foo").unwrap_err();
    assert!(err.contains("no checked head pin"), "{err}");
}

#[test]
fn stamp_proves_tree_judges_obs_stamp_identity() {
    // The stamp identity leg on the OBS arms: a filing pinned
    // to a revision the stamp was not taken against drops
    // to be rebuilt stamped, even when the live tree still
    // matches — the gate evidence never judged that pin.
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let entry = queue.find("foo").expect("entry").clone();
    let mut filing = submit_filing(tree);
    filing.identity.source_revs.insert(
        "foo".to_string(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    );
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
        StampProof::Unproved(reason) => {
            assert!(
                reason.contains("gate stamp identity for foo does not match"),
                "{reason}"
            );
        }
        StampProof::Proved => panic!("a mismatched stamp identity must not prove"),
        StampProof::WaitNits(reason)
        | StampProof::NoGo(reason)
        | StampProof::AttestedGo { reason, .. } => {
            panic!("verdict leg answered an identity case: {reason}")
        }
    }
}

#[test]
fn stamp_proves_tree_ignores_link_and_service_files() {
    // The gate tree key drops `_link` and `_service:*`: a
    // live listing carrying only those beside the stamped
    // files still proves the stamped tree.
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let entry = queue.find("foo").expect("entry").clone();
    let filing = submit_filing(tree);
    let mut files = gate_files();
    files.insert(
        "_link".to_string(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    );
    files.insert(
        "_service:set_version".to_string(),
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
    );
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(files);
    match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
        StampProof::Proved => {}
        StampProof::Unproved(reason) => {
            panic!("link/service files must not unprove the tree: {reason}")
        }
        StampProof::WaitNits(reason)
        | StampProof::NoGo(reason)
        | StampProof::AttestedGo { reason, .. } => {
            panic!("verdict leg answered a tree case: {reason}")
        }
    }
}

#[test]
fn exact_open_submit_request_cap_boundary() {
    // The open-request cap is exclusive: 50 open requests
    // are judged, 51 are undecidable and defer.
    let filing = submit_filing("tree".to_string());
    for (count, judged) in [(50usize, true), (51, false)] {
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("alice".to_string());
        gateway.open_requests_for_package = Ok((1..=count).map(|id| id.to_string()).collect());
        gateway.show_request = Ok(open_submit_request(
            "1",
            "home:bob:branches:devel:languages:python",
            "devel:languages:python",
            true,
            "new",
        ));
        match super::exact_open_submit_request(&gateway, &filing, "foo") {
            Ok(ExactOpenSr::None) => assert!(judged, "{count} must not be judged"),
            Ok(_) => panic!("{count}: foreign requests are never exact"),
            Err(err) => {
                assert!(!judged, "{count} must be judged: {err}");
                assert!(err.to_string().contains("too many open requests"), "{err}");
            }
        }
    }
}

#[test]
fn candidate_package_parity_baseline_auth_stops() {
    // Auth reading the devel baseline stops the run; it
    // never defers as undetermined parity.
    let entry = stamped_entry();
    let filing = submit_filing("tree".to_string());
    let mut gateway = FakeObsGateway::new();
    gateway.build_results_by_key.insert(
        (filing.target_project.clone(), "foo".to_string()),
        Err(GeectlError::new(ErrorKind::AuthFailed, "401")),
    );
    let err = candidate_package_parity(&gateway, &entry, &filing, "foo").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
}

#[test]
fn maintenance_package_parity_baseline_transient_defers() {
    // A transient baseline read failure is undetermined
    // 1:1 evidence: it defers, it does not stop the run
    // like an auth failure.
    let entry = stamped_entry();
    let filing = maintenance_gitea_filing("tree".to_string());
    let mut gateway = FakeObsGateway::new();
    gateway.build_results_by_key.insert(
        ("openSUSE:Leap:16.0".to_string(), "foo".to_string()),
        Err(GeectlError::new(ErrorKind::NetworkError, "boom")),
    );
    let reason = maintenance_package_parity(&gateway, &entry, &filing, "foo", "openSUSE:Leap:16.0")
        .expect("transient baseline failure defers")
        .expect("defer reason");
    assert!(reason.contains("baseline build evidence"), "{reason}");
}

#[test]
fn stranded_or_landed_devel_not_found_is_a_fact() {
    // A 404 reading the devel version means the package is
    // not in devel yet: the landed leg passes, it does not
    // error the filing.
    let queue = test_queue();
    let entry = stamped_entry();
    let mut gateway = FakeObsGateway::new();
    gateway.devel_version = Err(GeectlError::new(ErrorKind::NotFound, "404"));
    assert_eq!(
        stranded_or_landed(
            &queue,
            &gateway,
            &[],
            &entry,
            None,
            &std::collections::BTreeSet::new()
        )
        .expect("404 is a fact"),
        None
    );
}

#[test]
fn direct_verdict_on_other_tree_refuses_as_stale() {
    // The verdict judged another tree: it never binds this
    // filing, so the filing drops as Stale.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    record_verdict(&mut queue, "foo", go_verdict("other"), "other", &dry);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0].reason.contains("judged tree other"),
        "the skip names the mismatch: {}",
        report.outcomes[0].reason
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "pending");
}

#[test]
fn direct_maintenance_gitea_no_go_refuses_and_escalates() {
    // The verdict leg applies to every filing kind: a NO-GO
    // on a maintenance filing refuses and escalates the same
    // way, before any maintenance call.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.target = Target::Leap {
        version: "16.0".to_string(),
    };
    entry.testing_graduated = true;
    assert!(
        entry.record_gate_identity(&crate::queue::StampIdentity::gitea(
            crate::test_support::TEST_GITEA_HEAD_SHA,
        ))
    );
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(entry, DedupChecks::none(), &dry).expect("add");
    let verdict = OcrVerdict::no_go(
        tree.clone(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![OcrFinding {
            file: "foo.spec".to_string(),
            line: 10,
            evidence: "unresolved macro".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .expect("a Low builds a NO-GO");
    record_verdict(&mut queue, "foo", verdict, &tree, &dry);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0].reason.contains("OCR NO-GO for foo"),
        "the escalation names the verdict: {}",
        report.outcomes[0].reason
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
}

#[test]
fn direct_duplicate_escalates_without_counting_a_skip() {
    // An open SR already targets the package: the filing
    // escalates instead of filing a duplicate — and the
    // escalation is not a skip, so the skipped total stays 0
    // and the one outcome row reads "escalated".
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(true);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert_eq!(
        report.outcomes[0].reason,
        "submit request already open for foo"
    );
    assert!(!report.outcomes[0].forward);
}

/// One open submit request document for the `submit_filing`
/// hop, with the legs a case varies: id, source project,
/// target project, cleanup, and state. The exact match is
/// id 1407813 from the filing's own branch to the filing's
/// target with cleanup, still open.
fn open_submit_request(
    id: &str,
    source_project: &str,
    target_project: &str,
    cleanup: bool,
    state: &str,
) -> Request {
    let options = if cleanup {
        "<options><sourceupdate>cleanup</sourceupdate></options>"
    } else {
        ""
    };
    parse_request(&format!(
        "<request id=\"{id}\" creator=\"alice\">\
           <action type=\"submit\">\
             <source project=\"{source_project}\" package=\"foo\" rev=\"0123456789abcdef0123456789abcdef\" />\
             <target project=\"{target_project}\" package=\"foo\" />\
             {options}\
           </action>\
           <state name=\"{state}\" who=\"alice\" when=\"2026-12-21T00:00:00\" />\
           <description>Update foo to 2.0</description>\
         </request>"
    ))
    .expect("parse open submit request")
}

fn exact_open_submit_request(id: &str) -> Request {
    open_submit_request(
        id,
        "home:alice:branches:devel:languages:python",
        "devel:languages:python",
        true,
        "new",
    )
}

#[test]
fn direct_exact_open_sr_without_acting_login_is_not_adopted() {
    // Identity fail-closed: with no acting login the
    // creator leg cannot prove the open SR is ours, so an
    // otherwise-exact request is never adopted as filed.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(true);
    gateway.acting_login = None;
    gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
    gateway.show_request = Ok(exact_open_submit_request("1407813"));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0, "loginless adoption must not file");
    assert!(
        report.outcomes.iter().all(|o| o.outcome != "filed"),
        "{:?}",
        report.outcomes
    );
}

#[test]
fn direct_exact_open_sr_is_adopted_as_filed() {
    // The SR was filed outside the submitter from the
    // filing's own branch to the filing's target with
    // cleanup: it is this filing, already landed. The
    // submitter adopts it as filed (sr_id recorded, entry
    // done) instead of duplicate-escalating and losing the
    // id, and never POSTs a second request.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(true);
    gateway.acting_login = Some("alice".to_string());
    gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
    gateway.show_request = Ok(exact_open_submit_request("1407813"));
    gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
    use std::cell::Cell;
    use std::rc::Rc;
    let posted = Rc::new(Cell::new(false));
    let posted_hook = posted.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
        posted_hook.set(true);
    }) as Rc<dyn Fn()>);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "filed");
    assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
    assert!(!posted.get(), "adoption never POSTs a second SR");
    assert_eq!(
        gateway.open_requests_calls.borrow().clone(),
        vec![(
            "home:alice:branches:devel:languages:python".to_string(),
            "foo".to_string()
        )],
        "the adoption lookup names the filing source"
    );
    assert_eq!(
        gateway.source_revision_carries_calls.borrow().clone(),
        vec![(
            "home:alice:branches:devel:languages:python".to_string(),
            "foo".to_string(),
            Some("0123456789abcdef0123456789abcdef".to_string())
        )],
        "the pinned revision is judged against the filing source"
    );
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.status, "done");
    assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
    assert!(entry.pending_filing.is_none());
}

#[test]
fn direct_foreign_open_sr_still_escalates() {
    // An open SR that is not this filing — another source, a
    // different target, no cleanup, or no longer open — is a
    // foreign duplicate: escalate, record no sr_id.
    let cases = [
        (
            "foreign source",
            open_submit_request(
                "1407814",
                "home:bob:branches:devel:languages:python",
                "devel:languages:python",
                true,
                "new",
            ),
        ),
        (
            "different target",
            open_submit_request(
                "1407814",
                "home:alice:branches:devel:languages:python",
                "devel:tools",
                true,
                "new",
            ),
        ),
        (
            "no cleanup",
            open_submit_request(
                "1407814",
                "home:alice:branches:devel:languages:python",
                "devel:languages:python",
                false,
                "new",
            ),
        ),
        (
            "declined",
            open_submit_request(
                "1407814",
                "home:alice:branches:devel:languages:python",
                "devel:languages:python",
                true,
                "declined",
            ),
        ),
    ];
    for (label, request) in cases {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(true);
        gateway.open_requests_for_package = Ok(vec!["1407814".to_string()]);
        gateway.show_request = Ok(request);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{label}");
        assert_eq!(report.escalated, 1, "{label}");
        assert_eq!(report.outcomes[0].outcome, "escalated", "{label}");
        assert_eq!(
            report.outcomes[0].reason, "submit request already open for foo",
            "{label}"
        );
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.status, "escalated", "{label}");
        assert!(entry.sr_id.is_none(), "{label}");
    }
}

/// One otherwise-exact open SR varied on a single exactness
/// leg, with the carries-current answer its pinned revision
/// reads: every case differs from the filing the submitter
/// would POST, so none may be adopted.
fn inexact_open_submit_requests() -> Vec<(&'static str, Request, Result<bool, GeectlError>)> {
    fn varied(
        label: &'static str,
        mutate: impl FnOnce(&mut Request),
    ) -> (&'static str, Request, Result<bool, GeectlError>) {
        let mut request = exact_open_submit_request("1407814");
        mutate(&mut request);
        (label, request, Ok(true))
    }
    fn action(request: &mut Request) -> &mut RequestAction {
        &mut request.actions[0]
    }
    let mut stale = exact_open_submit_request("1407814");
    if let RequestAction::Submit { source_rev, .. } = action(&mut stale) {
        *source_rev = Some("oldrev123".to_string());
    }
    vec![
        // The pin names an older tree than the branch now
        // carries: adopting it would mark the stamped update
        // done while cleanup deletes the branch carrying it.
        ("stale pinned revision", stale, Ok(false)),
        varied("unpinned source", |request| {
            if let RequestAction::Submit { source_rev, .. } = action(request) {
                *source_rev = None;
            }
        }),
        varied("wrong description", |request| {
            request.description = "Update foo to 1.9".to_string();
        }),
        varied("foreign creator", |request| {
            request.creator = "mallory".to_string();
        }),
        varied("updatelink", |request| {
            if let RequestAction::Submit { updatelink, .. } = action(request) {
                *updatelink = true;
            }
        }),
        varied("makeoriginolder", |request| {
            if let RequestAction::Submit {
                makeoriginolder, ..
            } = action(request)
            {
                *makeoriginolder = true;
            }
        }),
        varied("title", |request| {
            request.title = Some("Update foo".to_string());
        }),
        varied("priority", |request| {
            request.priority = Some(geectl::obs::RequestPriority::Important);
        }),
        varied("scheduled acceptance", |request| {
            request.accept_at = Some("2026-12-22T00:00:00".to_string());
        }),
        varied("acceptinfo", |request| {
            if let RequestAction::Submit { acceptinfo, .. } = action(request) {
                *acceptinfo = Some(geectl::obs::AcceptInfo {
                    rev: "0123456789abcdef0123456789abcdef".to_string(),
                    srcmd5: "a".repeat(32),
                    oproject: None,
                    opackage: None,
                    osrcmd5: None,
                    xsrcmd5: None,
                    oxsrcmd5: None,
                });
            }
        }),
        varied("superseded", |request| {
            request.state.superseded_by = Some(1407815);
        }),
    ]
}

#[test]
fn direct_inexact_open_sr_is_never_adopted() {
    // A stale pin, an unpinned source, edited text, another
    // creator, or an accept option the filing never sets is
    // a foreign duplicate on both adoption paths — the
    // pre-check and the POST duplicate race — never this
    // filing adopted as done.
    for (label, request, carries) in inexact_open_submit_requests() {
        for post_race in [false, true] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_entry(&mut queue);
            queue
                .record_pending_filing("foo", submit_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.acting_login = Some("alice".to_string());
            gateway.source_revision_carries_current = carries.clone();
            gateway.open_requests_for_package = Ok(vec!["1407814".to_string()]);
            gateway.show_request = Ok(request.clone());
            if post_race {
                gateway.has_open_sr = Ok(false);
                gateway.file_submit = Err(GeectlError::new(
                    ErrorKind::AlreadyExists,
                    "submit request already exists",
                ));
            } else {
                gateway.has_open_sr = Ok(true);
            }
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{label} post_race={post_race}");
            assert_eq!(report.escalated, 1, "{label} post_race={post_race}");
            assert_eq!(
                report.outcomes[0].outcome, "escalated",
                "{label} post_race={post_race}"
            );
            assert!(
                report.outcomes[0]
                    .reason
                    .contains("submit request already open for foo"),
                "{label} post_race={post_race}: {}",
                report.outcomes[0].reason
            );
            let entry = queue.find("foo").expect("entry");
            assert_eq!(entry.status, "escalated", "{label} post_race={post_race}");
            assert!(entry.sr_id.is_none(), "{label} post_race={post_race}");
        }
    }
}

#[test]
fn direct_exact_open_sr_carries_failure_defers_or_stops() {
    // The pinned revision's carries-current read fails: a
    // transient failure defers with the filing kept (the
    // pre-check gives back the attempt, the POST race keeps
    // it), and an auth failure stops the run — on both
    // adoption paths, never an adoption judged blind.
    for post_race in [false, true] {
        for auth in [false, true] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_entry(&mut queue);
            queue
                .record_pending_filing("foo", submit_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.acting_login = Some("alice".to_string());
            gateway.source_revision_carries_current = Err(GeectlError::new(
                if auth {
                    ErrorKind::AuthFailed
                } else {
                    ErrorKind::ServerError
                },
                "boom",
            ));
            gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
            gateway.show_request = Ok(exact_open_submit_request("1407813"));
            if post_race {
                gateway.has_open_sr = Ok(false);
                gateway.file_submit = Err(GeectlError::new(
                    ErrorKind::AlreadyExists,
                    "submit request already exists",
                ));
            } else {
                gateway.has_open_sr = Ok(true);
            }
            let result = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false);
            if auth {
                assert!(result.is_err(), "post_race={post_race}: auth stops the run");
                // Each iteration is its own cycle: drain the
                // noted rejection the daemon cycle drains, so
                // the next iteration presents credentials again.
                let _ = crate::error::take_auth_rejection();
                continue;
            }
            let report = result.expect("submitter run");
            assert_eq!(report.direct_filed, 0, "post_race={post_race}");
            assert_eq!(report.escalated, 0, "post_race={post_race}");
            assert_eq!(
                report.outcomes[0].outcome, "skipped",
                "post_race={post_race}"
            );
            assert!(
                report.outcomes[0]
                    .reason
                    .contains("cannot check for an exact open SR for foo"),
                "post_race={post_race}: {}",
                report.outcomes[0].reason
            );
            let entry = queue.find("foo").expect("entry");
            assert_eq!(entry.status, "pending", "post_race={post_race}");
            assert!(entry.pending_filing.is_some(), "post_race={post_race}");
            assert!(entry.sr_id.is_none(), "post_race={post_race}");
            assert_eq!(
                entry.attempts,
                u32::from(post_race),
                "post_race={post_race}"
            );
        }
    }
}

#[test]
fn direct_exact_open_sr_next_to_foreign_is_adopted() {
    // The exact SR and a foreign one stand open together:
    // this filing landed, so it is adopted; the foreign
    // request is not this entry's to escalate over.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(true);
    gateway.acting_login = Some("alice".to_string());
    gateway.open_requests_for_package = Ok(vec!["1407814".to_string(), "1407813".to_string()]);
    gateway.show_request_by_id.insert(
        "1407814".to_string(),
        Ok(open_submit_request(
            "1407814",
            "home:bob:branches:devel:languages:python",
            "devel:languages:python",
            true,
            "review",
        )),
    );
    gateway.show_request_by_id.insert(
        "1407813".to_string(),
        Ok(exact_open_submit_request("1407813")),
    );
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(report.escalated, 0);
    assert_eq!(queue.find("foo").unwrap().sr_id.as_deref(), Some("1407813"));
}

#[test]
fn direct_two_exact_open_srs_escalate_as_ambiguous() {
    // Two exact open SRs: which one is this filing is
    // undecidable, so neither is adopted — a human owns the
    // duplicate pair.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(true);
    gateway.acting_login = Some("alice".to_string());
    gateway.open_requests_for_package = Ok(vec!["1407813".to_string(), "1407815".to_string()]);
    gateway.show_request_by_id.insert(
        "1407813".to_string(),
        Ok(exact_open_submit_request("1407813")),
    );
    gateway.show_request_by_id.insert(
        "1407815".to_string(),
        Ok(exact_open_submit_request("1407815")),
    );
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    assert!(queue.find("foo").unwrap().sr_id.is_none());
}

#[test]
fn direct_submit_post_duplicate_adopts_exact_open_sr() {
    // The race: no open SR at the pre-check, the exact SR
    // lands before the POST, and the create refuses as a
    // duplicate. The exact open SR is adopted instead of
    // duplicate-escalating the filing that landed.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(false);
    gateway.acting_login = Some("alice".to_string());
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::AlreadyExists,
        "submit request already exists",
    ));
    gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
    gateway.show_request = Ok(exact_open_submit_request("1407813"));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(report.escalated, 0);
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.status, "done");
    assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
}

#[test]
fn direct_exact_open_sr_is_not_adopted_in_dry_run() {
    // A dry-run plans, it does not adopt: the exact open SR
    // keeps the duplicate outcome and the lookup never runs,
    // so a dry-run report never claims a filing it did not
    // make.
    let dry = DryRun::new(true);
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &live())
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(true);
    gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
    gateway.show_request = Ok(exact_open_submit_request("1407813"));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    assert!(gateway.open_requests_calls.borrow().is_empty());
    assert!(queue.find("foo").unwrap().sr_id.is_none());
}

#[test]
fn direct_exact_open_sr_lookup_failure_retries() {
    // The adoption lookup cannot read the open requests:
    // defer hourly with the filing kept, never escalate a
    // filing that may already have landed, and give back
    // the attempt the lock take spent.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(true);
    gateway.open_requests_for_package = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0]
            .reason
            .contains("cannot check for an exact open SR for foo"),
        "{}",
        report.outcomes[0].reason
    );
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.status, "pending");
    assert!(entry.pending_filing.is_some());
    assert_eq!(entry.attempts, 0);
}

#[test]
fn exact_submit_request_rejects_extra_actions() {
    // A request carrying the exact submit plus another
    // action does more than this filing: never adopted.
    let request = parse_request(
        "<request id=\"1407816\" creator=\"alice\">\
           <action type=\"submit\">\
             <source project=\"home:alice:branches:devel:languages:python\" package=\"foo\" rev=\"0123456789abcdef0123456789abcdef\" />\
             <target project=\"devel:languages:python\" package=\"foo\" />\
             <options><sourceupdate>cleanup</sourceupdate></options>\
           </action>\
           <action type=\"delete\">\
             <target project=\"devel:languages:python\" package=\"bar\" />\
           </action>\
           <state name=\"new\" who=\"alice\" when=\"2026-12-21T00:00:00\" />\
           <description>Update foo to 2.0</description>\
         </request>",
    )
    .expect("parse multi-action request");
    assert!(
        exact_submit_source_rev(&request, &submit_filing("tree".to_string()), "foo", "alice",)
            .is_none()
    );
    // The creator leg always decides: the exact request
    // reads exact only under its creator as the acting
    // login, and foreign under another login. With no
    // proven login the caller refuses the lookup outright
    // (see direct_exact_open_sr_without_acting_login_is_not_adopted).
    let exact = exact_open_submit_request("1407813");
    let filing = submit_filing("tree".to_string());
    assert_eq!(
        exact_submit_source_rev(&exact, &filing, "foo", "alice"),
        Some("0123456789abcdef0123456789abcdef")
    );
    assert!(exact_submit_source_rev(&exact, &filing, "foo", "mallory").is_none());
    // A request pinned to any revision but the filing's
    // checked one is foreign, however exact its other legs
    // are, and a filing carrying no pin adopts nothing.
    let mut moved = submit_filing("tree".to_string());
    moved
        .identity
        .source_revs
        .insert("foo".to_string(), "f".repeat(32));
    assert!(exact_submit_source_rev(&exact, &moved, "foo", "alice").is_none());
    let mut unpinned = submit_filing("tree".to_string());
    unpinned.identity.source_revs.clear();
    assert!(exact_submit_source_rev(&exact, &unpinned, "foo", "alice").is_none());
}

#[test]
fn file_submit_open_sr_check_names_renamed_devel_package() {
    // The pre-check names the devel package recorded in the
    // filing: the SR targets the renamed package, so the
    // Factory name misses it.
    let dry = live();
    let mut queue = test_queue();
    let mut gateway = FakeObsGateway::new();
    gateway.has_open_sr = Ok(true);
    let filing = submit_filing_for("foo-renamed", "tree".to_string());
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    assert!(
        matches!(
            // No lock was taken for this direct call, so no
            // attempt is owed back on a pre-failure Retryable.
            file_submit(
                &mut queue,
                &gateway,
                &entry,
                &filing,
                Some("home:alice"),
                false,
                &dry,
            ),
            FileOutcome::Duplicate { .. }
        ),
        "expected Duplicate"
    );
    assert_eq!(gateway.has_open_sr_calls(), vec!["foo-renamed".to_string()]);
}

#[test]
fn file_submit_post_error_adoption_needs_live_duplicate_refusal() {
    // The POST-race adoption arm reads both legs: a dry run
    // never adopts a filing it never made, and a live POST
    // failure that is not the duplicate refusal never adopts
    // the exact SR standing next to it. Either leg alone
    // falls through to the filing-error map.
    let gateway_with = |err: GeectlError| {
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("alice".to_string());
        gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
        gateway.show_request = Ok(exact_open_submit_request("1407813"));
        gateway.file_submit = Err(err);
        gateway
    };
    let filing = submit_filing("tree".to_string());
    // Dry run, duplicate refusal: Duplicate, not adopted.
    let mut queue = test_queue();
    queue
        .add(stamped_entry(), DedupChecks::none(), &live())
        .expect("add entry");
    let entry = queue.find("foo").expect("entry").clone();
    let gateway = gateway_with(GeectlError::new(
        ErrorKind::AlreadyExists,
        "submit request already exists for foo",
    ));
    match file_submit(
        &mut queue,
        &gateway,
        &entry,
        &filing,
        Some("home:alice"),
        false,
        &DryRun::new(true),
    ) {
        FileOutcome::Duplicate { reason } => {
            assert!(reason.contains("already open for foo"), "{reason}")
        }
        _ => panic!("expected Duplicate, a dry run adopts nothing"),
    }
    // Live, non-duplicate failure: Retryable, not adopted.
    let mut queue = test_queue();
    queue
        .add(stamped_entry(), DedupChecks::none(), &live())
        .expect("add entry");
    queue
        .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &live())
        .expect("lock entry");
    let entry = queue.find("foo").expect("entry").clone();
    let gateway = gateway_with(GeectlError::new(ErrorKind::ServerError, "boom"));
    match file_submit(
        &mut queue,
        &gateway,
        &entry,
        &filing,
        Some("home:alice"),
        false,
        &live(),
    ) {
        FileOutcome::Retryable {
            reason,
            reached_post,
            ..
        } => {
            assert!(reached_post, "the POST was attempted: {reason}");
            assert!(
                reason.contains("filing the submit for foo failed"),
                "{reason}"
            );
        }
        _ => panic!("expected Retryable, a non-duplicate failure adopts nothing"),
    }
}

#[test]
fn map_filing_error_maps_auth_duplicate_and_retryable() {
    // The one filing-error rule: auth stops the run, a
    // duplicate (per the arm's matcher) is a duplicate with
    // the arm's wording, anything else is retryable with the
    // arm's wording. All three arms read this, so a
    // re-spelled arm breaks its own wording here.
    let auth = GeectlError::new(ErrorKind::AuthFailed, "bad token");
    assert!(matches!(
        map_filing_error(
            post_error::post_once(|| Err::<(), _>(FilingError::from_error(auth))).unwrap_err(),
            "foo",
            "OBS",
            "filing the submit",
            "submit request",
            is_open_submit_duplicate
        ),
        FileOutcome::AuthFailed {
            forge: "OBS",
            unresolved: false,
        }
    ));
    let dup = GeectlError::new(ErrorKind::AlreadyExists, "already exists");
    match map_filing_error(
        post_error::post_once(|| Err::<(), _>(FilingError::from_error(dup.clone()))).unwrap_err(),
        "foo",
        "OBS",
        "filing the submit",
        "submit request",
        is_open_submit_duplicate,
    ) {
        FileOutcome::Duplicate { reason } => {
            assert_eq!(
                reason,
                "submit request already open for foo: already_exists: the resource already exists (already exists)"
            )
        }
        _ => panic!("expected Duplicate"),
    }
    let other = GeectlError::new(ErrorKind::ServerError, "boom");
    match map_filing_error(
        post_error::post_once(|| Err::<(), _>(FilingError::from_error(other))).unwrap_err(),
        "foo",
        "Gitea",
        "creating the maintenance pull request",
        "maintenance pull request",
        is_open_gitea_pr_duplicate,
    ) {
        FileOutcome::Retryable {
            reason,
            reached_post,
            unresolved,
            validator_refusal_rule: None,
        } => {
            assert!(reached_post, "map_filing_error only maps POST errors");
            assert!(unresolved, "a 5xx POST failure may have landed");
            assert_eq!(
                reason,
                "creating the maintenance pull request for foo failed: server_error: the server returned an error (boom)"
            )
        }
        _ => panic!("expected Retryable"),
    }
    // A filed-foreign-duplicate is FiledForeign, never a
    // retry: the filing landed, and the reason names the
    // filed request id the geectl error carries. The map
    // itself records no id: the arms reconcile it exactly.
    let filed_foreign = GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
    );
    match map_filing_error(
        post_error::post_once(|| Err::<(), _>(FilingError::from_error(filed_foreign))).unwrap_err(),
        "foo",
        "OBS",
        "filing the submit",
        "submit request",
        is_open_submit_duplicate,
    ) {
        FileOutcome::FiledForeign {
            reason,
            filed_id: None,
        } => {
            assert_eq!(
                reason,
                "submit request filed for foo but a foreign duplicate stands next to it: filed_foreign_duplicate: the request filed but a foreign duplicate stands next to it (filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry)"
            )
        }
        _ => panic!("expected FiledForeign"),
    }
    // A filed-unchecked-head is FiledForeign, never a
    // retry: the pull request stands open on an unchecked
    // tree and a human closes it; the reason names it.
    let filed_unchecked = GeectlError::new(
        ErrorKind::FiledUncheckedHead,
        "filed pull request gitea:pool/foo#7: head moved past the checked commit and closing it failed",
    );
    match map_filing_error(
        post_error::post_once(|| Err::<(), _>(FilingError::from_error(filed_unchecked)))
            .unwrap_err(),
        "foo",
        "Gitea",
        "creating the maintenance pull request",
        "maintenance pull request",
        is_open_gitea_pr_duplicate,
    ) {
        FileOutcome::FiledForeign {
            reason,
            filed_id: None,
        } => {
            assert!(
                reason.contains("unchecked tree"),
                "reason names the unchecked tree: {reason}"
            );
            assert!(reason.contains("gitea:pool/foo#7"), "{reason}");
        }
        _ => panic!("expected FiledForeign"),
    }
    // The Gitea matcher keys on the kind AND the wording in
    // the context: a maintenance-incident wording is not a
    // Gitea duplicate.
    let incident = GeectlError::new(
        ErrorKind::AlreadyExists,
        "an open maintenance_incident request already targets foo",
    );
    assert!(!is_open_gitea_pr_duplicate(&incident));
    // The submit matcher reads the context, not Display: an
    // AlreadyExists whose context says nothing about an
    // existing request is retryable, not a duplicate.
    let no_request = GeectlError::new(ErrorKind::AlreadyExists, "quota exceeded");
    assert!(!is_open_submit_duplicate(&no_request));
}

#[test]
fn foreign_open_forward_matcher_reads_context() {
    // The fourth AlreadyExists matcher follows the rule the
    // other three state: the wording anchor reads the error's
    // context, not its Display.
    let forward = GeectlError::new(
        ErrorKind::AlreadyExists,
        "an open submit request already exists for the same hop",
    );
    assert!(is_foreign_open_forward(&forward));
    // The guard wording is what separates it from a submit
    // duplicate, which shares the kind.
    let submit = GeectlError::new(ErrorKind::AlreadyExists, "already exists");
    assert!(!is_foreign_open_forward(&submit));
    let other_kind = GeectlError::new(
        ErrorKind::InvalidInput,
        "an open submit request already exists for the same hop",
    );
    assert!(!is_foreign_open_forward(&other_kind));
}

#[test]
fn open_maintenance_incident_duplicate_matcher_reads_context() {
    // The maintenance-incident dedup refusal is the
    // AlreadyExists kind AND the incident guard wording in
    // the context: the OBS arm passes every error from the
    // whole filing call to this matcher, so either leg alone
    // must not read as an existing incident.
    let incident = GeectlError::new(
        ErrorKind::AlreadyExists,
        "an open maintenance_incident request already targets foo; not filing a duplicate",
    );
    assert!(is_open_maintenance_incident_duplicate(&incident));
    // A generic 409 with no incident wording is a retryable
    // failure, not an existing incident.
    let generic = GeectlError::new(ErrorKind::AlreadyExists, "quota exceeded");
    assert!(!is_open_maintenance_incident_duplicate(&generic));
    // The incident wording under another kind is not the
    // dedup refusal either.
    let other_kind = GeectlError::new(
        ErrorKind::InvalidInput,
        "an open maintenance_incident request already targets foo; not filing a duplicate",
    );
    assert!(!is_open_maintenance_incident_duplicate(&other_kind));
}

#[test]
fn submitted_id_records_bare_obs_number_and_gitea_handle() {
    // The filed id the queue records (and the daily cap
    // counts): an OBS filing records its bare request
    // number, a Gitea filing its `gitea:owner/repo#number`
    // handle — never an empty or placeholder id, which
    // would lose the filed evidence the delta watch tracks.
    let submitted = |reference| Submitted {
        reference,
        superseded: Vec::new(),
        warnings: Vec::new(),
        validator_findings: Vec::new(),
        validator_skipped: Vec::new(),
        provenance: None,
        freshness: None,
    };
    assert_eq!(
        submitted_id(&submitted(PullRequestRef::Obs(1400002))),
        "1400002"
    );
    assert_eq!(
        submitted_id(&submitted(PullRequestRef::Gitea {
            owner: "pool".to_string(),
            repo: "foo".to_string(),
            number: 7,
        })),
        "gitea:pool/foo#7"
    );
}

#[test]
fn restore_attempt_on_pre_failure_gives_back_one_attempt_when_fresh() {
    // The one pre-failure restore: a fresh lock gives back
    // the attempt the lock take spent; a stale lock gives
    // back nothing.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    entry.attempts = 1;
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    restore_attempt_on_pre_failure(&mut queue, &entry, true, &dry);
    assert_eq!(queue.find("foo").unwrap().attempts, 0);
    let mut queue = test_queue();
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    entry.attempts = 1;
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    restore_attempt_on_pre_failure(&mut queue, &entry, false, &dry);
    assert_eq!(queue.find("foo").unwrap().attempts, 1);
}

#[test]
fn pending_filing_pre_failure_arms_restore_the_attempt() {
    // The three pre-failure arms in `file_pending_filing`
    // — GO-with-nits, branch-tree re-read error, stranded/landed
    // re-check error — read the shared restore, like the
    // post-validation arms: a fresh lock's spent attempt comes
    // back, the lock is released, and the outcome is the arm's
    // own. The helper itself is pinned by
    // `restore_attempt_on_pre_failure_gives_back_one_attempt_when_fresh`;
    // this pins the three arms to it.
    let dry = live();

    // WaitNits: a GO with nits waits instead of filing.
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    let verdict = daemon_nits(&queue, "foo");
    record_verdict(&mut queue, "foo", verdict, &tree, &dry);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let entry = queue.find("foo").expect("entry").clone();
    let filing = entry.pending_filing.clone().expect("filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    let outcome = file_pending_filing(
        &mut queue,
        &gateway,
        &config(None),
        &entry,
        &filing,
        None,
        &dry,
    );
    assert!(
        matches!(outcome, FileOutcome::WaitNits { .. }),
        "expected WaitNits for a GO with nits"
    );
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.attempts, 0, "the fresh lock's attempt comes back");
    assert!(entry.lock.is_none(), "the lock is released");

    // Branch-tree re-read error: the tree cannot be re-read.
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let entry = queue.find("foo").expect("entry").clone();
    let filing = entry.pending_filing.clone().expect("filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Err(GeectlError::new(ErrorKind::InternalError, "boom"));
    let outcome = file_pending_filing(
        &mut queue,
        &gateway,
        &config(None),
        &entry,
        &filing,
        None,
        &dry,
    );
    match outcome {
        FileOutcome::Retryable {
            reason,
            reached_post,
            unresolved,
            validator_refusal_rule: None,
        } => {
            assert!(!reached_post, "the tree re-read runs before the POST");
            assert!(!unresolved, "a pre-POST failure is never unresolved");
            assert!(
                reason.contains("cannot re-read the branch tree for foo"),
                "the Retryable names the re-read failure: {reason}"
            )
        }
        _ => panic!("expected Retryable for a tree re-read error"),
    }
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.attempts, 0, "the fresh lock's attempt comes back");
    assert!(entry.lock.is_none(), "the lock is released");

    // Stranded/landed re-check error: the devel lookup fails.
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let entry = queue.find("foo").expect("entry").clone();
    let filing = entry.pending_filing.clone().expect("filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.devel_version = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let outcome = file_pending_filing(
        &mut queue,
        &gateway,
        &config(None),
        &entry,
        &filing,
        None,
        &dry,
    );
    match outcome {
        FileOutcome::Retryable {
            reason,
            reached_post,
            unresolved,
            validator_refusal_rule: None,
        } => {
            assert!(
                !reached_post,
                "the stranded/landed re-check runs before the POST"
            );
            assert!(!unresolved, "a pre-POST failure is never unresolved");
            assert!(
                reason.contains("cannot re-check the stranded/landed legs for foo"),
                "the Retryable names the re-check failure: {reason}"
            )
        }
        _ => panic!("expected Retryable for a stranded re-check error"),
    }
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.attempts, 0, "the fresh lock's attempt comes back");
    assert!(entry.lock.is_none(), "the lock is released");

    // The atom: the shared restore is the sole spelling of the
    // inline restore in this file — the three arms above read
    // it instead of spelling it. The needle is built from
    // parts so this assertion does not count itself.
    let source = include_str!("forward.rs");
    let inline = ["unspend", "_attempt_for"].concat();
    assert_eq!(
        source.matches(inline.as_str()).count(),
        1,
        "the shared restore is the only inline-restore spelling left"
    );
}

#[test]
fn validator_refusal_maps_to_retryable_submit() {
    // A validator error finding refuses the filing inside
    // geectl as InvalidInput; the submit arm maps every
    // filing error to Retryable, so the filing is deferred an
    // hour instead of failing the cycle.
    let dry = live();
    let mut queue = test_queue();
    let entry = stamped_entry();
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("add entry");
    let entry = queue.find("foo").expect("entry").clone();
    let mut gateway = FakeObsGateway::new();
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "refusing to submit home:alice:branches:devel:languages:python/foo to devel:languages:python: error: version-downgrade: foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target — a downgrade",
    ));
    let filing = submit_filing(tree);
    assert!(
        matches!(
            file_submit(
                &mut queue,
                &gateway,
                &entry,
                &filing,
                Some("home:alice"),
                false,
                &dry,
            ),
            FileOutcome::Retryable { .. }
        ),
        "expected Retryable"
    );
}

#[test]
fn validator_refusal_maps_to_skipped_forward_with_hourly_retry() {
    // The forward arm maps a filing error to Skipped and
    // records an hourly retry on the review record, so the
    // next cycle skips it until then.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.file_forward = Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "refusing to submit devel:languages:python/foo to openSUSE:Factory: error: version-downgrade: foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target — a downgrade",
    ));
    gateway.file_forward_refusal_rule = Some("version-downgrade".to_string());
    let candidate = ForwardCandidate {
        factory_package: "foo".into(),
        mapping: MappingCheck::Unconfirmed,
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        devel_project: "devel:languages:python".to_string(),
        binding_head: Some("1".to_string()),
        fingerprint: "test".to_string(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    };
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time")
        .as_secs();
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(
        matches!(outcome, ForwardOutcome::Skipped(_)),
        "expected Skipped"
    );
    let record = queue
        .reviews()
        .iter()
        .find(|r| r.reference == "obs:1001")
        .expect("review record");
    let until: u64 = record
        .submitter_retry_after
        .as_ref()
        .expect("retry recorded")
        .parse()
        .expect("retry is a unix timestamp");
    assert!(until > before, "retry lies in the future");
    assert!(
        until <= before + RETRY_DELAY_SECS + 5,
        "retry is hourly, not unbounded"
    );
    // The streak lands in the same save as the retry: one
    // forward refusal records both together.
    assert_eq!(
        record.validator_refusal_rule.as_deref(),
        Some("version-downgrade")
    );
    assert_eq!(record.validator_refusal_count, 1);
}

/// A past timestamp for expiring a filing's retry backoff in
/// tests (the next cycle after the hour).
fn past_timestamp() -> String {
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time")
        .as_secs()
        - 60)
        .to_string()
}

/// Expire the filing's retry backoff — the next cycle after the
/// hour, with the worker's rebuild (a fresh filing for the same
/// tree) in between. The streak must survive the rebuild.
fn expire_filing_backoff(queue: &mut Queue, tree: &str, dry: &DryRun) {
    // Time passes first: the stored backoff expires. Re-record
    // the stored filing as it stands (streak included), so only
    // the backoff moves — a fresh filing here would let the
    // streak gate read the wrong signal.
    let mut filing = pending_filing(queue, "foo");
    filing.retry_after = Some(past_timestamp());
    queue
        .record_pending_filing("foo", filing, dry)
        .expect("expire backoff");
    // Then the worker rebuilds the filing for the same tree: no
    // streak, no backoff — the live streak must survive it.
    let filing = submit_filing(tree.to_string());
    queue
        .record_pending_filing("foo", filing, dry)
        .expect("re-record filing");
}

fn pending_filing(queue: &Queue, package: &str) -> PendingFiling {
    queue
        .entries()
        .iter()
        .find(|entry| entry.package == package)
        .expect("entry")
        .pending_filing
        .clone()
        .expect("pending filing")
}

#[test]
fn forward_submit_source_rev_reads_the_pinned_revision() {
    let request = parse_request(declined_request_xml()).expect("parse request");
    assert_eq!(
        forward_submit_source_rev(&request, "devel:languages:python", "foo", "foo").as_deref(),
        Some("abc123")
    );
    // A submit to the devel project is not a forward.
    let accepted = parse_request(accepted_request_xml()).expect("parse request");
    assert_eq!(
        forward_submit_source_rev(&accepted, "devel:languages:python", "foo", "foo"),
        None
    );
    // A forward with no pinned revision carries none.
    let unpinned = parse_request(&declined_request_xml().replace(" rev=\"abc123\"", ""))
        .expect("parse request");
    assert_eq!(
        forward_submit_source_rev(&unpinned, "devel:languages:python", "foo", "foo"),
        None
    );
    assert!(!is_forward_to_factory(
        &request,
        "devel:languages:python",
        "foo",
        "factory-name"
    ));
    let renamed = parse_request(&declined_request_xml().replace(
        "Factory\" package=\"foo\"",
        "Factory\" package=\"factory-name\"",
    ))
    .unwrap();
    assert_eq!(
        forward_submit_source_rev(&renamed, "devel:languages:python", "foo", "factory-name")
            .as_deref(),
        Some("abc123")
    );
}

#[test]
fn forward_submit_source_rev_matches_package_on_the_same_action() {
    // A multi-action request can carry another package's
    // forward: the revision must come from the candidate
    // package's own Factory action, never from the other
    // package's action in the same request.
    let multi = parse_request(
        r#"<request id="1003" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="foo" rev="abc123" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="bar" rev="xyz999" />
<target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Update foo and bar</description>
</request>"#,
    )
    .expect("parse request");
    assert_eq!(
        forward_submit_source_rev(&multi, "devel:languages:python", "foo", "foo").as_deref(),
        Some("abc123")
    );
    assert_eq!(
        forward_submit_source_rev(&multi, "devel:languages:python", "bar", "bar").as_deref(),
        Some("xyz999")
    );
    // The other package's forward alone is not this
    // package's forward.
    let foreign = parse_request(
        r#"<request id="1004" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="foo" />
<target project="devel:languages:python" package="foo" />
  </action>
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="bar" rev="xyz999" />
<target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Update foo and bar</description>
</request>"#,
    )
    .expect("parse request");
    assert!(!is_forward_to_factory(
        &foreign,
        "devel:languages:python",
        "foo",
        "foo"
    ));
    assert!(is_forward_to_factory(
        &foreign,
        "devel:languages:python",
        "bar",
        "bar"
    ));
    assert_eq!(
        forward_submit_source_rev(&foreign, "devel:languages:python", "foo", "foo"),
        None
    );
}

#[test]
fn forward_builder_keeps_a_foreign_decline_beside_a_fixed_own_one() {
    // Combined history through the builder: the own decline
    // reads fixed (its revision no longer carries) and an
    // older foreign decline exists beside it. The decision
    // asks FOREIGN-DECLINED instead of filing the fixed
    // fold over the foreign decline. A sole foreign decline
    // whose revision still carries reads DECLINED.
    let own = parse_request(declined_request_xml()).expect("parse own declined");
    let foreign = parse_request(
        &declined_request_xml()
            .replace("id=\"1002\"", "id=\"1001\"")
            .replace("creator=\"alice\"", "creator=\"mallory\"")
            .replace("rev=\"abc123\"", "rev=\"old999\""),
    )
    .expect("parse foreign declined");
    let build = |declined: Vec<Request>, carries: bool| {
        let mut gateway = FakeObsGateway::new();
        gateway.search_requests = Ok(declined);
        gateway.source_revision_carries_current = Ok(carries);
        build_forward_input_with_role(
            &gateway,
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            false,
            false,
            false,
            true,
            true,
            true,
            None,
            DevelRelation::FactoryDevel,
            false,
            Vec::new(),
            vec!["alice".to_string()],
            Vec::new(),
            ReviewerRole::None,
            ForwardOwnership::Pass,
        )
        .expect("build forward input")
        .expect("decidable")
        .forward
    };
    let input = build(vec![own.clone(), foreign.clone()], false);
    assert_eq!(
        input.forward,
        ForwardState::DeclinedOwn { fixed: true },
        "input was: {input:?}"
    );
    assert!(input.declined_foreign, "input was: {input:?}");
    assert!(!input.declined_foreign_current, "input was: {input:?}");
    let decision = evaluate_forward(&input, &ForwardProof::default(), "", "", "alice");
    assert_eq!(decision.verdict, ForwardVerdict::ForeignDeclined);
    assert_eq!(decision.filing, ForwardFiling::Ask);
    // Sole foreign decline carrying the current revision.
    let input = build(vec![foreign], true);
    assert!(input.declined_foreign_current, "input was: {input:?}");
    assert!(!input.declined_foreign, "input was: {input:?}");
    let decision = evaluate_forward(&input, &ForwardProof::default(), "", "", "alice");
    assert_eq!(decision.verdict, ForwardVerdict::Declined);
    assert_eq!(decision.filing, ForwardFiling::Ask);
    // Sole fixed own decline still files.
    let input = build(vec![own], false);
    let decision = evaluate_forward(&input, &ForwardProof::default(), "", "", "alice");
    assert_eq!(decision.verdict, ForwardVerdict::Due);
}

#[test]
fn forward_builder_dead_package_maintainer_opens_project_leg() {
    // The ownership leg's liveness rule in the forward
    // gate: a package whose only maintainer does not exist
    // (person read 404s in the fake) has no maintainer, so
    // the project-maintainer caller is eligible; a live
    // package maintainer still blocks that leg.
    let owner = |login: &str| geectl::obs::Owner {
        root_project: "openSUSE:Factory".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("foo".to_string()),
        persons: vec![geectl::obs::NamedRole {
            name: login.to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }],
        groups: Vec::new(),
    };
    let build = |gateway: &FakeObsGateway, owners: Vec<geectl::obs::Owner>| {
        build_forward_input_with_role(
            gateway,
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            false,
            false,
            false,
            true,
            true,
            true,
            None,
            DevelRelation::FactoryDevel,
            false,
            owners,
            vec!["alice".to_string()],
            Vec::new(),
            ReviewerRole::None,
            ForwardOwnership::Pass,
        )
        .expect("build forward input")
        .expect("decidable")
        .gate
    };
    let gateway = FakeObsGateway::new();
    let gate = build(&gateway, vec![owner("ghost")]);
    assert!(!gate.package_has_any_maintainer, "gate was: {gate:?}");
    assert!(gate.caller_project_maintainer, "gate was: {gate:?}");
    let mut gateway = FakeObsGateway::new();
    gateway.persons.insert(
        "bob".to_string(),
        Ok(geectl::obs::Person {
            login: "bob".to_string(),
            email: None,
            realname: None,
            state: "confirmed".to_string(),
        }),
    );
    let gate = build(&gateway, vec![owner("bob")]);
    assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
    // An inactive maintainer is proven-dead like a missing
    // one: stripped, the project leg opens.
    let mut gateway = FakeObsGateway::new();
    gateway.persons.insert(
        "locked".to_string(),
        Ok(geectl::obs::Person {
            login: "locked".to_string(),
            email: None,
            realname: None,
            state: "locked".to_string(),
        }),
    );
    let gate = build(&gateway, vec![owner("locked")]);
    assert!(!gate.package_has_any_maintainer, "gate was: {gate:?}");
    assert!(gate.caller_project_maintainer, "gate was: {gate:?}");
    // The acting login needs no person read: authentication
    // proves the holder live, so even an auth-failing
    // person read is never made.
    let mut gateway = FakeObsGateway::new();
    gateway.persons.insert(
        "alice".to_string(),
        Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
    );
    let gate = build(&gateway, vec![owner("alice")]);
    assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
    assert!(gate.caller_package_maintainer, "gate was: {gate:?}");
    assert_eq!(gateway.person_calls.get(), 0);
    // A dead holder beside a live one: the live holder
    // keeps has-any true.
    let mut gateway = FakeObsGateway::new();
    gateway.persons.insert(
        "bob".to_string(),
        Ok(geectl::obs::Person {
            login: "bob".to_string(),
            email: None,
            realname: None,
            state: "confirmed".to_string(),
        }),
    );
    let mut both = owner("ghost");
    both.persons.push(geectl::obs::NamedRole {
        name: "bob".to_string(),
        role: "maintainer".to_string(),
        email: None,
        realname: None,
    });
    let gate = build(&gateway, vec![both]);
    assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
}

#[test]
fn submitter_forward_ownership_guard_and_git_maintainers() {
    let owner = |login: &str| geectl::obs::Owner {
        root_project: "openSUSE:Factory".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("foo".to_string()),
        persons: vec![geectl::obs::NamedRole {
            name: login.to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }],
        groups: Vec::new(),
    };
    // No devel package, or already in Factory: ownership
    // passes without reading any holder.
    for (devel_exists, in_factory) in [(false, false), (true, true)] {
        let gateway = FakeObsGateway::new();
        let outcome = forward_ownership(
            &gateway,
            &[owner("ghost")],
            "foo",
            "alice",
            devel_exists,
            in_factory,
            &[],
        )
        .unwrap();
        assert!(
            matches!(outcome, ForwardOwnership::Pass),
            "devel_exists={devel_exists} in_factory={in_factory}: {outcome:?}"
        );
        assert_eq!(gateway.person_calls.get(), 0);
    }
    // Git-file maintainers count as package maintainers: the
    // acting login named there passes ownership.
    let gateway = FakeObsGateway::new();
    let mut bugowner = owner("alice");
    bugowner.persons[0].role = "bugowner".to_string();
    let outcome = forward_ownership(
        &gateway,
        &[bugowner],
        "foo",
        "alice",
        true,
        false,
        &["alice".to_string()],
    )
    .unwrap();
    assert!(matches!(outcome, ForwardOwnership::Pass), "{outcome:?}");
}

#[test]
fn submitter_strip_dead_maintainers_ignores_bugowners() {
    // A live bugowner (person or group) is not a maintainer
    // holder: beside a proven-dead maintainer, the strip
    // still removes the maintainer and keeps the bugowners.
    let mut gateway = FakeObsGateway::new();
    gateway.persons.insert(
        "bob".to_string(),
        Ok(geectl::obs::Person {
            login: "bob".to_string(),
            email: None,
            realname: None,
            state: "confirmed".to_string(),
        }),
    );
    gateway.group_members = Ok(vec!["bob".to_string()]);
    let role = |name: &str, role: &str| geectl::obs::NamedRole {
        name: name.to_string(),
        role: role.to_string(),
        email: None,
        realname: None,
    };
    let mut owners = vec![geectl::obs::Owner {
        root_project: "openSUSE:Factory".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("foo".to_string()),
        persons: vec![role("ghost", "maintainer"), role("bob", "bugowner")],
        groups: vec![role("team", "bugowner")],
    }];
    let mut git = Vec::new();
    strip_proven_dead_package_maintainers(&gateway, "foo", "alice", &mut owners, &mut git).unwrap();
    assert_eq!(
        owners[0]
            .persons
            .iter()
            .map(|r| (r.name.as_str(), r.role.as_str()))
            .collect::<Vec<_>>(),
        vec![("bob", "bugowner")]
    );
    assert_eq!(owners[0].groups.len(), 1);
    assert_eq!(owners[0].groups[0].role, "bugowner");
}

#[test]
fn submitter_expand_auth_failure_propagates() {
    // An auth failure reading a group is never an unread
    // holder: both expansion legs propagate it.
    let mut gateway = FakeObsGateway::new();
    gateway.group_members = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let owners = vec![geectl::obs::Owner {
        root_project: "openSUSE:Factory".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("foo".to_string()),
        persons: Vec::new(),
        groups: vec![geectl::obs::NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }],
    }];
    let err = expand_owners(&gateway, owners).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    let err = expand_maintainers(&gateway, &["@team".to_string()]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
}

#[test]
fn submitter_retry_backoff_is_one_delay_from_now() {
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let candidate = ForwardCandidate {
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        factory_package: "foo".to_string(),
        mapping: MappingCheck::Unconfirmed,
        devel_project: String::new(),
        binding_head: None,
        fingerprint: String::new(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    };
    let before = now_unix();
    set_submitter_retry(&mut queue, &candidate, "deferred", &dry).unwrap();
    let after = now_unix();
    let until: u64 = queue.reviews()[0]
        .submitter_retry_after
        .as_deref()
        .expect("retry recorded")
        .parse()
        .unwrap();
    assert!(
        (before + RETRY_DELAY_SECS..=after + RETRY_DELAY_SECS).contains(&until),
        "until {until} not one delay from {before}..={after}"
    );
}

#[test]
fn forward_group_maintainer_missing_or_unread_never_errors() {
    // Production path: owners are group-expanded before the
    // forward input is built. A missing package-maintainer
    // group is proven-dead (expands to nobody, has-any
    // false); an unread group still counts (has-any true,
    // fail-closed); neither errors the build, beside a live
    // holder or alone.
    let owner = |persons: &[&str]| geectl::obs::Owner {
        root_project: "openSUSE:Factory".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("foo".to_string()),
        persons: persons
            .iter()
            .map(|login| geectl::obs::NamedRole {
                name: login.to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            })
            .collect(),
        groups: vec![geectl::obs::NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }],
    };
    let build = |gateway: &FakeObsGateway, owners: Vec<geectl::obs::Owner>| {
        let owners = expand_owners(gateway, owners).expect("expand owners");
        build_forward_input_with_role(
            gateway,
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            false,
            false,
            false,
            true,
            true,
            true,
            None,
            DevelRelation::FactoryDevel,
            false,
            owners,
            vec!["alice".to_string()],
            Vec::new(),
            ReviewerRole::None,
            ForwardOwnership::Pass,
        )
        .expect("build forward input")
        .expect("decidable")
        .gate
    };
    // Sole maintainer group missing: no maintainer, and
    // the proven-missing group is dropped in expansion —
    // the strip never queries it a second time, where a
    // transient failure would read it as unread.
    let mut gateway = FakeObsGateway::new();
    gateway.group_members = Err(GeectlError::new(ErrorKind::NotFound, "no group"));
    let gate = build(&gateway, vec![owner(&[])]);
    assert!(!gate.package_has_any_maintainer, "gate was: {gate:?}");
    assert_eq!(gateway.group_members_calls.get(), 1);
    // Missing group beside a live direct maintainer: counts.
    gateway.persons.insert(
        "bob".to_string(),
        Ok(geectl::obs::Person {
            login: "bob".to_string(),
            email: None,
            realname: None,
            state: "confirmed".to_string(),
        }),
    );
    let gate = build(&gateway, vec![owner(&["bob"])]);
    assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
    // Sole maintainer group unread: counts, never errors.
    let mut gateway = FakeObsGateway::new();
    gateway.group_members = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
    let gate = build(&gateway, vec![owner(&[])]);
    assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
    // Git @group missing expands to nobody; unread keeps
    // the group name for the liveness strip to count.
    let mut gateway = FakeObsGateway::new();
    gateway.group_members = Err(GeectlError::new(ErrorKind::NotFound, "no group"));
    assert_eq!(
        expand_maintainers(&gateway, &["@team".to_string()]).unwrap(),
        Vec::<String>::new()
    );
    gateway.group_members = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
    assert_eq!(
        expand_maintainers(&gateway, &["@team".to_string()]).unwrap(),
        vec!["@team".to_string()]
    );
    // The git leg through expansion, strip and gate: a
    // missing @group leaves no maintainer, an unread one
    // counts as a group holder.
    let build_git = |gateway: &FakeObsGateway| {
        let git =
            expand_maintainers(gateway, &["@team".to_string()]).expect("expand git maintainers");
        build_forward_input_with_role(
            gateway,
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            false,
            false,
            false,
            true,
            true,
            true,
            None,
            DevelRelation::FactoryDevel,
            false,
            Vec::new(),
            vec!["alice".to_string()],
            git,
            ReviewerRole::None,
            ForwardOwnership::Pass,
        )
        .expect("build forward input")
        .expect("decidable")
        .gate
    };
    let mut gateway = FakeObsGateway::new();
    gateway.group_members = Err(GeectlError::new(ErrorKind::NotFound, "no group"));
    let gate = build_git(&gateway);
    assert!(!gate.package_has_any_maintainer, "gate was: {gate:?}");
    gateway.group_members = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
    let gate = build_git(&gateway);
    assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
}

#[test]
fn newest_declined_source_rev_ignores_other_package_declines() {
    // A newer decline for another package must not shadow
    // the candidate package's own decline: the newest is
    // picked among the requests that forward this package.
    let older = parse_request(
        &declined_request_xml()
            .replace("id=\"1002\"", "id=\"1001\"")
            .replace("rev=\"abc123\"", "rev=\"old999\""),
    )
    .expect("parse request");
    let newer_other =
        parse_request(&declined_request_xml().replace("package=\"foo\"", "package=\"bar\""))
            .expect("parse request");
    assert_eq!(
        newest_declined_source_rev(
            &[older, newer_other],
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            true,
        )
        .as_deref(),
        Some("old999")
    );
}

#[test]
fn newest_declined_source_rev_picks_the_highest_request_number() {
    // The search returns the server's order, which carries no
    // newest-first promise: an older own decline listed first
    // must not shadow a newer one — the newest is picked by
    // request number.
    let older = parse_request(
        &declined_request_xml()
            .replace("id=\"1002\"", "id=\"1001\"")
            .replace("rev=\"abc123\"", "rev=\"old999\""),
    )
    .expect("parse request");
    let newer = parse_request(declined_request_xml()).expect("parse request");
    assert_eq!(
        newest_declined_source_rev(
            &[older, newer],
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            true,
        )
        .as_deref(),
        Some("abc123")
    );
}

#[test]
fn forward_to_factory_ignores_the_other_alias() {
    // Two Factory packages share one devel source: a request
    // forwarding the source to the other alias is not this
    // package's forward, and a decline for the other alias
    // must not supply this package's revision.
    let open_other = parse_request(
        r#"<request id="2001" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="bar" />
<target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="review" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as bar</description>
</request>"#,
    )
    .expect("parse request");
    assert!(!is_forward_to_factory(
        &open_other,
        "devel:languages:python",
        "bar",
        "foo"
    ));
    assert!(is_forward_to_factory(
        &open_other,
        "devel:languages:python",
        "bar",
        "bar"
    ));
    let declined_other = parse_request(
        r#"<request id="2002" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="bar" rev="revbar" />
<target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as bar</description>
</request>"#,
    )
    .expect("parse request");
    assert_eq!(
        forward_submit_source_rev(&declined_other, "devel:languages:python", "bar", "foo"),
        None
    );
    assert_eq!(
        forward_submit_source_rev(&declined_other, "devel:languages:python", "bar", "bar")
            .as_deref(),
        Some("revbar")
    );
    assert_eq!(
        newest_declined_source_rev(
            std::slice::from_ref(&declined_other),
            "devel:languages:python",
            "bar",
            "foo",
            "alice",
            true,
        ),
        None
    );
    assert_eq!(
        newest_declined_source_rev(
            std::slice::from_ref(&declined_other),
            "devel:languages:python",
            "bar",
            "bar",
            "alice",
            true,
        )
        .as_deref(),
        Some("revbar")
    );
}

#[test]
fn forward_to_factory_uses_the_source_name_for_an_omitted_target() {
    // An action naming no target package forwards under the
    // source name: it counts for the Factory package of the
    // same name, and for no alias.
    let request = parse_request(
        r#"<request id="2003" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="bar" rev="revbar" />
<target project="openSUSE:Factory" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory</description>
</request>"#,
    )
    .expect("parse request");
    assert!(is_forward_to_factory(
        &request,
        "devel:languages:python",
        "bar",
        "bar"
    ));
    assert!(!is_forward_to_factory(
        &request,
        "devel:languages:python",
        "bar",
        "foo"
    ));
    assert_eq!(
        forward_submit_source_rev(&request, "devel:languages:python", "bar", "bar").as_deref(),
        Some("revbar")
    );
    assert_eq!(
        forward_submit_source_rev(&request, "devel:languages:python", "bar", "foo"),
        None
    );
}

#[test]
fn forward_judges_every_spec_not_only_the_stem() {
    // All-spec forward judging through the real input
    // builder: a newer second spec forwards over a tied
    // stem, several specs with none naming the package
    // judge by file-name counterpart, a second-spec
    // downgrade refuses, an authorized one forwards, and
    // an unjudgeable spec defers — partial evidence never
    // forwards over a spec that could hide a downgrade.
    let spec =
        |name: &str, version: &str| format!("Name: {name}\nVersion: {version}\nRelease: 0\n");
    let build = |devel: Vec<(&str, String)>,
                 factory: Vec<(&str, String)>,
                 overrides: &[DowngradeOverride]|
     -> Result<bool, GeectlError> {
        let mut gateway = forward_gateway();
        for (project, specs) in [
            ("devel:languages:python", devel),
            ("openSUSE:Factory", factory),
        ] {
            gateway.source_files_by_key.insert(
                (project.to_string(), "foo".to_string()),
                specs
                    .iter()
                    .map(|(name, _)| {
                        (
                            name.to_string(),
                            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
                        )
                    })
                    .collect(),
            );
            for (name, text) in specs {
                gateway.source_file_by_key.insert(
                    (project.to_string(), "foo".to_string(), name.to_string()),
                    text,
                );
            }
        }
        forward_input_for_package(
            &gateway,
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            overrides,
        )
        .map(|inputs| inputs.expect("judgeable").forward.factory_files_older)
    };
    // Stem tied, second spec newer: forwards.
    assert!(
        build(
            vec![
                ("foo.spec", spec("foo", "2.0")),
                ("foo-extra.spec", spec("foo-extra", "2.0")),
            ],
            vec![
                ("foo.spec", spec("foo", "2.0")),
                ("foo-extra.spec", spec("foo-extra", "1.0")),
            ],
            &[],
        )
        .unwrap()
    );
    // No stem, none naming the package, file-matched newer.
    assert!(
        build(
            vec![("a.spec", spec("a", "2.0")), ("b.spec", spec("b", "1.0"))],
            vec![("a.spec", spec("a", "1.0")), ("b.spec", spec("b", "1.0"))],
            &[],
        )
        .unwrap()
    );
    // Stem newer, second spec downgrades: refuses.
    assert!(
        !build(
            vec![
                ("foo.spec", spec("foo", "2.0")),
                ("foo-extra.spec", spec("foo-extra", "1.0")),
            ],
            vec![
                ("foo.spec", spec("foo", "1.0")),
                ("foo-extra.spec", spec("foo-extra", "2.0")),
            ],
            &[],
        )
        .unwrap()
    );
    // Authorized second-spec downgrade beside a tied stem.
    let entry = DowngradeOverride {
        package: "foo".to_string(),
        target_project: "openSUSE:Factory".to_string(),
        filed_evr: "1.0-0".to_string(),
        target_evr: "2.0-0".to_string(),
        decided_by: "tom".to_string(),
        reason: "bad upstream release".to_string(),
    };
    assert!(
        build(
            vec![
                ("foo.spec", spec("foo", "2.0")),
                ("foo-extra.spec", spec("foo-extra", "1.0")),
            ],
            vec![
                ("foo.spec", spec("foo", "2.0")),
                ("foo-extra.spec", spec("foo-extra", "2.0")),
            ],
            std::slice::from_ref(&entry),
        )
        .unwrap()
    );
    // Unjudgeable second spec: defers.
    assert!(
        build(
            vec![
                ("foo.spec", spec("foo", "2.0")),
                (
                    "foo-extra.spec",
                    "Name: foo-extra\nRelease: 0\n".to_string()
                ),
            ],
            vec![
                ("foo.spec", spec("foo", "1.0")),
                ("foo-extra.spec", spec("foo-extra", "1.0")),
            ],
            &[],
        )
        .is_err()
    );
    // Stem unjudgeable beside a newer second spec: still
    // defers, never forwards on partial evidence.
    assert!(
        build(
            vec![
                ("foo.spec", "Name: foo\nRelease: 0\n".to_string()),
                ("foo-extra.spec", spec("foo-extra", "2.0")),
            ],
            vec![
                ("foo.spec", spec("foo", "1.0")),
                ("foo-extra.spec", spec("foo-extra", "1.0")),
            ],
            &[],
        )
        .is_err()
    );
}

#[test]
fn forward_downgrade_reason_travels_in_the_returned_input() {
    // A proven downgrade refuses the forward: the
    // returned input carries the reason, so the
    // IN-FACTORY verdict explains the downgrade instead
    // of claiming Factory's files are current. Current
    // files carry no downgrade reason.
    let spec =
        |name: &str, version: &str| format!("Name: {name}\nVersion: {version}\nRelease: 0\n");
    let build = |devel_version: &str, factory_version: &str| {
        let mut gateway = forward_gateway();
        for (project, version) in [
            ("devel:languages:python", devel_version),
            ("openSUSE:Factory", factory_version),
        ] {
            gateway.source_files_by_key.insert(
                (project.to_string(), "foo".to_string()),
                [(
                    "foo.spec".to_string(),
                    "d41d8cd98f00b204e9800998ecf8427e".to_string(),
                )]
                .into(),
            );
            gateway.source_file_by_key.insert(
                (
                    project.to_string(),
                    "foo".to_string(),
                    "foo.spec".to_string(),
                ),
                spec("foo", version),
            );
        }
        forward_input_for_package(
            &gateway,
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            &[],
        )
        .expect("forward input")
        .expect("judgeable")
        .forward
    };
    let input = build("1.0", "2.0");
    assert!(!input.factory_files_older);
    let reason = input
        .factory_downgrade_reason
        .as_deref()
        .expect("downgrade reason preserved");
    assert!(reason.contains("foo.spec"), "reason: {reason}");
    assert!(reason.contains("1.0-0"), "reason: {reason}");
    assert!(reason.contains("2.0-0"), "reason: {reason}");
    assert_eq!(
        crate::forward::decide_forward(&input),
        ForwardVerdict::InFactory
    );
    let explained = forward_reason(&input);
    assert!(explained.contains("downgrade"), "reason: {explained}");
    assert!(!explained.contains("current files"), "reason: {explained}");
    // Tied files: current, no downgrade reason, and the
    // reason says so.
    let input = build("2.0", "2.0");
    assert!(!input.factory_files_older);
    assert_eq!(input.factory_downgrade_reason, None);
    assert!(
        forward_reason(&input).contains("current files"),
        "reason: {}",
        forward_reason(&input)
    );
}

#[test]
fn forward_no_recorded_devel_requires_known_devel_project() {
    // Strict membership at the wiring layer: no recorded
    // devel from a project that is no known Factory devel
    // project reads WrongDevel; a failed membership read
    // defers fail-closed; a known project proceeds.
    let build = |known: Result<bool, GeectlError>| {
        let mut gateway = forward_gateway();
        gateway.devel_project = Ok(None);
        gateway.factory_devel_membership = known;
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        forward_input_for_package(
            &gateway,
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            &[],
        )
    };
    let inputs = build(Ok(false)).expect("forward input").expect("judgeable");
    assert_eq!(
        inputs.forward.gate,
        crate::forward::AutoforwardVerdict::WrongDevel
    );
    assert_eq!(inputs.gate.devel, DevelRelation::UnknownDevelProject);
    let inputs = build(Ok(true)).expect("forward input").expect("judgeable");
    assert_eq!(inputs.gate.devel, DevelRelation::NoContradiction);
    assert!(
        build(Err(GeectlError::new(
            ErrorKind::ServerError,
            "config unreadable"
        )))
        .is_err()
    );
}

#[test]
fn forward_input_ignores_the_other_alias_requests() {
    // Two Factory packages share devel source bar: an open
    // forward of bar to bar and a declined one must not make
    // foo look forwarded or declined — while bar itself still
    // reads open.
    let open_other = parse_request(
        r#"<request id="2001" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="bar" />
<target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="review" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as bar</description>
</request>"#,
    )
    .expect("parse request");
    let declined_other = parse_request(
        r#"<request id="2002" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="bar" rev="revbar" />
<target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as bar</description>
</request>"#,
    )
    .expect("parse request");
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("alice".to_string());
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "bar".to_string(),
    )));
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "bar".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    gateway.open_requests_for_package = Ok(vec!["2001".to_string()]);
    gateway.show_request = Ok(open_other);
    gateway.search_requests = Ok(vec![declined_other]);
    let inputs = forward_input_for_package(
        &gateway,
        "devel:languages:python",
        "bar",
        "foo",
        "alice",
        &[],
    )
    .expect("forward input")
    .expect("judgeable");
    assert!(matches!(inputs.forward.forward, ForwardState::None));
    // Bar itself still reads open on the same requests, with
    // no declined page in play.
    gateway.search_requests = Ok(Vec::new());
    let inputs = forward_input_for_package(
        &gateway,
        "devel:languages:python",
        "bar",
        "bar",
        "alice",
        &[],
    )
    .expect("forward input")
    .expect("judgeable");
    assert!(matches!(inputs.forward.forward, ForwardState::OpenOwn));
}

#[test]
fn declined_own_fixed_reads_the_carries_answer() {
    let mut gateway = FakeObsGateway::new();
    gateway.source_revision_carries_current = Ok(false);
    assert!(
        declined_own_fixed(
            &gateway,
            "devel:languages:python",
            "foo",
            Some("abc123"),
            true
        )
        .expect("carries read")
    );
    // An absent devel package never reads fixed: the gateway
    // reports an absent package as not carried (Ok(false)),
    // which is not a change — the decline stands.
    assert!(
        !declined_own_fixed(
            &gateway,
            "devel:languages:python",
            "foo",
            Some("abc123"),
            false
        )
        .expect("carries read")
    );
    // The tree is unchanged: the decline is not fixed.
    gateway.source_revision_carries_current = Ok(true);
    assert!(
        !declined_own_fixed(
            &gateway,
            "devel:languages:python",
            "foo",
            Some("abc123"),
            true
        )
        .expect("carries read")
    );
    // A failed carries read is an error, never unfixed: the
    // caller fails closed on it.
    gateway.source_revision_carries_current = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
    assert!(
        declined_own_fixed(
            &gateway,
            "devel:languages:python",
            "foo",
            Some("abc123"),
            true
        )
        .is_err()
    );
    // No pinned revision: unfixed without asking.
    assert!(
        !declined_own_fixed(&gateway, "devel:languages:python", "foo", None, true)
            .expect("carries read")
    );
}

#[test]
fn forward_input_errors_on_a_failed_carries_read() {
    // The carries failure propagates out of the shared input
    // core instead of stamping MINE-DECLINED: the CLI reads
    // UNREADABLE on it, and the submitter defers the candidate
    // instead of filing.
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("alice".to_string());
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "foo".to_string(),
    )));
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    gateway.search_requests = Ok(vec![
        parse_request(declined_request_xml()).expect("parse request"),
    ]);
    gateway.source_revision_carries_current = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
    let err = forward_input_for_package(
        &gateway,
        "devel:languages:python",
        "foo",
        "foo",
        "alice",
        &[],
    )
    .expect_err("carries failure is an error");
    assert_eq!(err.kind(), ErrorKind::ServerError);
}

#[test]
fn first_revision_by_own_accepted_reads_the_oldest_log_entry() {
    fn history_entry(request_id: Option<&str>) -> geectl::obs::HistoryEntry {
        geectl::obs::HistoryEntry {
            rev: 1,
            vrev: 1,
            srcmd5: Some("abc".to_string()),
            version: Some("2.0".to_string()),
            time: Some(1_700_000_000),
            user: Some("alice".to_string()),
            comment: Some("Update".to_string()),
            request_id: request_id.map(str::to_string),
        }
    }
    let mut gateway = FakeObsGateway::new();
    // Newest first: the oldest entry is the first revision.
    gateway.package_log = Ok(vec![
        history_entry(Some("1002")),
        history_entry(Some("1001")),
    ]);
    gateway.show_request = Ok(parse_request(accepted_request_xml()).expect("parse request"));
    assert_eq!(
        first_revision_by_own_accepted(
            &gateway,
            "devel:languages:python",
            "foo",
            true,
            false,
            "alice"
        )
        .expect("the read succeeds"),
        Some(true)
    );
    assert_eq!(
        gateway.package_log_calls(),
        vec![("devel:languages:python".to_string(), "foo".to_string())],
        "the first-revision read queries the devel log, never Factory's"
    );
    // A package Factory already holds never reads the log.
    assert_eq!(
        first_revision_by_own_accepted(
            &gateway,
            "devel:languages:python",
            "foo",
            true,
            true,
            "alice"
        )
        .expect("the read succeeds"),
        None
    );
    // A failed log read is an error, never UNKNOWN.
    gateway.package_log = Err(GeectlError::new(ErrorKind::NotFound, "gone"));
    assert!(
        first_revision_by_own_accepted(
            &gateway,
            "devel:languages:python",
            "foo",
            true,
            false,
            "alice"
        )
        .is_err(),
        "a failed log read is an error, never UNKNOWN"
    );
    // No request id on the first entry: not yours.
    gateway.package_log = Ok(vec![history_entry(None)]);
    assert_eq!(
        first_revision_by_own_accepted(
            &gateway,
            "devel:languages:python",
            "foo",
            true,
            false,
            "alice"
        )
        .expect("the read succeeds"),
        Some(false)
    );
    // A first revision filed by someone else: not yours.
    gateway.package_log = Ok(vec![history_entry(Some("1001"))]);
    let foreign =
        parse_request(&accepted_request_xml().replace("creator=\"alice\"", "creator=\"bob\""))
            .expect("parse request");
    gateway.show_request = Ok(foreign);
    assert_eq!(
        first_revision_by_own_accepted(
            &gateway,
            "devel:languages:python",
            "foo",
            true,
            false,
            "alice"
        )
        .expect("the read succeeds"),
        Some(false)
    );
    // A first revision that was declined, not accepted: not yours.
    gateway.show_request = Ok(parse_request(declined_request_xml()).expect("parse request"));
    assert_eq!(
        first_revision_by_own_accepted(
            &gateway,
            "devel:languages:python",
            "foo",
            true,
            false,
            "alice"
        )
        .expect("the read succeeds"),
        Some(false)
    );
    // A failed show read is an error too.
    gateway.package_log = Ok(vec![history_entry(Some("1001"))]);
    gateway.show_request = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
    assert!(
        first_revision_by_own_accepted(
            &gateway,
            "devel:languages:python",
            "foo",
            true,
            false,
            "alice"
        )
        .is_err(),
        "a failed show read is an error, never UNKNOWN"
    );
    // A gone devel package never reads the log: the GONE
    // verdict decides on the absence, not on a failed read.
    let log_calls_before = gateway.package_log_calls().len();
    assert_eq!(
        first_revision_by_own_accepted(
            &gateway,
            "devel:languages:python",
            "foo",
            false,
            false,
            "alice"
        )
        .expect("the read succeeds"),
        None
    );
    assert_eq!(
        gateway.package_log_calls().len(),
        log_calls_before,
        "no log is read for a gone devel package"
    );
}

#[test]
fn factory_held_under_other_name_accepted_leg_judges_other_names_only() {
    // The accepted leg collects only other-name targets: an
    // accepted forward to the judged name itself is not held
    // evidence under another name, even when that name's
    // mapping confirms the devel pair, and an other-name
    // forward counts only when its mapping still answers
    // back this devel pair.
    let accepted_to = |target: &str| {
        parse_request(&format!(
            r#"<request id="1001" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="foo" />
<target project="openSUSE:Factory" package="{target}" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward foo</description>
</request>"#
        ))
        .expect("parse request")
    };
    let mut gateway = FakeObsGateway::new();
    // The reverse mapping names only the judged name, so any
    // held verdict must come from the accepted leg.
    gateway.factory_packages_for_devel = Ok(vec!["foo".to_string()]);
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "foo".to_string(),
    )));
    assert!(
        factory_held_under_other_name(
            &gateway,
            "devel:languages:python",
            "foo",
            &[accepted_to("bar")],
            "foo",
        )
        .expect("held read"),
        "a confirmed other-name forward is held evidence"
    );
    assert!(
        !factory_held_under_other_name(
            &gateway,
            "devel:languages:python",
            "foo",
            &[accepted_to("foo")],
            "foo",
        )
        .expect("held read"),
        "the judged name itself is never another name"
    );
    // An other-name target whose mapping no longer answers
    // back this devel pair is stale rename history.
    gateway.devel_project = Ok(None);
    assert!(
        !factory_held_under_other_name(
            &gateway,
            "devel:languages:python",
            "foo",
            &[accepted_to("bar")],
            "foo",
        )
        .expect("held read"),
        "an unconfirmed other-name forward is not held evidence"
    );
}

#[test]
fn search_requests_keeps_only_this_packages_devel_forwards() {
    // Both legs narrow together: the same package from a
    // foreign devel project and another package from this
    // devel project are both filtered out, so neither can
    // poison this package's forward verdicts.
    let request = |id: &str, source_project: &str, source_package: &str| {
        parse_request(&format!(
            r#"<request id="{id}" creator="alice">
  <action type="submit">
<source project="{source_project}" package="{source_package}" />
<target project="openSUSE:Factory" package="{source_package}" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward {source_package}</description>
</request>"#
        ))
        .expect("parse request")
    };
    let mut gateway = FakeObsGateway::new();
    gateway.search_requests = Ok(vec![
        request("1001", "devel:languages:python", "foo"),
        request("1002", "devel:languages:python", "bar"),
        request("1003", "devel:languages:ruby", "foo"),
    ]);
    let (found, truncated) = search_requests(
        &gateway,
        "devel:languages:python",
        "foo",
        &[RequestState::Accepted],
    )
    .expect("search read");
    assert_eq!(
        found.iter().map(|request| request.id).collect::<Vec<_>>(),
        vec![1001],
        "only this package's forward from this devel project stands"
    );
    assert!(!truncated, "a short page is not truncated");
}

#[test]
fn exact_forward_request_refuses_scheduled_or_superseded_lookalikes() {
    // A scheduled acceptance or a superseding request is a
    // lookalike on its own: the payload files neither, so
    // neither may be adopted as this filing even when every
    // other leg is exact.
    let description = "Forwarded request #1001 from alice\n\nUpdate foo to 2.0";
    let exact = |request: &Request| {
        super::exact_forward_request(
            request,
            "devel:languages:python",
            "foo",
            "foo",
            description,
            "alice",
            &[RequestState::New],
            "0123456789abcdef0123456789abcdef",
        )
    };
    let request = forward_request_xml("1005", "new", "alice", description);
    assert!(exact(&request), "the unvaried forward is exact");
    let mut scheduled = request.clone();
    scheduled.accept_at = Some("2026-12-22T00:00:00".to_string());
    assert!(!exact(&scheduled), "a scheduled acceptance is not exact");
    let mut superseded = request.clone();
    superseded.state.superseded_by = Some(1006);
    assert!(!exact(&superseded), "a superseded forward is not exact");
}

#[test]
fn forward_expected_pin_classifies_pinned_read_failures() {
    // The pinned re-read's failure kind decides the verdict:
    // a gone revision is deterministic and escalates, any
    // other read failure defers, and a listing carrying a
    // non-digest srcmd5 never supplies the pin.
    let candidate = refusal_candidate();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files_at_rev_err_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "1".to_string(),
        ),
        GeectlError::new(ErrorKind::NotFound, "no such revision"),
    );
    assert!(
        matches!(
            forward_expected_pin(&gateway, &candidate),
            Err(ForwardPinError::Unprovable(_))
        ),
        "a gone pinned revision is unprovable, never a deferral"
    );
    gateway.source_files_at_rev_err_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "1".to_string(),
        ),
        GeectlError::new(ErrorKind::ServerError, "boom"),
    );
    assert!(
        matches!(
            forward_expected_pin(&gateway, &candidate),
            Err(ForwardPinError::Read(err)) if err.kind() == ErrorKind::ServerError
        ),
        "a failed pinned read defers, never escalates as gone"
    );
    gateway.source_files_at_rev_err_by_key.clear();
    gateway.source_srcmd5 = Some("not-a-digest".to_string());
    assert!(
        matches!(
            forward_expected_pin(&gateway, &candidate),
            Err(ForwardPinError::Read(err)) if err.kind() == ErrorKind::InvalidInput
        ),
        "a non-digest srcmd5 carries no expanded pin yet"
    );
}

fn forward_to_factory_request_xml() -> &'static str {
    r#"<request id="1001" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="bar" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as foo</description>
</request>"#
}

#[test]
fn forward_target_packages_reads_the_factory_name_off_the_submit_action() {
    let request = parse_request(forward_to_factory_request_xml()).expect("parse request");
    assert_eq!(
        forward_target_packages(&request, "devel:languages:python", "bar"),
        vec!["foo".to_string()]
    );
    // No submit action forwards this package to Factory:
    // the caller falls back to the devel name.
    assert_eq!(
        forward_target_packages(&request, "devel:languages:python", "other"),
        Vec::<String>::new()
    );
    // A submit to another target is not a Factory forward.
    let request = parse_request(accepted_request_xml()).expect("parse request");
    assert_eq!(
        forward_target_packages(&request, "devel:languages:python", "foo"),
        Vec::<String>::new()
    );
}

/// An original forwarding devel `bar` to Factory under two
/// different names: no single alias binds it.
fn forward_to_factory_ambiguous_request_xml() -> &'static str {
    r#"<request id="1001" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="bar" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <action type="submit">
<source project="devel:languages:python" package="bar" />
<target project="openSUSE:Factory" package="baz" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory</description>
</request>"#
}

#[test]
fn forward_target_packages_reports_each_distinct_factory_name() {
    let request = parse_request(forward_to_factory_ambiguous_request_xml()).expect("parse request");
    assert_eq!(
        forward_target_packages(&request, "devel:languages:python", "bar"),
        vec!["foo".to_string(), "baz".to_string()]
    );
    // The same target twice is one binding, not ambiguity.
    let request = parse_request(
        r#"<request id="1001" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="bar" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <action type="submit">
<source project="devel:languages:python" package="bar" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as foo</description>
</request>"#,
    )
    .expect("parse request");
    assert_eq!(
        forward_target_packages(&request, "devel:languages:python", "bar"),
        vec!["foo".to_string()]
    );
    // An action naming no target package forwards under the
    // source name.
    let request = parse_request(
        r#"<request id="1001" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="bar" />
<target project="openSUSE:Factory" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory</description>
</request>"#,
    )
    .expect("parse request");
    assert_eq!(
        forward_target_packages(&request, "devel:languages:python", "bar"),
        vec!["bar".to_string()]
    );
    // No action forwards this package to Factory.
    assert_eq!(
        forward_target_packages(&request, "devel:languages:python", "other"),
        Vec::<String>::new()
    );
}

/// A branch-to-devel original for devel `bar`: the request a
/// real accepted branch-to-devel SR carries — its source is the
/// branch project, its target the devel package, and it has no
/// Factory action at all. The binding and the original agree on
/// that target, so the two pieces of evidence are compatible.
fn accepted_branch_to_devel_bar_request_xml() -> &'static str {
    r#"<request id="1001" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="bar" />
<target project="devel:languages:python" package="bar" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Update bar to 2.0</description>
</request>"#
}

/// The `bar` forward candidate on a gateway staged for the
/// alias tests: the record is bound to an incoming SR targeting
/// devel:languages:python/bar, the owners name alice as the
/// bar maintainer, and the devel spec names 2.0 — so a Factory
/// 1.9 reads older wherever the candidate is judged. The caller
/// stages the mapping, the original, and the Factory files.
fn bar_forward_setup() -> (Queue, FakeObsGateway) {
    use crate::review_queue::ReviewBinding;

    let mut queue = test_queue();
    let mut record = forward_record();
    record.binding = Some(ReviewBinding {
        source_repository: "home:alice:branches:devel:languages:python/bar".to_string(),
        source_commit: Some("1".to_string()),
        target_repository: "devel:languages:python/bar".to_string(),
        target_commit: None,
    });
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    gateway.owners = Ok(vec![Owner {
        root_project: "devel:languages:python".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("bar".to_string()),
        persons: vec![
            NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "alice".to_string(),
                role: "bugowner".to_string(),
                email: None,
                realname: None,
            },
        ],
        groups: Vec::new(),
    }]);
    for (project, package, spec) in [
        ("devel:languages:python", "bar", "bar.spec"),
        ("openSUSE:Factory", "bar", "bar.spec"),
        ("openSUSE:Factory", "foo", "foo.spec"),
    ] {
        gateway.source_files_by_key.insert(
            (project.to_string(), package.to_string()),
            BTreeMap::from([(
                spec.to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            )]),
        );
    }
    forward_devel_spec(&mut gateway, "bar");
    forward_devel_changes(&mut gateway, "bar");
    (queue, gateway)
}

/// An unconfirmed alias over a Factory package that exists
/// defers: the original is a branch-to-devel request, so it
/// names no Factory target; Factory/bar exists with older
/// files, and the mapping records no devel for bar — so `bar`
/// is unestablished as the Factory name, and the candidate
/// defers instead of filing under a name the verdict never
/// judged. The end-to-end assertion is on the filing, not the
/// canned filed id: nothing is submitted at all.
#[test]
fn forward_unconfirmed_alias_over_existing_factory_package_defers() {
    let dry = live();
    let (mut queue, mut gateway) = bar_forward_setup();
    // The mapping is silent for bar: Factory/bar records no
    // devel for this pair. (The rename to Factory/foo is live,
    // but the mapping answers Factory-to-devel only, so it
    // cannot name foo from the devel side.)
    gateway.devel_project = Ok(None);
    gateway.show_request =
        Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
    forward_factory_spec(&mut gateway, "bar");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.outcomes.len(), 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.package, "bar");
    assert_eq!(outcome.outcome, "skipped");
    assert!(outcome.forward);
    assert!(
        gateway.file_forward_payloads().is_empty(),
        "nothing files under an unconfirmed alias"
    );
}

/// A mapping-confirmed alias files under the devel name: the
/// original is a branch-to-devel request, but the mapping
/// records Factory/bar's devel as this pair, so `bar` is
/// established as the Factory name and the forward files under
/// it — the end-to-end fake gateway assertion on the submitted
/// source and target, not the canned filed id.
#[test]
fn forward_confirmed_alias_files_under_the_devel_name() {
    let dry = live();
    let (mut queue, mut gateway) = bar_forward_setup();
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "bar".to_string(),
    )));
    gateway.show_request =
        Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
    forward_factory_spec(&mut gateway, "bar");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(report.outcomes.len(), 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.package, "bar");
    assert_eq!(outcome.outcome, "filed");
    assert_eq!(outcome.sr_id.as_deref(), Some("1400001"));
    assert!(outcome.forward);
    let payloads = gateway.file_forward_payloads();
    assert_eq!(payloads.len(), 1);
    let payload = &payloads[0];
    assert_eq!(payload.source_project(), "devel:languages:python");
    assert_eq!(payload.source_package(), "bar");
    assert_eq!(payload.target_project(), "openSUSE:Factory");
    assert_eq!(payload.target_package(), "bar");
    // The forward pins the reviewed tree's expanded
    // identity, not the binding revision alone.
    assert_eq!(
        payload.source_rev(),
        Some(crate::test_support::TEST_SOURCE_SRCMD5)
    );
}

/// A renamed package with no same-name Factory package files
/// nothing under the devel name: the binding and the original
/// agree on the branch-to-devel target, the mapping is silent
/// for bar, and Factory holds no bar — so nothing is submitted
/// against Factory/bar. The candidate waits for proof under the
/// judged name instead of filing: no filing, no payload.
#[test]
fn forward_rename_without_factory_namesake_files_nothing() {
    let dry = live();
    let (mut queue, mut gateway) = bar_forward_setup();
    gateway.devel_project = Ok(None);
    gateway.show_request =
        Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "bar".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    // The first devel revision came from the accepted
    // branch-to-devel request, so the candidate reads DUE and
    // waits for proof — it still files nothing.
    gateway.package_log = Ok(vec![geectl::obs::HistoryEntry {
        rev: 1,
        vrev: 1,
        srcmd5: Some("abc".to_string()),
        version: Some("2.0".to_string()),
        time: Some(1_700_000_000),
        user: Some("alice".to_string()),
        comment: Some("Update".to_string()),
        request_id: Some("1001".to_string()),
    }]);
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 0);
    assert!(
        report
            .outcomes
            .iter()
            .all(|outcome| outcome.outcome != "filed"),
        "nothing files against Factory/bar: {report:?}"
    );
    assert!(
        gateway.file_forward_payloads().is_empty(),
        "nothing files under the devel name"
    );
}

/// An accepted forward of devel `bar` to Factory under the
/// renamed name `foo`: the request the accepted search returns
/// for the rename case — its source is this devel package, its
/// target the Factory name the package already lives under.
fn accepted_forward_bar_to_factory_foo_request_xml() -> &'static str {
    r#"<request id="1002" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="bar" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as foo</description>
</request>"#
}

#[test]
fn forward_rename_already_in_factory_under_other_name_judges_factory_name() {
    let dry = live();
    let (mut queue, mut gateway) = bar_forward_setup();
    gateway.devel_project = Ok(None);
    gateway.show_request =
        Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "bar".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    // The first devel revision came from the accepted
    // branch-to-devel request, so the candidate reads DUE
    // without the other-name evidence.
    gateway.package_log = Ok(vec![geectl::obs::HistoryEntry {
        rev: 1,
        vrev: 1,
        srcmd5: Some("abc".to_string()),
        version: Some("2.0".to_string()),
        time: Some(1_700_000_000),
        user: Some("alice".to_string()),
        comment: Some("Update".to_string()),
        request_id: Some("1001".to_string()),
    }]);
    // The accepted history forwards this source to Factory/foo,
    // and the mapping confirms foo is this package's Factory
    // name: Factory held it, so it is not new to Factory.
    gateway.search_requests = Ok(vec![
        parse_request(accepted_forward_bar_to_factory_foo_request_xml()).expect("parse request"),
    ]);
    gateway.devel_project_by_key.insert(
        "foo".to_string(),
        ("devel:languages:python".to_string(), "bar".to_string()),
    );
    let stale = forward_input_for_package(
        &gateway,
        "devel:languages:python",
        "bar",
        "bar",
        "alice",
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        crate::forward::decide_forward(&stale.forward),
        ForwardVerdict::NewInFactory
    );
    forward_factory_spec_at(&mut gateway, "foo", "2.0");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.escalated, 0);
    assert!(gateway.file_forward_payloads().is_empty());
    let record = &queue.reviews()[0];
    assert_eq!(record.forward_factory_package.as_deref(), Some("foo"));
    assert_eq!(record.forward_verdict.as_deref(), Some("FORWARDED"));
}

#[test]
fn forward_rename_current_mapping_without_forward_judges_factory_name() {
    let dry = live();
    let (mut queue, mut gateway) = bar_forward_setup();
    gateway.devel_project = Ok(None);
    gateway.show_request =
        Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "bar".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    // The first devel revision came from the accepted
    // branch-to-devel request, so the candidate reads DUE
    // without the other-name evidence.
    gateway.package_log = Ok(vec![geectl::obs::HistoryEntry {
        rev: 1,
        vrev: 1,
        srcmd5: Some("abc".to_string()),
        version: Some("2.0".to_string()),
        time: Some(1_700_000_000),
        user: Some("alice".to_string()),
        comment: Some("Update".to_string()),
        request_id: Some("1001".to_string()),
    }]);
    // No accepted forward in the history: the last forward
    // came from Q/foo, under another source name. The live
    // foo mapping still answers foo back to this pair, and
    // the current reverse mapping names foo as this source's
    // Factory package: Factory held it, so it is not new to
    // Factory.
    gateway.devel_project_by_key.insert(
        "foo".to_string(),
        ("devel:languages:python".to_string(), "bar".to_string()),
    );
    gateway.factory_packages_for_devel = Ok(vec!["foo".to_string()]);
    let stale = forward_input_for_package(
        &gateway,
        "devel:languages:python",
        "bar",
        "bar",
        "alice",
        &[],
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        crate::forward::decide_forward(&stale.forward),
        ForwardVerdict::NewInFactory
    );
    forward_factory_spec_at(&mut gateway, "foo", "2.0");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.escalated, 0);
    assert!(gateway.file_forward_payloads().is_empty());
    let record = &queue.reviews()[0];
    assert_eq!(record.forward_factory_package.as_deref(), Some("foo"));
    assert_eq!(record.forward_verdict.as_deref(), Some("IN-FACTORY"));
}

/// A stale accepted forward under another name does not block
/// the rename re-filing: the old forward to Factory/foo is in
/// the accepted history, but the mapping no longer answers foo
/// back to this pair — foo is gone or remapped — so the
/// candidate still reads DUE under the devel name and waits
/// for proof instead of filing.
#[test]
fn forward_stale_other_name_forward_still_reads_due() {
    let dry = live();
    let (mut queue, mut gateway) = bar_forward_setup();
    gateway.devel_project = Ok(None);
    gateway.show_request =
        Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "bar".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    gateway.package_log = Ok(vec![geectl::obs::HistoryEntry {
        rev: 1,
        vrev: 1,
        srcmd5: Some("abc".to_string()),
        version: Some("2.0".to_string()),
        time: Some(1_700_000_000),
        user: Some("alice".to_string()),
        comment: Some("Update".to_string()),
        request_id: Some("1001".to_string()),
    }]);
    // The accepted history holds the old forward to foo, but
    // the mapping is silent for foo: unconfirmed, so the
    // forward is stale rename history, never held evidence.
    gateway.search_requests = Ok(vec![
        parse_request(accepted_forward_bar_to_factory_foo_request_xml()).expect("parse request"),
    ]);
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 0);
    assert!(
        gateway.file_forward_payloads().is_empty(),
        "nothing files under the devel name"
    );
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
}

#[test]
fn forward_ambiguous_multi_action_original_defers() {
    // An original forwarding devel `bar` to Factory under two
    // names binds no single alias: the candidate defers with
    // its verdict untouched instead of filing under a name
    // the verdict never judged — and nothing is submitted.
    use crate::review_queue::ReviewBinding;

    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.binding = Some(ReviewBinding {
        source_repository: "home:alice:branches:devel:languages:python/bar".to_string(),
        source_commit: Some("1".to_string()),
        target_repository: "devel:languages:python/bar".to_string(),
        target_commit: None,
    });
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    gateway.devel_project = Ok(Some(("devel:languages:python".into(), "bar".into())));
    gateway.show_request =
        Ok(parse_request(forward_to_factory_ambiguous_request_xml()).expect("parse request"));
    // The full DUE setup, like the alias test: without the
    // ambiguity deferral this candidate would file, so the
    // deferral below pins the check itself and not a missing
    // read or a blocked gate.
    gateway.owners = Ok(vec![Owner {
        root_project: "devel:languages:python".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("bar".to_string()),
        persons: vec![NamedRole {
            name: "alice".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }],
        groups: Vec::new(),
    }]);
    forward_factory_spec(&mut gateway, "foo");
    forward_devel_spec(&mut gateway, "bar");
    forward_devel_changes(&mut gateway, "bar");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].package, "bar");
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(gateway.file_forward_payloads().is_empty());
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), None);
    assert!(record.submitter_retry_after.is_some());
}

/// A gateway whose submit always refuses with the geectl
/// validator error (version-downgrade), plus the reads the
/// stamp re-check needs.
fn refusing_gateway() -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "refusing to submit home:alice:branches:devel:languages:python/foo to devel:languages:python: error: version-downgrade: foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target — a downgrade",
    ));
    gateway.file_submit_refusal_rule = Some("version-downgrade".to_string());
    gateway
}

fn refusing_gateway_changelog() -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "refusing to submit home:alice:branches:devel:languages:python/foo to devel:languages:python: error: spec-has-changes-file: foo.spec:0: no matching foo.changes file for this spec",
    ));
    gateway.file_submit_refusal_rule = Some("spec-has-changes-file".to_string());
    gateway
}

#[test]
fn validator_refusal_escalates_submit_on_third_consecutive_refusal() {
    // A deterministic validator refusal escalates
    // after the third consecutive refusal (first refusal + 2
    // hourly retries) instead of retrying forever.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let gateway = refusing_gateway();
    // First refusal: deferred an hour, streak at 1.
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    assert_eq!(report.direct_skipped, 1);
    let filing = pending_filing(&queue, "foo");
    assert_eq!(
        filing.validator_refusal_rule.as_deref(),
        Some("version-downgrade")
    );
    assert_eq!(filing.validator_refusal_count, 1);
    // Second refusal, an hour later: the worker's rebuild kept
    // the streak (same tree), so the count reaches 2.
    expire_filing_backoff(&mut queue, &tree, &dry);
    assert_eq!(
        pending_filing(&queue, "foo").validator_refusal_count,
        1,
        "the streak survives the worker's rebuild"
    );
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    assert_eq!(pending_filing(&queue, "foo").validator_refusal_count, 2);
    // Third refusal: escalated, filing dropped.
    expire_filing_backoff(&mut queue, &tree, &dry);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 1);
    assert_eq!(
        report
            .outcomes
            .iter()
            .filter(|outcome| outcome.outcome == "escalated")
            .count(),
        1
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert_eq!(entry.status, "escalated");
    assert!(entry.pending_filing.is_none());
}

#[test]
fn validator_refusal_escalates_changelog_submit_on_third_consecutive_refusal() {
    // A changelog refusal renders a PascalCase
    // rule id (geectl 0.3.8 `Rule::id()`), so the kebab-only
    // matcher parsed it as None and the streak reset as a
    // transient failure — retrying forever instead of
    // escalating. A changelog refusal escalates after the
    // third consecutive refusal, like any other rule.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let gateway = refusing_gateway_changelog();
    // First refusal: deferred an hour, streak at 1.
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    assert_eq!(report.direct_skipped, 1);
    let filing = pending_filing(&queue, "foo");
    assert_eq!(
        filing.validator_refusal_rule.as_deref(),
        Some("spec-has-changes-file")
    );
    assert_eq!(filing.validator_refusal_count, 1);
    // Second refusal, an hour later: the worker's rebuild kept
    // the streak (same tree), so the count reaches 2.
    expire_filing_backoff(&mut queue, &tree, &dry);
    assert_eq!(
        pending_filing(&queue, "foo").validator_refusal_count,
        1,
        "the streak survives the worker's rebuild"
    );
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    assert_eq!(pending_filing(&queue, "foo").validator_refusal_count, 2);
    // Third refusal: escalated, filing dropped.
    expire_filing_backoff(&mut queue, &tree, &dry);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 1);
    assert_eq!(
        report
            .outcomes
            .iter()
            .filter(|outcome| outcome.outcome == "escalated")
            .count(),
        1
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert_eq!(entry.status, "escalated");
    assert!(entry.pending_filing.is_none());
}

#[test]
fn validator_refusal_two_submit_refusals_do_not_escalate() {
    // Two consecutive refusals stay deferred: the third is
    // the escalation point.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let gateway = refusing_gateway();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    expire_filing_backoff(&mut queue, &tree, &dry);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    let filing = pending_filing(&queue, "foo");
    assert_eq!(filing.validator_refusal_count, 2);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert_eq!(entry.status, "pending");
}

#[test]
fn transient_submit_failure_never_escalates_on_count() {
    // A transient InvalidInput is not a validator refusal:
    // three of them in a row still defer, never escalate, and
    // carry no streak.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "cannot reach OBS: connection refused",
    ));
    for _ in 0..3 {
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(filing.validator_refusal_rule, None);
        assert_eq!(filing.validator_refusal_count, 0);
        expire_filing_backoff(&mut queue, &tree, &dry);
    }
}

#[test]
fn transient_submit_failure_between_refusals_resets_the_streak() {
    // A transient failure
    // between two same-rule refusals resets the streak — the
    // submitter's reset must stick across the worker's rebuild,
    // so the later same-rule refusal counts from 1, not 2.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let gateway = refusing_gateway();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    let filing = pending_filing(&queue, "foo");
    assert_eq!(
        filing.validator_refusal_rule.as_deref(),
        Some("version-downgrade")
    );
    assert_eq!(filing.validator_refusal_count, 1);
    // An hour later, the worker's rebuild kept the streak.
    expire_filing_backoff(&mut queue, &tree, &dry);
    assert_eq!(
        pending_filing(&queue, "foo").validator_refusal_count,
        1,
        "the streak survives the worker's rebuild"
    );
    // A transient failure now: the shape changed, so the streak
    // resets.
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "cannot reach OBS: connection refused",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    let filing = pending_filing(&queue, "foo");
    assert_eq!(filing.validator_refusal_rule, None);
    assert_eq!(filing.validator_refusal_count, 0);
    // An hour later, the worker's rebuild must not resurrect it.
    expire_filing_backoff(&mut queue, &tree, &dry);
    let filing = pending_filing(&queue, "foo");
    assert_eq!(
        filing.validator_refusal_rule, None,
        "the submitter's reset sticks across the worker's rebuild"
    );
    assert_eq!(filing.validator_refusal_count, 0);
    // The next same-rule refusal counts from 1 — no early
    // escalation.
    let gateway = refusing_gateway();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    let filing = pending_filing(&queue, "foo");
    assert_eq!(
        filing.validator_refusal_rule.as_deref(),
        Some("version-downgrade")
    );
    assert_eq!(filing.validator_refusal_count, 1);
}

#[test]
fn pre_post_transient_failure_between_refusals_preserves_the_streak() {
    // A transient failure that never
    // reached the filing POST preserves the streak — only a
    // POST failure proves the refusal shape changed. An
    // alternating refusal / pre-POST transient sequence still
    // reaches the third counted refusal and escalates.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let gateway = refusing_gateway();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    let filing = pending_filing(&queue, "foo");
    assert_eq!(
        filing.validator_refusal_rule.as_deref(),
        Some("version-downgrade")
    );
    assert_eq!(filing.validator_refusal_count, 1);
    // An hour later, the worker's rebuild kept the streak.
    expire_filing_backoff(&mut queue, &tree, &dry);
    // A pre-POST transient failure now: the open-SR check
    // fails before the POST runs, so the streak survives.
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Err(GeectlError::new(
        ErrorKind::InternalError,
        "connection reset",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    let filing = pending_filing(&queue, "foo");
    assert_eq!(
        filing.validator_refusal_rule.as_deref(),
        Some("version-downgrade"),
        "a pre-POST transient failure preserves the streak"
    );
    assert_eq!(filing.validator_refusal_count, 1);
    // An hour later, the next same-rule refusal counts from
    // 2 — and the one after it escalates.
    expire_filing_backoff(&mut queue, &tree, &dry);
    let gateway = refusing_gateway();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0);
    assert_eq!(pending_filing(&queue, "foo").validator_refusal_count, 2);
    expire_filing_backoff(&mut queue, &tree, &dry);
    let gateway = refusing_gateway();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 1);
}

#[test]
fn submit_success_after_refusals_clears_the_streak() {
    // A filing that lands after two refusals drops the pending
    // filing, so the streak dies with it.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let gateway = refusing_gateway();
    for _ in 0..2 {
        run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        expire_filing_backoff(&mut queue, &tree, &dry);
    }
    assert_eq!(pending_filing(&queue, "foo").validator_refusal_count, 2);
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert_eq!(entry.status, "done");
    assert!(entry.pending_filing.is_none());
}

/// A forward candidate for `foo` for the refusal tests.
fn refusal_candidate() -> ForwardCandidate {
    ForwardCandidate {
        factory_package: "foo".into(),
        mapping: MappingCheck::Unconfirmed,
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        devel_project: "devel:languages:python".to_string(),
        binding_head: Some("1".to_string()),
        fingerprint: "test".to_string(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    }
}

/// A gateway whose forward always refuses with the geectl
/// validator error (version-downgrade).
fn refusing_forward_gateway() -> FakeObsGateway {
    let mut gateway = forward_filing_gateway();
    gateway.file_forward = Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "refusing to submit devel:languages:python/foo to openSUSE:Factory: error: version-downgrade: foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target — a downgrade",
    ));
    gateway.file_forward_refusal_rule = Some("version-downgrade".to_string());
    gateway
}

fn forward_record_streak(queue: &Queue) -> (Option<String>, u32) {
    let record = queue
        .find_review("default", "obs:1001")
        .expect("review record");
    (
        record.validator_refusal_rule.clone(),
        record.validator_refusal_count,
    )
}

#[test]
fn validator_refusal_escalates_forward_on_third_consecutive_refusal() {
    // Three consecutive validator
    // refusals escalate the review record to the human tier.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let gateway = refusing_forward_gateway();
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let candidate = refusal_candidate();
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(
        matches!(outcome, ForwardOutcome::Skipped(_)),
        "first refusal skips"
    );
    assert_eq!(
        forward_record_streak(&queue),
        (Some("version-downgrade".to_string()), 1)
    );
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(
        matches!(outcome, ForwardOutcome::Skipped(_)),
        "second refusal skips"
    );
    assert_eq!(
        forward_record_streak(&queue),
        (Some("version-downgrade".to_string()), 2)
    );
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(
        matches!(outcome, ForwardOutcome::Escalated(_)),
        "third refusal escalates"
    );
    let record = queue
        .find_review("default", "obs:1001")
        .expect("review record");
    assert_eq!(record.status, "escalated");
    // Escalation consumes the streak: the record carries no
    // count into whatever attempt follows the human's action.
    assert_eq!(forward_record_streak(&queue), (None, 0));
    // Reopened (the server state changed), the next refusal
    // starts a fresh count — it must skip, not re-escalate
    // on the first refusal after the escalation.
    let mut reviews = ReviewQueue::new(&mut queue);
    assert!(reviews.clear_escalation("default", "obs:1001"));
    reviews.save(&dry).unwrap();
    drop(reviews);
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(
        matches!(outcome, ForwardOutcome::Skipped(_)),
        "first refusal after reopening skips"
    );
    assert_eq!(
        forward_record_streak(&queue),
        (Some("version-downgrade".to_string()), 1)
    );
}

#[test]
fn validator_refusal_two_forward_refusals_do_not_escalate() {
    // Two consecutive forward refusals stay skipped: the third
    // is the escalation point.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let gateway = refusing_forward_gateway();
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let candidate = refusal_candidate();
    for _ in 0..2 {
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
    }
    assert_eq!(
        forward_record_streak(&queue),
        (Some("version-downgrade".to_string()), 2)
    );
    let record = queue
        .find_review("default", "obs:1001")
        .expect("review record");
    assert_ne!(record.status, "escalated");
}

#[test]
fn transient_forward_failure_never_escalates_on_count() {
    // A transient forward failure is not a validator refusal:
    // three of them in a row still skip, never escalate, and
    // carry no streak.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.file_forward = Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "cannot reach OBS: connection refused",
    ));
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let candidate = refusal_candidate();
    for _ in 0..3 {
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
        assert_eq!(forward_record_streak(&queue), (None, 0));
    }
}

#[test]
fn forward_success_after_refusals_clears_the_streak() {
    // A forward that files after two refusals clears the
    // streak with the filing, so a later forward for new
    // content starts its count at zero.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let gateway = refusing_forward_gateway();
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let candidate = refusal_candidate();
    for _ in 0..2 {
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
    }
    assert_eq!(
        forward_record_streak(&queue),
        (Some("version-downgrade".to_string()), 2)
    );
    let gateway = forward_filing_gateway();
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(matches!(outcome, ForwardOutcome::Filed(_)));
    assert_eq!(forward_record_streak(&queue), (None, 0));
}

fn stuck_handoff() -> HandoffRecord {
    HandoffRecord::new(
        HandoffKind::Llm,
        "build",
        HandoffProgress::default(),
        vec!["ran the OBS build".to_string()],
        "is this build failure mechanical?",
        "build log line 42",
        1,
        "dispatcher",
        Some(3000),
    )
}

#[test]
fn submitter_does_not_file_stale_filing_cleared_by_stuck_park() {
    // The worker parks stuck without handing a fresh filing:
    // the park clears the stale one, so the same-run submitter
    // has nothing to file.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue
        .record_stuck_handoff("foo", stuck_handoff(), &dry)
        .expect("park stuck");
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 0);
    assert!(report.outcomes.is_empty());
    assert_eq!(queue.find("foo").unwrap().status, "pending");
}

#[test]
fn submitter_defers_filing_with_unresolved_prior_filing() {
    // A filing recorded before the delta
    // watch failed to read the prior filing's outcome is
    // not executed — the same version is never re-filed
    // blind while the outcome is unknown.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the submitter runs.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut unresolved = std::collections::BTreeSet::new();
    unresolved.insert("api::obs:1400001".to_string());
    queue.set_submission_baseline(
        crate::queue::SubmissionBaseline {
            outgoing: std::collections::BTreeMap::new(),
            incoming: std::collections::BTreeMap::new(),
            prs: std::collections::BTreeMap::new(),
            unresolved_obs: unresolved,
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry,
    );
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(report.outcomes[0].reason.contains("unresolved"));
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.pending_filing.is_some());
    assert_eq!(stored.sr_id, None);
}

#[test]
fn submitter_save_failure_fails_the_run() {
    // The queue directory disappears after open: the save
    // fails, and the run returns the error instead of
    // reporting the filing as done — a lost save loses the
    // filed decision, so the same forward would refile.
    let dry = live();
    let dir = crate::test_support::test_tmp_fixture_dir("freshcrab-144-save-fail")
        .expect("create temp dir");
    let path = dir.join("queue.json");
    let mut queue = Queue::open(path.to_str().expect("temp path")).expect("open queue in temp dir");
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    std::fs::remove_dir_all(&dir).expect("remove temp dir");
    let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect_err("a failed save must fail the run");
    assert_eq!(err.kind(), ErrorKind::InternalError);
    assert!(
        err.to_string().contains("cannot save"),
        "the error names the failed save: {err}"
    );
}

/// A queue in its own temp dir, for tests that need the queue
/// path (a gateway hook reading the file at POST time). The
/// caller removes the dir.
fn temp_queue_dir(name: &str) -> (std::path::PathBuf, String) {
    let dir = crate::test_support::test_tmp_fixture_dir(&format!("freshcrab-leaf6-{name}"))
        .expect("create temp dir");
    let path = dir.join("queue.json");
    (dir, path.to_str().expect("temp path").to_string())
}

#[test]
fn filing_intent_names_the_filing_kind() {
    assert_eq!(
        filing_intent("foo", &submit_filing("a".repeat(64))),
        "file SR for foo"
    );
    assert_eq!(
        filing_intent("foo", &maintenance_obs_filing("a".repeat(64))),
        "file maintenance incident for foo"
    );
    assert_eq!(
        filing_intent("foo", &maintenance_gitea_filing("a".repeat(64))),
        "file maintenance pull request for foo"
    );
    let mut unknown = submit_filing("a".repeat(64));
    unknown.kind = "frobnicate".to_string();
    assert_eq!(filing_intent("foo", &unknown), "file frobnicate for foo");
}

#[test]
fn filing_intent_names_the_filed_package_for_a_renamed_submit() {
    // The SR targets the filing's first source package, not
    // the entry package: for a renamed entry the intent must
    // name the devel package, or triage looks for the wrong SR.
    assert_eq!(
        filing_intent("foo", &submit_filing_for("foo-renamed", "a".repeat(64))),
        "file SR for foo-renamed"
    );
}

#[test]
fn submitter_records_filing_intent_before_post() {
    // The intent is durable on disk when the POST runs: a
    // gateway hook reads the queue file at POST time and the
    // intent is already there.
    use std::cell::Cell;
    use std::rc::Rc;
    let dry = live();
    let (dir, path) = temp_queue_dir("intent-before-post");
    let mut queue = Queue::open(&path).expect("open queue in temp dir");
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let observed = Rc::new(Cell::new(false));
    let observed_hook = observed.clone();
    let path_hook = path.clone();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
        if let Ok(contents) = std::fs::read_to_string(&path_hook)
            && contents.contains("file SR for foo")
        {
            observed_hook.set(true);
        }
    }) as Rc<dyn Fn()>);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert!(observed.get(), "the intent was durable before the POST");
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "done");
    assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
    assert!(entry.lock.is_none());
    drop(queue);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn filed_outcome_keeps_lock_and_intent_for_the_caller() {
    // A filed outcome leaves the submitter lock and the
    // filing intent standing: the caller marks the entry
    // filed, which drops both with the record. Clearing
    // either here would lose the residue a crash between
    // the POST and the caller's mark must reconcile.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let entry = queue.find("foo").expect("entry").clone();
    let filing = entry.pending_filing.clone().expect("filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    match file_pending_filing(
        &mut queue,
        &gateway,
        &config(None),
        &entry,
        &filing,
        None,
        &dry,
    ) {
        FileOutcome::Filed(id) => assert_eq!(id, "1400001"),
        _ => panic!("expected Filed"),
    }
    let entry = queue.find("foo").expect("entry");
    assert_eq!(
        entry.lock.as_ref().map(|lock| lock.locked_by.as_str()),
        Some("submitter")
    );
    assert_eq!(entry.action_intent.as_deref(), Some("file SR for foo"));
}

#[test]
fn submitter_records_no_intent_when_open_sr_check_refuses() {
    // Pre-POST validation runs before the intent is recorded:
    // an open SR refuses the filing, so no durable intent may
    // exist for a filing that never went out. The queue file
    // is read without a further save: a later save would mask
    // the residue, which is exactly the crash window the
    // ordering must close.
    let dry = live();
    let (dir, path) = temp_queue_dir("intent-validation-refusal");
    let mut queue = Queue::open(&path).expect("open queue in temp dir");
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.save(&dry).expect("save baseline");
    let entry = queue.find("foo").expect("entry").clone();
    let filing = entry.pending_filing.clone().expect("filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(true);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let outcome = file_pending_filing(
        &mut queue,
        &gateway,
        &config(None),
        &entry,
        &filing,
        None,
        &dry,
    );
    assert!(
        matches!(outcome, FileOutcome::Duplicate { .. }),
        "expected Duplicate, got a filing attempt"
    );
    let contents = std::fs::read_to_string(&path).expect("read queue file");
    assert!(
        !contents.contains("file SR for foo"),
        "no durable intent for a refused filing: {contents}"
    );
    drop(queue);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn submitter_refuses_filing_beside_dispatch_intent_orphan() {
    // Intent-only crash residue beside a pending filing: the
    // orphan worker may still file its own run, so the
    // submitter parks like an unreconciled action intent
    // instead of filing beside it.
    let dry = live();
    let (dir, path) = temp_queue_dir("dispatch-intent-orphan");
    let mut queue = Queue::open(&path).expect("open queue in temp dir");
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.lock_entry("foo", "dispatcher", 1000, &dry).unwrap();
    queue
        .record_dispatch_intent_for("foo", "", "orphan-run", 1000, &dry)
        .unwrap();
    queue.unlock_entry("foo", &dry).unwrap();
    let entry = queue.find("foo").expect("entry").clone();
    let filing = entry.pending_filing.clone().expect("filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let outcome = file_pending_filing(
        &mut queue,
        &gateway,
        &config(None),
        &entry,
        &filing,
        None,
        &dry,
    );
    match outcome {
        FileOutcome::Duplicate { reason } => {
            assert!(reason.contains("orphan-run"), "unexpected: {reason}");
        }
        _ => panic!("expected Duplicate, got a filing attempt"),
    }
    drop(queue);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn submitter_dispatch_intent_guard_non_firing_conditions() {
    // Matching intent+spawn is the spawn's duplicate, not a
    // distinct orphan: the guard does not fire. A distinct
    // intent beside the spawn fires. Dry-run never fires.
    for (case, distinct, dry_run) in [
        ("matching", false, false),
        ("distinct", true, false),
        ("dry-run", true, true),
    ] {
        let dry = if dry_run { DryRun::new(true) } else { live() };
        let live_dry = live();
        let (dir, path) = temp_queue_dir(&format!("dispatch-intent-{case}"));
        let mut queue = Queue::open(&path).expect("open queue in temp dir");
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &live_dry)
            .expect("record filing");
        queue
            .lock_entry("foo", "dispatcher", 1000, &live_dry)
            .unwrap();
        queue
            .record_dispatch_intent_for(
                "foo",
                "",
                if distinct { "orphan-run" } else { "run-1" },
                1000,
                &live_dry,
            )
            .unwrap();
        queue
            .record_spawn_for(
                "foo",
                "",
                crate::queue::SpawnRecord::new(
                    "run-1",
                    "cid-1",
                    "freshcrab-worker-run-1",
                    "/srv/work/run-1",
                ),
                &live_dry,
            )
            .unwrap();
        queue.unlock_entry("foo", &live_dry).unwrap();
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        if distinct && !dry_run {
            assert!(
                matches!(outcome, FileOutcome::Duplicate { .. }),
                "{case}: distinct orphan must park the filing"
            );
        } else {
            assert!(
                !matches!(outcome, FileOutcome::Duplicate { .. }),
                "{case}: guard must not fire"
            );
        }
        drop(queue);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn submitter_hook_may_clear_itself() {
    // A hook that touches its own cell must not panic: the
    // borrow ends before the hook runs, so a one-shot hook
    // clearing itself from inside does not hit a borrow
    // already held while it runs.
    use std::rc::Rc;
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let gateway = Rc::new(gateway);
    let gateway_hook = gateway.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
        *gateway_hook.file_submit_hook.borrow_mut() = None;
    }) as Rc<dyn Fn()>);
    let report = run_submitter(
        &mut queue,
        gateway.as_ref(),
        &config(Some(10)),
        None,
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
}

#[test]
fn submitter_persists_intent_clear_when_post_fails() {
    // The epilogue clears the intent with the outcome and
    // persists the clear: a crash after the POST failure must
    // not leave the durable intent behind to park the entry
    // on the next run for a filing that never went out. The
    // queue file is read without a further save: the
    // end-of-phase save would mask the residue.
    let dry = live();
    let (dir, path) = temp_queue_dir("intent-clear-persisted");
    let mut queue = Queue::open(&path).expect("open queue in temp dir");
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.save(&dry).expect("save baseline");
    let entry = queue.find("foo").expect("entry").clone();
    let filing = entry.pending_filing.clone().expect("filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    // A proven refusal (429: nothing landed) clears the
    // intent; an ambiguous kind would retain it unresolved.
    gateway.file_submit = Err(GeectlError::new(ErrorKind::RateLimited, "rate limited"));
    let outcome = file_pending_filing(
        &mut queue,
        &gateway,
        &config(None),
        &entry,
        &filing,
        None,
        &dry,
    );
    assert!(
        matches!(outcome, FileOutcome::Retryable { .. }),
        "expected Retryable for a transient POST failure"
    );
    let contents = std::fs::read_to_string(&path).expect("read queue file");
    assert!(
        !contents.contains("file SR for foo"),
        "the cleared intent must not survive on disk: {contents}"
    );
    drop(queue);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn submitter_clears_intent_when_post_fails_transiently() {
    // The POST fails with a proven transient refusal (429:
    // nothing landed), so the intent must not outlive the
    // attempt — the entry is unlocked with no intent, and
    // the filing stays for the retry backoff instead of
    // parking on reclaim. An ambiguous failure retains the
    // intent instead (see the ambiguous-POST tests).
    let dry = live();
    let (dir, path) = temp_queue_dir("intent-post-fails");
    let mut queue = Queue::open(&path).expect("open queue in temp dir");
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(ErrorKind::RateLimited, "rate limited"));
    let before = crate::queue::now_unix();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    let after = crate::queue::now_unix();
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.lock.is_none());
    let filing = entry.pending_filing.as_ref().expect("filing kept");
    let until: u64 = filing
        .retry_after
        .as_deref()
        .expect("retry backoff recorded")
        .parse()
        .expect("retry_after is a unix timestamp");
    assert!(
        (before + RETRY_DELAY_SECS..=after + RETRY_DELAY_SECS).contains(&until),
        "retry_after {until} outside [{}, {}]",
        before + RETRY_DELAY_SECS,
        after + RETRY_DELAY_SECS
    );
    drop(queue);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn direct_filings_skip_non_pending_cancelling_and_batch_entries() {
    // A pending filing on an escalated, cancelling or
    // batch entry is never filed directly: each leg of the
    // filter excludes on its own, past human triage, a
    // cancellation in flight and the batch submitter.
    let dry = live();
    let mut queue = test_queue();
    for package in ["foo", "bar", "baz"] {
        let mut entry = stamped_entry_for(package);
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        entry.pending_filing = Some(submit_filing_for(package, tree));
        match package {
            "foo" => entry.status = "escalated".to_string(),
            "bar" => entry.batch_id = Some("batch-1".to_string()),
            _ => {
                entry.cancellation = Some(crate::queue::Cancellation {
                    run_id: "run-1".to_string(),
                    generation: 1,
                    phase: crate::queue::CancelPhase::Requested,
                    requested_at: 0,
                    reconciled_at: None,
                    updated_at: 0,
                    kill: Default::default(),
                })
            }
        }
        queue.add(entry, DedupChecks::none(), &dry).unwrap();
    }
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let cfg = config(Some(10));
    let mut report = SubmitterReport::default();
    run_direct_filings(
        &mut queue,
        &gateway,
        &cfg,
        Some("default"),
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::Unbounded,
        None,
        &mut report,
        &mut ExitDecisions::default(),
    )
    .unwrap();
    assert_eq!(report.direct_filed, 0);
    assert!(
        report.outcomes.is_empty(),
        "no direct outcome for a filtered entry: {:?}",
        report.outcomes
    );
    assert!(gateway.file_submit_payloads.borrow().is_empty());
    for package in ["foo", "bar", "baz"] {
        assert!(
            queue.find(package).unwrap().pending_filing.is_some(),
            "{package} filing retained"
        );
    }
}

#[test]
fn embargoed_direct_filing_counts_as_held() {
    // The embargo hold through the direct submitter counts
    // in `direct_held` and records a held outcome, redacted.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.embargoed = true;
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    entry.pending_filing = Some(submit_filing(tree));
    queue.add(entry, DedupChecks::none(), &dry).unwrap();
    let gateway = FakeObsGateway::new();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_held, 1, "{:?}", report.outcomes);
    assert_eq!(report.direct_filed, 0);
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.outcome == "held" && o.package == "foo"),
        "{:?}",
        report.outcomes
    );
    assert!(gateway.file_submit_payloads.borrow().is_empty());
}

#[test]
fn submitter_parks_residue_intent_instead_of_refiling() {
    // A previous run took the lock, recorded the intent, and
    // persisted it, then crashed after the POST: the next run
    // re-acquires the lock by heartbeat (same owner) and must
    // park the residue intent instead of filing again. The
    // has_open_sr guard sees nothing, and the POST is canned
    // to succeed, so without the up-front check the run would
    // re-file. The park happens before the re-checks: the
    // gateway is never consulted at all.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue
        .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &dry)
        .expect("lock entry");
    queue
        .record_action_intent_for("foo", "", "file SR for foo", &dry)
        .expect("record residue intent");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Err(GeectlError::new(
        ErrorKind::InternalError,
        "must not be consulted",
    ));
    gateway.has_open_sr = Ok(false);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    use std::cell::Cell;
    use std::rc::Rc;
    let posted = Rc::new(Cell::new(false));
    let posted_hook = posted.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
        posted_hook.set(true);
    }) as Rc<dyn Fn()>);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert_eq!(
        report.outcomes[0].reason,
        "unreconciled action intent: file SR for foo (no exact open request stands; a landed-then-closed request cannot be ruled out)"
    );
    assert!(!posted.get(), "the POST never ran");
    assert!(
        gateway.has_open_sr_calls().is_empty(),
        "the open-SR guard was never consulted: the park is up front"
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
    assert!(entry.lock.is_none());
}

#[test]
fn submitter_parks_residue_intent_when_open_sr_check_misses_renamed_package() {
    // The renamed-package case: the filing names the devel
    // package `foo-renamed` while the entry is `foo`, and the
    // open-SR guard — asked about the renamed name — reports
    // nothing, so the duplicate SR the crashed run filed is
    // invisible to it. The residue intent is the only guard,
    // and it parks the entry before the guard is even asked.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing_for("foo-renamed", tree), &dry)
        .expect("record filing");
    queue
        .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &dry)
        .expect("lock entry");
    queue
        .record_action_intent_for("foo", "", "file SR for foo-renamed", &dry)
        .expect("record residue intent");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Err(GeectlError::new(
        ErrorKind::InternalError,
        "must not be consulted",
    ));
    gateway.has_open_sr = Ok(false);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    use std::cell::Cell;
    use std::rc::Rc;
    let posted = Rc::new(Cell::new(false));
    let posted_hook = posted.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
        posted_hook.set(true);
    }) as Rc<dyn Fn()>);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert_eq!(
        report.outcomes[0].reason,
        "unreconciled action intent: file SR for foo-renamed (no exact open request stands; a landed-then-closed request cannot be ruled out)"
    );
    assert!(!posted.get(), "the POST never ran");
    assert!(
        gateway.has_open_sr_calls().is_empty(),
        "the open-SR guard was never consulted: the park is up front"
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
    assert!(entry.lock.is_none());
}

#[test]
fn tree_reread_auth_failure_names_the_forge_that_was_read() {
    // The auth stop must name the token that failed: a
    // Gitea-arm tree re-read names Gitea, every other
    // filing kind names OBS. Naming the wrong forge sends
    // the operator to rotate a working token while the
    // broken one keeps failing.
    let dry = live();
    let mut queue = test_queue();
    let entry = stamped_entry();
    for (filing, forge) in [
        (maintenance_gitea_filing("tree".to_string()), "Gitea"),
        (submit_filing("tree".to_string()), "OBS"),
    ] {
        let outcome = tree_reread_failure(
            &mut queue,
            &entry,
            &filing,
            GeectlError::new(ErrorKind::AuthFailed, "unauthorized"),
            false,
            &dry,
        );
        assert!(
            matches!(
                outcome,
                FileOutcome::AuthFailed {
                    forge: named,
                    unresolved: false
                } if named == forge
            ),
            "{} filing must name {forge}",
            filing.kind
        );
    }
}

#[test]
fn submitter_recheck_failure_does_not_spend_an_attempt() {
    // The lock take before the re-checks bumps `attempts`;
    // a re-check failure must give it back: nothing was
    // attempted, so the schedule must not prioritise the
    // entry as if it had been.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Err(GeectlError::new(
        ErrorKind::InternalError,
        "cannot re-read the branch tree",
    ));
    gateway.has_open_sr = Ok(false);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(queue.find("foo").unwrap().attempts, 0);
}

#[test]
fn submitter_defers_on_an_incomplete_gitea_tree() {
    // geectl's complete tree read refuses a partial listing
    // with a server error instead of returning the entries so
    // far. At the caller boundary that is a defer, never a
    // stale drop and never a filing on a cut tree: the filing
    // is kept with a retry backoff, the lock attempt comes
    // back, and no maintenance update is posted. Transport
    // pagination itself is pinned in geectl, not here.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    assert!(
        entry.record_gate_identity(&crate::queue::StampIdentity::gitea(
            crate::test_support::TEST_GITEA_HEAD_SHA,
        ))
    );
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(entry, DedupChecks::none(), &dry).expect("add");
    record_go_verdict(&mut queue, "foo", &tree, &dry);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Err(GeectlError::new(
        ErrorKind::ServerError,
        "Gitea tree listing for pool/foo@d0c6c7f90b3073d4768ae8eebb4fb2431e467c4 does not match the advertised total: \
         the server advertises 2 entries but 1 were read; refusing a partial listing",
    ));
    gateway.file_maintenance_update = Ok(None);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0]
            .reason
            .contains("cannot re-read the branch tree for foo"),
        "the defer names the tree re-read: {}",
        report.outcomes[0].reason
    );
    assert!(
        report.outcomes[0]
            .reason
            .contains("refusing a partial listing"),
        "the defer carries the incomplete-tree refusal: {}",
        report.outcomes[0].reason
    );
    assert!(
        gateway.file_maintenance_update_calls().is_empty(),
        "no update is posted on a cut tree"
    );
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.attempts, 0, "the fresh lock's attempt comes back");
    assert!(entry.lock.is_none(), "the lock is released");
    assert_eq!(entry.status, "pending");
    let filing = entry.pending_filing.as_ref().expect("filing kept");
    assert!(filing.retry_after.is_some(), "the filing defers");
}

#[test]
fn submitter_recheck_failure_keeps_an_attempt_from_a_reacquired_lock() {
    // A re-acquired submitter lock (heartbeat) takes no
    // attempt, so a re-check failure must not give one back:
    // restoring here would spend an attempt from an earlier run.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue
        .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &dry)
        .expect("lock entry");
    assert_eq!(queue.find("foo").unwrap().attempts, 1);
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Err(GeectlError::new(
        ErrorKind::InternalError,
        "cannot re-read the branch tree",
    ));
    gateway.has_open_sr = Ok(false);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(queue.find("foo").unwrap().attempts, 1);
}

#[test]
fn submitter_open_sr_check_failure_does_not_spend_an_attempt() {
    // The open-SR check runs before the POST: a failed check
    // must give back the attempt the lock take spent, like a
    // re-check failure — nothing was attempted, so the
    // schedule must not prioritise the entry as if it had been.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Err(GeectlError::new(
        ErrorKind::InternalError,
        "cannot reach OBS",
    ));
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    use std::cell::Cell;
    use std::rc::Rc;
    let posted = Rc::new(Cell::new(false));
    let posted_hook = posted.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
        posted_hook.set(true);
    }) as Rc<dyn Fn()>);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0]
            .reason
            .contains("cannot check for an open SR"),
        "the skip names the failed check: {}",
        report.outcomes[0].reason
    );
    assert!(!posted.get(), "the POST never ran");
    assert_eq!(queue.find("foo").unwrap().attempts, 0);
}

#[test]
fn submitter_open_sr_check_failure_keeps_an_attempt_from_a_reacquired_lock() {
    // A re-acquired submitter lock (heartbeat) takes no
    // attempt, so a failed open-SR check must not give one
    // back: restoring here would spend an attempt from an
    // earlier run.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue
        .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &dry)
        .expect("lock entry");
    assert_eq!(queue.find("foo").unwrap().attempts, 1);
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Err(GeectlError::new(
        ErrorKind::InternalError,
        "cannot reach OBS",
    ));
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(queue.find("foo").unwrap().attempts, 1);
}

#[test]
fn submitter_intent_record_failure_does_not_spend_an_attempt() {
    // The filing intent is recorded before the POST: a failed
    // persist must give back the attempt the lock take spent —
    // the filing never went out. The queue directory is removed
    // after the baseline save, so every save from here on fails.
    let dry = live();
    let (dir, path) = temp_queue_dir("intent-unspend-submit");
    let mut queue = Queue::open(&path).expect("open queue in temp dir");
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.save(&dry).expect("save baseline");
    let entry = queue.find("foo").expect("entry").clone();
    let filing = entry.pending_filing.clone().expect("filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(false);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    use std::cell::Cell;
    use std::rc::Rc;
    let posted = Rc::new(Cell::new(false));
    let posted_hook = posted.clone();
    *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
        posted_hook.set(true);
    }) as Rc<dyn Fn()>);
    std::fs::remove_dir_all(&dir).expect("remove temp dir");
    let outcome = file_pending_filing(
        &mut queue,
        &gateway,
        &config(None),
        &entry,
        &filing,
        None,
        &dry,
    );
    let FileOutcome::Retryable {
        reason,
        reached_post,
        unresolved,
        validator_refusal_rule: None,
    } = outcome
    else {
        panic!("expected Retryable for a failed intent persist");
    };
    assert!(!reached_post, "the intent persist runs before the POST");
    assert!(!unresolved, "a pre-POST failure is never unresolved");
    assert!(
        reason.contains("cannot persist the filing intent"),
        "the Retryable names the failed intent persist: {reason}"
    );
    assert!(!posted.get(), "the POST never ran");
    assert_eq!(queue.find("foo").unwrap().attempts, 0);
}

#[test]
fn submitter_intent_record_failure_does_not_spend_an_attempt_for_maintenance_gitea() {
    // The maintenance-gitea arm records the same pre-POST
    // intent: a failed persist must give back the attempt too.
    let dry = live();
    let (dir, path) = temp_queue_dir("intent-unspend-maintenance-gitea");
    let mut queue = Queue::open(&path).expect("open queue in temp dir");
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    queue.save(&dry).expect("save baseline");
    let entry = queue.find("foo").expect("entry").clone();
    let filing = entry.pending_filing.clone().expect("filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.gitea_branch_files = Ok(gate_files());
    gateway.file_maintenance_update = Ok(None);
    pin_gitea_builds(&mut gateway);
    std::fs::remove_dir_all(&dir).expect("remove temp dir");
    let outcome = file_pending_filing(
        &mut queue,
        &gateway,
        &config(None),
        &entry,
        &filing,
        None,
        &dry,
    );
    let FileOutcome::Retryable {
        reason,
        reached_post,
        unresolved,
        validator_refusal_rule: None,
    } = outcome
    else {
        panic!("expected Retryable for a failed intent persist");
    };
    assert!(!reached_post, "the intent persist runs before the POST");
    assert!(!unresolved, "a pre-POST failure is never unresolved");
    assert!(
        reason.contains("cannot persist the filing intent"),
        "the Retryable names the failed intent persist: {reason}"
    );
    assert!(
        gateway.file_maintenance_update_calls.borrow().is_empty(),
        "the POST never ran"
    );
    assert_eq!(queue.find("foo").unwrap().attempts, 0);
}

#[test]
fn submitter_post_failure_keeps_the_attempt() {
    // The other side of the rule: a POST failure keeps the
    // attempt the lock take spent — the POST may have landed,
    // so the schedule must keep prioritising the entry as if
    // it had been attempted.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.has_open_sr = Ok(false);
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::InternalError,
        "connection reset",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(queue.find("foo").unwrap().attempts, 1);
}

#[test]
fn submitter_skips_filing_when_lock_held() {
    // The entry is held by a worker: the submitter cannot
    // take the filing lock, so it never files without the
    // durable intent — and it records nothing for the skip:
    // no backoff, no lock touch. The owner's lock stays, so
    // no concurrent dispatcher assigns the entry twice, and
    // the owner's fresh filing inherits no hour-long wait.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue
        .lock_entry_for("foo", "", "worker-1", now_unix(), &dry)
        .expect("lock entry");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(
        report.skipped_by_forge.get("obs/"),
        Some(&1),
        "the lock-held skip counts in the per-forge map too"
    );
    assert!(
        report.outcomes[0]
            .reason
            .contains("cannot take the filing lock"),
        "the skip names the lock: {}",
        report.outcomes[0].reason
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.pending_filing.is_some());
    assert_eq!(
        entry.lock.as_ref().map(|lock| lock.locked_by.as_str()),
        Some("worker-1"),
        "the skip leaves the owner's lock alone"
    );
    assert!(
        entry
            .pending_filing
            .as_ref()
            .is_some_and(|filing| filing.retry_after.is_none()),
        "the skip records no backoff"
    );
    // The owner rebuilds the filing when its worker hands one
    // over — and the rebuild inherits no wait from the skip.
    // (Recording the fresh filing clears the lock: the
    // dispatcher's assignment marker is released by the
    // handoff, not re-taken by the record.)
    queue
        .record_pending_filing("foo", submit_filing("a".repeat(64)), &dry)
        .expect("owner records its fresh filing");
    let entry = queue.find("foo").unwrap();
    assert!(
        entry
            .pending_filing
            .as_ref()
            .is_some_and(|filing| filing.retry_after.is_none()),
        "the owner's fresh filing waits for nothing the skip recorded"
    );
    assert!(
        entry.lock.is_none(),
        "recording the fresh filing clears the lock"
    );
}

fn go_with_nits_queue(dry: &DryRun) -> (Queue, String) {
    // A pending filing whose recorded verdict is GO with one
    // nit: the WaitNits trigger, shared by the fix-loop tests.
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    let verdict = daemon_nits(&queue, "foo");
    record_verdict(&mut queue, "foo", verdict, &tree, dry);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), dry)
        .expect("record filing");
    (queue, tree)
}

#[test]
fn direct_wait_nits_parks_a_fix_loop_handoff() {
    // A GO-with-nits filing parks with an ocr-review
    // handoff for re-spawn — attempt 1, the nit findings as
    // evidence — instead of deferring an hour like a transient
    // failure. No backoff is recorded: the filing is dropped
    // by the park, and the re-spawn rebuilds it.
    let dry = live();
    let (mut queue, tree) = go_with_nits_queue(&dry);
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_waiting_nits, 1);
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "stuck");
    assert_eq!(report.outcomes[0].reason, "OCR GO carries 1 nit for foo");
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.pending_filing.is_none());
    let handoff = entry.handoff.as_ref().expect("handoff parked");
    assert_eq!(handoff.step, "ocr-review");
    assert_eq!(handoff.attempt, 1);
    assert_eq!(handoff.fingerprint, format!("ocr-review:{tree}"));
    assert!(
        handoff.evidence.contains("foo.changes:3 (Nit)"),
        "the handoff carries the nit findings: {}",
        handoff.evidence
    );
    assert_eq!(entry.handoff_decision, None);
}

#[test]
fn direct_wait_nits_escalates_past_the_respawn_cap() {
    // Two fix rounds already ran for this tree, so the
    // next WaitNits escalates with the handoff instead of
    // parking a third re-spawn.
    let dry = live();
    let (mut queue, tree) = go_with_nits_queue(&dry);
    for _ in 0..2 {
        let entry = queue.find("foo").unwrap().clone();
        let handoff = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            OCR_REVIEW_STEP,
            vec![],
            &tree,
            "foo.changes:3 (Nit)",
            Some("devel:languages:python"),
        );
        queue
            .record_stuck_handoff_for("foo", "", handoff, &dry)
            .unwrap();
    }
    let stored = queue.find("foo").unwrap().handoff.clone().unwrap();
    assert_eq!(stored.attempt, 2);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_waiting_nits, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert_eq!(entry.handoff.as_ref().unwrap().attempt, 3);
}

#[test]
fn attested_go_never_proves_a_live_filing() {
    // A worker-attested clean GO over a daemon-graded stamp
    // is AttestedGo, never Proved: live filing refuses and
    // only the daemon grader can prove the tree. The same
    // holds for attested nits even when waived.
    let dry = live();
    for nits in [false, true] {
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        let verdict = if nits {
            OcrVerdict::go_with_nits(
                tree.clone(),
                "ocr-run-1".to_string(),
                None,
                "2026-12-09T17:30:00Z".to_string(),
                vec![crate::worker::OcrFinding {
                    file: "foo.changes".to_string(),
                    line: 3,
                    evidence: "trailing whitespace".to_string(),
                    grade: crate::worker::OcrGrade::Nit,
                }],
            )
            .unwrap()
        } else {
            go_verdict(&tree)
        };
        record_verdict(&mut queue, "foo", verdict, &tree, &dry);
        let filing = submit_filing(tree.clone());
        if nits {
            // Waive the nits for real: an approval recorded
            // for the filing's ocr-review fingerprint, so
            // the waiver the comment claims is effective —
            // and still cannot prove an attested GO.
            let entry = queue.find("foo").unwrap().clone();
            let handoff = HandoffRecord::from_entry(
                &entry,
                HandoffKind::Llm,
                OCR_REVIEW_STEP,
                vec![],
                &tree,
                "foo.changes:3 (Nit)",
                Some("devel:languages:python"),
            );
            let fingerprint = handoff.fingerprint.clone();
            queue
                .record_stuck_handoff_for("foo", "", handoff, &dry)
                .unwrap();
            queue
                .record_pending_filing("foo", filing.clone(), &dry)
                .expect("record filing");
            queue
                .record_handoff_decision(
                    "foo",
                    HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                    &dry,
                )
                .unwrap();
            assert!(
                queue.find("foo").unwrap().ocr_nits_waived(&filing),
                "the recorded approval waives the nits"
            );
        }
        let entry = queue.find("foo").unwrap().clone();
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
            StampProof::AttestedGo { reason, nits: got } => {
                assert_eq!(got, nits);
                assert!(reason.contains("daemon grader"), "{reason}");
            }
            _ => panic!("attested GO must not prove"),
        }
    }
}

#[test]
fn daemon_go_with_mismatched_evidence_digest_does_not_prove() {
    // A daemon-proven GO whose evidence digest does not
    // match the stamp's adversarial-audit digest proves
    // nothing: the verdict and stamp must name the same
    // graded evidence.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    let entry = queue.find("foo").unwrap().clone();
    let mut verdict = crate::test_support::daemon_go_verdict(&entry);
    // Rebind with a different evidence digest via a fresh
    // verdict carrying forged-but-shaped evidence.
    let evidence = crate::grader::DaemonGraderEvidence {
        evidence_digest: "9".repeat(64),
        ..verdict.daemon_evidence().unwrap().clone()
    };
    verdict = OcrVerdict::go(
        tree.clone(),
        evidence.grader.clone(),
        Some("test/model".to_string()),
        "2026-12-23T00:00:00Z".to_string(),
    )
    .unwrap()
    .with_daemon_evidence(evidence)
    .unwrap();
    // Recording refuses the unbound GO outright.
    assert!(
        queue
            .record_daemon_ocr_verdict("foo", "", verdict.clone(), &tree, &dry)
            .is_err(),
        "unbound daemon GO must not record as proven"
    );
    // Standing on the entry beside a stamp it does not
    // bind (the stamp moved after grading), the explicit
    // policy is rebuild: Unproved, dropping the filing to
    // be rebuilt graded — never the attested-GO fatal
    // escalation, and never Proved.
    let mut entry = entry;
    entry.ocr_verdict = Some(verdict);
    let filing = submit_filing(tree);
    assert_eq!(
        entry.ocr_verdict_proof(&filing),
        crate::queue::VerdictProof::UnboundDaemonGo { nits: false }
    );
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
        StampProof::Unproved(reason) => {
            assert!(reason.contains("rebuilt graded"), "{reason}");
        }
        _ => panic!("unbound daemon GO must rebuild, not prove or escalate"),
    }
}

#[test]
fn direct_stamp_proves_tree_waived_nits_prove_the_tree() {
    // A human approval for the exact ocr-review
    // fingerprint waives the GO-with-nits verdict — the filing
    // proves its tree. Any other decision value waives
    // nothing.
    let dry = live();
    let (mut queue, tree) = go_with_nits_queue(&dry);
    let entry = queue.find("foo").unwrap().clone();
    let handoff = HandoffRecord::from_entry(
        &entry,
        HandoffKind::Llm,
        OCR_REVIEW_STEP,
        vec![],
        &tree,
        "foo.changes:3 (Nit)",
        Some("devel:languages:python"),
    );
    let fingerprint = handoff.fingerprint.clone();
    queue
        .record_stuck_handoff_for("foo", "", handoff, &dry)
        .unwrap();
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &dry,
        )
        .unwrap();
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    let filing = submit_filing(tree.clone());
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    assert!(matches!(
        stamp_proves_tree(&gateway, entry, &filing).expect("proof"),
        StampProof::Proved
    ));
    // A decline waives nothing: the same tree waits again.
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "decline", "tom", None, None),
            &dry,
        )
        .unwrap();
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(matches!(
        stamp_proves_tree(&gateway, entry, &filing).expect("proof"),
        StampProof::WaitNits(_)
    ));
}

#[test]
fn submitter_skips_wait_nits_filing_when_lock_held() {
    // The re-checks run after the lock take now: a filing
    // whose stamp is WaitNits, on an entry held by another
    // executor, skips without recording anything — the
    // WaitNits outcome is never produced, so the owner's lock
    // stays and its fresh filing inherits no hour-long wait
    // (and no fix-loop handoff either). WaitNits is the
    // routine trigger: it is the normal state during every
    // nit fix loop.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    let verdict = daemon_nits(&queue, "foo");
    record_verdict(&mut queue, "foo", verdict, &tree, &dry);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue
        .lock_entry_for("foo", "", "worker-1", now_unix(), &dry)
        .expect("lock entry");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert!(
        report.outcomes[0]
            .reason
            .contains("cannot take the filing lock"),
        "the skip names the lock: {}",
        report.outcomes[0].reason
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.pending_filing.is_some());
    assert_eq!(
        entry.lock.as_ref().map(|lock| lock.locked_by.as_str()),
        Some("worker-1"),
        "the skip leaves the owner's lock alone"
    );
    assert!(
        entry
            .pending_filing
            .as_ref()
            .is_some_and(|filing| filing.retry_after.is_none()),
        "the skip records no backoff"
    );
    // The owner rebuilds the filing when its worker hands one
    // over — and the rebuild inherits no wait from the skip.
    queue
        .record_pending_filing("foo", submit_filing("a".repeat(64)), &dry)
        .expect("owner records its fresh filing");
    let entry = queue.find("foo").unwrap();
    assert!(
        entry
            .pending_filing
            .as_ref()
            .is_some_and(|filing| filing.retry_after.is_none()),
        "the owner's fresh filing waits for nothing the skip recorded"
    );
}

#[test]
fn stale_filing_records_no_intent() {
    // The re-checks run after the lock take now: a filing the
    // stamp no longer proves drops as Stale and releases the
    // lock — and it never records an intent for it.
    let dry = live();
    let mut queue = test_queue();
    add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing("0".repeat(64)), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    let entry = queue.find("foo").unwrap();
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "pending");
    assert!(entry.lock.is_none());
}

#[test]
fn direct_submit_with_moved_tree_drops_the_filing() {
    let dry = live();
    let mut queue = test_queue();
    add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing("0".repeat(64)), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "pending");
}

#[test]
fn direct_malformed_filing_escalates_instead_of_dropping() {
    // A filing that names no source package is malformed, not
    // stale: it escalates for a human instead of dropping
    // silently and rebuilding the same broken filing next cycle.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let mut filing = submit_filing(tree);
    filing.source_packages = Vec::new();
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0].reason.contains("no source package"),
        "escalation names the defect: {}",
        report.outcomes[0].reason
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
}

#[test]
fn direct_malformed_gitea_head_escalates_instead_of_dropping() {
    // A maintenance-gitea filing whose head is not
    // `login:branch` is malformed, not stale: it escalates
    // instead of dropping silently.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let mut filing = maintenance_gitea_filing(tree);
    filing.gitea_head = Some("no-colon".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let gateway = FakeObsGateway::new();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0].reason.contains("malformed head branch"),
        "escalation names the defect: {}",
        report.outcomes[0].reason
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
}

#[test]
fn direct_gitea_filing_without_repo_escalates_instead_of_dropping() {
    // A maintenance-gitea filing that names no repo is
    // malformed, not stale: it escalates instead of dropping
    // silently.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let mut filing = maintenance_gitea_filing(tree);
    filing.gitea_repo = None;
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let gateway = FakeObsGateway::new();
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0].reason.contains("names no repo"),
        "escalation names the defect: {}",
        report.outcomes[0].reason
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
}

#[test]
fn direct_submit_at_spent_cap_keeps_the_filing() {
    // A 0 cap is unlimited, so the spent cap is made with a
    // filing from earlier today: one SR filed against a cap
    // of 1, so the live run stops at the cap and keeps the
    // filing instead of submitting it.
    let _clock = crate::observer::PinnedToday::pin();
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue
        .add(bar, DedupChecks::none(), &dry)
        .expect("add entry");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue
        .mark_filed("bar", "1400001", &dry)
        .expect("mark filed");
    let gateway = FakeObsGateway::new();
    let report = run_submitter(&mut queue, &gateway, &config(Some(1)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.direct_cap_stopped, 1);
    assert_eq!(report.outcomes[0].outcome, "cap-stopped");
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_some());
}

#[test]
fn submitter_loops_judge_testing_by_the_token_alone() {
    // No raw testing flag rides beside the MayAct token:
    // a Testing token holds the direct filing and takes
    // the WrongDevel forward down the hold path, while a
    // DryRun token (raw testing collapsed by precedence)
    // keeps the WrongDevel diagnosis preview.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let cfg = config(Some(10));
    let report = run_submitter_in_scope(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, true),
        EntryMembership::Unbounded,
    )
    .unwrap();
    assert_eq!(report.direct_held, 1, "{report:?}");
    assert_eq!(report.direct_filed, 0);

    for (dry_run, testing, skipped, evaluated) in
        [(live(), true, 1, 0), (DryRun::new(true), true, 0, 1)]
    {
        let mut queue = test_queue();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(Some(("devel:languages:python".into(), "bar".into())));
        let cfg = config(Some(10));
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &dry_run,
            crate::live_gate::MayAct::resolve(&cfg, &dry_run, testing),
            EntryMembership::Unbounded,
        )
        .unwrap();
        assert_eq!(report.forwards_skipped, skipped, "{report:?}");
        assert_eq!(report.forwards_evaluated, evaluated, "{report:?}");
        assert!(gateway.file_forward_payloads().is_empty());
    }
}

#[test]
fn testing_run_holds_the_filing_and_files_nothing() {
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    // The gateway would file if reached: the hold must keep the
    // run out of the filing path entirely.
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "held");
    assert_eq!(
        report.outcomes[0].reason,
        "testing mode: filing held for human review"
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_some());
    assert!(entry.testing);
    assert_eq!(entry.status, "pending");
    // A held filing spends none of the daily SR cap.
    assert_eq!(queue.srs_filed_today(), 0);
}

/// Build a testing-held entry for `foo` with a stamped filing and
/// a clean GO verdict, and record a testing-review decision for
/// its tree. Returns the filing's tree.
fn add_approved_held(queue: &mut Queue, decision: &str) -> String {
    let dry = live();
    let tree = add_stamped_entry(queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    queue
        .mark_testing_for("foo", "", &dry)
        .expect("mark testing");
    let fingerprint = queue
        .find("foo")
        .unwrap()
        .testing_review_fingerprint()
        .expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, decision, "tom", None, None),
            &dry,
        )
        .expect("record decision");
    tree
}

#[test]
fn testing_approved_filing_files_in_testing_mode() {
    // Approve arm: the submitter files the held filing in a
    // testing run — no worker re-run — once the stamp still
    // proves the tree.
    let dry = live();
    let mut queue = test_queue();
    let _tree = add_approved_held(&mut queue, "approve");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(report.direct_held, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "filed");
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert_eq!(entry.status, "done");
    assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
    assert!(entry.pending_filing.is_none());
}

#[test]
fn approved_unproven_filing_held_counts_as_held() {
    // An approved filing whose evidence cannot file as-is
    // (here: no verdict recorded) waits for the grading
    // re-run and counts in `direct_held`, like a testing
    // hold; it files nothing and the filing stands.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_unjudged_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue
        .mark_testing_for("foo", "", &dry)
        .expect("mark testing");
    let fingerprint = queue
        .find("foo")
        .unwrap()
        .testing_review_fingerprint()
        .expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &dry,
        )
        .expect("record decision");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 1, "{report:?}");
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "held");
    assert_eq!(
        report.outcomes[0].reason,
        "approved filing awaiting grading re-run"
    );
    assert!(queue.find("foo").unwrap().pending_filing.is_some());
}

#[test]
fn testing_graduated_filing_with_declined_tree_stays_held() {
    // Graduation never overrides an
    // explicit NO on the current tree. The entry graduates
    // through the real path (clean GO, approve, graduation
    // decision), then a decline answers the same held filing:
    // the decline resets the streak but does not revoke
    // graduation — and the filing stays held anyway, because
    // the human just refused this tree.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    queue
        .mark_testing_for("foo", "", &dry)
        .expect("mark testing");
    let fingerprint = queue
        .find("foo")
        .unwrap()
        .testing_review_fingerprint()
        .expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &dry,
        )
        .expect("approve records");
    assert_eq!(queue.find("foo").unwrap().testing_graduation_streak, 1);
    let graduation = queue.find("foo").unwrap().testing_graduation_fingerprint();
    queue
        .record_graduation_decision(
            "foo",
            HandoffDecision::new(&graduation, "approve", "tom", None, None),
            None,
            &dry,
        )
        .expect("graduation records");
    assert!(queue.find("foo").unwrap().testing_graduated);
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "rework the bump", "tom", None, None),
            &dry,
        )
        .expect("decline records");
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.testing_graduation_streak, 0);
    assert!(!entry.testing_review_approved());
    assert!(entry.testing_review_declined());
    assert!(entry.testing_graduated);
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "held");
    assert_eq!(queue.srs_filed_today(), 0);
}

#[test]
fn testing_graduated_filing_with_declined_new_tree_stays_held() {
    // Graduate on old trees, a new
    // tree T2 is held, the human declines T2 — the next cycle
    // must hold T2, not file it live on graduation alone.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    queue
        .mark_testing_for("foo", "", &dry)
        .expect("mark testing");
    let fingerprint = queue
        .find("foo")
        .unwrap()
        .testing_review_fingerprint()
        .expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &dry,
        )
        .expect("approve records");
    assert_eq!(queue.find("foo").unwrap().testing_graduation_streak, 1);
    let graduation = queue.find("foo").unwrap().testing_graduation_fingerprint();
    queue
        .record_graduation_decision(
            "foo",
            HandoffDecision::new(&graduation, "approve", "tom", None, None),
            None,
            &dry,
        )
        .expect("graduation records");
    assert!(queue.find("foo").unwrap().testing_graduated);
    // A new tree arrives and is held; the human declines it.
    let tree2 = "c".repeat(64);
    queue
        .record_pending_filing("foo", submit_filing(tree2), &dry)
        .expect("record new filing");
    queue
        .mark_testing_for("foo", "", &dry)
        .expect("mark testing");
    let fingerprint2 = queue
        .find("foo")
        .unwrap()
        .testing_review_fingerprint()
        .expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint2, "rework the bump", "tom", None, None),
            &dry,
        )
        .expect("decline records");
    assert!(queue.find("foo").unwrap().testing_review_declined());
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "held");
    assert_eq!(queue.srs_filed_today(), 0);
}

#[test]
fn testing_graduated_filing_files_without_decline() {
    // The graduation exemption still releases an unreviewed
    // tree: a graduated package whose held filing carries no
    // decision files live in a testing run. The state is
    // reached through the real path — graduate, then a refresh
    // for a new update drops the review decision and the
    // filing but keeps the graduation, and the same stamped
    // filing is recorded again as the new update's work.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    queue
        .mark_testing_for("foo", "", &dry)
        .expect("mark testing");
    let fingerprint = queue
        .find("foo")
        .unwrap()
        .testing_review_fingerprint()
        .expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &dry,
        )
        .expect("approve records");
    assert_eq!(queue.find("foo").unwrap().testing_graduation_streak, 1);
    let graduation = queue.find("foo").unwrap().testing_graduation_fingerprint();
    queue
        .record_graduation_decision(
            "foo",
            HandoffDecision::new(&graduation, "approve", "tom", None, None),
            None,
            &dry,
        )
        .expect("graduation records");
    assert!(queue.find("foo").unwrap().testing_graduated);
    queue
        .escalate_with_handoff("foo", "build failure needs judgment", None, &dry)
        .expect("escalate");
    let refreshed = queue
        .add(
            QueueEntry::new(
                "foo",
                "2.0",
                "2.1",
                "repology",
                &Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry,
        )
        .unwrap()
        .unwrap();
    assert!(refreshed.testing_graduated);
    assert!(refreshed.handoff_decision.is_none());
    assert!(refreshed.pending_filing.is_none());
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    queue
        .mark_testing_for("foo", "", &dry)
        .expect("mark testing");
    assert!(!queue.find("foo").unwrap().testing_review_approved());
    assert!(!queue.find("foo").unwrap().testing_review_declined());
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(report.direct_held, 0);
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn testing_approved_filing_with_moved_tree_goes_stale() {
    // Moved-tree refusal: the approval answers the recorded
    // tree, so a branch tree that no longer hashes to it drops
    // the filing — the worker rebuilds it next cycle.
    let dry = live();
    let mut queue = test_queue();
    let _tree = add_approved_held(&mut queue, "approve");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(BTreeMap::from([
        (
            "foo.spec".to_string(),
            "098f6bcd4621d373cade4e832627b4f6".to_string(),
        ),
        (
            "foo.changes".to_string(),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ),
    ]));
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "pending");
}

#[test]
fn testing_declined_filing_stays_held() {
    // A decline is feedback, never a release: the filing stays
    // held for the worker's rework.
    let dry = live();
    let mut queue = test_queue();
    let _tree = add_approved_held(&mut queue, "rework the bump: version is wrong");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "held");
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_some());
    assert!(entry.testing);
    assert_eq!(entry.status, "pending");
}

#[test]
fn testing_approval_for_another_tree_stays_held() {
    // An approval fingerprinted for another tree approves
    // nothing: the worker rebuilt the filing for a new tree
    // after the review, so the old approval releases nothing
    // and the new filing stays held.
    let dry = live();
    let mut queue = test_queue();
    let _tree = add_approved_held(&mut queue, "approve");
    queue
        .record_pending_filing("foo", submit_filing("1".repeat(64)), &dry)
        .expect("record rebuilt filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "held");
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_some());
    assert!(entry.testing);
}

#[test]
fn testing_hold_does_not_consume_the_daily_cap() {
    // Cap spent (one SR filed today against a cap of 1): a
    // live run would stop at the cap and keep the filing. The
    // testing hold runs first and never touches it, so the
    // filed-today count stays at the one earlier filing.
    let _clock = crate::observer::PinnedToday::pin();
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue
        .add(bar, DedupChecks::none(), &dry)
        .expect("add entry");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    queue
        .mark_filed("bar", "1400001", &dry)
        .expect("mark filed");
    let gateway = FakeObsGateway::new();
    let report = run_submitter(&mut queue, &gateway, &config(Some(1)), None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.direct_skipped, 0);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_some());
    assert!(entry.testing);
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn testing_run_holds_forward_evaluations() {
    let dry = live();
    let mut queue = test_queue();
    // A DUE record: the hold must leave the verdict and the
    // retry untouched — the record is re-evaluated live.
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    // The hold needs a forward fingerprint: give the record a
    // snapshot, or the hold is refused and the candidate is
    // escalated instead.
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        true,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 0);
    assert_eq!(report.forwards_filed, 0);
    // The held evaluation is counted and recorded per record:
    // a testing run must not swallow it into a silent return.
    assert_eq!(report.forwards_held, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].package, "foo");
    assert_eq!(report.outcomes[0].outcome, "held");
    assert_eq!(
        report.outcomes[0].reason,
        "testing mode: forward held for human review"
    );
    assert!(report.outcomes[0].forward);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    // The record stays DUE for the next cycle: evaluation waits
    // with it instead of filing in testing mode.
    assert_eq!(record.status, "open");
    assert!(!record.self_filed);
    // The hold landed on the record: the report and the record
    // agree the forward is held.
    assert!(record.testing_held);
    // The verdict and the retry survive the hold untouched:
    // stamping or deferring here would break the live run's
    // held-then-live path.
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    assert!(record.submitter_retry_after.is_none());
}

#[test]
fn testing_run_escalates_forward_without_a_fingerprint() {
    // A refused testing hold is not a held forward — a
    // record with no forward fingerprint takes no hold, so the
    // candidate is escalated, naming the missing fingerprint,
    // instead of counted held and then filed unreviewed on the
    // next live run.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        true,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 0);
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.forwards_held, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].package, "foo");
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0].reason.contains("no forward fingerprint"),
        "{}",
        report.outcomes[0].reason
    );
    assert!(report.outcomes[0].forward);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert!(!record.testing_held);
    // The refusal is recorded on the record, so the
    // next live run withholds the forward — see the test below.
    assert!(record.testing_hold_refused);
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
}

#[test]
fn escalated_fingerprintless_forward_stays_held_on_the_next_live_run() {
    // The escalation is durable — the testing run
    // records the refusal on the record, so the next live run
    // withholds the fingerprint-less forward instead of filing
    // it unreviewed on gate ELIGIBLE alone.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        true,
    )
    .expect("submitter run");
    assert_eq!(report.escalated, 1);
    assert_eq!(report.forwards_filed, 0);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert!(record.testing_hold_refused);
    // The next live run: the same forward, a gateway that would
    // file it — the refusal withholds it instead.
    let gateway = forward_filing_gateway();
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.forwards_held, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "held");
    assert!(report.outcomes[0].forward);
}

#[test]
fn deferred_forward_waits_for_repository_and_pass_membership() {
    let mut queue = test_queue();
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".into());
    queue.reviews_mut().push(record.clone());
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(Some(("other".into(), "foo".into())));
    let mut cfg = config(Some(10));
    let repository = "devel:languages:python/foo";
    let names = std::collections::BTreeSet::from(["bar".to_string()]);
    let empty = std::collections::BTreeSet::new();
    for (selector, excluded, membership) in [
        ("other/foo", false, None),
        ("foo", true, None),
        (repository, true, None),
        (repository, false, Some(&names)),
        (repository, false, Some(&empty)),
    ] {
        cfg.packages = vec![selector.into()];
        cfg.exclusions = if excluded { vec!["foo".into()] } else { vec![] };
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            crate::live_gate::MayAct::resolve(&cfg, &live(), false),
            EntryMembership::maintained(membership),
        )
        .unwrap();
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.forwards_evaluated, 0);
        assert_eq!(report.forwards_skipped, 1);
        assert_eq!(queue.reviews(), std::slice::from_ref(&record));
    }
    let names = std::collections::BTreeSet::from(["foo".to_string()]);
    gateway.devel_project = Ok(Some(("devel:languages:python".into(), "foo".into())));
    let report = run_submitter_in_scope(
        &mut queue,
        &gateway,
        &cfg,
        Some("default"),
        &live(),
        crate::live_gate::MayAct::resolve(&cfg, &live(), false),
        EntryMembership::maintained(Some(&names)),
    )
    .unwrap();
    assert_eq!(report.forwards_filed, 1);
}

#[test]
fn same_name_forward_rejects_another_package_in_the_same_project() {
    let mut queue = test_queue();
    let record = forward_record();
    queue.reviews_mut().push(record.clone());
    let mut cfg = config(Some(10));
    cfg.packages = vec!["foo".into()];
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(Some(("devel:languages:python".into(), "bar".into())));
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert!(gateway.file_forward_payloads.borrow().is_empty());
    assert_eq!(report.forwards_evaluated, 0);
    assert_eq!(queue.reviews(), &[record]);
}

#[test]
fn same_name_forward_rechecks_mapping_after_selection() {
    for mapping in [
        Some(("devel:languages:python".into(), "bar".into())),
        Some(("other".into(), "foo".into())),
        None,
    ] {
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".into());
        queue.reviews_mut().push(record);
        let mut gateway = forward_filing_gateway();
        gateway
            .devel_project_staged
            .borrow_mut()
            .push_back(Some(("devel:languages:python".into(), "foo".into())));
        gateway.devel_project = Ok(mapping);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &live(),
            false,
        )
        .unwrap();
        assert!(gateway.file_forward_payloads.borrow().is_empty());
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(queue.reviews()[0].forward_verdict.as_deref(), Some("DUE"));
        assert!(!queue.reviews()[0].self_filed);
    }
}

#[test]
fn renamed_forward_without_queue_entry_requires_exact_devel_mapping() {
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut cfg = config(Some(10));
    cfg.packages = vec!["factory-name".into()];
    let names = std::collections::BTreeSet::from(["factory-name".to_string()]);
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(None);
    gateway
        .source_file_by_key
        .remove(&(FACTORY_PROJECT.into(), "foo".into(), "foo.spec".into()));
    forward_factory_spec(&mut gateway, "factory-name");
    for (project, package, filed) in [
        ("other", "foo", 0),
        ("devel:languages:python", "other", 0),
        ("devel:languages:python", "foo", 1),
    ] {
        gateway
            .devel_project_by_key
            .insert("factory-name".into(), (project.into(), package.into()));
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            crate::live_gate::MayAct::resolve(&cfg, &live(), false),
            EntryMembership::maintained(Some(&names)),
        )
        .unwrap();
        assert_eq!(report.forwards_filed, filed);
    }
    let payloads = gateway.file_forward_payloads.borrow();
    assert_eq!(payloads.len(), 1);
    let payload = &payloads[0];
    assert_eq!(
        (payload.source_project(), payload.source_package()),
        ("devel:languages:python", "foo")
    );
    assert_eq!(
        (payload.target_project(), payload.target_package()),
        ("openSUSE:Factory", "factory-name")
    );
}

#[test]
fn missing_client_preserves_renamed_forward_refusal_across_graduation() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let mut record = forward_record();
    record.instance = "production".into();
    record.forward_factory_package = Some("old-alias".into());
    record.forward_verdict = Some("DUE".into());
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut client = forward_filing_gateway();
    client.devel_project = Ok(None);
    client.devel_project_by_key.insert(
        "factory-alias".into(),
        ("devel:languages:python".into(), "foo".into()),
    );
    forward_factory_spec(&mut client, "factory-alias");
    let mut gateway = FakeObsGateway::new();
    gateway.by_instance.insert("production".into(), client);
    let mut cfg = config(Some(10));
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
    assert_eq!(report.forwards_held, 1);
    let fingerprint = queue.reviews()[0].testing_review_fingerprint().unwrap();
    let refusal = HandoffDecision::new(&fingerprint, "rework", "tom", None, None);
    queue
        .record_handoff_decision("factory-alias", refusal.clone(), &live())
        .unwrap();
    queue.save(&live()).unwrap();
    drop(queue);

    let client = gateway.by_instance.remove("production").unwrap();
    let mut queue = Queue::open(path).unwrap();
    assert!(queue.reviews()[0].testing_review_declined());
    assert_eq!(
        queue.reviews()[0].forward_factory_package.as_deref(),
        Some("old-alias")
    );
    cfg.exclusions.push("factory-alias".into());
    let excluded =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(excluded.escalated, 0);
    cfg.exclusions.clear();
    for testing in [false, true] {
        let missing = run_submitter(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            testing,
        )
        .unwrap();
        assert_eq!(missing.escalated, 0);
        assert_eq!(missing.forwards_evaluated, 0);
        assert_eq!(missing.forwards_skipped, 1);
        assert_eq!(missing.skipped_by_forge.get("obs/production"), Some(&1));
        assert_eq!(missing.outcomes.len(), 1);
        assert_eq!(missing.outcomes[0].outcome, "skipped");
        assert!(missing.outcomes[0].reason.contains("no OBS client"));
        assert!(queue.reviews()[0].escalation_reason.is_none());
        assert!(queue.reviews()[0].forward_withheld());
    }
    queue.save(&live()).unwrap();
    drop(queue);

    let mut queue = Queue::open(path).unwrap();
    let record = &queue.reviews()[0];
    assert_eq!(
        record.testing_factory_package.as_deref(),
        Some("factory-alias")
    );
    assert_eq!(record.testing_review_decision.as_ref(), Some(&refusal));
    assert!(gateway.file_forward_payloads.borrow().is_empty());
    gateway.by_instance.insert("production".into(), client);
    let mut entry = stamped_entry_for("factory-alias");
    entry.instance = "production".into();
    entry.testing_graduated = true;
    queue.add(entry, DedupChecks::none(), &live()).unwrap();
    for testing in [true, false] {
        let report = run_submitter(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            testing,
        )
        .unwrap();
        assert_eq!(report.forwards_held, 1);
        assert_eq!(report.forwards_filed, 0);
        assert!(queue.reviews()[0].testing_review_declined());
        assert_eq!(
            queue.reviews()[0].testing_review_decision.as_ref(),
            Some(&refusal)
        );
        assert!(
            gateway.by_instance["production"]
                .file_forward_payloads
                .borrow()
                .is_empty()
        );
    }
}

#[test]
fn filing_another_alias_preserves_a_decline_until_the_binding_changes() {
    for (testing, new_binding) in [(false, false), (true, false), (false, true)] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut cfg = config(Some(10));
        cfg.watch_all_packages = true;
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        let select = |gateway: &mut FakeObsGateway, alias: &str| {
            gateway.devel_project_by_key.clear();
            gateway.devel_project_by_key.insert(
                alias.into(),
                ("devel:languages:python".into(), "foo".into()),
            );
            forward_factory_spec(gateway, alias);
        };
        select(&mut gateway, "alias-a");
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
        assert_eq!(report.forwards_held, 1);
        let fingerprint = queue.reviews()[0].testing_review_fingerprint().unwrap();
        let refusal = HandoffDecision::new(&fingerprint, "rework", "tom", None, None);
        queue
            .record_handoff_decision("alias-a", refusal.clone(), &live())
            .unwrap();
        for alias in ["alias-a", "alias-b"] {
            let mut entry = stamped_entry_for(alias);
            entry.testing_graduated = true;
            queue.add(entry, DedupChecks::none(), &live()).unwrap();
        }
        select(&mut gateway, "alias-b");
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(
            gateway.file_forward_payloads()[0].target_package(),
            "alias-b"
        );
        drop(queue);

        let mut queue = Queue::open(path).unwrap();
        assert!(!queue.reviews()[0].forward_withheld());
        select(&mut gateway, "alias-a");
        let report = run_submitter(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            testing,
        )
        .unwrap();
        assert_eq!(report.forwards_evaluated, 0);
        assert_eq!(report.forwards_held, 0);
        queue.reviews_mut()[0].cooldown_until = Some(past_timestamp());
        if new_binding {
            let mut next = forward_record();
            next.binding.as_mut().unwrap().source_commit = Some("2".into());
            let mut reviews = ReviewQueue::new(&mut queue);
            reviews.upsert(next);
            save_reviews(&mut reviews, &live()).unwrap();
            let record = &mut queue.reviews_mut()[0];
            assert_eq!(
                record.binding.as_ref().unwrap().source_commit.as_deref(),
                Some("2")
            );
            record.verdict_role = "own-change".into();
            record.signal_snapshot = Some(serde_json::json!({}));
        }
        queue.save(&live()).unwrap();
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        if !new_binding {
            let before = queue.reviews()[0].clone();
            let plan = run_submitter(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &DryRun::new(true),
                testing,
            )
            .unwrap();
            assert_eq!(plan.forwards_held, 1);
            assert_eq!(queue.reviews()[0], before);
        }
        let report = run_submitter(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            testing,
        )
        .unwrap();
        if new_binding {
            assert_eq!(report.forwards_filed, 1, "{:?}", report.outcomes);
            assert_eq!(
                gateway.file_forward_payloads()[1].target_package(),
                "alias-a"
            );
        } else {
            assert_eq!(report.forwards_held, 1, "{:?}", report.outcomes);
            assert_eq!(gateway.file_forward_payloads().len(), 1);
            drop(queue);
            let queue = Queue::open(path).unwrap();
            let record = &queue.reviews()[0];
            assert!(record.testing_review_declined());
            assert_eq!(record.testing_review_decision.as_ref(), Some(&refusal));
            assert!(record.answers_forward_decision("alias-a", &fingerprint));
        }
    }
}

#[test]
fn restored_destination_keeps_its_refusal_after_another_alias_was_held() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(None);
    let mut cfg = config(Some(10));
    cfg.watch_all_packages = true;
    let mut refusals = BTreeMap::new();
    for (alias, decline) in [
        ("alias-a", true),
        ("alias-b", false),
        ("alias-a", false),
        ("alias-b", true),
        ("alias-a", false),
        ("alias-b", false),
    ] {
        gateway.devel_project_by_key.clear();
        gateway.devel_project_by_key.insert(
            alias.into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        forward_factory_spec(&mut gateway, alias);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            refusals.is_empty(),
        )
        .unwrap();
        assert_eq!(report.forwards_held, 1, "{alias}: {:?}", report.outcomes);
        assert!(gateway.file_forward_payloads().is_empty());
        let record = &queue.reviews()[0];
        assert_eq!(record.forward_package(), Some(alias));
        assert_eq!(
            record.testing_review_declined(),
            refusals.contains_key(alias)
        );
        assert_eq!(record.testing_review_decision.as_ref(), refusals.get(alias));
        if decline {
            let fingerprint = record.testing_review_fingerprint().unwrap();
            let refusal = HandoffDecision::new(&fingerprint, "rework", "tom", None, None);
            queue
                .record_handoff_decision(alias, refusal.clone(), &live())
                .unwrap();
            refusals.insert(alias, refusal);
            let mut entry = stamped_entry_for(alias);
            entry.testing_graduated = true;
            queue.add(entry, DedupChecks::none(), &live()).unwrap();
        }
        queue.save(&live()).unwrap();
        drop(queue);
        queue = Queue::open(path).unwrap();
    }
}

#[test]
fn renamed_forward_hold_follows_factory_identity_and_invalidates_drift() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    queue.add(entry, DedupChecks::none(), &live()).unwrap();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut cfg = config(Some(10));
    cfg.packages = vec!["alias-a".into()];
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(None);
    let source = ("devel:languages:python".into(), "foo".into());
    gateway
        .devel_project_by_key
        .insert("alias-a".into(), source.clone());
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
    assert_eq!(report.forwards_held, 1);
    let record = &mut queue.reviews_mut()[0];
    assert_eq!(record.forward_package(), Some("alias-a"));
    let fingerprint = record.testing_review_fingerprint().unwrap();
    record.testing_review_decision = Some(HandoffDecision::new(
        &fingerprint,
        "approve",
        "tom",
        None,
        None,
    ));
    assert!(record.testing_review_approved());
    queue.save(&live()).unwrap();
    drop(queue);
    let mut queue = Queue::open(path).unwrap();
    assert!(queue.reviews()[0].testing_review_approved());
    gateway.devel_project_by_key.clear();
    gateway
        .devel_project_by_key
        .insert("alias-b".into(), source);
    cfg.packages = vec!["alias-b".into()];
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_held, 1);
    assert_eq!(report.forwards_evaluated, 0);
    drop(queue);
    let queue = Queue::open(path).unwrap();
    let record = &queue.reviews()[0];
    assert_eq!(record.forward_package(), Some("alias-b"));
    assert!(!record.testing_review_approved());
    assert!(!record.answers_forward_decision("alias-b", &fingerprint));
    assert!(gateway.file_forward_payloads.borrow().is_empty());
}

#[test]
fn large_membership_does_not_probe_unrelated_factory_packages() {
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Err(GeectlError::new(ErrorKind::ServerError, "unrelated"));
    gateway.devel_project_by_key.insert(
        "foo".into(),
        ("devel:languages:python".into(), "foo".into()),
    );
    let mut names: std::collections::BTreeSet<_> =
        (0..10000).map(|i| format!("other-{i}")).collect();
    names.insert("foo".into());
    let report = run_submitter_in_scope(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &live(),
        crate::live_gate::MayAct::resolve(&config(Some(10)), &live(), false),
        EntryMembership::maintained(Some(&names)),
    )
    .unwrap();
    assert_eq!(report.forwards_filed, 1);
    let probes = gateway.devel_project_calls.borrow();
    assert!(probes.len() <= 3);
    assert!(probes.iter().all(|name| name == "foo"));
}

#[test]
fn filtered_factory_destination_never_redirects_to_the_devel_name() {
    let restricted = std::collections::BTreeSet::from(["foo".to_string()]);
    for (exclude, explicit, membership) in [
        (true, false, None),
        (false, false, Some(&restricted)),
        (false, true, None),
    ] {
        for primary in [
            Ok(None),
            Err(GeectlError::new(ErrorKind::NotFound, "404")),
            Ok(Some(("devel:languages:python".into(), "foo".into()))),
        ] {
            let mut queue = test_queue();
            let record = forward_record();
            queue.reviews_mut().push(record.clone());
            let mut cfg = config(Some(10));
            cfg.watch_all_packages = true;
            if exclude {
                cfg.exclusions = vec!["factory-name".into()];
            }
            if explicit {
                cfg.packages = vec!["foo".into()];
            }
            let mut gateway = forward_filing_gateway();
            gateway.devel_project = primary;
            gateway.devel_project_by_key.insert(
                "factory-name".into(),
                ("devel:languages:python".into(), "foo".into()),
            );
            let report = run_submitter_in_scope(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                crate::live_gate::MayAct::resolve(&cfg, &live(), false),
                EntryMembership::maintained(membership),
            )
            .unwrap();
            assert!(gateway.file_forward_payloads.borrow().is_empty());
            assert_eq!(report.forwards_evaluated, 0);
            assert_eq!(report.forwards_skipped, 1);
            assert_eq!(queue.reviews(), std::slice::from_ref(&record));
        }
    }
}

#[test]
fn original_cannot_redirect_a_scoped_forward_to_an_excluded_target() {
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    let mut cfg = config(Some(10));
    cfg.exclusions.push("alias".into());
    let xml = accepted_request_xml().replace(
        "target project=\"devel:languages:python\" package=\"foo\"",
        "target project=\"openSUSE:Factory\" package=\"alias\"",
    );
    gateway.show_request = Ok(parse_request(&xml).unwrap());
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_skipped, 1);
    assert!(gateway.file_forward_payloads().is_empty());
    assert!(queue.reviews()[0].forward_verdict.is_none());
}

#[test]
fn explicit_forward_mapping_beats_unmapped_same_name() {
    for configured in [true, false] {
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut cfg = config(Some(10));
        let names =
            std::collections::BTreeSet::from(["foo".to_string(), "factory-name".to_string()]);
        if configured {
            cfg.packages = names.iter().cloned().collect();
        }
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        gateway.devel_project_by_key.insert(
            "factory-name".into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        forward_factory_spec(&mut gateway, "factory-name");
        run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            crate::live_gate::MayAct::resolve(&cfg, &live(), false),
            EntryMembership::maintained((!configured).then_some(&names)),
        )
        .unwrap();
        let payloads = gateway.file_forward_payloads.borrow();
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].source_package(), "foo");
        assert_eq!(payloads[0].target_package(), "factory-name");
    }
}

#[test]
fn later_mapping_auth_failure_preserves_testing_holds_across_restart() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    for instance in ["default", "second"] {
        let mut record = forward_record();
        record.instance = instance.into();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
    }
    queue.save(&live()).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway
        .by_instance
        .insert("default".into(), forward_filing_gateway());
    let mut rejected = forward_filing_gateway();
    rejected.devel_project = Err(GeectlError::new(ErrorKind::AuthFailed, "401"));
    gateway.by_instance.insert("second".into(), rejected);
    let cfg = config(Some(10));
    let err =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    assert!(crate::error::auth_rejection_noted());
    assert!(
        !gateway.by_instance["default"]
            .devel_project_calls
            .borrow()
            .is_empty()
    );
    assert!(
        gateway
            .by_instance
            .values()
            .all(|g| g.file_forward_payloads().is_empty())
    );
    drop(queue);

    let _ = crate::error::take_auth_rejection();
    gateway
        .by_instance
        .insert("second".into(), forward_filing_gateway());
    let mut queue = Queue::open(path).unwrap();
    let saved = queue.reviews().to_vec();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_filed, 0, "{:?}", report.outcomes);
    assert_eq!(report.forwards_held, 2);
    assert_eq!(saved[0].testing_factory_package.as_deref(), Some("foo"));
    assert!(saved[0].testing_review_fingerprint().is_some());
    assert!(saved[1].testing_mapping_hold);
    assert!(saved[1].testing_factory_package.is_none());
    assert!(
        gateway
            .by_instance
            .values()
            .all(|g| g.file_forward_payloads().is_empty())
    );
}

#[test]
fn forward_mapping_auth_failure_stops_the_run() {
    let mut queue = test_queue();
    let record = forward_record();
    queue.reviews_mut().push(record.clone());
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Err(GeectlError::new(ErrorKind::AuthFailed, "401"));
    let err = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &live(),
        false,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    assert_eq!(queue.reviews(), &[record]);
    assert!(gateway.file_forward_payloads.borrow().is_empty());
}

#[test]
fn testing_destination_and_hold_share_the_first_durable_save() {
    for fingerprint in [true, false] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let mut record = forward_record();
        record.signal_snapshot = fingerprint.then(|| serde_json::json!({}));
        queue.reviews_mut().push(record);
        queue.save(&live()).unwrap();
        queue.on_progress = Some(Box::new(move |queue, _progress| {
            let saved = Queue::open_read(queue.path()).unwrap();
            let record = &saved.reviews()[0];
            if record.testing_factory_package.is_some() {
                assert_eq!(record.testing_held, fingerprint);
                assert_eq!(record.testing_hold_refused, !fingerprint);
            }
        }));
        let gateway = forward_filing_gateway();
        let cfg = config(Some(10));
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
        drop(queue);
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        assert_eq!(
            queue.reviews()[0].testing_factory_package.as_deref(),
            Some("foo")
        );
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_held, 1);
        assert!(gateway.file_forward_payloads().is_empty());
    }
}

#[test]
fn failed_testing_save_cannot_leave_a_destination_without_its_hold() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    queue.save(&live()).unwrap();
    let original = std::fs::read(&path).unwrap();
    let gateway = forward_filing_gateway();
    let cfg = config(Some(10));
    crate::atomic::FAIL_RENAME.set(Some(path.clone()));
    run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap_err();
    assert!(crate::atomic::FAIL_RENAME.take().is_none());
    assert_eq!(std::fs::read(&path).unwrap(), original);
    // A later daemon save can publish the in-memory state left by a failed write.
    queue.save(&live()).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_held, 1, "{:?}", report.outcomes);
    assert!(gateway.file_forward_payloads().is_empty());
}

#[test]
fn mapping_read_error_reports_only_the_kind_and_retries_next_pass() {
    let mut queue = test_queue();
    let record = forward_record();
    queue.reviews_mut().push(record.clone());
    let mut gateway = forward_filing_gateway();
    gateway.factory_packages_for_devel = Err(GeectlError::new(
        ErrorKind::NetworkError,
        "secret upstream detail",
    ));
    let run = |queue: &mut Queue, gateway: &FakeObsGateway| {
        run_submitter(
            queue,
            gateway,
            &config(Some(10)),
            Some("default"),
            &live(),
            false,
        )
        .unwrap()
    };
    let report = run(&mut queue, &gateway);
    assert_eq!(report.forwards_skipped, 1);
    assert_eq!(report.escalated, 0);
    assert_eq!(
        report.outcomes[0].reason,
        "Factory package mapping lookup failed (NetworkError); will retry"
    );
    assert_eq!(queue.reviews(), std::slice::from_ref(&record));
    gateway.factory_packages_for_devel = Ok(Vec::new());
    assert_eq!(run(&mut queue, &gateway).forwards_filed, 1);
}

#[test]
fn testing_mapping_failure_requires_review_after_live_recovery() {
    for failure in ["missing client", "ambiguous", "lookup error"] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut cfg = config(Some(10));
        cfg.packages = vec!["alias".into()];
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        gateway.devel_project_by_key.insert(
            "alias".into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        forward_factory_spec(&mut gateway, "alias");
        gateway.factory_packages_for_devel = match failure {
            "missing client" => {
                gateway
                    .by_instance
                    .insert("other".into(), FakeObsGateway::new());
                Ok(Vec::new())
            }
            "ambiguous" => Ok(vec!["other".into()]),
            _ => Err(GeectlError::new(
                ErrorKind::ServerError,
                "temporary lookup error",
            )),
        };
        queue.save(&live()).unwrap();
        let original = queue.reviews()[0].clone();
        for (dry, membership) in [
            (DryRun::new(true), None),
            (live(), Some(std::collections::BTreeSet::new())),
        ] {
            run_submitter_in_scope(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &dry,
                crate::live_gate::MayAct::resolve(&cfg, &dry, true),
                EntryMembership::maintained(membership.as_ref()),
            )
            .unwrap();
            assert_eq!(queue.reviews()[0], original);
        }
        let run = |queue: &mut Queue, gateway: &FakeObsGateway, testing| {
            run_submitter(queue, gateway, &cfg, Some("default"), &live(), testing).unwrap()
        };
        let report = run(&mut queue, &gateway, true);
        assert_eq!(report.forwards_evaluated, 0);
        if failure == "lookup error" {
            assert_eq!(
                report.outcomes[0].reason,
                "Factory package mapping lookup failed (ServerError); will retry"
            );
        }
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        let unresolved = queue.reviews()[0].clone();
        let mut entry = stamped_entry_for("alias");
        entry.testing_graduated = true;
        queue.add(entry, DedupChecks::none(), &live()).unwrap();
        gateway.by_instance.clear();
        gateway.factory_packages_for_devel = Ok(Vec::new());
        let report = run(&mut queue, &gateway, false);
        assert_eq!(report.forwards_held, 1, "{:?}", report.outcomes);
        assert!(gateway.file_forward_payloads().is_empty());
        assert!(unresolved.forward_withheld());
        assert!(unresolved.testing_factory_package.is_none());
        assert!(unresolved.forward_package().is_none());
        assert!(unresolved.testing_review_fingerprint().is_none());
        assert_eq!(run(&mut queue, &gateway, true).forwards_held, 1);
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        let record = &queue.reviews()[0];
        assert_eq!(record.forward_package(), Some("alias"));
        let key = record.testing_review_fingerprint().unwrap();
        assert!(!record.answers_forward_decision("foo", &key));
        queue
            .record_handoff_decision(
                "alias",
                HandoffDecision::new(&key, "approve", "tom", None, None),
                &live(),
            )
            .unwrap();
        assert_eq!(run(&mut queue, &gateway, false).forwards_filed, 1);
        assert_eq!(gateway.file_forward_payloads()[0].target_package(), "alias");
        assert!(!queue.reviews()[0].forward_withheld());
    }
}

#[test]
fn ambiguous_forward_mapping_leaves_the_review_untouched() {
    let mut queue = test_queue();
    let record = forward_record();
    queue.reviews_mut().push(record.clone());
    let mut cfg = config(Some(10));
    let mut gateway = forward_filing_gateway();
    for name in ["alias-a", "alias-b"] {
        gateway
            .devel_project_by_key
            .insert(name.into(), ("devel:languages:python".into(), "foo".into()));
    }
    for first in ["alias-a", "foo"] {
        cfg.packages = vec![first.into(), "alias-b".into()];
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert!(gateway.file_forward_payloads.borrow().is_empty());
        assert_eq!(report.forwards_evaluated, 0);
        assert_eq!(report.forwards_skipped, 1);
        assert_eq!(
            report.outcomes[0].reason,
            "ambiguous Factory package mapping"
        );
        assert_eq!(queue.reviews(), std::slice::from_ref(&record));
    }
}

#[test]
fn bare_package_requires_confirmation_over_existing_factory_name() {
    for (mapped, named) in [(false, false), (true, false), (false, true)] {
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".into());
        queue.reviews_mut().push(record);
        let mut cfg = config(Some(10));
        cfg.packages = vec!["foo".into()];
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(mapped.then(|| ("devel:languages:python".into(), "foo".into())));
        if named {
            let xml = accepted_request_xml().replace(
                "target project=\"devel:languages:python\"",
                "target project=\"openSUSE:Factory\"",
            );
            gateway.show_request = Ok(parse_request(&xml).unwrap());
        }
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        if !mapped && !named {
            assert_eq!(report.forwards_filed, 0);
            assert!(gateway.file_forward_payloads().is_empty());
            assert_eq!(queue.reviews()[0].forward_verdict.as_deref(), Some("DUE"));
            continue;
        }
        assert_eq!(report.forwards_filed, 1);
        let payloads = gateway.file_forward_payloads.borrow();
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].source_package(), "foo");
        assert_eq!(payloads[0].target_package(), "foo");
    }
}

#[test]
fn testing_graduated_forward_files_in_testing_mode() {
    // The graduation exemption releases the forward
    // hold like the direct hold — a graduated package's
    // forward is evaluated, not held, in a testing run.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("add entry");
    assert!(queue.find("foo").unwrap().testing_graduated);
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    queue.reviews_mut().push(record);
    let gateway = forward_filing_gateway();
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        true,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_held, 0);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "filed");
    assert!(report.outcomes[0].forward);
}

#[test]
fn testing_graduated_forward_stops_on_safe_flip() {
    // The forward half: graduation releases a forward in
    // unchanged testing, but a Testing -> safe flip stops
    // it before evaluation instead of filing past the
    // brake.
    for gate in [
        crate::live_gate::LiveGate::KillSwitch,
        crate::live_gate::LiveGate::ReportOnly,
        crate::live_gate::LiveGate::DryRun,
    ] {
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        queue.reviews_mut().push(record);
        let gateway = forward_filing_gateway();
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(gate));
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
            EntryMembership::Unbounded,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 0, "{gate:?}");
        assert!(
            gateway.file_forward_payloads.borrow().is_empty(),
            "{gate:?}"
        );
    }
}

#[test]
fn graduated_forward_files_when_testing_flip_lands_between_candidates() {
    // A Live -> Testing flip between forward candidates
    // holds the remaining forwards like an initial testing
    // run: a graduated forward is released by the same
    // decision and still files, a declined one stays held.
    // Holding the graduated forward would set its sticky
    // testing flag and report a hold graduation releases.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    queue.add(entry, DedupChecks::none(), &dry).expect("add");
    for reference in ["obs:1001", "obs:1002"] {
        let mut record = forward_record();
        record.reference = reference.to_string();
        record.forward_verdict = Some("DUE".to_string());
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
    }
    // The third forward was declined for its own tree:
    // graduation does not release it.
    let mut declined = forward_record();
    declined.reference = "obs:1003".to_string();
    declined.forward_verdict = Some("DUE".to_string());
    declined.signal_snapshot = Some(serde_json::json!({}));
    declined.testing_held = true;
    let fingerprint = declined
        .testing_review_fingerprint()
        .expect("held forward has a fingerprint");
    declined.testing_review_decision = Some(HandoffDecision::new(
        &fingerprint,
        "rework the forward",
        "tom",
        None,
        None,
    ));
    queue.reviews_mut().push(declined);
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let gateway = forward_filing_gateway();
    let flip_state = state.clone();
    *gateway.file_forward_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
    }));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    // The first forward filed live, the graduated second
    // filed under the flip, the declined third held.
    assert_eq!(report.forwards_filed, 2, "{report:?}");
    assert_eq!(report.forwards_held, 1, "{report:?}");
    let graduated = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1002")
        .expect("graduated record");
    assert!(graduated.self_filed);
    assert!(
        !graduated.testing_held,
        "graduated forward took the testing hold"
    );
    let declined = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1003")
        .expect("declined record");
    assert!(declined.testing_held);
    assert!(!declined.self_filed);
}

#[test]
fn testing_flip_hold_binds_the_alias_destination() {
    // A Live -> Testing flip between forward candidates
    // holds the remaining forwards like an initial testing
    // run, destination binding included: an alias forward
    // held by the flip records the resolved Factory name,
    // never no destination or a stale one, so the approval
    // for that destination answers and releases it.
    let dry = live();
    let mut queue = test_queue();
    for (reference, stale) in [
        ("obs:1001", None),
        ("obs:1002", None),
        ("obs:1003", Some("old-alias")),
    ] {
        let mut record = forward_record();
        record.reference = reference.to_string();
        record.forward_verdict = Some("DUE".to_string());
        record.signal_snapshot = Some(serde_json::json!({}));
        record.testing_factory_package = stale.map(str::to_string);
        queue.reviews_mut().push(record);
    }
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(None);
    gateway.devel_project_by_key.insert(
        "alias".into(),
        ("devel:languages:python".into(), "foo".into()),
    );
    forward_factory_spec(&mut gateway, "alias");
    let mut cfg = config(Some(10));
    cfg.packages = vec!["alias".into()];
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip_state = state.clone();
    *gateway.file_forward_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
        flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
    }));
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &cfg,
        Some("default"),
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 1, "{report:?}");
    assert_eq!(report.forwards_held, 2, "{report:?}");
    for reference in ["obs:1002", "obs:1003"] {
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == reference)
            .expect("held record");
        assert!(record.testing_held, "{reference}");
        assert_eq!(
            record.testing_factory_package.as_deref(),
            Some("alias"),
            "{reference}: flip hold kept no/stale destination"
        );
        assert_eq!(record.forward_package(), Some("alias"), "{reference}");
        let key = record
            .testing_review_fingerprint()
            .expect("held forward has a fingerprint");
        assert!(
            record.answers_forward_decision("alias", &key),
            "{reference}: approval for the bound destination does not answer"
        );
    }
    // The approval for the bound destination releases both
    // held forwards on the next live run.
    for reference in ["obs:1002", "obs:1003"] {
        let key = queue
            .reviews()
            .iter()
            .find(|record| record.reference == reference)
            .and_then(|record| record.testing_review_fingerprint())
            .expect("held forward has a fingerprint");
        queue
            .record_handoff_decision(
                "alias",
                HandoffDecision::new(&key, "approve", "tom", None, None),
                &dry,
            )
            .expect("record approval");
    }
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, false)
        .expect("submitter run");
    assert_eq!(report.forwards_filed, 2, "{report:?}");
}

#[test]
fn legacy_forward_refusal_survives_reload_and_graduation_until_reviewed() {
    for destination in ["foo", "alias"] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let mut entry = stamped_entry_for(destination);
        entry.testing_graduated = true;
        queue.add(entry, DedupChecks::none(), &live()).unwrap();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        record.testing_held = true;
        let old = format!("testing-review:{}", record.forward_fingerprint());
        record.testing_review_decision =
            Some(HandoffDecision::new(&old, "approve", "tom", None, None));
        assert!(!record.testing_review_approved());
        record.testing_review_decision =
            Some(HandoffDecision::new(&old, "rework", "tom", None, None));
        queue.reviews_mut().push(record);
        queue.save(&live()).unwrap();
        drop(queue);
        let saved = std::fs::read_to_string(path).unwrap();
        assert!(saved.contains(&old));
        assert!(!saved.contains("testing_factory_package"));
        let mut queue = Queue::open(path).unwrap();
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        gateway.devel_project_by_key.insert(
            destination.into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        forward_factory_spec(&mut gateway, destination);
        gateway.source_files_by_key.insert(
            (FACTORY_PROJECT.into(), destination.into()),
            BTreeMap::from([(
                format!("{destination}.spec"),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            )]),
        );
        let cfg = config(Some(10));
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
        assert_eq!(report.forwards_held, 1);
        assert!(gateway.file_forward_payloads.borrow().is_empty());
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        assert!(queue.reviews()[0].testing_review_declined());
        let current = queue.reviews()[0].testing_review_fingerprint().unwrap();
        assert_ne!(old, current);
        queue
            .record_handoff_decision(
                destination,
                HandoffDecision::new(&current, "approve", "tom", None, None),
                &live(),
            )
            .unwrap();
        assert!(queue.reviews()[0].testing_review_approved());
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_filed, 1);
    }
}

#[test]
fn testing_graduated_forward_with_declined_forward_stays_held() {
    // Graduation never overrides an explicit NO on the
    // current forward — a declined forward stays held even
    // for a graduated package, the same carve-out as the
    // direct leg.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("add entry");
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    record.signal_snapshot = Some(serde_json::json!({}));
    record.testing_held = true;
    let fingerprint = record
        .testing_review_fingerprint()
        .expect("held forward has a fingerprint");
    record.testing_review_decision = Some(HandoffDecision::new(
        &fingerprint,
        "rework the forward",
        "tom",
        None,
        None,
    ));
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        true,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_held, 1);
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "held");
}

#[test]
fn testing_graduated_forward_with_capitalized_approve_is_not_declined() {
    // The forward declined mirror folds case like the
    // direct leg — a capitalized "Approve" is an approval
    // attempt, not a refusal, so graduation releases the
    // forward instead of holding it over a decline.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("add entry");
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    record.signal_snapshot = Some(serde_json::json!({}));
    record.testing_held = true;
    let fingerprint = record
        .testing_review_fingerprint()
        .expect("held forward has a fingerprint");
    record.testing_review_decision = Some(HandoffDecision::new(
        &fingerprint,
        "Approve",
        "tom",
        None,
        None,
    ));
    queue.reviews_mut().push(record);
    let gateway = forward_filing_gateway();
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        true,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_held, 0);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "filed");
}

#[test]
fn testing_graduated_held_forward_files_in_a_live_run() {
    // A forward held in an earlier testing run is
    // released by graduation on a later live run — the sticky
    // skip consults the package entry, like the direct hold.
    let dry = live();
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("add entry");
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    record.signal_snapshot = Some(serde_json::json!({}));
    record.testing_held = true;
    queue.reviews_mut().push(record);
    let gateway = forward_filing_gateway();
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_held, 0);
    assert_eq!(report.forwards_filed, 1);
}

#[test]
fn marked_entry_stays_held_in_a_live_run() {
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.mark_testing_for("foo", "", &dry).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    // Testing off: the mark alone holds the filing.
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_some());
    assert!(entry.testing);
    // A second live run holds it again: a held filing never
    // files itself.
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_some());
    assert!(entry.testing);
}

#[test]
fn direct_submit_duplicate_drops_and_escalates() {
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::AlreadyExists,
        "a submit request already exists for foo",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    // An escalation is not a skip.
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.escalated, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
}

#[test]
fn direct_mapping_auth_failure_holds_forwards_across_restart() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(entry, DedupChecks::none(), &live()).unwrap();
    record_go_verdict(&mut queue, "foo", &tree, &live());
    queue
        .record_pending_filing("foo", submit_filing(tree), &live())
        .unwrap();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    let mut refused = record.clone();
    refused.reference = "obs:1002".into();
    refused.testing_held = true;
    refused.bind_testing_destination("foo");
    let key = refused.testing_review_fingerprint().unwrap();
    let decision = HandoffDecision::new(&key, "rework", "tom", None, None);
    refused.testing_review_decision = Some(decision.clone());
    queue.reviews_mut().push(record);
    queue.reviews_mut().push(refused);
    queue.save(&live()).unwrap();
    let cfg = config(Some(10));
    let mut gateway = forward_filing_gateway();
    gateway.factory_packages_for_devel = Err(GeectlError::new(ErrorKind::AuthFailed, "401"));
    let err =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    assert_eq!(gateway.devel_project_calls.borrow().as_slice(), ["foo"]);
    assert_eq!(gateway.factory_packages_for_devel_calls.get(), 1);
    assert!(gateway.file_forward_payloads().is_empty());
    drop(queue);
    let noted = crate::error::take_auth_rejection();
    let mut queue = Queue::open(path).unwrap();
    let saved = queue.reviews()[0].clone();
    let gateway = forward_filing_gateway();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_held, 2, "{:?}", report.outcomes);
    assert!(gateway.file_forward_payloads().is_empty());
    assert!(noted.is_some());
    assert!(saved.testing_mapping_hold);
    assert!(saved.testing_factory_package.is_none());
    assert!(saved.testing_review_fingerprint().is_none());
    assert!(queue.reviews()[0].testing_review_fingerprint().is_some());
    assert_eq!(
        queue.reviews()[1].testing_review_decision.as_ref(),
        Some(&decision)
    );
    assert!(queue.reviews()[1].testing_review_declined());
}

#[test]
fn direct_submit_auth_stops_the_run() {
    // An auth failure stops the run with an error: the filing
    // stays for the next cycle, and a later filing is never
    // attempted.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect_err("an auth failure must fail the run");
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    assert!(
        err.to_string().contains("OBS"),
        "the error names the forge: {err}"
    );
    assert!(
        err.to_string().contains("refresh"),
        "the error names the remediation: {err}"
    );
    for package in ["foo", "bar"] {
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == package)
            .expect("entry");
        assert!(entry.pending_filing.is_some(), "{package} filing kept");
        assert_eq!(entry.status, "pending");
    }
}

#[test]
fn direct_maintenance_gitea_unrelated_409_retries() {
    // A generic 409 with no evidence of an open pull request is
    // a retryable failure, not a duplicate: the filing is
    // kept and retried after an hour instead of escalated.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    pin_gitea_builds(&mut gateway);
    gateway.file_maintenance_update = Err(GeectlError::new(
        ErrorKind::AlreadyExists,
        "quota exceeded for pool/foo",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.escalated, 0);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    let filing = entry.pending_filing.as_ref().expect("filing kept");
    assert!(filing.retry_after.is_some());
    assert_eq!(entry.status, "pending");
}

#[test]
fn direct_maintenance_gitea_duplicate_drops_and_escalates() {
    // A 409 from the Gitea create is the open-PR dedup refusal:
    // drop the filing and escalate, as on the submit arm.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    pin_gitea_builds(&mut gateway);
    gateway.file_maintenance_update = Err(GeectlError::new(
        ErrorKind::AlreadyExists,
        "https://src.opensuse.org/api/v1/repos/pool/foo/pulls returned 409: a pull request already exists for scarabeus_iv:foo-leap-16.0",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    // An escalation is not a skip.
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.escalated, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
}

#[test]
fn direct_maintenance_transient_error_retries() {
    // A transient filing failure keeps the filing and retries
    // after an hour — the matcher keys on the dedup wording,
    // not on the kind alone, so a non-duplicate InvalidInput
    // would retry the same way.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    pin_gitea_builds(&mut gateway);
    gateway.file_maintenance_update =
        Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    let filing = entry.pending_filing.as_ref().expect("filing kept");
    assert!(filing.retry_after.is_some());
    assert_eq!(entry.status, "pending");
}

#[test]
fn ambiguous_maintenance_post_keeps_action_intent_unresolved() {
    // A transport error after the filing POST may have
    // landed server-side; the durable intent must survive
    // unresolved until exact reconciliation, not be cleared
    // as "nothing landed".
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    pin_gitea_builds(&mut gateway);
    gateway.file_maintenance_update =
        Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(
        entry.action_intent.is_some(),
        "ambiguous POST cleared the durable filing intent"
    );
}

#[test]
fn ambiguous_submit_residue_adopts_exact_open_without_repost() {
    // Cycle 1: the POST fails ambiguously, intent retained.
    // Cycle 2: residue reconciliation finds the exact open
    // request and adopts it as filed — no second POST.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.acting_login = Some("alice".to_string());
    gateway.file_submit = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert!(queue.find("foo").expect("entry").action_intent.is_some());
    // Expire the retry backoff; the intent stands.
    let mut filing = submit_filing(tree);
    filing.retry_after = Some("1".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("re-record filing");
    assert!(queue.find("foo").expect("entry").action_intent.is_some());
    gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
    gateway.show_request = Ok(exact_open_submit_request("1407813"));
    gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    // The retained intent is a plain filing intent, so the
    // adoption files clean: no foreign-duplicate escalation
    // rides it.
    assert_eq!(report.escalated, 0, "{:?}", report.outcomes);
    assert_eq!(report.outcomes[0].outcome, "filed");
    assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
    assert_ne!(entry.status, "escalated");
    assert!(entry.action_intent.is_none());
}

#[test]
fn ambiguous_submit_residue_without_exact_open_escalates_without_repost() {
    // No exact open request stands: a landed-then-closed
    // request cannot be ruled out, so the residue escalates
    // for a human instead of clearing the intent and
    // re-POSTing a possible duplicate.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.acting_login = Some("alice".to_string());
    gateway.file_submit = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    let mut filing = submit_filing(tree);
    filing.retry_after = Some("1".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("re-record filing");
    gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert!(
        report.outcomes[0]
            .reason
            .contains("unreconciled action intent"),
        "{}",
        report.outcomes[0].reason
    );
    assert!(queue.find("foo").expect("entry").sr_id.is_none());
}

#[test]
fn filed_foreign_submit_records_exact_id_and_escalates() {
    // The submit filed next to a foreign duplicate: the exact
    // filed id records (sr_id, cap count) and the entry
    // escalates for a human to decline one of the two.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.acting_login = Some("alice".to_string());
    gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
    gateway.show_request = Ok(exact_open_submit_request("1407813"));
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed submit request 1407813: duplicates foreign open submit request 1407000 for the same hop; the duplicate stands, do not retry",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.status, "escalated");
    assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
    assert!(entry.action_intent.is_none());
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn filed_foreign_lookup_miss_persists_duplicate_until_adoption_escalates() {
    // Cycle 1: filed-foreign, exact lookup misses. The
    // retained intent must carry the foreign-duplicate
    // condition, not a generic unresolved marker. Cycle 2:
    // one exact request is visible; adoption records the id
    // and escalates for the duplicate instead of filing
    // clean.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.acting_login = Some("alice".to_string());
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed submit request 1407813: duplicates foreign open submit request 1407000 for the same hop; the duplicate stands, do not retry",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    let intent = queue
        .find("foo")
        .expect("entry")
        .action_intent
        .clone()
        .expect("intent retained");
    assert!(
        intent.contains("foreign duplicate"),
        "intent carries the duplicate condition: {intent}"
    );
    let mut filing = submit_filing(tree);
    filing.retry_after = Some("1".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("re-record filing");
    gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
    gateway.show_request = Ok(exact_open_submit_request("1407813"));
    gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
    assert!(
        report.outcomes[0].reason.contains("foreign duplicate"),
        "{}",
        report.outcomes[0].reason
    );
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.status, "escalated");
    assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
    assert_eq!(queue.srs_filed_today(), 1);
    assert!(
        queue
            .outcomes
            .obs_submits
            .iter()
            .any(|row| row.id == "1407813"),
        "outcomes ledger records the landed SR"
    );
}

#[test]
fn filed_foreign_lookup_auth_retains_marked_intent() {
    // The auth error is from the lookup after a known
    // filing, not a refused POST: stop for auth while
    // retaining the durable marker.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.acting_login = Some("alice".to_string());
    gateway.open_requests_for_package =
        Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed submit request 1407813: duplicates foreign open submit request 1407000 for the same hop; the duplicate stands, do not retry",
    ));
    let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect_err("auth stops the run");
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    let intent = queue
        .find("foo")
        .expect("entry")
        .action_intent
        .clone()
        .expect("intent retained through auth stop");
    assert!(intent.contains("foreign duplicate"), "{intent}");
}

#[test]
fn residue_reconcile_read_failure_preserves_streak_and_attempt() {
    // Read-only reconciliation failure before any new POST:
    // the validator-refusal streak stands and the fresh
    // lock attempt is restored.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let mut filing = submit_filing(tree);
    filing.validator_refusal_rule = Some("version-downgrade".to_string());
    filing.validator_refusal_count = 2;
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    queue
        .lock_entry("foo", "submitter", now_unix(), &dry)
        .unwrap();
    queue
        .record_action_intent("foo", "file SR for foo", &dry)
        .unwrap();
    queue.unlock_entry("foo", &dry).unwrap();
    let attempts_before = queue.find("foo").expect("entry").attempts;
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.acting_login = Some("alice".to_string());
    gateway.open_requests_for_package =
        Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.escalated, 0, "{:?}", report.outcomes);
    let entry = queue.find("foo").expect("entry");
    assert!(entry.action_intent.is_some(), "intent retained");
    assert_eq!(entry.attempts, attempts_before, "fresh attempt restored");
    let filing = entry.pending_filing.as_ref().expect("filing kept");
    assert_eq!(filing.validator_refusal_count, 2, "streak preserved");
    assert_eq!(
        filing.validator_refusal_rule.as_deref(),
        Some("version-downgrade")
    );
}

#[test]
fn post_failure_ambiguous_kinds_retain_intent() {
    // Every kind that can surface after the POST may have
    // landed — transport, timeout, 5xx, redirect, internal,
    // TLS, and the response-side kinds (an unreadable or
    // oversized response, a post-create search refusal) —
    // is ambiguous: the intent stays unresolved. Proven
    // refusals clear it. A validator refusal proves nothing
    // landed whatever kind carries it.
    for kind in [
        ErrorKind::NetworkError,
        ErrorKind::Timeout,
        ErrorKind::ServerError,
        ErrorKind::Redirect,
        ErrorKind::InternalError,
        ErrorKind::TlsError,
        ErrorKind::ContentTooLarge,
        ErrorKind::UndecodableContent,
        ErrorKind::UnsupportedContentEncoding,
        ErrorKind::ResultLimitExceeded,
        ErrorKind::SearchTooBroad,
        ErrorKind::FiledUncheckedHead,
    ] {
        let err = FilingError::from_error(GeectlError::new(kind, "post failed"));
        assert!(post_failure_ambiguous(&err), "{kind:?} must be ambiguous");
    }
    for kind in [
        ErrorKind::InvalidInput,
        ErrorKind::AuthFailed,
        ErrorKind::AlreadyExists,
        ErrorKind::RateLimited,
        ErrorKind::NotFound,
        ErrorKind::ValidationFailed,
        ErrorKind::ConfigError,
        ErrorKind::MissingCredentials,
        ErrorKind::CredentialsNotForwarded,
        ErrorKind::UnsupportedFlagForBackend,
    ] {
        let err = FilingError::from_error(GeectlError::new(kind, "post refused"));
        assert!(!post_failure_ambiguous(&err), "{kind:?} must be a refusal");
    }
    let mut err = FilingError::from_error(GeectlError::new(ErrorKind::ServerError, "validator"));
    err = FilingError::refusal(err.error, Some("version-downgrade".into()));
    assert!(!post_failure_ambiguous(&err));
}

#[test]
fn filed_foreign_submit_ambiguous_exact_records_one_id_and_escalates() {
    // The submit filed next to a foreign duplicate and two
    // exact open requests stand: which one this POST landed
    // is undecidable, but one filing landed, so one exact id
    // records (sr_id, cap count) and the escalation names
    // every exact id for the human declining the duplicates.
    // Escalating with no id would lose the cap count.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.acting_login = Some("alice".to_string());
    gateway.open_requests_for_package = Ok(vec!["1407814".to_string(), "1407813".to_string()]);
    gateway.show_request_by_id.insert(
        "1407813".to_string(),
        Ok(exact_open_submit_request("1407813")),
    );
    gateway.show_request_by_id.insert(
        "1407814".to_string(),
        Ok(exact_open_submit_request("1407814")),
    );
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed submit request 1407814: duplicates foreign open submit request 1407000 for the same hop; the duplicate stands, do not retry",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
    assert!(
        report.outcomes[0].reason.contains("1407813")
            && report.outcomes[0].reason.contains("1407814"),
        "{}",
        report.outcomes[0].reason
    );
    // Honest recording wording: the geectl error names
    // 1407814 as the filed request, so the reason must not
    // assert the recorded 1407813 is the one this filing
    // landed as — it records one exact id, undecidably.
    assert!(
        report.outcomes[0]
            .reason
            .contains("recording 1407813 as filed")
            && !report.outcomes[0].reason.contains("filed as 1407813"),
        "{}",
        report.outcomes[0].reason
    );
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.status, "escalated");
    assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
    assert!(entry.action_intent.is_none());
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn ambiguous_submit_residue_multiple_exact_records_one_id_and_escalates() {
    // Residue intent with multiple exact open requests: one
    // of them is the possibly-landed POST, so one exact id
    // records for the cap and the escalation names the
    // intent and every exact id instead of consuming the
    // intent with no filed evidence.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.acting_login = Some("alice".to_string());
    gateway.file_submit = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert!(queue.find("foo").expect("entry").action_intent.is_some());
    let mut filing = submit_filing(tree);
    filing.retry_after = Some("1".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("re-record filing");
    gateway.open_requests_for_package = Ok(vec!["1407814".to_string(), "1407813".to_string()]);
    gateway.show_request_by_id.insert(
        "1407813".to_string(),
        Ok(exact_open_submit_request("1407813")),
    );
    gateway.show_request_by_id.insert(
        "1407814".to_string(),
        Ok(exact_open_submit_request("1407814")),
    );
    gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
    assert!(
        report.outcomes[0].reason.contains("1407813")
            && report.outcomes[0].reason.contains("1407814")
            && report.outcomes[0].reason.contains("unreconciled intent"),
        "{}",
        report.outcomes[0].reason
    );
    let entry = queue.find("foo").expect("entry");
    assert_eq!(entry.status, "escalated");
    assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
    assert!(entry.action_intent.is_none());
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn ambiguous_maintenance_residue_escalates_without_adopting_a_lookalike() {
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree.clone()), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    gateway.acting_login = Some("alice".to_string());
    pin_gitea_builds(&mut gateway);
    gateway.file_maintenance_update =
        Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert!(queue.find("foo").expect("entry").action_intent.is_some());
    let mut filing = maintenance_gitea_filing(tree);
    filing.retry_after = Some("1".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("re-record filing");
    gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
        reference: geectl::pull_request::PullRequestRef::Obs(9999999),
        superseded: Vec::new(),
        warnings: Vec::new(),
        validator_findings: Vec::new(),
        validator_skipped: Vec::new(),
        provenance: None,
        freshness: None,
    }));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    // The Gitea arm has no exact pull-request lookup, so
    // the residue is never adopted or recorded as filed:
    // it escalates for a human instead of re-posting into
    // the head-branch dedup blind.
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert_eq!(report.outcomes[0].sr_id, None);
    assert!(
        report.outcomes[0]
            .reason
            .contains("unreconciled action intent"),
        "{}",
        report.outcomes[0].reason
    );
    assert_eq!(queue.find("foo").expect("entry").status, "escalated");
}

#[test]
fn ambiguous_maintenance_residue_escalates_despite_dead_search() {
    // The Gitea arm has no exact pull-request lookup, so
    // no search outcome can change the answer: a missing
    // acting login, a failed search, or an empty search
    // must not defer the residue forever.
    for (login, search) in [
        (
            None,
            Err(GeectlError::new(ErrorKind::NetworkError, "search down")),
        ),
        (
            Some("alice".to_string()),
            Err(GeectlError::new(ErrorKind::NetworkError, "search down")),
        ),
        (Some("alice".to_string()), Ok(Vec::new())),
    ] {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree.clone()), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        pin_gitea_builds(&mut gateway);
        gateway.file_maintenance_update =
            Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert!(queue.find("foo").expect("entry").action_intent.is_some());
        let mut filing = maintenance_gitea_filing(tree);
        filing.retry_after = Some("1".to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("re-record filing");
        gateway.acting_login = login;
        gateway.search_requests = search;
        gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
            reference: geectl::pull_request::PullRequestRef::Obs(9999999),
            superseded: Vec::new(),
            warnings: Vec::new(),
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
            provenance: None,
            freshness: None,
        }));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert_eq!(report.outcomes[0].sr_id, None);
        let reason = &report.outcomes[0].reason;
        assert!(reason.contains("unreconciled action intent"), "{reason}");
        assert!(!reason.contains("no exact open request stands"), "{reason}");
        assert_eq!(queue.find("foo").expect("entry").status, "escalated");
    }
}

#[test]
fn filed_foreign_maintenance_escalates_despite_dead_search() {
    // The pull request filed beside a foreign duplicate:
    // the Gitea arm records no exact id, so the escalation
    // is immediate — a dead search or missing login must
    // not defer it.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    gateway.acting_login = None;
    pin_gitea_builds(&mut gateway);
    gateway.search_requests = Err(GeectlError::new(ErrorKind::NetworkError, "search down"));
    gateway.file_maintenance_update = Err(GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed maintenance pull request pool/foo#7: duplicates foreign open pull request pool/foo#5; the duplicate stands, do not retry",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert_eq!(report.outcomes[0].sr_id, None);
    let reason = &report.outcomes[0].reason;
    assert!(reason.contains("foreign duplicate"), "{reason}");
    assert_eq!(queue.find("foo").expect("entry").status, "escalated");
}

#[test]
fn exact_forward_without_acting_login_is_not_adopted() {
    // Identity fail-closed, the forward sibling: with no
    // acting login a foreign creator's exact forward is
    // never adopted, and the lookup refuses before
    // searching.
    for login in [None, Some("  ".to_string())] {
        let mut gateway = forward_filing_gateway();
        gateway.acting_login = login;
        gateway.search_requests = Ok(vec![forward_request_xml(
            "1005",
            "new",
            "mallory",
            "Forwarded request #1001 from alice\n\nUpdate foo to 2.0",
        )]);
        let candidate = refusal_candidate();
        let err = match exact_forward(
            &gateway,
            &candidate,
            "foo",
            "Forwarded request #1001 from alice\n\nUpdate foo to 2.0",
            &[RequestState::New, RequestState::Review],
            crate::test_support::TEST_SOURCE_SRCMD5,
        ) {
            Ok(_) => panic!("loginless exact forward must not adopt"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("no acting OBS identity"), "{err}");
    }
}

#[test]
fn forward_ambiguous_post_retains_intent_proven_refusal_clears() {
    let dry = live();
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let candidate = refusal_candidate();
    // Ambiguous: intent retained unresolved.
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.file_forward = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
    let record = queue.find_review("default", "obs:1001").expect("record");
    assert_eq!(
        record.pending_action_intent.as_deref(),
        Some("file forward for foo"),
        "ambiguous forward POST cleared the durable intent"
    );
    // Proven refusal: intent clears.
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let gateway = refusing_forward_gateway();
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
    let record = queue.find_review("default", "obs:1001").expect("record");
    assert!(record.pending_action_intent.is_none());
}

#[test]
fn forward_filed_foreign_miss_persists_duplicate_until_reconcile_escalates() {
    let dry = live();
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let candidate = refusal_candidate();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.file_forward = Err(GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
    ));
    gateway.search_requests = Ok(Vec::new());
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
    let intent = queue
        .find_review("default", "obs:1001")
        .expect("record")
        .pending_action_intent
        .clone()
        .expect("intent retained");
    assert!(intent.contains("foreign duplicate"), "{intent}");
    // Later live evaluation: one exact MineOpen forward.
    // Adoption records the id and escalates for the
    // duplicate instead of a normal reconciliation.
    let mut gateway = forward_filing_gateway();
    gateway.open_requests_for_package = Ok(vec!["1005".to_string()]);
    gateway
        .show_request_by_id
        .insert("1005".to_string(), Ok(exact_forward_request("1005", "new")));
    gateway.search_requests = Ok(vec![exact_forward_request("1005", "new")]);
    let outcome =
        evaluate_forward_for_record(&mut queue, &gateway, &config(Some(10)), &candidate, &dry)
            .expect("forward evaluation");
    let ForwardOutcome::Escalated(reason) = outcome else {
        panic!("marked reconcile escalates");
    };
    assert!(reason.contains("foreign duplicate"), "{reason}");
    assert!(reason.contains("1005"), "{reason}");
    let record = queue.find_review("default", "obs:1001").expect("record");
    assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn forward_unprovable_pin_escalates_instead_of_deferring() {
    // A deterministic unprovable pin (no binding revision, a
    // git SHA, an unparsable binding, a floating expansion)
    // can never reconcile on retry: like build_forward_payload's
    // Fatal arm it escalates, naming the intent and noting
    // the pin is re-derived from the current binding.
    for (binding, floats) in [
        (None, false),
        (
            Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            false,
        ),
        (Some("not a revision!!".to_string()), false),
        (Some("1".to_string()), true),
    ] {
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.pending_action_intent = Some("file forward for foo".to_string());
        queue.reviews_mut().push(record);
        let mut candidate = refusal_candidate();
        candidate.binding_head = binding.clone();
        let mut gateway = forward_filing_gateway();
        gateway.source_expansion_floats = floats;
        gateway.open_requests_for_package = Ok(vec!["1005".to_string()]);
        gateway
            .show_request_by_id
            .insert("1005".to_string(), Ok(exact_forward_request("1005", "new")));
        gateway.search_requests = Ok(vec![exact_forward_request("1005", "new")]);
        let outcome =
            evaluate_forward_for_record(&mut queue, &gateway, &config(Some(10)), &candidate, &dry)
                .expect("forward evaluation");
        let ForwardOutcome::Escalated(reason) = outcome else {
            panic!("binding {binding:?} floats {floats}: unprovable pin must escalate");
        };
        assert!(reason.contains("cannot judge an exact forward"), "{reason}");
        assert!(reason.contains("unreconciled action intent"), "{reason}");
        assert!(reason.contains("re-derived from the current"), "{reason}");
    }
}

#[test]
fn forward_post_auth_clears_intent_lookup_auth_retains_marked() {
    let dry = live();
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let candidate = refusal_candidate();
    // Definite POST auth rejection: proven refusal, clear.
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.file_forward = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let err = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .err()
    .expect("auth stops");
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    assert!(
        queue
            .find_review("default", "obs:1001")
            .expect("record")
            .pending_action_intent
            .is_none(),
        "POST auth refusal clears the forward intent"
    );
    // Auth during the post-filing exact lookup: retain marked.
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.file_forward = Err(GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
    ));
    gateway.search_requests = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let err = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .err()
    .expect("auth stops");
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    let intent = queue
        .find_review("default", "obs:1001")
        .expect("record")
        .pending_action_intent
        .clone()
        .expect("intent retained");
    assert!(intent.contains("foreign duplicate"), "{intent}");
}

#[test]
fn forward_with_foreign_intent_defers_without_erasing_it() {
    let dry = live();
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let candidate = refusal_candidate();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.pending_action_intent = Some("follow-up write on obs:1001".to_string());
    queue.reviews_mut().push(record);
    let gateway = forward_filing_gateway();
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward call");
    assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
    assert!(gateway.file_forward_payloads().is_empty(), "no POST");
    assert_eq!(
        queue
            .find_review("default", "obs:1001")
            .expect("record")
            .pending_action_intent
            .as_deref(),
        Some("follow-up write on obs:1001")
    );
}

#[test]
fn exact_forward_rejects_an_old_revision_lookalike() {
    // Otherwise exact, but pinning an older tree (or no
    // revision): never adopted as this filing. The correct
    // pin adopts, and ambiguity counts only correct pins.
    let candidate = refusal_candidate();
    let description = "Forwarded request #1001 from alice\n\nUpdate foo to 2.0";
    let pin = crate::test_support::TEST_SOURCE_SRCMD5;
    let varied = |id: &str, rev: Option<&str>| {
        let mut request = exact_forward_request(id, "new");
        if let RequestAction::Submit { source_rev, .. } = &mut request.actions[0] {
            *source_rev = rev.map(str::to_string);
        }
        request
    };
    for (label, requests, adopted) in [
        (
            "old revision",
            vec![varied("1005", Some("oldrev123"))],
            None,
        ),
        ("unpinned", vec![varied("1005", None)], None),
        ("correct pin", vec![varied("1005", Some(pin))], Some("1005")),
        (
            "old beside correct",
            vec![varied("1006", Some("oldrev123")), varied("1005", Some(pin))],
            Some("1005"),
        ),
    ] {
        let mut gateway = forward_filing_gateway();
        gateway.search_requests = Ok(requests);
        let exact = exact_forward(
            &gateway,
            &candidate,
            "foo",
            description,
            &[RequestState::New, RequestState::Review],
            pin,
        )
        .expect("exact read");
        match adopted {
            Some(id) => assert!(
                matches!(&exact, ExactOpenSr::Adopted(found) if found == id),
                "{label}: {exact:?}"
            ),
            None => assert!(matches!(exact, ExactOpenSr::None), "{label}: {exact:?}"),
        }
    }
}

#[test]
fn exact_forward_rejects_multi_action_branch_and_metadata() {
    let dry = live();
    let candidate = refusal_candidate();
    let description = "Forwarded request #1001 from alice\n\nUpdate foo to 2.0";
    for (label, xml) in [
        (
            "multi-action",
            format!(
                r#"<request id="1005" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <action type="submit">
<source project="devel:languages:python" package="bar" />
<target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>{description}</description>
</request>"#
            ),
        ),
        (
            "branch source",
            format!(
                r#"<request id="1005" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>{description}</description>
</request>"#
            ),
        ),
        (
            "cleanup option",
            format!(
                r#"<request id="1005" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
<target project="openSUSE:Factory" package="foo" />
<options><sourceupdate>cleanup</sourceupdate></options>
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>{description}</description>
</request>"#
            ),
        ),
        (
            "title metadata",
            format!(
                r#"<request id="1005" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <title>hand shaped</title>
  <description>{description}</description>
</request>"#
            ),
        ),
    ] {
        let mut gateway = forward_filing_gateway();
        gateway.search_requests = Ok(vec![parse_request(&xml).expect("parse request")]);
        let exact = exact_forward(
            &gateway,
            &candidate,
            "foo",
            description,
            &[RequestState::New, RequestState::Review],
            crate::test_support::TEST_SOURCE_SRCMD5,
        )
        .expect("exact read");
        assert!(
            matches!(exact, ExactOpenSr::None),
            "{label} must not adopt as exact"
        );
    }
    // A search result the parser refuses surfaces as a
    // search error, never an adoption and never a proven
    // absence: the exact read propagates it.
    let mut gateway = forward_filing_gateway();
    gateway.search_requests = Err(GeectlError::new(
        ErrorKind::ServerError,
        "unexpected OBS request search response",
    ));
    let exact = exact_forward(
        &gateway,
        &candidate,
        "foo",
        description,
        &[RequestState::New, RequestState::Review],
        crate::test_support::TEST_SOURCE_SRCMD5,
    );
    assert!(exact.is_err(), "unparsable search must not adopt");
    let _ = dry;
}

/// One forward request to Factory for foo, in `state`, by
/// `creator`, carrying `description` — the exact forward the
/// ambiguous POST filed when the description is the payload's
/// (`Forwarded request #1001 from alice` over the original).
fn forward_request_xml(id: &str, state: &str, creator: &str, description: &str) -> Request {
    parse_request(&format!(
        r#"<request id="{id}" creator="{creator}">
  <action type="submit">
<source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="{state}" who="{creator}" when="2026-12-02T00:00:00" />
  <description>{description}</description>
</request>"#
    ))
    .expect("parse forward request")
}

fn exact_forward_request(id: &str, state: &str) -> Request {
    forward_request_xml(
        id,
        state,
        "alice",
        "Forwarded request #1001 from alice\n\nUpdate foo to 2.0",
    )
}

/// A queue whose forward record carries the retained intent
/// an ambiguous forward POST leaves behind.
fn intent_queue() -> Queue {
    let mut queue = test_queue();
    let mut record = forward_record();
    record.pending_action_intent = Some("file forward for foo".to_string());
    queue.reviews_mut().push(record);
    queue
}

#[test]
fn forward_filed_decision_dedup_normalizes_instance_both_sides() {
    // "" and "default" are one instance in the (instance, id)
    // key, on both sides of the dedup: a legacy empty-instance
    // decision is the default instance's filing, never a
    // wildcard matching any candidate instance, and a
    // "default" decision dedups an unlabeled candidate
    // instead of re-dating a duplicate into today's cap.
    let dry = live();
    let yesterday = (now_unix() - 86_400).to_string();
    let seed = |queue: &mut Queue, instance: &str| {
        queue.record_decision(
            DecisionRecord {
                package: "foo".to_string(),
                decision: "filed".to_string(),
                landed_id: Some("1005".to_string()),
                at: yesterday.clone(),
                instance: instance.to_string(),
            },
            &dry,
        );
    };
    // Legacy "" decision, candidate on another instance:
    // distinct (instance, id), so the decision records and
    // the cap counts it today.
    let mut queue = test_queue();
    seed(&mut queue, "");
    let mut candidate = refusal_candidate();
    candidate.instance = "other".to_string();
    stage_forward_filed(
        &mut queue,
        &candidate,
        "1005",
        ForwardFiledMark::DecisionOnly,
        None,
        &dry,
    )
    .map(|_| ())
    .expect("record decision");
    assert_eq!(queue.decisions().len(), 2, "other instance records its own");
    assert_eq!(queue.srs_filed_today(), 1, "the cap counts it today");
    // "default" decision, unlabeled candidate: the same
    // (instance, id), so nothing re-records or re-dates.
    let mut queue = test_queue();
    seed(&mut queue, "default");
    let mut candidate = refusal_candidate();
    candidate.instance = String::new();
    stage_forward_filed(
        &mut queue,
        &candidate,
        "1005",
        ForwardFiledMark::DecisionOnly,
        None,
        &dry,
    )
    .map(|_| ())
    .expect("record decision");
    assert_eq!(queue.decisions().len(), 1, "same instance dedups");
    assert_eq!(queue.srs_filed_today(), 0, "no re-dated duplicate");
    // Legacy "" decision, "default" candidate: the same
    // (instance, id) the other way round.
    let mut queue = test_queue();
    seed(&mut queue, "");
    stage_forward_filed(
        &mut queue,
        &refusal_candidate(),
        "1005",
        ForwardFiledMark::DecisionOnly,
        None,
        &dry,
    )
    .map(|_| ())
    .expect("record decision");
    assert_eq!(
        queue.decisions().len(),
        1,
        "legacy row is the default filing"
    );
    assert_eq!(queue.srs_filed_today(), 0, "no re-dated duplicate");
}

#[test]
fn forward_ambiguous_reconcile_records_exact_id_and_cap_per_verdict() {
    // The retained intent reconciles on live re-evaluation:
    // MineOpen, Forwarded and MineDeclined each prove the
    // ambiguous POST landed, so the exact forward in that
    // verdict's state records its id and the daily-cap count
    // — clearing the intent with a no-id detection loses
    // both, unlike the submit/maintenance residue arms.
    let dry = live();
    for (state, verdict) in [
        ("new", "MINE-OPEN"),
        ("accepted", "FORWARDED"),
        ("declined", "MINE-DECLINED"),
    ] {
        let mut queue = intent_queue();
        let mut gateway = forward_filing_gateway();
        let exact = exact_forward_request("1005", state);
        if state == "new" {
            gateway.open_requests_for_package = Ok(vec!["1005".to_string()]);
            gateway
                .show_request_by_id
                .insert("1005".to_string(), Ok(exact.clone()));
        }
        gateway.search_requests = Ok(vec![exact]);
        let outcome = evaluate_forward_for_record(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &refusal_candidate(),
            &dry,
        )
        .expect("forward evaluation");
        assert!(
            matches!(outcome, ForwardOutcome::Done),
            "{verdict}: nothing re-files"
        );
        assert!(
            gateway.file_forward_payloads().is_empty(),
            "{verdict}: the reconcile never re-POSTs"
        );
        let record = queue.find_review("default", "obs:1001").expect("record");
        assert_eq!(
            record.forward_verdict.as_deref(),
            Some(verdict),
            "{verdict} verdict stands"
        );
        assert!(record.self_filed, "{verdict}: self-filed marks");
        assert_eq!(
            record.self_filed_id.as_deref(),
            Some("1005"),
            "{verdict}: the exact id records"
        );
        assert!(
            record.pending_action_intent.is_none(),
            "{verdict}: the intent reconciles"
        );
        assert_eq!(queue.srs_filed_today(), 1, "{verdict}: the cap counts it");
        assert!(
            queue.decisions().iter().any(|decision| {
                decision.decision == "filed" && decision.landed_id.as_deref() == Some("1005")
            }),
            "{verdict}: the filed decision records the exact id"
        );
    }
}

#[test]
fn forward_ambiguous_reconcile_multiple_exact_records_one_and_escalates() {
    // Two exact open forwards stand after the ambiguous
    // POST: one filing landed among them, so one exact id
    // records (cap count) and the escalation names them all
    // and the intent — the submit-residue rule.
    let dry = live();
    let mut queue = intent_queue();
    let mut gateway = forward_filing_gateway();
    gateway.open_requests_for_package = Ok(vec!["1006".to_string(), "1005".to_string()]);
    for id in ["1005", "1006"] {
        gateway
            .show_request_by_id
            .insert(id.to_string(), Ok(exact_forward_request(id, "new")));
    }
    gateway.search_requests = Ok(vec![
        exact_forward_request("1006", "new"),
        exact_forward_request("1005", "new"),
    ]);
    let outcome = evaluate_forward_for_record(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &refusal_candidate(),
        &dry,
    )
    .expect("forward evaluation");
    let ForwardOutcome::Escalated(reason) = outcome else {
        panic!("multiple exact forwards escalate");
    };
    assert!(
        reason.contains("1005") && reason.contains("1006"),
        "the escalation names every exact forward: {reason}"
    );
    assert!(
        reason.contains("recording 1005 as filed"),
        "honest recording wording: {reason}"
    );
    assert!(
        reason.contains("file forward for foo"),
        "the escalation names the intent: {reason}"
    );
    let record = queue.find_review("default", "obs:1001").expect("record");
    assert_eq!(record.status, "escalated");
    assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
    assert!(record.pending_action_intent.is_none());
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn forward_ambiguous_reconcile_no_exact_claims_no_id() {
    // No exact forward stands: the verdict's forward is not
    // this filing (a foreign accepted forward, an own open
    // forward under another description), so the intent
    // clears on the detection with no id and no cap count —
    // never claim another filing as ours.
    let dry = live();
    for (state, verdict, request) in [
        (
            "accepted",
            "FORWARDED",
            forward_request_xml(
                "1005",
                "accepted",
                "bob",
                "Forwarded request #1001 from alice\n\nUpdate foo to 2.0",
            ),
        ),
        (
            "new",
            "MINE-OPEN",
            forward_request_xml("1005", "new", "alice", "Forward foo by hand"),
        ),
    ] {
        let mut queue = intent_queue();
        let mut gateway = forward_filing_gateway();
        if state == "new" {
            gateway.open_requests_for_package = Ok(vec!["1005".to_string()]);
            gateway
                .show_request_by_id
                .insert("1005".to_string(), Ok(request.clone()));
        }
        gateway.search_requests = Ok(vec![request]);
        let outcome = evaluate_forward_for_record(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &refusal_candidate(),
            &dry,
        )
        .expect("forward evaluation");
        assert!(matches!(outcome, ForwardOutcome::Done), "{verdict}");
        let record = queue.find_review("default", "obs:1001").expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some(verdict));
        assert_eq!(record.self_filed_id, None, "{verdict}: no id claimed");
        assert!(record.pending_action_intent.is_none(), "{verdict}");
        assert_eq!(queue.srs_filed_today(), 0, "{verdict}: no cap claimed");
    }
}

#[test]
fn forward_ambiguous_reconcile_in_factory_exact_declined_records() {
    // IN-FACTORY masks an unfixed own decline: Factory holds
    // current files, whoever landed them — but the exact
    // declined forward proves our ambiguous POST landed, so
    // its id and cap count record before the intent clears.
    let dry = live();
    let mut queue = intent_queue();
    let mut gateway = forward_filing_gateway();
    forward_factory_spec_at(&mut gateway, "foo", "2.0");
    gateway.search_requests = Ok(vec![exact_forward_request("1005", "declined")]);
    let outcome = evaluate_forward_for_record(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &refusal_candidate(),
        &dry,
    )
    .expect("forward evaluation");
    assert!(matches!(outcome, ForwardOutcome::Done));
    let record = queue.find_review("default", "obs:1001").expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("IN-FACTORY"));
    assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
    assert!(record.pending_action_intent.is_none());
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn forward_ambiguous_reconcile_ask_exact_records_before_escalating() {
    // An Ask verdict consumes the intent in the escalation:
    // a foreign open forward asks MAINTAINERS over a fixed
    // exact decline, and the exact id and cap count record
    // before the escalation consumes the intent.
    let dry = live();
    let mut queue = intent_queue();
    let mut gateway = forward_filing_gateway();
    gateway.open_requests_for_package = Ok(vec!["1006".to_string()]);
    gateway.show_request_by_id.insert(
        "1006".to_string(),
        Ok(forward_request_xml(
            "1006",
            "new",
            "bob",
            "Forward foo by hand",
        )),
    );
    let mut declined = exact_forward_request("1005", "declined");
    for action in &mut declined.actions {
        if let RequestAction::Submit { source_rev, .. } = action {
            *source_rev = Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string());
        }
    }
    gateway.search_requests = Ok(vec![declined]);
    gateway.source_revision_carries_current = Ok(false);
    let outcome = evaluate_forward_for_record(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &refusal_candidate(),
        &dry,
    )
    .expect("forward evaluation");
    let ForwardOutcome::Asked(reason) = outcome else {
        panic!("the foreign open forward asks");
    };
    assert!(
        reason.contains("1005") && reason.contains("file forward for foo"),
        "the escalation names the exact id and the intent: {reason}"
    );
    let record = queue.find_review("default", "obs:1001").expect("record");
    assert_eq!(record.status, "escalated");
    assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
    assert!(record.pending_action_intent.is_none());
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn forward_ambiguous_reconcile_due_exact_declined_counts_beside_refile() {
    // A fixed exact decline folds to DUE and the forward
    // re-files the changed tree: the landed declined filing
    // counts beside the new one — clearing the retained
    // intent for the re-POST must not lose its cap count.
    let dry = live();
    let mut queue = intent_queue();
    let mut gateway = forward_filing_gateway();
    let mut declined = exact_forward_request("1005", "declined");
    for action in &mut declined.actions {
        if let RequestAction::Submit { source_rev, .. } = action {
            *source_rev = Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string());
        }
    }
    gateway.search_requests = Ok(vec![declined]);
    gateway.source_revision_carries_current = Ok(false);
    let outcome = evaluate_forward_for_record(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &refusal_candidate(),
        &dry,
    )
    .expect("forward evaluation");
    assert!(
        matches!(&outcome, ForwardOutcome::Filed(id) if id == "1400001"),
        "the changed tree re-files"
    );
    let record = queue.find_review("default", "obs:1001").expect("record");
    assert_eq!(record.self_filed_id.as_deref(), Some("1400001"));
    assert!(record.pending_action_intent.is_none());
    assert_eq!(
        queue.srs_filed_today(),
        2,
        "the declined exact filing and the re-file both count"
    );
}

#[test]
fn direct_submit_unparsable_cve_drops_and_escalates() {
    // An unparsable CVE fails the filing instead of vanishing
    // from the filed SR: the filing is dropped and escalated.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let mut filing = submit_filing(tree);
    filing.cves = vec!["CVE-2026-12345".to_string(), "not-a-cve".to_string()];
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    // An escalation is not a skip.
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.escalated, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
    assert!(
        entry
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("unparsable CVE"),
        "escalation names the bad CVE: {:?}",
        entry.escalation_reason
    );
}

#[test]
fn direct_maintenance_gitea_dry_run_plans() {
    // Dry-run never records a pool stamp, so the pool-gate
    // re-check is skipped: the filing reports Planned, not
    // Stale.
    let live_dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &live_dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    gateway.file_maintenance_update = Ok(None);
    pin_gitea_builds(&mut gateway);
    let dry = DryRun::new(true);
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_planned, 1);
    assert_eq!(report.direct_skipped, 0);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_some());
}

#[test]
fn direct_maintenance_gitea_auth_stops_the_run() {
    // An auth failure on the Gitea arm stops the run with an
    // error: the filing stays for the next cycle, and a later
    // filing is never attempted.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let bar = stamped_entry_for("bar");
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    gateway.source_files = Ok(gate_files());
    pin_gitea_builds(&mut gateway);
    gateway.file_maintenance_update = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect_err("an auth failure must fail the run");
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    assert!(
        err.to_string().contains("Gitea"),
        "the error names the forge: {err}"
    );
    assert!(
        err.to_string().contains("refresh"),
        "the error names the remediation: {err}"
    );
    for package in ["foo", "bar"] {
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == package)
            .expect("entry");
        assert!(entry.pending_filing.is_some(), "{package} filing kept");
        assert_eq!(entry.status, "pending");
    }
}

#[test]
fn direct_maintenance_invalid_input_retries() {
    // A non-duplicate InvalidInput is a transient failure, not
    // a duplicate: the filing is kept and retried after an hour.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_leap_entry(&mut queue);
    queue
        .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.gitea_branch_files = Ok(gate_files());
    pin_gitea_builds(&mut gateway);
    gateway.file_maintenance_update = Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "maintenance pull request failed validation: unknown field",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    let filing = entry.pending_filing.as_ref().expect("filing kept");
    assert!(filing.retry_after.is_some());
    assert_eq!(entry.status, "pending");
}

#[test]
fn direct_filed_and_escalated_record_outcomes() {
    // Filed and escalated direct filings land in the report's
    // outcomes (with the SR id for the filed one) so the
    // pipeline fold can replace the dispatcher's pending-filing
    // outcomes in the stdout JSON.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record foo filing");
    let mut bar = stamped_entry_for("bar");
    bar.target = Target::Leap {
        version: "16.0".to_string(),
    };
    // A Leap entry holds for testing review whatever run
    // files it; the fixture is graduated, so the filing
    // machinery under test files live.
    bar.testing_graduated = true;
    assert!(
        bar.record_gate_identity(&crate::queue::StampIdentity::gitea(
            crate::test_support::TEST_GITEA_HEAD_SHA,
        ))
    );
    let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue
        .record_pending_filing("bar", maintenance_gitea_filing(bar_tree.clone()), &dry)
        .expect("record bar filing");
    record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.gitea_branch_files = Ok(gate_files());
    pin_gitea_builds(&mut gateway);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    gateway.file_maintenance_update = Err(GeectlError::new(
        ErrorKind::AlreadyExists,
        "a pull request already exists for scarabeus_iv:foo-leap-16.0",
    ));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    // The escalated bar filing is not a skip.
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 2);
    let foo = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "foo")
        .expect("foo outcome");
    assert_eq!(foo.outcome, "filed");
    assert_eq!(foo.sr_id.as_deref(), Some("1400001"));
    assert!(!foo.forward);
    let bar = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "bar")
        .expect("bar outcome");
    assert_eq!(bar.outcome, "escalated");
    assert!(bar.reason.contains("already exists"), "{}", bar.reason);
    assert!(!bar.forward);
}

#[test]
fn forward_maintainers_asks_and_records_escalation() {
    // A caller with no maintainership gets MAINTAINERS: the
    // record escalates with the Ask reason, and the report
    // carries the escalated forward outcome.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    // Mallory holds no maintainership anywhere: the view's
    // login is the caller the gate judges.
    gateway.acting_login = Some("mallory".to_string());
    // Factory holds 1.9, devel holds 2.0: the forward would be
    // DUE on the gate alone, so the NOT_YOURS gate is what asks.
    forward_factory_spec(&mut gateway, "foo");
    forward_devel_spec(&mut gateway, "foo");
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.package, "foo");
    assert_eq!(outcome.outcome, "escalated");
    assert!(outcome.reason.contains("MAINTAINERS"), "{}", outcome.reason);
    assert!(outcome.forward);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("MAINTAINERS"));
    assert!(
        record
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("MAINTAINERS"),
        "escalation names the verdict: {:?}",
        record.escalation_reason
    );
}

#[test]
fn latest_changes_entry_takes_the_first_block() {
    let changes = "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n\n-------------------------------------------------------------------\nTue Dec 1 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 1.9\n";
    let entry = latest_changes_entry(changes).expect("entry");
    assert!(entry.contains("Update to 2.0"), "{entry}");
    assert!(!entry.contains("Update to 1.9"), "{entry}");
    assert!(latest_changes_entry("no entries here").is_none());
}

#[test]
fn bug_refs_in_changes_entry_canonicalizes_and_deduplicates() {
    let entry = "- Fix (boo#123, BSC#456, boo#123, bnc#789, boo#).";
    assert_eq!(
        bug_refs_in_changes_entry(entry),
        vec!["boo#123".to_string(), "bsc#456".to_string()]
    );
    assert!(bug_refs_in_changes_entry("- No tags here.").is_empty());
}

#[test]
fn cves_in_changes_entry_deduplicates() {
    let entry = "- Fix CVE-2026-12345 and CVE-2026-12345, see CVE-2026-99999.";
    let cves = cves_in_changes_entry(entry);
    assert_eq!(cves.len(), 2);
    assert_eq!(cves[0].to_string(), "CVE-2026-12345");
    assert_eq!(cves[1].to_string(), "CVE-2026-99999");
    assert!(cves_in_changes_entry("- No CVEs here.").is_empty());
}

#[test]
fn cves_in_changes_entry_folds_lowercase_cve() {
    // A lowercase id names the same CVE the canonical parser
    // normalizes: forwards keep their CVE metadata instead of
    // dropping the id at the prefix check.
    let entry = "- Fix cve-2026-12345 and CVE-2026-12345, see Cve-2026-99999.";
    let cves = cves_in_changes_entry(entry);
    assert_eq!(cves.len(), 2);
    assert_eq!(cves[0].to_string(), "CVE-2026-12345");
    assert_eq!(cves[1].to_string(), "CVE-2026-99999");
}

#[test]
fn spec_version_uses_the_canonical_parser() {
    // The forward path reads versions through the one canonical
    // reader now: a trailing comment is never part of the
    // version, and an unresolvable macro reads as no version
    // instead of the literal `%{version}` through rpmvercmp.
    // (The parser itself is covered in factory.rs.)
    assert_eq!(
        crate::factory::parse_spec_version("Name: foo\nVersion:    2.0 # hotfix\nRelease: 1\n"),
        Some("2.0".to_string())
    );
    assert_eq!(crate::factory::parse_spec_version("Name: foo\n"), None);
    assert_eq!(
        crate::factory::parse_spec_version("Name: foo\nVersion: %{version}\nRelease: 1\n"),
        None
    );
}

/// The scmsync forward fixture: a queue holding the
/// forward record and a gateway canned with the Factory
/// and devel source files every scmsync case reads. Each
/// case sets only `package_scmsync` and `gitea_endpoint`
/// — the variable under test — then runs
/// `run_scmsync_case`; assertions stay per-case.
fn scmsync_fixture() -> (Queue, FakeObsGateway) {
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    (queue, gateway)
}

/// Finish the scmsync fixture (maintainership naming
/// `carol`, no workflow reviewers, forward filing
/// `1400001`) and run the submitter live over it.
fn run_scmsync_case(queue: &mut Queue, gateway: &mut FakeObsGateway) -> SubmitterReport {
    use geectl::maintainership::{MaintainerInfo, Maintainership};
    gateway.maintainership = Ok(Maintainership {
        version: "1.0".to_string(),
        project: MaintainerInfo {
            users: vec!["carol".to_string()],
            groups: Vec::new(),
        },
        packages: BTreeMap::new(),
    });
    gateway.workflow_reviewers = Ok(Vec::new());
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    run_submitter(
        queue,
        gateway,
        &config(Some(10)),
        Some("default"),
        &live(),
        false,
    )
    .expect("submitter run")
}

/// The scmsync owner/repo reaches the gateway verbatim: a
/// colon project (`devel:languages:python`) is the owner, not
/// flattened to its last segment. The fake returns canned
/// answers whatever it is called with, so the test pins the
/// recorded call instead — a parser regression must fail here,
/// not pass on the canned maintainership.
#[test]
fn scmsync_colon_project_reaches_the_gateway_verbatim() {
    let (mut queue, mut gateway) = scmsync_fixture();
    gateway.package_scmsync = Ok(Some(
        "https://src.opensuse.org/devel:languages:python/foo".to_string(),
    ));
    gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
        "https://src.opensuse.org:443".to_string(),
    ));
    let report = run_scmsync_case(&mut queue, &mut gateway);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(
        gateway.maintainership_calls(),
        vec![("devel:languages:python".to_string(), "foo".to_string())]
    );
    assert_eq!(
        gateway.workflow_reviewers_calls(),
        vec![("devel:languages:python".to_string(), "foo".to_string())]
    );
}

/// A scmsync URL on another endpoint than the gateway's
/// Gitea instance abstains the git leg: the forward is
/// deferred, and neither the maintainership nor the workflow
/// reviewers are read through the wrong instance.
#[test]
fn scmsync_foreign_host_abstains_without_reading_maintainership() {
    let (mut queue, mut gateway) = scmsync_fixture();
    gateway.package_scmsync = Ok(Some(
        "https://src.opensuse.org/devel:languages:python/foo".to_string(),
    ));
    gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
        "https://other.example.com:443".to_string(),
    ));
    let report = run_scmsync_case(&mut queue, &mut gateway);
    assert_eq!(report.forwards_filed, 0);
    assert!(
        gateway.maintainership_calls().is_empty(),
        "foreign-host maintainership must not be read"
    );
    assert!(
        gateway.workflow_reviewers_calls().is_empty(),
        "foreign-host workflow reviewers must not be read"
    );
}

/// A named scmsync endpoint with no provable client identity
/// abstains the git leg: the forward is deferred, and neither
/// the maintainership nor the workflow reviewers are read
/// through an unproven client. No client, a malformed client
/// base, and a base naming no endpoint all refuse the same
/// way -- none of them proves the URL's endpoint.
#[test]
fn scmsync_named_endpoint_without_client_identity_abstains_without_reading() {
    for client_endpoint in [
        None,
        Some(crate::obs_gateway::ScmsyncEndpoint::Malformed),
        Some(crate::obs_gateway::ScmsyncEndpoint::BarePath),
    ] {
        let (mut queue, mut gateway) = scmsync_fixture();
        gateway.package_scmsync = Ok(Some(
            "https://src.opensuse.org/devel:languages:python/foo".to_string(),
        ));
        gateway.gitea_endpoint = client_endpoint.clone();
        let report = run_scmsync_case(&mut queue, &mut gateway);
        assert_eq!(report.forwards_filed, 0, "{client_endpoint:?}");
        assert!(
            gateway.maintainership_calls().is_empty(),
            "unproven-endpoint maintainership must not be read for {client_endpoint:?}"
        );
        assert!(
            gateway.workflow_reviewers_calls().is_empty(),
            "unproven-endpoint workflow reviewers must not be read for {client_endpoint:?}"
        );
    }
}

/// A scmsync URL with a malformed explicit host abstains the
/// git leg before any read: the endpoint check runs before
/// the coordinates are used, so neither the maintainership
/// nor the workflow reviewers are read through any client.
/// `git@host/...` has no separator colon, so its coordinates
/// still parse through the bare-path rule — the endpoint
/// check, not the coordinate parse, is what stops the read.
/// A bracketed garbage host never parses coordinates at all,
/// and abstains the same way.
#[test]
fn scmsync_malformed_host_abstains_without_reading_maintainership() {
    for url in [
        "git@host/devel:languages:python/foo",
        "git@[::1]garbage/devel:languages:python/foo",
        "https://[::1]garbage/devel:languages:python/foo",
    ] {
        let (mut queue, mut gateway) = scmsync_fixture();
        gateway.package_scmsync = Ok(Some(url.to_string()));
        gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://src.opensuse.org:443".to_string(),
        ));
        let report = run_scmsync_case(&mut queue, &mut gateway);
        assert_eq!(report.forwards_filed, 0, "{url}");
        assert!(
            gateway.maintainership_calls().is_empty(),
            "malformed-host maintainership must not be read for {url}"
        );
        assert!(
            gateway.workflow_reviewers_calls().is_empty(),
            "malformed-host workflow reviewers must not be read for {url}"
        );
    }
}

/// The same URL on the gateway's own Gitea endpoint reads
/// the git leg through it: the endpoint check passes and
/// the forward files as before.
#[test]
fn scmsync_matching_host_reads_maintainership() {
    let (mut queue, mut gateway) = scmsync_fixture();
    gateway.package_scmsync = Ok(Some(
        "https://src.opensuse.org/devel:languages:python/foo".to_string(),
    ));
    gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
        "https://src.opensuse.org:443".to_string(),
    ));
    let report = run_scmsync_case(&mut queue, &mut gateway);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(
        gateway.maintainership_calls(),
        vec![("devel:languages:python".to_string(), "foo".to_string())]
    );
    assert_eq!(
        gateway.workflow_reviewers_calls(),
        vec![("devel:languages:python".to_string(), "foo".to_string())]
    );
}

/// The same host over http against the gateway's https
/// endpoint is a different service: the git leg abstains
/// and neither the maintainership nor the workflow
/// reviewers are read through the https instance.
#[test]
fn scmsync_scheme_mismatch_abstains_without_reading_maintainership() {
    let (mut queue, mut gateway) = scmsync_fixture();
    gateway.package_scmsync = Ok(Some(
        "http://src.opensuse.org:80/devel:languages:python/foo".to_string(),
    ));
    gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
        "https://src.opensuse.org:443".to_string(),
    ));
    let report = run_scmsync_case(&mut queue, &mut gateway);
    assert_eq!(report.forwards_filed, 0);
    assert!(
        gateway.maintainership_calls().is_empty(),
        "scheme-mismatched maintainership must not be read"
    );
    assert!(
        gateway.workflow_reviewers_calls().is_empty(),
        "scheme-mismatched workflow reviewers must not be read"
    );
}

/// A default https port spelled out is the same endpoint as
/// the bare host: a scmsync URL on `https://forge:443`
/// reads through a client on `https://forge`.
#[test]
fn scmsync_default_https_port_reads_maintainership() {
    let (mut queue, mut gateway) = scmsync_fixture();
    gateway.package_scmsync = Ok(Some(
        "https://src.opensuse.org:443/devel:languages:python/foo".to_string(),
    ));
    gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
        "https://src.opensuse.org:443".to_string(),
    ));
    let report = run_scmsync_case(&mut queue, &mut gateway);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(
        gateway.maintainership_calls(),
        vec![("devel:languages:python".to_string(), "foo".to_string())]
    );
    assert_eq!(
        gateway.workflow_reviewers_calls(),
        vec![("devel:languages:python".to_string(), "foo".to_string())]
    );
}

fn foreign_request_xml(state: &str) -> String {
    format!(
        r#"<request id="2001" creator="bob">
  <action type="submit">
<source project="devel:other" package="foo" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="{state}" who="bob" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
    )
}

#[test]
fn forward_foreign_same_name_forward_does_not_poison() {
    // A same-named package forwarded from another devel
    // project — one accepted, one declined — must not poison
    // this package's Forwarded and Declined verdicts: the
    // forward still files.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    gateway.search_requests = Ok(vec![
        parse_request(&foreign_request_xml("accepted")).expect("parse foreign accepted"),
        parse_request(&foreign_request_xml("declined")).expect("parse foreign declined"),
    ]);
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 1);
}

#[test]
fn forward_unparsable_cooldown_and_retry_wait() {
    // An unreadable cooldown or retry waits (fail-closed):
    // the candidate is not evaluated this cycle.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.cooldown_until = Some("not-a-number".to_string());
    record.submitter_retry_after = Some("also-not-a-number".to_string());
    queue.reviews_mut().push(record);
    let gateway = forward_gateway();
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 0);
    assert_eq!(report.forwards_filed, 0);
}

#[test]
fn direct_unparsable_retry_after_waits() {
    // An unreadable direct backoff waits (fail-closed): the
    // filing is not filed this cycle, and the skip is recorded
    // as an outcome row so the pipeline fold counts it.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    let mut filing = submit_filing(tree);
    filing.retry_after = Some("not-a-number".to_string());
    queue
        .record_pending_filing("foo", filing, &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0].reason.contains("retry backoff"),
        "skip names the backoff: {}",
        report.outcomes[0].reason
    );
    assert!(
        queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry")
            .pending_filing
            .is_some(),
        "the filing stays for the next run"
    );
}

#[test]
fn direct_deleted_branch_listing_drops_filing_as_stale() {
    // A deleted branch project or fork branch (NotFound on the
    // tree re-read) drops the filing as Stale, so the worker
    // rebuilds it next cycle instead of deferring hourly
    // forever.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no such package"));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(
        entry.pending_filing.is_none(),
        "the filing drops so the worker rebuilds it"
    );
    assert_eq!(entry.status, "pending");
}

#[test]
fn forward_pinned_rev_gone_escalates() {
    // The devel tree at the reviewed revision is gone
    // (NotFound on the pinned re-read): the forward escalates
    // as Fatal instead of retrying a tree that no longer
    // exists.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.source_files_at_rev_err_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "1".to_string(),
        ),
        GeectlError::new(ErrorKind::NotFound, "no such revision"),
    );
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0].forward,
        "the escalation carries the forward marker"
    );
}

#[test]
fn forward_evaluation_escalates_when_the_candidate_instance_has_no_client() {
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.instance = "missing".to_string();
    queue.reviews_mut().push(record);
    let mut gateway = FakeObsGateway::new();
    gateway
        .by_instance
        .insert("default".to_string(), forward_gateway());
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert_eq!(
        queue.reviews()[0].escalation_reason.as_deref(),
        Some(report.outcomes[0].reason.as_str())
    );
    assert!(
        report.outcomes[0].forward,
        "the escalation carries the forward marker"
    );
    assert!(
        report.outcomes[0]
            .reason
            .contains("no OBS client for instance \"missing\""),
        "wrong escalation reason: {}",
        report.outcomes[0].reason
    );
}

fn accepted_request_xml() -> &'static str {
    r#"<request id="1001" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="foo" />
<target project="devel:languages:python" package="foo" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
}

fn declined_request_xml() -> &'static str {
    r#"<request id="1002" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="foo" rev="abc123" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
}

fn superseded_request_xml() -> &'static str {
    r#"<request id="1001" creator="alice">
  <action type="submit">
<source project="home:alice:branches:devel:languages:python" package="foo" />
<target project="devel:languages:python" package="foo" />
  </action>
  <state name="superseded" who="alice" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
}

fn forward_record() -> crate::review_queue::ReviewRecord {
    use crate::review_queue::{ReviewBinding, ReviewRecord};
    let mut record = ReviewRecord::new(
        "obs:1001",
        "default",
        "obs",
        "Update foo to 2.0",
        "alice",
        Some(ReviewBinding {
            source_repository: "home:alice:branches:devel:languages:python/foo".to_string(),
            source_commit: Some("1".to_string()),
            target_repository: "devel:languages:python/foo".to_string(),
            target_commit: None,
        }),
    );
    record.verdict_role = "own-change".to_string();
    record
}

#[test]
fn graduation_release_is_keyed_by_the_record_instance() {
    // Another instance's graduation must not release a tagged
    // forward: the release consults the entry for the record's
    // own instance only. A `default` record falls back to the
    // unlabeled entry — the same entry the default instance's
    // own work carries. (One queue per case: an unlabeled
    // Routine entry covers every instance, so a tagged entry
    // for the same package never coexists with one.)
    let dry = live();
    let mut suse_record = forward_record();
    suse_record.instance = "suse".to_string();
    // A graduated entry on the default instance only.
    let mut queue = test_queue();
    let mut default_entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    default_entry.testing_graduated = true;
    queue
        .add(default_entry, DedupChecks::none(), &dry)
        .expect("queue add");
    assert!(
        !forward_released_by_graduation(&queue, &EntryIndex::prepare(&queue), &suse_record, None),
        "a default-instance graduation releases no suse forward"
    );
    assert!(forward_released_by_graduation(
        &queue,
        &EntryIndex::prepare(&queue),
        &forward_record(),
        None
    ));
    // A graduated entry on the suse instance only.
    let mut queue = test_queue();
    let mut suse_entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    suse_entry.instance = "suse".to_string();
    suse_entry.testing_graduated = true;
    queue
        .add(suse_entry, DedupChecks::none(), &dry)
        .expect("queue add");
    assert!(forward_released_by_graduation(
        &queue,
        &EntryIndex::prepare(&queue),
        &suse_record,
        None
    ));
    assert!(
        !forward_released_by_graduation(
            &queue,
            &EntryIndex::prepare(&queue),
            &forward_record(),
            None
        ),
        "a suse graduation releases no default forward"
    );
}

#[test]
fn graduation_release_follows_the_filing_instance() {
    // An untagged record belongs to the filing instance,
    // whatever its alias: with the filing alias
    // `production`, a `production` record falls back to the
    // unlabeled entry and a `default` record does not — the
    // literal `default` must not hand another instance's
    // graduation to it. (One queue per case: an unlabeled
    // Routine entry covers every instance, so a tagged entry
    // for the same package never coexists with one.)
    let dry = live();
    let mut production_record = forward_record();
    production_record.instance = "production".to_string();
    let mut queue = test_queue();
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    entry.testing_graduated = true;
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    assert!(
        forward_released_by_graduation(
            &queue,
            &EntryIndex::prepare(&queue),
            &production_record,
            Some("production")
        ),
        "a production record falls back to the unlabeled entry on the filing instance"
    );
    assert!(
        !forward_released_by_graduation(
            &queue,
            &EntryIndex::prepare(&queue),
            &forward_record(),
            Some("production")
        ),
        "a default record takes no graduation from the filing instance's unlabeled entry"
    );
    // A tagged graduation still releases its own record.
    let mut queue = test_queue();
    let mut production_entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    production_entry.instance = "production".to_string();
    production_entry.testing_graduated = true;
    queue
        .add(production_entry, DedupChecks::none(), &dry)
        .expect("queue add");
    assert!(forward_released_by_graduation(
        &queue,
        &EntryIndex::prepare(&queue),
        &production_record,
        Some("production")
    ));
}

#[test]
fn forward_evaluation_skips_a_non_factory_instance() {
    // A forward files to openSUSE:Factory, which exists
    // only on the openSUSE instance: a candidate on another
    // instance's URL is not evaluated at all, and the skip
    // is reported instead of vanishing. The same candidate
    // on the production URL is evaluated.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    gateway.obs_url = "https://api.other.example.org".to_string();
    let mut report = SubmitterReport::default();
    run_forward_evaluations(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        None,
        None,
        &mut report,
        &mut ExitDecisions::default(),
    )
    .unwrap();
    assert_eq!(
        report.forwards_evaluated, 0,
        "a foreign instance evaluates no forward"
    );
    assert_eq!(report.escalated, 1);
    assert!(
        report.outcomes.iter().any(|outcome| outcome.forward
            && outcome.outcome == "escalated"
            && outcome.reason.contains("openSUSE:Factory")),
        "the skip names the Factory target: {report:?}"
    );
    // Control: the same candidate on the production URL is evaluated.
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let gateway = forward_gateway();
    let mut report = SubmitterReport::default();
    run_forward_evaluations(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        None,
        None,
        &mut report,
        &mut ExitDecisions::default(),
    )
    .unwrap();
    assert_eq!(
        report.forwards_evaluated, 1,
        "the production instance evaluates its forward"
    );
}

#[test]
fn forward_evaluation_stops_when_auth_already_rejected() {
    // A rejection noted before the forward leg (dispatcher
    // or direct filings) stops it: no candidate is
    // evaluated with the rejected credential.
    let _ = crate::error::take_auth_rejection();
    crate::error::note_auth_rejection("rejected".to_string());
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let gateway = forward_gateway();
    let mut report = SubmitterReport::default();
    run_forward_evaluations(
        &mut queue,
        &gateway,
        &config(Some(10)),
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
        None,
        None,
        &mut report,
        &mut ExitDecisions::default(),
    )
    .unwrap();
    assert_eq!(report.forwards_evaluated, 0);
    assert!(gateway.devel_project_calls.borrow().is_empty());
    assert!(
        crate::error::auth_rejection_noted(),
        "the note survives for the pipeline/daemon to trip on"
    );
    let _ = crate::error::take_auth_rejection();
}

#[test]
fn forward_evaluation_abstains_without_a_view_login() {
    // A candidate whose gateway view carries no login defers
    // for an hour instead of judging under another instance's
    // login.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    gateway.acting_login = None;
    let outcome = evaluate_forward_for_record(
        &mut queue,
        &gateway,
        &config(Some(10)),
        &refusal_candidate(),
        &dry,
    )
    .unwrap();
    let ForwardOutcome::Skipped(reason) = outcome else {
        panic!("a loginless view abstains");
    };
    assert!(reason.contains("no acting login"), "{reason}");
    assert!(reason.contains("SSH-only"), "{reason}");
    assert!(reason.contains("GEECTL_OBS_SSH_KEY"), "{reason}");
}

/// The Factory leg of a forward case: Factory holds
/// `package` at 1.9. A case whose Factory spec contents
/// are the variable under test inserts its own instead.
fn forward_factory_spec(gateway: &mut FakeObsGateway, package: &str) {
    forward_factory_spec_at(gateway, package, "1.9");
}

/// The Factory leg at a named version: a case whose
/// Factory version is the variable under test names it
/// here instead of inserting the spec inline.
fn forward_factory_spec_at(gateway: &mut FakeObsGateway, package: &str, version: &str) {
    gateway.source_file_by_key.insert(
        (
            FACTORY_PROJECT.to_string(),
            package.to_string(),
            format!("{package}.spec"),
        ),
        format!("Name: {package}\nVersion: {version}\n"),
    );
}

/// The devel leg of a forward case: devel holds
/// `package` at 2.0. A case whose devel spec contents
/// are the variable under test inserts its own instead.
fn forward_devel_spec(gateway: &mut FakeObsGateway, package: &str) {
    forward_devel_spec_at(gateway, package, "2.0");
}

/// The devel leg at a named version: a case whose devel
/// version is the variable under test names it here
/// instead of inserting the spec inline.
fn forward_devel_spec_at(gateway: &mut FakeObsGateway, package: &str, version: &str) {
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            package.to_string(),
            format!("{package}.spec"),
        ),
        format!("Name: {package}\nVersion: {version}\n"),
    );
}

/// The devel changes entry a forward filing carries.
fn forward_devel_changes(gateway: &mut FakeObsGateway, package: &str) {
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            package.to_string(),
            format!("{package}.changes"),
        ),
        "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
            .to_string(),
    );
}

/// The source files a forward case reads: Factory at
/// 1.9, devel at 2.0, and the devel changes entry.
fn forward_source_files(gateway: &mut FakeObsGateway, package: &str) {
    forward_factory_spec(gateway, package);
    forward_devel_spec(gateway, package);
    forward_devel_changes(gateway, package);
}

/// The epoch-drop spec pair: Factory holds `foo` at
/// epoch 1, version 1.9; devel holds 2.0 with no epoch.
/// The refusal case and the recorded-override case read
/// the same EVR pair.
fn forward_epoch_drop_specs(gateway: &mut FakeObsGateway) {
    gateway.source_file_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        "Name: foo\nEpoch: 1\nVersion: 1.9\nRelease: 0\n".to_string(),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        "Name: foo\nVersion: 2.0\nRelease: 0\n".to_string(),
    );
}

fn forward_gateway() -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    // The forward tests' acting user: the view carries the
    // login the evaluation judges under (the submitter no
    // longer takes a login argument).
    gateway.acting_login = Some("alice".to_string());
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "foo".to_string(),
    )));
    gateway.owners = Ok(vec![Owner {
        root_project: "devel:languages:python".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("foo".to_string()),
        persons: vec![
            NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "alice".to_string(),
                role: "bugowner".to_string(),
                email: None,
                realname: None,
            },
        ],
        groups: Vec::new(),
    }]);
    gateway.show_request = Ok(parse_request(accepted_request_xml()).expect("parse request"));
    gateway.source_files = Ok(gate_files());
    gateway
}

/// A gateway whose forward reads judge DUE with an older
/// Factory and file the forward: the spec reads the live
/// evaluation needs, plus a successful file.
fn forward_filing_gateway() -> FakeObsGateway {
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    gateway
}

#[test]
fn forward_due_with_older_factory_files_files() {
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(report.outcomes.len(), 1);
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.package, "foo");
    assert_eq!(outcome.outcome, "filed");
    assert_eq!(outcome.sr_id.as_deref(), Some("1400001"));
    assert!(outcome.forward);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    // Filing clears the spent verdict: a DUE left standing
    // would keep the pipeline gate's stranded-forward signal
    // set for the whole 24h cooldown.
    assert_eq!(record.forward_verdict.as_deref(), None);
    assert!(record.self_filed);
}

#[test]
fn forward_introduction_judges_ownership_when_factory_absent() {
    // The introduction path through plan resolution: the
    // package is absent from Factory (no Factory meta, so
    // no devel mapping and no worker plan could resolve)
    // and the candidate knows its devel pair from the
    // review binding. Live bugowner+maintainer files the
    // introduction; a missing or dead bugowner asks with
    // OWNERSHIP and files nothing; an unread bugowner is
    // UNKNOWN and files nothing.
    let dry = live();
    let candidate = {
        let mut candidate = refusal_candidate();
        candidate.approver = Some("bob".to_string());
        candidate.snapshot = Some("test".to_string());
        candidate.head = Some("1".to_string());
        candidate
    };
    let gateway_with = |persons: Vec<(&str, &str)>| {
        let mut gateway = forward_filing_gateway();
        // Absent from Factory: no meta mapping, no package.
        gateway.devel_project = Ok(None);
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway.package_log = Ok(vec![geectl::obs::HistoryEntry {
            rev: 1,
            vrev: 1,
            srcmd5: Some("abc".to_string()),
            version: Some("2.0".to_string()),
            time: Some(1_700_000_000),
            user: Some("alice".to_string()),
            comment: Some("Update".to_string()),
            request_id: Some("1001".to_string()),
        }]);
        gateway.owners = Ok(vec![Owner {
            root_project: "devel:languages:python".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("foo".to_string()),
            persons: persons
                .into_iter()
                .map(|(name, role)| NamedRole {
                    name: name.to_string(),
                    role: role.to_string(),
                    email: None,
                    realname: None,
                })
                .collect(),
            groups: Vec::new(),
        }]);
        gateway
    };
    let evaluate = |gateway: &FakeObsGateway| {
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let outcome =
            evaluate_forward_for_record(&mut queue, gateway, &config(Some(10)), &candidate, &dry)
                .expect("evaluate forward");
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record")
            .clone();
        (outcome, record)
    };
    // Live holders: the introduction files.
    let gateway = gateway_with(vec![("alice", "maintainer"), ("alice", "bugowner")]);
    let (outcome, _record) = evaluate(&gateway);
    assert!(
        matches!(&outcome, ForwardOutcome::Filed(id) if id == "1400001"),
        "live holders file the introduction"
    );
    assert_eq!(gateway.file_forward_payloads.borrow().len(), 1);
    // Missing bugowner: OWNERSHIP ask, nothing filed.
    let gateway = gateway_with(vec![("alice", "maintainer")]);
    let (outcome, record) = evaluate(&gateway);
    let ForwardOutcome::Asked(reason) = outcome else {
        panic!("a missing bugowner asks");
    };
    assert!(reason.contains("OWNERSHIP"), "{reason}");
    assert!(reason.contains("bugowner"), "{reason}");
    assert!(gateway.file_forward_payloads.borrow().is_empty());
    assert_eq!(record.forward_verdict.as_deref(), Some("OWNERSHIP"));
    assert!(
        record
            .escalation_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("bugowner")),
        "escalation names the missing holder: {:?}",
        record.escalation_reason
    );
    // Dead bugowner beside a live maintainer: same ask.
    let gateway = gateway_with(vec![("alice", "maintainer"), ("ghost", "bugowner")]);
    let (outcome, record) = evaluate(&gateway);
    assert!(
        matches!(&outcome, ForwardOutcome::Asked(reason) if reason.contains("ghost")),
        "a dead bugowner asks naming the holder"
    );
    assert!(gateway.file_forward_payloads.borrow().is_empty());
    assert_eq!(record.forward_verdict.as_deref(), Some("OWNERSHIP"));
    // Unread bugowner: UNKNOWN, nothing filed, no ask.
    let mut gateway = gateway_with(vec![("alice", "maintainer"), ("bob", "bugowner")]);
    gateway.persons.insert(
        "bob".to_string(),
        Err(GeectlError::new(ErrorKind::ServerError, "boom")),
    );
    let (outcome, record) = evaluate(&gateway);
    assert!(matches!(outcome, ForwardOutcome::Done));
    assert!(gateway.file_forward_payloads.borrow().is_empty());
    assert_eq!(record.forward_verdict.as_deref(), Some("UNKNOWN"));
}

#[test]
fn forward_eligible_on_ancestor_project_maintainership() {
    // The project-maintainer definition is ancestor-inclusive:
    // the owner search walks the devel ancestry, so a
    // maintainer of the ancestor project maintains this
    // project too. The package has no maintainer of its own, so
    // the second eligibility leg turns on the caller holding
    // project maintainership — through the ancestor entry.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    // Carol maintains the ancestor project: the view's login
    // is the caller the gate judges.
    gateway.acting_login = Some("carol".to_string());
    gateway.owners = Ok(vec![Owner {
        root_project: "devel:languages:python".to_string(),
        project: "devel:languages".to_string(),
        package: None,
        persons: vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }],
        groups: Vec::new(),
    }]);
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "filed");
}

#[test]
fn forward_gone_devel_with_factory_holding_is_gone() {
    // The devel package is gone while Factory still holds it:
    // the version comparison is skipped, so the GONE verdict
    // decides instead of the comparison swallowing it as
    // UNKNOWN over a recorded DUE.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    gateway.source_files_err_by_key.insert(
        ("devel:languages:python".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("GONE"));
}

#[test]
fn released_testing_hold_diagnoses_moved_devel_without_filing() {
    for graduated in [false, true] {
        let mut queue = test_queue();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut gateway = forward_filing_gateway();
        let run = |queue: &mut Queue, gateway: &FakeObsGateway, testing| {
            run_submitter(
                queue,
                gateway,
                &config(Some(10)),
                Some("default"),
                &live(),
                testing,
            )
            .unwrap()
        };
        assert_eq!(run(&mut queue, &gateway, true).forwards_held, 1);
        assert!(!queue.reviews()[0].testing_mapping_hold);
        gateway.devel_project = Ok(Some(("other".into(), "foo".into())));
        assert_eq!(run(&mut queue, &gateway, false).forwards_held, 1);
        if graduated {
            let mut entry = stamped_entry();
            entry.testing_graduated = true;
            queue.add(entry, DedupChecks::none(), &live()).unwrap();
        } else {
            let key = queue.reviews()[0].testing_review_fingerprint().unwrap();
            queue
                .record_handoff_decision(
                    "foo",
                    HandoffDecision::new(&key, "approve", "tom", None, None),
                    &live(),
                )
                .unwrap();
        }
        assert_eq!(run(&mut queue, &gateway, false).forwards_evaluated, 1);
        assert_eq!(
            queue.reviews()[0].forward_verdict.as_deref(),
            Some("WRONG-DEVEL")
        );
        assert!(gateway.file_forward_payloads().is_empty());
    }
}

#[test]
fn testing_wrong_devel_becomes_reviewable_but_cannot_file() {
    let mut queue = test_queue();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(Some(("devel:languages:python".into(), "bar".into())));
    let run = |queue: &mut Queue, testing| {
        run_submitter(
            queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &live(),
            testing,
        )
        .unwrap()
    };
    assert_eq!(run(&mut queue, true).forwards_skipped, 1);
    assert!(queue.reviews()[0].testing_mapping_hold);
    assert!(queue.reviews()[0].testing_review_fingerprint().is_none());
    assert_eq!(run(&mut queue, false).forwards_held, 1);
    let key = queue.reviews()[0].testing_review_fingerprint().unwrap();
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&key, "decline", "tom", None, None),
            &live(),
        )
        .unwrap();
    assert_eq!(run(&mut queue, false).forwards_held, 1);
    assert!(queue.reviews()[0].testing_review_declined());
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&key, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
    assert_eq!(run(&mut queue, false).forwards_evaluated, 1);
    assert_eq!(
        queue.reviews()[0].forward_verdict.as_deref(),
        Some("WRONG-DEVEL")
    );
    assert!(gateway.file_forward_payloads().is_empty());
}

#[test]
fn dry_testing_diagnoses_wrong_devel_like_dry() {
    // Under dry-run the effective gate is DryRun and
    // testing has no effect, so toggling testing must not
    // drop the WrongDevel diagnosis preview: the stale
    // candidate is scoped and evaluated exactly as in a
    // dry run without testing, and nothing files. Only
    // effective Testing (live + testing) excludes it for
    // the hold path.
    for testing in [false, true] {
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "bar".to_string(),
        )));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &DryRun::new(true),
            testing,
        )
        .expect("submitter run");
        assert_eq!(
            report.forwards_evaluated, 1,
            "testing={testing}: {report:?}"
        );
        assert_eq!(report.forwards_filed, 0);
        assert!(gateway.file_forward_payloads().is_empty());
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(
            record.forward_verdict.as_deref(),
            Some("WRONG-DEVEL"),
            "testing={testing}"
        );
    }
}

#[test]
fn filed_approval_survives_mapping_retry_only_for_the_same_work() {
    let mut queue = test_queue();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut gateway = forward_filing_gateway();
    let run = |queue: &mut Queue, gateway: &FakeObsGateway, testing| {
        run_submitter(
            queue,
            gateway,
            &config(Some(10)),
            Some("default"),
            &live(),
            testing,
        )
        .unwrap()
    };
    assert_eq!(run(&mut queue, &gateway, true).forwards_held, 1);
    let key = queue.reviews()[0].testing_review_fingerprint().unwrap();
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&key, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
    assert_eq!(run(&mut queue, &gateway, false).forwards_filed, 1);
    assert!(!queue.reviews()[0].forward_withheld());
    assert!(queue.reviews()[0].cooldown_until.is_some());
    queue.reviews_mut()[0].cooldown_until = Some("1".into());
    gateway.factory_packages_for_devel = Err(GeectlError::new(ErrorKind::NetworkError, "offline"));
    assert_eq!(run(&mut queue, &gateway, true).forwards_skipped, 1);
    assert!(queue.reviews()[0].testing_mapping_hold);
    assert!(queue.reviews()[0].forward_package().is_none());
    assert!(!queue.reviews()[0].testing_review_approved());
    gateway.factory_packages_for_devel = Ok(Vec::new());
    assert_eq!(run(&mut queue, &gateway, true).forwards_held, 1);
    let record = &queue.reviews()[0];
    assert_eq!(record.testing_review_fingerprint().as_ref(), Some(&key));
    assert!(record.testing_review_approved());
    queue.reviews_mut()[0]
        .binding
        .as_mut()
        .unwrap()
        .source_commit = Some("2".into());
    assert!(!queue.reviews()[0].testing_review_approved());
    assert_eq!(run(&mut queue, &gateway, false).forwards_held, 1);
    assert_eq!(gateway.file_forward_payloads().len(), 1);
}

#[test]
fn forward_moved_devel_package_is_wrong_devel_and_files_nothing() {
    // Factory/foo's devel package moved from foo to bar in the
    // same project: the stale candidate for devel foo still
    // passes the project check, but the mapped package no
    // longer matches — the gate refuses WrongDevel and no
    // payload is filed, instead of filing foo's content under
    // a mapping that now names bar.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "bar".to_string(),
    )));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    assert!(
        gateway.file_forward_payloads().is_empty(),
        "no payload is sent for a stale devel package"
    );
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("WRONG-DEVEL"));
}

#[test]
fn forward_gone_devel_with_factory_absent_is_gone_without_a_log_read() {
    // The devel package is gone and Factory does not hold it
    // either: the GONE verdict decides on the absence, and the
    // first-revision log lookup is skipped — a NotFound from
    // the log must not preempt GONE by failing the input build
    // and leaving the recorded DUE standing.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    gateway.source_files_err_by_key.insert(
        ("devel:languages:python".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    gateway.package_log = Err(GeectlError::new(ErrorKind::NotFound, "no such package"));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    assert!(
        gateway.package_log_calls().is_empty(),
        "no log is read for a gone devel package"
    );
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("GONE"));
}

#[test]
fn forward_missing_spec_version_keeps_due_verdict_and_defers() {
    // The devel spec names no Version: on an existing package:
    // the input cannot be built, so the candidate defers like
    // a failed read — the recorded DUE stays instead of
    // stamping UNKNOWN over it.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    forward_factory_spec(&mut gateway, "foo");
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        "Name: foo\nRelease: 1\n".to_string(),
    );
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.forwards_skipped, 1);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    let until = record
        .submitter_retry_after
        .as_deref()
        .and_then(|until| until.parse::<u64>().ok())
        .expect("retry set");
    assert!(until > now_unix());
}

#[test]
fn forward_version_with_trailing_comment_still_compares() {
    // A trailing comment on the devel `Version:` line is never
    // part of the version: 2.0 still reads newer than Factory's
    // 1.9, so the forward is DUE and files.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_factory_spec(&mut gateway, "foo");
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        "Name: foo\nVersion: 2.0 # hotfix\n".to_string(),
    );
    forward_devel_changes(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1400001"));
    assert!(report.outcomes[0].forward);
}

#[test]
fn forward_version_compares_by_rpmvercmp_not_lexicographic() {
    // The forward comparison runs through the shared RPM layer
    // (`SpecEvr::compare` -> `rpmvercmp`): 1.10 is newer than
    // 1.9, so the forward is DUE and files. A lexicographic
    // compare would read 1.10 as older than 1.9 and miss the
    // forward.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_factory_spec(&mut gateway, "foo");
    forward_devel_spec_at(&mut gateway, "foo", "1.10");
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 1.10\n"
            .to_string(),
    );
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1400001"));
    assert!(report.outcomes[0].forward);
}

#[test]
fn forward_epoch_drop_under_newer_version_never_files() {
    // Devel dropped the epoch under a newer version: the
    // EVR is older than Factory's, so forwarding would
    // regress Factory. The version alone reads newer; the
    // EVR guard is what refuses the forward.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_epoch_drop_specs(&mut gateway);
    forward_devel_changes(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_filed, 0, "{report:?}");
}

#[test]
fn forward_recorded_override_files_intentional_downgrade() {
    // The epoch-drop case with the operator's recorded
    // decision naming exactly this package, Factory, and
    // EVR pair: the forward files. Without the entry it
    // never files (the test above).
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_epoch_drop_specs(&mut gateway);
    forward_devel_changes(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let mut cfg = config(Some(10));
    cfg.downgrade_overrides = vec![DowngradeOverride {
        package: "foo".to_string(),
        target_project: "openSUSE:Factory".to_string(),
        filed_evr: "2.0-0".to_string(),
        target_evr: "1:1.9-0".to_string(),
        decided_by: "tom".to_string(),
        reason: "coordinated epoch removal".to_string(),
    }];
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, false)
        .expect("submitter run");
    assert_eq!(report.forwards_filed, 1, "{report:?}");
}

#[test]
fn forward_superseded_original_is_not_landed() {
    // A superseded original is not landed: the verdict is
    // NOT-LANDED and nothing files: a read matching only
    // New|Review would let Superseded fall through as
    // landed.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    gateway.show_request = Ok(parse_request(superseded_request_xml()).expect("parse request"));
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("NOT-LANDED"));
    assert!(!record.self_filed);
}

#[test]
fn forward_moved_tree_escalates_without_filing() {
    // The devel tree moved since the reviewed revision: the
    // forward escalates with the stale-binding reason and
    // files nothing — the reviewed revision, not current
    // devel, is what the approval covers.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    // The pinned tree at the reviewed revision (rev 1) differs
    // from the current tree: one file's md5 moved.
    let mut pinned = gate_files();
    pinned.insert(
        "foo.spec".to_string(),
        "00000000000000000000000000000000".to_string(),
    );
    gateway.source_files_by_rev.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "1".to_string(),
        ),
        pinned,
    );
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    // The verdict is recorded before the payload build: DUE
    // stands, and the escalation names the moved tree.
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    let reason = record.escalation_reason.as_deref().expect("escalated");
    assert!(
        reason.contains("moved"),
        "the escalation names the moved tree: {reason}"
    );
    assert!(!record.self_filed);
}

#[test]
fn forward_files_through_file_forward_not_file_submit() {
    // The routing proof: the plain submit entry point errors
    // loudly if called, and the forward still files — a
    // forward files through `file_forward` only, never
    // through `file_submit`.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_submit = Err(GeectlError::new(
        ErrorKind::NetworkError,
        "file_submit must not be called for a forward",
    ));
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 1);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert!(record.self_filed);
}

#[test]
fn escalate_forward_escalates_the_record_with_the_reason() {
    // The one forward-escalation rule: the candidate's review
    // record carries the escalation with the reason, and the
    // outcome is Escalated with the same reason. All three
    // file_forward escalate sites read this, so a site that
    // re-spelled the escalation breaks this.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let candidate = ForwardCandidate {
        factory_package: "foo".into(),
        mapping: MappingCheck::Unconfirmed,
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        devel_project: "devel:languages:python".to_string(),
        binding_head: None,
        fingerprint: "fp-1".to_string(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    };
    let outcome = escalate_forward(&mut queue, &candidate, "test reason".to_string(), &dry)
        .expect("escalate saves");
    match outcome {
        ForwardOutcome::Escalated(reason) => assert_eq!(reason, "test reason"),
        _ => panic!("expected Escalated"),
    }
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.escalation_reason.as_deref(), Some("test reason"));
    // A standing forward intent is consumed by the
    // escalation, so the reason names it: the human sees
    // the possibly-landed POST the intent recorded.
    let mut queue = test_queue();
    let mut record = forward_record();
    record.pending_action_intent = Some("file forward for foo".to_string());
    queue.reviews_mut().push(record);
    let outcome = escalate_forward(&mut queue, &candidate, "test reason".to_string(), &dry)
        .expect("escalate saves");
    match outcome {
        ForwardOutcome::Escalated(reason) => {
            assert!(reason.contains("test reason"), "{reason}");
            assert!(
                reason.contains("unreconciled action intent: file forward for foo"),
                "{reason}"
            );
        }
        _ => panic!("expected Escalated"),
    }
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert!(record.pending_action_intent.is_none());
    assert!(
        record
            .escalation_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("file forward for foo")),
        "{:?}",
        record.escalation_reason
    );
}

#[test]
fn forward_foreign_open_refusal_escalates_without_retry() {
    // The filing-time guard refused: a foreign forward opened
    // between the evaluation and the POST. The refusal names
    // the open request, so the forward escalates for a human
    // instead of retrying hourly — the evaluation would have
    // asked a maintainer the same way.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Err(GeectlError::new(
        ErrorKind::AlreadyExists,
        "cannot file a forward from home:alice:branches:devel:languages:python/foo to devel:languages:python/foo: open forward 1002 by bob already exists for the same hop; file against it or wait for it to resolve instead of filing a duplicate",
    ));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    let reason = record.escalation_reason.as_deref().expect("escalated");
    assert!(
        reason.contains("already exists for the same hop"),
        "the escalation names the refused hop: {reason}"
    );
    assert!(
        reason.starts_with("forward for foo refused"),
        "the guard refusal escalates as a refused forward, not a submit duplicate: {reason}"
    );
    assert!(
        reason.contains("1002"),
        "the escalation names the open request: {reason}"
    );
    assert_eq!(record.submitter_retry_after, None);
    assert!(!record.self_filed);
    // The escalation is not a skip: the skipped total stays 0
    // and the one outcome row reads "escalated".
    assert_eq!(report.forwards_skipped, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(report.outcomes[0].forward);
}

#[test]
fn forward_filed_foreign_duplicate_escalates_without_retry() {
    // The forward filed, but a foreign open duplicate stands
    // next to it: the filing already landed, so there is
    // nothing to retry — the escalation names the filed
    // request, and a human declines it or coordinates with
    // the other filer.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Err(GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
    ));
    // The exact filed forward stands open for reconciliation.
    gateway.search_requests = Ok(vec![
        parse_request(
            r#"<request id="1005" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>Forwarded request #1001 from alice

Update foo to 2.0</description>
</request>"#,
        )
        .expect("parse exact forward"),
    ]);
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    // Recording the filed id spends the DUE verdict.
    assert_eq!(record.forward_verdict, None);
    let reason = record.escalation_reason.as_deref().expect("escalated");
    assert!(
        reason
            .starts_with("forward for foo filed as 1005 but a foreign duplicate stands next to it"),
        "the filed-foreign duplicate escalates as filed, not failed: {reason}"
    );
    assert!(
        reason.contains("1005"),
        "the escalation names the filed request: {reason}"
    );
    assert_eq!(record.submitter_retry_after, None);
    // The exact filed id records before the escalation.
    assert!(record.self_filed);
    assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
    assert!(record.pending_action_intent.is_none());
    assert_eq!(report.forwards_skipped, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(report.outcomes[0].forward);
}

#[test]
fn forward_forced_unwaived_id_and_unknown_escalate_without_repeat_post() {
    // A live forced attempt carrying a new unwaived
    // finding, through the submitter: a returned filing
    // id records (self-filed, cap) with a durable revoke
    // escalation, and an ambiguous transport failure
    // escalates durably with no id claimed. Neither
    // repeats the POST.
    let dry = live();
    for (filing_error, expected_id) in [
        (
            crate::obs_gateway::FilingError::filed_unwaived(
                GeectlError::new(
                    ErrorKind::InternalError,
                    "downgrade waiver forced request 1005 with unwaived findings [source-entry-unresolved: Source0 resolves to no committed file]; revoke it",
                ),
                "1005".into(),
            ),
            Some("1005"),
        ),
        (
            crate::obs_gateway::FilingError::filed_unwaived_unknown(GeectlError::new(
                ErrorKind::Timeout,
                "create timed out; downgrade waiver forced filing may have landed with unwaived findings [source-entry-unresolved: Source0 resolves to no committed file]; check and revoke it",
            )),
            None,
        ),
    ] {
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.file_forward_filing_error = Some(filing_error);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(
            gateway.file_forward_payloads().len(),
            1,
            "no repeat POST: {:?}",
            report.outcomes
        );
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        let reason = record.escalation_reason.as_deref().expect("escalated");
        assert!(reason.contains("source-entry-unresolved"), "{reason}");
        assert!(reason.contains("revoke"), "{reason}");
        assert_eq!(record.self_filed_id.as_deref(), expected_id, "{reason}");
        assert_eq!(record.self_filed, expected_id.is_some());
        assert!(record.pending_action_intent.is_none(), "{reason}");
        assert_eq!(record.submitter_retry_after, None);
        if expected_id.is_some() {
            assert_eq!(queue.srs_filed_today(), 1, "the cap counts the landing");
        }
    }
}

#[test]
fn forward_forced_unwaived_foreign_duplicate_preserves_reason() {
    // The forced filing landed beside a foreign duplicate
    // with an unwaived finding: exact reconciliation
    // records the id and the escalation carries the
    // unwaived reason and revoke instruction; when the
    // exact id cannot yet be recovered, both ride the
    // retained intent instead of dropping.
    let dry = live();
    let unwaived_reason = "downgrade waiver forced filing landed with unwaived findings [source-entry-unresolved: Source0 resolves to no committed file]; revoke it";
    let filing_error = || {
        crate::obs_gateway::FilingError::filed_unwaived_foreign_duplicate(
            GeectlError::new(
                ErrorKind::FiledForeignDuplicate,
                format!(
                    "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; {unwaived_reason}"
                ),
            ),
            unwaived_reason.into(),
        )
    };
    // Exact id recovered.
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.file_forward_filing_error = Some(filing_error());
    gateway.search_requests = Ok(vec![
        parse_request(
            r#"<request id="1005" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>Forwarded request #1001 from alice

Update foo to 2.0</description>
</request>"#,
        )
        .expect("parse exact forward"),
    ]);
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(gateway.file_forward_payloads().len(), 1);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
    let reason = record.escalation_reason.as_deref().expect("escalated");
    assert!(reason.contains("foreign duplicate"), "{reason}");
    assert!(reason.contains("source-entry-unresolved"), "{reason}");
    assert!(reason.contains("revoke it"), "{reason}");
    // Exact id not yet recoverable: the reason rides the
    // retained intent, marked for reconcile escalation.
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.file_forward_filing_error = Some(filing_error());
    gateway.search_requests = Ok(Vec::new());
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(gateway.file_forward_payloads().len(), 1);
    assert_eq!(report.forwards_skipped, 1, "{:?}", report.outcomes);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert!(!record.self_filed);
    let intent = record
        .pending_action_intent
        .as_deref()
        .expect("intent retained for reconciliation");
    assert!(intent.contains("source-entry-unresolved"), "{intent}");
    assert!(intent.contains("revoke it"), "{intent}");
    assert!(
        crate::queue::intent_escalates_on_reconcile(intent),
        "{intent}"
    );
}

#[test]
fn submit_forced_unwaived_foreign_duplicate_reason_rides_intent() {
    // The direct-submit sibling: the exact id cannot yet
    // be recovered, so the unwaived reason and revoke
    // instruction record on the retained filing intent
    // and the outcome stays unresolved for reconciliation
    // before any re-POST.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    let unwaived_reason = "downgrade waiver forced filing landed with unwaived findings [source-entry-unresolved: Source0 resolves to no committed file]; revoke it";
    gateway.file_submit_filing_error = Some(
        crate::obs_gateway::FilingError::filed_unwaived_foreign_duplicate(
            GeectlError::new(
                ErrorKind::FiledForeignDuplicate,
                format!(
                    "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; {unwaived_reason}"
                ),
            ),
            unwaived_reason.into(),
        ),
    );
    gateway.open_requests_for_package = Ok(Vec::new());
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(gateway.file_submit_payloads.borrow().len(), 1);
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 0, "{:?}", report.outcomes);
    let entry = queue.find("foo").expect("entry");
    let intent = entry
        .action_intent
        .as_deref()
        .expect("intent retained for reconciliation");
    assert!(intent.contains("source-entry-unresolved"), "{intent}");
    assert!(intent.contains("revoke it"), "{intent}");
    assert!(
        crate::queue::intent_escalates_on_reconcile(intent),
        "{intent}"
    );
    assert!(
        report.outcomes[0].reason.contains("revoke it"),
        "{:?}",
        report.outcomes
    );
}

#[test]
fn stage_forward_filed_persists_id_and_escalation_together() {
    // Recovery at the staging boundary: the first durable
    // save carries the filed id and the escalation
    // together, and a failed save leaves neither — the
    // intent still stands instead of an apparently
    // ordinary successful filing.
    let dry = live();
    let candidate = ForwardCandidate {
        factory_package: "foo".into(),
        mapping: MappingCheck::Unconfirmed,
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        devel_project: "devel:languages:python".to_string(),
        binding_head: None,
        fingerprint: "fp-1".to_string(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    };
    let setup = |path: &str| {
        let mut queue = Queue::open(path).unwrap();
        let mut record = forward_record();
        record.pending_action_intent = Some("file forward for foo".to_string());
        queue.reviews_mut().push(record);
        queue.save(&dry).unwrap();
        queue
    };
    // Successful save: id, decision and escalation together.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json").to_str().unwrap().to_string();
    let mut queue = setup(&path);
    let reason = stage_forward_filed(
        &mut queue,
        &candidate,
        "1005",
        ForwardFiledMark::Filed,
        Some("forward for foo filed as 1005 with an unwaived finding; revoke it".to_string()),
        &dry,
    )
    .expect("stage saves")
    .expect("reason staged");
    assert!(reason.contains("file forward for foo"), "{reason}");
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let record = queue.find_review("default", "obs:1001").expect("record");
    assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
    assert!(
        record
            .escalation_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("revoke it")),
        "{:?}",
        record.escalation_reason
    );
    assert!(record.pending_action_intent.is_none());
    assert_eq!(queue.decisions().len(), 1);
    drop(queue);
    // Failed save: neither the id nor the escalation is
    // durable, and the intent still stands.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json").to_str().unwrap().to_string();
    let mut queue = setup(&path);
    let mut perms = std::fs::metadata(dir.path()).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o555);
    }
    std::fs::set_permissions(dir.path(), perms).unwrap();
    let result = stage_forward_filed(
        &mut queue,
        &candidate,
        "1005",
        ForwardFiledMark::Filed,
        Some("forward for foo filed as 1005 with an unwaived finding; revoke it".to_string()),
        &dry,
    );
    let mut perms = std::fs::metadata(dir.path()).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o755);
    }
    std::fs::set_permissions(dir.path(), perms).unwrap();
    assert!(result.is_err(), "the staged save must fail read-only");
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let record = queue.find_review("default", "obs:1001").expect("record");
    assert_eq!(record.self_filed_id, None);
    assert!(!record.self_filed);
    assert_eq!(record.escalation_reason, None);
    assert_eq!(
        record.pending_action_intent.as_deref(),
        Some("file forward for foo")
    );
    assert!(queue.decisions().is_empty());
}

#[test]
fn forward_bracket_ambiguous_create_retains_intent_for_reconciliation() {
    // The bracket attempt passed validation with a new
    // warning and the create POST failed ambiguously:
    // no refusal rule, so the intent stays unresolved
    // and the next cycle reconciles exactly before any
    // re-POST instead of clearing as a proven refusal.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.file_forward = Err(GeectlError::new(
        ErrorKind::Timeout,
        "create timed out; downgrade waiver bracket attempt failed with unwaived findings [copyright-holder-removed: holder dropped]; the filing may have landed and must reconcile before any retry",
    ));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(gateway.file_forward_payloads().len(), 1);
    assert_eq!(report.escalated, 0, "{:?}", report.outcomes);
    assert_eq!(report.forwards_skipped, 1, "{:?}", report.outcomes);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert!(
        record.pending_action_intent.is_some(),
        "intent retained for exact reconciliation"
    );
    assert!(!record.self_filed);
    assert_eq!(record.escalation_reason, None);
}

#[test]
fn forward_filed_foreign_ambiguous_exact_records_one_id_and_escalates() {
    // The forward filed next to a foreign duplicate and two
    // exact open forwards stand: one filing landed, so one
    // exact id records (self-filed id, cap count) and the
    // escalation names every exact id. Retrying into the
    // live evaluation would reconcile the exact id but
    // never escalate the foreign duplicate beside it.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Err(GeectlError::new(
        ErrorKind::FiledForeignDuplicate,
        "filed submit request 1006: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
    ));
    gateway.search_requests = Ok(vec![
        parse_request(
            r#"<request id="1006" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>Forwarded request #1001 from alice

Update foo to 2.0</description>
</request>"#,
        )
        .expect("parse exact forward"),
        parse_request(
            r#"<request id="1005" creator="alice">
  <action type="submit">
<source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
<target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>Forwarded request #1001 from alice

Update foo to 2.0</description>
</request>"#,
        )
        .expect("parse exact forward"),
    ]);
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.forwards_skipped, 0, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert!(record.self_filed);
    assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
    assert!(record.pending_action_intent.is_none());
    assert_eq!(record.submitter_retry_after, None);
    let reason = record.escalation_reason.as_deref().expect("escalated");
    assert!(
        reason.contains("1005") && reason.contains("1006"),
        "the escalation names every exact forward: {reason}"
    );
    // Honest recording wording: the geectl error names 1006
    // as the filed forward, so the reason must not assert
    // the recorded 1005 is the one this filing landed as.
    assert!(
        reason.contains("recording 1005 as filed") && !reason.contains("filed as 1005"),
        "the escalation records one exact id undecidably: {reason}"
    );
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn forward_generic_already_exists_escalates_as_submit_duplicate() {
    // A generic AlreadyExists — no guard wording — routes to
    // the submit-duplicate branch, not the foreign-guard
    // branch: the open request is a submit for this package,
    // so the forward escalates as a submit duplicate instead
    // of a refused forward, and never retries.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Err(GeectlError::new(ErrorKind::AlreadyExists, "already exists"));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    let reason = record.escalation_reason.as_deref().expect("escalated");
    assert!(
        reason.starts_with("submit request already open for foo"),
        "the generic duplicate escalates as a submit duplicate, not a refused forward: {reason}"
    );
    assert_eq!(record.submitter_retry_after, None);
    assert!(!record.self_filed);
    assert_eq!(report.forwards_skipped, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(report.outcomes[0].forward);
}

fn cap_stopped_alias(queue: &mut Queue) -> (FakeObsGateway, Config) {
    let mut record = forward_record();
    record.instance = "production".into();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut client = forward_filing_gateway();
    client.devel_project = Ok(None);
    client.devel_project_by_key.insert(
        "alias".into(),
        ("devel:languages:python".into(), "foo".into()),
    );
    forward_factory_spec(&mut client, "alias");
    let mut gateway = FakeObsGateway::new();
    gateway.by_instance.insert("production".into(), client);
    let mut cfg = config(Some(0));
    cfg.watch_all_packages = true;
    let report = run_submitter(queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_cap_stopped, 1);
    cfg.daily_sr_cap = Some(10);
    (gateway, cfg)
}

#[test]
fn excluded_cap_stopped_alias_cannot_hide_a_new_destination_during_client_loss() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let (mut gateway, mut cfg) = cap_stopped_alias(&mut queue);
    let mut client = gateway.by_instance.remove("production").unwrap();
    cfg.exclusions.push("alias".into());
    let cached = queue.reviews()[0].clone();
    assert_eq!(cached.forward_factory_package.as_deref(), Some("alias"));
    assert_eq!(cached.forward_verdict.as_deref(), Some("DUE"));
    let excluded = std::collections::BTreeSet::from(["alias".to_string()]);
    run_submitter_in_scope(
        &mut queue,
        &gateway,
        &cfg,
        Some("default"),
        &live(),
        crate::live_gate::MayAct::resolve(&cfg, &live(), true),
        EntryMembership::maintained(Some(&excluded)),
    )
    .unwrap();
    assert_eq!(queue.reviews()[0], cached);

    for testing in [true, false] {
        let report = run_submitter(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            testing,
        )
        .unwrap();
        assert_eq!(report.escalated, 0);
        assert_eq!(report.forwards_evaluated, 0);
        drop(queue);
        queue = Queue::open(path).unwrap();
    }
    let unresolved = queue.reviews()[0].clone();
    let mapping = client.devel_project_by_key.remove("alias").unwrap();
    client
        .devel_project_by_key
        .insert("replacement".into(), mapping);
    forward_factory_spec(&mut client, "replacement");
    gateway.by_instance.insert("production".into(), client);
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_held, 1, "{:?}", report.outcomes);
    assert!(
        gateway.by_instance["production"]
            .file_forward_payloads()
            .is_empty()
    );
    assert!(unresolved.testing_mapping_hold);
    assert_eq!(
        unresolved.forward_factory_package,
        cached.forward_factory_package
    );
    assert!(unresolved.testing_factory_package.is_none());
    assert!(unresolved.testing_review_fingerprint().is_none());
    let record = &queue.reviews()[0];
    let key = record.testing_review_fingerprint().unwrap();
    assert!(!record.answers_forward_decision("alias", &key));
    queue
        .record_handoff_decision(
            "replacement",
            HandoffDecision::new(&key, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(
        gateway.by_instance["production"].file_forward_payloads()[0].target_package(),
        "replacement"
    );
}

#[test]
fn testing_basename_supersedes_cap_held_alias_when_client_is_missing() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let (mut gateway, mut cfg) = cap_stopped_alias(&mut queue);
    let client = gateway.by_instance.get_mut("production").unwrap();
    let mapping = client.devel_project_by_key.remove("alias").unwrap();
    client.devel_project_by_key.insert("foo".into(), mapping);
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
    assert_eq!(report.forwards_held, 1);
    drop(queue);
    let client = gateway.by_instance.remove("production").unwrap();
    let mut queue = Queue::open(path).unwrap();
    let held = queue.reviews()[0].clone();
    assert_eq!(held.forward_factory_package.as_deref(), Some("alias"));
    cfg.exclusions.push("alias".into());
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.escalated, 0);
    assert_eq!(report.forwards_skipped, 1);
    assert_eq!(held.testing_factory_package.as_deref(), Some("foo"));
    cfg.exclusions.clear();
    for (name, skipped) in [("alias", 0), ("foo", 1)] {
        let names = std::collections::BTreeSet::from([name.to_string()]);
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            crate::live_gate::MayAct::resolve(&cfg, &live(), false),
            EntryMembership::maintained(Some(&names)),
        )
        .unwrap();
        assert_eq!(report.escalated, 0);
        assert_eq!(report.forwards_skipped, skipped);
        assert_eq!(queue.reviews()[0], held);
    }
    gateway.by_instance.insert("production".into(), client);
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_held, 1);
    assert!(
        gateway.by_instance["production"]
            .file_forward_payloads()
            .is_empty()
    );
}

#[test]
fn excluded_cap_held_alias_waits_for_client_and_scope_without_escalating() {
    check_excluded_cap_held_alias(false);
}

#[test]
fn graduated_forward_defers_on_the_later_cap_held_alias_without_a_client() {
    check_excluded_cap_held_alias(true);
}

fn check_excluded_cap_held_alias(graduated: bool) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let mut record = forward_record();
    record.instance = "production".into();
    queue.reviews_mut().push(record);
    let mut client = forward_filing_gateway();
    client.devel_project = Ok(None);
    let initial = if graduated { "old-alias" } else { "alias" };
    client.devel_project_by_key.insert(
        initial.into(),
        ("devel:languages:python".into(), "foo".into()),
    );
    forward_factory_spec(&mut client, "alias");
    let mut gateway = FakeObsGateway::new();
    gateway.by_instance.insert("production".into(), client);
    let mut cfg = config(Some(0));
    cfg.watch_all_packages = true;
    if graduated {
        let mut entry = stamped_entry_for("old-alias");
        entry.instance = "production".into();
        entry.testing_graduated = true;
        queue.add(entry, DedupChecks::none(), &live()).unwrap();
        let client = gateway.by_instance.get_mut("production").unwrap();
        forward_factory_spec(client, "old-alias");
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
        assert_eq!(report.forwards_cap_stopped, 1);
        assert!(!queue.reviews()[0].forward_withheld());
        let client = gateway.by_instance.get_mut("production").unwrap();
        let mapping = client.devel_project_by_key.remove(initial).unwrap();
        client.devel_project_by_key.insert("alias".into(), mapping);
    }
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_cap_stopped, 1);
    drop(queue);

    cfg.daily_sr_cap = Some(10);
    cfg.exclusions.push("alias".into());
    let client = gateway.by_instance.remove("production").unwrap();
    let mut queue = Queue::open(path).unwrap();
    let deferred = queue.reviews()[0].clone();
    assert_eq!(deferred.forward_verdict.as_deref(), Some("DUE"));
    assert_eq!(deferred.forward_factory_package.as_deref(), Some("alias"));
    assert_eq!(
        deferred.testing_factory_package.as_deref(),
        graduated.then_some("old-alias")
    );
    assert!(!deferred.forward_withheld());
    queue.set_notifier(crate::notify::Notifier::with_urls(
        Some("https://discord.example/hook".into()),
        None,
        std::sync::Arc::new(crate::http::FakeHttpClient::new()),
    ));
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.escalated, 0);
    assert_eq!(report.forwards_evaluated, 0);
    assert_eq!(queue.notifier().pending_len(), 0);
    assert_eq!(queue.reviews()[0], deferred);
    drop(queue);

    gateway.by_instance.insert("production".into(), client);
    let mut queue = Queue::open(path).unwrap();
    assert_eq!(queue.reviews()[0], deferred);
    cfg.exclusions.clear();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_filed, 1);
    let payloads = gateway.by_instance["production"]
        .file_forward_payloads
        .borrow();
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0].target_package(), "alias");
}

#[test]
fn cap_held_forward_keeps_its_factory_destination_after_exclusion() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_filing_gateway();
    gateway.devel_project = Ok(None);
    gateway.devel_project_by_key.insert(
        "alias".into(),
        ("devel:languages:python".into(), "foo".into()),
    );
    forward_factory_spec(&mut gateway, "alias");
    let mut cfg = config(Some(0));
    cfg.watch_all_packages = true;
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_cap_stopped, 1);
    drop(queue);
    let mut queue = Queue::open(path).unwrap();
    cfg.exclusions.push("alias".into());
    let report =
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
    assert_eq!(report.forwards_evaluated, 0);
    let record = &queue.reviews()[0];
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    assert_eq!(record.forward_factory_package.as_deref(), Some("alias"));
    assert!(record.testing_factory_package.is_none());
    drop(queue);

    cfg.daily_sr_cap = Some(10);
    gateway.devel_project_by_key.clear();
    for _ in 0..3 {
        let mut queue = Queue::open(path).unwrap();
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert!(gateway.file_forward_payloads.borrow().is_empty());
        assert_eq!(report.forwards_evaluated, 0);
        assert_eq!(report.forwards_skipped, 1);
        assert_eq!(
            queue.reviews()[0].forward_factory_package.as_deref(),
            Some("alias")
        );
        queue.save(&live()).unwrap();
    }

    // A fresh mapping can prove either a rename or a return to the devel name.
    for name in ["replacement", "foo"] {
        let copy = dir.path().join(format!("{name}.json"));
        std::fs::copy(path, &copy).unwrap();
        let mut queue = Queue::open(copy.to_str().unwrap()).unwrap();
        gateway.devel_project_by_key.clear();
        gateway
            .devel_project_by_key
            .insert(name.into(), ("devel:languages:python".into(), "foo".into()));
        forward_factory_spec(&mut gateway, name);
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_filed, 1);
        let payloads = gateway.file_forward_payloads.take();
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].target_package(), name);
    }
}

#[test]
fn forward_filings_count_toward_the_daily_cap() {
    let _clock = crate::observer::PinnedToday::pin();
    // Two DUE forwards, cap 1: the first files, the second is
    // skipped — a filed forward counts toward the cap through
    // its `filed` decision, since it has no queue entry to mark.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut second = forward_record();
    second.reference = "obs:1002".to_string();
    queue.reviews_mut().push(second);
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(1)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 2);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(report.forwards_skipped, 0);
    assert_eq!(report.forwards_cap_stopped, 1);
    assert_eq!(
        report
            .outcomes
            .iter()
            .filter(|outcome| outcome.outcome == "cap-stopped")
            .count(),
        1
    );
    assert_eq!(
        queue
            .decisions()
            .iter()
            .filter(|decision| decision.decision == "filed")
            .count(),
        1
    );
    assert_eq!(queue.srs_filed_today(), 1);
    assert_eq!(
        queue
            .reviews()
            .iter()
            .filter(|record| record.self_filed)
            .count(),
        1
    );
}

#[test]
fn forward_filings_file_with_unlimited_cap() {
    let _clock = crate::observer::PinnedToday::pin();
    // A 0 daily SR cap is unlimited (None): the live run files
    // both DUE forwards instead of stopping at the cap — the
    // forward half of the direct-submit pin above, which files
    // with the same unlimited cap.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut second = forward_record();
    second.reference = "obs:1002".to_string();
    queue.reviews_mut().push(second);
    let gateway = forward_filing_gateway();
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(None),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 2);
    assert_eq!(report.forwards_filed, 2);
    assert_eq!(report.forwards_skipped, 0);
    assert_eq!(report.forwards_cap_stopped, 0);
    assert_eq!(
        queue
            .decisions()
            .iter()
            .filter(|decision| decision.decision == "filed")
            .count(),
        2
    );
    // No srs_filed_today assertion: the fake files both
    // forwards under the same SR id, so the distinct-id tally
    // stays 1 — the filed decisions and self_filed marks above
    // are the pins that both forwards filed.
    assert_eq!(
        queue
            .reviews()
            .iter()
            .filter(|record| record.self_filed)
            .count(),
        2
    );
}

#[test]
fn forward_filings_see_a_reserved_slot() {
    let _clock = crate::observer::PinnedToday::pin();
    // Cap 1, and the dispatcher has already reserved the only
    // slot for a direct filing still in flight: a forward must
    // not take it — the submitter's refusal reads the same gate
    // the dispatcher reserves from, not just the filed count.
    // With the filed count alone the forward would file here
    // (nothing filed yet) and steal the direct filing's slot.
    let dry = live();
    let mut queue = test_queue();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    assert!(queue.reserve_sr_slot(Some(1), &entry));
    let gateway = forward_gateway();
    let candidate = ForwardCandidate {
        factory_package: "foo".into(),
        mapping: MappingCheck::Unconfirmed,
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        devel_project: "devel:languages:python".to_string(),
        binding_head: None,
        fingerprint: "fp".to_string(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    };
    let original = geectl::obs::Request {
        id: 1001,
        creator: "alice".to_string(),
        title: None,
        description: String::new(),
        actions: Vec::new(),
        action_diffs: Vec::new(),
        priority: None,
        state: geectl::obs::RequestStateInfo {
            name: geectl::obs::RequestState::New,
            who: "alice".to_string(),
            when: String::new(),
            created: None,
            superseded_by: None,
            approver: None,
            comment: String::new(),
        },
        reviews: Vec::new(),
        history: Vec::new(),
        accept_at: None,
    };
    let outcome = file_forward(
        &mut queue,
        &gateway,
        &config(Some(1)),
        &candidate,
        &original,
        &candidate.package,
        &dry,
    )
    .expect("forward filing");
    assert!(matches!(
        outcome,
        ForwardOutcome::CapStopped(reason)
            if reason == crate::queue::DAILY_SR_CAP_REASON
    ));
    // Once the direct filing's reservation is released the slot
    // is free again — it was held, not spent.
    queue.release_sr_slot(&entry);
    assert_eq!(queue.sr_slots_remaining(Some(1)), Some(1));
}

#[test]
fn forward_changes_read_failure_defers_without_inline_retry() {
    // No freshcrab-side retry layer: one failed devel
    // `.changes` read (past geectl's own retry layer) defers
    // the forward as Retryable instead of re-issuing inline.
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.source_file = Ok(
        "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
            .to_string(),
    );
    gateway.source_file_failures = std::cell::RefCell::new(1);
    let candidate = ForwardCandidate {
        factory_package: "foo".into(),
        mapping: MappingCheck::Unconfirmed,
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        devel_project: "devel:languages:python".to_string(),
        binding_head: Some("1".to_string()),
        fingerprint: String::new(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    };
    let original = parse_request(accepted_request_xml()).expect("parse request");
    assert!(matches!(
        build_forward_payload(&gateway, &candidate, &original, &candidate.package),
        Err(ForwardBuildError::Retryable(_))
    ));
    // The injected failure was consumed by the single read.
    assert_eq!(*gateway.source_file_failures.borrow(), 0);
    // A missing `.changes` file is not a transient read
    // failure: retrying reads the same pinned tree and
    // misses the same file, so the forward escalates
    // (Fatal) instead of deferring hourly forever.
    gateway.source_file = Err(GeectlError::new(ErrorKind::NotFound, "no such file"));
    assert!(
        matches!(
            build_forward_payload(&gateway, &candidate, &original, &candidate.package),
            Err(ForwardBuildError::Fatal(reason))
                if reason.contains("no .changes file")
        ),
        "missing .changes must escalate, not defer"
    );
}

#[test]
fn forward_expanded_move_refuses_and_expanded_identity_pins() {
    // The plain listings agree (a link target move leaves
    // the `_link` entry standing) but the expanded identity
    // moved since the reviewed revision: the forward
    // refuses instead of filing the retargeted tree. When
    // the expanded identities agree, the payload pins the
    // expanded identity, not the binding revision.
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.source_file = Ok(
        "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
            .to_string(),
    );
    gateway.source_srcmd5 = Some("ffffffffffffffffffffffffffffffff".to_string());
    gateway.source_srcmd5_by_rev.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "1".to_string(),
        ),
        Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string()),
    );
    let candidate = ForwardCandidate {
        factory_package: "foo".into(),
        mapping: MappingCheck::Unconfirmed,
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        devel_project: "devel:languages:python".to_string(),
        binding_head: Some("1".to_string()),
        fingerprint: String::new(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    };
    let original = parse_request(accepted_request_xml()).expect("parse request");
    assert!(matches!(
        build_forward_payload(&gateway, &candidate, &original, &candidate.package),
        Err(ForwardBuildError::Fatal(_))
    ));
    gateway.source_srcmd5 = Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string());
    let Ok(payload) = build_forward_payload(&gateway, &candidate, &original, &candidate.package)
    else {
        panic!("forward payload");
    };
    assert_eq!(
        payload.source_rev(),
        Some(crate::test_support::TEST_SOURCE_SRCMD5)
    );
    // The `.changes` entry and CVEs come from the pinned
    // expanded tree, not the unexpanded binding revision.
    assert_eq!(
        gateway.source_file_revs.borrow().as_slice(),
        [Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string())]
    );
    // A linked devel package under a numeric binding: the
    // expansion floats with the link target, and both
    // expanded identities are recomputed now, so their
    // agreement does not prove the reviewed expansion.
    // Fail closed instead of filing today's expansion
    // under the old approval.
    gateway.source_files = Ok(BTreeMap::from([
        (
            "_link".to_string(),
            "cccccccccccccccccccccccccccccccc".to_string(),
        ),
        (
            "foo.changes".to_string(),
            "dddddddddddddddddddddddddddddddd".to_string(),
        ),
    ]));
    gateway.source_expansion_floats = true;
    assert!(
        matches!(
            build_forward_payload(&gateway, &candidate, &original, &candidate.package),
            Err(ForwardBuildError::Fatal(_))
        ),
        "numeric binding on a linked devel package must refuse"
    );
    // A digest binding naming a different tree than the
    // expanded identity being filed (the unexpanded
    // revision, or a stale expanded one) refuses the same
    // way, linked or not.
    gateway.source_expansion_floats = false;
    gateway.source_files = Ok(gate_files());
    let mut digest_candidate = ForwardCandidate {
        factory_package: candidate.factory_package.clone(),
        mapping: candidate.mapping,
        instance: candidate.instance.clone(),
        reference: candidate.reference.clone(),
        package: candidate.package.clone(),
        devel_project: candidate.devel_project.clone(),
        binding_head: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
        fingerprint: candidate.fingerprint.clone(),
        hold: candidate.hold,
        approver: candidate.approver.clone(),
        review_id: candidate.review_id.clone(),
        snapshot: candidate.snapshot.clone(),
        head: candidate.head.clone(),
    };
    assert!(
        matches!(
            build_forward_payload(
                &gateway,
                &digest_candidate,
                &original,
                &digest_candidate.package
            ),
            Err(ForwardBuildError::Fatal(_))
        ),
        "digest binding naming another tree must refuse"
    );
    // The digest binding naming exactly the expanded
    // identity being filed proves the reviewed expansion,
    // even on a linked devel package.
    gateway.source_expansion_floats = true;
    digest_candidate.binding_head = Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string());
    let Ok(payload) = build_forward_payload(
        &gateway,
        &digest_candidate,
        &original,
        &digest_candidate.package,
    ) else {
        panic!("forward payload on an expanded-digest binding");
    };
    assert_eq!(
        payload.source_rev(),
        Some(crate::test_support::TEST_SOURCE_SRCMD5)
    );
    gateway.source_expansion_floats = false;
    // An unprovable expanded identity (an unsettled service,
    // a broken link) is not a moved tree: the forward defers
    // instead of escalating on a transient state.
    gateway.source_srcmd5 = None;
    assert!(matches!(
        build_forward_payload(&gateway, &candidate, &original, &candidate.package),
        Err(ForwardBuildError::Retryable(_))
    ));
}

#[test]
fn forward_numeric_binding_refuses_when_one_listing_floats() {
    // A numeric binding proves the reviewed expansion
    // only when neither listing floats. Exactly one
    // floating listing still refuses: a linkinfo- or
    // serviceinfo-only listing floats without a `_link`
    // or `_service` entry, so the plain files agree and
    // only the floats leg can catch it — in either
    // direction (current floats, pinned does not, and
    // the reverse).
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.source_file = Ok(
        "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
            .to_string(),
    );
    let candidate = ForwardCandidate {
        factory_package: "foo".into(),
        mapping: MappingCheck::Unconfirmed,
        instance: "default".to_string(),
        reference: "obs:1001".to_string(),
        package: "foo".to_string(),
        devel_project: "devel:languages:python".to_string(),
        binding_head: Some("1".to_string()),
        fingerprint: String::new(),
        hold: false,
        approver: None,
        review_id: None,
        snapshot: None,
        head: None,
    };
    let original = parse_request(accepted_request_xml()).expect("parse request");
    let pinned = (
        "devel:languages:python".to_string(),
        "foo".to_string(),
        "1".to_string(),
    );
    // Current listing floats, pinned listing does not.
    gateway.source_expansion_floats = true;
    gateway
        .source_expansion_floats_by_rev
        .insert(pinned.clone(), false);
    assert!(
        matches!(
            build_forward_payload(&gateway, &candidate, &original, &candidate.package),
            Err(ForwardBuildError::Fatal(_))
        ),
        "current-only floating listing must refuse a numeric binding"
    );
    // Pinned listing floats, current listing does not.
    gateway.source_expansion_floats = false;
    gateway.source_expansion_floats_by_rev.insert(pinned, true);
    assert!(
        matches!(
            build_forward_payload(&gateway, &candidate, &original, &candidate.package),
            Err(ForwardBuildError::Fatal(_))
        ),
        "pinned-only floating listing must refuse a numeric binding"
    );
}

#[test]
fn forward_read_failure_keeps_due_verdict_and_defers() {
    // A failed read is not a verdict: the recorded DUE verdict
    // stays, the candidate is deferred for an hour, and the run
    // skips it instead of stamping UNKNOWN over it.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    gateway.show_request = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.forwards_skipped, 1);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    let until = record
        .submitter_retry_after
        .as_deref()
        .and_then(|until| until.parse::<u64>().ok())
        .expect("retry set");
    assert!(until > now_unix());
    // The retry is honored: the next cycle skips the candidate
    // until the hour is up.
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 0);
}

#[test]
fn forward_undecidable_state_keeps_due_verdict_and_defers() {
    // An undecidable read is not a verdict either: over-limit
    // open requests leave the recorded DUE standing, defer the
    // candidate for an hour, and skip it instead of stamping
    // UNKNOWN over it — like a failed read.
    let dry = live();
    let mut queue = test_queue();
    let mut record = forward_record();
    record.forward_verdict = Some("DUE".to_string());
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    forward_factory_spec(&mut gateway, "foo");
    forward_devel_spec(&mut gateway, "foo");
    gateway.open_requests_for_package = Ok((0..51).map(|id| id.to_string()).collect());
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    assert_eq!(report.forwards_skipped, 1);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    let until = record
        .submitter_retry_after
        .as_deref()
        .and_then(|until| until.parse::<u64>().ok())
        .expect("retry set");
    assert!(until > now_unix());
    // The retry is honored: the next cycle skips the candidate
    // until the hour is up.
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 0);
}

#[test]
fn forward_read_auth_failure_stops_the_run() {
    // An authentication failure on the read phase stops the
    // whole forward run with an error: the second candidate is
    // never evaluated and no verdict is touched.
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut second = forward_record();
    second.reference = "obs:1002".to_string();
    queue.reviews_mut().push(second);
    let mut gateway = forward_gateway();
    gateway.show_request = Err(GeectlError::new(ErrorKind::AuthFailed, "401"));
    let err = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect_err("an auth failure must fail the run");
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    for record in queue.reviews() {
        assert_eq!(record.forward_verdict, None);
        assert_eq!(record.submitter_retry_after, None);
    }
}

#[test]
fn forward_in_factory_with_current_files_is_in_factory() {
    // Factory already holds 2.0, the devel version: the change
    // already landed, so the verdict is IN-FACTORY and nothing
    // files — not DUE. DUE without proof or older files is
    // reachable only for a package Factory does not hold, and
    // this build reads that case UNKNOWN (no source-history
    // leaf in geectl exposes the first revision).
    let dry = live();
    let mut queue = test_queue();
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_factory_spec_at(&mut gateway, "foo", "2.0");
    forward_devel_spec(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 0);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("IN-FACTORY"));
    assert!(!record.self_filed);
}

#[test]
fn unrelated_alias_forward_never_strands_a_direct_filing() {
    for (excluded, ambiguous) in [(false, false), (true, false), (false, true)] {
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &live())
            .unwrap();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.file_submit = Ok(Some(("1400002".into(), Vec::new())));
        gateway.devel_project = Ok(None);
        let source = ("devel:languages:python".into(), "foo".into());
        gateway
            .devel_project_by_key
            .insert("alias".into(), source.clone());
        if ambiguous {
            gateway
                .devel_project_by_key
                .insert("another".into(), source);
        }
        forward_factory_spec(&mut gateway, "alias");
        let mut cfg = config(Some(10));
        if excluded {
            cfg.exclusions.push("alias".into());
        }
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
        assert_eq!(report.forwards_filed, usize::from(!excluded && !ambiguous));
    }
}

#[test]
fn direct_blocked_when_forward_becomes_due_in_the_same_run() {
    // The stranded-forward gate reads the recorded verdict, and
    // DUE verdicts are recorded only by the forward evaluation
    // after the direct filings — so without the submitter's
    // stranded re-check, the direct filing for foo would file
    // in this run and the forward only after it.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "pending");
    let outcome = report
        .outcomes
        .iter()
        .find(|outcome| !outcome.forward)
        .expect("direct outcome");
    assert_eq!(outcome.outcome, "skipped");
    assert!(
        outcome.reason.contains("forward"),
        "the skip names the forward: {}",
        outcome.reason
    );
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert!(record.self_filed);
}

#[test]
fn direct_blocked_when_forward_becomes_due_under_renamed_devel_package() {
    // The devel package is renamed (bar for Factory foo): the
    // gate matches the record by the devel package name, so the
    // submitter's stranded re-check does too.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    {
        use crate::review_queue::{ReviewBinding, ReviewRecord};
        let mut record = ReviewRecord::new(
            "obs:1001",
            "default",
            "obs",
            "Update bar to 2.0",
            "alice",
            Some(ReviewBinding {
                source_repository: "home:alice:branches:devel:languages:python/bar".to_string(),
                source_commit: Some("1".to_string()),
                target_repository: "devel:languages:python/bar".to_string(),
                target_commit: None,
            }),
        );
        record.verdict_role = "own-change".to_string();
        queue.reviews_mut().push(record);
    }
    let mut gateway = forward_gateway();
    gateway.devel_project = Ok(None);
    gateway.devel_project_by_key.insert(
        "foo".into(),
        ("devel:languages:python".into(), "bar".into()),
    );
    gateway.owners = Ok(vec![Owner {
        root_project: "devel:languages:python".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("bar".to_string()),
        persons: vec![NamedRole {
            name: "alice".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }],
        groups: Vec::new(),
    }]);
    forward_factory_spec(&mut gateway, "foo");
    forward_devel_spec(&mut gateway, "bar");
    forward_devel_changes(&mut gateway, "bar");
    gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let mut cfg = config(Some(10));
    cfg.packages = vec!["foo".into()];
    let names = std::collections::BTreeSet::from(["foo".to_string()]);
    let report = run_submitter_in_scope(
        &mut queue,
        &gateway,
        &cfg,
        Some("default"),
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::maintained(Some(&names)),
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_filed, 1);
    assert_eq!(
        gateway.file_forward_payloads.borrow()[0].target_package(),
        "foo"
    );
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "pending");
}

#[test]
fn direct_blocked_when_renamed_devel_forward_is_due_beside_factory_name_candidate() {
    // The devel package is renamed (bar for Factory foo) and a
    // Factory-name candidate coexists: the renamed forward is
    // DUE while the Factory-name candidate is stale — the live
    // mapping names bar, so it reads WRONG-DEVEL, never
    // IN-FACTORY — and the stranded re-check must judge both
    // and block the direct filing on the renamed one.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.reviews_mut().push(forward_record());
    {
        use crate::review_queue::{ReviewBinding, ReviewRecord};
        let mut record = ReviewRecord::new(
            "obs:1002",
            "default",
            "obs",
            "Update bar to 2.0",
            "alice",
            Some(ReviewBinding {
                source_repository: "home:alice:branches:devel:languages:python/bar".to_string(),
                source_commit: Some("1".to_string()),
                target_repository: "devel:languages:python/bar".to_string(),
                target_commit: None,
            }),
        );
        record.verdict_role = "own-change".to_string();
        queue.reviews_mut().push(record);
    }
    let mut gateway = forward_gateway();
    gateway.devel_project = Err(GeectlError::new(ErrorKind::NotFound, "404"));
    gateway.devel_project_by_key.insert(
        "foo".into(),
        ("devel:languages:python".into(), "bar".into()),
    );
    gateway.owners = Ok(vec![
        Owner {
            root_project: "devel:languages:python".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("foo".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: Vec::new(),
        },
        Owner {
            root_project: "devel:languages:python".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("bar".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: Vec::new(),
        },
    ]);
    forward_factory_spec_at(&mut gateway, "foo", "2.0");
    forward_devel_spec(&mut gateway, "foo");
    forward_factory_spec(&mut gateway, "bar");
    forward_devel_spec_at(&mut gateway, "bar", "2.1");
    forward_devel_changes(&mut gateway, "bar");
    gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let mut cfg = config(Some(10));
    cfg.packages = vec!["foo".into()];
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.forwards_evaluated, 1);
    assert_eq!(report.forwards_skipped, 1);
    assert_eq!(report.forwards_filed, 1);
    let payloads = gateway.file_forward_payloads.borrow();
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0].source_package(), "bar");
    assert_eq!(payloads[0].target_package(), "foo");
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "pending");
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1002")
        .expect("record");
    assert!(record.self_filed);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict, None);
}

#[test]
fn direct_blocked_when_devel_already_at_upstream() {
    // Devel already holds the entry's upstream version: the
    // update already landed, so the direct filing drops instead
    // of filing over it. The landed leg needs no forward
    // evaluation, so it judges with no acting login or filing
    // instance either.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    gateway.devel_version = Ok(Some("2.0".to_string()));
    let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "pending");
    let outcome = &report.outcomes[0];
    assert_eq!(outcome.outcome, "skipped");
    assert!(
        outcome.reason.contains("devel"),
        "the skip names devel: {}",
        outcome.reason
    );
}

#[test]
fn direct_files_when_forward_is_not_due() {
    // Factory already holds 2.0, the devel version: the forward
    // is IN-FACTORY, not DUE, so the stranded leg passes and
    // the direct filing files.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    forward_factory_spec_at(&mut gateway, "foo", "2.0");
    forward_devel_spec(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(report.direct_skipped, 0);
    assert_eq!(report.forwards_filed, 0);
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert_eq!(record.forward_verdict.as_deref(), Some("IN-FACTORY"));
}

#[test]
fn direct_defers_when_forward_state_cannot_be_read() {
    // The forward state cannot be read: the direct filing
    // defers for an hour instead of filing over a forward
    // nobody can judge, and the forward evaluation defers the
    // candidate the same way.
    let dry = live();
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.reviews_mut().push(forward_record());
    let mut gateway = forward_gateway();
    gateway.show_request = Err(GeectlError::new(ErrorKind::InternalError, "boom"));
    let report = run_submitter(
        &mut queue,
        &gateway,
        &config(Some(10)),
        Some("default"),
        &dry,
        false,
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.forwards_skipped, 1);
    let entry = queue
        .entries()
        .iter()
        .find(|entry| entry.package == "foo")
        .expect("entry");
    let filing = entry.pending_filing.as_ref().expect("filing kept");
    assert!(filing.retry_after.is_some());
    assert_eq!(entry.status, "pending");
}

/// A queue holding one proven 3-member batch with its one
/// pending filing recorded, ready for the submitter.
fn batch_submit_queue(testing: bool) -> (Queue, String) {
    let dry = live();
    let mut queue = test_queue();
    for i in 0..3 {
        let package = format!("pkg{i}");
        let mut entry = QueueEntry::new(
            &package,
            "24.08",
            "24.12",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        let files = gate_files();
        assert!(entry.record_gate_green_stamped(
            files,
            crate::provenance::EvidenceProvenance::Attested,
            crate::test_support::attested_gate_checks()
        ));
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                &package,
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        assert!(
            entry.record_gate_build_stamped("obs", crate::provenance::EvidenceProvenance::Attested)
        );
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
            crate::provenance::EvidenceProvenance::Proven
        ));
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        record_go_verdict(&mut queue, &package, &tree, &dry);
    }
    queue.regroup_batches(3, &dry, &std::collections::BTreeSet::new(), |_| {
        crate::batch::DevelResolution::Resolved("KDE:Gear".into())
    });
    let batch_id = queue.batches()[0].id.clone();
    queue.set_batch_branch_project(&batch_id, "home:alice:branches:kde-gear-24.12", &dry);
    for i in 0..3 {
        let package = format!("pkg{i}");
        let tree = queue
            .find(&package)
            .unwrap()
            .gate_stamp
            .as_ref()
            .unwrap()
            .tree
            .clone();
        let mut filing = submit_filing_for(&package, tree);
        filing.source_project = "home:alice:branches:kde-gear-24.12".to_string();
        filing.target_project = "KDE:Gear".to_string();
        queue
            .record_batch_member_filing(&batch_id, &package, filing, &dry)
            .unwrap();
    }
    queue
        .record_batch_pending_filing(&batch_id, testing, &dry)
        .unwrap();
    (queue, batch_id)
}

fn batch_gateway() -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.branch_subproject_packages_by_key.insert(
        "home:alice:branches:kde-gear-24.12".to_string(),
        Some(vec![
            "pkg0".to_string(),
            "pkg1".to_string(),
            "pkg2".to_string(),
        ]),
    );
    gateway.file_create_request = Ok(Some(("4242".to_string(), Vec::new())));
    gateway.acting_login = Some("alice".to_string());
    gateway
}

#[test]
fn batch_filing_auth_guards_stop_the_run() {
    // Every read on the batch filing path judges its error
    // the same way: an auth failure stops the run, any
    // other failure defers or skips the batch and the run
    // completes. Each leg is driven to its own read with
    // both error shapes.
    let dry = live();
    for site in [
        "intent-reconcile",
        "sle-routing",
        "stamp-tree",
        "stranded",
        "parity",
        "pin-bracket",
        "branch-occupancy",
        "open-sr",
        "exact-open",
        "duplicate-lookup",
    ] {
        for auth in [false, true] {
            let _ = crate::error::take_auth_rejection();
            let (mut queue, batch_id) = batch_submit_queue(false);
            let mut gateway = batch_gateway();
            let err = if auth {
                GeectlError::new(ErrorKind::AuthFailed, "unauthorized")
            } else {
                GeectlError::new(ErrorKind::InternalError, "boom")
            };
            match site {
                "intent-reconcile" => {
                    queue.set_batch_action_intent(&batch_id, "file coordinated release", &dry);
                    gateway.open_requests_for_package = Err(err);
                }
                "sle-routing" => gateway.sle_membership = Err(err),
                "stamp-tree" => gateway.source_files = Err(err),
                "stranded" => gateway.devel_version = Err(err),
                "parity" => {
                    gateway.build_results_by_key.insert(
                        (
                            "home:alice:branches:kde-gear-24.12".to_string(),
                            "pkg0".to_string(),
                        ),
                        Err(err),
                    );
                }
                "pin-bracket" => {
                    *gateway.source_files_err_sequence.borrow_mut() =
                        [None, Some(err)].into_iter().collect();
                }
                "branch-occupancy" => {
                    gateway.branch_subproject_packages_by_key.clear();
                    gateway.branch_subproject_packages = Err(err);
                }
                "open-sr" => gateway.has_open_sr = Err(err),
                "exact-open" => {
                    gateway.has_open_sr = Ok(true);
                    gateway.open_requests_for_package = Err(err);
                }
                "duplicate-lookup" => {
                    gateway.file_create_request = Err(GeectlError::new(
                        ErrorKind::AlreadyExists,
                        "a submit request already exists",
                    ));
                    gateway.open_requests_for_package = Err(err);
                }
                _ => unreachable!(),
            }
            let mut cfg = config(Some(10));
            cfg.home_project = "home:alice".to_string();
            let result = run_submitter(&mut queue, &gateway, &cfg, None, &dry, false);
            if auth {
                let err = result.expect_err("auth stops the run");
                assert!(err.to_string().contains("authentication"), "{site}: {err}");
            } else {
                let report = result.expect("non-auth failure defers");
                assert_eq!(report.direct_filed, 0, "{site} filed nothing");
            }
            let _ = crate::error::take_auth_rejection();
        }
    }
}

#[test]
fn trust_updater_human_holds_pending_direct_batch_and_forward() {
    let dry = live();
    let mut cfg = config(Some(10));
    cfg.trust.updater = crate::config::TrustMode::Human;

    // Direct: a filing recorded under an earlier agent cycle
    // drain-holds instead of filing live.
    let mut queue = test_queue();
    let tree = add_stamped_entry(&mut queue);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).unwrap();
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert!(report.direct_held >= 1, "{:?}", report.outcomes);
    assert!(gateway.file_submit_payloads.borrow().is_empty());
    let entry = queue.find("foo").unwrap();
    assert!(entry.pending_filing.is_some(), "the filing stands held");
    assert!(entry.testing, "the drain hold marks it testing-held");

    // Batch: a pending coordinated release holds whole.
    let (mut queue, batch_id) = batch_submit_queue(false);
    let gateway = batch_gateway();
    let mut batch_cfg = cfg.clone();
    batch_cfg.home_project = "home:alice".to_string();
    let report = run_submitter(&mut queue, &gateway, &batch_cfg, None, &dry, false).unwrap();
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    let batch = queue.batch(&batch_id).unwrap();
    assert!(
        batch.pending_filing.is_some(),
        "the batch filing stands held"
    );
    assert!(batch.testing, "the drain hold marks the batch testing-held");

    // Forward: a due forward holds instead of filing, and
    // graduation does not release it.
    let mut queue = test_queue();
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, false).unwrap();
    assert_eq!(report.forwards_filed, 0, "{:?}", report.outcomes);
    assert!(report.forwards_held >= 1, "{:?}", report.outcomes);
    assert!(gateway.file_forward_payloads().is_empty());
    let record = queue
        .reviews()
        .iter()
        .find(|record| record.reference == "obs:1001")
        .expect("record");
    assert!(record.testing_held, "the drain hold marks the forward held");
    assert!(!record.self_filed);
}

#[test]
fn trust_unknown_non_agent_holds_wait_nits_and_batch_no_go_for_human() {
    // The dispatcher trust rule in the submitter: under
    // audit/human unknown trust, a GO-with-nits handoff and
    // a batch member NO-GO escalate for a human with
    // attempts remaining instead of scheduling the automatic
    // retry/re-run.
    let dry = live();
    for mode in [
        crate::config::TrustMode::Audit,
        crate::config::TrustMode::Human,
    ] {
        let (mut queue, _tree) = go_with_nits_queue(&dry);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        let mut cfg = config(Some(10));
        cfg.trust.unknown = mode;
        let report =
            run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
        assert_eq!(report.direct_waiting_nits, 0, "{mode:?} parks no re-spawn");
        assert_eq!(report.escalated, 1, "{mode:?} escalates");
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(
            entry.handoff.as_ref().unwrap().attempt,
            1,
            "attempts remain; trust, not budget, holds it"
        );
    }

    let (mut queue, batch_id) = batch_submit_queue(false);
    let tree = queue
        .find("pkg1")
        .unwrap()
        .gate_stamp
        .as_ref()
        .unwrap()
        .tree
        .clone();
    let verdict = OcrVerdict::no_go(
        tree.clone(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![OcrFinding {
            file: "pkg1.spec".to_string(),
            line: 10,
            evidence: "unresolved macro".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .expect("a Low builds a NO-GO");
    record_verdict(&mut queue, "pkg1", verdict, &tree, &dry);
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    cfg.trust.unknown = crate::config::TrustMode::Human;
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert!(report.escalated >= 1, "{:?}", report.outcomes);
    assert!(
        report.outcomes.iter().all(|o| o.outcome != "stuck"),
        "no automatic member re-run: {:?}",
        report.outcomes
    );
    // The member proof stands for the human decision.
    assert!(queue.find("pkg1").unwrap().gate_stamp.is_some());
    assert!(
        queue
            .batch(&batch_id)
            .unwrap()
            .member_filings
            .iter()
            .any(|f| f.package == "pkg1"),
        "member filing not cleared"
    );

    // Past the attempt budget the same hold must not
    // promise attempts remaining: the escalation names the
    // spent budget, like the dispatcher batch hold.
    let (mut queue, batch_id) = batch_submit_queue(false);
    let tree = queue
        .find("pkg1")
        .unwrap()
        .gate_stamp
        .as_ref()
        .unwrap()
        .tree
        .clone();
    let verdict = OcrVerdict::no_go(
        tree.clone(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![OcrFinding {
            file: "pkg1.spec".to_string(),
            line: 10,
            evidence: "unresolved macro".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .expect("a Low builds a NO-GO");
    record_verdict(&mut queue, "pkg1", verdict, &tree, &dry);
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    cfg.trust.unknown = crate::config::TrustMode::Human;
    queue.batch_mut(&batch_id).unwrap().attempts = cfg.handoff_max_respawns + 1;
    let gateway = batch_gateway();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert!(report.escalated >= 1, "{:?}", report.outcomes);
    let reason = queue
        .batch(&batch_id)
        .unwrap()
        .escalation_reason
        .clone()
        .unwrap_or_default();
    assert!(
        reason.contains("attempt budget is spent"),
        "exhausted hold names the spent budget: {reason}"
    );
    assert!(
        !reason.contains("attempts remaining"),
        "exhausted hold promises no attempts: {reason}"
    );
}

#[test]
fn trust_updater_audit_graduated_direct_batch_and_forward_hold_until_approved() {
    // Audit updater: graduation alone releases nothing —
    // direct, batch, and forward filings hold in a testing
    // run, and the explicit approval releases the matching
    // filing.
    let dry = live();
    let mut cfg = config(Some(10));
    cfg.trust.updater = crate::config::TrustMode::Audit;

    // Direct.
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    queue.add(entry, DedupChecks::none(), &dry).expect("add");
    record_go_verdict(&mut queue, "foo", &tree, &dry);
    queue
        .record_pending_filing("foo", submit_filing(tree), &dry)
        .expect("record filing");
    queue.mark_testing_for("foo", "", &dry).expect("mark");
    let mut gateway = FakeObsGateway::new();
    gateway.source_files = Ok(gate_files());
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, true).expect("submitter run");
    assert_eq!(report.direct_filed, 0, "graduation alone holds");
    assert_eq!(report.direct_held, 1);
    assert!(gateway.file_submit_payloads.borrow().is_empty());
    let fingerprint = queue
        .find("foo")
        .unwrap()
        .testing_review_fingerprint()
        .expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &dry,
        )
        .expect("approve records");
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, true).expect("submitter run");
    assert_eq!(report.direct_filed, 1, "approval releases the filing");

    // Batch.
    let (mut queue, batch_id) = batch_submit_queue(true);
    for entry in queue.entries.iter_mut() {
        entry.testing_graduated = true;
    }
    let gateway = batch_gateway();
    let mut batch_cfg = cfg.clone();
    batch_cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &batch_cfg, None, &dry, true).expect("submitter run");
    assert_eq!(report.direct_filed, 0, "graduated batch holds");
    assert_eq!(report.direct_held, 1);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    assert_eq!(
        queue.sr_slots_remaining(Some(10)),
        Some(10),
        "a held batch spends no cap slot"
    );
    queue
        .record_batch_decision(&batch_id, "approve-testing", "tom", &dry)
        .expect("approve records");
    let report =
        run_submitter(&mut queue, &gateway, &batch_cfg, None, &dry, true).expect("submitter run");
    assert_eq!(report.direct_filed, 1, "approval releases the batch");

    // Forward.
    let mut queue = test_queue();
    let mut entry = stamped_entry();
    entry.testing_graduated = true;
    queue.add(entry, DedupChecks::none(), &dry).expect("add");
    let mut record = forward_record();
    record.signal_snapshot = Some(serde_json::json!({}));
    queue.reviews_mut().push(record);
    let mut gateway = forward_gateway();
    forward_source_files(&mut gateway, "foo");
    gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, true)
        .expect("submitter run");
    assert_eq!(report.forwards_filed, 0, "graduated forward holds");
    assert!(report.forwards_held >= 1, "{:?}", report.outcomes);
    assert!(gateway.file_forward_payloads().is_empty());
    let fingerprint = queue.reviews()[0]
        .testing_review_fingerprint()
        .expect("forward fingerprint");
    queue.reviews_mut()[0].testing_review_decision = Some(HandoffDecision::new(
        &fingerprint,
        "approve",
        "tom",
        None,
        None,
    ));
    // The approval releases on the next live run: a testing
    // run re-holds the forward for review by design.
    let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, false)
        .expect("submitter run");
    assert_eq!(report.forwards_filed, 1, "approval releases the forward");
}

#[test]
fn batch_files_one_multi_action_request_and_mirrors_sr() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    let gateway = batch_gateway();
    let mut cfg = config(Some(1));
    cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 1, "one operation counts once");
    assert_eq!(
        report
            .outcomes
            .iter()
            .filter(|o| o.outcome == "filed")
            .count(),
        3,
        "per-member filed outcomes"
    );
    let payloads = gateway.file_create_request_payloads.borrow();
    assert_eq!(payloads.len(), 1, "one POST for the whole batch");
    assert_eq!(payloads[0].actions().len(), 3);
    assert!(payloads[0].description().contains("Coordinated release"));
    drop(payloads);
    let batch = queue.batch(&batch_id).unwrap();
    assert_eq!(batch.sr_id.as_deref(), Some("4242"));
    assert_eq!(batch.status, "done");
    assert!(batch.action_intent.is_none());
    let filed_at = batch.filed_at.clone().unwrap();
    for entry in queue.entries() {
        assert_eq!(entry.sr_id.as_deref(), Some("4242"));
        assert_eq!(entry.filed_at.as_deref(), Some(filed_at.as_str()));
        assert!(entry.action_intent.is_none(), "members carry no intent");
    }
    // The shared SR spends the one cap slot.
    assert!(queue.no_sr_slot_left(Some(1)));
}

#[test]
fn batch_filing_respects_membership_and_exclusions() {
    // A deferred batch filing outlives the scope that
    // admitted its members exactly like a direct filing:
    // an excluded member, a package list that no longer
    // names a member, or a membership set (maintained or
    // explicit) missing a member holds the whole batch
    // whole — nothing posts, the filing stands, and no
    // cap slot is spent. Restoring scope files it.
    let dry = live();
    let subset: std::collections::BTreeSet<String> = ["pkg0".to_string(), "pkg1".to_string()]
        .into_iter()
        .collect();
    let empty: std::collections::BTreeSet<String> = Default::default();
    for (label, packages, exclusions, membership) in [
        (
            "excluded member",
            Vec::new(),
            vec!["pkg1".to_string()],
            EntryMembership::Unbounded,
        ),
        (
            "package list missing a member",
            vec!["pkg0".to_string(), "pkg1".to_string()],
            Vec::new(),
            EntryMembership::Unbounded,
        ),
        (
            "maintained membership missing a member",
            Vec::new(),
            Vec::new(),
            EntryMembership::Maintained(&subset),
        ),
        (
            "explicit membership empty",
            Vec::new(),
            Vec::new(),
            EntryMembership::Explicit(&empty),
        ),
    ] {
        let (mut queue, batch_id) = batch_submit_queue(false);
        let gateway = batch_gateway();
        let mut cfg = config(Some(10));
        cfg.home_project = "home:alice".to_string();
        cfg.packages = packages;
        cfg.exclusions = exclusions;
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&cfg, &dry, false),
            membership,
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{label}: {:?}", report.outcomes);
        assert_eq!(report.direct_skipped, 1, "{label}: {:?}", report.outcomes);
        assert!(
            gateway.file_create_request_payloads.borrow().is_empty(),
            "{label}: nothing posts"
        );
        assert!(
            queue.batch(&batch_id).unwrap().pending_filing.is_some(),
            "{label}: the filing stands"
        );
        assert_eq!(queue.sr_slots_remaining(Some(10)), Some(10), "{label}");
        assert!(
            report
                .outcomes
                .iter()
                .all(|o| o.outcome == "skipped" && o.reason == "outside updater scope"),
            "{label}: {:?}",
            report.outcomes
        );
        // Scope restored: the standing filing files whole.
        cfg.packages.clear();
        cfg.exclusions.clear();
        let report =
            run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
        assert_eq!(report.direct_filed, 1, "{label}: {:?}", report.outcomes);
    }
}

#[test]
fn batch_testing_hold_then_approve_testing_files() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(true);
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, true).expect("submitter run");
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.direct_filed, 0);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    assert_eq!(queue.sr_slots_remaining(Some(10)), Some(10));
    // Human approval bound to the batch stamp releases it.
    queue
        .record_batch_decision(&batch_id, "approve-testing", "tom", &dry)
        .unwrap();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, true).expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(
        queue.batch(&batch_id).unwrap().sr_id.as_deref(),
        Some("4242")
    );
}

#[test]
fn batch_stamp_mismatch_clears_filing_without_posting() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    // Move one member tree after the batch stamp bound it.
    let mut moved = queue
        .batch(&batch_id)
        .unwrap()
        .member_filings
        .iter()
        .find(|f| f.package == "pkg1")
        .unwrap()
        .filing
        .clone();
    moved.tree = "f".repeat(64);
    queue
        .record_batch_member_filing(&batch_id, "pkg1", moved, &dry)
        .unwrap();
    // The tree move already invalidated the batch filing.
    assert!(queue.batch(&batch_id).unwrap().pending_filing.is_none());
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
}

#[test]
fn batch_go_with_nits_holds_then_waive_nits_files() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    // Re-prove pkg1 GO-with-nits and rebuild the filing.
    let tree = queue
        .find("pkg1")
        .unwrap()
        .gate_stamp
        .as_ref()
        .unwrap()
        .tree
        .clone();
    let verdict = daemon_nits(&queue, "pkg1");
    record_verdict(&mut queue, "pkg1", verdict, &tree, &dry);
    queue
        .record_batch_pending_filing(&batch_id, false, &dry)
        .unwrap();
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 0, "unwaived nits never file");
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    let batch = queue.batch(&batch_id).unwrap();
    assert_eq!(batch.status, "escalated");
    assert_eq!(batch.handoff.as_ref().unwrap().step, "ocr-review");
    // Stamp-bound waiver releases exactly these nits.
    queue
        .record_batch_decision(&batch_id, "waive-nits", "tom", &dry)
        .unwrap();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 1);
    assert_eq!(
        queue.batch(&batch_id).unwrap().sr_id.as_deref(),
        Some("4242")
    );
}

#[test]
fn batch_partial_filing_past_branched_blocker_files_and_releases_it() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    queue.clear_batch_member_proof(&batch_id, "pkg2", &dry);
    queue.escalate_batch(&batch_id, "blocked", Some("pkg2"), None, &dry);
    queue
        .record_batch_decision(&batch_id, "file-partial", "tom", &dry)
        .unwrap();
    queue
        .record_batch_pending_filing(&batch_id, false, &dry)
        .unwrap();
    // The blocker's branch package stands in the shared
    // subproject: known batch residue, not foreign.
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    let payloads = gateway.file_create_request_payloads.borrow();
    assert_eq!(payloads[0].actions().len(), 2, "proven subset only");
    drop(payloads);
    let blocker = queue.find("pkg2").unwrap();
    assert!(blocker.batch_id.is_none());
    assert_eq!(blocker.status, "escalated");
}

#[test]
fn batch_stale_submitter_lock_reclaims_and_files() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    // A crashed submitter left the batch locked
    // in_progress long past the reclaim window.
    queue
        .lock_batch(&batch_id, "submitter", now_unix() - 7200, &dry)
        .unwrap();
    assert_eq!(queue.batch(&batch_id).unwrap().status, "in_progress");
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    assert_eq!(queue.batch(&batch_id).unwrap().status, "done");
}

#[test]
fn batch_member_testing_stamp_holds_after_live_flip() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    queue.mark_testing_for("pkg0", "", &dry).unwrap();
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    // Live run, batch recorded live, one member proven in
    // testing: held until the stamp-bound approval.
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.direct_filed, 0);
    queue
        .record_batch_decision(&batch_id, "approve-testing", "tom", &dry)
        .unwrap();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 1);
}

#[test]
fn batch_files_past_split_out_renamed_member_residue() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    // pkg2 proved under its renamed devel branch name,
    // then split out: its branch package (and flavor)
    // stands in the shared subproject as residue, and
    // the rest file together past it.
    let mut renamed = queue
        .batch(&batch_id)
        .unwrap()
        .member_filings
        .iter()
        .find(|f| f.package == "pkg2")
        .unwrap()
        .filing
        .clone();
    renamed.source_packages = vec!["pkg2-devel".to_string()];
    queue
        .record_batch_member_filing(&batch_id, "pkg2", renamed, &dry)
        .unwrap();
    assert!(!queue.split_batch_member(&batch_id, "pkg2", &dry));
    queue
        .record_batch_pending_filing(&batch_id, false, &dry)
        .unwrap();
    let mut gateway = batch_gateway();
    gateway.branch_subproject_packages_by_key.insert(
        "home:alice:branches:kde-gear-24.12".to_string(),
        Some(vec![
            "pkg0".to_string(),
            "pkg1".to_string(),
            "pkg2-devel".to_string(),
            "pkg2-devel:flavor".to_string(),
        ]),
    );
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    let payloads = gateway.file_create_request_payloads.borrow();
    assert_eq!(payloads[0].actions().len(), 2, "the rest file together");
}

#[test]
fn batch_partial_filing_past_renamed_blocker_branch_package() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    // The blocker branched under its renamed devel name
    // (recorded in the residue at grouping/graph
    // resolution) and never proved: known by the devel
    // name only, never the Factory name.
    queue.note_batch_branch_residue(&batch_id, &["pkg2-devel".to_string()], &dry);
    queue.clear_batch_member_proof(&batch_id, "pkg2", &dry);
    queue.escalate_batch(&batch_id, "blocked", Some("pkg2"), None, &dry);
    queue
        .record_batch_decision(&batch_id, "file-partial", "tom", &dry)
        .unwrap();
    queue
        .record_batch_pending_filing(&batch_id, false, &dry)
        .unwrap();
    let mut gateway = batch_gateway();
    gateway.branch_subproject_packages_by_key.insert(
        "home:alice:branches:kde-gear-24.12".to_string(),
        Some(vec![
            "pkg0".to_string(),
            "pkg1".to_string(),
            "pkg2-devel".to_string(),
            "pkg2-devel:flavor".to_string(),
        ]),
    );
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    let payloads = gateway.file_create_request_payloads.borrow();
    assert_eq!(payloads[0].actions().len(), 2, "proven subset only");
    drop(payloads);
    let blocker = queue.find("pkg2").unwrap();
    assert!(blocker.batch_id.is_none());
    assert_eq!(blocker.status, "escalated");
}

#[test]
fn batch_foreign_branch_package_refuses_filing() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    let mut gateway = batch_gateway();
    gateway.branch_subproject_packages_by_key.insert(
        "home:alice:branches:kde-gear-24.12".to_string(),
        Some(vec![
            "pkg0".to_string(),
            "pkg1".to_string(),
            "pkg2".to_string(),
            "foreign".to_string(),
        ]),
    );
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let report =
        run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.escalated, 1);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    let reason = queue
        .batch(&batch_id)
        .unwrap()
        .escalation_reason
        .clone()
        .unwrap();
    assert!(reason.contains("foreign"), "{reason}");
}

#[test]
fn batch_filing_escalates_unproven_and_inconsistent_members() {
    // A standing batch filing whose members are no longer
    // all proven escalates (counted once), never files the
    // proven subset without a partial decision.
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    let filing = queue
        .batch(&batch_id)
        .unwrap()
        .pending_filing
        .clone()
        .unwrap();
    queue.clear_batch_member_proof(&batch_id, "pkg2", &dry);
    queue.record_batch_filing_retry(&batch_id, filing, &dry);
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let mut report = SubmitterReport::default();
    let entry_scope = crate::queue::PreparedEntryScope::new(&cfg).with_queue(&queue);
    file_batch_filing(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        false,
        EntryMembership::Unbounded,
        &entry_scope,
        &batch_id,
        &mut report,
    )
    .expect("batch filing judgement");
    assert_eq!(report.escalated, 1);
    assert_eq!(report.direct_filed, 0);
    assert_eq!(
        report
            .outcomes
            .iter()
            .filter(|o| o.outcome == "escalated")
            .count(),
        3
    );
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    assert_eq!(queue.batch(&batch_id).unwrap().status, "escalated");

    // A member carrying its own pending filing beside the
    // batch filing is inconsistent even when every member
    // entry stands: the member must never file solo, so
    // the batch escalates instead of filing.
    let (mut queue, batch_id) = batch_submit_queue(false);
    let tree = queue
        .find("pkg0")
        .unwrap()
        .gate_stamp
        .as_ref()
        .unwrap()
        .tree
        .clone();
    queue
        .record_pending_filing("pkg0", submit_filing_for("pkg0", tree), &dry)
        .expect("member filing");
    let gateway = batch_gateway();
    let mut report = SubmitterReport::default();
    let entry_scope = crate::queue::PreparedEntryScope::new(&cfg).with_queue(&queue);
    file_batch_filing(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        false,
        EntryMembership::Unbounded,
        &entry_scope,
        &batch_id,
        &mut report,
    )
    .expect("batch filing judgement");
    assert_eq!(report.escalated, 1);
    assert_eq!(report.direct_filed, 0);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    assert_eq!(queue.batch(&batch_id).unwrap().status, "escalated");
}

#[test]
fn batch_filing_embargo_legs_each_hold_alone() {
    // Each embargo leg holds the whole batch on its own:
    // an embargoed member entry, a config embargo marking
    // on a member, and the shared-devel alias leg. The
    // first two rename the filing sources away from the
    // marked name so the alias leg cannot carry them.
    let dry = live();
    for leg in ["entry", "config", "alias"] {
        let (mut queue, batch_id) = batch_submit_queue(false);
        let mut filing = queue
            .batch(&batch_id)
            .unwrap()
            .pending_filing
            .clone()
            .unwrap();
        let mut cfg = config(Some(10));
        cfg.home_project = "home:alice".to_string();
        match leg {
            "entry" => {
                filing.source_packages = vec![
                    "renamed0".to_string(),
                    "renamed1".to_string(),
                    "renamed2".to_string(),
                ];
                let entry = QueueEntry::new(
                    "pkg0",
                    "1.9",
                    "1.9",
                    "leap-cves",
                    &Target::Leap {
                        version: "15.6".to_string(),
                    },
                    crate::queue::UpdateKind::Security,
                )
                .with_embargoed(true);
                queue.add(entry, DedupChecks::none(), &dry).unwrap();
                assert!(
                    queue
                        .entries()
                        .iter()
                        .any(|e| e.embargoed && e.package == "pkg0"),
                    "entry leg stands"
                );
            }
            "config" => {
                filing.source_packages = vec![
                    "renamed0".to_string(),
                    "renamed1".to_string(),
                    "renamed2".to_string(),
                ];
                cfg.leap_cves = vec![crate::config::LeapCve {
                    package: "pkg1".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: true,
                }];
            }
            _ => {
                filing.source_packages = vec!["other-pkg".to_string()];
                cfg.leap_cves = vec![crate::config::LeapCve {
                    package: "other-pkg".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: true,
                }];
            }
        }
        queue.record_batch_filing_retry(&batch_id, filing, &dry);
        let gateway = batch_gateway();
        let mut report = SubmitterReport::default();
        let entry_scope = crate::queue::PreparedEntryScope::new(&cfg).with_queue(&queue);
        file_batch_filing(
            &mut queue,
            &gateway,
            &cfg,
            None,
            &dry,
            false,
            EntryMembership::Unbounded,
            &entry_scope,
            &batch_id,
            &mut report,
        )
        .expect("batch filing judgement");
        assert_eq!(report.direct_held, 1, "{leg} leg holds alone");
        assert_eq!(report.direct_filed, 0, "{leg}");
        assert_eq!(
            report
                .outcomes
                .iter()
                .filter(|o| o.outcome == "held")
                .count(),
            3,
            "{leg}"
        );
        assert!(
            gateway.file_create_request_payloads.borrow().is_empty(),
            "{leg}"
        );
    }
}

#[test]
fn batch_testing_hold_and_graduated_release() {
    // Testing mode alone (batch and members recorded
    // live) holds the batch for human review.
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let mut report = SubmitterReport::default();
    let entry_scope = crate::queue::PreparedEntryScope::new(&cfg).with_queue(&queue);
    file_batch_filing(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        true,
        EntryMembership::Unbounded,
        &entry_scope,
        &batch_id,
        &mut report,
    )
    .expect("batch filing judgement");
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.direct_filed, 0);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());

    // Every member graduated with no declined review and
    // no member proven in testing: the batch files in
    // testing mode without a stamp approval.
    let (mut queue, batch_id) = batch_submit_queue(false);
    for package in ["pkg0", "pkg1", "pkg2"] {
        let tree = queue
            .find(package)
            .unwrap()
            .gate_stamp
            .as_ref()
            .unwrap()
            .tree
            .clone();
        queue
            .record_pending_filing(package, submit_filing_for(package, tree), &dry)
            .expect("member filing");
        queue.mark_testing_for(package, "", &dry).expect("testing");
        let fingerprint = queue
            .find(package)
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        queue
            .record_handoff_decision(
                package,
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &dry,
            )
            .expect("approve records");
        let graduation = queue
            .find(package)
            .unwrap()
            .testing_graduation_fingerprint();
        queue
            .record_graduation_decision(
                package,
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &dry,
            )
            .expect("graduation records");
        assert!(queue.find(package).unwrap().testing_graduated);
        queue.clear_pending_filing(package, &dry);
        assert!(!queue.find(package).unwrap().testing);
    }
    let gateway = batch_gateway();
    let mut report = SubmitterReport::default();
    let entry_scope = crate::queue::PreparedEntryScope::new(&cfg).with_queue(&queue);
    file_batch_filing(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        true,
        EntryMembership::Unbounded,
        &entry_scope,
        &batch_id,
        &mut report,
    )
    .expect("batch filing judgement");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    assert_eq!(report.direct_held, 0);
    assert_eq!(gateway.file_create_request_payloads.borrow().len(), 1);
}

#[test]
fn batch_run_selection_auth_latch_and_gate_hold() {
    let dry = live();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();

    // An escalated batch carrying a pending filing is not
    // selected: only pending/in-progress batches file.
    let (mut queue, batch_id) = batch_submit_queue(false);
    let filing = queue
        .batch(&batch_id)
        .unwrap()
        .pending_filing
        .clone()
        .unwrap();
    queue.escalate_batch(&batch_id, "held for a human", None, None, &dry);
    queue.record_batch_filing_retry(&batch_id, filing, &dry);
    let gateway = batch_gateway();
    let mut report = SubmitterReport::default();
    run_batch_filings(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::Unbounded,
        None,
        &mut report,
        &mut ExitDecisions::default(),
    )
    .expect("batch run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_held, 0);
    assert_eq!(report.direct_skipped, 0);
    assert!(report.outcomes.is_empty(), "not selected at all");
    assert!(gateway.file_create_request_payloads.borrow().is_empty());

    // A latched broker auth failure alone stops the batch
    // run before anything is presented.
    let (mut queue, _batch_id) = batch_submit_queue(false);
    let gateway = batch_gateway();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::default());
    state.trip_auth_latch();
    let mut report = SubmitterReport::default();
    run_batch_filings(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
        &mut report,
        &mut ExitDecisions::default(),
    )
    .expect("batch run");
    assert_eq!(report.direct_filed, 0);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());

    // A filing-holding gate (report-only) that is not
    // effective testing still holds the batch.
    let (mut queue, _batch_id) = batch_submit_queue(false);
    let gateway = batch_gateway();
    let mut held_cfg = cfg.clone();
    held_cfg.report_only = true;
    let mut report = SubmitterReport::default();
    run_batch_filings(
        &mut queue,
        &gateway,
        &held_cfg,
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&held_cfg, &dry, false),
        EntryMembership::Unbounded,
        None,
        &mut report,
        &mut ExitDecisions::default(),
    )
    .expect("batch run");
    assert_eq!(report.direct_held, 1);
    assert_eq!(report.direct_filed, 0);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());

    // A mid-run human flip drain-holds even an
    // approved-stamp batch: the stamp releases the
    // testing hold, never the human brake.
    let (mut queue, batch_id) = batch_submit_queue(false);
    let stamp = queue
        .batch(&batch_id)
        .unwrap()
        .pending_filing
        .as_ref()
        .unwrap()
        .tree
        .clone();
    queue.batch_mut(&batch_id).unwrap().testing_approved_stamp = Some(stamp);
    let gateway = batch_gateway();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::default());
    let mut human = cfg.trust;
    human.updater = crate::config::TrustMode::Human;
    state.tighten(crate::live_gate::LiveGate::Live, human);
    let mut report = SubmitterReport::default();
    run_batch_filings(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
        &mut report,
        &mut ExitDecisions::default(),
    )
    .expect("batch run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    let batch = queue.batch(&batch_id).unwrap();
    assert!(batch.pending_filing.is_some(), "the filing stands held");
    assert!(batch.testing, "the drain hold marks the batch");

    // An audit flip keeps the approved-stamp release:
    // the exact approved batch still files.
    let (mut queue, batch_id) = batch_submit_queue(false);
    let stamp = queue
        .batch(&batch_id)
        .unwrap()
        .pending_filing
        .as_ref()
        .unwrap()
        .tree
        .clone();
    queue.batch_mut(&batch_id).unwrap().testing_approved_stamp = Some(stamp);
    let gateway = batch_gateway();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::default());
    let mut audit = cfg.trust;
    audit.updater = crate::config::TrustMode::Audit;
    state.tighten(crate::live_gate::LiveGate::Live, audit);
    let mut report = SubmitterReport::default();
    run_batch_filings(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::Unbounded,
        Some(&state),
        &mut report,
        &mut ExitDecisions::default(),
    )
    .expect("batch run");
    assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
    assert_eq!(gateway.file_create_request_payloads.borrow().len(), 1);

    // A dry-run restriction published before the submitter
    // entry already tightened the token the batch leg
    // receives, and DryRun is not a drain gate, so the
    // entry check does not stop the run. The batch
    // boundary must judge the flip against the
    // config-resolved Live snapshot like the direct and
    // forward legs, never the restricted DryRun gate
    // against itself: the stale live dry_run beside an
    // approved stamp must not file past the restriction.
    let (mut queue, batch_id) = batch_submit_queue(false);
    let stamp = queue
        .batch(&batch_id)
        .unwrap()
        .pending_filing
        .as_ref()
        .unwrap()
        .tree
        .clone();
    queue.batch_mut(&batch_id).unwrap().testing_approved_stamp = Some(stamp);
    let gateway = batch_gateway();
    let state = std::sync::Arc::new(crate::worker_broker::BrokerState::default());
    state.tighten_gate(crate::live_gate::LiveGate::DryRun);
    let may_act = state.restrict_may_act(crate::live_gate::MayAct::resolve(&cfg, &dry, false));
    let mut report = SubmitterReport::default();
    run_batch_filings(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        may_act,
        EntryMembership::Unbounded,
        Some(&state),
        &mut report,
        &mut ExitDecisions::default(),
    )
    .expect("batch run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    let batch = queue.batch(&batch_id).unwrap();
    assert!(batch.pending_filing.is_some(), "the filing stands held");
    assert!(batch.testing, "the drain hold marks the batch");
}

#[test]
fn submitter_entry_honours_drain_clone_under_dry_run_restriction() {
    // The production pipeline shape: a DryRun restriction
    // published before the submitter boundary makes
    // pipeline/gate.rs hand the submitter a drain clone
    // (kill_switch=true) beside a token resolved from the
    // un-cloned cycle config and the stale live dry_run.
    // The entry must honour the clone: judging the flip
    // from the clone resolves KillSwitch, comparing it
    // with the restricted DryRun gate sees no flip, and an
    // approved batch files past the restriction. The
    // report-only clone shape binds the same way.
    let dry = live();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    for drain in ["kill_switch", "report_only"] {
        let (mut queue, batch_id) = batch_submit_queue(false);
        let stamp = queue
            .batch(&batch_id)
            .unwrap()
            .pending_filing
            .as_ref()
            .unwrap()
            .tree
            .clone();
        queue.batch_mut(&batch_id).unwrap().testing_approved_stamp = Some(stamp);
        let gateway = batch_gateway();
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::default());
        state.tighten_gate(crate::live_gate::LiveGate::DryRun);
        let mut drain_cfg = cfg.clone();
        if drain == "kill_switch" {
            drain_cfg.kill_switch = true;
        } else {
            drain_cfg.report_only = true;
        }
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &drain_cfg,
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&cfg, &dry, false),
            EntryMembership::Unbounded,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{drain}: {:?}", report.outcomes);
        assert!(
            gateway.file_create_request_payloads.borrow().is_empty(),
            "{drain}: nothing posts past the restriction"
        );
        let batch = queue.batch(&batch_id).unwrap();
        assert!(batch.pending_filing.is_some(), "{drain}: filing stands");
        assert!(batch.testing, "{drain}: drain hold marks the batch");
    }

    // The trust clone binds the same way: a boundary
    // config whose updater trust tightened to human
    // beside an agent token drains at entry, so the
    // approved stamp cannot release under the testing
    // hold the legs would otherwise judge from the
    // clone itself.
    let (mut queue, batch_id) = batch_submit_queue(false);
    let stamp = queue
        .batch(&batch_id)
        .unwrap()
        .pending_filing
        .as_ref()
        .unwrap()
        .tree
        .clone();
    queue.batch_mut(&batch_id).unwrap().testing_approved_stamp = Some(stamp);
    let gateway = batch_gateway();
    let mut human_cfg = cfg.clone();
    human_cfg.trust.updater = crate::config::TrustMode::Human;
    let report = run_submitter_with_state(
        &mut queue,
        &gateway,
        &human_cfg,
        None,
        &dry,
        crate::live_gate::MayAct::resolve(&cfg, &dry, false),
        EntryMembership::Unbounded,
        None,
    )
    .expect("submitter run");
    assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
    assert!(queue.batch(&batch_id).unwrap().testing);
}

#[test]
fn batch_defer_sets_retry_and_stamp_mismatch_unlocks() {
    let dry = live();
    let (mut queue, batch_id) = batch_submit_queue(false);
    let filing = queue
        .batch(&batch_id)
        .unwrap()
        .pending_filing
        .clone()
        .unwrap();
    let before = now_unix();
    defer_batch_filing(&mut queue, &batch_id, &filing, &dry);
    let retry_after: u64 = queue
        .batch(&batch_id)
        .unwrap()
        .pending_filing
        .as_ref()
        .unwrap()
        .retry_after
        .as_deref()
        .expect("retry stamped")
        .parse()
        .expect("retry is a timestamp");
    assert!(
        (before + RETRY_DELAY_SECS..=now_unix() + RETRY_DELAY_SECS).contains(&retry_after),
        "retry {retry_after} is one delay out"
    );

    // A stamp mismatch under the batch lock clears the
    // filing and releases the lock: the batch returns to
    // pending, never stranded in_progress.
    let (mut queue, batch_id) = batch_submit_queue(false);
    let filing = queue
        .batch(&batch_id)
        .unwrap()
        .pending_filing
        .clone()
        .unwrap();
    let mut moved = queue
        .batch(&batch_id)
        .unwrap()
        .member_filings
        .iter()
        .find(|f| f.package == "pkg1")
        .unwrap()
        .filing
        .clone();
    moved.tree = "f".repeat(64);
    queue
        .record_batch_member_filing(&batch_id, "pkg1", moved, &dry)
        .unwrap();
    queue.record_batch_filing_retry(&batch_id, filing, &dry);
    let gateway = batch_gateway();
    let mut cfg = config(Some(10));
    cfg.home_project = "home:alice".to_string();
    let mut report = SubmitterReport::default();
    let entry_scope = crate::queue::PreparedEntryScope::new(&cfg).with_queue(&queue);
    file_batch_filing(
        &mut queue,
        &gateway,
        &cfg,
        None,
        &dry,
        false,
        EntryMembership::Unbounded,
        &entry_scope,
        &batch_id,
        &mut report,
    )
    .expect("batch filing judgement");
    assert_eq!(report.direct_filed, 0);
    let batch = queue.batch(&batch_id).unwrap();
    assert_eq!(batch.status, "pending");
    assert!(batch.lock.is_none());
    assert!(batch.pending_filing.is_none());
    assert!(gateway.file_create_request_payloads.borrow().is_empty());
}

/// The proven batch, its one pending filing, and the filed
/// member set, for the exact-adoption judgement.
fn exact_batch_parts() -> (crate::batch::BatchRecord, PendingFiling, Vec<String>) {
    let (queue, batch_id) = batch_submit_queue(false);
    let batch = queue.batch(&batch_id).unwrap().clone();
    let filing = batch.pending_filing.clone().unwrap();
    let filed = batch.members.clone();
    (batch, filing, filed)
}

/// The open request that is exactly this batch filing: our
/// creator, the filing description, one cleanup submit per
/// source package pinned (upper-case, as the server may
/// render the digest) to the checked revision, targeting
/// the devel project under the same package name.
fn exact_batch_open_request(
    id: &str,
    batch: &crate::batch::BatchRecord,
    filing: &PendingFiling,
) -> Request {
    let actions: String = filing
        .source_packages
        .iter()
        .map(|package| {
            let pin = filing.identity.source_revs[package].to_uppercase();
            format!(
                "<action type=\"submit\">\
                   <source project=\"{}\" package=\"{package}\" rev=\"{pin}\" />\
                   <target project=\"{}\" package=\"{package}\" />\
                   <options><sourceupdate>cleanup</sourceupdate></options>\
                 </action>",
                filing.source_project, batch.devel_project
            )
        })
        .collect();
    parse_request(&format!(
        "<request id=\"{id}\" creator=\"alice\">{actions}\
           <state name=\"new\" who=\"alice\" when=\"2026-12-21T00:00:00\" />\
           <description>{}</description></request>",
        filing.description
    ))
    .expect("parse exact batch request")
}

/// Break exactly one leg of an otherwise exact batch
/// request, named by `label`.
fn break_exact_batch_request(request: &mut Request, label: &str) {
    match label {
        "title" => request.title = Some("coordinated".to_string()),
        "priority" => {
            request.priority = Some(geectl::obs::RequestPriority::Important);
        }
        "accept-at" => request.accept_at = Some("2027-01-01T00:00:00".to_string()),
        "description" => request.description = "another release".to_string(),
        "creator" => request.creator = "bob".to_string(),
        "state" => request.state.name = RequestState::Accepted,
        "superseded" => request.state.superseded_by = Some(4244),
        "missing-action" => {
            request.actions.pop();
        }
        "extra-action" => {
            let extra = request.actions[0].clone();
            request.actions.push(extra);
        }
        "duplicate-action" => {
            request.actions[1] = request.actions[0].clone();
        }
        "non-submit-action" => {
            request.actions[0] = RequestAction::Delete {
                target_project: "KDE:Gear".to_string(),
                target_package: Some("pkg0".to_string()),
                target_repository: None,
            };
        }
        _ => {
            let RequestAction::Submit {
                source_project,
                source_package,
                source_rev,
                target_project,
                target_package,
                sourceupdate,
                updatelink,
                makeoriginolder,
                acceptinfo,
            } = &mut request.actions[0]
            else {
                panic!("exact batch action is a submit");
            };
            match label {
                "source-project" => *source_project = "home:bob:branches:kde".to_string(),
                "foreign-source-package" => {
                    *source_package = "foreign".to_string();
                    *target_package = Some("foreign".to_string());
                }
                "source-rev-missing" => *source_rev = None,
                "source-rev-other" => {
                    *source_rev = Some("f".repeat(32));
                }
                "target-project-missing" => *target_project = None,
                "target-project-other" => {
                    *target_project = Some("openSUSE:Factory".to_string());
                }
                "target-package-missing" => *target_package = None,
                "target-package-other" => {
                    *target_package = Some("renamed".to_string());
                }
                "sourceupdate-missing" => *sourceupdate = None,
                "sourceupdate-update" => *sourceupdate = Some(SourceUpdate::Update),
                "updatelink" => *updatelink = true,
                "makeoriginolder" => *makeoriginolder = true,
                "acceptinfo" => {
                    *acceptinfo = Some(geectl::obs::AcceptInfo {
                        rev: "1".to_string(),
                        srcmd5: crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                        oproject: None,
                        opackage: None,
                        osrcmd5: None,
                        xsrcmd5: None,
                        oxsrcmd5: None,
                    });
                }
                other => panic!("unknown break label {other}"),
            }
        }
    }
}

#[test]
fn exact_batch_request_judges_every_leg() {
    let (batch, filing, filed) = exact_batch_parts();
    let exact = exact_batch_open_request("4243", &batch, &filing);
    assert!(
        exact_batch_request(&exact, &batch, &filing, &filed, "alice"),
        "the exact batch request is exact"
    );
    // Review is as open as new; action order does not matter.
    let mut review = exact.clone();
    review.state.name = RequestState::Review;
    review.actions.reverse();
    assert!(exact_batch_request(
        &review, &batch, &filing, &filed, "alice"
    ));
    // Any single broken leg makes it a foreign request,
    // never this filing.
    for label in [
        "title",
        "priority",
        "accept-at",
        "description",
        "creator",
        "state",
        "superseded",
        "missing-action",
        "extra-action",
        "duplicate-action",
        "non-submit-action",
        "source-project",
        "foreign-source-package",
        "source-rev-missing",
        "source-rev-other",
        "target-project-missing",
        "target-project-other",
        "target-package-missing",
        "target-package-other",
        "sourceupdate-missing",
        "sourceupdate-update",
        "updatelink",
        "makeoriginolder",
        "acceptinfo",
    ] {
        let mut broken = exact.clone();
        break_exact_batch_request(&mut broken, label);
        assert!(
            !exact_batch_request(&broken, &batch, &filing, &filed, "alice"),
            "{label} must not be exact"
        );
    }
    // The acting login is the creator leg: another login
    // never adopts our request as its own filing.
    assert!(!exact_batch_request(&exact, &batch, &filing, &filed, "bob"));
    // A filing pin missing for a source package cannot
    // prove the action is its checked revision.
    let mut unpinned = filing.clone();
    unpinned.identity.source_revs.remove("pkg0");
    assert!(!exact_batch_request(
        &exact, &batch, &unpinned, &filed, "alice"
    ));
    // The filed set is the action set: a subset filing is
    // not the whole-batch request.
    assert!(!exact_batch_request(
        &exact,
        &batch,
        &filing,
        &filed[..2],
        "alice"
    ));
}

#[test]
fn exact_open_batch_request_adopts_only_the_exact_carrying_request() {
    let (batch, filing, filed) = exact_batch_parts();
    let exact = exact_batch_open_request("4243", &batch, &filing);
    let mut foreign = exact.clone();
    foreign.id = 4244;
    foreign.creator = "bob".to_string();

    // One exact request beside a foreign one is adopted;
    // the lookup names the first source package and the
    // carries read judges every pinned source package.
    let mut gateway = batch_gateway();
    gateway.open_requests_for_package = Ok(vec![
        "4244".to_string(),
        "4243".to_string(),
        "4243".to_string(),
    ]);
    gateway
        .show_request_by_id
        .insert("4243".to_string(), Ok(exact.clone()));
    gateway
        .show_request_by_id
        .insert("4244".to_string(), Ok(foreign.clone()));
    let found = exact_open_batch_request(&gateway, &batch, &filing, &filed).expect("exact lookup");
    assert!(
        matches!(&found, ExactOpenSr::Adopted(id) if id == "4243"),
        "{found:?}"
    );
    assert_eq!(
        gateway.open_requests_calls.borrow().clone(),
        vec![(filing.source_project.clone(), "pkg0".to_string())]
    );
    let carries: Vec<(String, String, Option<String>)> = filing
        .source_packages
        .iter()
        .map(|package| {
            (
                filing.source_project.clone(),
                package.clone(),
                Some(filing.identity.source_revs[package].clone()),
            )
        })
        .collect();
    assert_eq!(
        gateway.source_revision_carries_calls.borrow().clone(),
        carries,
        "one carries read per source package, duplicate ids judged once"
    );

    // No open request, and a foreign-only open request,
    // adopt nothing.
    for ids in [Vec::new(), vec!["4244".to_string()]] {
        let mut gateway = batch_gateway();
        gateway.open_requests_for_package = Ok(ids);
        gateway
            .show_request_by_id
            .insert("4244".to_string(), Ok(foreign.clone()));
        let found =
            exact_open_batch_request(&gateway, &batch, &filing, &filed).expect("exact lookup");
        assert!(matches!(found, ExactOpenSr::None), "{found:?}");
    }

    // Two distinct exact requests are ambiguous; the same
    // exact id read under two listed ids is one adoption.
    let mut second = exact.clone();
    second.id = 4245;
    let mut gateway = batch_gateway();
    gateway.open_requests_for_package = Ok(vec!["4243".to_string(), "4245".to_string()]);
    gateway
        .show_request_by_id
        .insert("4243".to_string(), Ok(exact.clone()));
    gateway
        .show_request_by_id
        .insert("4245".to_string(), Ok(second));
    let found = exact_open_batch_request(&gateway, &batch, &filing, &filed).expect("exact lookup");
    assert!(
        matches!(&found, ExactOpenSr::Ambiguous(ids) if ids == &["4243".to_string(), "4245".to_string()]),
        "{found:?}"
    );
    let mut gateway = batch_gateway();
    gateway.open_requests_for_package = Ok(vec!["4243".to_string(), "4245".to_string()]);
    gateway.show_request = Ok(exact.clone());
    let found = exact_open_batch_request(&gateway, &batch, &filing, &filed).expect("exact lookup");
    assert!(
        matches!(&found, ExactOpenSr::Adopted(id) if id == "4243"),
        "{found:?}"
    );

    // An exact request whose pinned revision no longer
    // carries the current tree adopts nothing, and a
    // failed carries, show, or lookup read is an error,
    // never a blind adoption or a silent none.
    let mut gateway = batch_gateway();
    gateway.open_requests_for_package = Ok(vec!["4243".to_string()]);
    gateway.show_request = Ok(exact.clone());
    gateway.source_revision_carries_current = Ok(false);
    let found = exact_open_batch_request(&gateway, &batch, &filing, &filed).expect("exact lookup");
    assert!(matches!(found, ExactOpenSr::None), "{found:?}");
    gateway.source_revision_carries_current =
        Err(GeectlError::new(ErrorKind::ServerError, "carries boom"));
    assert!(exact_open_batch_request(&gateway, &batch, &filing, &filed).is_err());
    let mut gateway = batch_gateway();
    gateway.open_requests_for_package = Ok(vec!["4243".to_string()]);
    gateway.show_request = Err(GeectlError::new(ErrorKind::ServerError, "show boom"));
    assert!(exact_open_batch_request(&gateway, &batch, &filing, &filed).is_err());
    gateway.open_requests_for_package =
        Err(GeectlError::new(ErrorKind::ServerError, "lookup boom"));
    assert!(exact_open_batch_request(&gateway, &batch, &filing, &filed).is_err());

    // No proven acting login, no adoption judgement; a
    // filing with no source package adopts nothing and
    // pays no lookup.
    let mut gateway = batch_gateway();
    gateway.acting_login = None;
    gateway.open_requests_for_package = Ok(vec!["4243".to_string()]);
    gateway.show_request = Ok(exact);
    assert!(exact_open_batch_request(&gateway, &batch, &filing, &filed).is_err());
    let mut empty = filing.clone();
    empty.source_packages.clear();
    let gateway = batch_gateway();
    let found = exact_open_batch_request(&gateway, &batch, &empty, &filed).expect("exact lookup");
    assert!(matches!(found, ExactOpenSr::None), "{found:?}");
    assert!(gateway.open_requests_calls.borrow().is_empty());
}

#[test]
fn exact_open_batch_request_cap_boundary() {
    let (batch, filing, filed) = exact_batch_parts();
    let mut foreign = exact_batch_open_request("4244", &batch, &filing);
    foreign.creator = "bob".to_string();
    // Fifty open requests are judged; fifty-one refuse
    // rather than guess an exact match among them.
    for (count, judged) in [(50usize, true), (51, false)] {
        let mut gateway = batch_gateway();
        gateway.open_requests_for_package = Ok((1..=count).map(|id| id.to_string()).collect());
        gateway.show_request = Ok(foreign.clone());
        let found = exact_open_batch_request(&gateway, &batch, &filing, &filed);
        if judged {
            assert!(
                matches!(found.expect("exact lookup"), ExactOpenSr::None),
                "{count} must be judged"
            );
        } else {
            let err = found.expect_err("over the cap refuses");
            assert!(
                err.to_string().contains("too many open requests"),
                "{count}: {err}"
            );
        }
    }
}

#[test]
fn forward_evaluation_instance_auth_failure_stops_the_run() {
    // Instance resolution itself can fail: an auth
    // rejection stops the forward leg (the credential is
    // rejected, nothing evaluates under it), while any
    // other resolution failure escalates that candidate
    // and the run completes.
    let dry = live();
    for auth in [true, false] {
        let _ = crate::error::take_auth_rejection();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.for_instance_err = Some(if auth {
            GeectlError::new(ErrorKind::AuthFailed, "unauthorized")
        } else {
            GeectlError::new(ErrorKind::InternalError, "boom")
        });
        let mut report = SubmitterReport::default();
        let result = run_forward_evaluations(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            None,
            &mut report,
            &mut ExitDecisions::default(),
        );
        if auth {
            let err = result.expect_err("auth stops the forward leg");
            assert!(err.to_string().contains("authentication"), "{err}");
            assert_eq!(report.forwards_evaluated, 0);
            assert_eq!(report.escalated, 0);
            assert!(
                crate::error::auth_rejection_noted(),
                "the rejection is noted for the pipeline/daemon"
            );
        } else {
            result.expect("a non-auth resolution failure escalates");
            assert_eq!(report.forwards_evaluated, 1);
            assert_eq!(report.escalated, 1);
            assert!(!crate::error::auth_rejection_noted());
        }
        let _ = crate::error::take_auth_rejection();
    }
}
