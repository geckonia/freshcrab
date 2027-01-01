use super::*;
use std::collections::BTreeSet;

fn all_pass() -> Vec<GateOutcome> {
    GateCheck::all()
        .into_iter()
        .map(|check| GateOutcome::proven(check, CheckOutcome::Pass))
        .collect()
}

fn with_outcome(results: &mut [GateOutcome], check: GateCheck, outcome: CheckOutcome) {
    let position = results.iter().position(|r| r.check == check).unwrap();
    results[position].outcome = outcome;
}

static EMPTY_SIGNING: SigningState = SigningState {
    keyring_names: BTreeSet::new(),
    keyring_bytes: BTreeMap::new(),
    signatures: BTreeSet::new(),
};

fn daemon_evidence<'a>(
    listing: &'a BTreeMap<String, String>,
    local: Option<&'a PackageSnapshot>,
    build: CheckOutcome,
    spec_cleaner: CheckOutcome,
) -> DaemonGateEvidence<'a> {
    DaemonGateEvidence {
        listing,
        expanded_listing: None,
        local,
        // The base snapshot is the local snapshot itself:
        // same version, same holders, so the downgrade and
        // copyright comparisons run and pass. Tests that
        // judge another base override `target`.
        target: local,
        target_project: Some("openSUSE:Factory"),
        package: Some("foo"),
        filing_package: Some("foo"),
        url_downloader: None,
        listing_kind: ListingKind::Obs,
        changelog: CheckOutcome::Pass,
        build,
        spec_cleaner,
        build_cycle: CheckOutcome::Pass,
        rdeps: CheckOutcome::Pass,
        tracked: Some(true),
        skill_scripts_attested: true,
        ownership: CheckOutcome::Pass,
        sibling_packages: &[],
        source_binaries_allow: &[],
        soname_abi: CheckOutcome::Pass,
        abi_symbols: CheckOutcome::Pass,
        downgrade_overrides: &[],
        duplicated_binaries: CheckOutcome::Pass,
        installcheck: CheckOutcome::Pass,
        byte_files: None,
        // The base is proven-unsigned by default: signing
        // in a test listing reads as added. Tests judging
        // a signed base override `target_signing`.
        target_signing: Some(&EMPTY_SIGNING),
    }
}

fn daemon_go_leg() -> LegEvidence {
    LegEvidence::daemon_go("e".repeat(64))
}

fn spec_notices_leg() -> LegEvidence {
    LegEvidence {
        outcome: CheckOutcome::Pass,
        provenance: EvidenceProvenance::Proven,
        evidence_digest: Some("f".repeat(64)),
        deferred: false,
    }
}

fn clean_metrics() -> crate::api_dto::RpmcrabMetricsDto {
    crate::api_dto::RpmcrabMetricsDto {
        checks_run: 10,
        checks_skipped: 0,
        packages_parsed: 1,
        specfiles_parsed: 1,
        parse_failures: 0,
        findings_error: 0,
        findings_warning: 0,
        findings_info: 0,
        findings_filtered: 0,
    }
}

fn clean_listing_and_snapshot() -> (BTreeMap<String, String>, PackageSnapshot) {
    let spec = "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\n\n%description\nFoo.\n";
    let listing = BTreeMap::from([
        ("foo.spec".to_string(), "a".repeat(32)),
        ("foo.changes".to_string(), "b".repeat(32)),
        ("foo-2.0.tar.gz".to_string(), "c".repeat(32)),
    ]);
    let local = PackageSnapshot {
        files: BTreeMap::from([
            ("foo.spec".to_string(), spec.to_string()),
            ("foo.changes".to_string(), "entry".to_string()),
        ]),
        ..Default::default()
    };
    (listing, local)
}

#[test]
fn daemon_gate_agreement_is_green_with_only_residual_attested() {
    // Daemon evidence clean, the daemon grader GO bound,
    // spec-notices on the daemon rpmcrab run, and the
    // claim-decided skill-scripts leg claimed: GREEN. The
    // attested checks are exactly the legs the daemon does
    // not judge itself — target, skill-scripts, the
    // inferred rpmspec/prep/build-summary and
    // spec-header/comments/patch-tags passes. The
    // adversarial and spec-notices legs are daemon-proven
    // and tracked is proven from the scope read.
    // No hardcoded proven Pass.
    let (listing, local) = clean_listing_and_snapshot();
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
    assert_eq!(
        run.attested_checks(),
        vec![
            "target",
            "skill-scripts",
            "rpmspec",
            "prep",
            "build-summary",
            "spec-header",
            "spec-comments",
            "patch-tags",
        ]
    );
    assert_eq!(run.provenance(), EvidenceProvenance::Attested);
}

#[test]
fn daemon_gate_parse_surface_is_a_note_never_a_proven_pass() {
    // No daemon parse scan judges every spec in the listing:
    // the build cell parses the package spec on OBS and the
    // daemon spec-cleaner container formats every snapshot spec, and
    // neither is a parse of every spec. The leg therefore
    // records a note with unknown provenance — never a
    // proven Pass — and the note neither reddens nor proves
    // the run.
    let (listing, local) = clean_listing_and_snapshot();
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    );
    let parse_surface = outcomes
        .iter()
        .find(|result| result.check == GateCheck::ParseSurface)
        .expect("parse-surface outcome recorded");
    assert!(
        matches!(parse_surface.outcome, CheckOutcome::Note { .. }),
        "parse-surface reads Note, got {:?}",
        parse_surface.outcome
    );
    assert_eq!(parse_surface.provenance, EvidenceProvenance::Unknown);
    let run = evaluate_gate(outcomes);
    assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
    assert_eq!(run.provenance(), EvidenceProvenance::Attested);
    assert!(
        !run.check_provenance()
            .iter()
            .any(|record| record.check == "parse-surface"),
        "the stamp carries no parse-surface provenance claim"
    );
}

#[test]
fn daemon_gate_installcheck_unknown_and_fail_bind_the_verdict() {
    // The installcheck leg is red-able daemon evidence:
    // Unknown (unread merged repo) leaves the run
    // UNJUDGED naming it, Fail reddens it, and a
    // sibling filing guards its Pass to Unknown.
    let (listing, local) = clean_listing_and_snapshot();
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.installcheck = CheckOutcome::Unknown {
        reason: "merged-repo metadata was not read".to_string(),
    };
    let run = evaluate_gate(daemon_gate_outcomes(
        evidence,
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert_eq!(run.unproven_checks(), vec!["installcheck"], "{run:?}");

    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.installcheck = CheckOutcome::Fail {
        reason: "installcheck: unresolved".to_string(),
    };
    let run = evaluate_gate(daemon_gate_outcomes(
        evidence,
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert_eq!(run.failed_checks(), vec!["installcheck"], "{run:?}");

    let siblings = vec!["bar".to_string()];
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.sibling_packages = &siblings;
    let run = evaluate_gate(daemon_gate_outcomes(
        evidence,
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert!(run.unproven_checks().contains(&"installcheck"), "{run:?}");
}

#[test]
fn daemon_gate_forged_build_claim_recomputes_red() {
    // Worker claims every step; the daemon build-state read
    // says settled-failed. The claim is not evidence: RED.
    let (listing, local) = clean_listing_and_snapshot();
    let build = build_gate_outcome(
        &BuildMatrix::new(
            "home:u:branches:foo-2.0",
            geectl::obs::BuildResults {
                state: None,
                results: vec![geectl::obs::BuildResult {
                    project: "home:u:branches:foo-2.0".to_string(),
                    repository: "openSUSE_Factory".to_string(),
                    arch: "x86_64".to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: vec![geectl::obs::PackageBuildStatus {
                        package: "foo".to_string(),
                        code: "failed".to_string(),
                        details: None,
                    }],
                }],
            },
        ),
        "foo",
        ValidationContext::Devel,
        None,
    );
    assert!(matches!(build, CheckOutcome::Fail { .. }), "{build:?}");
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(&listing, Some(&local), build, CheckOutcome::Pass),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert_eq!(
        run.failed_checks(),
        vec!["rpmspec", "prep", "build-summary"]
    );
}

#[test]
fn daemon_gate_forged_spec_and_source_claims_recompute_red() {
    // Spec-cleaner would rewrite the exact spec, and the
    // listing carries no tarball the spec sources: both legs
    // Fail on daemon evidence despite a full claim.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.remove("foo-2.0.tar.gz");
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Fail {
                reason: "would rewrite".to_string(),
            },
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");
    assert!(run.failed_checks().contains(&"spec-cleaner"), "{run:?}");
    assert!(run.failed_checks().contains(&"spec-header"), "{run:?}");
    assert!(run.failed_checks().contains(&"patch-tags"), "{run:?}");
}

#[test]
fn source_validator_policy_fail_dominates_unread_text_unknown() {
    // A proven policy finding beside an unread generated
    // spec/changes file stays Fail, as on the spec-less
    // path; the unread file does not demote it to Unknown.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "d".repeat(32));
    listing.insert("_service:tar_scm:foo.spec".to_string(), "e".repeat(32));
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"tar_scm\"/></services>".to_string(),
    );
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("service-mode-not-allowed")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_downgrade_fail_dominates_unread_text_unknown() {
    // A proven downgrade on the exact spec bytes read
    // beside an unread generated changes file stays
    // Fail; the unread file does not demote it.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "d".repeat(32));
    listing.insert("_service:tar_scm:foo.changes".to_string(), "e".repeat(32));
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
    );
    local.files.insert(
        "foo.spec".to_string(),
        "Name:           foo\nVersion:        1.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-1.0.tar.gz\n\n%description\nFoo.\n".to_string(),
    );
    let (_target_listing, target) = clean_listing_and_snapshot();
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target = Some(&target);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("version-downgrade")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_registry_error_beside_unread_spec_stays_fail() {
    // A registry error attributable to a read spec —
    // its Source0 resolves to no listed file, and
    // unread bytes cannot add a file — stays Fail
    // beside an unread generated spec. An unreferenced
    // file the unread spec could reference proves
    // nothing and stays Unknown.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "d".repeat(32));
    listing.insert("_service:tar_scm:bar.spec".to_string(), "e".repeat(32));
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
    );
    local.files.insert(
        "foo.spec".to_string(),
        "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        missing-2.0.tar.gz\n\n%description\nFoo.\n".to_string(),
    );
    let (_target_listing, target) = clean_listing_and_snapshot();
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target = Some(&target);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("source-entry-unresolved")),
        "{outcome:?}"
    );
    // Control: the only registry finding is an
    // unreferenced file the unread spec could name.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "d".repeat(32));
    listing.insert("_service:tar_scm:bar.spec".to_string(), "e".repeat(32));
    listing.insert("stray.tar.gz".to_string(), "f".repeat(32));
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
    );
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target = Some(&target);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
}

#[test]
fn unread_baselibs_unknowns_only_the_source_validator_leg() {
    // An unread baselibs.conf leaves its references
    // unjudged, so the source-validator leg reads Unknown
    // naming it; the changelog, spec-cleaner and
    // download-files legs judge spec/changes bytes the
    // snapshot did read and keep their Pass.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("baselibs.conf".to_string(), "d".repeat(32));
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    );
    let outcome = |check: GateCheck| {
        outcomes
            .iter()
            .find(|outcome| outcome.check == check)
            .unwrap()
            .outcome
            .clone()
    };
    assert!(
        matches!(&outcome(GateCheck::SourceValidator), CheckOutcome::Unknown { reason } if reason.contains("baselibs.conf") && !reason.contains("spec/changes")),
        "{:?}",
        outcome(GateCheck::SourceValidator)
    );
    assert_eq!(outcome(GateCheck::ChangelogValidate), CheckOutcome::Pass);
    assert_eq!(outcome(GateCheck::SpecCleaner), CheckOutcome::Pass);
    assert_eq!(outcome(GateCheck::DownloadFiles), CheckOutcome::Pass);
    // Read baselibs.conf bytes naming a built package pass.
    let mut local = local;
    local
        .files
        .insert("baselibs.conf".to_string(), "foo\n".to_string());
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
    // Generated-only baselibs.conf: the snapshot reads
    // the generated copy and its references judge the
    // same way, never unknown for want of a plain copy.
    listing.remove("baselibs.conf");
    listing.insert("_service".to_string(), "s".repeat(32));
    listing.insert(
        "_service:generate:baselibs.conf".to_string(),
        "g".repeat(32),
    );
    local.files.remove("baselibs.conf");
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"generate\" mode=\"manual\"/></services>".to_string(),
    );
    local.files.insert(
        "_service:generate:baselibs.conf".to_string(),
        "foo\n".to_string(),
    );
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
}

#[test]
fn source_validator_remainder_rules_judge_from_the_registry() {
    // The source-policy remainder rules run from the
    // registry beside the policy judge: forbidden %files
    // paths, baselibs references, the rust service rule,
    // the Name/target stem, and the keyring count each
    // refuse the leg, and an unjudged remainder rule
    // reads Unknown, never Pass.
    let outcome = |listing: &BTreeMap<String, String>, local: &PackageSnapshot| {
        source_validator_outcome(&daemon_evidence(
            listing,
            Some(local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ))
    };
    // Forbidden %files path.
    let (listing, mut local) = clean_listing_and_snapshot();
    local.files.insert(
        "foo.spec".to_string(),
        "Name: foo\nVersion: 2.0\nRelease: 0\nSummary: Foo\nLicense: MIT\nSource0: foo-2.0.tar.gz\n\n%description\nFoo.\n\n%files\n/usr/man/man1/foo.1.gz\n".to_string(),
    );
    assert!(
        matches!(outcome(&listing, &local), CheckOutcome::Fail { reason } if reason.contains("files-forbidden-path")),
        "{:?}",
        outcome(&listing, &local)
    );
    // Name/target mismatch.
    let (listing, mut local) = clean_listing_and_snapshot();
    local.files.insert(
        "foo.spec".to_string(),
        "Name: bar\nVersion: 2.0\nRelease: 0\nSummary: Foo\nLicense: MIT\nSource0: foo-2.0.tar.gz\n\n%description\nFoo.\n".to_string(),
    );
    assert!(
        matches!(outcome(&listing, &local), CheckOutcome::Fail { reason } if reason.contains("name-target-mismatch")),
        "{:?}",
        outcome(&listing, &local)
    );
    // Baselibs reference naming no built package.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("baselibs.conf".to_string(), "d".repeat(32));
    local
        .files
        .insert("baselibs.conf".to_string(), "libgone1\n".to_string());
    assert!(
        matches!(outcome(&listing, &local), CheckOutcome::Fail { reason } if reason.contains("baselibs-stale-package")),
        "{:?}",
        outcome(&listing, &local)
    );
    // Rust build requirement beside an unparsable
    // _service refuses, as in review grading and at
    // filing; stock does not judge cargo_audit presence.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "s".repeat(32));
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"cargo_vendor\"></services>".to_string(),
    );
    local.files.insert(
        "foo.spec".to_string(),
        "Name: foo\nVersion: 2.0\nRelease: 0\nSummary: Foo\nLicense: MIT\nSource0: foo-2.0.tar.gz\nBuildRequires: cargo\n\n%description\nFoo.\n".to_string(),
    );
    assert!(
        matches!(outcome(&listing, &local), CheckOutcome::Fail { reason } if reason.contains("rust-service-unparsable")),
        "{:?}",
        outcome(&listing, &local)
    );
    // Multiple keyrings refuse from the names alone, even
    // with no byte evidence read.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("foo.keyring".to_string(), "k".repeat(32));
    listing.insert("bar.keyring".to_string(), "k".repeat(32));
    assert!(
        matches!(outcome(&listing, &local), CheckOutcome::Fail { reason } if reason.contains("keyring-multiple")),
        "{:?}",
        outcome(&listing, &local)
    );
    // Duplicate spec copies with differing bytes: the
    // plain copy's Name/target mismatch is unjudged, so
    // the leg reads Unknown beside the duplicate, never
    // Fail from the ambiguous copy.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "s".repeat(32));
    listing.insert("_service:tar_scm:foo.spec".to_string(), "g".repeat(32));
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
    );
    local.files.insert(
        "foo.spec".to_string(),
        "Name: bar\nVersion: 2.0\nRelease: 0\nSummary: Foo\nLicense: MIT\nSource0: foo-2.0.tar.gz\n\n%description\nFoo.\n".to_string(),
    );
    local.files.insert(
        "_service:tar_scm:foo.spec".to_string(),
        "Name: foo\nVersion: 2.0\nRelease: 0\nSummary: Foo\nLicense: MIT\nSource0: foo-2.0.tar.gz\n\n%description\nFoo.\n".to_string(),
    );
    assert!(
        matches!(outcome(&listing, &local), CheckOutcome::Unknown { reason } if reason.contains("duplicate")),
        "{:?}",
        outcome(&listing, &local)
    );
    // Generated baselibs.conf beside an unread _service:
    // the defined services are unknown, so its references
    // claim no finding and the leg reads Unknown.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "s".repeat(32));
    listing.insert(
        "_service:generate:baselibs.conf".to_string(),
        "g".repeat(32),
    );
    local.files.insert(
        "_service:generate:baselibs.conf".to_string(),
        "libgone1\n".to_string(),
    );
    assert!(
        matches!(outcome(&listing, &local), CheckOutcome::Unknown { .. }),
        "{:?}",
        outcome(&listing, &local)
    );
    // Identical duplicate baselibs.conf copies are
    // unambiguous: the stale reference still refuses.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "s".repeat(32));
    listing.insert("baselibs.conf".to_string(), "d".repeat(32));
    listing.insert(
        "_service:generate:baselibs.conf".to_string(),
        "g".repeat(32),
    );
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"generate\" mode=\"manual\"/></services>".to_string(),
    );
    local
        .files
        .insert("baselibs.conf".to_string(), "libgone1\n".to_string());
    local.files.insert(
        "_service:generate:baselibs.conf".to_string(),
        "libgone1\n".to_string(),
    );
    assert!(
        matches!(outcome(&listing, &local), CheckOutcome::Fail { reason } if reason.contains("baselibs-stale-package")),
        "{:?}",
        outcome(&listing, &local)
    );
    // No filing package named: the name-target rule is
    // unjudged and the leg reads Unknown, never Pass.
    let (listing, local) = clean_listing_and_snapshot();
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.filing_package = None;
    assert!(
        matches!(source_validator_outcome(&evidence), CheckOutcome::Unknown { reason } if reason.contains("name-target")),
        "{:?}",
        source_validator_outcome(&evidence)
    );
}

#[test]
fn source_validator_policy_unknowns_surface_beside_unread_text() {
    // An unread spec/changes file reads Unknown naming
    // the unread file and the policy unknowns beside
    // it: an unread baselibs.conf is named in the same
    // reason, never dropped behind the unread-text
    // reason alone.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "d".repeat(32));
    listing.insert("_service:tar_scm:bar.spec".to_string(), "e".repeat(32));
    listing.insert("baselibs.conf".to_string(), "l".repeat(32));
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
    );
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason }
            if reason.contains("baselibs")
                && reason.contains("spec/changes the snapshot did not read")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_policy_warning_proceeds() {
    // A warning-severity finding reports and proceeds in
    // the daemon leg, never a refusal: a patch applied
    // only in a comment beside an otherwise clean view
    // passes the source-validator leg.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("fix.patch".to_string(), "p".repeat(32));
    local.files.insert(
        "foo.spec".to_string(),
        "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nPatch0:         fix.patch\n\n%description\nFoo.\n\n%prep\n%setup -q\n# %patch0 -p1\n".to_string(),
    );
    let byte_files = BTreeMap::from([(
        "fix.patch".to_string(),
        b"--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-foo\n+bar\n".to_vec(),
    )]);
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.byte_files = Some(&byte_files);
    assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
}

#[test]
fn source_validator_signature_without_keyring_refuses() {
    // Half a signing pair is an error finding, never a
    // warning: a signature with no keyring to verify
    // against refuses the daemon leg.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("foo-2.0.tar.gz.asc".to_string(), "s".repeat(32));
    // The spec references the signature, so no other
    // registry error rides beside the half-pair refusal.
    local.files.insert(
        "foo.spec".to_string(),
        "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nSource1:        foo-2.0.tar.gz.asc\n\n%description\nFoo.\n".to_string(),
    );
    let byte_files = BTreeMap::from([(
        "foo-2.0.tar.gz.asc".to_string(),
        b"-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n".to_vec(),
    )]);
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.byte_files = Some(&byte_files);
    match source_validator_outcome(&evidence) {
        CheckOutcome::Fail { reason } => {
            assert!(reason.contains("signature-without-keyring"), "{reason}");
        }
        other => panic!("expected Fail, got {other:?}"),
    }
}

// Real signature vectors (throwaway Ed25519 key over
// SIGNING_PAYLOAD), the same shape geectl's validator
// tests pin: no private material.
const SIGNING_PAYLOAD: &[u8] = b"payload bytes for signature tests\n";
const SIGNING_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEay+T/BYJKwYBBAHaRw8BAQdArbqowzxxrqzTQ3qn6qRSH/FV5s1KfSyd1Ove\niqWVgxi0IlRlc3QgU2lnbmVyIDx0ZXN0QGV4YW1wbGUuaW52YWxpZD6IrwQTFgoA\nVxYhBAMw8XtJolzgyqyQ5QV/D9uJChQjBQJrL5P8GxSAAAAAAAQADm1hbnUyLDIu\nNSsxLjEyLDAsMwIbIwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRAFfw/b\niQoUIxL2AQDTfgQJFAFEdW/cUbPV/IF6hMrMHIp1oZwPL6yOLAdbrQEAkVX69dK4\nby9uc0zojKE8/vY5wgmW55CQxrWsrEXM7AM=\n=3e4j\n-----END PGP PUBLIC KEY BLOCK-----\n";
const SIGNING_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQQDMPF7SaJc4MqskOUFfw/biQoUIwUCay+T/BsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwwLDMACgkQBX8P24kKFCNr6AEAxunXbtZ9GMM0d4ye89PX\n75zpF5deReuCPPkdbcxuD+QBAKjTH7QJqNuOqkXLHtyD3VVwMD2KRxpkBGnvqtme\nsIMI\n=Rs19\n-----END PGP SIGNATURE-----\n";

fn signed_listing_and_snapshot() -> (BTreeMap<String, String>, PackageSnapshot) {
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("foo-2.0.tar.gz.asc".to_string(), "s".repeat(32));
    listing.insert("foo.keyring".to_string(), "k".repeat(32));
    local.files.insert(
        "foo.spec".to_string(),
        "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nSource1:        foo-2.0.tar.gz.asc\nSource2:        foo.keyring\n\n%description\nFoo.\n".to_string(),
    );
    (listing, local)
}

fn signed_byte_files() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        ("foo-2.0.tar.gz".to_string(), SIGNING_PAYLOAD.to_vec()),
        ("foo-2.0.tar.gz.asc".to_string(), SIGNING_SIG.to_vec()),
        ("foo.keyring".to_string(), SIGNING_KEYRING.to_vec()),
    ])
}

#[test]
fn source_validator_added_verifying_signing_passes() {
    // Signing added against a proven-unsigned target,
    // verifying against the keyring over the payload
    // bytes the evidence carries: Pass.
    let (listing, local) = signed_listing_and_snapshot();
    let byte_files = signed_byte_files();
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.byte_files = Some(&byte_files);
    assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
}

#[test]
fn source_validator_invalid_signature_refuses() {
    // A well-formed signature over different bytes than
    // the payload carried refuses: shape alone no longer
    // passes the source leg.
    let (listing, local) = signed_listing_and_snapshot();
    let mut byte_files = signed_byte_files();
    byte_files.insert("foo-2.0.tar.gz".to_string(), b"tampered payload\n".to_vec());
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.byte_files = Some(&byte_files);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("signature-invalid")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_missing_signed_payload_reads_unknown() {
    // Signature and keyring bytes carried but not the
    // signed payload's: verification cannot run, so the
    // leg reads Unknown, never a silent Pass.
    let (listing, local) = signed_listing_and_snapshot();
    let mut byte_files = signed_byte_files();
    byte_files.remove("foo-2.0.tar.gz");
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.byte_files = Some(&byte_files);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("foo-2.0.tar.gz")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_dropped_signing_refuses() {
    // The target carried keyring and signature, the
    // candidate carries neither: verification passes
    // vacuously, the delta guard refuses for analysis.
    let (listing, local) = clean_listing_and_snapshot();
    let previous = SigningState::from_names(["foo.keyring", "foo-1.0.tar.gz.asc"], |_| {
        Some(SIGNING_KEYRING.to_vec())
    });
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target_signing = Some(&previous);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason }
            if reason.contains("signing-keyring-dropped")
                && reason.contains("signing-signature-dropped")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_fail_names_unjudged_policy_beside_refusal() {
    // A proven refusal (dropped signing) beside an
    // unjudged source-policy rule (unread baselibs.conf
    // bytes) stays Fail, and the reason names the
    // unjudged policy comparison beside the refusal, as
    // the spec-less and unread Fail paths do — never a
    // Fail that silently drops what could not be judged.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("baselibs.conf".to_string(), "l".repeat(32));
    let previous = SigningState::from_names(["foo.keyring", "foo-1.0.tar.gz.asc"], |_| {
        Some(SIGNING_KEYRING.to_vec())
    });
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target_signing = Some(&previous);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason }
            if reason.contains("signing-keyring-dropped")
                && reason.contains("baselibs")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_changed_keyring_refuses() {
    // Same signature count, different keyring material:
    // trust must not re-root silently.
    let (listing, local) = signed_listing_and_snapshot();
    let byte_files = signed_byte_files();
    let previous = SigningState::from_names(["foo.keyring", "foo-1.0.tar.gz.asc"], |_| {
        Some(b"different key material".to_vec())
    });
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.byte_files = Some(&byte_files);
    evidence.target_signing = Some(&previous);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("signing-keyring-changed")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_unread_previous_signing_reads_unknown() {
    // No previous signing state read: the delta
    // comparison did not run, so even a clean unsigned
    // candidate reads Unknown, never proven Pass.
    let (listing, local) = clean_listing_and_snapshot();
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target_signing = None;
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("signing delta")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_linked_candidate_signing_reads_unknown() {
    // The candidate listing links another package: its
    // plain names are local overrides only, so an unsigned
    // plain listing proves no dropped signing against a
    // signed target. The delta comparison did not run and
    // the leg reads Unknown, never a proven Fail or Pass
    // over the partial candidate state.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("_link".to_string(), "l".repeat(32));
    let previous = SigningState::from_names(["foo.keyring", "foo-1.0.tar.gz.asc"], |_| {
        Some(SIGNING_KEYRING.to_vec())
    });
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target_signing = Some(&previous);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason }
            if reason.contains("candidate package's signing state")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_linked_candidate_judges_expanded_signing() {
    // A linked candidate with a proven expanded listing
    // judges the expanded names: both sides unsigned is a
    // proven Pass, and signing the target carried but the
    // expanded tree dropped refuses — the plain `_link`
    // listing alone proved neither.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("_link".to_string(), "l".repeat(32));
    let expanded = clean_listing_and_snapshot().0;
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.expanded_listing = Some(&expanded);
    assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
    let previous = SigningState::from_names(["foo.keyring", "foo-1.0.tar.gz.asc"], |_| {
        Some(SIGNING_KEYRING.to_vec())
    });
    evidence.target_signing = Some(&previous);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason }
            if reason.contains("signing-keyring-dropped")
                && reason.contains("signing-signature-dropped")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_judges_expanded_only_files() {
    // An expanded-only patch escapes no leg: the plain
    // listing is clean, the proven expanded tree carries
    // an empty patch the spec applies, and the byte
    // rules refuse it. Judging the plain `_link` view
    // beside the expansion passed this tree.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_link".to_string(), "l".repeat(32));
    let mut expanded = clean_listing_and_snapshot().0;
    expanded.insert("fix.patch".to_string(), "p".repeat(32));
    local.files.insert(
        "foo.spec".to_string(),
        "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nPatch0:         fix.patch\n\n%description\nFoo.\n%prep\n%patch -P0\n".to_string(),
    );
    let byte_files = BTreeMap::from([("fix.patch".to_string(), Vec::new())]);
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.expanded_listing = Some(&expanded);
    evidence.byte_files = Some(&byte_files);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { .. }),
        "expanded-only empty patch refuses: {outcome:?}"
    );
}

#[test]
fn daemon_gate_source_binaries_judges_expanded_listing() {
    // Linked plain listing, proven expanded listing: the
    // scan judges the expanded names — clean passes, an
    // expanded artifact fails named, and no proven
    // expansion stays Unknown over the plain `_link`.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("_link".to_string(), "l".repeat(32));
    let clean_expanded = clean_listing_and_snapshot().0;
    let mut artifact_expanded = clean_expanded.clone();
    artifact_expanded.insert("libfoo.so".to_string(), "d".repeat(32));
    let outcome = |expanded: Option<&BTreeMap<String, String>>| {
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.expanded_listing = expanded;
        daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg())
            .into_iter()
            .find(|result| result.check == GateCheck::SourceBinaries)
            .expect("source-binaries leg")
            .outcome
    };
    assert_eq!(outcome(Some(&clean_expanded)), CheckOutcome::Pass);
    assert!(
        matches!(outcome(Some(&artifact_expanded)),
            CheckOutcome::Fail { reason } if reason.contains("libfoo.so")),
        "expanded artifact fails"
    );
    assert!(
        matches!(outcome(None), CheckOutcome::Unknown { .. }),
        "unproven expansion stays Unknown"
    );
}

#[test]
fn source_validator_byte_rules_judge_evidence_bytes() {
    // An empty patch in the evidence bytes refuses; the
    // same listing with no byte evidence reads Unknown
    // (skipped byte rule), never Pass; a plausible patch
    // passes.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("fix.patch".to_string(), "p".repeat(32));
    local.files.insert(
        "foo.spec".to_string(),
        "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nPatch0:         fix.patch\n\n%description\nFoo.\n%prep\n%patch -P0\n".to_string(),
    );
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("fix.patch")),
        "{outcome:?}"
    );
    let empty = BTreeMap::from([("fix.patch".to_string(), Vec::new())]);
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.byte_files = Some(&empty);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("patch-empty")),
        "{outcome:?}"
    );
    let good = BTreeMap::from([(
        "fix.patch".to_string(),
        b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n".to_vec(),
    )]);
    evidence.byte_files = Some(&good);
    assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
}

#[test]
fn source_validator_byte_finding_fails_spec_less_and_unread() {
    // A proven empty patch refuses even with no spec,
    // and beside an unread spec/changes file.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("fix.patch".to_string(), "p".repeat(32));
    let empty = BTreeMap::from([("fix.patch".to_string(), Vec::new())]);
    // Spec-less: drop the spec from the snapshot.
    local.files.remove("foo.spec");
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.byte_files = Some(&empty);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("patch-empty")),
        "{outcome:?}"
    );
    // Unread: spec back, an unread changes beside it.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("fix.patch".to_string(), "p".repeat(32));
    listing.insert("bar.changes".to_string(), "q".repeat(32));
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.byte_files = Some(&empty);
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("patch-empty")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_shape_skipped_reads_unknown() {
    // A patches-applied rule the typed validator could
    // not judge (a macro patch number) is a skipped
    // line, and the leg reads Unknown over it, never a
    // silent Pass beside the rules that did run.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("foo-crash.patch".to_string(), "d".repeat(32));
    local.files.insert(
        "foo.spec".to_string(),
        "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nPatch0:         foo-crash.patch\n\n%description\nFoo.\n\n%prep\n%patch%{n} -p1\n"
            .to_string(),
    );
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("patches-applied")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_stale_changes_refuses_and_unjudged_reads_unknown() {
    // The registry stale-changes rule beside the policy
    // judge: a `.changes` naming no built (sub)package
    // refuses, a `product_converter` service skips the
    // rule over the `_service` bytes the snapshot read,
    // and an unread `_service` beside a stale candidate
    // reads Unknown, never a proven refusal or a pass.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("gone.changes".to_string(), "d".repeat(32));
    local
        .files
        .insert("gone.changes".to_string(), "entry".to_string());
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("stale-changes-file")),
        "{outcome:?}"
    );
    // product_converter skips the rule outright.
    listing.insert("_service".to_string(), "e".repeat(32));
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"product_converter\" mode=\"manual\"/></services>".to_string(),
    );
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
    // Unread _service: the defined set is unknown, so
    // the stale candidate is unjudged.
    local.files.remove("_service");
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("stale-changes")),
        "{outcome:?}"
    );
    // A multibuild flavour name is unjudged the same way.
    listing.remove("_service");
    listing.insert("_multibuild".to_string(), "f".repeat(32));
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("stale-changes")),
        "{outcome:?}"
    );
}

#[test]
fn source_validator_stale_changes_waits_for_an_unread_spec() {
    // A stale candidate beside an unread generated spec
    // proves nothing: the unread spec could build the
    // named package, so the leg reads Unknown naming
    // the stale-changes skip, never Fail.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("gone.changes".to_string(), "d".repeat(32));
    listing.insert("_service".to_string(), "e".repeat(32));
    listing.insert("_service:tar_scm:bar.spec".to_string(), "f".repeat(32));
    local
        .files
        .insert("gone.changes".to_string(), "entry".to_string());
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
    );
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("stale-changes")),
        "{outcome:?}"
    );
}

#[test]
fn daemon_gate_missing_snapshot_is_unjudged_never_attested_pass() {
    // Moved/missing identity: no verified snapshot, so the
    // snapshot legs read Unknown proven — a full worker claim
    // cannot stamp them.
    let (listing, _local) = clean_listing_and_snapshot();
    let spec = spec_cleaner_outcome(&UNAVAILABLE_SPEC_CLEANER, None);
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(&listing, None, CheckOutcome::Pass, spec),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    match &run.verdict {
        GateVerdict::Unjudged { unproven } => {
            for check in [
                GateCheck::SourceValidator,
                GateCheck::DownloadFiles,
                GateCheck::SpecCleaner,
            ] {
                assert!(unproven.contains(&check), "{check:?} in {unproven:?}");
            }
        }
        other => panic!("expected UNJUDGED, got {other:?}"),
    }
}

#[test]
fn daemon_gate_unattested_residuals_stay_unjudged() {
    // Daemon legs clean but no grader verdict and no
    // daemon rpmcrab run: UNJUDGED naming only the
    // residuals; daemon-judged legs Pass proven, unjudged
    // legs Pass attested.
    let (listing, local) = clean_listing_and_snapshot();
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &LegEvidence::grader_unavailable("no daemon grader".to_string()),
        &LegEvidence::rpmcrab_unavailable("no daemon rpmcrab run".to_string()),
    );
    for result in &outcomes {
        if matches!(
            result.check,
            GateCheck::AdversarialAudit | GateCheck::SpecNotices
        ) {
            assert!(matches!(result.outcome, CheckOutcome::Unknown { .. }));
            // Both unavailable daemon legs are daemon
            // reads: proven provenance on an Unknown
            // outcome, never an attested fallback.
            assert_eq!(result.provenance, EvidenceProvenance::Proven);
            assert!(result.evidence_digest.is_none());
        } else if result.check.is_red_able() {
            assert_eq!(result.outcome, CheckOutcome::Pass, "{:?}", result.check);
            let expected = if matches!(
                result.check,
                GateCheck::Target
                    | GateCheck::SkillScripts
                    | GateCheck::Rpmspec
                    | GateCheck::Prep
                    | GateCheck::BuildSummary
                    | GateCheck::SpecHeader
                    | GateCheck::SpecComments
                    | GateCheck::PatchTags
            ) {
                EvidenceProvenance::Attested
            } else {
                EvidenceProvenance::Proven
            };
            assert_eq!(result.provenance, expected, "{:?}", result.check);
        }
    }
    let run = evaluate_gate(outcomes);
    assert!(matches!(run.verdict, GateVerdict::Unjudged { .. }));
}

#[test]
fn daemon_gate_unjudged_legs_bind_to_evidence() {
    // No resolved filing target: target reads Unknown, never
    // a hardcoded Pass. No snapshot: parse-surface and the
    // changes-range note are unattributed, and the note
    // claims no count. Skill-scripts is attested, never
    // proven — the daemon runs no skill scripts.
    let (listing, local) = clean_listing_and_snapshot();
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target_project = None;
    let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
    let leg = |check: GateCheck| {
        outcomes
            .iter()
            .find(|result| result.check == check)
            .unwrap()
            .clone()
    };
    assert!(matches!(
        leg(GateCheck::Target).outcome,
        CheckOutcome::Unknown { .. }
    ));
    assert_eq!(
        leg(GateCheck::Target).provenance,
        EvidenceProvenance::Unknown
    );
    assert_eq!(
        leg(GateCheck::SkillScripts).provenance,
        EvidenceProvenance::Attested
    );
    // Tracked with a scope read is proven; excluded is a
    // proven Fail, no scope is Unknown, and unattested
    // skill-scripts reads Unknown.
    assert_eq!(
        leg(GateCheck::Tracked).provenance,
        EvidenceProvenance::Proven
    );
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.tracked = Some(false);
    evidence.skill_scripts_attested = false;
    let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
    let leg = |check: GateCheck| {
        outcomes
            .iter()
            .find(|result| result.check == check)
            .unwrap()
            .clone()
    };
    assert!(matches!(
        leg(GateCheck::Tracked).outcome,
        CheckOutcome::Fail { .. }
    ));
    assert!(matches!(
        leg(GateCheck::SkillScripts).outcome,
        CheckOutcome::Unknown { .. }
    ));
    assert_eq!(
        leg(GateCheck::SkillScripts).provenance,
        EvidenceProvenance::Unknown
    );
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.tracked = None;
    let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
    let tracked = outcomes
        .iter()
        .find(|result| result.check == GateCheck::Tracked)
        .unwrap();
    assert!(matches!(tracked.outcome, CheckOutcome::Unknown { .. }));
    assert_eq!(tracked.provenance, EvidenceProvenance::Unknown);
    // The fixture .changes carries no entry separator: the
    // note counts zero, it does not claim "one entry".
    match outcomes
        .iter()
        .find(|result| result.check == GateCheck::ChangesRange)
        .unwrap()
        .outcome
        .clone()
    {
        CheckOutcome::Note { detail } => {
            assert!(detail.starts_with("0 changelog entries"), "{detail}")
        }
        other => panic!("changes-range must note, got {other:?}"),
    }
    // A case-variant .CHANGES counts like .changes: the
    // leg reads is_changes_file, not an exact suffix.
    let listing = BTreeMap::from([
        ("foo.spec".to_string(), "a".repeat(32)),
        ("foo.CHANGES".to_string(), "b".repeat(32)),
    ]);
    let local = PackageSnapshot {
        files: BTreeMap::from([
            (
                "foo.spec".to_string(),
                "Name: foo\nVersion: 2.0\n".to_string(),
            ),
            (
                "foo.CHANGES".to_string(),
                "-------------------------------------------------------------------\nTue Dec 23 12:00:00 UTC 2026 - Someone <someone@example.com>\n\n- Update\n  ----------\n  indented rule in the entry body\n".to_string(),
            ),
        ]),
            ..Default::default()
    };
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    );
    let changes_range = outcomes
        .iter()
        .find(|result| result.check == GateCheck::ChangesRange)
        .unwrap();
    match &changes_range.outcome {
        CheckOutcome::Note { detail } => {
            assert!(detail.starts_with("1 changelog entry"), "{detail}")
        }
        other => panic!("changes-range must note, got {other:?}"),
    }
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(&listing, None, CheckOutcome::Pass, CheckOutcome::Pass),
        &daemon_go_leg(),
        &spec_notices_leg(),
    );
    let leg = |check: GateCheck| {
        outcomes
            .iter()
            .find(|result| result.check == check)
            .unwrap()
            .clone()
    };
    assert_eq!(
        leg(GateCheck::ParseSurface).provenance,
        EvidenceProvenance::Unknown
    );
    assert_eq!(
        leg(GateCheck::ChangesRange).provenance,
        EvidenceProvenance::Unknown
    );
    // An empty listing attests no branch.
    let empty = BTreeMap::new();
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(&empty, Some(&local), CheckOutcome::Pass, CheckOutcome::Pass),
        &daemon_go_leg(),
        &spec_notices_leg(),
    );
    let branch = outcomes
        .iter()
        .find(|result| result.check == GateCheck::BranchAttestation)
        .unwrap();
    assert!(matches!(branch.outcome, CheckOutcome::Unknown { .. }));
    assert_eq!(branch.provenance, EvidenceProvenance::Unknown);
}

#[test]
fn daemon_gate_parse_surface_note_and_rpmspec_bind_to_evidence() {
    // Parse-surface is a note with unknown provenance in
    // every view — whole snapshot, partial snapshot (a
    // listing spec the snapshot did not read), and beside
    // sibling packages alike: no daemon parse scan judges
    // every spec in the listing, so the leg never reads
    // Pass, proven or otherwise. Rpmspec/prep passes are
    // inferred from build state, so they are attested; a
    // build Fail stays proven.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("bar.spec".to_string(), "d".repeat(32));
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    );
    let leg = |check: GateCheck| {
        outcomes
            .iter()
            .find(|result| result.check == check)
            .unwrap()
            .clone()
    };
    assert!(
        matches!(
            leg(GateCheck::ParseSurface).outcome,
            CheckOutcome::Note { .. }
        ),
        "{:?}",
        leg(GateCheck::ParseSurface)
    );
    assert_eq!(
        leg(GateCheck::ParseSurface).provenance,
        EvidenceProvenance::Unknown
    );
    assert_eq!(
        leg(GateCheck::Rpmspec).provenance,
        EvidenceProvenance::Attested
    );
    assert_eq!(
        leg(GateCheck::Prep).provenance,
        EvidenceProvenance::Attested
    );
    let (listing, local) = clean_listing_and_snapshot();
    let siblings = vec!["bar.openSUSE_Leap_16.0".to_string()];
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Fail {
            reason: "build failed".to_string(),
        },
        CheckOutcome::Pass,
    );
    evidence.sibling_packages = &siblings;
    let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
    let leg = |check: GateCheck| {
        outcomes
            .iter()
            .find(|result| result.check == check)
            .unwrap()
            .clone()
    };
    assert!(
        matches!(
            leg(GateCheck::ParseSurface).outcome,
            CheckOutcome::Note { .. }
        ),
        "{:?}",
        leg(GateCheck::ParseSurface)
    );
    assert_eq!(
        leg(GateCheck::ParseSurface).provenance,
        EvidenceProvenance::Unknown
    );
    assert_eq!(
        leg(GateCheck::Rpmspec).provenance,
        EvidenceProvenance::Proven
    );
}

#[test]
fn daemon_gate_sibling_packages_stay_unjudged() {
    // A multi-package filing whose branch package is clean:
    // the per-package legs read Unknown naming the sibling
    // the daemon never judged, so the run stays UNJUDGED
    // — never a proven GREEN over an unjudged sibling tree.
    // A proven red on the branch package stays RED.
    let (listing, local) = clean_listing_and_snapshot();
    let siblings = vec!["bar.openSUSE_Leap_16.0".to_string()];
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.sibling_packages = &siblings;
    let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
    for result in &outcomes {
        if matches!(
            result.check,
            GateCheck::Tracked
                | GateCheck::SkillScripts
                | GateCheck::SourceValidator
                | GateCheck::DownloadFiles
                | GateCheck::Rpmspec
                | GateCheck::Prep
                | GateCheck::BuildSummary
                | GateCheck::SpecCleaner
                | GateCheck::SpecHeader
                | GateCheck::SpecComments
                | GateCheck::PatchTags
                | GateCheck::Ownership
                | GateCheck::ChangelogValidate
                | GateCheck::BranchAttestation
                | GateCheck::BuildCycle
                | GateCheck::Rdeps
                | GateCheck::SourceBinaries
                | GateCheck::SonameAbi
                | GateCheck::DuplicatedBinaries
                | GateCheck::Installcheck
        ) {
            match &result.outcome {
                CheckOutcome::Unknown { reason } => assert!(
                    reason.contains("bar.openSUSE_Leap_16.0"),
                    "{:?} names the sibling: {reason}",
                    result.check
                ),
                other => panic!("{:?} must read Unknown, got {other:?}", result.check),
            }
        }
    }
    let run = evaluate_gate(outcomes);
    assert!(
        matches!(run.verdict, GateVerdict::Unjudged { .. }),
        "{run:?}"
    );
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Fail {
            reason: "settled failed".to_string(),
        },
        CheckOutcome::Pass,
    );
    evidence.sibling_packages = &siblings;
    let run = evaluate_gate(daemon_gate_outcomes(
        evidence,
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert!(matches!(run.verdict, GateVerdict::Red { .. }), "{run:?}");
}

/// A scripted daemon rpmcrab runner: returns the pinned
/// run, or the pinned failure, and records its inputs.
struct ScriptedRpmcrab {
    run: Result<RpmcrabRun, String>,
    inputs: std::cell::RefCell<Vec<std::path::PathBuf>>,
}

impl RpmcrabRunner for ScriptedRpmcrab {
    fn run(&self, inputs: &[std::path::PathBuf]) -> Result<RpmcrabRun, String> {
        self.inputs.borrow_mut().extend(inputs.iter().cloned());
        self.run.clone()
    }
}

fn scripted_rpmcrab(metrics: crate::api_dto::RpmcrabMetricsDto) -> ScriptedRpmcrab {
    ScriptedRpmcrab {
        run: Ok(RpmcrabRun {
            tool: "rpmcrab 0.4.8".to_string(),
            metrics,
        }),
        inputs: Default::default(),
    }
}

fn candidate_rpm(dir: &std::path::Path, name: &str, bytes: &[u8]) -> CandidateRpm {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("stage candidate rpm");
    use sha2::{Digest, Sha256};
    CandidateRpm {
        repository: "openSUSE_Factory".to_string(),
        arch: "x86_64".to_string(),
        package: "foo".to_string(),
        name: name.to_string(),
        path,
        sha256: Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        size: bytes.len() as u64,
    }
}

#[test]
fn daemon_gate_abi_symbols_note_survives_sibling_guard() {
    // A proven symbol removal on the branch package is
    // exact-bytes evidence: the sibling guard keeps the
    // Note (with the sibling caveat), while a Pass claim
    // over unjudged siblings still reads Unknown.
    let (listing, local) = clean_listing_and_snapshot();
    let siblings = vec!["bar.openSUSE_Leap_16.0".to_string()];
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.sibling_packages = &siblings;
    evidence.abi_symbols = CheckOutcome::Note {
        detail: "exported symbol(s) removed under retained soname(s): \
                 libfoo.so.1(64bit) (x86_64): foo_bar"
            .to_string(),
    };
    let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
    let abi = outcomes
        .iter()
        .find(|result| result.check == GateCheck::AbiSymbols)
        .expect("abi-symbols outcome recorded");
    match &abi.outcome {
        CheckOutcome::Note { detail } => {
            assert!(detail.contains("foo_bar"), "{detail}");
            assert!(detail.contains("bar.openSUSE_Leap_16.0"), "{detail}");
        }
        other => panic!("proven Note must stand, got {other:?}"),
    }
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.sibling_packages = &siblings;
    evidence.abi_symbols = CheckOutcome::Pass;
    let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
    let abi = outcomes
        .iter()
        .find(|result| result.check == GateCheck::AbiSymbols)
        .expect("abi-symbols outcome recorded");
    assert!(
        matches!(abi.outcome, CheckOutcome::Unknown { .. }),
        "Pass over siblings reads Unknown: {:?}",
        abi.outcome
    );
    // An Unknown keeps its reason with the caveat.
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.sibling_packages = &siblings;
    evidence.abi_symbols = CheckOutcome::Unknown {
        reason: "symbol comparison unjudgeable".to_string(),
    };
    let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
    let abi = outcomes
        .iter()
        .find(|result| result.check == GateCheck::AbiSymbols)
        .expect("abi-symbols outcome recorded");
    match &abi.outcome {
        CheckOutcome::Unknown { reason } => {
            assert!(reason.contains("symbol comparison unjudgeable"), "{reason}");
            assert!(reason.contains("bar.openSUSE_Leap_16.0"), "{reason}");
        }
        other => panic!("Unknown must stand, got {other:?}"),
    }
}

#[test]
fn daemon_spec_notices_proves_only_on_the_daemon_rpmcrab_run() {
    // The leg is proven by the daemon's own rpmcrab run
    // over the built RPMs it downloaded plus the branch
    // spec from the verified snapshot: clean counters
    // reconciling exactly with the inputs Pass proven
    // with a digest binding tree, tool, counters and RPM
    // bytes. Dirty counters read Fail (RED); a runner
    // failure, no RPMs, a swapped RPM, or counters that
    // do not reconcile with the inputs read Unknown
    // (UNJUDGED), never Pass.
    let (listing, local) = clean_listing_and_snapshot();
    let identity = crate::queue::StampIdentity::default();
    let tree = "a".repeat(64);
    let specs: Vec<(String, String)> = local
        .files
        .iter()
        .filter(|(name, _)| is_spec_file(name))
        .map(|(name, text)| (name.clone(), text.clone()))
        .collect();
    let dir = crate::test_support::test_tempdir().expect("tempdir");
    let rpms = vec![
        candidate_rpm(dir.path(), "foo-2.0-0.x86_64.rpm", b"binary-rpm"),
        candidate_rpm(dir.path(), "foo-2.0-0.src.rpm", b"source-rpm"),
    ];
    let mut metrics = clean_metrics();
    metrics.packages_parsed = 2;
    let runner = scripted_rpmcrab(metrics.clone());
    let clean =
        daemon_spec_notices_evidence(&runner, &rpms, &specs, &[], &tree, &identity, &listing);
    assert_eq!(clean.outcome, CheckOutcome::Pass, "{clean:?}");
    assert_eq!(clean.provenance, EvidenceProvenance::Proven);
    assert!(clean.evidence_digest.is_some());
    // The runner judged the RPMs and the staged spec.
    let inputs = runner.inputs.borrow();
    assert_eq!(inputs.len(), 3, "{inputs:?}");
    assert!(inputs.iter().any(|path| path.ends_with("foo.spec")));
    drop(inputs);
    // The digest binds the tree and the RPM bytes:
    // another tree, or other RPM bytes, another digest.
    let other_tree = daemon_spec_notices_evidence(
        &scripted_rpmcrab(metrics.clone()),
        &rpms,
        &specs,
        &[],
        &"b".repeat(64),
        &identity,
        &listing,
    );
    assert_ne!(clean.evidence_digest, other_tree.evidence_digest);
    let other_dir = crate::test_support::test_tempdir().expect("tempdir");
    let other_rpms = vec![
        candidate_rpm(other_dir.path(), "foo-2.0-0.x86_64.rpm", b"other-binary"),
        candidate_rpm(other_dir.path(), "foo-2.0-0.src.rpm", b"source-rpm"),
    ];
    let other_bytes = daemon_spec_notices_evidence(
        &scripted_rpmcrab(metrics.clone()),
        &other_rpms,
        &specs,
        &[],
        &tree,
        &identity,
        &listing,
    );
    assert_ne!(clean.evidence_digest, other_bytes.evidence_digest);
    // Dirty counters: Fail, proven.
    let mut dirty = metrics.clone();
    dirty.findings_warning = 2;
    let dirty = daemon_spec_notices_evidence(
        &scripted_rpmcrab(dirty),
        &rpms,
        &specs,
        &[],
        &tree,
        &identity,
        &listing,
    );
    assert!(
        matches!(dirty.outcome, CheckOutcome::Fail { .. }),
        "{dirty:?}"
    );
    assert_eq!(dirty.provenance, EvidenceProvenance::Proven);
    // Runner failure, no RPMs, unreconciled counters, no
    // checks, and a swapped RPM file: Unknown, never Pass.
    let failed = daemon_spec_notices_evidence(
        &ScriptedRpmcrab {
            run: Err("pinned rpmcrab is absent".to_string()),
            inputs: Default::default(),
        },
        &rpms,
        &specs,
        &[],
        &tree,
        &identity,
        &listing,
    );
    assert!(matches!(failed.outcome, CheckOutcome::Unknown { .. }));
    let none = daemon_spec_notices_evidence(
        &scripted_rpmcrab(metrics.clone()),
        &[],
        &specs,
        &[],
        &tree,
        &identity,
        &listing,
    );
    assert!(matches!(none.outcome, CheckOutcome::Unknown { .. }));
    for (packages, specfiles, checks) in [(1, 1, 10), (2, 0, 10), (2, 1, 0), (3, 1, 10)] {
        let mut off = metrics.clone();
        off.packages_parsed = packages;
        off.specfiles_parsed = specfiles;
        off.checks_run = checks;
        let off = daemon_spec_notices_evidence(
            &scripted_rpmcrab(off),
            &rpms,
            &specs,
            &[],
            &tree,
            &identity,
            &listing,
        );
        assert!(
            matches!(off.outcome, CheckOutcome::Unknown { .. }),
            "packages={packages} specfiles={specfiles} checks={checks}: {off:?}"
        );
    }
    // A listing rpmlintrc stages beside the spec (rpmcrab
    // discovers it there) and rides the digest; the same
    // listing without the staged filter is UNJUDGED,
    // never a run that false-reds filtered findings.
    let mut filtered_listing = listing.clone();
    filtered_listing.insert("foo-rpmlintrc".to_string(), "d".repeat(32));
    let filters = vec![(
        "foo-rpmlintrc".to_string(),
        "addFilter(\"no-copyright-comment\")\n".to_string(),
    )];
    let filtered = daemon_spec_notices_evidence(
        &scripted_rpmcrab(metrics.clone()),
        &rpms,
        &specs,
        &filters,
        &tree,
        &identity,
        &filtered_listing,
    );
    assert_eq!(filtered.outcome, CheckOutcome::Pass, "{filtered:?}");
    assert_ne!(clean.evidence_digest, filtered.evidence_digest);
    // A broad filter suppressing findings is unjudged,
    // never a proven Pass; a specific filter with filtered
    // findings still passes.
    let mut filtered_metrics = metrics.clone();
    filtered_metrics.findings_filtered = 3;
    let specific = daemon_spec_notices_evidence(
        &scripted_rpmcrab(filtered_metrics.clone()),
        &rpms,
        &specs,
        &filters,
        &tree,
        &identity,
        &filtered_listing,
    );
    assert_eq!(specific.outcome, CheckOutcome::Pass, "{specific:?}");
    let broad_filters = vec![(
        "foo-rpmlintrc".to_string(),
        "addFilter(\".*\")\n".to_string(),
    )];
    let broad = daemon_spec_notices_evidence(
        &scripted_rpmcrab(filtered_metrics.clone()),
        &rpms,
        &specs,
        &broad_filters,
        &tree,
        &identity,
        &filtered_listing,
    );
    assert!(
        matches!(broad.outcome, CheckOutcome::Unknown { .. }),
        "{broad:?}"
    );
    // Broad spellings beyond the literal `.*` name no
    // check and read unjudged the same way.
    for pattern in [
        ".*:.*",
        ": W:",
        "[\\w\\W]*",
        "foo.*",
        ".*|no-copyright-comment",
        "x86_64",
        "foobar",
        "foo-bar",
        ".*foo-bar.*",
    ] {
        let broad_filters = vec![(
            "foo-rpmlintrc".to_string(),
            format!("addFilter(\"{pattern}\")\n"),
        )];
        let broad = daemon_spec_notices_evidence(
            &scripted_rpmcrab(filtered_metrics.clone()),
            &rpms,
            &specs,
            &broad_filters,
            &tree,
            &identity,
            &filtered_listing,
        );
        assert!(
            matches!(broad.outcome, CheckOutcome::Unknown { .. }),
            "{pattern}: {broad:?}"
        );
    }
    // A segment-run of a three-segment package name is a
    // substring of every rpmlint line for it: unjudged the
    // same way, judged directly so the pin cannot pass via
    // a shorter spec name.
    for pattern in ["foo-bar", "bar-baz", ".*bar-baz.*", "oo-bar"] {
        assert!(
            rpmlintrc_filter_unjudged(
                &format!("addFilter(\"{pattern}\")\n"),
                &["foo-bar-baz".to_string()],
            ),
            "{pattern}"
        );
    }
    assert!(!rpmlintrc_filter_unjudged(
        "addFilter(\"no-copyright-comment\")\n",
        &["foo-bar-baz".to_string()],
    ));
    // Every addFilter call in the untrusted text is
    // scanned, not only a call starting a trimmed line:
    // a broad second call, a BOM before the call, code
    // before the call, and an unreadable trailing call
    // all read unjudged beside a specific first filter.
    for text in [
        "addFilter(\"no-copyright-comment\"); addFilter(\".*\")\n",
        "\u{feff}addFilter(\".*\")\n",
        "x = 1; addFilter(\".*\")\n",
        "addFilter(\"no-copyright-comment\")\naddFilter(pattern)\n",
        "addFilter(\"no-copyright-comment\"); addFilter(\n",
        "addFilter(\"no-copyright-comment\" + \".*\")\n",
        "addFilter\\\n(\".*\")\n",
        "addFilter(\"no-copyright-comment\"\\\n\".*\")\n",
        "addFilter(\"no-copyright-comment\" #x\n\".*\")\n",
        "addFilter(\"no-copyright-comment\" r\".*\")\n",
        "addFilter\\\r(\".*\")\n",
        "addFilter(\"no-copyright-comment\" #x\r\".*\"\n)\n",
    ] {
        assert!(
            rpmlintrc_filter_unjudged(text, &["foo".to_string()]),
            "{text:?}"
        );
    }
    assert!(!rpmlintrc_filter_unjudged(
        "addFilter(\"no-copyright-comment\"); addFilter('no-documentation')\n",
        &["foo".to_string()],
    ));
    assert!(!rpmlintrc_filter_unjudged(
        "addFilter(\"no-copyright-comment\" # keep\n)\n",
        &["foo".to_string()],
    ));
    assert!(!rpmlintrc_filter_unjudged(
        "addFilter(\"no-copyright-comment\" # keep\r)\n",
        &["foo".to_string()],
    ));
    // Scope names use the classifier spellings: an
    // uppercase spec and a dotted rpmlintrc still put
    // their package in scope, so a filter naming only
    // that package is broad, not a specific check.
    let case_specs = vec![("bar-baz.SPEC".to_string(), "Name: bar-baz\n".to_string())];
    for filter_name in ["bar-baz.rpmlintrc", "bar-baz-RPMLINTRC"] {
        let mut case_listing = std::collections::BTreeMap::new();
        case_listing.insert("bar-baz.SPEC".to_string(), "d".repeat(32));
        case_listing.insert(filter_name.to_string(), "d".repeat(32));
        let case_filters = vec![(
            filter_name.to_string(),
            "addFilter(\"bar-baz\")\n".to_string(),
        )];
        let case = daemon_spec_notices_evidence(
            &scripted_rpmcrab(filtered_metrics.clone()),
            &rpms,
            &case_specs,
            &case_filters,
            &tree,
            &identity,
            &case_listing,
        );
        assert!(
            matches!(case.outcome, CheckOutcome::Unknown { .. }),
            "{filter_name}: {case:?}"
        );
    }
    // Proven failures outrank the broad-filter Unknown:
    // filtering cannot mask a run that also reported
    // parse failures, errors, or warnings.
    for dirty in [
        {
            let mut m = filtered_metrics.clone();
            m.parse_failures = 1;
            m
        },
        {
            let mut m = filtered_metrics.clone();
            m.findings_error = 1;
            m
        },
        {
            let mut m = filtered_metrics.clone();
            m.findings_warning = 1;
            m
        },
    ] {
        let proven = daemon_spec_notices_evidence(
            &scripted_rpmcrab(dirty),
            &rpms,
            &specs,
            &broad_filters,
            &tree,
            &identity,
            &filtered_listing,
        );
        assert!(
            matches!(proven.outcome, CheckOutcome::Fail { .. }),
            "{proven:?}"
        );
        assert_eq!(proven.provenance, EvidenceProvenance::Proven);
    }
    // Off-boundary substrings of an underscore name
    // suppress the same way.
    assert!(rpmlintrc_filter_unjudged(
        "addFilter(\"bar-devel\")\n",
        &["foo_bar-devel".to_string()],
    ));
    let unstaged = daemon_spec_notices_evidence(
        &scripted_rpmcrab(metrics.clone()),
        &rpms,
        &specs,
        &[],
        &tree,
        &identity,
        &filtered_listing,
    );
    assert!(
        matches!(unstaged.outcome, CheckOutcome::Unknown { .. }),
        "{unstaged:?}"
    );
    std::fs::write(&rpms[0].path, b"swapped-rpm!").expect("swap rpm");
    let swapped = daemon_spec_notices_evidence(
        &scripted_rpmcrab(metrics),
        &rpms,
        &specs,
        &[],
        &tree,
        &identity,
        &listing,
    );
    assert!(
        matches!(swapped.outcome, CheckOutcome::Unknown { .. }),
        "{swapped:?}"
    );
}

#[test]
fn daemon_grader_no_go_reddens_the_gate() {
    let (listing, local) = clean_listing_and_snapshot();
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &LegEvidence::daemon_no_go(
            "e".repeat(64),
            "daemon grader NO-GO: 1 low finding".to_string(),
        ),
        &spec_notices_leg(),
    ));
    assert_eq!(run.failed_checks(), vec!["adversarial-audit"]);
}

#[test]
fn evidence_bound_pass_without_digest_reads_unknown() {
    // A Proven (or Attested) Pass on an evidence-bound leg
    // without a well-formed digest is an unbound claim:
    // conversion reads it Unknown, never a filing proof.
    // The deliberate exception is deferred grading:
    // Attested Pass, no digest, held/planned only.
    let (listing, local) = clean_listing_and_snapshot();
    let adversarial_of = |leg: &LegEvidence| {
        daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            leg,
            &spec_notices_leg(),
        )
        .into_iter()
        .find(|result| result.check == GateCheck::AdversarialAudit)
        .expect("adversarial outcome")
    };
    for leg in [
        LegEvidence::daemon_go(String::new()),
        LegEvidence::daemon_go("not-a-digest".to_string()),
        LegEvidence {
            outcome: CheckOutcome::Pass,
            provenance: EvidenceProvenance::Proven,
            evidence_digest: None,
            deferred: false,
        },
        LegEvidence {
            outcome: CheckOutcome::Pass,
            provenance: EvidenceProvenance::Attested,
            evidence_digest: None,
            deferred: false,
        },
    ] {
        let outcome = adversarial_of(&leg);
        assert!(
            matches!(outcome.outcome, CheckOutcome::Unknown { .. }),
            "digest-less pass must not prove: {outcome:?}"
        );
        assert!(outcome.evidence_digest.is_none());
    }
    // Bound Proven Pass stands; deferred Attested Pass
    // stands digest-less by design.
    let bound = adversarial_of(&daemon_go_leg());
    assert_eq!(bound.outcome, CheckOutcome::Pass);
    assert_eq!(bound.provenance, EvidenceProvenance::Proven);
    assert!(bound.evidence_digest.is_some());
    let deferred = adversarial_of(&LegEvidence::grader_deferred());
    assert_eq!(deferred.outcome, CheckOutcome::Pass);
    assert_eq!(deferred.provenance, EvidenceProvenance::Attested);
    assert!(deferred.evidence_digest.is_none());
    // The same rejection on the spec-notices leg.
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &LegEvidence {
            outcome: CheckOutcome::Pass,
            provenance: EvidenceProvenance::Attested,
            evidence_digest: None,
            deferred: false,
        },
    );
    let spec_notices = outcomes
        .into_iter()
        .find(|result| result.check == GateCheck::SpecNotices)
        .expect("spec-notices outcome");
    assert!(
        matches!(spec_notices.outcome, CheckOutcome::Unknown { .. }),
        "digest-less spec-notices pass must not prove: {spec_notices:?}"
    );
}

#[test]
fn build_gate_outcome_settled_states() {
    let cell = |code: &str, dirty: bool| {
        BuildMatrix::new(
            "p",
            geectl::obs::BuildResults {
                state: None,
                results: vec![geectl::obs::BuildResult {
                    project: "p".to_string(),
                    repository: "openSUSE_Factory".to_string(),
                    arch: "x86_64".to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty,
                    details: None,
                    statuses: vec![geectl::obs::PackageBuildStatus {
                        package: "foo".to_string(),
                        code: code.to_string(),
                        details: None,
                    }],
                }],
            },
        )
    };
    let outcome =
        |matrix: &BuildMatrix| build_gate_outcome(matrix, "foo", ValidationContext::Devel, None);
    assert_eq!(outcome(&cell("succeeded", false)), CheckOutcome::Pass);
    assert!(matches!(
        outcome(&cell("unresolvable", false)),
        CheckOutcome::Fail { .. }
    ));
    assert!(matches!(
        outcome(&cell("scheduled", false)),
        CheckOutcome::Unknown { .. }
    ));
    // A dirty succeeded cell is the previous build's state.
    assert!(matches!(
        outcome(&cell("succeeded", true)),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        outcome(&BuildMatrix::new(
            "p",
            geectl::obs::BuildResults {
                state: None,
                results: vec![],
            },
        )),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn build_gate_outcome_foreign_and_stale_cells_earn_no_credit() {
    // The build leg judges the package's own settled cells
    // in the candidate project, nothing else: a foreign
    // project's success, another package's success, a stale
    // success in a broken or locked repository, and a
    // success only outside the judged scope prove nothing
    // about this package, and a foreign settled failure
    // does not fail it either.
    let cell = |project: &str, repo: &str, repo_code: &str, package: &str, code: &str| {
        geectl::obs::BuildResults {
            state: None,
            results: vec![geectl::obs::BuildResult {
                project: project.to_string(),
                repository: repo.to_string(),
                arch: "x86_64".to_string(),
                code: repo_code.to_string(),
                state: repo_code.to_string(),
                dirty: false,
                details: None,
                statuses: vec![geectl::obs::PackageBuildStatus {
                    package: package.to_string(),
                    code: code.to_string(),
                    details: None,
                }],
            }],
        }
    };
    for (label, results) in [
        (
            "foreign project",
            cell(
                "home:other:branches:bar-1.0",
                "openSUSE_Factory",
                "published",
                "foo",
                "succeeded",
            ),
        ),
        (
            "other package",
            cell(
                "home:u:branches:foo-2.0",
                "openSUSE_Factory",
                "published",
                "bar",
                "succeeded",
            ),
        ),
        (
            "broken repository",
            cell(
                "home:u:branches:foo-2.0",
                "openSUSE_Factory",
                "broken",
                "foo",
                "succeeded",
            ),
        ),
        (
            "locked repository",
            cell(
                "home:u:branches:foo-2.0",
                "openSUSE_Factory",
                "locked",
                "foo",
                "succeeded",
            ),
        ),
        (
            "out of scope repository",
            cell(
                "home:u:branches:foo-2.0",
                "standard",
                "published",
                "foo",
                "succeeded",
            ),
        ),
        (
            "foreign failure",
            cell(
                "home:other:branches:bar-1.0",
                "openSUSE_Factory",
                "published",
                "foo",
                "failed",
            ),
        ),
    ] {
        assert!(
            matches!(
                build_gate_outcome(
                    &BuildMatrix::new("home:u:branches:foo-2.0", results),
                    "foo",
                    ValidationContext::Devel,
                    None,
                ),
                CheckOutcome::Unknown { .. }
            ),
            "{label}: no settled in-scope cell for foo, Unknown"
        );
    }
    // The maintenance arm credits only the specified
    // repository: a Leap 16.0 specified-repository success
    // passes there, a Factory-only success earns no
    // maintenance credit, and no named specified
    // repository credits nothing.
    let specified = cell(
        "home:u:branches:openSUSE:Leap:16.0:foo",
        "openSUSE_Leap_16.0",
        "published",
        "foo.openSUSE_Leap_16.0",
        "succeeded",
    );
    assert_eq!(
        build_gate_outcome(
            &BuildMatrix::new("home:u:branches:openSUSE:Leap:16.0:foo", specified.clone()),
            "foo.openSUSE_Leap_16.0",
            ValidationContext::Maintenance,
            Some("openSUSE_Leap_16.0"),
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        build_gate_outcome(
            &BuildMatrix::new("home:u:branches:openSUSE:Leap:16.0:foo", specified),
            "foo.openSUSE_Leap_16.0",
            ValidationContext::Maintenance,
            None,
        ),
        CheckOutcome::Unknown { .. }
    ));
    let factory_only = cell(
        "home:u:branches:openSUSE:Leap:16.0:foo",
        "openSUSE_Factory",
        "published",
        "foo.openSUSE_Leap_16.0",
        "succeeded",
    );
    assert!(matches!(
        build_gate_outcome(
            &BuildMatrix::new("home:u:branches:openSUSE:Leap:16.0:foo", factory_only),
            "foo.openSUSE_Leap_16.0",
            ValidationContext::Maintenance,
            Some("openSUSE_Leap_16.0"),
        ),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn download_files_matched_output_with_unresolved_second_source_is_unknown() {
    // Source0's generated download output is present and
    // referenced, but Source1 resolves to no file: the
    // download the filing depends on is incomplete, so the
    // leg reads Unknown, never Pass on the matched output.
    let spec = "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nSource1:        bar.tar.gz\n\n%description\nFoo.\n";
    let listing = BTreeMap::from([
        ("foo.spec".to_string(), "a".repeat(32)),
        ("foo.changes".to_string(), "b".repeat(32)),
        ("_service".to_string(), "d".repeat(32)),
        (
            "_service:download_files:foo-2.0.tar.gz".to_string(),
            "e".repeat(32),
        ),
    ]);
    let local = PackageSnapshot {
        files: BTreeMap::from([
            ("foo.spec".to_string(), spec.to_string()),
            ("foo.changes".to_string(), "entry".to_string()),
        ]),
        ..Default::default()
    };
    let outcome = download_files_outcome(&daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    ));
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "unresolved Source1 beside matched generated output: {outcome:?}"
    );
}

#[test]
fn download_files_expanded_only_unmatched_generated_is_unknown() {
    // The generated download exists only in the proven
    // expansion and names no spec source: the leg judges
    // the effective listing, so it reads Unknown, never
    // Pass over the plain listing.
    let spec = "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\n\n%description\nFoo.\n";
    let listing = BTreeMap::from([
        ("_link".to_string(), "l".repeat(32)),
        ("foo.spec".to_string(), "a".repeat(32)),
        ("foo.changes".to_string(), "b".repeat(32)),
    ]);
    let mut expanded = listing.clone();
    expanded.remove("_link");
    expanded.insert("_service".to_string(), "d".repeat(32));
    expanded.insert(
        "_service:download_files:unmatched.tar.gz".to_string(),
        "e".repeat(32),
    );
    expanded.insert("foo-2.0.tar.gz".to_string(), "f".repeat(32));
    let local = PackageSnapshot {
        files: BTreeMap::from([
            ("foo.spec".to_string(), spec.to_string()),
            ("foo.changes".to_string(), "entry".to_string()),
        ]),
        ..Default::default()
    };
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.expanded_listing = Some(&expanded);
    let outcome = download_files_outcome(&evidence);
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason }
            if reason.contains("unmatched.tar.gz")),
        "expanded-only unmatched generated download: {outcome:?}"
    );
}

#[test]
fn download_files_unresolved_link_is_unknown() {
    // Unexpanded _link plus a local spec and no local
    // _service: the effective listing is the plain names,
    // which cannot prove the linked tree has no download
    // output. Unknown, never Pass.
    let spec = "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\n\n%description\nFoo.\n";
    let listing = BTreeMap::from([
        ("_link".to_string(), "l".repeat(32)),
        ("foo.spec".to_string(), "a".repeat(32)),
        ("foo.changes".to_string(), "b".repeat(32)),
        ("foo-2.0.tar.gz".to_string(), "c".repeat(32)),
    ]);
    let local = PackageSnapshot {
        files: BTreeMap::from([
            ("foo.spec".to_string(), spec.to_string()),
            ("foo.changes".to_string(), "entry".to_string()),
        ]),
        ..Default::default()
    };
    let outcome = download_files_outcome(&daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    ));
    assert!(
        matches!(&outcome, CheckOutcome::Unknown { reason }
            if reason.contains("unresolved _link")),
        "unresolved link download leg: {outcome:?}"
    );
    // Service-generated link namesake, and an expanded
    // listing still carrying _link: same unjudged class,
    // judged by the shared listing_metadata predicate.
    let mut generated = listing.clone();
    generated.remove("_link");
    generated.insert("_service:generate:_link".to_string(), "l".repeat(32));
    let outcome = download_files_outcome(&daemon_evidence(
        &generated,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    ));
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "generated _link download leg: {outcome:?}"
    );
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.expanded_listing = Some(&listing);
    let outcome = download_files_outcome(&evidence);
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "expanded listing carrying _link: {outcome:?}"
    );
}

#[test]
fn spec_cleaner_diff_name_is_single_line() {
    // A line break in a listing-derived spec name cannot
    // split the diagnostic header.
    let diff = spec_cleaner_diff("foo\nbar.spec", "a\n", "b\n");
    assert!(diff.contains(r#""foo\nbar.spec""#), "{diff}");
    assert_eq!(diff.lines().count(), 5, "{diff}");
}

#[test]
fn spec_cleaner_container_argv_is_isolated_and_spec_only() {
    // The daemon step's container shape is pinned: no
    // network, no proxy env, no capabilities, no new
    // privileges, read-only root with tmpfs scratch, only
    // the spec staging dir mounted, the image spec-cleaner
    // by absolute path in full mode over the typed spec
    // names. No checkout mount, no host tool.
    let argv = spec_cleaner_container_argv(
        "localhost/freshcrab-worker:latest",
        std::path::Path::new("/tmp/staging"),
        "1000:1000",
        "freshcrab-spec-cleaner-test",
        &["foo.spec".to_string(), "Bar.SPEC".to_string()],
    );
    for flag in [
        "--network=none",
        "--http-proxy=false",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--userns=keep-id",
        "--pull=never",
        "freshcrab-spec-cleaner-test",
    ] {
        assert!(argv.iter().any(|a| a == flag), "{flag} in {argv:?}");
    }
    assert!(
        argv.iter().any(|a| a.starts_with("--tmpfs=/tmp")),
        "tmpfs scratch in {argv:?}"
    );
    let mounts: Vec<&String> = argv.iter().filter(|a| a.contains(":/specs:")).collect();
    assert_eq!(mounts.len(), 1, "one spec-only mount: {argv:?}");
    assert_eq!(mounts[0], "/tmp/staging:/specs:rw,Z");
    assert!(
        !argv.iter().any(|a| a.contains(":/work")),
        "no checkout mount: {argv:?}"
    );
    let tail: Vec<&str> = argv[argv.len() - 8..].iter().map(String::as_str).collect();
    assert_eq!(
        tail,
        [
            "--entrypoint",
            "/usr/local/bin/spec-cleaner",
            "localhost/freshcrab-worker:latest",
            "-i",
            "--remove-groups",
            "--suse-copyright",
            "./foo.spec",
            "./Bar.SPEC",
        ],
        "argv tail names entrypoint, image, full mode, specs: {argv:?}"
    );
}

#[cfg(unix)]
#[test]
fn daemon_spec_cleaner_step_fake_container_spec_in_cleaned_out() {
    // E2E with a fake container runtime: typed spec files
    // go in, the staged specs alone are visible to the
    // container command, cleaned text plus diff and verdict
    // come back. A rewrite is Fail naming the first
    // difference; an unchanged spec is Pass with no diff.
    let dir = crate::test_support::test_tempdir().expect("tempdir");
    let argv_dump = dir.path().join("argv-dump");
    let staged_dump = dir.path().join("staged-dump");
    let body = format!(
        "printf '%s\\n' \"$@\" > {argv}\nfor a in \"$@\"; do case \"$a\" in *:/specs:*) staging=${{a%%:/specs:*}};; esac; done\nls \"$staging\" > {staged}\nprintf '# FIXME: use macro %%{{name}}\\n' >> \"$staging/foo.spec\"\nexit 0",
        argv = argv_dump.display(),
        staged = staged_dump.display(),
    );
    let (_script_dir, program) = scripted_tool(&body);
    let runner =
        ContainerSpecCleaner::with_program("localhost/freshcrab-worker:latest", program.clone());
    let outcome = runner.clean(&[
        SpecFileInput {
            name: "foo.spec".to_string(),
            text: "Name: foo\nSource0: foo.tar.gz\n".to_string(),
        },
        SpecFileInput {
            name: "bar.spec".to_string(),
            text: "Name: bar\n".to_string(),
        },
    ]);
    assert_eq!(outcome.files.len(), 2, "{outcome:?}");
    let foo = &outcome.files[0];
    assert_eq!(foo.name, "foo.spec");
    assert!(foo.changed, "{foo:?}");
    assert!(
        foo.cleaned.contains("# FIXME: use macro %{name}"),
        "cleaned spec returned: {foo:?}"
    );
    assert!(
        foo.diff.contains("+# FIXME: use macro %{name}"),
        "diff returned: {foo:?}"
    );
    let bar = &outcome.files[1];
    assert!(!bar.changed, "{bar:?}");
    assert_eq!(bar.cleaned, "Name: bar\n");
    assert!(bar.diff.is_empty(), "{bar:?}");
    assert!(
        matches!(&outcome.verdict, CheckOutcome::Fail { reason }
            if reason.contains("foo.spec")
                && reason.contains("first difference at line 3")),
        "verdict: {:?}",
        outcome.verdict
    );
    let argv = std::fs::read_to_string(&argv_dump).expect("argv dump");
    for flag in [
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--entrypoint",
        "/usr/local/bin/spec-cleaner",
        "localhost/freshcrab-worker:latest",
    ] {
        assert!(argv.contains(flag), "{flag} in argv:\n{argv}");
    }
    let staged = std::fs::read_to_string(&staged_dump).expect("staged dump");
    assert_eq!(
        staged.lines().collect::<Vec<_>>(),
        ["bar.spec", "foo.spec"],
        "only the typed spec files are staged"
    );
    // Unchanged input passes with the cleaned text equal.
    let (_dir2, program2) = scripted_tool("exit 0");
    let runner2 = ContainerSpecCleaner::with_program("localhost/freshcrab-worker:latest", program2);
    let outcome2 = runner2.clean(&[SpecFileInput {
        name: "foo.spec".to_string(),
        text: "Name: foo\n".to_string(),
    }]);
    assert_eq!(outcome2.verdict, CheckOutcome::Pass);
    assert_eq!(outcome2.files[0].cleaned, "Name: foo\n");
    // No image configured: Unknown, never a host tool.
    let outcome3 = ContainerSpecCleaner::new("").clean(&[SpecFileInput {
        name: "foo.spec".to_string(),
        text: "Name: foo\n".to_string(),
    }]);
    assert!(
        matches!(outcome3.verdict, CheckOutcome::Unknown { .. }),
        "{:?}",
        outcome3.verdict
    );
    assert!(outcome3.files.is_empty());
}

#[cfg(unix)]
#[test]
fn daemon_spec_cleaner_step_refuses_symlinked_output() {
    // The staging mount is container-writable: a cleaned
    // spec swapped for a symlink is Unknown, never read
    // through to a host path.
    let (_dir, program) = fake_podman(
        "rm \"$staging/foo.spec\" && ln -s /etc/hostname \"$staging/foo.spec\"\nexit 0",
    );
    let outcome = clean_one(program, "foo.spec", "Name: foo\n");
    assert!(
        matches!(outcome.verdict, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    assert!(outcome.files.is_empty());
}

#[cfg(unix)]
#[test]
fn spec_cleaner_exec_runs_in_the_staging_dir() {
    // The container command runs with the staging dir as
    // its working directory, never the daemon's: a fake
    // runtime that rewrites only when the staged spec is in
    // its cwd proves the pin.
    let (_dir, program) =
        fake_podman("test -f foo.spec && echo rewritten >> \"$staging/foo.spec\"\nexit 0");
    let outcome = clean_one(program, "foo.spec", "Name: foo\n");
    assert!(
        matches!(outcome.verdict, CheckOutcome::Fail { .. }),
        "cwd is the staging dir, so the tool saw foo.spec: {outcome:?}"
    );
}

#[cfg(unix)]
#[test]
fn spec_cleaner_fail_reason_names_first_difference_bounded() {
    // The refusal is actionable: the reason names the first
    // line the daemon cleaner would add or change (the
    // FIXME macro-Source lines) and carries the bounded
    // cleaned diff, so a long line cannot mint a reason as
    // large as the spec.
    let (_dir, program) = fake_podman(
        "printf '# FIXME: use macro %%s\\n' \"$(printf 'x%.0s' $(seq 1 300))\" >> \"$staging/foo.spec\"\nexit 0",
    );
    let outcome = clean_one(program, "foo.spec", "Name: foo\nSource0: foo.tar.gz\n");
    match &outcome.verdict {
        CheckOutcome::Fail { reason } => {
            assert!(reason.contains("first difference at line 3"), "{reason}");
            assert!(
                reason.contains("bounded diagnostic excerpt, not a patch to apply"),
                "{reason}"
            );
            assert!(
                !reason.contains("apply the daemon cleaned diff"),
                "{reason}"
            );
            assert!(reason.contains("# FIXME: use macro"), "{reason}");
            assert!(
                reason.len() < 1600,
                "bounded reason: {} chars",
                reason.len()
            );
            assert!(!reason.contains(&"x".repeat(200)), "{reason}");
        }
        other => panic!("expected Fail, got {other:?}"),
    }
    let (_dir, program) = fake_podman("printf 'Name: bar\\n' > \"$staging/foo.spec\"\nexit 0");
    let outcome = clean_one(program, "foo.spec", "Name: foo\n");
    assert!(
        matches!(&outcome.verdict, CheckOutcome::Fail { reason }
            if reason.contains("first difference at line 1")
                && reason.contains("- \"Name: foo\"")
                && reason.contains("+ \"Name: bar\"")),
        "{outcome:?}"
    );
}

#[test]
fn download_files_service_without_output_is_unknown() {
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.remove("foo-2.0.tar.gz");
    listing.insert("_service".to_string(), "d".repeat(32));
    let outcome = download_files_outcome(&daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    ));
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    listing.insert(
        "_service:download_files:foo-2.0.tar.gz".to_string(),
        "e".repeat(32),
    );
    assert_eq!(
        download_files_outcome(&daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        )),
        CheckOutcome::Pass
    );
}

#[test]
fn daemon_gate_generated_tarball_resolves_in_expanded_view() {
    // Service-generated tarball, not committed: the listing
    // carries `_service` + the generated entry under its
    // service name. The expanded view names it plain, so the
    // source leg resolves it and the download leg agrees —
    // no false RED for the generated class.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.remove("foo-2.0.tar.gz");
    listing.insert("_service".to_string(), "d".repeat(32));
    listing.insert(
        "_service:download_files:foo-2.0.tar.gz".to_string(),
        "e".repeat(32),
    );
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"download_files\" mode=\"manual\"/></services>".to_string(),
    );
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
}

#[test]
fn download_files_unmatched_generated_output_is_not_pass() {
    // Generated output naming no spec source proves nothing
    // about the download the spec needs: the leg reads
    // Unknown, never Pass on any generated entry.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.remove("foo-2.0.tar.gz");
    listing.insert("_service".to_string(), "d".repeat(32));
    listing.insert(
        "_service:download_files:other-9.9.tar.gz".to_string(),
        "e".repeat(32),
    );
    let outcome = download_files_outcome(&daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    ));
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
}

#[test]
fn daemon_gate_unread_second_spec_is_unknown_not_false_red() {
    // A second spec in the listing whose bytes the snapshot
    // does not carry: its sources are unjudged and its
    // tarball must not read stray. Source and spec-cleaner
    // family read Unknown, never Fail/Pass on a partial view.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("bar.spec".to_string(), "f".repeat(32));
    listing.insert("bar.changes".to_string(), "0".repeat(32));
    listing.insert("bar-1.0.tar.gz".to_string(), "1".repeat(32));
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    );
    for result in &outcomes {
        if matches!(
            result.check,
            GateCheck::SourceValidator
                | GateCheck::SpecCleaner
                | GateCheck::SpecHeader
                | GateCheck::SpecComments
                | GateCheck::PatchTags
                | GateCheck::ChangelogValidate
        ) {
            assert!(
                matches!(result.outcome, CheckOutcome::Unknown { .. }),
                "{:?}: {:?}",
                result.check,
                result.outcome
            );
        }
    }
}

#[test]
fn daemon_gate_read_second_spec_judges_its_sources() {
    // Every spec read into the snapshot: the second spec's
    // tarball is referenced, the view is complete, GREEN.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    let bar_spec = "Name:           bar\nVersion:        1.0\nRelease:        0\nSummary:        Bar\nLicense:        MIT\nSource0:        bar-1.0.tar.gz\n\n%description\nBar.\n";
    listing.insert("bar.spec".to_string(), "f".repeat(32));
    listing.insert("bar.changes".to_string(), "0".repeat(32));
    listing.insert("bar-1.0.tar.gz".to_string(), "1".repeat(32));
    local
        .files
        .insert("bar.spec".to_string(), bar_spec.to_string());
    local
        .files
        .insert("bar.changes".to_string(), "entry".to_string());
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
}

#[test]
fn source_validator_downgrade_without_target_kind_is_unknown() {
    // Local 2.0 against a base 3.0 is a proven downgrade on
    // the bytes read: Fail with a Leap kind named, and Fail
    // without one — the judgement runs on every kind, and a
    // proven red is never softened to Unknown by an unnamed
    // target. With no downgrade proven and no target named,
    // the leg reads Unknown, never a proven Pass over an
    // unnamed comparison.
    let (listing, local) = clean_listing_and_snapshot();
    let target = PackageSnapshot {
        files: BTreeMap::from([
            (
                "foo.spec".to_string(),
                "Name:           foo\nVersion:        3.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-3.0.tar.gz\n\n%description\nFoo.\n".to_string(),
            ),
            ("foo.changes".to_string(), "entry".to_string()),
        ]),
            ..Default::default()
    };
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target = Some(&target);
    evidence.target_project = Some("openSUSE:Leap:16.0");
    assert!(
        matches!(
            source_validator_outcome(&evidence),
            CheckOutcome::Fail { .. }
        ),
        "Leap kind judges the downgrade"
    );
    evidence.target_project = None;
    assert!(
        matches!(
            source_validator_outcome(&evidence),
            CheckOutcome::Fail { .. }
        ),
        "a proven downgrade fails even with no target named"
    );
    evidence.target = Some(&local);
    assert!(
        matches!(
            source_validator_outcome(&evidence),
            CheckOutcome::Unknown { .. }
        ),
        "no downgrade proven and no target named: Unknown, never Pass"
    );
}

#[test]
fn source_validator_evr_downgrade_fails_on_factory_epoch_and_release() {
    // The submitted EVR against the target EVR, on every
    // target kind: a Factory version downgrade, an epoch
    // drop under a newer version, and a release drop under
    // the same version are all downgrades. A malformed
    // release is unjudged: Unknown, never Pass. The
    // build-counter placeholder against a concrete
    // release on a version tie passes: it is OBS-assigned
    // at build time, not a release value.
    let listing = BTreeMap::from([
        ("foo.spec".to_string(), "a".repeat(32)),
        ("foo.changes".to_string(), "b".repeat(32)),
        ("foo.tar.gz".to_string(), "c".repeat(32)),
    ]);
    let spec = |epoch: &str, version: &str, release: &str| {
        format!(
            "Name:           foo\n{epoch}Version:        {version}\nRelease:        {release}\nSummary:        Foo\nLicense:        MIT\nSource0:        foo.tar.gz\n\n%description\nFoo.\n"
        )
    };
    let snapshot = |text: String| PackageSnapshot {
        files: BTreeMap::from([
            ("foo.spec".to_string(), text),
            ("foo.changes".to_string(), "entry".to_string()),
        ]),
        ..Default::default()
    };
    for (project, new, base, want_fail) in [
        (
            "openSUSE:Factory",
            spec("", "1.0", "0"),
            spec("", "2.0", "0"),
            true,
        ),
        (
            "openSUSE:Leap:16.0",
            spec("", "2.0", "0"),
            spec("Epoch:          1\n", "1.0", "0"),
            true,
        ),
        (
            "devel:languages:python",
            spec("", "2.0", "1"),
            spec("", "2.0", "2"),
            true,
        ),
        (
            "openSUSE:Factory",
            spec("", "2.0", "%(echo 1)"),
            spec("", "2.0", "0"),
            false,
        ),
    ] {
        let local = snapshot(new);
        let target = snapshot(base);
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = Some(&target);
        evidence.target_project = Some(project);
        let outcome = source_validator_outcome(&evidence);
        if want_fail {
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{project}: EVR downgrade fails: {outcome:?}"
            );
        } else {
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{project}: malformed EVR is Unknown: {outcome:?}"
            );
        }
    }
    // The one-sided build-counter placeholder on a
    // version tie is the normal same-version resubmission:
    // Pass, not Unknown noise.
    let local = snapshot(spec("", "2.0", "<CI_CNT>.<B_CNT>"));
    let target = snapshot(spec("", "2.0", "0"));
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target = Some(&target);
    evidence.target_project = Some("openSUSE:Factory");
    assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
    // A proven downgrade with a recorded override naming
    // exactly this package, target, and EVR pair passes;
    // the same downgrade with no override fails (the
    // first loop case).
    let local = snapshot(spec("", "1.0", "0"));
    let target = snapshot(spec("", "2.0", "0"));
    let overrides = [DowngradeOverride {
        package: "foo".to_string(),
        target_project: "openSUSE:Factory".to_string(),
        filed_evr: "1.0-0".to_string(),
        target_evr: "2.0-0".to_string(),
        decided_by: "tom".to_string(),
        reason: "bad upstream release".to_string(),
    }];
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target = Some(&target);
    evidence.target_project = Some("openSUSE:Factory");
    evidence.downgrade_overrides = &overrides;
    assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
}

#[test]
fn spec_cleaner_outcome_judges_every_spec() {
    // The family stamps proven for the package: a second
    // spec the runner would rewrite fails the family, even
    // when the stem spec is clean.
    struct BarRewriter;
    impl SpecCleanerRunner for BarRewriter {
        fn clean(&self, specs: &[SpecFileInput]) -> SpecCleanerOutcome {
            // The typed run carries every snapshot spec at
            // once: the second spec rides the same step.
            assert!(
                specs.iter().any(|spec| spec.name == "bar.spec"),
                "{specs:?}"
            );
            SpecCleanerOutcome {
                files: Vec::new(),
                verdict: CheckOutcome::Fail {
                    reason: "would rewrite bar".to_string(),
                },
            }
        }
    }
    let (_listing, mut local) = clean_listing_and_snapshot();
    local
        .files
        .insert("bar.spec".to_string(), "Name: bar\n".to_string());
    assert!(matches!(
        spec_cleaner_outcome(&BarRewriter, Some(&local)),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn spec_cleaner_outcome_judges_case_variant_second_spec() {
    // The snapshot reads `Bar.SPEC` (the listing predicate is
    // case-insensitive, like the validators), so the cleaner
    // family must judge it too: a runner that would rewrite
    // it fails the family, never a proven Pass over a spec
    // the daemon read but never cleaned.
    struct BarRewriter;
    impl SpecCleanerRunner for BarRewriter {
        fn clean(&self, specs: &[SpecFileInput]) -> SpecCleanerOutcome {
            // The typed run carries every snapshot spec at
            // once: the second spec rides the same step.
            assert!(
                specs.iter().any(|spec| spec.name == "Bar.SPEC"),
                "{specs:?}"
            );
            SpecCleanerOutcome {
                files: Vec::new(),
                verdict: CheckOutcome::Fail {
                    reason: "would rewrite Bar.SPEC".to_string(),
                },
            }
        }
    }
    let (_listing, mut local) = clean_listing_and_snapshot();
    local
        .files
        .insert("Bar.SPEC".to_string(), "Name: bar\n".to_string());
    assert!(matches!(
        spec_cleaner_outcome(&BarRewriter, Some(&local)),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn daemon_gate_case_variant_only_spec_judges() {
    // Mirror shape: the only spec is `Foo.SPEC`. Every leg
    // that asks "is there a spec" answers with the same
    // case-insensitive predicate the snapshot read used, so
    // the package judges instead of reading Unknown forever.
    let spec = "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\n\n%description\nFoo.\n";
    let listing = BTreeMap::from([
        ("Foo.SPEC".to_string(), "a".repeat(32)),
        ("foo.changes".to_string(), "b".repeat(32)),
        ("foo-2.0.tar.gz".to_string(), "c".repeat(32)),
    ]);
    let local = PackageSnapshot {
        files: BTreeMap::from([
            ("Foo.SPEC".to_string(), spec.to_string()),
            ("foo.changes".to_string(), "entry".to_string()),
        ]),
        ..Default::default()
    };
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target = Some(&local);
    evidence.target_project = Some("devel:languages:python");
    let run = evaluate_gate(daemon_gate_outcomes(
        evidence,
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
}

#[cfg(unix)]
#[test]
fn spec_cleaner_exec_accepts_case_variant_spec_name() {
    // The exec staging guard uses the same predicate: a
    // case-variant name stages and judges instead of
    // reading Unknown for its spelling alone.
    let (_dir, program) = fake_podman("exit 0");
    let outcome = clean_one(program, "Bar.SPEC", "Name: bar\n");
    assert_eq!(outcome.verdict, CheckOutcome::Pass);
}

#[test]
fn source_validator_without_base_snapshot_is_unknown_never_pass() {
    // A kind named but no base snapshot read: the downgrade
    // and copyright comparisons never ran, so the leg reads
    // Unknown on every arm — Leap, devel, and Factory kind
    // alike. A base carrying only the spec (no `.changes`)
    // still judges the downgrade from the read spec bytes;
    // a base with no spec leaves it unjudged (Unknown).
    let (listing, local) = clean_listing_and_snapshot();
    for project in [
        "openSUSE:Leap:16.0",
        "devel:languages:python",
        "openSUSE:Factory",
    ] {
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = None;
        evidence.target_project = Some(project);
        assert!(
            matches!(
                source_validator_outcome(&evidence),
                CheckOutcome::Unknown { .. }
            ),
            "{project} with no base snapshot: Unknown, never proven Pass"
        );
    }
    let spec_only_base = PackageSnapshot {
        files: BTreeMap::from([(
            "foo.spec".to_string(),
            "Name:           foo\nVersion:        3.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-3.0.tar.gz\n\n%description\nFoo.\n".to_string(),
        )]),
            ..Default::default()
    };
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.target = Some(&spec_only_base);
    evidence.target_project = Some("openSUSE:Leap:16.0");
    assert!(
        matches!(
            source_validator_outcome(&evidence),
            CheckOutcome::Fail { .. }
        ),
        "spec-only base at 3.0 judges the downgrade from its spec bytes"
    );
    let changes_only_base = PackageSnapshot {
        files: BTreeMap::from([("foo.changes".to_string(), "entry".to_string())]),
        ..Default::default()
    };
    evidence.target = Some(&changes_only_base);
    assert!(
        matches!(
            source_validator_outcome(&evidence),
            CheckOutcome::Unknown { .. }
        ),
        "base with no spec: downgrade unjudged, Unknown"
    );
}

#[cfg(unix)]
fn scripted_tool(body: &str) -> (crate::test_support::TestTempDir, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::test_tempdir().expect("tempdir");
    let program = dir.path().join("spec-cleaner");
    std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).expect("write script");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("chmod script");
    (dir, program)
}

/// A fake container runtime for the daemon spec-cleaner
/// step: the script body runs with `$staging` naming the
/// spec staging dir parsed from the `-v` mount argument,
/// exactly where a real container would see the typed spec
/// files (and nothing else).
#[cfg(unix)]
fn fake_podman(body: &str) -> (crate::test_support::TestTempDir, std::path::PathBuf) {
    scripted_tool(&format!(
        "for a in \"$@\"; do case \"$a\" in *:/specs:*) staging=${{a%%:/specs:*}};; esac; done\n{body}"
    ))
}

/// One spec through the daemon step over a fake runtime.
#[cfg(unix)]
fn clean_one(program: std::path::PathBuf, name: &str, text: &str) -> SpecCleanerOutcome {
    ContainerSpecCleaner::with_program("localhost/freshcrab-worker:latest", program).clean(&[
        SpecFileInput {
            name: name.to_string(),
            text: text.to_string(),
        },
    ])
}

#[cfg(unix)]
#[test]
fn spec_cleaner_exec_discards_stderr_instead_of_stalling() {
    // A container emitting far more than a pipe buffer of
    // stderr completes: stderr is discarded, never piped
    // unread to block it until the bound.
    let (_dir, program) = fake_podman("yes x | head -c 300000 >&2\nexit 0");
    let outcome = clean_one(program, "foo.spec", "Name: foo\n");
    assert_eq!(outcome.verdict, CheckOutcome::Pass);
}

#[cfg(unix)]
#[test]
fn spec_cleaner_exec_scrubs_the_environment() {
    // The podman client sees only the scrubbed runtime
    // selectors (PATH, HOME/XDG/proxy/config locations it
    // resolves its own state through) and none of the
    // daemon's credentials; the container environment is
    // the argv's explicit HOME=/tmp alone, with host proxy
    // values kept out by --http-proxy=false (pinned in the
    // argv test).
    let dir = crate::test_support::test_tempdir().expect("tempdir");
    let dump = dir.path().join("env-dump");
    let (_script_dir, program) = fake_podman(&format!("env > {}\nexit 0", dump.display()));
    let outcome = clean_one(program, "foo.spec", "Name: foo\n");
    assert_eq!(outcome.verdict, CheckOutcome::Pass);
    let dumped = std::fs::read_to_string(&dump).expect("env dump");
    for line in dumped.lines() {
        let key = line.split('=').next().unwrap_or_default();
        assert!(
            matches!(
                key,
                "PATH"
                    | "HOME"
                    | "PWD"
                    | "SHLVL"
                    | "_"
                    | "XDG_RUNTIME_DIR"
                    | "XDG_CONFIG_HOME"
                    | "XDG_DATA_HOME"
                    | "HTTP_PROXY"
                    | "HTTPS_PROXY"
                    | "NO_PROXY"
                    | "http_proxy"
                    | "https_proxy"
                    | "no_proxy"
                    | "REGISTRY_AUTH_FILE"
                    | "DOCKER_CONFIG"
                    | "DBUS_SESSION_BUS_ADDRESS"
                    | "CONTAINERS_CONF"
                    | "CONTAINERS_CONF_OVERRIDE"
                    | "CONTAINERS_STORAGE_CONF"
                    | "CONTAINERS_REGISTRIES_CONF"
                    | "CONTAINERS_POLICY_JSON"
                    | "PODMAN_CONNECTIONS_CONF"
                    | "CONTAINER_CONNECTION"
                    | "CONTAINER_HOST"
                    | "CONTAINER_SSHKEY"
                    | "SSH_AUTH_SOCK"
                    | "STORAGE_DRIVER"
                    | "STORAGE_OPTS"
                    | "TMPDIR"
                    | "SSL_CERT_FILE"
                    | "SSL_CERT_DIR"
            ),
            "inherited variable {key} reached the spec-cleaner container client: {dumped}"
        );
    }
}

#[cfg(unix)]
#[test]
fn spec_cleaner_podman_client_keeps_config_selectors_not_credentials() {
    // A set podman configuration selector reaches the
    // cleaner client — on the run and on the timeout
    // force-remove alike — so a host with a custom storage
    // root or remote connection resolves the same store its
    // worker containers use; daemon credentials in the same
    // environment never ride along. The lookup is injected:
    // the process environment is never mutated.
    let dir = crate::test_support::test_tempdir().expect("tempdir");
    let run_dump = dir.path().join("run-env");
    let rm_dump = dir.path().join("rm-env");
    let lookup = |name: &str| match name {
        "PATH" => Some(std::ffi::OsString::from("/usr/bin:/bin")),
        "CONTAINERS_STORAGE_CONF" => Some(std::ffi::OsString::from("/etc/containers/storage.conf")),
        "OBS_PASSWORD" => Some(std::ffi::OsString::from(
            crate::test_support::fake_password(),
        )),
        _ => None,
    };
    let specs = [SpecFileInput {
        name: "foo.spec".to_string(),
        text: "Name: foo\n".to_string(),
    }];
    // The run: selector present, credential absent.
    let (_script_dir, program) = fake_podman(&format!("env > {}\nexit 0", run_dump.display()));
    let outcome = run_container_spec_cleaner_with(
        &program,
        "localhost/freshcrab-worker:latest",
        &specs,
        std::time::Duration::from_secs(10),
        &lookup,
    );
    assert_eq!(outcome.verdict, CheckOutcome::Pass);
    let dumped = std::fs::read_to_string(&run_dump).expect("run env dump");
    assert!(
        dumped.contains("CONTAINERS_STORAGE_CONF=/etc/containers/storage.conf"),
        "selector reaches the cleaner client: {dumped}"
    );
    assert!(
        !dumped.contains("OBS_PASSWORD"),
        "daemon credential stays out of the cleaner client: {dumped}"
    );
    // The timeout force-remove: same shape. The fake runtime
    // hangs on `run` and dumps its environment on `rm`.
    let (_script_dir, program) = scripted_tool(&format!(
        "case \"$1\" in\n  rm) env > {} ;;\n  *) exec sleep 30 ;;\nesac",
        rm_dump.display()
    ));
    let outcome = run_container_spec_cleaner_with(
        &program,
        "localhost/freshcrab-worker:latest",
        &specs,
        std::time::Duration::from_millis(300),
        &lookup,
    );
    assert!(
        matches!(outcome.verdict, CheckOutcome::Unknown { .. }),
        "timed-out cleaner is Unknown: {:?}",
        outcome.verdict
    );
    let dumped = std::fs::read_to_string(&rm_dump).expect("rm env dump");
    assert!(
        dumped.contains("CONTAINERS_STORAGE_CONF=/etc/containers/storage.conf"),
        "selector reaches the timeout force-remove: {dumped}"
    );
    assert!(
        !dumped.contains("OBS_PASSWORD"),
        "daemon credential stays out of the force-remove: {dumped}"
    );
}

#[cfg(unix)]
#[test]
fn rpmcrab_exec_judges_the_json_report_and_scrubs_the_environment() {
    // A scripted tool emitting the pinned report shape:
    // the run reads its tool identity and counters, the
    // findings exit (64) is a verdict not a failure, and
    // the environment is cleared except the fixed PATH
    // and a temp-dir HOME. A malformed report, a summary
    // contradicting its counters, and an unrecorded exit
    // are unjudged.
    let report = |errors: u64, parse_failures: u64, exit: i64| {
        format!(
            "{{\"program\":\"rpmcrab\",\"version\":\"0.4.8\",\"summary\":{{\"errors\":{errors},\"warnings\":0,\"filtered\":0,\"exit_code\":{exit},\"metrics\":{{\"checks_run\":10,\"checks_skipped\":0,\"packages_parsed\":2,\"specfiles_parsed\":1,\"parse_failures\":{parse_failures},\"findings_error\":{errors},\"findings_warning\":0,\"findings_info\":0,\"findings_filtered\":0}}}}}}"
        )
    };
    let dir = crate::test_support::test_tempdir().expect("tempdir");
    let dump = dir.path().join("env-dump");
    let (_script_dir, program) = scripted_tool(&format!(
        "env > {}\nprintf '%s' '{}'\nexit 0",
        dump.display(),
        report(0, 0, 0)
    ));
    let run = run_rpmcrab(&program, &[]).expect("clean report");
    assert_eq!(run.tool, "rpmcrab 0.4.8");
    assert_eq!(run.metrics.packages_parsed, 2);
    let dumped = std::fs::read_to_string(&dump).expect("env dump");
    assert!(
        dumped.contains(&format!("PATH={PINNED_RPMCRAB_PATH}")),
        "fixed PATH: {dumped}"
    );
    for line in dumped.lines() {
        let key = line.split('=').next().unwrap_or_default();
        assert!(
            matches!(key, "PATH" | "HOME" | "PWD" | "SHLVL" | "_"),
            "inherited variable {key} reached rpmcrab: {dumped}"
        );
    }
    let (_script_dir, program) =
        scripted_tool(&format!("printf '%s' '{}'\nexit 64", report(1, 0, 64)));
    let run = run_rpmcrab(&program, &[]).expect("findings report");
    assert_eq!(run.metrics.findings_error, 1);
    // A fatal per-package error exits 3, dominating the
    // findings exit: parse failures are the leg's Fail
    // verdict, not a tool failure reading Unknown.
    for (errors, parse_failures) in [(0, 1), (2, 1)] {
        let (_script_dir, program) = scripted_tool(&format!(
            "printf '%s' '{}'\nexit 3",
            report(errors, parse_failures, 3)
        ));
        let run = run_rpmcrab(&program, &[]).expect("parse-failure report");
        assert_eq!(run.metrics.parse_failures, parse_failures);
        assert_eq!(run.metrics.findings_error, errors);
    }
    // The recorded exit code cross-checks the counters:
    // 3 exactly on parse failures, else 64 exactly on
    // errors, else 0. A report contradicting its own
    // counters is unjudged.
    for body in [
        "printf 'not json'\nexit 0".to_string(),
        format!("printf '%s' '{}'\nexit 0", report(1, 0, 64)),
        format!("printf '%s' '{}'\nexit 2", report(0, 0, 2)),
        format!("printf '%s' '{}'\nexit 0", report(1, 0, 0)),
        format!("printf '%s' '{}'\nexit 64", report(0, 0, 64)),
        format!("printf '%s' '{}'\nexit 3", report(0, 0, 3)),
        format!("printf '%s' '{}'\nexit 0", report(0, 1, 0)),
        format!("printf '%s' '{}'\nexit 64", report(1, 1, 64)),
    ] {
        let (_script_dir, program) = scripted_tool(&body);
        assert!(run_rpmcrab(&program, &[]).is_err(), "{body}");
    }
}

#[cfg(unix)]
#[test]
fn rpmcrab_exec_retries_while_the_tool_is_text_busy() {
    // A writer still holding the tool open refuses exec
    // with ETXTBSY; the spawn retries briefly instead of
    // reading the tool as unable to run on this host.
    let report = "{\"program\":\"rpmcrab\",\"version\":\"0.4.8\",\"summary\":{\"errors\":0,\"warnings\":0,\"filtered\":0,\"exit_code\":0,\"metrics\":{\"checks_run\":10,\"checks_skipped\":0,\"packages_parsed\":2,\"specfiles_parsed\":1,\"parse_failures\":0,\"findings_error\":0,\"findings_warning\":0,\"findings_info\":0,\"findings_filtered\":0}}}";
    let (_script_dir, program) = scripted_tool(&format!("printf '%s' '{report}'\nexit 0"));
    let writer = std::fs::OpenOptions::new()
        .append(true)
        .open(&program)
        .expect("hold tool open for writing");
    let closer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(writer);
    });
    let run = run_rpmcrab(&program, &[]).expect("report after writer closes");
    assert_eq!(run.tool, "rpmcrab 0.4.8");
    closer.join().expect("closer");
}

#[cfg(unix)]
#[test]
fn rpmcrab_exec_drains_an_oversized_report() {
    // A report past the bound is refused, but the reader
    // drains the rest of stdout: stopping at the bound
    // leaves the tool blocked on a full pipe until the
    // wait bound kills it.
    let (_script_dir, program) = scripted_tool("head -c 70000000 /dev/zero\nexit 0");
    let err = run_rpmcrab(&program, &[]).expect_err("oversized report");
    assert!(err.contains("exceeds"), "{err}");
}

#[test]
fn verdict_as_str_spellings() {
    assert_eq!(GateVerdict::Green.as_str(), "GREEN");
    assert_eq!(GateVerdict::Red { failed: vec![] }.as_str(), "RED");
    assert_eq!(
        GateVerdict::Unjudged { unproven: vec![] }.as_str(),
        "UNJUDGED"
    );
}

#[test]
fn all_pass_is_green() {
    let run = evaluate_gate(all_pass());
    assert_eq!(run.verdict, GateVerdict::Green);
    assert!(run.verdict.is_green());
    assert!(run.unproven_checks().is_empty());
    assert!(run.failed_checks().is_empty());
}

#[test]
fn green_run_with_attested_checks_stamps_attested_never_proven() {
    let mut results = all_pass();
    for result in &mut results {
        if matches!(
            result.check,
            GateCheck::BranchAttestation | GateCheck::AdversarialAudit
        ) {
            result.provenance = EvidenceProvenance::Attested;
        }
    }
    let run = evaluate_gate(results);
    assert_eq!(run.verdict, GateVerdict::Green);
    assert_eq!(run.provenance(), EvidenceProvenance::Attested);
    assert_eq!(
        run.attested_checks(),
        vec!["branch-attestation", "adversarial-audit"]
    );
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &crate::target::Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    assert_eq!(
        record_gate_run(&mut entry, gate_files(), &run),
        GateRecord::Stamped
    );
    let stamp = entry.gate_stamp.as_ref().unwrap();
    assert_eq!(stamp.provenance, EvidenceProvenance::Attested);
    assert_eq!(stamp.checks.len(), GateCheck::red_able_count());
    assert!(
        stamp
            .checks
            .iter()
            .any(|c| c.check == "changelog-validate" && c.provenance == EvidenceProvenance::Proven)
    );
}

#[test]
fn run_provenance_missing_plus_duplicate_is_unknown() {
    let mut results = all_pass();
    results.retain(|r| r.check != GateCheck::Prep);
    results.push(GateOutcome::proven(GateCheck::Target, CheckOutcome::Pass));
    let run = evaluate_gate(results);
    assert_eq!(run.provenance(), EvidenceProvenance::Unknown);
}

#[test]
fn pool_stamp_from_inconsistent_stamp_never_binds_or_replaces() {
    let mut queue = test_queue();
    let dry = DryRun::new(false);
    let mut entry = stamped_entry();
    // Claim proven over attested checks, with proven
    // sub-records: the stored leg proves nothing, and the
    // pool bind must refuse outright — the deferred-grading
    // shape (no adversarial digest) is the same class: an
    // unjudged completion binds nothing and replaces
    // nothing.
    entry.gate_stamp.as_mut().unwrap().provenance = EvidenceProvenance::Proven;
    let tree = stamp_tree(&entry);
    assert!(entry.record_gate_build_stamped("obs", EvidenceProvenance::Proven));
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        &"e".repeat(64),
        EvidenceProvenance::Proven
    ));
    assert!(!record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    assert!(pool_gate_input(&queue, &entry, "slfo-1.2", false).is_none());
    // A pool stamp a graded run bound for the same tree and
    // base stands untouched by the inconsistent bind.
    queue
        .record_pool_stamp(
            &pool_stamp_key(&tree, "slfo-1.2"),
            true,
            true,
            EvidenceProvenance::Proven,
            &dry,
        )
        .expect("pool stamp records");
    assert!(!record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
    assert_eq!(input.provenance, EvidenceProvenance::Proven);
    assert_eq!(pool_route(&input), PoolRoute::Open);
}

#[test]
fn pool_stamp_from_unknown_rpms_binds_unknown() {
    let mut queue = test_queue();
    let dry = DryRun::new(false);
    let mut entry = stamped_entry();
    let tree = stamp_tree(&entry);
    assert!(entry.record_gate_build_stamped("obs", EvidenceProvenance::Attested));
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        &"e".repeat(64),
        EvidenceProvenance::Attested
    ));
    // A legacy RPM sub-record with no provenance: the stored
    // leg refuses this evidence, so the pool bind must too.
    assert!(entry.record_gate_rpms("/tmp/rpms"));
    assert!(record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
    assert_eq!(input.provenance, EvidenceProvenance::Unknown);
    assert!(matches!(pool_route(&input), PoolRoute::NotReady { .. }));
    // The same leg stamped attested binds attested and routes.
    assert!(entry.record_gate_rpms_stamped("/tmp/rpms", EvidenceProvenance::Attested));
    assert!(record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
    assert_eq!(input.provenance, EvidenceProvenance::Attested);
    assert_eq!(pool_route(&input), PoolRoute::Open);
}

#[test]
fn pool_route_refuses_unknown_provenance() {
    let input = PoolGateInput {
        tree: "abc123".to_string(),
        base: "leap-16.0".to_string(),
        build_green: true,
        review_pass: true,
        provenance: EvidenceProvenance::Unknown,
        own_open_pr_on_base: false,
        refusals: vec![],
    };
    assert_eq!(
        pool_route(&input),
        PoolRoute::NotReady {
            build_green: true,
            review_pass: true
        }
    );
}

#[test]
fn a_duplicated_pair_is_unjudged_never_green() {
    // A duplicated check is malformed input: the run records
    // each check once, so the evaluation fails closed to
    // UNJUDGED, naming the duplicated check — never GREEN,
    // whatever the duplicated outcome is.
    let mut results = all_pass();
    results.push(GateOutcome::proven(GateCheck::Target, CheckOutcome::Pass));
    let run = evaluate_gate(results);
    assert_eq!(
        run.verdict,
        GateVerdict::Unjudged {
            unproven: vec![GateCheck::Target]
        }
    );
    assert!(!run.verdict.is_green());
    // A divergent duplicate is malformed input too: the
    // first-match scan would otherwise read the Pass copy and
    // report GREEN on an unproven tree.
    let mut results = all_pass();
    results.push(GateOutcome::proven(
        GateCheck::Target,
        CheckOutcome::Unknown {
            reason: "unjudged on this host".to_string(),
        },
    ));
    let run = evaluate_gate(results);
    assert_eq!(
        run.verdict,
        GateVerdict::Unjudged {
            unproven: vec![GateCheck::Target]
        }
    );
    assert!(!run.verdict.is_green());
    // A duplicated Fail pair is malformed input too: the run
    // is UNJUDGED rather than RED.
    let mut results = all_pass();
    with_outcome(
        &mut results,
        GateCheck::SpecCleaner,
        CheckOutcome::Fail {
            reason: "spec-cleaner output differs".to_string(),
        },
    );
    results.push(GateOutcome::proven(
        GateCheck::SpecCleaner,
        CheckOutcome::Fail {
            reason: "spec-cleaner output differs".to_string(),
        },
    ));
    let run = evaluate_gate(results);
    assert_eq!(
        run.verdict,
        GateVerdict::Unjudged {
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
    assert!(!run.verdict.is_green());
    assert_eq!(run.failed_checks(), vec!["spec-cleaner"]);
}

#[test]
fn unknown_is_unjudged_not_red() {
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
        GateVerdict::Unjudged {
            unproven: vec![GateCheck::Rpmspec]
        }
    );
    assert!(!run.verdict.is_green());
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
fn abi_symbols_warning_never_dead_legs_the_run() {
    // The warning leg's Note (removed symbols) and its
    // Unknown (unjudgeable evidence) are both recorded
    // without reddening or dead-legging: with every
    // red-able check passed the run is GREEN either way.
    for outcome in [
        CheckOutcome::Note {
            detail: "exported symbol(s) removed".to_string(),
        },
        CheckOutcome::Unknown {
            reason: "symbol comparison unjudgeable".to_string(),
        },
    ] {
        let mut results = all_pass();
        with_outcome(&mut results, GateCheck::AbiSymbols, outcome);
        assert_eq!(evaluate_gate(results).verdict, GateVerdict::Green);
    }
}

#[test]
fn skip_on_a_red_able_check_is_unjudged() {
    // A skip on a red-able check proves nothing: build-summary
    // without a build log leaves the run UNJUDGED, never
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
        GateVerdict::Unjudged {
            unproven: vec![GateCheck::BuildSummary]
        }
    );
    assert!(!run.verdict.is_green());
    assert_eq!(run.unproven_checks(), vec!["build-summary"]);
}

#[test]
fn note_on_a_red_able_check_is_unjudged() {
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
        GateVerdict::Unjudged {
            unproven: vec![GateCheck::SpecCleaner]
        }
    );
    assert!(!run.verdict.is_green());
}

#[test]
fn a_partial_run_is_unjudged_never_green() {
    // An empty run proves nothing, and neither does a run that
    // never recorded one red-able check.
    let run = evaluate_gate(Vec::new());
    assert_eq!(
        run.verdict,
        GateVerdict::Unjudged {
            unproven: GateCheck::all()
                .into_iter()
                .filter(|c| c.is_red_able())
                .collect()
        }
    );
    let mut results = all_pass();
    results.retain(|r| r.check != GateCheck::Prep);
    let run = evaluate_gate(results);
    assert_eq!(
        run.verdict,
        GateVerdict::Unjudged {
            unproven: vec![GateCheck::Prep]
        }
    );
    assert!(!run.verdict.is_green());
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

fn person_holder(login: &str, lookup: PersonLookup) -> OwnershipHolder {
    OwnershipHolder::Person {
        login: login.to_string(),
        lookup,
    }
}

fn group_holder(name: &str, lookup: GroupLookup) -> OwnershipHolder {
    OwnershipHolder::Group {
        name: name.to_string(),
        lookup,
    }
}

#[test]
fn ownership_passes_only_with_live_holders_in_both_roles() {
    let read = OwnershipRead {
        bugowners: vec![person_holder("alice", PersonLookup::Active)],
        maintainers: vec![
            person_holder("alice", PersonLookup::Active),
            group_holder(
                "team",
                GroupLookup::Members(std::num::NonZeroUsize::new(3).unwrap()),
            ),
        ],
    };
    assert_eq!(ownership_outcome(&read), CheckOutcome::Pass);
}

#[test]
fn ownership_refuses_empty_roles() {
    // Empty bugowner or empty maintainership lands unowned:
    // refuse, naming the empty role. Both empty names both.
    for (bugowners, maintainers, named) in [
        (
            vec![],
            vec![person_holder("alice", PersonLookup::Active)],
            "bugowner",
        ),
        (
            vec![person_holder("alice", PersonLookup::Active)],
            vec![],
            "maintainer",
        ),
        (vec![], vec![], "bugowner"),
    ] {
        let read = OwnershipRead {
            bugowners,
            maintainers,
        };
        match ownership_outcome(&read) {
            CheckOutcome::Fail { reason } => {
                assert!(reason.contains(named), "{reason}");
                assert!(reason.contains("unowned"), "{reason}");
            }
            other => panic!("expected Fail, got {other:?}"),
        }
    }
    let both_empty = OwnershipRead {
        bugowners: vec![],
        maintainers: vec![],
    };
    match ownership_outcome(&both_empty) {
        CheckOutcome::Fail { reason } => {
            assert!(reason.contains("no bugowner"), "{reason}");
            assert!(reason.contains("no maintainer"), "{reason}");
        }
        other => panic!("expected Fail, got {other:?}"),
    }
}

#[test]
fn ownership_refuses_missing_inactive_and_empty_holders() {
    let live = || vec![person_holder("alice", PersonLookup::Active)];
    for (holder, named) in [
        (person_holder("ghost", PersonLookup::Missing), "ghost"),
        (
            person_holder(
                "locked-user",
                PersonLookup::Inactive {
                    state: "locked".to_string(),
                },
            ),
            "locked-user",
        ),
        (group_holder("empty-team", GroupLookup::Empty), "empty-team"),
        (group_holder("gone-team", GroupLookup::Missing), "gone-team"),
        (
            group_holder("stale-team", GroupLookup::NoActiveMembers),
            "stale-team",
        ),
        (person_holder("", PersonLookup::Active), "empty"),
        (
            group_holder(
                "  ",
                GroupLookup::Members(std::num::NonZeroUsize::new(2).unwrap()),
            ),
            "empty",
        ),
    ] {
        // The sole holder is broken: no live holder holds
        // the role, so the filing refuses naming it.
        let read = OwnershipRead {
            bugowners: vec![holder],
            maintainers: live(),
        };
        match ownership_outcome(&read) {
            CheckOutcome::Fail { reason } => assert!(reason.contains(named), "{reason}"),
            other => panic!("expected Fail for {named}, got {other:?}"),
        }
    }
}

#[test]
fn ownership_unread_lookup_is_unknown_never_pass() {
    let read = OwnershipRead {
        bugowners: vec![person_holder(
            "alice",
            PersonLookup::Unread {
                reason: "server error".to_string(),
            },
        )],
        maintainers: vec![group_holder(
            "team",
            GroupLookup::Unread {
                reason: "timeout".to_string(),
            },
        )],
    };
    match ownership_outcome(&read) {
        CheckOutcome::Unknown { reason } => {
            assert!(reason.contains("alice"), "{reason}");
            assert!(reason.contains("team"), "{reason}");
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
}

#[test]
fn ownership_proven_failure_dominates_unread() {
    let read = OwnershipRead {
        bugowners: vec![],
        maintainers: vec![person_holder(
            "alice",
            PersonLookup::Unread {
                reason: "server error".to_string(),
            },
        )],
    };
    assert!(matches!(
        ownership_outcome(&read),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn ownership_dead_or_unread_holder_beside_live_one_passes() {
    // One rule for persons and groups, package- and
    // project-scoped alike: a role is held when at least one
    // holder is live. A locked ancestor maintainer beside a
    // live package maintainer does not red the filing, the
    // same way inactive group members are ignored beside one
    // active member; an unread holder beside a live one does
    // not either.
    let read = OwnershipRead {
        bugowners: vec![
            person_holder("alice", PersonLookup::Active),
            person_holder(
                "locked-ancestor",
                PersonLookup::Inactive {
                    state: "locked".to_string(),
                },
            ),
            group_holder("gone-team", GroupLookup::Missing),
        ],
        maintainers: vec![
            group_holder(
                "team",
                GroupLookup::Members(std::num::NonZeroUsize::new(2).unwrap()),
            ),
            person_holder(
                "unread-ancestor",
                PersonLookup::Unread {
                    reason: "timeout".to_string(),
                },
            ),
        ],
    };
    assert_eq!(ownership_outcome(&read), CheckOutcome::Pass);
}

#[test]
fn ownership_no_live_holder_dead_and_unread_is_unknown() {
    // No live holder, some proven dead and some unread: the
    // unread one might be live, so Unknown, never Fail and
    // never Pass.
    let read = OwnershipRead {
        bugowners: vec![
            person_holder("ghost", PersonLookup::Missing),
            person_holder(
                "alice",
                PersonLookup::Unread {
                    reason: "server error".to_string(),
                },
            ),
        ],
        maintainers: vec![person_holder("alice", PersonLookup::Active)],
    };
    match ownership_outcome(&read) {
        CheckOutcome::Unknown { reason } => {
            assert!(reason.contains("alice"), "{reason}");
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
}

#[test]
fn check_list_inventory_recounts_mechanically() {
    let all = GateCheck::all();
    // The total derives from the inventory: the red-able
    // checks plus the three non-red ones, no hand-kept
    // literal — a new leg recounts by its list entry.
    assert_eq!(all.len(), GateCheck::red_able_count() + 3);
    assert_eq!(
        all.iter().filter(|c| c.is_red_able()).count(),
        GateCheck::red_able_count()
    );
    let mut names: Vec<&str> = all.iter().map(|c| c.name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), all.len());
    assert!(GateCheck::BuildCycle.is_red_able());
    assert!(GateCheck::Rdeps.is_red_able());
    assert_eq!(all.last(), Some(&GateCheck::Installcheck));
    assert!(GateCheck::Ownership.is_red_able());
    assert!(!GateCheck::ParseSurface.is_red_able());
    assert!(!GateCheck::ChangesRange.is_red_able());
    // The abi-symbols warning leg is non-red-able: its
    // Note/Unknown must never read UNJUDGED.
    assert!(!GateCheck::AbiSymbols.is_red_able());
    // The order is gate.sh's: parse-surface runs 4th, right
    // after skill-scripts, and changes-range runs as a note
    // after changelog-validate — with the two daemon-side
    // attestation checks between them.
    assert_eq!(all[3], GateCheck::ParseSurface);
    assert_eq!(all[9], GateCheck::ChangelogValidate);
    assert_eq!(all[10], GateCheck::BranchAttestation);
    assert_eq!(all[11], GateCheck::AdversarialAudit);
    assert_eq!(
        all.iter()
            .position(|c| *c == GateCheck::ChangesRange)
            .unwrap(),
        all.iter()
            .position(|c| *c == GateCheck::ChangelogValidate)
            .unwrap()
            + 3
    );
    // Three checks are absent from the inventory:
    // `changes-patches` is rule V4 of `changelog-validate`,
    // and `changes-guard` / `changes-entry` have no
    // plan-entry match to judge — `geectl changelog
    // validate` is the only changelog gate. None of the
    // names is in the list; `source-binaries` is present
    // and red-able.
    assert!(!all.iter().any(|c| c.name() == "changes-patches"));
    assert!(GateCheck::SourceBinaries.is_red_able());
    assert!(!all.iter().any(|c| c.name() == "changes-guard"));
    assert!(!all.iter().any(|c| c.name() == "changes-entry"));
}

fn abi(name: &str, sonames: &[&str], obsoletes: &[&str]) -> BinaryAbi {
    BinaryAbi {
        name: name.to_string(),
        filename: format!("{name}-2.0-1.x86_64.rpm"),
        sonames: sonames.iter().map(|s| s.to_string()).collect(),
        obsoletes: obsoletes.iter().map(|s| s.to_string()).collect(),
        evr: Some("2.0-1".to_string()),
        arch: "x86_64".to_string(),
    }
}

#[test]
fn soname_abi_kept_soname_passes_and_new_package_passes() {
    let previous = vec![abi("libfoo1", &["libfoo.so.1"], &[])];
    let candidate = vec![abi("libfoo1", &["libfoo.so.1", "libbar.so.2"], &[])];
    assert_eq!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&candidate),
            &[]
        ),
        CheckOutcome::Pass
    );
    assert_eq!(
        soname_abi_outcome(&PreviousAbi::NewPackage, Some(&candidate), &[]),
        CheckOutcome::Pass
    );
    let plain = vec![abi("foo", &[], &[])];
    assert_eq!(
        soname_abi_outcome(&PreviousAbi::Surface(plain.clone()), Some(&plain), &[]),
        CheckOutcome::Pass
    );
}

#[test]
fn soname_abi_dropped_soname_same_name_fails() {
    let previous = vec![abi("libfoo1", &["libfoo.so.1"], &[])];
    let candidate = vec![abi("libfoo1", &["libfoo.so.2"], &["libfoo1"])];
    assert!(matches!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&candidate),
            &[]
        ),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn soname_abi_renamed_library_with_obsoletes_passes_without_fails() {
    let previous = vec![abi("libfoo1", &["libfoo.so.1"], &[])];
    let renamed = vec![abi("libfoo2", &["libfoo.so.2"], &["libfoo1"])];
    assert_eq!(
        soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&renamed), &[]),
        CheckOutcome::Pass
    );
    let bare = vec![abi("libfoo2", &["libfoo.so.2"], &[])];
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&bare), &[]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn soname_abi_missing_evidence_is_unknown_never_pass() {
    let candidate = vec![abi("libfoo1", &["libfoo.so.1"], &[])];
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Unread, Some(&candidate), &[]),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(candidate.clone()), None, &[]),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(candidate.clone()), Some(&[]), &[]),
        CheckOutcome::Unknown { .. }
    ));
    // Existing previous package, no binaries: Unknown,
    // never the new-package Pass.
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(Vec::new()), Some(&candidate), &[]),
        CheckOutcome::Unknown { .. }
    ));
    // Soname kept on x86_64, dropped on aarch64: Fail.
    let mut previous_arm = abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]);
    previous_arm.arch = "aarch64".to_string();
    let previous_both = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]), previous_arm];
    let mut candidate_arm = abi("libfoo1", &["libfoo.so.2()(64bit)"], &[]);
    candidate_arm.arch = "aarch64".to_string();
    let candidate_both = vec![
        abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]),
        candidate_arm,
    ];
    assert!(matches!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous_both),
            Some(&candidate_both),
            &[]
        ),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn soname_abi_obsoletes_constraint_and_devel_credit_judged() {
    let previous = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
    // Constraint the previous EVR does not satisfy: no cover.
    let stale = vec![abi(
        "libfoo2",
        &["libfoo.so.2()(64bit)"],
        &["libfoo1 < 1.0"],
    )];
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&stale), &[]),
        CheckOutcome::Fail { .. }
    ));
    let covering = vec![abi(
        "libfoo2",
        &["libfoo.so.2()(64bit)"],
        &["libfoo1 < 3.0"],
    )];
    assert_eq!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&covering),
            &[]
        ),
        CheckOutcome::Pass
    );
    // Obsoletes only on the -devel sibling: no cover.
    let devel = vec![
        abi("libfoo2", &["libfoo.so.2()(64bit)"], &[]),
        abi("libfoo2-devel", &[], &["libfoo1"]),
    ];
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&devel), &[]),
        CheckOutcome::Fail { .. }
    ));
    // 32-bit soname does not cover the dropped 64-bit one.
    let compat = vec![
        abi("libfoo2", &["libfoo.so.2()(64bit)"], &["libfoo1"]),
        abi("libfoo1-32bit", &["libfoo.so.1()(32bit)"], &[]),
    ];
    assert_eq!(
        soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&compat), &[]),
        CheckOutcome::Pass
    );
    let compat_bare = vec![
        abi("libfoo2", &["libfoo.so.2()(64bit)"], &[]),
        abi("libfoo1-32bit", &["libfoo.so.1()(32bit)"], &[]),
    ];
    assert!(matches!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&compat_bare),
            &[]
        ),
        CheckOutcome::Fail { .. }
    ));
}

fn abi_evr(name: &str, sonames: &[&str], evr: Option<&str>) -> BinaryAbi {
    BinaryAbi {
        evr: evr.map(str::to_string),
        ..abi(name, sonames, &[])
    }
}

#[test]
fn soname_abi_version_bump_soname_bump_passes() {
    // Intentional ABI transition: the soname bumps with
    // the package version, same stem and bitness class.
    // Rebuilds handle it; no Obsoletes required, whether
    // the package keeps its name or renames with the
    // soname.
    let previous = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("1.9-1"))];
    for candidate in [
        vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], Some("2.0-1"))],
        vec![abi_evr("libfoo2", &["libfoo.so.2()(64bit)"], Some("2.0-1"))],
        vec![abi_evr(
            "libfoo1",
            &["libfoo.so.2()(64bit)"],
            Some("1:1.0-1"),
        )],
    ] {
        assert_eq!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&candidate),
                &[]
            ),
            CheckOutcome::Pass,
            "{candidate:?}"
        );
    }
    // The unversioned soname gaining a version suffix
    // under a version bump is the same transition: the
    // empty suffix is below any numeric successor.
    let previous = vec![abi_evr("libfoo", &["libfoo.so()(64bit)"], Some("1.9-1"))];
    let candidate = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("2.0-1"))];
    assert_eq!(
        soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
        CheckOutcome::Pass
    );
    // A symbol-version qualifier rides along with a
    // greater suffix: the qualifier class is bitness
    // only, so the bump covers it.
    let previous = vec![abi_evr(
        "libfoo1",
        &["libfoo.so.1(V1)(64bit)"],
        Some("1.9-1"),
    )];
    let candidate = vec![abi_evr(
        "libfoo2",
        &["libfoo.so.2(V2)(64bit)"],
        Some("2.0-1"),
    )];
    assert_eq!(
        soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
        CheckOutcome::Pass
    );
}

#[test]
fn soname_abi_drop_without_version_bump_fails() {
    // Same version (a release-only rebuild included)
    // dropping the soname is an accidental ABI break,
    // successor soname or not. A version bump with no
    // successor, a different-stem successor, a 32-bit
    // successor for a 64-bit drop, a -devel successor, a
    // soname downgrade, or no readable candidate EVR is
    // a vanishing library, not a bump: Fail either way.
    let previous = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("1.9-1"))];
    for candidate in [
        vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], Some("1.9-2"))],
        vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], Some("1.8-1"))],
        vec![abi_evr("libfoo1", &[], Some("2.0-1"))],
        vec![abi_evr("libbar2", &["libbar.so.2()(64bit)"], Some("2.0-1"))],
        vec![abi_evr("libfoo1", &["libfoo.so.2()(32bit)"], Some("2.0-1"))],
        vec![
            abi_evr("libfoo1", &[], Some("2.0-1")),
            abi_evr("libfoo-devel", &["libfoo.so.2()(64bit)"], Some("2.0-1")),
        ],
        vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], Some("2.0-"))],
        vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], None)],
    ] {
        assert!(
            matches!(
                soname_abi_outcome(
                    &PreviousAbi::Surface(previous.clone()),
                    Some(&candidate),
                    &[]
                ),
                CheckOutcome::Fail { .. }
            ),
            "{candidate:?} must fail"
        );
    }
    // Soname downgrade under a version bump: no cover.
    let previous = vec![abi_evr("libfoo2", &["libfoo.so.2()(64bit)"], Some("1.9-1"))];
    let candidate = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("2.0-1"))];
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
        CheckOutcome::Fail { .. }
    ));
    // Losing the version suffix under a version bump is
    // a downgrade the same way: no cover.
    let previous = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("1.9-1"))];
    let candidate = vec![abi_evr("libfoo", &["libfoo.so()(64bit)"], Some("2.0-1"))];
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
        CheckOutcome::Fail { .. }
    ));
    // A symbol-version qualifier change at the same
    // suffix is not a successor soname, version bump or
    // not: the exact provide disappeared, no cover.
    let previous = vec![abi_evr(
        "libfoo1",
        &["libfoo.so.1(V1)(64bit)"],
        Some("1.9-1"),
    )];
    let candidate = vec![abi_evr(
        "libfoo1",
        &["libfoo.so.1(V2)(64bit)"],
        Some("2.0-1"),
    )];
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn soname_abi_removal_allow_exempts_only_the_exact_proven_removal() {
    // A legitimate removal without a version bump (the
    // library is gone upstream, no successor soname, the
    // providing package stays) fails without an allow
    // entry and passes with the exact soname named,
    // qualifiers as judged.
    let previous = vec![abi_evr(
        "libfoo1",
        &["libfoo.so.1()(64bit)", "libbar.so.3()(64bit)"],
        Some("1.9-1"),
    )];
    let candidate = vec![abi_evr("libfoo1", &["libbar.so.3()(64bit)"], Some("1.9-2"))];
    let allow = vec!["libfoo.so.1()(64bit)".to_string()];
    assert!(matches!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&candidate),
            &[]
        ),
        CheckOutcome::Fail { .. }
    ));
    assert_eq!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&candidate),
            &allow
        ),
        CheckOutcome::Pass
    );
    // A different soname, the same stem without its
    // qualifiers, or the wrong bitness class exempts
    // nothing.
    for wrong in [
        "libbar.so.3()(64bit)",
        "libfoo.so.1",
        "libfoo.so.1()(32bit)",
        "libfoo.so.2()(64bit)",
    ] {
        assert!(
            matches!(
                soname_abi_outcome(
                    &PreviousAbi::Surface(previous.clone()),
                    Some(&candidate),
                    &[wrong.to_string()]
                ),
                CheckOutcome::Fail { .. }
            ),
            "{wrong} must not exempt the removal"
        );
    }
    // The allow names one soname: a second uncovered
    // removal beside the allowed one still fails, naming
    // only the uncovered soname.
    let candidate_bare = vec![abi_evr("libfoo1", &[], Some("1.9-2"))];
    match soname_abi_outcome(
        &PreviousAbi::Surface(previous.clone()),
        Some(&candidate_bare),
        &allow,
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(reason.contains("libbar.so.3()(64bit)"), "{reason}");
            assert!(!reason.contains("libfoo.so.1"), "{reason}");
        }
        other => panic!("expected Fail for the second removal, got {other:?}"),
    }
    // Unknown evidence stays Unknown with an allow entry:
    // the exemption covers a proven removal only, never
    // unread evidence.
    for outcome in [
        soname_abi_outcome(&PreviousAbi::Unread, Some(&candidate), &allow),
        soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), None, &allow),
        soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&[]), &allow),
    ] {
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
    }
}

fn abi_on_arch(name: &str, sonames: &[&str], obsoletes: &[&str], arch: &str) -> BinaryAbi {
    BinaryAbi {
        arch: arch.to_string(),
        ..abi(name, sonames, obsoletes)
    }
}

#[test]
fn soname_abi_judges_arch_intersection_only() {
    // Previous built on three arches, candidate credited
    // repository only x86_64 and keeps the soname there:
    // previous-only arches are not a dead-leg Unknown.
    let previous = vec![
        abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]),
        abi_on_arch("libfoo1", &["libfoo.so.1()(64bit)"], &[], "aarch64"),
        abi_on_arch("libfoo1", &["libfoo.so.1()(64bit)"], &[], "ppc64le"),
    ];
    let candidate = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
    assert_eq!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&candidate),
            &[]
        ),
        CheckOutcome::Pass
    );
    // No common arch at all: no evidence either way.
    let foreign = vec![abi_on_arch(
        "libfoo1",
        &["libfoo.so.1()(64bit)"],
        &[],
        "s390x",
    )];
    assert!(matches!(
        soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&foreign), &[]),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn soname_abi_obsoletes_credit_is_qualifier_matched_and_stem_free() {
    let previous = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
    // A 32-bit-only successor obsoleting the 64-bit
    // package covers nothing: no 64-bit successor exists.
    let compat_only = vec![abi(
        "libfoo2-32bit",
        &["libfoo.so.2()(32bit)"],
        &["libfoo1"],
    )];
    assert!(matches!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&compat_only),
            &[]
        ),
        CheckOutcome::Fail { .. }
    ));
    // An unqualified successor likewise does not cover a
    // (64bit) drop.
    let unqualified = vec![abi("libfoo2", &["libfoo.so.2"], &["libfoo1"])];
    assert!(matches!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&unqualified),
            &[]
        ),
        CheckOutcome::Fail { .. }
    ));
    // A stem-changing rename with a qualifier-matched
    // soname and Obsoletes covers.
    let renamed = vec![abi("libfoo2", &["libbar.so.2()(64bit)"], &["libfoo1"])];
    assert_eq!(
        soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&renamed), &[]),
        CheckOutcome::Pass
    );
}

#[test]
fn soname_abi_devel_and_debug_binaries_are_no_abi_evidence() {
    let previous = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
    // The dropped soname provided only by -devel,
    // -debuginfo or -debugsource siblings is not provided.
    for sibling in [
        "libfoo1-devel",
        "libfoo1-debuginfo",
        "libfoo1-debugsource",
        "libfoo1-devel-32bit",
        "libfoo1-debuginfo-32bit",
        "libfoo1-debugsource-32bit",
    ] {
        let candidate = vec![
            abi("libfoo1", &["libfoo.so.2()(64bit)"], &[]),
            abi(sibling, &["libfoo.so.1()(64bit)"], &[]),
        ];
        assert!(
            matches!(
                soname_abi_outcome(
                    &PreviousAbi::Surface(previous.clone()),
                    Some(&candidate),
                    &[]
                ),
                CheckOutcome::Fail { .. }
            ),
            "{sibling} provide must not count"
        );
    }
    // Symmetrically, a previous -devel binary's sonames
    // are not judged ABI surface.
    let previous_devel = vec![
        abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]),
        abi("libfoo1-devel", &["libfoo.so()(64bit)"], &[]),
        abi("libfoo1-devel-32bit", &["libfoo.so()(32bit)"], &[]),
    ];
    let candidate = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
    assert_eq!(
        soname_abi_outcome(&PreviousAbi::Surface(previous_devel), Some(&candidate), &[]),
        CheckOutcome::Pass
    );
}

#[test]
fn soname_abi_obsoletes_grammar_is_exact() {
    let previous = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
    // Trailing tokens, rich dependencies, malformed
    // qualifiers and non-RPM operators cover nothing.
    for entry in [
        "libfoo1 < 3.0 with libbar",
        "libfoo1 with libbar",
        "libfoo1(x86-64",
        "libfoo1()",
        "libfoo1(x86-64)extra",
        "libfoo1 == 2.0-1",
        "libfoo1 <",
        "(libfoo1 or libbar)",
        "libfoo1(64bit)",
        "libfoo1(sparc64)",
        "libfoo1(aarch64)",
    ] {
        let candidate = vec![abi("libfoo2", &["libfoo.so.2()(64bit)"], &[entry])];
        assert!(
            matches!(
                soname_abi_outcome(
                    &PreviousAbi::Surface(previous.clone()),
                    Some(&candidate),
                    &[]
                ),
                CheckOutcome::Fail { .. }
            ),
            "{entry:?} must not cover"
        );
    }
    assert_eq!(
        soname_abi_outcome(
            &PreviousAbi::Surface(previous),
            Some(&[abi(
                "libfoo2",
                &["libfoo.so.2()(64bit)"],
                &["libfoo1(x86-64)"]
            )]),
            &[]
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn soname_abi_obsoletes_arch_qualifier_table() {
    for (qualifier, arch) in [
        ("x86-64", "x86_64"),
        ("x86_64", "x86_64"),
        ("x86-32", "i586"),
        ("i686", "i586"),
        ("i586", "i586"),
        ("aarch-64", "aarch64"),
        ("aarch64", "aarch64"),
        ("armv7hl", "armv7l"),
        ("armv7l", "armv7l"),
        ("armv6hl", "armv6l"),
        ("armv6hl-32", "armv6l"),
        ("armv7hl-32", "armv7l"),
        ("ppc64le", "ppc64le"),
        ("ppc64le-64", "ppc64le"),
        ("s390x", "s390x"),
        ("s390-64", "s390x"),
        ("riscv64", "riscv64"),
        ("riscv-64", "riscv64"),
        ("loongarch64", "loongarch64"),
        ("loongarch-64", "loongarch64"),
    ] {
        let soname = if arch == "i586" || arch.starts_with("arm") {
            "libfoo.so.1"
        } else {
            "libfoo.so.1()(64bit)"
        };
        let successor = if arch == "i586" || arch.starts_with("arm") {
            "libfoo.so.2"
        } else {
            "libfoo.so.2()(64bit)"
        };
        let previous = vec![abi_on_arch("libfoo1", &[soname], &[], arch)];
        let entry = format!("libfoo1({qualifier})");
        let candidate = vec![abi_on_arch("libfoo2", &[successor], &[&entry], arch)];
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
            CheckOutcome::Pass,
            "{qualifier} must cover {arch}"
        );
    }
}

#[test]
fn soname_abi_obsoletes_bound_judges_by_dependency_overlap() {
    // (previous EVR, bound entry, covers). Epoch always
    // compares (absent is 0), so an epoch-bearing
    // previous binary earns no credit from an epoch-less
    // bound it exceeds -- the old named-components pins
    // (`3:1.0-5` = `1.0`, `5:1.0-1` = `1.0-1`) covered.
    // Release compares only when both sides name it.
    for (evr, entry, covers) in [
        ("2.0-1", "libfoo1 <= 2.0", true),
        ("2.0-1", "libfoo1 < 2.0", false),
        ("1.0-5", "libfoo1 = 1.0", true),
        ("3:2.0-1", "libfoo1 <= 2.0", false),
        ("1:2.0-1", "libfoo1 < 3.0", false),
        ("3:1.0-5", "libfoo1 = 1.0", false),
        ("0:2.0-1", "libfoo1 <= 2.0", true),
        ("2:1.0-5", "libfoo1 = 2:1.0", true),
        ("3:1.0-1", "libfoo1 = 2:1.0", false),
        ("5:1.0-1", "libfoo1 = 1.0-1", false),
        ("2.0", "libfoo1 = 2.0-1", true),
        ("2.0-1", "libfoo1 = 2.0", true),
        ("1.0-2", "libfoo1 = 1.0-1", false),
        ("1.0-1", "libfoo1 = 1.0-2", false),
        ("2.0-1", "libfoo1 <= 2.0-0", false),
        ("2.0-1", "libfoo1 < 3.0", true),
    ] {
        let mut previous_binary = abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]);
        previous_binary.evr = Some(evr.to_string());
        // Same EVR on the candidate: no version-bump
        // cover, the Obsoletes bound alone decides.
        let mut candidate_binary = abi("libfoo2", &["libfoo.so.2()(64bit)"], &[entry]);
        candidate_binary.evr = Some(evr.to_string());
        let candidate = vec![candidate_binary];
        let outcome = soname_abi_outcome(
            &PreviousAbi::Surface(vec![previous_binary]),
            Some(&candidate),
            &[],
        );
        assert_eq!(
            outcome == CheckOutcome::Pass,
            covers,
            "{entry:?} against previous {evr}: {outcome:?}"
        );
    }
}

#[test]
fn soname_grammar_final_marker_and_symbol_qualified_unversioned() {
    // A stem carrying `.so` keeps its whole name: the
    // final `.so` before qualifiers is the marker.
    for provide in [
        "libfoo.socket.so.1()(64bit)",
        "libfoo.socket.so.1",
        "libfoo.socket.so(V1)(64bit)",
        // Unversioned runtime, symbol-qualified: the
        // symbol version is judged ABI surface.
        "libfoo.so(V1)(64bit)",
        "libfoo.so(V1)",
        "libfoo.so()(64bit)",
        "libfoo.so.1(V1)(64bit)",
    ] {
        assert_eq!(
            judged_soname(provide).as_deref(),
            Some(provide),
            "{provide:?} is a soname"
        );
    }
    for provide in [
        // Bare devel symlink / plugin file, `.so` stem
        // or not.
        "libfoo.so",
        "libfoo.socket.so",
        "libfoo.socket.so.txt",
        "libfoo.so.txt.1",
        "libfoo.so()",
        "libfoo.so(64bit)",
    ] {
        assert_eq!(judged_soname(provide), None, "{provide:?} is no soname");
    }
    // Dropping either shape is a judged removal: the
    // candidate keeping only the unqualified
    // `libfoo.so()(64bit)` does not cover the dropped
    // `libfoo.socket.so.1()(64bit)` or the dropped
    // symbol version `libfoo.so(V1)(64bit)`.
    let previous = vec![abi(
        "libfoo1",
        &["libfoo.socket.so.1()(64bit)", "libfoo.so(V1)(64bit)"],
        &[],
    )];
    let candidate = vec![abi("libfoo1", &["libfoo.so()(64bit)"], &[])];
    let outcome = soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]);
    assert!(
        matches!(&outcome, CheckOutcome::Fail { reason }
            if reason.contains("libfoo.socket.so.1()(64bit)")
                && reason.contains("libfoo.so(V1)(64bit)")),
        "{outcome:?}"
    );
    // The `.so`-stem library still bumps as one stem: a
    // greater suffix under a version update covers.
    let previous = vec![abi_evr(
        "libfoo1",
        &["libfoo.socket.so.1()(64bit)"],
        Some("1.9-1"),
    )];
    let candidate = vec![abi_evr(
        "libfoo1",
        &["libfoo.socket.so.2()(64bit)"],
        Some("2.0-1"),
    )];
    assert_eq!(
        soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
        CheckOutcome::Pass
    );
}

#[test]
fn source_binaries_scan_judges_the_exact_listing() {
    let listing = |names: &[&str]| -> BTreeMap<String, String> {
        names
            .iter()
            .map(|name| {
                (
                    name.to_string(),
                    "d41d8cd98f00b204e9800998ecf8427e".to_string(),
                )
            })
            .collect()
    };
    // Clean sources pass: spec, changes, tarball, patch.
    assert_eq!(
        source_binaries_outcome(
            &listing(&["foo.spec", "foo.changes", "foo-2.0.tar.gz", "fix.patch",]),
            &[]
        ),
        CheckOutcome::Pass
    );
    // Committed and service-generated artifacts fail, named;
    // case and versioned sonames count.
    for name in [
        "libfoo.so",
        "libfoo.so.1.2",
        "libfoo.so.1a",
        "libfoo.dylib.1",
        "libfoo.so.gz",
        "mod.ko.xz",
        "helper.exe.zip",
        "helper.EXE",
        "blob.jar",
        "built.rpm",
        "native.node",
        "pkg.whl",
        "obj.obj",
        "boot.efi",
        "_service:download_files:prebuilt.so",
    ] {
        let outcome = source_binaries_outcome(&listing(&["foo.spec", name]), &[]);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("prebuilt")),
            "{name}: {outcome:?}"
        );
    }
    // Lookalikes pass: a source file merely containing the
    // suffix, and a non-numeric soname tail.
    assert_eq!(
        source_binaries_outcome(
            &listing(&[
                "foo.spec",
                "notes.so.txt",
                "libfoo.so.bak",
                "libfoo.so.1.bak",
            ]),
            &[]
        ),
        CheckOutcome::Pass
    );
    // Exhaustive sweep over the shared tables: every
    // suffix and wrapper production judges fails here,
    // including any future addition to either table.
    assert!(!PREBUILT_BINARY_SUFFIXES.is_empty());
    assert!(!ARTIFACT_WRAPPER_SUFFIXES.is_empty());
    for suffix in PREBUILT_BINARY_SUFFIXES {
        let name = format!("artifact{suffix}");
        assert!(
            matches!(
                source_binaries_outcome(&listing(&["foo.spec", &name]), &[]),
                CheckOutcome::Fail { .. }
            ),
            "{name} must fail"
        );
    }
    for wrapper in ARTIFACT_WRAPPER_SUFFIXES {
        let name = format!("libfoo.so{wrapper}");
        assert!(
            matches!(
                source_binaries_outcome(&listing(&["foo.spec", &name]), &[]),
                CheckOutcome::Fail { .. }
            ),
            "{name} must fail"
        );
    }
    // Independent representatives, not derived from the
    // tables: mixed case through stacked wrappers.
    assert!(matches!(
        source_binaries_outcome(&listing(&["foo.spec", "libfoo.SO.Gz"]), &[]),
        CheckOutcome::Fail { .. }
    ));
    assert!(matches!(
        source_binaries_outcome(&listing(&["foo.spec", "libfoo.so.gz.zip"]), &[]),
        CheckOutcome::Fail { .. }
    ));
    assert!(matches!(
        source_binaries_outcome(&listing(&["foo.spec", "x.cab.gz"]), &[]),
        CheckOutcome::Fail { .. }
    ));
    assert!(matches!(
        source_binaries_outcome(&listing(&["foo.spec", "x.pkg.tar.zst"]), &[]),
        CheckOutcome::Fail { .. }
    ));
    // An empty listing proves nothing, and says so.
    assert!(matches!(
        source_binaries_outcome(&listing(&[]), &[]),
        CheckOutcome::Unknown { reason } if reason.contains("listing is empty")
    ));
    // A link-only listing is not empty: the linked contents
    // are unavailable to scan, and the reason names that
    // instead of the empty-listing reason. An aggregate-only
    // listing judges no source tree either, with its own
    // reason — aggregation metadata is not linked sources.
    for names in [&["_link"][..], &["_link", "_aggregate"][..]] {
        assert!(
            matches!(
                source_binaries_outcome(&listing(names), &[]),
                CheckOutcome::Unknown { reason }
                    if reason.contains("links another package")
                        && !reason.contains("empty")
            ),
            "{names:?} must read Unknown for unavailable linked contents"
        );
    }
    assert!(matches!(
        source_binaries_outcome(&listing(&["_aggregate"]), &[]),
        CheckOutcome::Unknown { reason }
            if reason.contains("only _aggregate/_service metadata")
                && !reason.contains("links another package")
    ));
    // The `_service` definition is metadata, not a judged
    // source: alone (or with an aggregate) it proves no
    // source tree, like aggregate-only; beside clean
    // sources it blocks nothing.
    for names in [
        &["_service"][..],
        &["_service", "_aggregate"][..],
        &["_service:generate:_service"][..],
        &["_service:generate"][..],
    ] {
        assert!(
            matches!(
                source_binaries_outcome(&listing(names), &[]),
                CheckOutcome::Unknown { reason }
                    if reason.contains("only _aggregate/_service metadata")
            ),
            "{names:?} must read Unknown with no source tree to scan"
        );
    }
    assert_eq!(
        source_binaries_outcome(&listing(&["foo.spec", "_service"]), &[]),
        CheckOutcome::Pass
    );
    // A malformed service entry still fails closed when its
    // name is an artifact.
    assert!(matches!(
        source_binaries_outcome(&listing(&["foo.spec", "_service:firmware.bin"]), &[]),
        CheckOutcome::Fail { .. }
    ));
    // Service-generated metadata classifies by its plain
    // name, exactly like the committed namesake: a
    // generated `_link` leaves linked files unjudged, a
    // generated `_aggregate` blocks nothing beside clean
    // sources and proves nothing alone.
    for names in [
        &["foo.spec", "_service:generate:_link"][..],
        &["_service:generate:_link"][..],
    ] {
        assert!(
            matches!(
                source_binaries_outcome(&listing(names), &[]),
                CheckOutcome::Unknown { reason }
                    if reason.contains("links another package")
            ),
            "{names:?} must read Unknown for unavailable linked contents"
        );
    }
    assert!(matches!(
        source_binaries_outcome(
            &listing(&["foo.spec", "_service:generate:_link", "libfoo.so"]),
            &[]
        ),
        CheckOutcome::Fail { .. }
    ));
    assert_eq!(
        source_binaries_outcome(&listing(&["foo.spec", "_service:generate:_aggregate"]), &[]),
        CheckOutcome::Pass
    );
    assert!(matches!(
        source_binaries_outcome(&listing(&["_service:generate:_aggregate"]), &[]),
        CheckOutcome::Unknown { reason }
            if reason.contains("only _aggregate/_service metadata")
    ));
    // Linked files are unjudged: a clean plain listing
    // beside a link reads Unknown, while an artifact in the
    // plain listing still fails. An aggregate beside clean
    // sources passes — the legs agree it is metadata — and
    // beside an artifact still fails.
    assert!(matches!(
        source_binaries_outcome(&listing(&["foo.spec", "_link"]), &[]),
        CheckOutcome::Unknown { reason } if reason.contains("links another package")
    ));
    assert!(matches!(
        source_binaries_outcome(&listing(&["foo.spec", "_link", "libfoo.so"]), &[]),
        CheckOutcome::Fail { .. }
    ));
    assert_eq!(
        source_binaries_outcome(&listing(&["foo.spec", "_aggregate"]), &[]),
        CheckOutcome::Pass
    );
    assert!(matches!(
        source_binaries_outcome(&listing(&["foo.spec", "_aggregate", "libfoo.so"]), &[]),
        CheckOutcome::Fail { .. }
    ));
    // The per-package allowlist exempts the exact name
    // only: the same file without the allowlist fails, a
    // case/lookalike spelling is not exempt, another
    // artifact beside an allowlisted one still fails named,
    // and an allowlisted name that is absent changes
    // nothing. The allowlist never turns an unjudged
    // listing (empty, link-only, metadata-only) into Pass.
    let allow = vec!["firmware.bin".to_string()];
    assert_eq!(
        source_binaries_outcome(&listing(&["foo.spec", "firmware.bin"]), &allow),
        CheckOutcome::Pass
    );
    assert_eq!(
        source_binaries_outcome(&listing(&["firmware.bin"]), &allow),
        CheckOutcome::Pass
    );
    assert!(matches!(
        source_binaries_outcome(&listing(&["foo.spec", "firmware.bin"]), &[]),
        CheckOutcome::Fail { .. }
    ));
    for name in ["Firmware.bin", "firmware.bin.gz", "xfirmware.bin"] {
        assert!(
            matches!(
                source_binaries_outcome(&listing(&["foo.spec", name]), &allow),
                CheckOutcome::Fail { .. }
            ),
            "{name} is not the allowlisted exact name"
        );
    }
    assert!(matches!(
        source_binaries_outcome(
            &listing(&["foo.spec", "firmware.bin", "libfoo.so"]),
            &allow
        ),
        CheckOutcome::Fail { reason }
            if reason.contains("libfoo.so") && !reason.contains("firmware.bin")
    ));
    assert_eq!(
        source_binaries_outcome(&listing(&["foo.spec"]), &allow),
        CheckOutcome::Pass
    );
    for names in [
        &[][..],
        &["_link"][..],
        &["_aggregate"][..],
        &["_service"][..],
        &["_service:generate:_link"][..],
        &["_service:generate:_aggregate"][..],
    ] {
        assert!(
            matches!(
                source_binaries_outcome(&listing(names), &allow),
                CheckOutcome::Unknown { .. }
            ),
            "{names:?} stays Unknown under an allowlist"
        );
    }
}

#[test]
fn daemon_gate_source_binaries_reads_the_allowlist_evidence() {
    // The evidence allowlist reaches the leg: the same
    // listing fails without it and passes with the exact
    // name listed.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("firmware.bin".to_string(), "d".repeat(32));
    let outcome = |allow: &[String]| {
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.source_binaries_allow = allow;
        daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg())
            .into_iter()
            .find(|outcome| outcome.check == GateCheck::SourceBinaries)
            .unwrap()
            .outcome
    };
    assert!(matches!(outcome(&[]), CheckOutcome::Fail { .. }));
    assert_eq!(outcome(&["firmware.bin".to_string()]), CheckOutcome::Pass);
    assert!(matches!(
        outcome(&["other.bin".to_string()]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn listing_metadata_stays_out_of_the_validator_view() {
    // `_aggregate` (like `_link`) is metadata, not a stray
    // source file: the effective package the validators
    // judge carries neither name.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("_aggregate".to_string(), "d".repeat(32));
    listing.insert("_link".to_string(), "e".repeat(32));
    // Service-generated metadata classifies by its plain
    // name too; the `_service` definition itself stays in
    // so generated-source resolution can see it.
    listing.insert("_service:generate:_aggregate".to_string(), "f".repeat(32));
    listing.insert("_service:generate:_link".to_string(), "0".repeat(32));
    listing.insert("_service".to_string(), "1".repeat(32));
    let package = listing_package(&listing, &local, None);
    let names = package.names();
    assert!(!names.contains(&"_aggregate"), "{names:?}");
    assert!(!names.contains(&"_link"), "{names:?}");
    assert!(names.contains(&"_service"), "{names:?}");
    assert!(names.contains(&"foo.spec"), "{names:?}");
    assert!(unread_text_files(&listing, &local).is_empty());
}

#[test]
fn green_run_records_proven_rpms_subrecord() {
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &crate::target::Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    let run = evaluate_gate(all_pass());
    assert_eq!(
        record_gate_run(&mut entry, gate_files(), &run),
        GateRecord::Stamped
    );
    let rpms = entry
        .gate_stamp
        .as_ref()
        .unwrap()
        .rpms
        .as_ref()
        .expect("proven source-binaries pass records the RPM sub-record");
    assert_eq!(rpms.provenance, EvidenceProvenance::Proven);
    assert_eq!(rpms.dir, "daemon-branch-listing");
    // An attested pass records nothing: only the daemon's
    // own proven scan stands behind the sub-record.
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &crate::target::Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    let mut results = all_pass();
    for result in &mut results {
        if result.check == GateCheck::SourceBinaries {
            result.provenance = EvidenceProvenance::Attested;
        }
    }
    let run = evaluate_gate(results);
    assert_eq!(
        record_gate_run(&mut entry, gate_files(), &run),
        GateRecord::Stamped
    );
    assert!(entry.gate_stamp.as_ref().unwrap().rpms.is_none());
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
fn record_green_stamps_red_drops_unjudged_leaves() {
    use crate::queue::QueueEntry;
    use crate::queue::UpdateKind;
    use crate::target::Target;
    use crate::worker::OcrVerdict;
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
    // The recorded verdict binds the stamped tree, so a red
    // run that drops the stamp drops the verdict with it.
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    entry.ocr_verdict = Some(
        OcrVerdict::go(
            tree,
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("grader names the OCR run"),
    );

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
    assert!(entry.ocr_verdict.is_some());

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
    assert!(entry.ocr_verdict.is_none());
}

fn changelog_fixture_dir(name: &str) -> std::path::PathBuf {
    crate::test_support::test_tmp_fixture_dir(&format!("freshcrab-gate-{name}"))
        .expect("fixture dir")
}

fn write_fixture(dir: &std::path::Path, name: &str, content: &str) {
    std::fs::write(dir.join(name), content).expect("fixture file");
}

fn validate_options() -> ValidateOptions<'static> {
    ValidateOptions {
        entries: 1,
        ..Default::default()
    }
}

/// Options with every skippable rule judged: releases fetched
/// and the submitter identity resolved, so a clean tree reads
/// Pass instead of Note.
fn validate_options_full() -> ValidateOptions<'static> {
    ValidateOptions {
        entries: 1,
        releases: Some(geectl::changelog::UpstreamReleases::Fetched {
            releases: vec![geectl::changelog::Release {
                version: "1.1".to_string(),
                tag: "1.1".to_string(),
                date: None,
                flagged: false,
                object: false,
            }],
            tag_prefix: None,
        }),
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        // A clock after the fixture entry (6 Dec 2026), so
        // future-entry-date judges instead of skipping.
        now: Some(1_798_243_200),
        ..Default::default()
    }
}

fn target_spec() -> &'static str {
    "Name:           foo\n\
     Version:        1.0\n\
     Release:        0\n\
     Summary:        Foo test package\n\
     License:        MIT\n\
     Source0:        foo-1.0.tar.gz\n\
     \n\
     %description\n\
     Foo test package.\n\
     \n\
     %changelog\n"
}

fn target_changes() -> &'static str {
    "-------------------------------------------------------------------\n\
     Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
     \n\
     - Update to 1.0.\n"
}

fn local_spec() -> &'static str {
    "Name:           foo\n\
     Version:        1.1\n\
     Release:        0\n\
     Summary:        Foo test package\n\
     License:        MIT\n\
     Source0:        foo-1.1.tar.gz\n\
     Patch0:         foo-crash.patch\n\
     \n\
     %description\n\
     Foo test package.\n\
     \n\
     %changelog\n"
}

fn local_changes(patch_mentioned: bool) -> String {
    let patch_line = if patch_mentioned {
        "Fix the crash when opening an empty file (foo-crash.patch)."
    } else {
        "Fix the crash when opening an empty file."
    };
    format!(
        "-------------------------------------------------------------------\n\
         Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
         \n\
         - Update to 1.1.\n  * {patch_line}\n\
         \n\
         -------------------------------------------------------------------\n\
         Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
         \n\
         - Update to 1.0.\n"
    )
}

fn changelog_pair(patch_mentioned: bool) -> (std::path::PathBuf, std::path::PathBuf) {
    let target_dir = changelog_fixture_dir("target");
    write_fixture(&target_dir, "foo.spec", target_spec());
    write_fixture(&target_dir, "foo.changes", target_changes());
    let local_dir = changelog_fixture_dir("local");
    write_fixture(&local_dir, "foo.spec", local_spec());
    write_fixture(&local_dir, "foo.changes", &local_changes(patch_mentioned));
    write_fixture(
        &local_dir,
        "foo-crash.patch",
        "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-foo\n+bar\n",
    );
    (local_dir, target_dir)
}

#[test]
fn validate_changelog_passes_a_clean_tree_with_a_mentioned_patch() {
    let (local_dir, target_dir) = changelog_pair(true);
    let target =
        ChangelogTarget::Snapshot(PackageSnapshot::from_dir(&target_dir).expect("target snapshot"));
    assert_eq!(
        validate_changelog(&local_dir, &target, validate_options_full()),
        CheckOutcome::Pass
    );
    let _ = std::fs::remove_dir_all(&local_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

#[test]
fn validate_changelog_notes_a_clean_tree_with_skipped_rules() {
    // No releases fetched, no identity resolved: the leaf
    // skips those rules, so the check reads Note —
    // unjudged — naming the skipped rules, never a bare Pass.
    let (local_dir, target_dir) = changelog_pair(true);
    let target =
        ChangelogTarget::Snapshot(PackageSnapshot::from_dir(&target_dir).expect("target snapshot"));
    match validate_changelog(&local_dir, &target, validate_options()) {
        CheckOutcome::Note { detail } => {
            assert!(
                detail.contains("upstream-releases"),
                "note names the skipped releases rule: {detail}"
            );
            assert!(
                detail.contains("entry-author-matches-submitter"),
                "note names the skipped identity rule: {detail}"
            );
        }
        other => panic!("expected Note on the skipped rules, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&local_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

#[test]
fn validate_changelog_snapshots_passes_when_only_upstream_releases_skips() {
    // The one documented skip: the daemon cannot fetch the
    // upstream release list, so upstream-releases alone reads
    // Pass — the plan carries the confirmed version, not the
    // list.
    let (local_dir, target_dir) = changelog_pair(true);
    let local = PackageSnapshot::from_dir(&local_dir).expect("local snapshot");
    let target = PackageSnapshot::from_dir(&target_dir).expect("target snapshot");
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default()
        ),
        CheckOutcome::Pass
    );
    let _ = std::fs::remove_dir_all(&local_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

#[test]
fn validate_changelog_snapshots_passes_planned_version_spelling_variant() {
    // Planned 1.1.0 and spec 1.1 name one release.
    let (local_dir, target_dir) = changelog_pair(true);
    let local = PackageSnapshot::from_dir(&local_dir).expect("local snapshot");
    let target = PackageSnapshot::from_dir(&target_dir).expect("target snapshot");
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1.0",
            "foo.spec",
            &ExpectedRefs::default()
        ),
        CheckOutcome::Pass
    );
    let _ = std::fs::remove_dir_all(&local_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

#[test]
fn validate_changelog_snapshots_notes_upstream_releases_skip_on_version_mismatch() {
    // Only upstream-releases skips, but the local spec carries
    // 1.1 against a planned 2.0: the tree was never confirmed
    // against the release list, so the skip reads Note, never
    // Pass.
    let (local_dir, target_dir) = changelog_pair(true);
    let local = PackageSnapshot::from_dir(&local_dir).expect("local snapshot");
    let target = PackageSnapshot::from_dir(&target_dir).expect("target snapshot");
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &options,
        "2.0",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Note { detail } => {
            assert!(
                detail.contains("upstream-releases"),
                "note names the skipped releases rule: {detail}"
            );
        }
        other => panic!("expected Note on the version mismatch, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&local_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

#[test]
fn validate_changelog_snapshots_notes_other_skipped_rules() {
    // Default options skip entry-author-matches-submitter too:
    // unjudged, so the check reads Note naming it, never Pass.
    let (local_dir, target_dir) = changelog_pair(true);
    let local = PackageSnapshot::from_dir(&local_dir).expect("local snapshot");
    let target = PackageSnapshot::from_dir(&target_dir).expect("target snapshot");
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &validate_options(),
        "1.1",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Note { detail } => {
            assert!(
                detail.contains("entry-author-matches-submitter"),
                "note names the skipped identity rule: {detail}"
            );
        }
        other => panic!("expected Note on the skipped rules, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&local_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

#[test]
fn validate_changelog_snapshots_passes_a_fully_judged_tree() {
    let (local_dir, target_dir) = changelog_pair(true);
    let local = PackageSnapshot::from_dir(&local_dir).expect("local snapshot");
    let target = PackageSnapshot::from_dir(&target_dir).expect("target snapshot");
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &validate_options_full(),
            "1.1",
            "foo.spec",
            &ExpectedRefs::default()
        ),
        CheckOutcome::Pass
    );
    let _ = std::fs::remove_dir_all(&local_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

/// A `.changes` pair whose frozen history carries a defect the
/// submission did not introduce: two tail entries sharing the
/// identical timestamp, so the entry-sequence rule fires on the
/// tail in an unscoped run. The target carries the same tail;
/// the local tree adds one well-formed head entry over it.
/// `broken_new_separator` shortens the new entry's separator
/// instead, so the new entry itself carries a defect.
fn frozen_history_pair(broken_new_separator: bool) -> (PackageSnapshot, PackageSnapshot) {
    let sep = "-".repeat(67);
    let tail = format!(
        "{sep}\n\
         Mon Dec 21 00:00:00 UTC 2009 - Guido Berhoerster <guido+opensuse.org@berhoerster.name>\n\
         \n\
         - Fix something old.\n\
         \n\
         {sep}\n\
         Mon Dec 21 00:00:00 UTC 2009 - Guido Berhoerster <guido+opensuse.org@berhoerster.name>\n\
         \n\
         - Fix something older.\n"
    );
    let new_sep = if broken_new_separator {
        "-".repeat(60)
    } else {
        sep.clone()
    };
    let local_changes = format!(
        "{new_sep}\n\
         Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
         \n\
         - Update to 1.1.\n  * Fix the crash when opening an empty file.\n\
         \n\
         {tail}"
    );
    let spec = |version: &str| {
        format!(
            "Name:           foo\n\
             Version:        {version}\n\
             Release:        0\n\
             Summary:        Foo test package\n\
             License:        MIT\n\
             Source0:        foo-{version}.tar.gz\n\
             \n\
             %description\n\
             Foo test package.\n\
             \n\
             %changelog\n"
        )
    };
    let mut local_files = BTreeMap::new();
    local_files.insert("foo.spec".to_string(), spec("1.1"));
    local_files.insert("foo.changes".to_string(), local_changes);
    let mut target_files = BTreeMap::new();
    target_files.insert("foo.spec".to_string(), spec("1.0"));
    target_files.insert("foo.changes".to_string(), tail);
    (
        PackageSnapshot {
            files: local_files,
            ..Default::default()
        },
        PackageSnapshot {
            files: target_files,
            ..Default::default()
        },
    )
}

/// One `.changes` entry in the insertion-only fixtures.
fn history_entry(header: &str, body: &str) -> String {
    format!("{}\n{header}\n\n{body}\n", "-".repeat(67))
}

/// A snapshot pair for the insertion-only history cases: the
/// local spec carries 1.1, the target 1.0, and the two
/// `.changes` texts are the case under judgement.
fn history_pair(
    local_changes: String,
    target_changes: String,
) -> (PackageSnapshot, PackageSnapshot) {
    let spec = |version: &str| {
        format!(
            "Name:           foo\n\
             Version:        {version}\n\
             Release:        0\n\
             Summary:        Foo test package\n\
             License:        MIT\n\
             Source0:        foo-{version}.tar.gz\n\
             \n\
             %description\n\
             Foo test package.\n\
             \n\
             %changelog\n"
        )
    };
    let snapshot = |version: &str, changes: String| PackageSnapshot {
        files: BTreeMap::from([
            ("foo.spec".to_string(), spec(version)),
            ("foo.changes".to_string(), changes),
        ]),
        ..Default::default()
    };
    (
        snapshot("1.1", local_changes),
        snapshot("1.0", target_changes),
    )
}

fn insertion_only_outcome(local_changes: String, target_changes: String) -> CheckOutcome {
    let (local, target) = history_pair(local_changes, target_changes);
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    validate_changelog_snapshots(
        &local,
        Some(&target),
        &options,
        "1.1",
        "foo.spec",
        &ExpectedRefs::default(),
    )
}

#[test]
fn validate_changelog_snapshots_passes_an_insertion_only_prepend() {
    // The ordinary filing shape: one new entry over the
    // target history, byte-identical below it.
    let old = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.0.\n  * Fix the crash when opening an empty file.",
    );
    let older = history_entry(
        "Mon Nov  2 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 0.9.",
    );
    let new = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
    );
    assert_eq!(
        insertion_only_outcome(format!("{new}\n{old}\n{older}"), format!("{old}\n{older}"),),
        CheckOutcome::Pass
    );
}

#[test]
fn validate_changelog_snapshots_refuses_an_edited_older_entry() {
    // Insertion-only history, proven through the pinned
    // geectl leaf: rewriting the body of an entry the target
    // already carries refuses, even under a clean new entry.
    let old = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.0.\n  * Fix the crash when opening an empty file.",
    );
    let edited = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.0.\n  * Fix a different crash entirely.",
    );
    let new = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
    );
    match insertion_only_outcome(format!("{new}\n{edited}"), old) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("changes-file-format"),
                "fail names the format rule: {reason}"
            );
            assert!(
                reason.contains("never alter a previous entry"),
                "fail names the insertion-only rule: {reason}"
            );
        }
        other => panic!("expected Fail on the edited older entry, got {other:?}"),
    }
}

#[test]
fn validate_changelog_snapshots_refuses_a_reheaded_older_entry() {
    // The same body under a new header is a rewritten entry,
    // not a surviving one.
    let body = "- Update to 1.0.\n  * Fix the crash when opening an empty file.";
    let old = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        body,
    );
    let reheaded = history_entry(
        "Sat Dec  5 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        body,
    );
    let new = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
    );
    match insertion_only_outcome(format!("{new}\n{reheaded}"), old) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("never alter a previous entry"),
                "fail names the insertion-only rule: {reason}"
            );
        }
        other => panic!("expected Fail on the re-headed older entry, got {other:?}"),
    }
}

#[test]
fn validate_changelog_snapshots_refuses_a_removed_older_entry() {
    // Dropping a middle entry under a clean new entry (the
    // tail survives byte-identical), and shrinking the file
    // outright, both refuse.
    let old = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.0.\n  * Fix the crash when opening an empty file.",
    );
    let older = history_entry(
        "Mon Nov  2 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 0.9.",
    );
    let tail = history_entry(
        "Mon Oct  5 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 0.8.",
    );
    let new = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
    );
    match insertion_only_outcome(
        format!("{new}\n{old}\n{tail}"),
        format!("{old}\n{older}\n{tail}"),
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("an older entry was removed"),
                "fail names the removal: {reason}"
            );
        }
        other => panic!("expected Fail on the removed older entry, got {other:?}"),
    }
    match insertion_only_outcome(new, format!("{old}\n{older}")) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("entries removed vs the target"),
                "fail names the entry-count shrink: {reason}"
            );
        }
        other => panic!("expected Fail on the shrunken history, got {other:?}"),
    }
}

#[test]
fn validate_changelog_snapshots_refuses_an_unmentioned_patch_removal() {
    // Changes-guard delta: a patch the target carries and the
    // submission drops must be named in a new entry, exactly
    // like an added patch.
    let old = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.0.",
    );
    let new = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
    );
    let (mut local, mut target) = history_pair(format!("{new}\n{old}"), old.clone());
    target.files.insert(
        "foo-crash.patch".to_string(),
        "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-foo\n+bar\n".to_string(),
    );
    if let Some(spec) = target.files.get_mut("foo.spec") {
        *spec = spec.replace(
            "Source0:        foo-1.0.tar.gz\n",
            "Source0:        foo-1.0.tar.gz\nPatch0:         foo-crash.patch\n",
        );
    }
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &options,
        "1.1",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("patches-mentioned-in-changelog"),
                "fail names the patch-mention rule: {reason}"
            );
            assert!(
                reason.contains("foo-crash.patch"),
                "fail names the dropped patch: {reason}"
            );
        }
        other => panic!("expected Fail on unmentioned patch removal, got {other:?}"),
    }
    // Mentioning the dropped patch in the new entry passes.
    let mentioned = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Drop foo-crash.patch, fixed upstream.",
    );
    local
        .files
        .insert("foo.changes".to_string(), format!("{mentioned}\n{old}"));
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn validate_changelog_snapshots_refuses_a_deleted_issue_tag() {
    // Changes-guard delta: deleting a boo# tag from an entry
    // the target already carries is a history rewrite and
    // refuses, even under a clean new entry.
    let old = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.0.\n  * Fix the crash (boo#1234567).",
    );
    let stripped = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.0.\n  * Fix the crash.",
    );
    let new = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
    );
    match insertion_only_outcome(format!("{new}\n{stripped}"), old) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("never alter a previous entry"),
                "fail names the insertion-only rule: {reason}"
            );
        }
        other => panic!("expected Fail on deleted issue tag, got {other:?}"),
    }
}

#[test]
fn validate_changelog_snapshots_refuses_a_missing_expected_issue_tag() {
    // Changes-guard delta: a tag the submission claims
    // (expected refs) must appear in a new entry; a mention
    // in older history does not satisfy it.
    let old = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.0.\n  * Fix the crash (boo#1234567).",
    );
    let new = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
    );
    let (local, target) = history_pair(format!("{new}\n{old}"), old);
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    let bugs: std::collections::BTreeSet<String> =
        ["boo#1234567".to_string()].into_iter().collect();
    let expected = ExpectedRefs {
        cves: None,
        bugs: Some(&bugs),
    };
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &options,
        "1.1",
        "foo.spec",
        &expected,
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("1234567"),
                "fail names the missing tag: {reason}"
            );
        }
        other => panic!("expected Fail on missing expected tag, got {other:?}"),
    }
    // Mentioning the claimed tag in the new entry passes.
    let mentioned = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash (boo#1234567).",
    );
    let (local, target) = history_pair(
        format!(
            "{mentioned}\n{}",
            history_entry(
                "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
                "- Update to 1.0.\n  * Fix the crash (boo#1234567).",
            )
        ),
        history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.\n  * Fix the crash (boo#1234567).",
        ),
    );
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &expected,
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn validate_changelog_snapshots_without_target_is_unjudged() {
    // Targetless (Gitea arm): the patch/history delta cannot
    // be judged, so a clean-looking tree reads Note, never
    // Pass.
    let new = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
    );
    let (local, _target) = history_pair(new.clone(), new);
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    match validate_changelog_snapshots(
        &local,
        None,
        &options,
        "1.1",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Note { detail } => {
            assert!(
                detail.contains("patches-mentioned-in-changelog"),
                "note names the unjudged patch delta: {detail}"
            );
        }
        other => panic!("expected Note without target, got {other:?}"),
    }
}

#[test]
fn validate_changelog_snapshots_refuses_an_unmentioned_patch_addition() {
    // Daemon-path patch-add leg, mirroring removal: scoped
    // snapshot report, both arms.
    let old = history_entry(
        "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.0.",
    );
    let new = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
    );
    let (mut local, target) = history_pair(format!("{new}\n{old}"), old.clone());
    local.files.insert(
        "foo-crash.patch".to_string(),
        "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-foo\n+bar\n".to_string(),
    );
    if let Some(spec) = local.files.get_mut("foo.spec") {
        *spec = spec.replace(
            "Source0:        foo-1.1.tar.gz\n",
            "Source0:        foo-1.1.tar.gz\nPatch0:         foo-crash.patch\n",
        );
    }
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &options,
        "1.1",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Fail { reason } => assert!(
            reason.contains("patches-mentioned-in-changelog") && reason.contains("foo-crash.patch"),
            "fail names rule and patch: {reason}"
        ),
        other => panic!("expected Fail on unmentioned patch addition, got {other:?}"),
    }
    let mentioned = history_entry(
        "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
        "- Update to 1.1.\n  * Fix the crash (foo-crash.patch).",
    );
    local
        .files
        .insert("foo.changes".to_string(), format!("{mentioned}\n{old}"));
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn validate_changelog_snapshots_passes_frozen_history_entry_sequence() {
    // tmux: the branch adds one entry over a tail whose two
    // 2009 entries share a timestamp. Unscoped, the
    // entry-sequence finding on the frozen tail refuses;
    // scoped to the submission, the tail is not the
    // submission's, so the check passes (only
    // upstream-releases skips, whitelisted by the version
    // match).
    let (local, target) = frozen_history_pair(false);
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default()
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn validate_changelog_snapshots_still_refuses_a_defect_in_the_new_entry() {
    // Scoping is not a blanket pass: a format defect in the
    // added entry itself still refuses.
    let (local, target) = frozen_history_pair(true);
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &options,
        "1.1",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("changes-file-format"),
                "fail names the format rule: {reason}"
            );
        }
        other => panic!("expected Fail on the new entry's separator, got {other:?}"),
    }
}

/// A `.changes` pair with two new entries over a clean tail:
/// the local tree adds two well-formed entries over the
/// target's one entry, except `broken_second_separator`
/// shortens the second new entry's separator instead, so only
/// the second submitted entry carries a defect.
fn two_new_entries_pair(broken_second_separator: bool) -> (PackageSnapshot, PackageSnapshot) {
    let sep = "-".repeat(67);
    let tail = format!(
        "{sep}\n\
         Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
         \n\
         - Update to 1.0.\n"
    );
    let second_sep = if broken_second_separator {
        "-".repeat(60)
    } else {
        sep.clone()
    };
    let local_changes = format!(
        "{sep}\n\
         Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
         \n\
         - Update to 1.1.\n  * Fix the crash when opening an empty file.\n\
         \n\
         {second_sep}\n\
         Sat Dec  5 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
         \n\
         - Update to 1.1.\n  * Fix the crash when opening a second file.\n\
         \n\
         {tail}"
    );
    let spec = |version: &str| {
        format!(
            "Name:           foo\n\
             Version:        {version}\n\
             Release:        0\n\
             Summary:        Foo test package\n\
             License:        MIT\n\
             Source0:        foo-{version}.tar.gz\n\
             \n\
             %description\n\
             Foo test package.\n\
             \n\
             %changelog\n"
        )
    };
    let mut local_files = BTreeMap::new();
    local_files.insert("foo.spec".to_string(), spec("1.1"));
    local_files.insert("foo.changes".to_string(), local_changes);
    let mut target_files = BTreeMap::new();
    target_files.insert("foo.spec".to_string(), spec("1.0"));
    target_files.insert("foo.changes".to_string(), tail);
    (
        PackageSnapshot {
            files: local_files,
            ..Default::default()
        },
        PackageSnapshot {
            files: target_files,
            ..Default::default()
        },
    )
}

#[test]
fn validate_changelog_snapshots_refuses_a_format_defect_in_the_second_new_entry() {
    // entries=2, two submitted entries, no target (a new
    // package / the Gitea arm): the caller's entry count
    // rides into the scoped run, so a malformed separator
    // confined to the second entry refuses. The assertion
    // names the separator defect itself: with a target the
    // run would refuse the same fixture on the entry count
    // instead, which would pass this test for the wrong
    // reason.
    let (local, _target) = two_new_entries_pair(true);
    let options = ValidateOptions {
        entries: 2,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    match validate_changelog_snapshots(
        &local,
        None,
        &options,
        "1.1",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("separator is 60 dashes"),
                "fail names the second entry's separator defect: {reason}"
            );
        }
        other => panic!("expected Fail on the second entry's separator, got {other:?}"),
    }
}

#[test]
fn validate_changelog_snapshots_passes_two_clean_new_entries() {
    // The same two-entry submission with both separators
    // well-formed passes under entries=2.
    let (local, target) = two_new_entries_pair(false);
    let options = ValidateOptions {
        entries: 2,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default()
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn validate_changelog_snapshots_honors_a_caller_allowed_downgrade() {
    // A downgrade the caller allows on a recorded decision
    // is skipped by the scoped run and by this leg's
    // downgrade judgement, never refused a second time.
    // Deferral alone does not pass here: this leg is the
    // version-validator consumer the report defers to, so
    // a deferred-but-unallowed downgrade still fails.
    let (local, target) = release_pair(
        "1.0",
        "1.1",
        "- Update to 1.0.\n  * Fix the crash when opening an empty file.\n",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.\n",
    );
    for (downgrade_allowed, downgrade_deferred, passes) in
        [(true, false, true), (false, true, false)]
    {
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            downgrade_allowed,
            downgrade_deferred,
            ..Default::default()
        };
        let outcome = validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.0",
            "foo.spec",
            &ExpectedRefs::default(),
        );
        assert_eq!(
            outcome == CheckOutcome::Pass,
            passes,
            "allowed={downgrade_allowed} deferred={downgrade_deferred}: {outcome:?}"
        );
    }
}

#[test]
fn validate_changelog_snapshots_fails_when_the_rewritten_entry_drops_a_claimed_cve() {
    // The snapshot checks received no claimed CVEs, so a rewritten
    // branch entry missing one claimed id passed even when the
    // older history still contained it. The expected-refs
    // completeness half judges the submission's newest entry
    // only — a mention in frozen history never satisfies it.
    let (local, target) = release_pair(
        "1.1",
        "1.0",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.\n",
        "- Update to 1.0.\n  * Fix CVE-2026-12345.\n",
    );
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    let expected_cves: BTreeSet<String> = ["CVE-2026-12345".to_string()].into_iter().collect();
    let expected = ExpectedRefs {
        cves: Some(&expected_cves),
        bugs: None,
    };
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &options,
        "1.1",
        "foo.spec",
        &expected,
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("do not mention expected CVE-2026-12345"),
                "fail names the missing claimed CVE: {reason}"
            );
        }
        other => panic!("expected Fail on the dropped claimed CVE, got {other:?}"),
    }
}

#[test]
fn validate_changelog_snapshots_passes_when_the_rewritten_entry_names_the_claimed_cve() {
    // The same submission with the claimed CVE cited in the
    // rewritten entry passes: the completeness half is
    // satisfied by the submission's own entry.
    let (local, target) = release_pair(
        "1.1",
        "1.0",
        "- Update to 1.1.\n  * Fix CVE-2026-12345.\n",
        "- Update to 1.0.\n  * Fix the crash when opening an empty file.\n",
    );
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    let expected_cves: BTreeSet<String> = ["CVE-2026-12345".to_string()].into_iter().collect();
    let expected = ExpectedRefs {
        cves: Some(&expected_cves),
        bugs: None,
    };
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &expected,
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn validate_changelog_snapshots_fails_a_claimed_cve_only_in_history_without_a_target() {
    // The Gitea arm with no base `.changes` reads targetless:
    // a claimed CVE mentioned only in an older entry still
    // refuses — the searched set is the newest entry, never
    // the whole history.
    let (local, _target) = release_pair(
        "1.1",
        "1.0",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.\n",
        "- Update to 1.0.\n  * Fix CVE-2026-12345.\n",
    );
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    let expected_cves: BTreeSet<String> = ["CVE-2026-12345".to_string()].into_iter().collect();
    let expected = ExpectedRefs {
        cves: Some(&expected_cves),
        bugs: None,
    };
    match validate_changelog_snapshots(&local, None, &options, "1.1", "foo.spec", &expected) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("do not mention expected CVE-2026-12345"),
                "fail names the missing claimed CVE: {reason}"
            );
        }
        other => panic!("expected Fail on the history-only CVE, got {other:?}"),
    }
}

/// A `.changes` pair for the upstream-releases sub-cases the
/// scoped validator judges with no release list: the target
/// carries one entry over `target_version`, the local tree
/// adds one well-formed head entry over it. The local spec
/// carries `local_version`.
fn release_pair(
    local_version: &str,
    target_version: &str,
    new_body: &str,
    target_body: &str,
) -> (PackageSnapshot, PackageSnapshot) {
    let sep = "-".repeat(67);
    // The body carries its own trailing newline: a second
    // one would leave a trailing blank line at end of file,
    // a format finding outside the submission's scope.
    let target_changes = format!(
        "{sep}\n\
         Mon Dec 21 00:00:00 UTC 2009 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
         \n\
         {target_body}"
    );
    let local_changes = format!(
        "{sep}\n\
         Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
         \n\
         {new_body}\n\
         \n\
         {target_changes}"
    );
    let spec = |version: &str| {
        format!(
            "Name:           foo\n\
             Version:        {version}\n\
             Release:        0\n\
             Summary:        Foo test package\n\
             License:        MIT\n\
             Source0:        foo-{version}.tar.gz\n\
             \n\
             %description\n\
             Foo test package.\n\
             \n\
             %changelog\n"
        )
    };
    let mut local_files = BTreeMap::new();
    local_files.insert("foo.spec".to_string(), spec(local_version));
    local_files.insert("foo.changes".to_string(), local_changes);
    let mut target_files = BTreeMap::new();
    target_files.insert("foo.spec".to_string(), spec(target_version));
    target_files.insert("foo.changes".to_string(), target_changes);
    (
        PackageSnapshot {
            files: local_files,
            ..Default::default()
        },
        PackageSnapshot {
            files: target_files,
            ..Default::default()
        },
    )
}

#[test]
fn validate_changelog_snapshots_counts_a_downgrade_once() {
    // The scoped run defers the downgrade to the version
    // validator, and this leg judges it through the
    // consumer policy: one defect, one finding, under
    // version-downgrade — never the deferred skip read
    // as a Pass.
    let (local, target) = release_pair(
        "1.0",
        "1.1",
        "- Update to 1.0.\n  * Fix the crash when opening an empty file.\n",
        "- Update to 1.1.\n  * Fix the crash when opening an empty file.\n",
    );
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &options,
        "1.0",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.starts_with("version-downgrade (1 finding):"),
                "one defect, one finding: {reason}"
            );
        }
        other => panic!("expected Fail on the downgrade, got {other:?}"),
    }
}

#[test]
fn validate_changelog_snapshots_counts_a_repeated_version_once() {
    // Same shape for REPEATED: the new entries describe 1.0
    // and the target's .changes already does, so the scoped
    // run fires it once with no release list.
    let (local, target) = release_pair(
        "1.1",
        "1.0",
        "- 1.0: fix the crash.\n",
        "- 1.0: first upload.\n",
    );
    let options = ValidateOptions {
        entries: 1,
        expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
        ..Default::default()
    };
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &options,
        "1.1",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.starts_with("upstream-releases (1 finding):"),
                "one defect, one finding: {reason}"
            );
        }
        other => panic!("expected Fail on the repeated version, got {other:?}"),
    }
}

#[test]
fn validate_changelog_fails_an_unmentioned_patch() {
    let (local_dir, target_dir) = changelog_pair(false);
    let target =
        ChangelogTarget::Snapshot(PackageSnapshot::from_dir(&target_dir).expect("target snapshot"));
    match validate_changelog(&local_dir, &target, validate_options()) {
        CheckOutcome::Fail { reason } => {
            // V4 is the only finding: the reason names the
            // rule and the count, so a second rule firing on
            // this fixture would fail the test, not hide
            // behind the V4 mention.
            assert!(
                reason.starts_with("patches-mentioned-in-changelog (1 finding):"),
                "V4 is the only finding: {reason}"
            );
            // The skipped rules are named too, sorted like the
            // Note detail: the fixture supplies neither releases
            // nor an identity, and no clock, so all three skip.
            assert!(
                reason.contains(
                    "; skipped entry-author-matches-submitter, future-entry-date, upstream-releases"
                ),
                "Fail names the skipped rules: {reason}"
            );
        }
        other => panic!("expected Fail on the unmentioned patch, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&local_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

#[test]
fn validate_changelog_is_unknown_without_a_target() {
    // No target means the V4 rule cannot be judged: the leaf
    // would pass with the target-relative rules skipped, so
    // the check reads UNKNOWN here instead — never
    // targetless-green.
    let (local_dir, target_dir) = changelog_pair(true);
    let target = ChangelogTarget::Unresolved {
        reason: "no OBS target resolves for this tree".to_string(),
    };
    match validate_changelog(&local_dir, &target, validate_options()) {
        CheckOutcome::Unknown { reason } => {
            assert!(
                reason.contains("no resolvable changelog target"),
                "unknown names the missing target: {reason}"
            );
        }
        other => panic!("expected Unknown without a target, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&local_dir);
    let _ = std::fs::remove_dir_all(&target_dir);
}

#[test]
fn validate_changelog_is_unknown_for_an_unreadable_directory() {
    let missing = crate::test_support::test_tmp_root()
        .join(format!("freshcrab-gate-missing-{}", std::process::id()));
    // The test proves the unreadable case only when the
    // directory is actually absent: a leftover from an
    // earlier run would make from_dir succeed.
    let _ = std::fs::remove_dir_all(&missing);
    assert!(!missing.exists(), "missing fixture dir must not exist");
    let target = ChangelogTarget::Snapshot(PackageSnapshot::default());
    match validate_changelog(&missing, &target, validate_options()) {
        CheckOutcome::Unknown { reason } => {
            assert!(
                reason.contains("cannot read the package directory"),
                "unknown names the unreadable directory: {reason}"
            );
        }
        other => panic!("expected Unknown for an unreadable directory, got {other:?}"),
    }
}

#[test]
fn pool_route_opens_updates_or_refuses() {
    let base = PoolGateInput {
        tree: "abc123".to_string(),
        base: "leap-16.0".to_string(),
        build_green: true,
        review_pass: true,
        provenance: EvidenceProvenance::Attested,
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
fn pool_refusal_strings_are_pinned() {
    // The refusal strings are what the gate reports to a
    // human; pin every one so a reword is a deliberate edit.
    let cases = [
        (PoolRefusal::DirtyWorktree, "dirty worktree"),
        (PoolRefusal::DetachedHead, "detached HEAD"),
        (PoolRefusal::UnsmudgedLfs, "unsmudged LFS"),
        (PoolRefusal::CloneUnderTmp, "clone under /tmp"),
        (
            PoolRefusal::HeadNotOnBase,
            "HEAD not on top of origin/<base>",
        ),
        (
            PoolRefusal::HeadStackedOnMultiplePrs,
            "HEAD stacked on more than one of your open PRs",
        ),
        (
            PoolRefusal::HostArchNotBuilt,
            "host arch the PR project does not build",
        ),
        (
            PoolRefusal::OtherOpenPrOnBase,
            "someone else's open PR on the base",
        ),
        (
            PoolRefusal::TwoOwnOpenPrs,
            "two of your open PRs on the base",
        ),
    ];
    for (refusal, text) in cases {
        assert_eq!(refusal.as_str(), text);
    }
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
        provenance: EvidenceProvenance::Attested,
        own_open_pr_on_base: false,
        refusals: vec![],
    };
    assert_eq!(input.stamp_key(), "abc123-leap-16.0");
}

fn test_queue() -> Queue {
    // A process-wide counter (not just the clock) makes the
    // path unique: parallel tests can otherwise share a
    // nanosecond and collide on the same queue file.
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = format!(
        "{}/freshcrab-gate-test-queue-{}-{n}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id()
    );
    Queue::open(&path).expect("test queue")
}

fn stamped_entry() -> QueueEntry {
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
    assert!(entry.record_gate_green_stamped(
        gate_files(),
        crate::provenance::EvidenceProvenance::Attested,
        crate::test_support::attested_gate_checks()
    ));
    entry
}

fn stamp_tree(entry: &QueueEntry) -> String {
    entry
        .gate_stamp
        .as_ref()
        .expect("stamped entry")
        .tree
        .clone()
}

#[test]
fn pool_gate_input_is_none_without_a_stamp() {
    use crate::queue::UpdateKind;
    use crate::target::Target;
    let queue = test_queue();
    let entry = QueueEntry::new(
        "foo",
        "1.0",
        "1.1",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    assert!(pool_gate_input(&queue, &entry, "slfo-1.2", false).is_none());
}

#[test]
fn pool_gate_input_is_none_without_a_pool_stamp() {
    // A gate stamp alone proves nothing for the route: the
    // verdicts come from the pool-stamp record, and with no
    // record for this tree and base the input is None.
    let queue = test_queue();
    let entry = stamped_entry();
    assert!(pool_gate_input(&queue, &entry, "slfo-1.2", false).is_none());
}

#[test]
fn pool_gate_input_reads_verdicts_from_the_pool_stamp() {
    let mut queue = test_queue();
    let dry = DryRun::new(false);
    let mut entry = stamped_entry();
    // A fresh stamp carries neither sub-record: binding it
    // records both halves false, and the route reads NotReady.
    assert!(record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
    assert_eq!(input.tree, stamp_tree(&entry));
    assert_eq!(input.base, "slfo-1.2");
    assert!(!input.build_green);
    assert!(!input.review_pass);
    // The build sub-record proves the build half only.
    assert!(
        entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
    );
    assert!(record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
    assert!(input.build_green);
    assert!(!input.review_pass);
    // The review PASS proves the review half.
    let tree = stamp_tree(&entry);
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        &"e".repeat(64),
        crate::provenance::EvidenceProvenance::Attested
    ));
    assert!(record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
    assert!(input.build_green);
    assert!(input.review_pass);
    assert_eq!(pool_route(&input), PoolRoute::Open);
    // The own-open-PR flag rides through: with one open the
    // same proven tree updates instead of opening.
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", true).expect("bound stamp");
    assert_eq!(pool_route(&input), PoolRoute::Update);
    // A stamp bound to one base does not authorize another:
    // the record for (tree, leap-16.0) is a different key,
    // and none was ever bound for it.
    assert!(pool_gate_input(&queue, &entry, "leap-16.0", false).is_none());
}

#[test]
fn pool_gate_input_reads_an_invalid_build_kind_as_not_green() {
    // A build kind outside log/obs — e.g. hand-edited into the
    // store before record_gate_build refused it — binds as
    // not-green, never as proof.
    let mut queue = test_queue();
    let dry = DryRun::new(false);
    let mut entry = stamped_entry();
    assert!(
        entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
    );
    entry
        .gate_stamp
        .as_mut()
        .unwrap()
        .build
        .as_mut()
        .unwrap()
        .kind = "bogus".to_string();
    let tree = stamp_tree(&entry);
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        &"e".repeat(64),
        crate::provenance::EvidenceProvenance::Attested
    ));
    assert!(record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
    assert!(!input.build_green);
    assert!(input.review_pass);
}

#[test]
fn pool_gate_input_keeps_a_carried_build_and_drops_the_review() {
    // A .changes-only diff carries the build to the new tree
    // but never the review: the carried build still proves
    // the build half, and the review half stays unproven
    // until a review is recorded for the new tree.
    let mut queue = test_queue();
    let dry = DryRun::new(false);
    let mut entry = stamped_entry();
    assert!(
        entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
    );
    let old_tree = stamp_tree(&entry);
    assert!(entry.record_gate_review_stamped(
        &old_tree[..12],
        &"e".repeat(64),
        crate::provenance::EvidenceProvenance::Attested
    ));
    let mut changed = gate_files();
    changed.insert("foo.changes".to_string(), "d".repeat(32));
    assert!(entry.record_gate_green_stamped(
        changed,
        crate::provenance::EvidenceProvenance::Attested,
        crate::test_support::attested_gate_checks()
    ));
    let new_tree = stamp_tree(&entry);
    assert_ne!(new_tree, old_tree);
    assert!(record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
    assert!(input.build_green, "carried build proves the build half");
    assert!(!input.review_pass, "review is never carried");
    assert!(entry.record_gate_review_stamped(
        &new_tree[..12],
        &"e".repeat(64),
        crate::provenance::EvidenceProvenance::Attested
    ));
    assert!(record_pool_stamp_from_gate(
        &mut queue, &entry, "slfo-1.2", &dry
    ));
    let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
    assert!(input.build_green);
    assert!(input.review_pass);
    assert_eq!(pool_route(&input), PoolRoute::Open);
}

#[test]
fn daemon_gate_source_policy_refusals_redden_the_source_leg() {
    // A server-side _service mode, a stray generated file,
    // and a Name naming another package each Fail the
    // source leg on daemon evidence.
    let (mut listing, mut local) = clean_listing_and_snapshot();
    listing.insert("_service".to_string(), "d".repeat(32));
    local.files.insert(
        "_service".to_string(),
        "<services><service name=\"tar_scm\"/></services>".to_string(),
    );
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");

    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert(
        "_service:tar_scm:foo-2.0.tar.gz".to_string(),
        "d".repeat(32),
    );
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");

    let (listing, mut local) = clean_listing_and_snapshot();
    local.files.insert(
        "foo.spec".to_string(),
        "Name: bar\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n".to_string(),
    );
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");
}

#[test]
fn daemon_gate_unmentioned_file_reddens_the_source_leg() {
    // The unmentioned-file rule is the source-files
    // validator's: a committed file no Source:/Patch:
    // entry names Fails beside the policy judge.
    let (mut listing, local) = clean_listing_and_snapshot();
    listing.insert("stray.patch".to_string(), "d".repeat(32));
    let run = evaluate_gate(daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    ));
    assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");
}

#[test]
fn daemon_gate_patch_not_applied_and_spec_shape_redden_the_source_leg() {
    // Upstream 30-patches-applied and 50-spec-version /
    // 80-rust-packaging, as geectl typed validators: a
    // defined-but-unapplied patch, a dashed Version, and
    // BuildRequires: rust-packaging each Fail the source
    // leg on daemon evidence, not only at filing.
    for (spec, extra) in [
        (
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nPatch0: fix.patch\n%prep\n%autosetup -N\n",
            Some("fix.patch"),
        ),
        ("Name: foo\nVersion: 2.0-1\nSource0: foo-2.0.tar.gz\n", None),
        (
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nBuildRequires: rust-packaging\n",
            None,
        ),
    ] {
        let (mut listing, mut local) = clean_listing_and_snapshot();
        if let Some(extra) = extra {
            listing.insert(extra.to_string(), "d".repeat(32));
        }
        local.files.insert("foo.spec".to_string(), spec.to_string());
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert!(
            run.failed_checks().contains(&"source_validator"),
            "{spec}: {run:?}"
        );
    }
}

/// A downloader answering every URL with one canned md5.
struct CannedDownloader(String);

impl geectl::local_build::UrlDownloader for CannedDownloader {
    fn download_urls(
        &self,
        _workdir: &std::path::Path,
        urls: &[String],
    ) -> Result<Vec<geectl::local_build::ServiceUrlOutcome>, opensuse_source_validator::error::Error>
    {
        Ok(urls
            .iter()
            .map(|_| geectl::local_build::ServiceUrlOutcome::Downloaded {
                md5: self.0.clone(),
                size: 1,
            })
            .collect())
    }
}

fn url_listing_and_snapshot() -> (BTreeMap<String, String>, PackageSnapshot) {
    let spec = "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n";
    let listing = BTreeMap::from([
        ("foo.spec".to_string(), "a".repeat(32)),
        ("foo.changes".to_string(), "b".repeat(32)),
        ("foo-2.0.tar.gz".to_string(), "c".repeat(32)),
    ]);
    let local = PackageSnapshot {
        files: BTreeMap::from([
            ("foo.spec".to_string(), spec.to_string()),
            ("foo.changes".to_string(), "entry".to_string()),
        ]),
        ..Default::default()
    };
    (listing, local)
}

#[test]
fn daemon_gate_spec_less_service_mode_refuses() {
    // A kiwi/Dockerfile/mkosi package carries no spec,
    // but its service rules still judge: a server-side
    // mode is Fail, not Unknown-with-no-spec.
    let listing = BTreeMap::from([
        ("_service".to_string(), "a".repeat(32)),
        ("config.kiwi".to_string(), "b".repeat(32)),
    ]);
    let local = PackageSnapshot {
        files: BTreeMap::from([(
            "_service".to_string(),
            "<services><service name=\"tar_scm\"/></services>".to_string(),
        )]),
        ..Default::default()
    };
    let evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    let outcome = source_validator_outcome(&evidence);
    assert!(
        matches!(outcome, CheckOutcome::Fail { ref reason } if reason.contains("service-mode-not-allowed")),
        "{outcome:?}"
    );
}

#[test]
fn daemon_adversarial_outcome_replaces_the_placeholder_entry() {
    // Outcomes computed once with the pending placeholder,
    // the decided grader leg replacing that one entry, are
    // the outcomes a single computation with the final leg
    // produces — sibling guard included: a sibling filing's
    // grader GO reads Unknown with no digest, its NO-GO
    // stays Fail.
    let (listing, local) = clean_listing_and_snapshot();
    let placeholder = LegEvidence::grader_unavailable("daemon grader pending".to_string());
    let mut outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &placeholder,
        &spec_notices_leg(),
    );
    let slot = outcomes
        .iter_mut()
        .find(|outcome| outcome.check == GateCheck::AdversarialAudit)
        .unwrap();
    *slot = daemon_adversarial_outcome(&daemon_go_leg(), &[]);
    assert_eq!(
        outcomes,
        daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        )
    );
    let siblings = vec!["bar".to_string()];
    let go = daemon_adversarial_outcome(&daemon_go_leg(), &siblings);
    assert!(
        matches!(&go.outcome, CheckOutcome::Unknown { reason } if reason.contains("bar")),
        "{go:?}"
    );
    assert_eq!(go.evidence_digest, None);
    let no_go = daemon_adversarial_outcome(
        &LegEvidence::daemon_no_go("e".repeat(64), "finding".to_string()),
        &siblings,
    );
    assert!(no_go.outcome.is_fail(), "{no_go:?}");
}

#[test]
fn daemon_gate_url_enforce_judges_the_download() {
    let (listing, local) = url_listing_and_snapshot();
    // No downloader: the pending download is unjudged and
    // the leg reads Unknown, never a silent Pass.
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    );
    let source = outcomes
        .iter()
        .find(|outcome| outcome.check == GateCheck::SourceValidator)
        .unwrap();
    assert!(
        matches!(&source.outcome, CheckOutcome::Unknown { reason } if reason.contains("URL enforce")),
        "{source:?}"
    );
    // A download matching the committed md5 passes; a
    // differing download refuses.
    for (md5, passes) in [("c".repeat(32), true), ("d".repeat(32), false)] {
        let downloader = CannedDownloader(md5);
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.url_downloader = Some(&downloader);
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        let source = outcomes
            .iter()
            .find(|outcome| outcome.check == GateCheck::SourceValidator)
            .unwrap();
        if passes {
            assert_eq!(source.outcome, CheckOutcome::Pass, "{source:?}");
        } else {
            assert!(source.outcome.is_fail(), "{source:?}");
        }
    }
    // A pure skip passes with no downloader: a non-http(s)
    // source needs no download, so its skip is the
    // validator's judged contract, not an unjudged
    // comparison. Only a pending download (above) or an
    // unrecognised skip reason reads Unknown.
    let (listing, mut local) = url_listing_and_snapshot();
    local.files.insert(
        "foo.spec".to_string(),
        "Name: foo\nVersion: 2.0\nSource0: ftp://example.com/foo-2.0.tar.gz\n".to_string(),
    );
    let outcomes = daemon_gate_outcomes(
        daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ),
        &daemon_go_leg(),
        &spec_notices_leg(),
    );
    let source = outcomes
        .iter()
        .find(|outcome| outcome.check == GateCheck::SourceValidator)
        .unwrap();
    assert_eq!(source.outcome, CheckOutcome::Pass, "{source:?}");
    // A download past the size cap never proved the
    // comparison: Unknown, not a warning-only Pass.
    let (listing, local) = url_listing_and_snapshot();
    let downloader = &crate::source_policy::TOO_LARGE_URL_DOWNLOADER;
    let mut evidence = daemon_evidence(
        &listing,
        Some(&local),
        CheckOutcome::Pass,
        CheckOutcome::Pass,
    );
    evidence.url_downloader = Some(downloader);
    let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
    let source = outcomes
        .iter()
        .find(|outcome| outcome.check == GateCheck::SourceValidator)
        .unwrap();
    assert!(
        matches!(&source.outcome, CheckOutcome::Unknown { reason } if reason.contains("size cap")),
        "{source:?}"
    );
}
