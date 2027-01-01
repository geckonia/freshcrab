#[test]
fn public_escalation_reason_collapses_no_go_spelling_variants() {
    use super::public_escalation_reason;
    for reason in [
        "OCR NO-GO on tree abc: finding",
        "ocr no-go: finding",
        "OCR NO_GO: finding",
        "OCR NO\u{2011}GO: finding",
        "OCR NO GO: finding",
        "OCR NO - GO: finding",
        "OCR NO -GO: finding",
        "OCR NO- GO: finding",
        "OCR NO\u{00ad}GO: finding",
        "OCR NO\u{2015}GO: finding",
        "OCR NO\u{ff0d}GO: finding",
        "OCR NO\u{fe63}GO: finding",
        "OCR NO\u{fe58}GO: finding",
        "NO-GO: finding",
        "nogo finding",
    ] {
        assert_eq!(
            public_escalation_reason(reason),
            "OCR NO-GO (see OCR findings)",
            "{reason}"
        );
    }
    for reason in ["no good build", "no - good build", "build failed", "nogood"] {
        assert_eq!(public_escalation_reason(reason), reason);
    }
}
use super::*;
use crate::metrics::{STAGE_SPAWN_TO_COLLECT, STAGE_WORKER_RUN};
use crate::obs_gateway::FakeObsGateway;
use crate::queue::DedupChecks;
use crate::test_support::{
    build_matrix, can_leap_16_gitea_foo_files, factory_plan_with_instance, gateway_for_foo,
    gateway_for_leap_16_foo,
};
use geectl::obs::SourceUpdate;

#[test]
fn cleanup_source_refusal_requires_the_full_home_branch_shape() {
    // Cleanup deletes the source on acceptance, so only
    // the full home branch shape
    // (`home:<user>:branches:<target...>`) may carry it:
    // a top-level or other home project, an empty user
    // or target segment, and a maintained project all
    // refuse, the same shape the releaser accept
    // cleanup gate judges.
    for source in [
        "home:alice",
        "home:alice:myproject",
        "home:alice:branches",
        "home:alice:branches:",
        "home:alice:branches::devel:foo",
        "home:alice:branches:devel:",
        "home:alice:branches:devel::foo",
        "home::branches:devel:foo",
        "devel:foo",
    ] {
        assert!(
            cleanup_source_refusal(source, None).is_some(),
            "cleanup from {source} refuses"
        );
    }
    assert_eq!(
        cleanup_source_refusal("home:alice:branches:devel:foo", None),
        None
    );
    assert!(
        cleanup_source_refusal("home:bob:branches:devel:foo", Some("home:alice")).is_some(),
        "another user's branch refuses under an own-home caller"
    );
}

fn entry(package: &str) -> QueueEntry {
    QueueEntry::new(
        package,
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    )
}

#[test]
fn installcheck_leg_skips_merged_read_on_snapshot_cache_hit() {
    // On a snapshot-index cache hit the leg judges the
    // candidate-only cells and never calls the merged
    // leaf, so target repodata is not re-read per
    // submission; on a miss it falls back to the merged
    // read exactly once.
    use crate::installcheck::{
        BinaryPackage, PackageFile, RepoCell, SnapshotChecksum, SnapshotIdentity, SnapshotSource,
    };
    // Branch-shape mapping: the branch repository
    // `openSUSE_Tumbleweed` x86_64 lands in
    // `openSUSE:Factory`/`standard`.
    let mappings = vec![crate::installcheck::RepoCellMapping {
        candidate_repository: "openSUSE_Tumbleweed".to_string(),
        arch: "x86_64".to_string(),
        target_project: "openSUSE:Factory".to_string(),
        target_repository: "standard".to_string(),
    }];
    let binary = |evr: &str| BinaryPackage {
        name: "foo".to_string(),
        arch: "x86_64".to_string(),
        evr: evr.to_string(),
        source: None,
        provides: vec![],
        requires: vec![],
        conflicts: vec![],
        obsoletes: vec![],
        files: vec![PackageFile {
            path: "/usr/bin/foo".to_string(),
            is_dir: false,
            ghost: false,
            digest: Some(format!("digest-{evr}")),
            link_target: None,
            mode: Some("0100755".to_string()),
            owner: Some("root:root".to_string()),
        }],
    };
    let identity = |tag: &str| SnapshotIdentity {
        project: "openSUSE:Factory".to_string(),
        repository: "standard".to_string(),
        arch: "x86_64".to_string(),
        sources: vec![SnapshotSource {
            url: format!("https://example.invalid/worker-leg-{tag}"),
            arch: Some("x86_64".to_string()),
            archfilter: None,
            repomd_revision: Some(tag.to_string()),
            primary_checksum: SnapshotChecksum {
                algorithm: "sha256".to_string(),
                value: "a".repeat(64),
            },
            filelists_checksum: SnapshotChecksum {
                algorithm: "sha256".to_string(),
                value: "b".repeat(64),
            },
        }],
    };
    let cell = |tag: &str, target: Vec<BinaryPackage>| RepoCell {
        project: "openSUSE:Factory".to_string(),
        source_package: "foo".to_string(),
        repository: "openSUSE_Tumbleweed".to_string(),
        target_repository: "standard".to_string(),
        arch: "x86_64".to_string(),
        complete: true,
        judged: true,
        target_identity: Some(identity(tag)),
        candidate: vec![binary("2.0-1")],
        target,
    };
    // Populate the global snapshot cache for the hit tag.
    assert_eq!(
        crate::installcheck::installcheck_outcome(Some(&[cell("hit-1148", vec![binary("1.0-1")])])),
        CheckOutcome::Pass
    );
    let mut gateway = FakeObsGateway::new();
    gateway.candidate_repo_cells = Some(Ok(vec![cell("hit-1148", Vec::new())]));
    gateway.merged_repo_cells = Some(Err(GeectlError::new(
        ErrorKind::ServerError,
        "merged read must not run on a cache hit",
    )));
    assert_eq!(
        installcheck_leg(
            &gateway,
            "home:alice:branches:devel:foo",
            "foo",
            &mappings,
            "foo",
        )
        .expect("leg"),
        CheckOutcome::Pass
    );
    assert_eq!(gateway.candidate_repo_cells_calls.get(), 1);
    assert_eq!(gateway.merged_repo_cells_calls.get(), 0);
    assert_eq!(
        gateway.candidate_repo_cells_mappings.borrow().as_slice(),
        std::slice::from_ref(&mappings),
        "the candidate read was asked for the branch-shape mapping"
    );
    assert!(gateway.merged_repo_cells_mappings.borrow().is_empty());

    let mut gateway = FakeObsGateway::new();
    gateway.candidate_repo_cells = Some(Ok(vec![cell("miss-1148", Vec::new())]));
    gateway.merged_repo_cells = Some(Ok(vec![cell("miss-1148", vec![binary("1.0-1")])]));
    assert_eq!(
        installcheck_leg(
            &gateway,
            "home:alice:branches:devel:foo",
            "foo",
            &mappings,
            "foo",
        )
        .expect("leg"),
        CheckOutcome::Pass
    );
    assert_eq!(gateway.merged_repo_cells_calls.get(), 1);
    assert_eq!(
        gateway.merged_repo_cells_mappings.borrow().as_slice(),
        [mappings],
        "the merged read was asked for the same mapping"
    );
}

#[test]
fn installcheck_leg_falls_through_on_co_owned_identity_unknown() {
    // A cache hit unproven only on co-owned file
    // identity reads the merged cells once, whose
    // identity read covers this candidate's co-owner;
    // a failed merged read keeps the cached Unknown.
    use crate::installcheck::{
        BinaryPackage, PackageFile, RepoCell, SnapshotChecksum, SnapshotIdentity, SnapshotSource,
    };
    // Branch-shape mapping: the branch repository
    // `openSUSE_Tumbleweed` x86_64 lands in
    // `openSUSE:Factory`/`standard`.
    let mappings = vec![crate::installcheck::RepoCellMapping {
        candidate_repository: "openSUSE_Tumbleweed".to_string(),
        arch: "x86_64".to_string(),
        target_project: "openSUSE:Factory".to_string(),
        target_repository: "standard".to_string(),
    }];
    let file = |digest: Option<&str>| PackageFile {
        path: "/usr/share/data".to_string(),
        is_dir: false,
        ghost: false,
        digest: digest.map(str::to_string),
        link_target: None,
        mode: digest.map(|_| "0100644".to_string()),
        owner: digest.map(|_| "root:root".to_string()),
    };
    let binary = |name: &str, evr: &str, digest: Option<&str>| BinaryPackage {
        name: name.to_string(),
        arch: "x86_64".to_string(),
        evr: evr.to_string(),
        source: None,
        provides: vec![],
        requires: vec![],
        conflicts: vec![],
        obsoletes: vec![],
        files: vec![file(digest)],
    };
    let cell = |target: Vec<BinaryPackage>| RepoCell {
        project: "openSUSE:Factory".to_string(),
        source_package: "foo".to_string(),
        repository: "openSUSE_Tumbleweed".to_string(),
        target_repository: "standard".to_string(),
        arch: "x86_64".to_string(),
        complete: true,
        judged: true,
        target_identity: Some(SnapshotIdentity {
            project: "openSUSE:Factory".to_string(),
            repository: "standard".to_string(),
            arch: "x86_64".to_string(),
            sources: vec![SnapshotSource {
                url: "https://example.invalid/worker-leg-co-owned".to_string(),
                arch: Some("x86_64".to_string()),
                archfilter: None,
                repomd_revision: Some("co-owned".to_string()),
                primary_checksum: SnapshotChecksum {
                    algorithm: "sha256".to_string(),
                    value: "a".repeat(64),
                },
                filelists_checksum: SnapshotChecksum {
                    algorithm: "sha256".to_string(),
                    value: "b".repeat(64),
                },
            }],
        }),
        candidate: vec![binary("foo", "2.0-1", Some("shared-bytes"))],
        target,
    };
    // Populate the global snapshot cache with a target
    // whose co-owner carries no per-file identity.
    assert!(matches!(
        crate::installcheck::installcheck_outcome(Some(&[cell(vec![
            binary("foo", "1.0-1", Some("old-bytes")),
            binary("other", "1.0-1", None),
        ])])),
        CheckOutcome::Unknown { .. }
    ));
    let mut gateway = FakeObsGateway::new();
    gateway.candidate_repo_cells = Some(Ok(vec![cell(Vec::new())]));
    gateway.merged_repo_cells = Some(Ok(vec![cell(vec![
        binary("foo", "1.0-1", Some("old-bytes")),
        binary("other", "1.0-1", Some("shared-bytes")),
    ])]));
    assert_eq!(
        installcheck_leg(
            &gateway,
            "home:alice:branches:devel:foo",
            "foo",
            &mappings,
            "foo",
        )
        .expect("leg"),
        CheckOutcome::Pass
    );
    assert_eq!(gateway.merged_repo_cells_calls.get(), 1);

    let mut gateway = FakeObsGateway::new();
    gateway.candidate_repo_cells = Some(Ok(vec![cell(Vec::new())]));
    gateway.merged_repo_cells = Some(Err(GeectlError::new(
        ErrorKind::ServerError,
        "merged read failed",
    )));
    assert!(matches!(
        installcheck_leg(
            &gateway,
            "home:alice:branches:devel:foo",
            "foo",
            &mappings,
            "foo",
        )
        .expect("leg"),
        CheckOutcome::Unknown { .. }
    ));
    assert_eq!(gateway.merged_repo_cells_calls.get(), 1);
}

#[test]
fn installcheck_leg_keeps_mixed_unknown_without_merged_read() {
    // A cached Unknown mixing co-owned identity with
    // another unproven bucket is not unproven only on
    // co-owned identity: the merged read cannot settle
    // the other bucket, so the leg keeps the cached
    // verdict without re-reading the target.
    use crate::installcheck::{
        BinaryPackage, PackageFile, RepoCell, SnapshotChecksum, SnapshotIdentity, SnapshotSource,
        SourceIdentity,
    };
    // Branch-shape mapping: the branch repository
    // `openSUSE_Tumbleweed` x86_64 lands in
    // `openSUSE:Factory`/`standard`.
    let mappings = vec![crate::installcheck::RepoCellMapping {
        candidate_repository: "openSUSE_Tumbleweed".to_string(),
        arch: "x86_64".to_string(),
        target_project: "openSUSE:Factory".to_string(),
        target_repository: "standard".to_string(),
    }];
    let binary = |name: &str, evr: &str, digest: Option<&str>| BinaryPackage {
        name: name.to_string(),
        arch: "x86_64".to_string(),
        evr: evr.to_string(),
        source: None,
        provides: vec![],
        requires: vec![],
        conflicts: vec![],
        obsoletes: vec![],
        files: vec![PackageFile {
            path: "/usr/share/data".to_string(),
            is_dir: false,
            ghost: false,
            digest: digest.map(str::to_string),
            link_target: None,
            mode: digest.map(|_| "0100644".to_string()),
            owner: digest.map(|_| "root:root".to_string()),
        }],
    };
    let cell = |target: Vec<BinaryPackage>| {
        let mut cand = binary("foo", "2.0-1", Some("shared-bytes"));
        cand.requires = vec!["baz".to_string()];
        RepoCell {
            project: "openSUSE:Factory".to_string(),
            source_package: "foo".to_string(),
            repository: "openSUSE_Tumbleweed".to_string(),
            target_repository: "standard".to_string(),
            arch: "x86_64".to_string(),
            complete: true,
            judged: true,
            target_identity: Some(SnapshotIdentity {
                project: "openSUSE:Factory".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
                sources: vec![SnapshotSource {
                    url: "https://example.invalid/worker-leg-mixed".to_string(),
                    arch: Some("x86_64".to_string()),
                    archfilter: None,
                    repomd_revision: Some("mixed".to_string()),
                    primary_checksum: SnapshotChecksum {
                        algorithm: "sha256".to_string(),
                        value: "c".repeat(64),
                    },
                    filelists_checksum: SnapshotChecksum {
                        algorithm: "sha256".to_string(),
                        value: "d".repeat(64),
                    },
                }],
            }),
            candidate: vec![cand],
            target,
        }
    };
    // Plausible dropped output of another build of
    // the candidate source overlapping a candidate
    // file, beside a co-owner with no per-file
    // identity: two unproven buckets in one reason.
    let mut tools = binary("foo-tools", "1.0-1", Some("tools-bytes"));
    tools.source = Some(SourceIdentity {
        name: "foo".to_string(),
        version: Some("0.9".to_string()),
        release: Some("1".to_string()),
    });
    tools.provides = vec!["baz".to_string()];
    assert!(matches!(
        crate::installcheck::installcheck_outcome(Some(&[cell(vec![
            binary("foo", "1.0-1", Some("old-bytes")),
            binary("other", "1.0-1", None),
            tools,
        ])])),
        CheckOutcome::Unknown { .. }
    ));
    let mut gateway = FakeObsGateway::new();
    gateway.candidate_repo_cells = Some(Ok(vec![cell(Vec::new())]));
    gateway.merged_repo_cells = Some(Ok(vec![cell(vec![
        binary("foo", "1.0-1", Some("old-bytes")),
        binary("other", "1.0-1", Some("shared-bytes")),
    ])]));
    assert!(matches!(
        installcheck_leg(
            &gateway,
            "home:alice:branches:devel:foo",
            "foo",
            &mappings,
            "foo",
        )
        .expect("leg"),
        CheckOutcome::Unknown { .. }
    ));
    assert_eq!(gateway.merged_repo_cells_calls.get(), 0);
}

#[test]
fn installcheck_mappings_derive_landing_repositories_per_cell() {
    // Factory filing: branch repository names map to
    // their landing target project/repository per cell;
    // a Leap parity cell and a failed cell map nothing.
    // Maintenance: the specified repository maps into
    // the release project on every succeeded arch. A
    // succeeded judged Factory-arm cell on the wrong
    // arch has no landing mapping and errors, never
    // silently drops.
    let branch = "home:alice:branches:foo-2.0";
    let matrix = BuildMatrix::new(
        branch,
        matrix_cells(
            branch,
            &[
                ("openSUSE_Tumbleweed", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Factory_ARM", "aarch64", &[("foo", "succeeded")]),
                ("openSUSE_Leap_16.0", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Factory", "x86_64", &[("foo", "failed")]),
            ],
        ),
    );
    let mapping =
        |candidate: &str, arch: &str, project: &str| crate::installcheck::RepoCellMapping {
            candidate_repository: candidate.to_string(),
            arch: arch.to_string(),
            target_project: project.to_string(),
            target_repository: "standard".to_string(),
        };
    assert_eq!(
        installcheck_mappings(&Target::Factory, None, None, Some(&matrix), "foo")
            .expect("factory mappings"),
        vec![
            mapping("openSUSE_Factory_ARM", "aarch64", "openSUSE:Factory:ARM"),
            mapping("openSUSE_Tumbleweed", "x86_64", "openSUSE:Factory"),
        ]
    );
    let leap_matrix = BuildMatrix::new(
        branch,
        matrix_cells(
            branch,
            &[
                ("openSUSE_Leap_16.0", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Leap_16.0", "aarch64", &[("foo", "succeeded")]),
                ("openSUSE_Tumbleweed", "x86_64", &[("foo", "succeeded")]),
            ],
        ),
    );
    assert_eq!(
        installcheck_mappings(
            &Target::Leap {
                version: "16.0".to_string(),
            },
            Some("openSUSE:Leap:16.0"),
            Some("openSUSE_Leap_16.0"),
            Some(&leap_matrix),
            "foo",
        )
        .expect("maintenance mappings"),
        vec![
            mapping("openSUSE_Leap_16.0", "aarch64", "openSUSE:Leap:16.0"),
            mapping("openSUSE_Leap_16.0", "x86_64", "openSUSE:Leap:16.0"),
        ]
    );
    let wrong_arch = BuildMatrix::new(
        branch,
        matrix_cells(
            branch,
            &[("openSUSE_Factory_ARM", "x86_64", &[("foo", "succeeded")])],
        ),
    );
    let error = installcheck_mappings(&Target::Factory, None, None, Some(&wrong_arch), "foo")
        .expect_err("unmapped cell errors");
    assert!(
        error.contains("openSUSE_Factory_ARM/x86_64"),
        "error names the unmapped cell: {error}"
    );
    assert_eq!(
        installcheck_mappings(&Target::Factory, None, None, None, "foo").expect("no matrix"),
        Vec::new()
    );
}

#[test]
fn installcheck_mappings_settled_staging_and_flavor_rules() {
    // Mixed matrix: only the settled staging `standard`
    // success maps (by arch to Factory); a dirty success, an
    // unsettled-repository success, and an empty-flavor
    // `foo:` success are stale/other-package evidence and
    // map nothing, never an unmapped-cell error.
    let staging = "openSUSE:Factory:Staging:A";
    let mut cells = matrix_cells(
        staging,
        &[
            ("standard", "x86_64", &[("foo", "succeeded")]),
            ("openSUSE_Factory_ARM", "x86_64", &[("foo", "succeeded")]),
            ("openSUSE_Tumbleweed", "x86_64", &[("foo", "succeeded")]),
            ("openSUSE_Factory", "x86_64", &[("foo:", "succeeded")]),
        ],
    );
    cells.results[1].dirty = true;
    cells.results[2].code = "locked".to_string();
    let matrix = BuildMatrix::new(staging, cells);
    assert_eq!(
        installcheck_mappings(&Target::Factory, None, None, Some(&matrix), "foo")
            .expect("staging mappings"),
        vec![crate::installcheck::RepoCellMapping {
            candidate_repository: "standard".to_string(),
            arch: "x86_64".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            target_repository: "standard".to_string(),
        }]
    );
}

#[test]
fn effective_manifest_carries_inherited_patch_and_rpmlintrc() {
    // Linked branch: plain listing is `_link` plus an
    // override; the expansion inherits the patch and
    // rpmlintrc. Notice/grader consumers judge the
    // effective manifest, so neither reads deleted/missing.
    let plain = BTreeMap::from([
        ("_link".to_string(), "l".repeat(32)),
        ("foo.spec".to_string(), "a".repeat(32)),
    ]);
    let expanded = BTreeMap::from([
        ("foo.spec".to_string(), "a".repeat(32)),
        ("fix.patch".to_string(), "p".repeat(32)),
        ("foo-rpmlintrc".to_string(), "r".repeat(32)),
        (
            "_service:download_files:foo.tar.gz".to_string(),
            "d".repeat(32),
        ),
    ]);
    let manifest = effective_manifest(&plain, Some(&expanded));
    assert!(manifest.contains_key("fix.patch"), "{manifest:?}");
    assert!(manifest.contains_key("foo-rpmlintrc"), "{manifest:?}");
    assert!(!manifest.contains_key("_link"), "{manifest:?}");
    assert_eq!(manifest.len(), 3, "{manifest:?}");
    assert_eq!(effective_manifest(&plain, None).len(), 1);
}

#[test]
fn completed_steps_legacy_spec_cleaner_discarded() {
    // A worker launched under the previous brief writes
    // `steps.spec_cleaner`: accepted, discarded, never
    // serialized back. Unrelated unknown keys still fail.
    let steps: CompletedSteps = serde_json::from_str(
        r#"{"branch":true,"bump":true,"spec_cleaner":true,"obs_build":true,"rpmcrab":true,"adversarial_audit":true}"#,
    )
    .expect("legacy completion parses");
    assert_eq!(steps.spec_cleaner, Some(true));
    assert_eq!(steps, CompletedSteps::all(), "legacy field never refuses");
    let legacy_false: CompletedSteps = serde_json::from_str(
        r#"{"branch":true,"bump":true,"spec_cleaner":false,"obs_build":true,"rpmcrab":true,"adversarial_audit":true}"#,
    )
    .expect("legacy false parses");
    assert_eq!(legacy_false, CompletedSteps::all());
    let written = serde_json::to_string(&steps).expect("serialize");
    assert!(!written.contains("spec_cleaner"), "{written}");
    assert!(
        serde_json::from_str::<CompletedSteps>(
            r#"{"branch":true,"bump":true,"bogus":true,"obs_build":true,"rpmcrab":true,"adversarial_audit":true}"#
        )
        .is_err()
    );
}

#[test]
fn listing_text_files_carries_baselibs_and_service_bytes() {
    // The snapshot reads every byte the source-policy
    // judge judges: plain spec/changes, the _service
    // definition, and baselibs.conf plain and
    // generated. Other generated entries and tarballs
    // carry no committed text to read.
    let listing: BTreeMap<String, String> = [
        "foo.spec",
        "foo.changes",
        "_service",
        "baselibs.conf",
        "_service:generate:baselibs.conf",
        "foo-2.0.tar.gz",
        "_service:tar_scm:bar.spec",
    ]
    .iter()
    .map(|name| (name.to_string(), "a".repeat(32)))
    .collect();
    assert_eq!(
        listing_text_files(&listing),
        vec![
            "_service".to_string(),
            "_service:generate:baselibs.conf".to_string(),
            "baselibs.conf".to_string(),
            "foo.changes".to_string(),
            "foo.spec".to_string(),
        ]
    );
}

#[test]
fn dry_run_executor_stop_spawn_is_backend_agnostic() {
    // The dry-run fallback executor's explicit stop: an
    // invalid run id is unconfirmed, never a silent true
    // that clears an opencode orphan the selected backend
    // never touched.
    let spawn = crate::queue::SpawnRecord::new(
        "../escape",
        "cid-1",
        "freshcrab-worker-escape",
        "/srv/work/escape",
    );
    assert!(!DryRunExecutor.stop_spawn(&spawn));
}

#[test]
fn format_changes_date_epoch_zero() {
    assert_eq!(format_changes_date(0), "Thu Jan 1 00:00:00 UTC 1970");
}

/// The snapshot pair for the changelog-options tests: target
/// foo 1.0, local foo 1.1 with the patch mentioned, the local
/// newest entry authored by `author`.
fn changelog_snapshot_pair(author: &str) -> (PackageSnapshot, PackageSnapshot) {
    let target_spec = "Name:           foo\nVersion:        1.0\nRelease:        0\nSummary:        Foo test package\nLicense:        MIT\nSource0:        foo-1.0.tar.gz\n\n%description\nFoo test package.\n\n%changelog\n";
    let target_changes = "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.0.\n";
    let local_spec = "Name:           foo\nVersion:        1.1\nRelease:        0\nSummary:        Foo test package\nLicense:        MIT\nSource0:        foo-1.1.tar.gz\nPatch0:         foo-crash.patch\n\n%description\nFoo test package.\n\n%changelog\n";
    let local_changes = format!(
        "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {author}\n\n- Update to 1.1.\n  * Fix the crash when opening an empty file (foo-crash.patch).\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.0.\n"
    );
    let mut target_files = BTreeMap::new();
    target_files.insert("foo.spec".to_string(), target_spec.to_string());
    target_files.insert("foo.changes".to_string(), target_changes.to_string());
    let mut local_files = BTreeMap::new();
    local_files.insert("foo.spec".to_string(), local_spec.to_string());
    local_files.insert("foo.changes".to_string(), local_changes);
    local_files.insert(
        "foo-crash.patch".to_string(),
        "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-foo\n+bar\n".to_string(),
    );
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
fn gitea_blob_sha_matches_git_blob_id() {
    assert_eq!(
        gitea_blob_sha("hello\n"),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );
    assert_eq!(
        gitea_blob_sha(""),
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );
}

#[test]
fn read_byte_evidence_verifies_listing_hash() {
    // Byte-judged entries read raw and verify against
    // the listing md5; a mismatched read is no evidence
    // (None), never judged bytes from another tree.
    let patch = b"--- a/x\n+++ b/x\n".to_vec();
    let listing = BTreeMap::from([
        (
            "fix.patch".to_string(),
            format!("{:x}", md5::compute(&patch)),
        ),
        ("foo.spec".to_string(), "a".repeat(32)),
    ]);
    let mut gateway = FakeObsGateway::default();
    gateway.source_file_bytes_by_key.insert(
        (
            "home:fluff:branches:openSUSE:Factory".to_string(),
            "foo".to_string(),
            "fix.patch".to_string(),
        ),
        patch.clone(),
    );
    let bytes = read_byte_evidence(
        &gateway,
        &listing,
        ByteEvidenceArm::Obs {
            project: "home:fluff:branches:openSUSE:Factory",
            package: "foo",
        },
    )
    .expect("no auth failure")
    .expect("verified byte evidence");
    assert_eq!(bytes.get("fix.patch"), Some(&patch));
    assert_eq!(bytes.len(), 1);
    gateway.source_file_bytes_by_key.insert(
        (
            "home:fluff:branches:openSUSE:Factory".to_string(),
            "foo".to_string(),
            "fix.patch".to_string(),
        ),
        b"other".to_vec(),
    );
    assert!(
        read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Obs {
                project: "home:fluff:branches:openSUSE:Factory",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .is_none()
    );
}

#[test]
fn byte_judged_name_multibyte_misses_cleanly() {
    // A multibyte listing name must miss, never panic on
    // a char boundary; an ASCII suffix still matches.
    assert!(!byte_judged_name("\u{e9}\u{e9}\u{e9}"));
    assert!(byte_judged_name("x\u{e9}.patch"));
    assert!(byte_judged_name("FOO.ZIP"));
    assert!(!byte_judged_name("foo.tar.gz"));
}

#[test]
fn read_byte_evidence_carries_signed_payload() {
    // A detached signature's payload rides the evidence
    // beside the signature and keyring, so verification
    // judges the signed bytes; an unsigned tarball beside
    // it is not read.
    let payload = b"payload bytes".to_vec();
    let sig = b"signature".to_vec();
    let keyring = b"keyring".to_vec();
    let listing = BTreeMap::from([
        (
            "foo-2.0.tar.gz".to_string(),
            format!("{:x}", md5::compute(&payload)),
        ),
        (
            "foo-2.0.tar.gz.asc".to_string(),
            format!("{:x}", md5::compute(&sig)),
        ),
        (
            "foo.keyring".to_string(),
            format!("{:x}", md5::compute(&keyring)),
        ),
        ("other.tar.gz".to_string(), "a".repeat(32)),
    ]);
    let mut gateway = FakeObsGateway::default();
    for (name, bytes) in [
        ("foo-2.0.tar.gz", &payload),
        ("foo-2.0.tar.gz.asc", &sig),
        ("foo.keyring", &keyring),
    ] {
        gateway.source_file_bytes_by_key.insert(
            ("devel:foo".to_string(), "foo".to_string(), name.to_string()),
            bytes.clone(),
        );
    }
    let bytes = read_byte_evidence(
        &gateway,
        &listing,
        ByteEvidenceArm::Obs {
            project: "devel:foo",
            package: "foo",
        },
    )
    .expect("no auth failure")
    .expect("signed byte evidence");
    assert_eq!(bytes.get("foo-2.0.tar.gz"), Some(&payload));
    assert_eq!(bytes.get("foo-2.0.tar.gz.asc"), Some(&sig));
    assert_eq!(bytes.get("foo.keyring"), Some(&keyring));
    assert_eq!(bytes.len(), 3);
}

#[test]
fn read_target_signing_state_reads_keyring_and_names() {
    // The target listing's keyring bytes verify against
    // the listing md5 and its signature names ride the
    // state; a missing target is proven-empty; a
    // mismatched keyring read is no state at all.
    let keyring = b"keyring material".to_vec();
    let listing = BTreeMap::from([
        (
            "foo.keyring".to_string(),
            format!("{:x}", md5::compute(&keyring)),
        ),
        ("foo-1.0.tar.gz.asc".to_string(), "s".repeat(32)),
        ("foo.spec".to_string(), "a".repeat(32)),
    ]);
    let mut gateway = FakeObsGateway::default();
    gateway
        .source_files_by_key
        .insert(("openSUSE:Factory".to_string(), "foo".to_string()), listing);
    gateway.source_file_bytes_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "foo.keyring".to_string(),
        ),
        keyring.clone(),
    );
    let state = read_target_signing_state(
        &gateway,
        SigningArm::Obs {
            project: "openSUSE:Factory",
            package: "foo",
        },
    )
    .expect("no auth failure")
    .expect("target signing state");
    assert_eq!(state.keyring_bytes.get("foo.keyring"), Some(&keyring));
    assert!(state.signatures.contains("foo-1.0.tar.gz.asc"));

    // Missing target: proven-empty, not unread.
    let mut gateway = FakeObsGateway::default();
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "absent".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    let state = read_target_signing_state(
        &gateway,
        SigningArm::Obs {
            project: "openSUSE:Factory",
            package: "absent",
        },
    )
    .expect("no auth failure");
    assert_eq!(state, Some(SigningState::empty()));

    // Mismatched keyring bytes: no state, delta unknown.
    let mut gateway = FakeObsGateway::default();
    gateway.source_files_by_key.insert(
        ("openSUSE:Factory".to_string(), "foo".to_string()),
        BTreeMap::from([("foo.keyring".to_string(), "k".repeat(32))]),
    );
    gateway.source_file_bytes_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "foo.keyring".to_string(),
        ),
        b"other material".to_vec(),
    );
    assert!(
        read_target_signing_state(
            &gateway,
            SigningArm::Obs {
                project: "openSUSE:Factory",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .is_none()
    );
}

#[test]
fn read_target_signing_state_linked_target_is_unread() {
    // A linked target whose expansion is unproven: the
    // plain listing carries `_link` plus local overrides
    // only, so the plain names are a partial previous
    // state, never a proven one. The read is no state at
    // all (the delta reads Unknown), whether the local
    // overrides name no signing or only part of it.
    for listing in [
        BTreeMap::from([
            ("_link".to_string(), "l".repeat(32)),
            ("foo.spec".to_string(), "a".repeat(32)),
        ]),
        BTreeMap::from([
            ("_link".to_string(), "l".repeat(32)),
            ("foo.keyring".to_string(), "k".repeat(32)),
            ("foo-1.0.tar.gz.asc".to_string(), "s".repeat(32)),
        ]),
    ] {
        let mut gateway = FakeObsGateway::default();
        gateway
            .source_files_by_key
            .insert(("openSUSE:Factory".to_string(), "foo".to_string()), listing);
        assert!(
            read_target_signing_state(
                &gateway,
                SigningArm::Obs {
                    project: "openSUSE:Factory",
                    package: "foo",
                },
            )
            .expect("no auth failure")
            .is_none()
        );
    }
}

#[test]
fn read_target_signing_state_linked_target_judges_expanded() {
    // A linked target with a proven expanded listing
    // judges the expanded names: an unsigned expanded
    // tree is a proven-empty previous state, and a signed
    // one carries its keyring bytes (read by expanded
    // name, verified against the expanded hash) and
    // signature names. A plain listing that moved under
    // the expanded read, and an auth rejection on it,
    // stay unknown and error respectively.
    let plain = BTreeMap::from([
        ("_link".to_string(), "l".repeat(32)),
        ("foo.changes".to_string(), "b".repeat(32)),
    ]);
    let keyring = b"keyring material".to_vec();
    let signed_expanded = BTreeMap::from([
        ("foo.spec".to_string(), "a".repeat(32)),
        (
            "foo.keyring".to_string(),
            format!("{:x}", md5::compute(&keyring)),
        ),
        ("foo-1.0.tar.gz.asc".to_string(), "s".repeat(32)),
    ]);
    let arm = || SigningArm::Obs {
        project: "openSUSE:Factory",
        package: "foo",
    };
    let gateway_with = |expanded: BTreeMap<String, String>| {
        let mut gateway = FakeObsGateway::default();
        gateway.source_files_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            plain.clone(),
        );
        gateway.source_expansion_floats = true;
        gateway.source_expanded_files_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            Some(expanded),
        );
        gateway.source_file_bytes_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.keyring".to_string(),
            ),
            keyring.clone(),
        );
        gateway
    };
    let unsigned = BTreeMap::from([("foo.spec".to_string(), "a".repeat(32))]);
    assert_eq!(
        read_target_signing_state(&gateway_with(unsigned), arm()).expect("no auth failure"),
        Some(SigningState::empty()),
        "unsigned expanded target is proven-empty"
    );
    let state = read_target_signing_state(&gateway_with(signed_expanded.clone()), arm())
        .expect("no auth failure")
        .expect("signed expanded target state");
    assert_eq!(state.keyring_bytes.get("foo.keyring"), Some(&keyring));
    assert!(state.signatures.contains("foo-1.0.tar.gz.asc"));
    // The handed plain listing is not the one the expanded
    // read names: the target moved, no state.
    let mut moved_plain = plain.clone();
    moved_plain.insert("_link".to_string(), "m".repeat(32));
    assert_eq!(
        signing_state_from_target_listing(
            &gateway_with(signed_expanded),
            arm(),
            TargetListingRead::Present(moved_plain),
        )
        .expect("no auth failure"),
        None,
        "moved plain listing is unknown"
    );
    // An auth rejection on the expanded read propagates:
    // the first plain read falls through, the expanded
    // read's plain re-read auth-fails.
    let gateway = gateway_with(BTreeMap::new());
    gateway
        .source_files_err_sequence
        .borrow_mut()
        .extend([None, Some(GeectlError::new(ErrorKind::AuthFailed, "boom"))]);
    assert_eq!(
        read_target_signing_state(&gateway, arm())
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
}

#[test]
fn read_target_signing_state_gitea_base_tree() {
    // The Gitea arm over the pool base tree: keyring
    // bytes verify against the listed blob SHA and
    // signature names ride the state; a missing base is
    // proven-empty; a mismatched blob, an ordinary tree
    // or blob failure is no state (unknown); an auth
    // rejection on either read propagates as an error.
    // Empty, unknown, and error stay distinct.
    let keyring = b"keyring material".to_vec();
    let sha = gitea_blob_sha_bytes(&keyring);
    let listing = BTreeMap::from([
        ("foo.keyring".to_string(), sha.clone()),
        ("foo-1.0.tar.gz.asc".to_string(), "s".repeat(40)),
        ("foo.spec".to_string(), "a".repeat(40)),
    ]);
    let arm = || SigningArm::Gitea {
        owner: "pool",
        repo: "foo",
        branch: "factory",
    };
    let mut gateway = FakeObsGateway::default();
    gateway.gitea_branch_files_by_key.insert(
        ("pool".to_string(), "foo".to_string(), "factory".to_string()),
        listing.clone(),
    );
    gateway.gitea_blob_bytes_by_key.insert(
        ("pool".to_string(), "foo".to_string(), sha.clone()),
        keyring.clone(),
    );
    let state = read_target_signing_state(&gateway, arm())
        .expect("no auth failure")
        .expect("gitea target signing state");
    assert_eq!(state.keyring_bytes.get("foo.keyring"), Some(&keyring));
    assert!(state.signatures.contains("foo-1.0.tar.gz.asc"));

    // Mismatched blob bytes for the listed SHA: no state.
    let mut gateway = FakeObsGateway::default();
    gateway.gitea_branch_files_by_key.insert(
        ("pool".to_string(), "foo".to_string(), "factory".to_string()),
        listing.clone(),
    );
    gateway.gitea_blob_bytes_by_key.insert(
        ("pool".to_string(), "foo".to_string(), sha.clone()),
        b"other material".to_vec(),
    );
    assert!(
        read_target_signing_state(&gateway, arm())
            .expect("no auth failure")
            .is_none(),
        "mismatched blob is unknown, not a state"
    );

    // Missing base: proven-empty, not unknown.
    let gateway = FakeObsGateway {
        gitea_branch_files: Err(GeectlError::new(ErrorKind::NotFound, "no such branch")),
        ..Default::default()
    };
    assert_eq!(
        read_target_signing_state(&gateway, arm()).expect("no auth failure"),
        Some(SigningState::empty())
    );

    // Auth rejection on the tree read propagates; an
    // ordinary tree failure is unknown.
    for (kind, propagates) in [
        (ErrorKind::AuthFailed, true),
        (ErrorKind::ServerError, false),
    ] {
        let gateway = FakeObsGateway {
            gitea_branch_files: Err(GeectlError::new(kind, "boom")),
            ..Default::default()
        };
        let outcome = read_target_signing_state(&gateway, arm());
        if propagates {
            assert_eq!(outcome.unwrap_err().kind(), kind);
        } else {
            assert_eq!(outcome.expect("no auth failure"), None);
        }
    }

    // Auth rejection on the blob read propagates; an
    // ordinary blob failure (and an absent blob) is
    // unknown.
    for (kind, propagates) in [
        (ErrorKind::AuthFailed, true),
        (ErrorKind::ServerError, false),
    ] {
        let mut gateway = FakeObsGateway::default();
        gateway.gitea_branch_files_by_key.insert(
            ("pool".to_string(), "foo".to_string(), "factory".to_string()),
            listing.clone(),
        );
        gateway.gitea_blob_err_by_key.insert(
            ("pool".to_string(), "foo".to_string(), sha.clone()),
            GeectlError::new(kind, "boom"),
        );
        let outcome = read_target_signing_state(&gateway, arm());
        if propagates {
            assert_eq!(outcome.unwrap_err().kind(), kind);
        } else {
            assert_eq!(outcome.expect("no auth failure"), None);
        }
    }
    let mut gateway = FakeObsGateway::default();
    gateway.gitea_branch_files_by_key.insert(
        ("pool".to_string(), "foo".to_string(), "factory".to_string()),
        listing,
    );
    assert_eq!(
        read_target_signing_state(&gateway, arm()).expect("no auth failure"),
        None,
        "absent blob is unknown"
    );
}

#[test]
fn gitea_blob_reads_capped_at_remaining_budget() {
    // The Gitea arm's cap is the remaining aggregate
    // budget at read time, on both byte-evidence and
    // target-keyring reads: a second 60 MiB blob after a
    // first is read under a 40 MiB cap and refused over
    // it, never fetched whole past the budget and
    // discarded after decoding.
    let big = vec![b'x'; 60 * 1024 * 1024];
    let sha = gitea_blob_sha_bytes(&big);
    let other = vec![b'y'; 60 * 1024 * 1024];
    let other_sha = gitea_blob_sha_bytes(&other);

    // Target keyrings.
    let listing = BTreeMap::from([
        ("a.keyring".to_string(), sha.clone()),
        ("b.keyring".to_string(), other_sha.clone()),
    ]);
    let mut gateway = FakeObsGateway::default();
    gateway.gitea_branch_files_by_key.insert(
        ("pool".to_string(), "foo".to_string(), "factory".to_string()),
        listing,
    );
    gateway.gitea_blob_bytes_by_key.insert(
        ("pool".to_string(), "foo".to_string(), sha.clone()),
        big.clone(),
    );
    gateway.gitea_blob_bytes_by_key.insert(
        ("pool".to_string(), "foo".to_string(), other_sha.clone()),
        other.clone(),
    );
    assert_eq!(
        read_target_signing_state(
            &gateway,
            SigningArm::Gitea {
                owner: "pool",
                repo: "foo",
                branch: "factory",
            },
        )
        .expect("no auth failure"),
        None,
        "second keyring past the remaining budget is no state"
    );
    assert_eq!(
        *gateway.gitea_blob_caps.borrow(),
        vec![100 * 1024 * 1024, 40 * 1024 * 1024],
        "keyring caps are the remaining budget"
    );

    // Byte evidence, the sibling Gitea read.
    let listing = BTreeMap::from([
        ("a.patch".to_string(), sha.clone()),
        ("b.patch".to_string(), other_sha.clone()),
    ]);
    let mut gateway = FakeObsGateway::default();
    gateway
        .gitea_blob_bytes_by_key
        .insert(("alice".to_string(), "foo".to_string(), sha), big);
    gateway
        .gitea_blob_bytes_by_key
        .insert(("alice".to_string(), "foo".to_string(), other_sha), other);
    assert!(
        read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Gitea {
                owner: "alice",
                repo: "foo",
            },
        )
        .expect("no auth failure")
        .is_none(),
        "second patch past the remaining budget is no evidence"
    );
    assert_eq!(
        *gateway.gitea_blob_caps.borrow(),
        vec![100 * 1024 * 1024, 40 * 1024 * 1024],
        "byte-evidence caps are the remaining budget"
    );
}

#[test]
fn read_target_signing_state_pre_counts_keyring_entries() {
    // Many tiny keyrings are bounded by request count,
    // not bytes: past the file bound the state is
    // unknown before any byte read, generated
    // duplicates of one plain name included in the
    // count.
    let mut listing = BTreeMap::new();
    for i in 0..=MAX_BYTE_EVIDENCE_FILES / 2 {
        listing.insert(format!("k{i}.keyring"), "k".repeat(32));
        listing.insert(format!("_service:generate:k{i}.keyring"), "k".repeat(32));
    }
    assert!(listing.len() > MAX_BYTE_EVIDENCE_FILES);
    let mut gateway = FakeObsGateway::default();
    gateway
        .source_files_by_key
        .insert(("openSUSE:Factory".to_string(), "foo".to_string()), listing);
    assert_eq!(
        read_target_signing_state(
            &gateway,
            SigningArm::Obs {
                project: "openSUSE:Factory",
                package: "foo",
            },
        )
        .expect("no auth failure"),
        None
    );
    assert!(
        gateway.source_file_bytes_caps.borrow().is_empty(),
        "over-bound keyrings refused before any byte read"
    );
}

#[test]
fn signing_state_from_shared_target_listing_reads_no_listing() {
    // The shared-listing path judges the pinned listing
    // it is handed: a gateway whose listing read would
    // auth-fail still yields the state from the present
    // listing (keyring bytes read against its hashes),
    // and a missing listing is proven-empty — the
    // changelog comparison's snapshot is the signing
    // comparison's, with no second listing request.
    let keyring = b"keyring material".to_vec();
    let listing = BTreeMap::from([
        (
            "foo.keyring".to_string(),
            format!("{:x}", md5::compute(&keyring)),
        ),
        ("foo-1.0.tar.gz.asc".to_string(), "s".repeat(32)),
    ]);
    let mut gateway = FakeObsGateway::default();
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::AuthFailed, "listing must not be re-read"),
    );
    gateway.source_file_bytes_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "foo.keyring".to_string(),
        ),
        keyring.clone(),
    );
    let state = signing_state_from_target_listing(
        &gateway,
        SigningArm::Obs {
            project: "openSUSE:Factory",
            package: "foo",
        },
        TargetListingRead::Present(listing),
    )
    .expect("no listing re-read")
    .expect("shared listing signing state");
    assert_eq!(state.keyring_bytes.get("foo.keyring"), Some(&keyring));
    assert!(state.signatures.contains("foo-1.0.tar.gz.asc"));
    assert_eq!(
        signing_state_from_target_listing(
            &gateway,
            SigningArm::Obs {
                project: "openSUSE:Factory",
                package: "foo",
            },
            TargetListingRead::Missing,
        )
        .expect("no listing re-read"),
        Some(SigningState::empty())
    );
}

#[test]
fn read_byte_evidence_gitea_generated_and_hashless() {
    // Gitea arm verifies the blob SHA; a generated entry
    // keys by plain name; a hashless entry is no evidence.
    let patch = b"--- a/x\n+++ b/x\n".to_vec();
    let sha = gitea_blob_sha_bytes(&patch);
    let listing = BTreeMap::from([("fix.patch".to_string(), sha.clone())]);
    let mut gateway = FakeObsGateway::default();
    gateway
        .gitea_blob_bytes_by_key
        .insert(("alice".to_string(), "foo".to_string(), sha), patch.clone());
    let bytes = read_byte_evidence(
        &gateway,
        &listing,
        ByteEvidenceArm::Gitea {
            owner: "alice",
            repo: "foo",
        },
    )
    .expect("no auth failure")
    .expect("gitea byte evidence");
    assert_eq!(bytes.get("fix.patch"), Some(&patch));

    let generated = BTreeMap::from([(
        "_service:download_files:fix.patch".to_string(),
        format!("{:x}", md5::compute(&patch)),
    )]);
    let mut gateway = FakeObsGateway::default();
    gateway.source_file_bytes_by_key.insert(
        (
            "devel:foo".to_string(),
            "foo".to_string(),
            "_service:download_files:fix.patch".to_string(),
        ),
        patch.clone(),
    );
    let bytes = read_byte_evidence(
        &gateway,
        &generated,
        ByteEvidenceArm::Obs {
            project: "devel:foo",
            package: "foo",
        },
    )
    .expect("no auth failure")
    .expect("generated byte evidence");
    assert_eq!(bytes.get("fix.patch"), Some(&patch));

    let hashless = BTreeMap::from([("fix.patch".to_string(), "-".to_string())]);
    assert!(
        read_byte_evidence(
            &gateway,
            &hashless,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .is_none()
    );
}

#[test]
fn read_byte_evidence_bounds_and_duplicate_plain_name() {
    // Aggregate oversize and entry-count oversize are
    // no evidence; a generated duplicate keys by plain
    // name, and duplicates carrying differing bytes are
    // no evidence — which copy the byte rules would
    // judge is ambiguous, so the leg reads Unknown
    // instead of judging the first copy.
    let big = vec![b'x'; 60 * 1024 * 1024];
    let listing = BTreeMap::from([
        ("a.patch".to_string(), format!("{:x}", md5::compute(&big))),
        ("b.patch".to_string(), format!("{:x}", md5::compute(&big))),
    ]);
    let mut gateway = FakeObsGateway::default();
    for name in ["a.patch", "b.patch"] {
        gateway.source_file_bytes_by_key.insert(
            ("devel:foo".to_string(), "foo".to_string(), name.to_string()),
            big.clone(),
        );
    }
    assert!(
        read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .is_none(),
        "aggregate over 100 MiB is no evidence"
    );

    // Duplicates of one plain name count toward the
    // aggregate too: generated + committed at 60 MiB
    // each is no evidence, exactly as distinct names.
    let dup_listing = BTreeMap::from([
        (
            "_service:download_files:fix.patch".to_string(),
            format!("{:x}", md5::compute(&big)),
        ),
        ("fix.patch".to_string(), format!("{:x}", md5::compute(&big))),
    ]);
    let mut gateway = FakeObsGateway::default();
    for name in ["_service:download_files:fix.patch", "fix.patch"] {
        gateway.source_file_bytes_by_key.insert(
            ("devel:foo".to_string(), "foo".to_string(), name.to_string()),
            big.clone(),
        );
    }
    assert!(
        read_byte_evidence(
            &gateway,
            &dup_listing,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .is_none(),
        "duplicate plain-name reads over 100 MiB aggregate are no evidence"
    );

    // Duplicates of one plain name, every read canned
    // to succeed: only the pre-count refuses, the
    // distinct-name bound never triggers.
    let patch = b"--- a/x\n+++ b/x\n".to_vec();
    let many: BTreeMap<String, String> = (0..1025)
        .map(|i| {
            (
                format!("_service:s{i}:fix.patch"),
                format!("{:x}", md5::compute(&patch)),
            )
        })
        .collect();
    let mut gateway = FakeObsGateway::default();
    for name in many.keys() {
        gateway.source_file_bytes_by_key.insert(
            ("devel:foo".to_string(), "foo".to_string(), name.clone()),
            patch.clone(),
        );
    }
    assert!(
        read_byte_evidence(
            &gateway,
            &many,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .is_none(),
        "entry count over the bound is refused before reads"
    );

    let generated = b"--- a/x\n+++ b/x\n".to_vec();
    let committed = b"--- a/y\n+++ b/y\n".to_vec();
    let listing = BTreeMap::from([
        (
            "_service:download_files:fix.patch".to_string(),
            format!("{:x}", md5::compute(&generated)),
        ),
        (
            "fix.patch".to_string(),
            format!("{:x}", md5::compute(&committed)),
        ),
    ]);
    let mut gateway = FakeObsGateway::default();
    gateway.source_file_bytes_by_key.insert(
        (
            "devel:foo".to_string(),
            "foo".to_string(),
            "_service:download_files:fix.patch".to_string(),
        ),
        generated.clone(),
    );
    gateway.source_file_bytes_by_key.insert(
        (
            "devel:foo".to_string(),
            "foo".to_string(),
            "fix.patch".to_string(),
        ),
        committed,
    );
    assert!(
        read_byte_evidence(
            &gateway,
            &listing,
            ByteEvidenceArm::Obs {
                project: "devel:foo",
                package: "foo",
            },
        )
        .expect("no auth failure")
        .is_none(),
        "duplicate plain-name entries with differing bytes are no evidence"
    );
    // The same bytes on both copies are one evidence.
    gateway.source_file_bytes_by_key.insert(
        (
            "devel:foo".to_string(),
            "foo".to_string(),
            "fix.patch".to_string(),
        ),
        generated.clone(),
    );
    let listing = BTreeMap::from([
        (
            "_service:download_files:fix.patch".to_string(),
            format!("{:x}", md5::compute(&generated)),
        ),
        (
            "fix.patch".to_string(),
            format!("{:x}", md5::compute(&generated)),
        ),
    ]);
    let bytes = read_byte_evidence(
        &gateway,
        &listing,
        ByteEvidenceArm::Obs {
            project: "devel:foo",
            package: "foo",
        },
    )
    .expect("no auth failure")
    .expect("duplicate byte evidence with identical bytes");
    assert_eq!(bytes.get("fix.patch"), Some(&generated));
}

#[test]
fn read_byte_evidence_propagates_auth_failure() {
    // A rejected byte fetch is an authentication
    // failure, not missing evidence: it propagates
    // instead of reading as no evidence.
    let patch = b"--- a/x\n+++ b/x\n".to_vec();
    let listing = BTreeMap::from([(
        "fix.patch".to_string(),
        format!("{:x}", md5::compute(&patch)),
    )]);
    let mut gateway = FakeObsGateway::default();
    gateway.source_file_err_by_key.insert(
        (
            "devel:foo".to_string(),
            "foo".to_string(),
            "fix.patch".to_string(),
        ),
        GeectlError::new(ErrorKind::AuthFailed, "unauthorized"),
    );
    let error = read_byte_evidence(
        &gateway,
        &listing,
        ByteEvidenceArm::Obs {
            project: "devel:foo",
            package: "foo",
        },
    )
    .expect_err("auth failure propagates");
    assert_eq!(error.kind(), ErrorKind::AuthFailed);
}

#[test]
fn read_byte_evidence_caps_obs_read_at_remaining_budget() {
    // The OBS read cap is the remaining aggregate
    // budget: a first file held shrinks the second
    // read's cap, and a full budget reads nothing more.
    let first = vec![b'x'; 40 * 1024 * 1024];
    let second = b"--- a/y\n+++ b/y\n".to_vec();
    let listing = BTreeMap::from([
        ("a.patch".to_string(), format!("{:x}", md5::compute(&first))),
        (
            "b.patch".to_string(),
            format!("{:x}", md5::compute(&second)),
        ),
    ]);
    let mut gateway = FakeObsGateway::default();
    gateway.source_file_bytes_by_key.insert(
        (
            "devel:foo".to_string(),
            "foo".to_string(),
            "a.patch".to_string(),
        ),
        first,
    );
    gateway.source_file_bytes_by_key.insert(
        (
            "devel:foo".to_string(),
            "foo".to_string(),
            "b.patch".to_string(),
        ),
        second,
    );
    let bytes = read_byte_evidence(
        &gateway,
        &listing,
        ByteEvidenceArm::Obs {
            project: "devel:foo",
            package: "foo",
        },
    )
    .expect("no auth failure")
    .expect("byte evidence within budget");
    assert_eq!(bytes.len(), 2);
    assert_eq!(
        *gateway.source_file_bytes_caps.borrow(),
        vec![100 * 1024 * 1024, 60 * 1024 * 1024],
        "each OBS read is capped at the remaining evidence budget"
    );
}

#[test]
fn snapshot_mismatch_dash_for_a_validated_file_is_a_mismatch() {
    let mut files = BTreeMap::new();
    files.insert("foo.spec".to_string(), "spec".to_string());
    files.insert("foo.changes".to_string(), "changes".to_string());
    let snapshot = PackageSnapshot {
        files,
        ..Default::default()
    };
    let mut listing = BTreeMap::new();
    listing.insert("foo.spec".to_string(), obs_content_md5("spec"));
    listing.insert("foo.changes".to_string(), "-".to_string());
    assert_eq!(
        snapshot_mismatch(
            &snapshot,
            &["foo.spec".to_string(), "foo.changes".to_string()],
            &listing,
            obs_content_md5,
        ),
        Some("foo.changes".to_string())
    );
}

#[test]
fn snapshot_mismatch_dash_for_an_unvalidated_file_is_skipped() {
    let mut files = BTreeMap::new();
    files.insert("foo.spec".to_string(), "spec".to_string());
    files.insert("foo.changes".to_string(), "changes".to_string());
    files.insert("foo-crash.patch".to_string(), "patch".to_string());
    let snapshot = PackageSnapshot {
        files,
        ..Default::default()
    };
    let mut listing = BTreeMap::new();
    listing.insert("foo.spec".to_string(), obs_content_md5("spec"));
    listing.insert("foo.changes".to_string(), obs_content_md5("changes"));
    listing.insert("foo-crash.patch".to_string(), "-".to_string());
    assert_eq!(
        snapshot_mismatch(
            &snapshot,
            &["foo.spec".to_string(), "foo.changes".to_string()],
            &listing,
            obs_content_md5,
        ),
        None
    );
}

#[test]
fn target_snapshot_mismatch_dash_and_empty_never_verify() {
    // A base listing entry carrying no hash proves nothing
    // about the snapshot bytes beside it, and an empty
    // snapshot is no snapshot: both fail closed.
    let snapshot = PackageSnapshot {
        files: BTreeMap::from([("foo.spec".to_string(), "spec".to_string())]),
        ..Default::default()
    };
    let listing = BTreeMap::from([("foo.spec".to_string(), "-".to_string())]);
    let reason = target_snapshot_mismatch(Some(&snapshot), None, Some(&listing), obs_content_md5)
        .expect("dash listing entry is unverified");
    assert!(reason.contains("foo.spec"), "{reason}");
    let empty = PackageSnapshot {
        files: BTreeMap::new(),
        ..Default::default()
    };
    let reason = target_snapshot_mismatch(Some(&empty), None, Some(&listing), obs_content_md5)
        .expect("empty snapshot is unverified");
    assert!(reason.contains("empty"), "{reason}");
}

#[test]
fn changelog_validate_options_threads_the_submitter_identity() {
    let options = Worker::changelog_validate_options();
    assert_eq!(options.expected_author, Some(CHANGELOG_AUTHOR));
    assert!(options.releases.is_none());
}

#[test]
fn changelog_validate_options_let_a_clean_tree_pass() {
    let (local, target) = changelog_snapshot_pair(CHANGELOG_AUTHOR);
    assert_eq!(
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &Worker::changelog_validate_options(),
            "1.1",
            "foo.spec",
            &ExpectedRefs::default()
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn changelog_validate_options_fail_an_entry_under_another_author() {
    let (local, target) = changelog_snapshot_pair("Someone Else <someone@example.com>");
    match validate_changelog_snapshots(
        &local,
        Some(&target),
        &Worker::changelog_validate_options(),
        "1.1",
        "foo.spec",
        &ExpectedRefs::default(),
    ) {
        CheckOutcome::Fail { reason } => {
            assert!(
                reason.contains("entry-author-matches-submitter"),
                "fail names the author rule: {reason}"
            );
        }
        other => panic!("expected Fail on the mismatched author, got {other:?}"),
    }
}

#[test]
fn gitea_changelog_outcome_fails_an_entry_under_another_author() {
    // The Gitea arm threads the submitter identity too: a fix
    // branch entry under another author fails the changelog
    // check, naming the author rule. The OBS-arm tests pin
    // only the target-Some shape; this pins the target-None
    // shape through `gitea_changelog_outcome`.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_leap_16_foo();
    let branch_spec = changelog_spec("1.9");
    let branch_changes =
        changelog_branch_changes_under_author("Someone Else <someone@example.com>");
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec.clone(),
    );
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes.clone(),
    );
    can_gitea_base_target(&mut gateway);
    let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &leap_16_entry("foo"),
            None,
            None,
            Some("home:scarabeus_iv".to_string()),
        )
        .unwrap();
    match worker.gitea_changelog_outcome(
        &plan,
        &gateway,
        "scarabeus_iv",
        "foo",
        "foo-leap-16.0",
        "pool",
        "slfo-1.2",
        &listing,
    ) {
        Ok((CheckOutcome::Fail { reason }, _, _, _)) => {
            assert!(
                reason.contains("entry-author-matches-submitter"),
                "fail names the author rule: {reason}"
            );
        }
        other => panic!("expected Fail on the mismatched author, got {other:?}"),
    }
}

#[test]
fn plan_mode_reads_matching_intent_from_orphan_list() {
    // The spawn's matching intent stands in the orphan
    // list beside a distinct primary: its restrictive
    // stamp judges the plan, never the primary's live
    // stamp or the spawn's alone.
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut entry = entry("foo");
    let mut spawn =
        crate::queue::SpawnRecord::new("run-a", "cid-a", "renamed-a", "/srv/work/run-a");
    spawn.mode = Some(crate::live_gate::LiveGate::Live);
    entry.spawn_record = Some(spawn);
    entry.dispatch_intent = Some(
        crate::queue::DispatchIntent::new("run-other", "1000")
            .with_mode(Some(crate::live_gate::LiveGate::Live)),
    );
    entry.dispatch_orphans = vec![
        crate::queue::DispatchIntent::new("run-a", "1000")
            .with_mode(Some(crate::live_gate::LiveGate::Testing)),
    ];
    let plan = worker.build_plan(&entry, None, None, None).unwrap();
    assert_eq!(plan.mode, Some(crate::live_gate::LiveGate::Testing));
}

#[test]
fn plan_mode_ignores_distinct_primary_intent_beside_live_spawn() {
    // A spawn with no matching intent judges by its own
    // stamp: a distinct primary intent's restrictive mode
    // belongs to another run and must not change this
    // spawn's effective mode. Without a spawn, the primary
    // intent still judges.
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut entry = entry("foo");
    let mut spawn =
        crate::queue::SpawnRecord::new("run-a", "cid-a", "renamed-a", "/srv/work/run-a");
    spawn.mode = Some(crate::live_gate::LiveGate::Live);
    entry.spawn_record = Some(spawn);
    entry.dispatch_intent = Some(
        crate::queue::DispatchIntent::new("run-other", "1000")
            .with_mode(Some(crate::live_gate::LiveGate::Testing)),
    );
    let plan = worker.build_plan(&entry, None, None, None).unwrap();
    assert_eq!(plan.mode, Some(crate::live_gate::LiveGate::Live));
    entry.spawn_record = None;
    let plan = worker.build_plan(&entry, None, None, None).unwrap();
    assert_eq!(plan.mode, Some(crate::live_gate::LiveGate::Testing));
}

#[test]
fn changelog_outcome_unknown_when_branch_moves_between_reads() {
    // The listing the gate read first names the old branch
    // contents; the snapshot it then validates carries new
    // contents. The validated bytes are not the stamped
    // bytes, so the check reads Unknown naming the moved
    // file instead of stamping a tree the gate never
    // validated.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    let branch_spec = changelog_spec("2.0");
    let branch_changes = changelog_branch_changes(None);
    gateway.source_files = Ok(gate_tree_files_for(
        &changelog_spec("1.9"),
        &changelog_target_changes(),
    ));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec,
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes,
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_devel_base_listing(&mut gateway);
    let listing = gate_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes());
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    match worker.changelog_outcome(
        &plan,
        &gateway,
        "home:scarabeus_iv:branches:foo-2.0",
        "foo",
        "foo",
        Some(("devel:languages:python", "foo")),
        &listing,
    ) {
        Ok((CheckOutcome::Unknown { reason }, _, _, _)) => {
            assert!(reason.contains("moved"), "unknown names the move: {reason}");
            assert!(
                reason.contains("foo.changes"),
                "unknown names the moved file: {reason}"
            );
        }
        other => panic!("expected Unknown on the moved branch, got {other:?}"),
    }
}

#[test]
fn changelog_outcome_passes_on_a_clean_backport() {
    // A clean backport entry reads Pass with no
    // template match asked for.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    let branch_spec = changelog_spec("1.9");
    let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
    gateway.source_files_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
        ),
        gate_tree_files_for(&branch_spec, &branch_changes),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec.clone(),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes.clone(),
    );
    gateway.source_file_by_key.insert(
        (
            "openSUSE:Leap:16.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "openSUSE:Leap:16.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_leap_base_listing(&mut gateway);
    let listing = gate_tree_files_for(&branch_spec, &branch_changes);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &leap_16_entry("foo"),
            None,
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    match worker.changelog_outcome(
        &plan,
        &gateway,
        "home:scarabeus_iv:branches:foo-2.0",
        "foo",
        "foo",
        Some(("openSUSE:Leap:16.0", "foo")),
        &listing,
    ) {
        Ok((CheckOutcome::Pass, _, _, _)) => (),
        other => panic!("expected Pass on a clean backport, got {other:?}"),
    }
}

#[test]
fn changelog_outcome_fails_an_unchanged_entry() {
    // A branch entry identical to the target entry carries no
    // change: the validator refuses it, so the run cannot
    // file on it. The run-level test pins the filing
    // decision; this pins the verdict.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    let branch_spec = changelog_spec("2.0");
    let branch_changes = changelog_target_changes();
    gateway.source_files = Ok(gate_tree_files_for(&branch_spec, &branch_changes));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec.clone(),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes.clone(),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_devel_base_listing(&mut gateway);
    let listing = gate_tree_files_for(&branch_spec, &branch_changes);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    match worker.changelog_outcome(
        &plan,
        &gateway,
        "home:scarabeus_iv:branches:foo-2.0",
        "foo",
        "foo",
        Some(("devel:languages:python", "foo")),
        &listing,
    ) {
        Ok((CheckOutcome::Fail { reason }, _, _, _)) => {
            assert!(
                reason.contains("submission-carries-entry"),
                "fail names the carried-entry rule: {reason}"
            );
        }
        other => panic!("expected Fail on the unchanged entry, got {other:?}"),
    }
}

#[test]
fn changelog_outcome_fails_an_empty_entry() {
    // A branch entry with a header but no body lines carries
    // no change either: the validator refuses it, so the run
    // cannot file on it.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    let branch_spec = changelog_spec("2.0");
    let branch_changes = "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n".to_string()
        + &changelog_target_changes();
    gateway.source_files = Ok(gate_tree_files_for(&branch_spec, &branch_changes));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec.clone(),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes.clone(),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_devel_base_listing(&mut gateway);
    let listing = gate_tree_files_for(&branch_spec, &branch_changes);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    match worker.changelog_outcome(
        &plan,
        &gateway,
        "home:scarabeus_iv:branches:foo-2.0",
        "foo",
        "foo",
        Some(("devel:languages:python", "foo")),
        &listing,
    ) {
        Ok((CheckOutcome::Fail { reason }, _, _, _)) => {
            assert!(
                reason.contains("changes-file-format"),
                "fail names the format rule: {reason}"
            );
            assert!(
                reason.contains("entry has no body"),
                "fail names the empty entry: {reason}"
            );
        }
        other => panic!("expected Fail on the empty entry, got {other:?}"),
    }
}

#[test]
fn gitea_changelog_outcome_unknown_when_branch_moves_between_reads() {
    // Gitea arm, same shape as the OBS moved-branch test:
    // the listing names the old blob SHAs, the snapshot
    // carries new contents.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_leap_16_foo();
    let branch_spec = changelog_spec("1.9");
    let branch_changes = changelog_branch_changes_backport();
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec.clone(),
    );
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes.clone(),
    );
    can_gitea_base_target(&mut gateway);
    let listing = gitea_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes());
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &leap_16_entry("foo"),
            None,
            None,
            Some("home:scarabeus_iv".to_string()),
        )
        .unwrap();
    match worker.gitea_changelog_outcome(
        &plan,
        &gateway,
        "scarabeus_iv",
        "foo",
        "foo-leap-16.0",
        "pool",
        "slfo-1.2",
        &listing,
    ) {
        Ok((CheckOutcome::Unknown { reason }, _, _, _)) => {
            assert!(reason.contains("moved"), "unknown names the move: {reason}");
            assert!(
                reason.contains("foo.changes"),
                "unknown names the moved file: {reason}"
            );
        }
        other => panic!("expected Unknown on the moved branch, got {other:?}"),
    }
}

#[test]
fn gitea_changelog_outcome_passes_on_a_clean_backport() {
    // Gitea arm, the valid shape: the pool base gives the
    // validator its target, so a clean backport entry reads
    // Pass — the arm can go GREEN, which it could not do targetless.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_leap_16_foo();
    let branch_spec = changelog_spec("1.9");
    let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec.clone(),
    );
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes.clone(),
    );
    can_gitea_base_target(&mut gateway);
    let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &leap_16_entry("foo"),
            None,
            None,
            Some("home:scarabeus_iv".to_string()),
        )
        .unwrap();
    match worker.gitea_changelog_outcome(
        &plan,
        &gateway,
        "scarabeus_iv",
        "foo",
        "foo-leap-16.0",
        "pool",
        "slfo-1.2",
        &listing,
    ) {
        Ok((CheckOutcome::Pass, _, _, _)) => (),
        other => panic!("expected Pass on a clean backport, got {other:?}"),
    }
}

#[test]
fn gate_target_project_names_the_leap_kind_on_the_gitea_arm() {
    // The Gitea arm resolves no OBS changelog target: the
    // downgrade rule classifies by the Leap release project
    // instead of skipping. A resolved changelog target wins;
    // no target off the Gitea arm stays None (source leg
    // Unknown, never a proven Pass over an unjudged rule).
    let leap = Target::Leap {
        version: "16.0".to_string(),
    };
    assert_eq!(
        gate_target_project(None, true, &leap).as_deref(),
        Some("openSUSE:Leap:16.0")
    );
    assert_eq!(
        gate_target_project(Some("devel:languages:python"), true, &leap).as_deref(),
        Some("devel:languages:python")
    );
    assert_eq!(gate_target_project(None, false, &leap), None);
    assert_eq!(gate_target_project(None, false, &Target::Factory), None);
}

fn ownership_owner(persons: &[(&str, &str)], groups: &[(&str, &str)]) -> geectl::obs::Owner {
    let role = |(name, role): &(&str, &str)| geectl::obs::NamedRole {
        name: name.to_string(),
        role: role.to_string(),
        email: None,
        realname: None,
    };
    geectl::obs::Owner {
        root_project: "openSUSE:Factory".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("foo".to_string()),
        persons: persons.iter().map(role).collect(),
        groups: groups.iter().map(role).collect(),
    }
}

fn new_package_gateway() -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    gateway
}

fn confirmed_person(login: &str) -> geectl::obs::Person {
    geectl::obs::Person {
        login: login.to_string(),
        email: None,
        realname: None,
        state: "confirmed".to_string(),
    }
}

#[test]
fn ownership_leg_passes_existing_and_maintenance_filings() {
    // Factory already holds foo (the fake's default listing
    // reads Ok): no ownership read decides, empty owners
    // still pass. Maintenance introduces nothing either.
    let gateway = FakeObsGateway::new();
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
        CheckOutcome::Pass
    );
    let gateway = new_package_gateway();
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), true).unwrap(),
        CheckOutcome::Pass
    );
}

#[test]
fn ownership_leg_judges_new_package_holders() {
    let mut gateway = new_package_gateway();
    gateway.owners = Ok(vec![ownership_owner(
        &[("alice", "bugowner"), ("alice", "maintainer")],
        &[],
    )]);
    gateway
        .persons
        .insert("alice".to_string(), Ok(confirmed_person("alice")));
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
        CheckOutcome::Pass
    );

    // No holders at all: proven-empty, refuse.
    let gateway = new_package_gateway();
    match ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap() {
        CheckOutcome::Fail { reason } => assert!(reason.contains("bugowner"), "{reason}"),
        other => panic!("expected Fail, got {other:?}"),
    }

    // A bugowner who does not exist (person read 404s in
    // the fake) refuses even with a live maintainer.
    let mut gateway = new_package_gateway();
    gateway.owners = Ok(vec![ownership_owner(
        &[("ghost", "bugowner"), ("alice", "maintainer")],
        &[],
    )]);
    gateway
        .persons
        .insert("alice".to_string(), Ok(confirmed_person("alice")));
    match ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap() {
        CheckOutcome::Fail { reason } => assert!(reason.contains("ghost"), "{reason}"),
        other => panic!("expected Fail, got {other:?}"),
    }
}

#[test]
fn ownership_leg_group_needs_an_active_member() {
    let mut gateway = new_package_gateway();
    gateway.owners = Ok(vec![ownership_owner(
        &[("alice", "maintainer")],
        &[("team", "bugowner")],
    )]);
    gateway
        .persons
        .insert("alice".to_string(), Ok(confirmed_person("alice")));
    gateway.group_members = Ok(vec!["ghost".to_string()]);
    match ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap() {
        CheckOutcome::Fail { reason } => {
            assert!(reason.contains("team"), "{reason}");
            assert!(reason.contains("active"), "{reason}");
        }
        other => panic!("expected Fail, got {other:?}"),
    }
    gateway
        .persons
        .insert("ghost".to_string(), Ok(confirmed_person("ghost")));
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
        CheckOutcome::Pass
    );
}

#[test]
fn ownership_leg_counts_project_scoped_and_ignores_other_packages() {
    // Project-scoped holders (devel project / ancestors)
    // count; an entry for another package names someone
    // else's ownership and never counts.
    let mut gateway = new_package_gateway();
    let mut project_entry = ownership_owner(&[("alice", "bugowner"), ("alice", "maintainer")], &[]);
    project_entry.package = None;
    let mut other_entry = ownership_owner(&[("mallory", "bugowner")], &[]);
    other_entry.package = Some("bar".to_string());
    gateway.owners = Ok(vec![project_entry, other_entry]);
    gateway
        .persons
        .insert("alice".to_string(), Ok(confirmed_person("alice")));
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
        CheckOutcome::Pass
    );
    // Only the other package's entry: proven-empty here.
    let mut gateway = new_package_gateway();
    let mut other_entry = ownership_owner(&[("alice", "bugowner"), ("alice", "maintainer")], &[]);
    other_entry.package = Some("bar".to_string());
    gateway.owners = Ok(vec![other_entry]);
    gateway
        .persons
        .insert("alice".to_string(), Ok(confirmed_person("alice")));
    assert!(matches!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn ownership_leg_auth_failure_propagates_and_unread_factory_is_unknown() {
    let auth = || GeectlError::new(ErrorKind::AuthFailed, "unauthorized");
    // Factory-existence read auth failure aborts.
    let mut gateway = FakeObsGateway::new();
    gateway
        .source_files_err_by_key
        .insert(("openSUSE:Factory".to_string(), "foo".to_string()), auth());
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    // Factory listing unread for another reason: Unknown,
    // never judged as new or existing.
    let mut gateway = FakeObsGateway::new();
    gateway.source_files_err_by_key.insert(
        ("openSUSE:Factory".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::ServerError, "boom"),
    );
    assert!(matches!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
        CheckOutcome::Unknown { .. }
    ));
    // Owner-search auth failure aborts.
    let mut gateway = new_package_gateway();
    gateway.owners = Err(auth());
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    // Person-read auth failure aborts. The acting login
    // is someone else: the acting holder needs no read,
    // authentication already proves that holder live.
    let mut gateway = new_package_gateway();
    gateway.acting_login = Some("bob".to_string());
    gateway.owners = Ok(vec![ownership_owner(
        &[("alice", "bugowner"), ("alice", "maintainer")],
        &[],
    )]);
    gateway.persons.insert("alice".to_string(), Err(auth()));
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    // Group-read auth failure aborts.
    let mut gateway = new_package_gateway();
    gateway.owners = Ok(vec![ownership_owner(
        &[("alice", "maintainer")],
        &[("team", "bugowner")],
    )]);
    gateway
        .persons
        .insert("alice".to_string(), Ok(confirmed_person("alice")));
    gateway.group_members = Err(auth());
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
}

#[test]
fn ownership_leg_dead_ancestor_beside_live_package_holder_passes_unread() {
    // Package-scoped alice holds both roles live; ancestor
    // entries name holders whose person read would abort on
    // auth failure. A proven-live role reads no further
    // holders, so the ancestor holders are never read and
    // cannot red (or abort) a well-owned filing.
    let mut gateway = new_package_gateway();
    let mut ancestor = ownership_owner(
        &[
            ("locked-ancestor", "bugowner"),
            ("locked-ancestor", "maintainer"),
        ],
        &[("ancestor-team", "maintainer")],
    );
    ancestor.package = None;
    gateway.owners = Ok(vec![
        ownership_owner(&[("alice", "bugowner"), ("alice", "maintainer")], &[]),
        ancestor,
    ]);
    gateway
        .persons
        .insert("alice".to_string(), Ok(confirmed_person("alice")));
    gateway.persons.insert(
        "locked-ancestor".to_string(),
        Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
    );
    gateway.group_members = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    assert_eq!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
        CheckOutcome::Pass
    );
}

#[test]
fn ownership_leg_unread_owners_is_unknown() {
    let mut gateway = new_package_gateway();
    gateway.owners = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
    assert!(matches!(
        ownership_gate_outcome(&gateway, &factory_plan_with_instance(""), false).unwrap(),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn changelog_outcome_reads_every_spec_in_the_listing() {
    // Multi-spec package: the snapshot the daemon judges
    // carries every spec/changes in the exact listing, not
    // only the stem pair, and the target snapshot carries
    // the same names so the second spec's downgrade and
    // copyright comparisons judge too.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    let branch_spec = changelog_spec("2.0");
    let branch_changes = changelog_branch_changes(None);
    let bar_spec = "Name:           bar\nVersion:        1.0\nRelease:        0\nSummary:        Bar\nLicense:        MIT\nSource0:        bar-1.0.tar.gz\n\n%description\nBar.\n\n%changelog\n".to_string();
    let bar_changes = changelog_target_changes();
    let mut listing = gate_tree_files_for(&branch_spec, &branch_changes);
    listing.insert("bar.spec".to_string(), obs_content_md5(&bar_spec));
    listing.insert("bar.changes".to_string(), obs_content_md5(&bar_changes));
    listing.insert(
        "bar-1.0.tar.gz".to_string(),
        obs_content_md5("tarball:bar-1.0.tar.gz"),
    );
    for (project, package, name, text) in [
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo.spec",
            branch_spec.clone(),
        ),
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo.changes",
            branch_changes.clone(),
        ),
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "bar.spec",
            bar_spec.clone(),
        ),
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "bar.changes",
            bar_changes.clone(),
        ),
        (
            "devel:languages:python",
            "foo",
            "foo.spec",
            changelog_spec("1.9"),
        ),
        (
            "devel:languages:python",
            "foo",
            "foo.changes",
            changelog_target_changes(),
        ),
        (
            "devel:languages:python",
            "foo",
            "bar.spec",
            bar_spec.clone(),
        ),
        (
            "devel:languages:python",
            "foo",
            "bar.changes",
            bar_changes.clone(),
        ),
    ] {
        gateway.source_file_by_key.insert(
            (project.to_string(), package.to_string(), name.to_string()),
            text,
        );
    }
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    let (_, local, target, _) = worker
        .changelog_outcome(
            &plan,
            &gateway,
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo",
            Some(("devel:languages:python", "foo")),
            &listing,
        )
        .unwrap();
    let local = local.expect("local snapshot");
    assert_eq!(local.files.get("bar.spec"), Some(&bar_spec), "{local:?}");
    assert_eq!(
        local.files.get("bar.changes"),
        Some(&bar_changes),
        "{local:?}"
    );
    let target = target.expect("target snapshot");
    assert_eq!(target.files.get("bar.spec"), Some(&bar_spec), "{target:?}");
}

#[test]
fn gitea_changelog_outcome_reads_every_spec_in_the_listing() {
    // Gitea arm, same shape: every spec/changes in the fix
    // branch listing is read and hash-verified, and the pool
    // base snapshot carries the same names.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_leap_16_foo();
    let branch_spec = changelog_spec("1.9");
    let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
    let bar_spec = "Name:           bar\nVersion:        1.0\nRelease:        0\nSummary:        Bar\nLicense:        MIT\nSource0:        bar-1.0.tar.gz\n\n%description\nBar.\n\n%changelog\n".to_string();
    let bar_changes = changelog_target_changes();
    let mut listing = gitea_tree_files_for(&branch_spec, &branch_changes);
    listing.insert("bar.spec".to_string(), gitea_blob_sha(&bar_spec));
    listing.insert("bar.changes".to_string(), gitea_blob_sha(&bar_changes));
    listing.insert(
        "bar-1.0.tar.gz".to_string(),
        gitea_blob_sha("tarball:bar-1.0.tar.gz"),
    );
    for (owner, branch, name, text) in [
        (
            "scarabeus_iv",
            "foo-leap-16.0",
            "foo.spec",
            branch_spec.clone(),
        ),
        (
            "scarabeus_iv",
            "foo-leap-16.0",
            "foo.changes",
            branch_changes.clone(),
        ),
        (
            "scarabeus_iv",
            "foo-leap-16.0",
            "bar.spec",
            bar_spec.clone(),
        ),
        (
            "scarabeus_iv",
            "foo-leap-16.0",
            "bar.changes",
            bar_changes.clone(),
        ),
        ("pool", "slfo-1.2", "foo.spec", changelog_spec("1.9")),
        (
            "pool",
            "slfo-1.2",
            "foo.changes",
            changelog_target_changes(),
        ),
        ("pool", "slfo-1.2", "bar.spec", bar_spec.clone()),
        ("pool", "slfo-1.2", "bar.changes", bar_changes.clone()),
    ] {
        gateway.gitea_file_by_key.insert(
            (
                owner.to_string(),
                "foo".to_string(),
                branch.to_string(),
                name.to_string(),
            ),
            text,
        );
    }
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &leap_16_entry("foo"),
            None,
            None,
            Some("home:scarabeus_iv".to_string()),
        )
        .unwrap();
    let (_, local, target, _) = worker
        .gitea_changelog_outcome(
            &plan,
            &gateway,
            "scarabeus_iv",
            "foo",
            "foo-leap-16.0",
            "pool",
            "slfo-1.2",
            &listing,
        )
        .unwrap();
    let local = local.expect("local snapshot");
    assert_eq!(local.files.get("bar.spec"), Some(&bar_spec), "{local:?}");
    let target = target.expect("target snapshot");
    assert_eq!(target.files.get("bar.spec"), Some(&bar_spec), "{target:?}");
}

#[test]
fn changelog_outcome_target_without_changes_retains_spec_bytes() {
    // The target carries a spec but no stem `.changes`
    // (changelog in `%changelog`): the read spec bytes are
    // the downgrade/copyright base and must not be
    // discarded with the missing `.changes`.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    let branch_spec = changelog_spec("2.0");
    let branch_changes = changelog_branch_changes(None);
    let listing = gate_tree_files_for(&branch_spec, &branch_changes);
    for (project, name, text) in [
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo.spec",
            branch_spec.clone(),
        ),
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo.changes",
            branch_changes.clone(),
        ),
        ("devel:languages:python", "foo.spec", changelog_spec("3.0")),
    ] {
        gateway.source_file_by_key.insert(
            (project.to_string(), "foo".to_string(), name.to_string()),
            text,
        );
    }
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    let (_, _local, target, _) = worker
        .changelog_outcome(
            &plan,
            &gateway,
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo",
            Some(("devel:languages:python", "foo")),
            &listing,
        )
        .unwrap();
    let target = target.expect("spec-only target snapshot retained");
    assert_eq!(
        target.files.get("foo.spec"),
        Some(&changelog_spec("3.0")),
        "{target:?}"
    );
}

#[test]
fn gitea_changelog_outcome_base_without_changes_retains_spec_bytes() {
    // Gitea arm, same shape: the pool base carries a spec
    // but no stem `.changes`; its spec bytes are the
    // downgrade base and stay.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_leap_16_foo();
    let branch_spec = changelog_spec("1.9");
    let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec.clone(),
    );
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes.clone(),
    );
    gateway.gitea_file_by_key.insert(
        (
            "pool".to_string(),
            "foo".to_string(),
            "slfo-1.2".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("3.0"),
    );
    let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &leap_16_entry("foo"),
            None,
            None,
            Some("home:scarabeus_iv".to_string()),
        )
        .unwrap();
    let (_, _local, target, _) = worker
        .gitea_changelog_outcome(
            &plan,
            &gateway,
            "scarabeus_iv",
            "foo",
            "foo-leap-16.0",
            "pool",
            "slfo-1.2",
            &listing,
        )
        .unwrap();
    let target = target.expect("spec-only pool base snapshot retained");
    assert_eq!(
        target.files.get("foo.spec"),
        Some(&changelog_spec("3.0")),
        "{target:?}"
    );
}

#[test]
fn changelog_outcome_case_variant_stem_changes_reads() {
    // The branch listing carries `foo.CHANGES`: the listing
    // predicate reads it into the snapshot, so the stem
    // check must accept the same spelling instead of
    // discarding the snapshot as changeless.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    let branch_spec = changelog_spec("2.0");
    let branch_changes = changelog_branch_changes(None);
    let mut listing = gate_tree_files_for(&branch_spec, &branch_changes);
    listing.remove("foo.changes");
    listing.insert("foo.CHANGES".to_string(), obs_content_md5(&branch_changes));
    for (project, name, text) in [
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo.spec",
            branch_spec.clone(),
        ),
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo.CHANGES",
            branch_changes.clone(),
        ),
        ("devel:languages:python", "foo.spec", changelog_spec("1.9")),
        (
            "devel:languages:python",
            "foo.changes",
            changelog_target_changes(),
        ),
    ] {
        gateway.source_file_by_key.insert(
            (project.to_string(), "foo".to_string(), name.to_string()),
            text,
        );
    }
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    let (_, local, _target, _) = worker
        .changelog_outcome(
            &plan,
            &gateway,
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo",
            Some(("devel:languages:python", "foo")),
            &listing,
        )
        .unwrap();
    let local = local.expect("case-variant stem changes snapshot");
    assert_eq!(
        local.files.get("foo.CHANGES"),
        Some(&branch_changes),
        "{local:?}"
    );
}

#[test]
fn changelog_outcome_renamed_target_spec_and_listing_failures() {
    // The target package's spec stands under a renamed
    // file: the target listing names it, so the snapshot
    // carries it and the comparison judges. A failed
    // target listing (auth or server) propagates instead
    // of silently narrowing the snapshot to Unknown; a
    // missing target package is a new package.
    let dry = DryRun::new(true);
    let branch_spec = changelog_spec("2.0");
    let branch_changes = changelog_branch_changes(None);
    let listing = gate_tree_files_for(&branch_spec, &branch_changes);
    let renamed_spec = changelog_spec("1.9");
    let setup = |gateway: &mut FakeObsGateway| {
        for (project, name, text) in [
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo.spec",
                branch_spec.clone(),
            ),
            (
                "home:scarabeus_iv:branches:foo-2.0",
                "foo.changes",
                branch_changes.clone(),
            ),
            (
                "devel:languages:python",
                "renamed.spec",
                renamed_spec.clone(),
            ),
            (
                "devel:languages:python",
                "renamed.changes",
                changelog_target_changes(),
            ),
        ] {
            gateway.source_file_by_key.insert(
                (project.to_string(), "foo".to_string(), name.to_string()),
                text,
            );
        }
        gateway.source_files_by_key.insert(
            ("devel:languages:python".to_string(), "foo".to_string()),
            BTreeMap::from([
                ("renamed.spec".to_string(), obs_content_md5(&renamed_spec)),
                (
                    "renamed.changes".to_string(),
                    obs_content_md5(&changelog_target_changes()),
                ),
            ]),
        );
    };
    let executor = DryRunExecutor;
    let mut gateway = gateway_for_foo("1.9", false);
    setup(&mut gateway);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    let (_, _local, target, target_listing) = worker
        .changelog_outcome(
            &plan,
            &gateway,
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo",
            Some(("devel:languages:python", "foo")),
            &listing,
        )
        .unwrap();
    // The target listing rides back for the signing
    // guard: the same pinned snapshot, read once.
    match target_listing {
        Some(TargetListingRead::Present(listing)) => {
            assert!(listing.contains_key("renamed.spec"), "{listing:?}");
        }
        other => panic!("expected present target listing, got {other:?}"),
    }
    let target = target.expect("renamed target snapshot");
    assert_eq!(
        target.files.get("renamed.spec"),
        Some(&renamed_spec),
        "{target:?}"
    );
    for kind in [ErrorKind::AuthFailed, ErrorKind::ServerError] {
        let mut gateway = gateway_for_foo("1.9", false);
        setup(&mut gateway);
        gateway.source_files_err_by_key.insert(
            ("devel:languages:python".to_string(), "foo".to_string()),
            GeectlError::new(kind, "boom"),
        );
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let err = worker
            .changelog_outcome(
                &plan,
                &gateway,
                "home:scarabeus_iv:branches:foo-2.0",
                "foo",
                "foo",
                Some(("devel:languages:python", "foo")),
                &listing,
            )
            .unwrap_err();
        assert_eq!(err.kind(), kind);
    }
    // Missing target package: no target snapshot, no error.
    let mut gateway = gateway_for_foo("1.9", false);
    setup(&mut gateway);
    gateway.source_files_err_by_key.insert(
        ("devel:languages:python".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::NotFound, "no such package"),
    );
    gateway
        .source_file_by_key
        .retain(|(project, _, _), _| project != "devel:languages:python");
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let (_, _local, target, target_listing) = worker
        .changelog_outcome(
            &plan,
            &gateway,
            "home:scarabeus_iv:branches:foo-2.0",
            "foo",
            "foo",
            Some(("devel:languages:python", "foo")),
            &listing,
        )
        .unwrap();
    assert!(target.is_none());
    // Missing stays missing for the signing guard:
    // proven-empty, never re-read as unknown.
    assert_eq!(target_listing, Some(TargetListingRead::Missing));
}

#[test]
fn gitea_changelog_outcome_base_tree_failure_propagates() {
    // Gitea arm: a failed base tree read propagates; only
    // a missing base reads as no base snapshot.
    let dry = DryRun::new(true);
    let branch_spec = changelog_spec("1.9");
    let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
    let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
    let executor = DryRunExecutor;
    for (kind, propagates) in [
        (ErrorKind::AuthFailed, true),
        (ErrorKind::ServerError, true),
        (ErrorKind::NotFound, false),
    ] {
        let mut gateway = gateway_for_leap_16_foo();
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.spec".to_string(),
            ),
            branch_spec.clone(),
        );
        gateway.gitea_file_by_key.insert(
            (
                "scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo-leap-16.0".to_string(),
                "foo.changes".to_string(),
            ),
            branch_changes.clone(),
        );
        gateway.gitea_branch_files = Err(GeectlError::new(kind, "boom"));
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let plan = worker
            .build_plan(
                &leap_16_entry("foo"),
                None,
                None,
                Some("home:scarabeus_iv".to_string()),
            )
            .unwrap();
        let outcome = worker.gitea_changelog_outcome(
            &plan,
            &gateway,
            "scarabeus_iv",
            "foo",
            "foo-leap-16.0",
            "pool",
            "slfo-1.2",
            &listing,
        );
        if propagates {
            assert_eq!(outcome.unwrap_err().kind(), kind);
        } else {
            // A missing base rides back as missing for
            // the signing guard: proven-empty there.
            let (_, _, _, base_listing) = outcome.unwrap();
            assert_eq!(base_listing, Some(TargetListingRead::Missing));
        }
    }
}

#[test]
fn downgrade_authorized_wiring_is_exact() {
    // The worker changelog-override wiring: only the
    // exact recorded pair authorizes, and an unknown
    // beside an allowed downgrade does not. The
    // epoch-bump sibling needs no authorization at all:
    // the full-EVR judgement passes it, so no entry
    // authorizes it and none is needed.
    let dry = DryRun::new(true);
    let executor = DryRunExecutor;
    let gateway = FakeObsGateway::new();
    let entry = crate::config::DowngradeOverride {
        package: "foo".to_string(),
        target_project: "devel:languages:python".to_string(),
        filed_evr: "1.0-0".to_string(),
        target_evr: "2.0-0".to_string(),
        decided_by: "tom".to_string(),
        reason: "bad upstream release".to_string(),
    };
    let snapshot = |spec: String| PackageSnapshot {
        files: BTreeMap::from([("foo.spec".to_string(), spec)]),
        ..Default::default()
    };
    let local = snapshot(changelog_spec("1.0"));
    let target = snapshot(changelog_spec("2.0"));
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_downgrade_overrides(std::slice::from_ref(&entry));
    assert!(worker.downgrade_authorized(
        "foo",
        &local,
        Some(&target),
        Some("devel:languages:python"),
    ));
    assert!(!worker.downgrade_authorized(
        "bar",
        &local,
        Some(&target),
        Some("devel:languages:python"),
    ));
    assert!(!worker.downgrade_authorized("foo", &local, Some(&target), Some("openSUSE:Factory"),));
    let bare = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert!(!bare.downgrade_authorized(
        "foo",
        &local,
        Some(&target),
        Some("devel:languages:python"),
    ));
    // An unjudgeable second spec beside the allowed
    // downgrade: no authorization.
    let mut local_unknown = local.clone();
    local_unknown.files.insert(
        "bar.spec".to_string(),
        "Name: bar\nRelease: 0\n".to_string(),
    );
    let mut target_unknown = target.clone();
    target_unknown
        .files
        .insert("bar.spec".to_string(), changelog_spec("2.0"));
    assert!(!worker.downgrade_authorized(
        "foo",
        &local_unknown,
        Some(&target_unknown),
        Some("devel:languages:python"),
    ));
    // Epoch-bump sibling: newer by EVR, so there is no
    // downgrade for an entry to authorize.
    let mut bump_entry = entry.clone();
    bump_entry.filed_evr = "1:1.0-0".to_string();
    let bumped = snapshot("Name: foo\nEpoch: 1\nVersion: 1.0\nRelease: 0\n".to_string());
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_downgrade_overrides(std::slice::from_ref(&bump_entry));
    assert!(!worker.downgrade_authorized(
        "foo",
        &bumped,
        Some(&target),
        Some("devel:languages:python"),
    ));
}

#[test]
fn run_live_missing_audit_escalates_naming_adversarial_audit() {
    // A completed executor attesting a clean GO cannot file
    // live when the daemon grader is unavailable: the
    // adversarial-audit leg stays UNJUDGED and the run
    // escalates naming it — a forged or self-attested GO
    // never substitutes for the daemon-run grader.
    struct NoAuditExecutor;
    impl UpdateExecutor for NoAuditExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps {
                    adversarial_audit: false,
                    ..CompletedSteps::all()
                },
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.source_files = Ok(gate_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes(None),
    ));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("2.0"),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_branch_changes(None),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_devel_base_listing(&mut gateway);
    let executor = NoAuditExecutor;
    let unavailable = crate::grader::UnavailableGrader::new("test: no grader");
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_daemon_grader(&unavailable);
    let mut queue = test_queue();
    queue
        .add(entry("foo"), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry("foo"), &mut queue) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("adversarial-audit"),
                "escalation names the unproven audit leg: {reason}"
            );
        }
        other => panic!("expected Escalated on the missing audit, got {other:?}"),
    }
}

#[test]
fn run_live_valid_rewrite_stamps_fixture_tree() {
    // A valid non-template rewrite (the branch entry carries
    // a detail line the plan entry lacks) files, and the
    // stamp binds exactly the fixture tree the gate
    // validated — not some other tree.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    let listing = gate_tree_files_for(&changelog_spec("2.0"), &changelog_branch_changes(None));
    gateway.source_files = Ok(listing.clone());
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("2.0"),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_branch_changes(None),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_devel_base_listing(&mut gateway);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut queue = test_queue();
    queue
        .add(entry("foo"), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry("foo"), &mut queue) {
        WorkerOutcome::ReadyToFile { filing, .. } => {
            assert_eq!(
                filing.tree,
                QueueEntry::gate_tree_key(&listing),
                "the stamp binds the validated fixture tree"
            );
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
}

/// An executor claiming every step: the forged GREEN claim
/// the daemon gate must recompute from its own evidence.
struct AllStepsExecutor;
impl UpdateExecutor for AllStepsExecutor {
    fn execute(
        &self,
        _plan: &UpdatePlan,
        _gateway: &dyn ObsGateway,
        _dry_run: &DryRun,
        _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        _handoff: Option<&HandoffRecord>,
        _handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String> {
        Ok(Execution::Completed(
            CompletedSteps::all(),
            test_verdict(),
            CompletedEvidence::clean(),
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

/// The clean Factory branch fixture the forged-claim
/// probes mutate one daemon leg at a time: listing and
/// snapshot bytes agree, the target snapshot judges, and
/// only the mutated leg can redden the run.
fn forged_claim_gateway() -> FakeObsGateway {
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.source_files = Ok(gate_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes(None),
    ));
    can_devel_base_listing(&mut gateway);
    for (project, name, text) in [
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo.spec",
            changelog_spec("2.0"),
        ),
        (
            "home:scarabeus_iv:branches:foo-2.0",
            "foo.changes",
            changelog_branch_changes(None),
        ),
        ("devel:languages:python", "foo.spec", changelog_spec("1.9")),
        (
            "devel:languages:python",
            "foo.changes",
            changelog_target_changes(),
        ),
    ] {
        gateway.source_file_by_key.insert(
            (project.to_string(), "foo".to_string(), name.to_string()),
            text,
        );
    }
    gateway
}

fn run_forged_claim(worker: &Worker<'_>, dry: &DryRun) -> WorkerOutcome {
    let mut queue = test_queue();
    queue
        .add(entry("foo"), DedupChecks::none(), dry)
        .expect("queue add");
    worker.run(&entry("foo"), &mut queue)
}

#[test]
fn run_forged_claim_daemon_failed_build_escalates() {
    // Full claim, daemon build-state read settled-failed
    // for the branch project/package: RED naming the build
    // legs, and the read addressed the candidate pair —
    // the fake's default green cell never decides.
    let dry = DryRun::new(false);
    let mut gateway = forged_claim_gateway();
    gateway.build_results_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
        ),
        Ok(build_matrix(
            "home:scarabeus_iv:branches:foo-2.0",
            "openSUSE_Factory",
            "foo",
            "failed",
        )),
    );
    let executor = AllStepsExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match run_forged_claim(&worker, &dry) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("RED"), "{reason}");
            assert!(reason.contains("build-summary"), "{reason}");
            assert!(reason.contains("rpmspec"), "{reason}");
        }
        other => panic!("expected Escalated on daemon-failed build, got {other:?}"),
    }
    assert!(
        gateway.build_results_calls.borrow().contains(&(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
        )),
        "build read addressed the candidate project/package: {:?}",
        gateway.build_results_calls.borrow()
    );
}

#[test]
fn run_forged_claim_rewriting_spec_cleaner_escalates() {
    // Full claim, injected daemon spec-cleaner would
    // rewrite the snapshot spec: RED naming the cleaner
    // family. The injected runner is the daemon leg; the
    // test-support clean default never decides here.
    struct RewritingCleaner;
    impl SpecCleanerRunner for RewritingCleaner {
        fn clean(
            &self,
            _specs: &[crate::gates::SpecFileInput],
        ) -> crate::gates::SpecCleanerOutcome {
            crate::gates::SpecCleanerOutcome {
                files: Vec::new(),
                verdict: CheckOutcome::Fail {
                    reason: "would rewrite".to_string(),
                },
            }
        }
    }
    let dry = DryRun::new(false);
    let gateway = forged_claim_gateway();
    let executor = AllStepsExecutor;
    let cleaner = RewritingCleaner;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_spec_cleaner_runner(&cleaner);
    match run_forged_claim(&worker, &dry) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("RED"), "{reason}");
            assert!(reason.contains("spec-cleaner"), "{reason}");
            assert!(reason.contains("patch-tags"), "{reason}");
        }
        other => panic!("expected Escalated on rewriting cleaner, got {other:?}"),
    }
}

#[test]
fn run_forged_claim_unresolved_source_escalates() {
    // Full claim, branch listing carries no tarball the
    // spec sources: the daemon source validator fails the
    // run RED despite the claim.
    let dry = DryRun::new(false);
    let mut gateway = forged_claim_gateway();
    let mut listing = gate_tree_files_for(&changelog_spec("2.0"), &changelog_branch_changes(None));
    listing.remove("foo-2.0.tar.gz");
    gateway.source_files = Ok(listing);
    let executor = AllStepsExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match run_forged_claim(&worker, &dry) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("RED"), "{reason}");
            assert!(reason.contains("source_validator"), "{reason}");
        }
        other => panic!("expected Escalated on unresolved source, got {other:?}"),
    }
}

#[test]
fn run_gate_computes_url_source_evidence_once() {
    // The non-grader outcomes are computed once and the
    // decided grader leg replaces the placeholder entry:
    // the source leg's URL download runs one batch for
    // the whole gate, never a second fresh-budget batch
    // for the final verdict.
    struct CountingDownloader {
        calls: std::sync::atomic::AtomicUsize,
        md5: String,
    }
    impl geectl::local_build::UrlDownloader for CountingDownloader {
        fn download_urls(
            &self,
            _workdir: &std::path::Path,
            urls: &[String],
        ) -> Result<
            Vec<geectl::local_build::ServiceUrlOutcome>,
            opensuse_source_validator::error::Error,
        > {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(urls
                .iter()
                .map(|_| geectl::local_build::ServiceUrlOutcome::Downloaded {
                    md5: self.md5.clone(),
                    size: 1,
                })
                .collect())
        }
    }
    let dry = DryRun::new(false);
    let spec =
        changelog_spec("2.0").replace("foo-2.0.tar.gz", "https://example.com/foo-2.0.tar.gz");
    let mut gateway = forged_claim_gateway();
    gateway.source_files = Ok(gate_tree_files_for(&spec, &changelog_branch_changes(None)));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        spec,
    );
    let downloader = CountingDownloader {
        calls: std::sync::atomic::AtomicUsize::new(0),
        md5: obs_content_md5("tarball:foo-2.0.tar.gz"),
    };
    let executor = AllStepsExecutor;
    let mut worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    worker.url_downloader = Some(&downloader);
    match run_forged_claim(&worker, &dry) {
        WorkerOutcome::ReadyToFile { .. } => {}
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
    assert_eq!(
        downloader.calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one URL download batch for the whole gate"
    );
}

fn abi_binary(name: &str, sonames: &[&str], arch: &str) -> crate::gates::BinaryAbi {
    crate::gates::BinaryAbi {
        name: name.to_string(),
        filename: format!("{name}-1.9-1.{arch}.rpm"),
        sonames: sonames.iter().map(|s| s.to_string()).collect(),
        obsoletes: Vec::new(),
        evr: Some("1.9-1".to_string()),
        arch: arch.to_string(),
    }
}

type MatrixCell<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

fn matrix_cells(project: &str, cells: &[MatrixCell<'_>]) -> geectl::obs::BuildResults {
    geectl::obs::BuildResults {
        state: None,
        results: cells
            .iter()
            .map(|(repository, arch, statuses)| geectl::obs::BuildResult {
                project: project.to_string(),
                repository: repository.to_string(),
                arch: arch.to_string(),
                code: "published".to_string(),
                state: "published".to_string(),
                dirty: false,
                details: None,
                statuses: statuses
                    .iter()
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

#[test]
fn run_soname_abi_branch_standard_earns_no_credit_factory_judged() {
    // The branch project carries both its own `standard`
    // (soname kept there) and the Factory arm (soname
    // dropped): only the Factory arm is credited, so the
    // leg fails RED and `standard` is never read.
    let dry = DryRun::new(false);
    let mut gateway = forged_claim_gateway();
    let branch = "home:scarabeus_iv:branches:foo-2.0";
    gateway.build_results_by_key.insert(
        (branch.to_string(), "foo".to_string()),
        Ok(matrix_cells(
            branch,
            &[
                ("standard", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
            ],
        )),
    );
    gateway.binary_abi_by_key.insert(
        (
            branch.to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Ok(Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )])),
    );
    gateway.binary_abi_by_key.insert(
        (
            branch.to_string(),
            "foo".to_string(),
            "openSUSE_Factory".to_string(),
        ),
        Ok(Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.2()(64bit)"],
            "x86_64",
        )])),
    );
    gateway.binary_abi_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Ok(Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
        ])),
    );
    let executor = AllStepsExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match run_forged_claim(&worker, &dry) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("RED"), "{reason}");
            assert!(reason.contains("soname-abi"), "{reason}");
        }
        other => panic!("expected Escalated on the Factory-arm soname drop, got {other:?}"),
    }
    assert!(
        !gateway.binary_abi_calls.borrow().contains(&(
            branch.to_string(),
            "foo".to_string(),
            "standard".to_string()
        )),
        "branch standard never read: {:?}",
        gateway.binary_abi_calls.borrow()
    );
}

#[test]
fn run_soname_abi_multibuild_and_excluded_arch_cells_still_judge() {
    // Main package succeeded on x86_64 with a failed
    // flavor beside it and excluded on aarch64: the
    // flavor and excluded cells are skipped, the judged
    // arch keeps the soname, previous-only arches do not
    // dead-leg the filing.
    let dry = DryRun::new(false);
    let mut gateway = forged_claim_gateway();
    let branch = "home:scarabeus_iv:branches:foo-2.0";
    gateway.build_results_by_key.insert(
        (branch.to_string(), "foo".to_string()),
        Ok(matrix_cells(
            branch,
            &[
                (
                    "openSUSE_Factory",
                    "x86_64",
                    &[("foo", "succeeded"), ("foo:flavor", "failed")],
                ),
                ("openSUSE_Factory", "aarch64", &[("foo", "excluded")]),
            ],
        )),
    );
    gateway.binary_abi_by_key.insert(
        (
            branch.to_string(),
            "foo".to_string(),
            "openSUSE_Factory".to_string(),
        ),
        Ok(Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )])),
    );
    gateway.binary_abi_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Ok(Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "s390x"),
        ])),
    );
    let executor = AllStepsExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match run_forged_claim(&worker, &dry) {
        WorkerOutcome::ReadyToFile { .. } => {}
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
}

#[test]
fn run_soname_abi_removal_allow_from_package_override() {
    // The Factory arm drops the soname with no version
    // bump: RED by default, ReadyToFile only when the
    // judged package's own override names the exact
    // removed soname. Another package's allow entry
    // exempts nothing here.
    let dry = DryRun::new(false);
    let branch = "home:scarabeus_iv:branches:foo-2.0";
    let gateway_with_drop = || {
        let mut gateway = forged_claim_gateway();
        gateway.build_results_by_key.insert(
            (branch.to_string(), "foo".to_string()),
            Ok(matrix_cells(
                branch,
                &[("openSUSE_Factory", "x86_64", &[("foo", "succeeded")])],
            )),
        );
        gateway.binary_abi_by_key.insert(
            (
                branch.to_string(),
                "foo".to_string(),
                "openSUSE_Factory".to_string(),
            ),
            Ok(Some(vec![abi_binary("libfoo1", &[], "x86_64")])),
        );
        gateway.binary_abi_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )])),
        );
        gateway
    };
    let override_for = |package: &str| crate::config::PackageOverride {
        package: package.to_string(),
        track: None,
        pin: None,
        lockstep_with: None,
        skip: None,
        source_binaries_allow: Vec::new(),
        soname_removal_allow: vec!["libfoo.so.1()(64bit)".to_string()],
    };
    let executor = AllStepsExecutor;
    let gateway = gateway_with_drop();
    let overrides = vec![override_for("foo")];
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_package_overrides(&overrides);
    match run_forged_claim(&worker, &dry) {
        WorkerOutcome::ReadyToFile { .. } => {}
        other => panic!("expected ReadyToFile with the exact allow, got {other:?}"),
    }
    let gateway = gateway_with_drop();
    let overrides = vec![override_for("bar")];
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_package_overrides(&overrides);
    match run_forged_claim(&worker, &dry) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("soname-abi"), "{reason}");
        }
        other => panic!("expected Escalated for another package's allow, got {other:?}"),
    }
}

const LEG_BRANCH: &str = "home:alice:branches:foo-2.0";

fn pin_abi(
    gateway: &mut FakeObsGateway,
    project: &str,
    repository: &str,
    surface: Option<Vec<crate::gates::BinaryAbi>>,
) {
    gateway.binary_abi_by_key.insert(
        (
            project.to_string(),
            "foo".to_string(),
            repository.to_string(),
        ),
        Ok(surface),
    );
}

fn leg(
    gateway: &FakeObsGateway,
    matrix: &geectl::obs::BuildResults,
    maintenance: bool,
    specified: Option<&str>,
    previous_projects: &[&str],
) -> Result<CheckOutcome, GeectlError> {
    let previous: Vec<String> = previous_projects.iter().map(|p| p.to_string()).collect();
    let matrix = BuildMatrix::new(LEG_BRANCH, matrix.clone());
    soname_and_symbol_legs(
        gateway,
        Some(&matrix),
        "foo",
        "foo",
        maintenance,
        specified,
        &previous,
        &[],
    )
    .map(|(soname, _symbols)| soname)
}

fn settled_matrix(repositories: &[(&str, &str)]) -> geectl::obs::BuildResults {
    let cells: Vec<MatrixCell<'_>> = repositories
        .iter()
        .map(|(repository, arch)| (*repository, *arch, &[("foo", "succeeded")][..]))
        .collect();
    matrix_cells(LEG_BRANCH, &cells)
}

fn symbol_surface_fixture(symbols: &[&str]) -> crate::abi_symbols::SymbolSurface {
    crate::abi_symbols::SymbolSurface {
        binaries: 1,
        arches: ["x86_64".to_string()].into_iter().collect(),
        entries: vec![crate::abi_symbols::SonameSymbols {
            soname: "libfoo.so.1(64bit)".to_string(),
            arch: "x86_64".to_string(),
            symbols: symbols.iter().map(|symbol| symbol.to_string()).collect(),
        }],
        ..crate::abi_symbols::SymbolSurface::default()
    }
}

#[test]
fn symbol_leg_notes_removal_beside_soname_pass_and_skips_new_package_downloads() {
    // The soname is retained (soname-abi Pass) but an
    // exported symbol is gone: abi-symbols records the
    // Note naming it, never a Fail. A new package
    // passes both legs and downloads nothing.
    let matrix = settled_matrix(&[("openSUSE_Factory", "x86_64")]);
    let build_matrix = BuildMatrix::new(LEG_BRANCH, matrix);
    let previous = vec!["openSUSE:Factory".to_string()];
    let run = |gateway: &FakeObsGateway| {
        soname_and_symbol_legs(
            gateway,
            Some(&build_matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap()
    };
    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    gateway.binary_symbols_by_key.insert(
        (
            LEG_BRANCH.to_string(),
            "foo".to_string(),
            "openSUSE_Factory".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_baz"])),
    );
    gateway.binary_symbols_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
    );
    let (soname, symbols) = run(&gateway);
    assert_eq!(soname, CheckOutcome::Pass);
    match symbols {
        CheckOutcome::Note { detail } => {
            assert!(detail.contains("libfoo.so.1(64bit)"), "{detail}");
            assert!(detail.contains("foo_bar"), "{detail}");
        }
        other => panic!("expected abi-symbols Note, got {other:?}"),
    }
    assert_eq!(gateway.binary_symbols_calls.borrow().len(), 2);

    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(&mut gateway, "openSUSE:Factory", "standard", None);
    let (soname, symbols) = run(&gateway);
    assert_eq!(soname, CheckOutcome::Pass);
    assert_eq!(symbols, CheckOutcome::Pass);
    assert!(
        gateway.binary_symbols_calls.borrow().is_empty(),
        "new package downloads nothing: {:?}",
        gateway.binary_symbols_calls.borrow()
    );
}

#[test]
fn symbol_leg_no_retained_soname_overlap_downloads_nothing() {
    // A bumped soname retains nothing to compare: the
    // warning leg Passes (the soname leg owns the bump)
    // and downloads neither side.
    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[("openSUSE_Factory", "x86_64")]),
    );
    let previous = vec!["openSUSE:Factory".to_string()];
    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo2",
            &["libfoo.so.2()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    let (_soname, symbols) = soname_and_symbol_legs(
        &gateway,
        Some(&matrix),
        "foo",
        "foo",
        false,
        None,
        &previous,
        &[],
    )
    .unwrap();
    assert_eq!(symbols, CheckOutcome::Pass);
    assert!(
        gateway.binary_symbols_calls.borrow().is_empty(),
        "no overlap downloads nothing: {:?}",
        gateway.binary_symbols_calls.borrow()
    );
}

#[test]
fn symbol_leg_downloads_only_common_arch_retained_binaries() {
    // Candidate settled x86_64+aarch64, previous carries
    // x86_64+ppc64le: only the common-arch retained
    // binaries download, on either side.
    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[
            ("openSUSE_Factory", "x86_64"),
            ("openSUSE_Factory", "aarch64"),
        ]),
    );
    let previous = vec!["openSUSE:Factory".to_string()];
    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
        ]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
        ]),
    );
    gateway.binary_symbols_by_key.insert(
        (
            LEG_BRANCH.to_string(),
            "foo".to_string(),
            "openSUSE_Factory".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_bar"])),
    );
    gateway.binary_symbols_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_bar"])),
    );
    let (_soname, symbols) = soname_and_symbol_legs(
        &gateway,
        Some(&matrix),
        "foo",
        "foo",
        false,
        None,
        &previous,
        &[],
    )
    .unwrap();
    assert_eq!(symbols, CheckOutcome::Pass);
    let calls = gateway.binary_symbols_calls.borrow();
    assert_eq!(calls.len(), 2, "{calls:?}");
    for call in calls.iter() {
        assert_eq!(
            call.3,
            vec![("x86_64".to_string(), "libfoo1-1.9-1.x86_64.rpm".to_string())],
            "only the common arch downloads: {call:?}"
        );
    }
}

#[test]
fn symbol_leg_duplicate_spellings_download_each_note_once() {
    // Two credited spellings are two physical
    // repositories whose surfaces can differ, and two
    // shipped projects likewise: the identical filename
    // downloads once per repository/project, never
    // reused across them, and the removal Note still
    // records once.
    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[
            ("openSUSE_Factory", "x86_64"),
            ("openSUSE_Tumbleweed", "x86_64"),
        ]),
    );
    // Two shipped projects carrying the identical
    // previous filename download each project's own.
    let previous = vec![
        "openSUSE:Factory".to_string(),
        "openSUSE:Factory:Update".to_string(),
    ];
    let mut gateway = FakeObsGateway::new();
    for repository in ["openSUSE_Factory", "openSUSE_Tumbleweed"] {
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            repository,
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_symbols_by_key.insert(
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                repository.to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_baz"])),
        );
    }
    for project in ["openSUSE:Factory", "openSUSE:Factory:Update"] {
        pin_abi(
            &mut gateway,
            project,
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_symbols_by_key.insert(
            (
                project.to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
        );
    }
    let (_soname, symbols) = soname_and_symbol_legs(
        &gateway,
        Some(&matrix),
        "foo",
        "foo",
        false,
        None,
        &previous,
        &[],
    )
    .unwrap();
    match symbols {
        CheckOutcome::Note { detail } => {
            assert_eq!(
                detail.matches("exported symbol(s) removed").count(),
                1,
                "{detail}"
            );
        }
        other => panic!("expected Note, got {other:?}"),
    }
    assert_eq!(
        gateway.binary_symbols_calls.borrow().len(),
        4,
        "each previous project and each credited spelling downloads its own: {:?}",
        gateway.binary_symbols_calls.borrow()
    );
}

#[test]
fn symbol_leg_same_filename_spellings_judge_their_own_symbols() {
    // The same RPM filename in two credited spellings
    // (two physical repositories) can carry different
    // bytes: the spelling whose build dropped the
    // symbol notes the removal even though the other
    // spelling retained it, and each spelling
    // downloads its own RPM.
    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[
            ("openSUSE_Factory", "x86_64"),
            ("openSUSE_Tumbleweed", "x86_64"),
        ]),
    );
    let previous = vec!["openSUSE:Factory".to_string()];
    let mut gateway = FakeObsGateway::new();
    for (repository, symbols) in [
        ("openSUSE_Factory", &["foo_bar", "foo_baz"][..]),
        ("openSUSE_Tumbleweed", &["foo_baz"][..]),
    ] {
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            repository,
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_symbols_by_key.insert(
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                repository.to_string(),
            ),
            Ok(symbol_surface_fixture(symbols)),
        );
    }
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    gateway.binary_symbols_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
    );
    let (_soname, symbols) = soname_and_symbol_legs(
        &gateway,
        Some(&matrix),
        "foo",
        "foo",
        false,
        None,
        &previous,
        &[],
    )
    .unwrap();
    match symbols {
        CheckOutcome::Note { detail } => {
            assert!(detail.contains("foo_bar"), "{detail}");
        }
        other => panic!("expected Note from the dropping spelling, got {other:?}"),
    }
    assert_eq!(
        gateway.binary_symbols_calls.borrow().len(),
        3,
        "previous once, each spelling its own download: {:?}",
        gateway.binary_symbols_calls.borrow()
    );
}

#[test]
fn symbol_leg_same_filename_previous_projects_judge_their_own_symbols() {
    // The same previous filename in two shipped
    // projects (release beside update) can carry
    // different symbol sets: both download, and the
    // differing sets read ambiguous/Unknown rather
    // than the first project's set judging for both.
    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[("openSUSE_Factory", "x86_64")]),
    );
    let previous = vec![
        "openSUSE:Factory".to_string(),
        "openSUSE:Factory:Update".to_string(),
    ];
    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    gateway.binary_symbols_by_key.insert(
        (
            LEG_BRANCH.to_string(),
            "foo".to_string(),
            "openSUSE_Factory".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
    );
    for (project, symbols) in [
        ("openSUSE:Factory", &["foo_bar"][..]),
        ("openSUSE:Factory:Update", &["foo_baz"][..]),
    ] {
        pin_abi(
            &mut gateway,
            project,
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
        gateway.binary_symbols_by_key.insert(
            (
                project.to_string(),
                "foo".to_string(),
                "standard".to_string(),
            ),
            Ok(symbol_surface_fixture(symbols)),
        );
    }
    let (_soname, symbols) = soname_and_symbol_legs(
        &gateway,
        Some(&matrix),
        "foo",
        "foo",
        false,
        None,
        &previous,
        &[],
    )
    .unwrap();
    assert!(
        matches!(symbols, CheckOutcome::Unknown { .. }),
        "differing previous sets read Unknown: {symbols:?}"
    );
    assert_eq!(
        gateway.binary_symbols_calls.borrow().len(),
        3,
        "each previous project its own download, candidate once: {:?}",
        gateway.binary_symbols_calls.borrow()
    );
}

#[test]
fn symbol_leg_note_keeps_unknown_beside_it() {
    // A partial candidate surface (settled aarch64
    // missing) is Unknown beside the proven removal on
    // x86_64: the Note keeps both.
    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[
            ("openSUSE_Factory", "x86_64"),
            ("openSUSE_Factory", "aarch64"),
        ]),
    );
    let previous = vec!["openSUSE:Factory".to_string()];
    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    gateway.binary_symbols_by_key.insert(
        (
            LEG_BRANCH.to_string(),
            "foo".to_string(),
            "openSUSE_Factory".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_baz"])),
    );
    gateway.binary_symbols_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_bar", "foo_baz"])),
    );
    let (_soname, symbols) = soname_and_symbol_legs(
        &gateway,
        Some(&matrix),
        "foo",
        "foo",
        false,
        None,
        &previous,
        &[],
    )
    .unwrap();
    match symbols {
        CheckOutcome::Note { detail } => {
            assert!(detail.contains("foo_bar"), "{detail}");
            assert!(detail.contains("partial surface"), "{detail}");
        }
        other => panic!("expected Note, got {other:?}"),
    }
}

#[test]
fn symbol_leg_aggregate_download_bound_is_unjudgeable() {
    // Past the leg-wide unique-download bound the leg
    // downloads nothing and reads Unknown, never an
    // unbounded download loop or a truncated Pass.
    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[("openSUSE_Factory", "x86_64")]),
    );
    let previous = vec!["openSUSE:Factory".to_string()];
    let binaries: Vec<crate::gates::BinaryAbi> = (0..1_025)
        .map(|index| {
            abi_binary(
                &format!("libfoo{index}"),
                &[&format!("libfoo{index}.so.1()(64bit)")],
                "x86_64",
            )
        })
        .collect();
    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(binaries.clone()),
    );
    pin_abi(&mut gateway, "openSUSE:Factory", "standard", Some(binaries));
    let (_soname, symbols) = soname_and_symbol_legs(
        &gateway,
        Some(&matrix),
        "foo",
        "foo",
        false,
        None,
        &previous,
        &[],
    )
    .unwrap();
    assert!(
        matches!(symbols, CheckOutcome::Unknown { .. }),
        "bound excess reads Unknown: {symbols:?}"
    );
    assert!(
        gateway.binary_symbols_calls.borrow().is_empty(),
        "bound excess downloads nothing: {:?}",
        gateway.binary_symbols_calls.borrow().len()
    );
}

#[test]
fn symbol_leg_download_byte_bound_stops_further_downloads() {
    // Once the leg byte budget is spent on the previous
    // side, the candidate RPM is not downloaded and the
    // comparison reads Unknown naming the bound.
    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[("openSUSE_Factory", "x86_64")]),
    );
    let previous = vec!["openSUSE:Factory".to_string()];
    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    let mut previous_surface = symbol_surface_fixture(&["foo_bar"]);
    previous_surface.downloaded_bytes = crate::abi_symbols::MAX_LEG_DOWNLOAD_BYTES;
    gateway.binary_symbols_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Ok(previous_surface),
    );
    gateway.binary_symbols_by_key.insert(
        (
            LEG_BRANCH.to_string(),
            "foo".to_string(),
            "openSUSE_Factory".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_bar"])),
    );
    let (_soname, symbols) = soname_and_symbol_legs(
        &gateway,
        Some(&matrix),
        "foo",
        "foo",
        false,
        None,
        &previous,
        &[],
    )
    .unwrap();
    match symbols {
        CheckOutcome::Unknown { reason } => {
            assert!(reason.contains("download/extracted byte bound"), "{reason}");
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
    assert_eq!(
        gateway.binary_symbols_calls.borrow().len(),
        1,
        "candidate not downloaded past the byte bound: {:?}",
        gateway.binary_symbols_calls.borrow()
    );
}

#[test]
fn symbol_downloads_bound_reasons_keys_and_cache_across_the_leg() {
    // Byte-budget exhaustion with more than 64
    // remaining binary/soname reasons: retained
    // reasons and judged keys stay within their bounds
    // and the omitted scopes ride the summary, never
    // one retained reason per remaining pair.
    let gateway = FakeObsGateway::new();
    let binaries: Vec<crate::gates::BinaryAbi> = (0..200)
        .map(|index| {
            abi_binary(
                &format!("libfoo{index}"),
                &[&format!("libfoo{index}.so.1()(64bit)")],
                "x86_64",
            )
        })
        .collect();
    let mut downloads = SymbolDownloads {
        spent_bytes: MAX_LEG_DOWNLOAD_BYTES,
        ..SymbolDownloads::default()
    };
    let union = downloads
        .surface(&gateway, false, "proj", "foo", "standard", &binaries)
        .unwrap();
    assert!(
        union.unjudgeable.len() <= crate::abi_symbols::MAX_RETAINED_REASONS,
        "retained reasons {} past the bound",
        union.unjudgeable.len()
    );
    assert!(union.judged_keys.len() <= MAX_TOTAL_ENTRIES);
    assert!(
        union
            .unjudgeable
            .iter()
            .any(|reason| !reason.omitted_scopes.is_empty()),
        "omitted scopes ride the summary: {:?}",
        union.unjudgeable.len()
    );
    assert!(gateway.binary_symbols_calls.borrow().is_empty());

    // Download keys dedupe before reading: the same
    // binary listed twice downloads once, and a
    // re-read of the same key hits the shared cache
    // with no second download or deep copy retained.
    let mut gateway = FakeObsGateway::new();
    gateway.binary_symbols_by_key.insert(
        (
            "proj".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Ok(symbol_surface_fixture(&["foo_bar"])),
    );
    let binary = abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64");
    let mut downloads = SymbolDownloads::default();
    for _ in 0..2 {
        let union = downloads
            .surface(
                &gateway,
                false,
                "proj",
                "foo",
                "standard",
                &[binary.clone(), binary.clone()],
            )
            .unwrap();
        assert_eq!(union.entries.len(), 1);
    }
    assert_eq!(
        gateway.binary_symbols_calls.borrow().len(),
        1,
        "duplicate keys download once across re-reads"
    );
    assert_eq!(downloads.candidate_cache.len(), 1);
    assert_eq!(downloads.cached_symbols, 1);

    // Retained cache metadata is bounded across both
    // caches: a fragment past the symbol bound is
    // absorbed but not retained, so the cache never
    // holds symbol copies past the union's own bound.
    let mut downloads = SymbolDownloads {
        cache_symbol_bound: 1,
        ..SymbolDownloads::default()
    };
    let fragment = std::rc::Rc::new(symbol_surface_fixture(&["foo_bar", "foo_baz"]));
    downloads.cache_fragment(
        false,
        (
            false,
            "proj".to_string(),
            "standard".to_string(),
            "x86_64".to_string(),
            "libfoo1-1.9-1.x86_64.rpm".to_string(),
            vec!["libfoo.so.1(64bit)".to_string()],
        ),
        &fragment,
    );
    assert!(downloads.candidate_cache.is_empty());
    assert_eq!(downloads.cached_symbols, 0);
}

#[test]
fn soname_leg_judges_every_factory_arm_repository() {
    // Suffixed Factory and case-variant Tumbleweed are
    // credited and each judged; the Leap 16 repository
    // and the branch `standard` are not read. One
    // credited repository dropping the soname fails the
    // leg even though the other keeps it. The previous
    // aarch64 surface is Factory:ARM's `standard`, not
    // Factory's (x86_64/i586 only).
    let mut gateway = FakeObsGateway::new();
    let matrix = settled_matrix(&[
        ("standard", "x86_64"),
        ("openSUSE_Leap_16.0", "x86_64"),
        ("openSUSE_Factory_ARM", "aarch64"),
        ("OPENSUSE_TUMBLEWEED", "x86_64"),
    ]);
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory_ARM",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "aarch64",
        )]),
    );
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "OPENSUSE_TUMBLEWEED",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.2()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory:ARM",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "aarch64",
        )]),
    );
    let outcome = leg(
        &gateway,
        &matrix,
        false,
        None,
        &["openSUSE:Factory", "openSUSE:Factory:ARM"],
    )
    .unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    // Exact reads, each row's own project: the two
    // credited branch repositories (sorted), then the
    // previous Factory and Factory:ARM `standard`
    // surfaces — the branch `standard` and the Leap
    // repository are never read.
    assert_eq!(
        *gateway.binary_abi_calls.borrow(),
        vec![
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "OPENSUSE_TUMBLEWEED".to_string()
            ),
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "openSUSE_Factory_ARM".to_string()
            ),
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "standard".to_string()
            ),
            (
                "openSUSE:Factory:ARM".to_string(),
                "foo".to_string(),
                "standard".to_string()
            ),
        ]
    );
}

#[test]
fn soname_leg_candidate_only_arch_beside_common_passes_disjoint_only_unknown() {
    // A credited aarch64 repository beside a judged
    // x86_64 repository, against a previous surface
    // carrying x86_64 only: the aarch64 repository shares
    // no architecture with the previous build, so its
    // no-common-arch outcome is dropped on both legs and
    // the judged common arch decides. The same aarch64
    // repository alone shares nothing with the previous
    // build at all: both legs stand Unknown.
    let previous = vec!["openSUSE:Factory".to_string()];
    let run = |gateway: &FakeObsGateway, matrix: &BuildMatrix| {
        soname_and_symbol_legs(
            gateway,
            Some(matrix),
            "foo",
            "foo",
            false,
            None,
            &previous,
            &[],
        )
        .unwrap()
    };
    let pin_previous = |gateway: &mut FakeObsGateway| {
        pin_abi(
            gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "x86_64",
            )]),
        );
    };
    let pin_arm_candidate = |gateway: &mut FakeObsGateway| {
        pin_abi(
            gateway,
            LEG_BRANCH,
            "openSUSE_Factory_ARM",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                "aarch64",
            )]),
        );
    };

    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[
            ("openSUSE_Tumbleweed", "x86_64"),
            ("openSUSE_Factory_ARM", "aarch64"),
        ]),
    );
    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Tumbleweed",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_arm_candidate(&mut gateway);
    pin_previous(&mut gateway);
    for (project, repository) in [
        (LEG_BRANCH, "openSUSE_Tumbleweed"),
        ("openSUSE:Factory", "standard"),
    ] {
        gateway.binary_symbols_by_key.insert(
            (
                project.to_string(),
                "foo".to_string(),
                repository.to_string(),
            ),
            Ok(symbol_surface_fixture(&["foo_bar"])),
        );
    }
    let (soname, symbols) = run(&gateway, &matrix);
    assert_eq!(soname, CheckOutcome::Pass);
    assert_eq!(symbols, CheckOutcome::Pass);

    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[("openSUSE_Factory_ARM", "aarch64")]),
    );
    let mut gateway = FakeObsGateway::new();
    pin_arm_candidate(&mut gateway);
    pin_previous(&mut gateway);
    let (soname, symbols) = run(&gateway, &matrix);
    for outcome in [soname, symbols] {
        match outcome {
            CheckOutcome::Unknown { reason } => {
                assert!(reason.contains("share no architecture"), "{reason}");
            }
            other => panic!("expected no-common-arch Unknown, got {other:?}"),
        }
    }
    assert!(
        gateway.binary_symbols_calls.borrow().is_empty(),
        "disjoint arches download nothing: {:?}",
        gateway.binary_symbols_calls.borrow()
    );
}

#[test]
fn soname_leg_alias_spellings_of_one_identity_each_judged() {
    // Two spellings of one canonical identity
    // (openSUSE_Factory / openSUSE_Tumbleweed, and a case
    // variant) are two physical repositories whose
    // surfaces can differ: each credited spelling is read
    // for the settled arches of its identity and judged,
    // so the spelling dropping the soname fails the leg
    // whichever spelling the judged-cell dedupe kept, and
    // whichever order the matrix names them in.
    for (keep, drop) in [
        ("openSUSE_Factory", "openSUSE_Tumbleweed"),
        ("openSUSE_Factory", "OPENSUSE_FACTORY"),
    ] {
        for repositories in [[keep, drop], [drop, keep]] {
            let mut gateway = FakeObsGateway::new();
            let matrix =
                settled_matrix(&[(repositories[0], "x86_64"), (repositories[1], "x86_64")]);
            pin_abi(
                &mut gateway,
                LEG_BRANCH,
                keep,
                Some(vec![abi_binary(
                    "libfoo1",
                    &["libfoo.so.1()(64bit)"],
                    "x86_64",
                )]),
            );
            pin_abi(
                &mut gateway,
                LEG_BRANCH,
                drop,
                Some(vec![abi_binary(
                    "libfoo1",
                    &["libfoo.so.2()(64bit)"],
                    "x86_64",
                )]),
            );
            pin_abi(
                &mut gateway,
                "openSUSE:Factory",
                "standard",
                Some(vec![abi_binary(
                    "libfoo1",
                    &["libfoo.so.1()(64bit)"],
                    "x86_64",
                )]),
            );
            let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{keep} keeps, {drop} drops, matrix {repositories:?}: {outcome:?}"
            );
            let calls = gateway.binary_abi_calls.borrow();
            for repository in [keep, drop] {
                assert!(
                    calls
                        .iter()
                        .any(|(project, _, read)| { project == LEG_BRANCH && read == repository }),
                    "{repository} surface read: {calls:?}"
                );
            }
            assert_eq!(
                *gateway.binary_abi_arch_calls.borrow(),
                vec![
                    Some(vec!["x86_64".to_string()]),
                    Some(vec!["x86_64".to_string()]),
                    None
                ],
                "each spelling read for the identity's settled arches"
            );
        }
    }
}

#[test]
fn soname_leg_alias_arches_are_per_physical_repository() {
    // openSUSE_Factory built only x86_64 and
    // openSUSE_Tumbleweed only aarch64: one canonical
    // identity, two physical repositories. Each ABI read
    // names only its own repository's settled arch, never
    // the pooled identity set.
    let mut gateway = FakeObsGateway::new();
    let matrix = settled_matrix(&[
        ("openSUSE_Factory", "x86_64"),
        ("openSUSE_Tumbleweed", "aarch64"),
    ]);
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Tumbleweed",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "aarch64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
        ]),
    );
    assert_eq!(
        leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
        CheckOutcome::Pass
    );
    assert_eq!(
        *gateway.binary_abi_arch_calls.borrow(),
        vec![
            Some(vec!["x86_64".to_string()]),
            Some(vec!["aarch64".to_string()]),
            None
        ],
        "each physical repository read for its own settled arch"
    );
    // An unsettled arch on one spelling dead-legs that
    // spelling alone: the settled spelling is still read
    // and its proven soname drop still fails the leg.
    let mut gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")][..]),
            ("openSUSE_Tumbleweed", "aarch64", &[("foo", "building")][..]),
        ],
    );
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.2()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    assert_eq!(
        *gateway.binary_abi_arch_calls.borrow(),
        vec![Some(vec!["x86_64".to_string()]), None],
        "the unsettled spelling is not read; the settled one is"
    );
}

#[test]
fn soname_leg_default_candidate_surface_follows_settled_arches() {
    // The fake's unpinned candidate surface is generated
    // for the requested settled arches: an aarch64-only
    // credited repository judges its aarch64 surface,
    // never an x86_64 fixture the leg filters away as
    // no settled surface. Explicit canned surfaces
    // (including absent/unread) still win over the
    // default in the tests that pin them.
    let mut gateway = FakeObsGateway::new();
    let matrix = settled_matrix(&[("openSUSE_Factory", "aarch64")]);
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary("foo", &[], "aarch64")]),
    );
    assert_eq!(
        leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
        CheckOutcome::Pass
    );
    assert_eq!(
        *gateway.binary_abi_arch_calls.borrow(),
        vec![Some(vec!["aarch64".to_string()]), None]
    );
}

#[test]
fn soname_leg_no_credited_repository_reads_nothing() {
    // Branch `standard` plus a Leap repository: no
    // Factory-arm evidence, Unknown, and neither side is
    // read.
    let gateway = FakeObsGateway::new();
    let matrix = settled_matrix(&[("standard", "x86_64"), ("openSUSE_Leap_16.0", "x86_64")]);
    let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    assert!(gateway.binary_abi_calls.borrow().is_empty());
    // Maintenance without a specified repository likewise.
    let outcome = leg(&gateway, &matrix, true, None, &["openSUSE:Leap:16.0"]).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    assert!(gateway.binary_abi_calls.borrow().is_empty());
}

#[test]
fn soname_leg_maintenance_judges_specified_repository_only() {
    let mut gateway = FakeObsGateway::new();
    let matrix = settled_matrix(&[
        ("openSUSE_Factory", "x86_64"),
        ("openSUSE_Leap_16.0", "x86_64"),
    ]);
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Leap_16.0",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(&mut gateway, "devel:previous-a", "standard", None);
    pin_abi(
        &mut gateway,
        "openSUSE:Leap:16.0",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    let outcome = leg(
        &gateway,
        &matrix,
        true,
        Some("openSUSE_Leap_16.0"),
        &["devel:previous-a", "devel:previous-b"],
    )
    .unwrap();
    assert_eq!(outcome, CheckOutcome::Pass);
    let calls = gateway.binary_abi_calls.borrow();
    assert_eq!(
        *calls,
        vec![
            (
                LEG_BRANCH.to_string(),
                "foo".to_string(),
                "openSUSE_Leap_16.0".to_string()
            ),
            (
                "devel:previous-a".to_string(),
                "foo".to_string(),
                "standard".to_string()
            ),
            (
                "devel:previous-b".to_string(),
                "foo".to_string(),
                "standard".to_string()
            ),
        ]
    );
}

#[test]
fn soname_leg_maintenance_previous_union_shapes() {
    let matrix = settled_matrix(&[("openSUSE_Leap_16.0", "x86_64")]);
    let previous = ["devel:previous-a", "devel:previous-b"];
    let candidate = || {
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )])
    };
    let shipped = |soname: &str| Some(vec![abi_binary("libfoo1", &[soname], "x86_64")]);
    // Absent from the first previous project, shipped in the second
    // project with a dropped soname: Fail, never the
    // new-package Pass.
    let mut gateway = FakeObsGateway::new();
    pin_abi(&mut gateway, LEG_BRANCH, "openSUSE_Leap_16.0", candidate());
    pin_abi(&mut gateway, previous[0], "standard", None);
    pin_abi(
        &mut gateway,
        previous[1],
        "standard",
        shipped("libfoo.so.0()(64bit)"),
    );
    assert!(matches!(
        leg(
            &gateway,
            &matrix,
            true,
            Some("openSUSE_Leap_16.0"),
            &previous
        )
        .unwrap(),
        CheckOutcome::Fail { .. }
    ));
    // Union: each shipped project provides a soname the
    // other does not; keeping only one fails.
    let mut gateway = FakeObsGateway::new();
    pin_abi(&mut gateway, LEG_BRANCH, "openSUSE_Leap_16.0", candidate());
    pin_abi(
        &mut gateway,
        previous[0],
        "standard",
        shipped("libfoo.so.1()(64bit)"),
    );
    pin_abi(
        &mut gateway,
        previous[1],
        "standard",
        shipped("libbar.so.1()(64bit)"),
    );
    assert!(matches!(
        leg(
            &gateway,
            &matrix,
            true,
            Some("openSUSE_Leap_16.0"),
            &previous
        )
        .unwrap(),
        CheckOutcome::Fail { .. }
    ));
    // Absent from both: a new package passes.
    let mut gateway = FakeObsGateway::new();
    pin_abi(&mut gateway, LEG_BRANCH, "openSUSE_Leap_16.0", candidate());
    pin_abi(&mut gateway, previous[0], "standard", None);
    pin_abi(&mut gateway, previous[1], "standard", None);
    assert_eq!(
        leg(
            &gateway,
            &matrix,
            true,
            Some("openSUSE_Leap_16.0"),
            &previous
        )
        .unwrap(),
        CheckOutcome::Pass
    );
    // Any unread shipped project is Unread, whichever
    // side carries the surface.
    for unread in previous {
        let mut gateway = FakeObsGateway::new();
        pin_abi(&mut gateway, LEG_BRANCH, "openSUSE_Leap_16.0", candidate());
        for project in previous {
            if project == unread {
                gateway.binary_abi_by_key.insert(
                    (
                        project.to_string(),
                        "foo".to_string(),
                        "standard".to_string(),
                    ),
                    Err(GeectlError::new(ErrorKind::InternalError, "read failed")),
                );
            } else {
                pin_abi(
                    &mut gateway,
                    project,
                    "standard",
                    shipped("libfoo.so.1()(64bit)"),
                );
            }
        }
        assert!(
            matches!(
                leg(
                    &gateway,
                    &matrix,
                    true,
                    Some("openSUSE_Leap_16.0"),
                    &previous
                )
                .unwrap(),
                CheckOutcome::Unknown { .. }
            ),
            "unread {unread} must not pass"
        );
    }
}

#[test]
fn soname_leg_cells_settled_discipline() {
    // Flavor statuses and excluded/disabled/locked main
    // statuses are skipped; the judged main cell settles.
    let mut gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            (
                "openSUSE_Factory",
                "x86_64",
                &[("foo", "succeeded"), ("foo:flavor", "locked")],
            ),
            ("openSUSE_Factory", "aarch64", &[("foo", "disabled")]),
            ("openSUSE_Factory", "ppc64le", &[("foo", "locked")]),
        ],
    );
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    assert_eq!(
        leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
        CheckOutcome::Pass
    );
    // All main statuses skipped is not settled, and the
    // previous side is not read.
    let gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            ("openSUSE_Factory", "x86_64", &[("foo", "excluded")]),
            (
                "openSUSE_Factory",
                "aarch64",
                &[("foo:flavor", "succeeded")],
            ),
        ],
    );
    let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    assert!(gateway.binary_abi_calls.borrow().is_empty());
    // A dirty or building main cell, or an unsettled
    // repository code, is not settled either.
    for (code, dirty, status) in [
        ("published", true, "succeeded"),
        ("published", false, "building"),
        ("locked", false, "succeeded"),
        ("unknown", false, "succeeded"),
    ] {
        let gateway = FakeObsGateway::new();
        let mut matrix = settled_matrix(&[("openSUSE_Factory", "x86_64")]);
        matrix.results[0].code = code.to_string();
        matrix.results[0].dirty = dirty;
        matrix.results[0].statuses[0].code = status.to_string();
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{code} dirty={dirty} {status}: {outcome:?}"
        );
        assert!(gateway.binary_abi_calls.borrow().is_empty());
    }
}

#[test]
fn soname_leg_stale_locked_arch_surface_earns_no_credit() {
    // x86_64 main status locked (its listing still
    // carries the previous binaries), aarch64 succeeded:
    // the candidate surface is filtered to the settled
    // aarch64 cell, so the stale x86_64 soname cannot
    // cover the previous x86_64 surface — no common
    // judged arch reads Unknown, never Pass.
    let mut gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            ("openSUSE_Factory", "x86_64", &[("foo", "locked")]),
            ("openSUSE_Factory", "aarch64", &[("foo", "succeeded")]),
        ],
    );
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
        ]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "stale locked-arch surface must not pass: {outcome:?}"
    );
    // The candidate read named exactly the settled
    // aarch64 cell; the previous read named every arch.
    assert_eq!(
        *gateway.binary_abi_arch_calls.borrow(),
        vec![Some(vec!["aarch64".to_string()]), None]
    );
}

#[test]
fn soname_leg_skipped_repository_vanishes_beside_settled() {
    // A credited repository whose main cells are all
    // skipped (excluded here; the suffixed Factory repo
    // is its own identity) vanishes beside a settled
    // credited repository, as judge_cells lets a skipped
    // cell alone vanish: Pass on the settled evidence, and
    // the skipped repository is never read.
    let mut gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
            ("openSUSE_Factory_ARM", "x86_64", &[("foo", "excluded")]),
            ("openSUSE_Factory_ARM", "armv7l", &[("foo", "excluded")]),
        ],
    );
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    assert_eq!(
        leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
        CheckOutcome::Pass
    );
    assert!(
        gateway
            .binary_abi_calls
            .borrow()
            .iter()
            .all(|(_, _, repository)| repository != "openSUSE_Factory_ARM"),
        "skipped repository never read: {:?}",
        gateway.binary_abi_calls.borrow()
    );
}

#[test]
fn soname_leg_out_of_scope_arch_cells_do_not_dead_leg() {
    // The devel judged subset is x86_64/aarch64: a
    // failed ppc64le and a building s390x cell in the
    // credited Factory repository neither unsettle the
    // settled x86_64 cell nor enter its surface.
    let mut gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
            ("openSUSE_Factory", "ppc64le", &[("foo", "failed")]),
            ("openSUSE_Factory", "s390x", &[("foo", "building")]),
        ],
    );
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
        ]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
        ]),
    );
    assert_eq!(
        leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
        CheckOutcome::Pass
    );
}

#[test]
fn soname_leg_repository_code_skips_vanish_beside_settled() {
    // A broken/excluded/disabled repository-code cell
    // carrying a succeeded status is skipped by the
    // devel judge: it neither unsettles the settled
    // x86_64 cell nor lends its stale aarch64 surface.
    for code in ["broken", "excluded", "disabled"] {
        let mut gateway = FakeObsGateway::new();
        let mut matrix = matrix_cells(
            LEG_BRANCH,
            &[
                ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Factory", "aarch64", &[("foo", "succeeded")]),
            ],
        );
        matrix.results[1].code = code.to_string();
        matrix.results[1].state = code.to_string();
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            ]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            ]),
        );
        assert_eq!(
            leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
            CheckOutcome::Pass,
            "repository code {code}"
        );
    }
}

#[test]
fn soname_leg_conflicting_duplicate_cells_read_unknown() {
    // Succeeded + excluded duplicates for one repo/arch
    // are contradictory evidence: the repository reads
    // Unknown and its surface is never read, even with
    // a settled aarch64 cell beside the conflict.
    let gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            (
                "openSUSE_Factory",
                "x86_64",
                &[("foo", "succeeded"), ("foo", "excluded")],
            ),
            ("openSUSE_Factory", "aarch64", &[("foo", "succeeded")]),
        ],
    );
    let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    assert!(gateway.binary_abi_calls.borrow().is_empty());
}

#[test]
fn soname_leg_unsettled_judged_arch_still_dead_legs() {
    // A building in-scope arch beside a settled one is
    // unsettled evidence: its future surface is unknown,
    // so the repository reads Unknown and is not read.
    // A settled failed arch is final: the parity judge
    // owns it, its stale surface is filtered, and the
    // settled arch judges.
    let gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
            ("openSUSE_Factory", "aarch64", &[("foo", "building")]),
        ],
    );
    let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    assert!(gateway.binary_abi_calls.borrow().is_empty());

    let mut gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            ("openSUSE_Factory", "x86_64", &[("foo", "succeeded")]),
            ("openSUSE_Factory", "aarch64", &[("foo", "failed")]),
        ],
    );
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
        ]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
        ]),
    );
    assert_eq!(
        leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
        CheckOutcome::Pass
    );
}

#[test]
fn soname_leg_maintenance_judges_every_arch_of_specified_repository() {
    // Maintenance is 1:1 over every arch of the
    // specified repository: a ppc64le drop fails even
    // though x86_64 keeps the soname and the s390x cell
    // is excluded (its stale surface filtered). A
    // building flavor does not gate the main surface —
    // flavor binaries list under the flavor package and
    // the 1:1 judge owns flavor status.
    let mut gateway = FakeObsGateway::new();
    let matrix = matrix_cells(
        LEG_BRANCH,
        &[
            (
                "openSUSE_Leap_16.0",
                "x86_64",
                &[("foo", "succeeded"), ("foo:flavor", "building")],
            ),
            ("openSUSE_Leap_16.0", "ppc64le", &[("foo", "succeeded")]),
            ("openSUSE_Leap_16.0", "s390x", &[("foo", "excluded")]),
        ],
    );
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Leap_16.0",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.2()(64bit)"], "ppc64le"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "s390x"),
        ]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Leap:16.0",
        "standard",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "s390x"),
        ]),
    );
    let outcome = leg(
        &gateway,
        &matrix,
        true,
        Some("openSUSE_Leap_16.0"),
        &["openSUSE:Leap:16.0"],
    )
    .unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    // A broken repository code in maintenance is
    // unsettled evidence, never skipped: Unknown.
    let gateway = FakeObsGateway::new();
    let mut matrix = settled_matrix(&[("openSUSE_Leap_16.0", "x86_64")]);
    matrix.results[0].code = "broken".to_string();
    matrix.results[0].state = "broken".to_string();
    let outcome = leg(
        &gateway,
        &matrix,
        true,
        Some("openSUSE_Leap_16.0"),
        &["openSUSE:Leap:16.0"],
    )
    .unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    assert!(gateway.binary_abi_calls.borrow().is_empty());
}

#[test]
fn soname_leg_auth_propagates_and_unread_candidate_skips_previous() {
    let matrix = settled_matrix(&[("openSUSE_Factory", "x86_64")]);
    // Candidate auth failure propagates.
    let mut gateway = FakeObsGateway::new();
    gateway.binary_abi_by_key.insert(
        (
            LEG_BRANCH.to_string(),
            "foo".to_string(),
            "openSUSE_Factory".to_string(),
        ),
        Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
    );
    assert_eq!(
        leg(&gateway, &matrix, false, None, &["openSUSE:Factory"])
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
    // Candidate unread: Unknown, previous never read.
    let mut gateway = FakeObsGateway::new();
    gateway.binary_abi_by_key.insert(
        (
            LEG_BRANCH.to_string(),
            "foo".to_string(),
            "openSUSE_Factory".to_string(),
        ),
        Err(GeectlError::new(ErrorKind::InternalError, "read failed")),
    );
    let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    assert_eq!(gateway.binary_abi_calls.borrow().len(), 1);
    // Previous auth failure propagates.
    let mut gateway = FakeObsGateway::new();
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    gateway.binary_abi_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
    );
    assert_eq!(
        leg(&gateway, &matrix, false, None, &["openSUSE:Factory"])
            .unwrap_err()
            .kind(),
        ErrorKind::AuthFailed
    );
}

#[test]
fn soname_leg_partial_settled_arch_surface_reads_unknown() {
    // Settled-succeeded on both judged arches, but the
    // candidate surface carries installed binaries on
    // only one: the missing arch's soname drop is
    // unjudged, so the leg reads Unknown, never Pass on
    // the common arch alone — in either arch direction,
    // and in maintenance over every arch of the
    // specified repository.
    for present in ["x86_64", "aarch64"] {
        let mut gateway = FakeObsGateway::new();
        let matrix = settled_matrix(&[
            ("openSUSE_Factory", "x86_64"),
            ("openSUSE_Factory", "aarch64"),
        ]);
        pin_abi(
            &mut gateway,
            LEG_BRANCH,
            "openSUSE_Factory",
            Some(vec![abi_binary(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                present,
            )]),
        );
        pin_abi(
            &mut gateway,
            "openSUSE:Factory",
            "standard",
            Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
            ]),
        );
        let outcome = leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "only {present} surface present: {outcome:?}"
        );
    }
    // A proven drop on the present arch still fails:
    // partial evidence dead-legs Pass, it does not mask
    // a proven Fail.
    let mut gateway = FakeObsGateway::new();
    let matrix = settled_matrix(&[
        ("openSUSE_Factory", "x86_64"),
        ("openSUSE_Factory", "aarch64"),
    ]);
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Factory",
        Some(vec![abi_binary("libfoo1", &[], "x86_64")]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Factory",
        "standard",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "aarch64"),
        ]),
    );
    assert!(matches!(
        leg(&gateway, &matrix, false, None, &["openSUSE:Factory"]).unwrap(),
        CheckOutcome::Fail { .. }
    ));
    // Maintenance: settled on x86_64 and ppc64le of the
    // specified repository, surface on x86_64 only.
    let mut gateway = FakeObsGateway::new();
    let matrix = settled_matrix(&[
        ("openSUSE_Leap_16.0", "x86_64"),
        ("openSUSE_Leap_16.0", "ppc64le"),
    ]);
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Leap_16.0",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    pin_abi(
        &mut gateway,
        "openSUSE:Leap:16.0",
        "standard",
        Some(vec![
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "x86_64"),
            abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], "ppc64le"),
        ]),
    );
    let outcome = leg(
        &gateway,
        &matrix,
        true,
        Some("openSUSE_Leap_16.0"),
        &["openSUSE:Leap:16.0"],
    )
    .unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "maintenance partial surface: {outcome:?}"
    );
}

#[test]
fn soname_leg_flavor_package_reads_unknown_and_reads_nothing() {
    // A flavor build package carries no judged main
    // surface: Unknown before any read, never Pass.
    let gateway = FakeObsGateway::new();
    let matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[("openSUSE_Factory", "x86_64")]),
    );
    let previous = vec!["openSUSE:Factory".to_string()];
    let (outcome, symbols) = soname_and_symbol_legs(
        &gateway,
        Some(&matrix),
        "foo:flavor",
        "foo",
        false,
        None,
        &previous,
        &[],
    )
    .unwrap();
    // The warning leg shares the evidence failure and
    // downloads nothing.
    assert!(
        matches!(symbols, CheckOutcome::Unknown { .. }),
        "{symbols:?}"
    );
    assert!(gateway.binary_symbols_calls.borrow().is_empty());
    match outcome {
        CheckOutcome::Unknown { reason } => {
            assert!(reason.contains("flavor package foo:flavor"), "{reason}");
        }
        other => panic!("expected Unknown for flavor package, got {other:?}"),
    }
    assert!(gateway.binary_abi_calls.borrow().is_empty());
}

#[test]
fn soname_leg_previous_auth_after_unread_propagates() {
    // The previous union reads every shipped project: a
    // non-auth unread first project does not hide an
    // auth failure in a later one.
    let mut gateway = FakeObsGateway::new();
    let matrix = settled_matrix(&[("openSUSE_Leap_16.0", "x86_64")]);
    pin_abi(
        &mut gateway,
        LEG_BRANCH,
        "openSUSE_Leap_16.0",
        Some(vec![abi_binary(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            "x86_64",
        )]),
    );
    gateway.binary_abi_by_key.insert(
        (
            "devel:previous-a".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Err(GeectlError::new(ErrorKind::InternalError, "read failed")),
    );
    gateway.binary_abi_by_key.insert(
        (
            "devel:previous-b".to_string(),
            "foo".to_string(),
            "standard".to_string(),
        ),
        Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
    );
    assert_eq!(
        leg(
            &gateway,
            &matrix,
            true,
            Some("openSUSE_Leap_16.0"),
            &["devel:previous-a", "devel:previous-b"],
        )
        .unwrap_err()
        .kind(),
        ErrorKind::AuthFailed
    );
    assert_eq!(
        gateway.binary_abi_calls.borrow().len(),
        3,
        "candidate plus both previous projects read: {:?}",
        gateway.binary_abi_calls.borrow()
    );
}

#[test]
fn soname_previous_projects_shapes() {
    let mut plan = crate::test_support::factory_plan();
    assert_eq!(
        soname_previous_projects(&plan, false, None, "foo"),
        vec!["openSUSE:Factory".to_string()]
    );
    // A credited settled aarch64 cell adds the shipped
    // ARM surface; an x86_64-only, unsettled-aarch64 or
    // Leap-arm-aarch64 matrix does not.
    let arm_matrix = BuildMatrix::new(
        LEG_BRANCH,
        settled_matrix(&[
            ("openSUSE_Tumbleweed", "x86_64"),
            ("openSUSE_Factory_ARM", "aarch64"),
        ]),
    );
    assert_eq!(
        soname_previous_projects(&plan, false, Some(&arm_matrix), "foo"),
        vec![
            "openSUSE:Factory".to_string(),
            "openSUSE:Factory:ARM".to_string()
        ]
    );
    for matrix in [
        settled_matrix(&[("openSUSE_Tumbleweed", "x86_64")]),
        settled_matrix(&[("openSUSE_Leap_16.0", "aarch64")]),
        matrix_cells(
            LEG_BRANCH,
            &[(
                "openSUSE_Factory_ARM",
                "aarch64",
                &[("foo", "building")][..],
            )],
        ),
    ] {
        let matrix = BuildMatrix::new(LEG_BRANCH, matrix);
        assert_eq!(
            soname_previous_projects(&plan, false, Some(&matrix), "foo"),
            vec!["openSUSE:Factory".to_string()]
        );
    }
    // An end-of-life release has no maintenance route, so
    // no previous project judges its sonames.
    plan.target = Target::Leap {
        version: "15.6".to_string(),
    };
    assert_eq!(
        soname_previous_projects(&plan, true, None, "foo"),
        Vec::<String>::new()
    );
    plan.target = Target::Leap {
        version: "16.0".to_string(),
    };
    // Maintenance never adds the Factory ARM surface,
    // credited aarch64 cell or not.
    assert_eq!(
        soname_previous_projects(&plan, true, Some(&arm_matrix), "foo"),
        vec!["openSUSE:Leap:16.0".to_string()]
    );
    // The SLE incident arm judges against the update
    // project and the GA project it updates.
    plan.sle_incident = Some(sle_incident_plan_fixture());
    assert_eq!(
        soname_previous_projects(&plan, true, None, "foo"),
        vec![
            "SUSE:SLE-15-SP6:Update".to_string(),
            "SUSE:SLE-15-SP6:GA".to_string()
        ]
    );
}

#[test]
fn format_changes_date_known_day() {
    assert_eq!(
        format_changes_date(1_795_089_600),
        "Thu Nov 19 12:00:00 UTC 2026"
    );
}

#[test]
fn build_plan_routine() {
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv".to_string()),
        )
        .unwrap();
    assert_eq!(plan.package, "foo");
    assert_eq!(
        plan.devel_project.as_deref(),
        Some("devel:languages:python")
    );
    assert_eq!(plan.branch_project.as_deref(), Some("home:scarabeus_iv"));
    assert!(plan.changes_entry.contains("Update to version 2.0."));
    // The Factory entry carries the version move as its detail
    // line: a bare update line trips entry-needs-detail, and the
    // move is the detail the plan states faithfully.
    assert!(plan.changes_entry.contains("Update foo from 1.9 to 2.0."));
    assert!(plan.changes_entry.contains(CHANGELOG_AUTHOR));
    assert!(plan.description.contains("Update foo to 2.0"));
    assert!(plan.cve_regression_test.is_none());
}

#[test]
fn build_plan_security_names_cve() {
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut e = entry("foo");
    e.kind = UpdateKind::Security;
    e.cves = vec!["CVE-2026-12345".to_string()];
    let plan = worker
        .build_plan(
            &e,
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv".to_string()),
        )
        .unwrap();
    assert!(plan.changes_entry.contains("CVE-2026-12345"));
    assert!(plan.changes_entry.contains("Update foo from 1.9 to 2.0."));
    assert!(plan.description.contains("CVE-2026-12345"));
    assert!(plan.cve_regression_test.is_some());
}

#[test]
fn build_plan_security_without_cve_escalates() {
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut e = entry("foo");
    e.kind = UpdateKind::Security;
    let err = worker
        .build_plan(
            &e,
            Some("devel:languages:python"),
            None,
            Some("home:scarabeus_iv".to_string()),
        )
        .unwrap_err();
    assert!(err.0.contains("names no CVE"));
}

#[test]
fn resolve_branch_project_prefers_config() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // The branch project is the per-submission subproject
    // under the configured home project, never the home
    // project itself.
    assert_eq!(
        worker
            .resolve_branch_project(&gateway, &entry("foo"), "foo")
            .unwrap()
            .as_deref(),
        Some("home:scarabeus_iv:branches:foo-2.0")
    );
    // No config: the branch project comes from the entry's
    // instance gateway view, never the pipeline's default
    // credentials.
    gateway.acting_login = Some("someone".to_string());
    let worker2 = Worker::new(&gateway, &executor, "", &dry);
    assert_eq!(
        worker2
            .resolve_branch_project(&gateway, &entry("foo"), "foo")
            .unwrap()
            .as_deref(),
        Some("home:someone:branches:foo-2.0")
    );
    gateway.acting_login = None;
    let worker3 = Worker::new(&gateway, &executor, "", &dry);
    assert!(
        worker3
            .resolve_branch_project(&gateway, &entry("foo"), "foo")
            .unwrap()
            .is_none()
    );
}

#[test]
fn branch_subproject_name_sanitizes_and_caps() {
    assert_eq!(branch_subproject_name("nnn", "5.3"), "nnn-5.3");
    assert_eq!(branch_subproject_name("foo", "1.0~rc1"), "foo-1.0-rc1");
    assert_eq!(branch_subproject_name("foo", "1.0+git.2"), "foo-1.0+git.2");
    assert_eq!(branch_subproject_name("foo_bar", "2.0"), "foo_bar-2.0");
    // A version that is only separators leaves the package alone.
    assert_eq!(branch_subproject_name("foo", "~~~"), "foo");
    // The segment caps at 64 chars, truncating the version
    // tail first and keeping the package whole.
    let long = branch_subproject_name("foo", &"1.".repeat(40));
    assert!(long.len() <= 64, "{long}");
    assert!(long.starts_with("foo-1"), "{long}");
    assert!(
        !long.ends_with(['-', '.', '_', '+']),
        "truncation leaves no trailing separator: {long}"
    );
    assert!(valid_branch_project(&format!("home:alice:branches:{long}")));
    // A package that sanitizes to empty leaves the version
    // alone: the cap truncates the version, it must not rejoin
    // it with the empty package and reintroduce a leading
    // separator.
    let empty_package = branch_subproject_name("---", &"a".repeat(65));
    assert_eq!(empty_package, "a".repeat(64), "{empty_package}");
    assert!(
        valid_branch_project(&format!("home:alice:branches:{empty_package}")),
        "empty package keeps a valid segment: {empty_package}"
    );
    // The same version-alone truncation must not leave a
    // trailing separator either.
    let empty_trailing = branch_subproject_name("---", &"a-".repeat(40));
    assert!(empty_trailing.len() <= 64, "{empty_trailing}");
    assert!(
        !empty_trailing.ends_with(['-', '.', '_', '+']),
        "truncation leaves no trailing separator: {empty_trailing}"
    );
    assert!(
        valid_branch_project(&format!("home:alice:branches:{empty_trailing}")),
        "empty package keeps a valid segment: {empty_trailing}"
    );
}

#[test]
fn resolve_branch_project_reuses_own_subproject() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    // The subproject already exists holding only this package:
    // a re-dispatch resumes into it.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:foo-2.0".to_string(),
        Some(vec!["foo".to_string()]),
    );
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert_eq!(
        worker
            .resolve_branch_project(&gateway, &entry("foo"), "foo")
            .unwrap()
            .as_deref(),
        Some("home:scarabeus_iv:branches:foo-2.0")
    );
}

#[test]
fn resolve_branch_project_reuses_renamed_subproject() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    // A renamed package lands in the subproject under its devel
    // name: the occupancy check keys on the branch package, so a
    // re-dispatch resumes into the subproject holding it.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:foo-2.0".to_string(),
        Some(vec!["foo-renamed".to_string()]),
    );
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert_eq!(
        worker
            .resolve_branch_project(&gateway, &entry("foo"), "foo-renamed")
            .unwrap()
            .as_deref(),
        Some("home:scarabeus_iv:branches:foo-2.0")
    );
}

#[test]
fn resolve_branch_project_refuses_factory_named_package_for_renamed() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    // The subproject holds a package under the Factory name, but
    // the branch package is the devel name: that is a foreign
    // subproject, not this submission's own.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:foo-2.0".to_string(),
        Some(vec!["foo".to_string()]),
    );
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:foo-2.0-5d2a49da".to_string(),
        None,
    );
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert_eq!(
        worker
            .resolve_branch_project(&gateway, &entry("foo"), "foo-renamed")
            .unwrap()
            .as_deref(),
        Some("home:scarabeus_iv:branches:foo-2.0-5d2a49da")
    );
}

#[test]
fn resolve_branch_project_fallback_segment_stays_capped() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    // A 60-char package name makes the plain segment exactly 64
    // chars; the fallback still fits the cap instead of growing
    // past it.
    let package = "a".repeat(60);
    let entry = entry(&package);
    gateway.branch_subproject_packages_by_key.insert(
        format!("home:scarabeus_iv:branches:{package}-2.0"),
        Some(vec!["other".to_string()]),
    );
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let resolved = worker
        .resolve_branch_project(&gateway, &entry, &package)
        .unwrap()
        .expect("fallback resolves");
    let segment = resolved.rsplit(':').next().expect("segment");
    assert!(segment.len() <= 64, "fallback segment capped: {segment}");
    assert!(segment.len() > 55, "suffix kept, base cut: {segment}");
    assert_eq!(
        worker
            .resolve_branch_project(&gateway, &entry, &package)
            .unwrap()
            .as_deref(),
        Some(resolved.as_str()),
        "the capped fallback is stable across resolutions"
    );
}

#[test]
fn resolve_branch_project_fallback_keeps_empty_package_valid() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    // Package sanitizes to empty and the version is long: the
    // plain segment is the truncated version alone, and the
    // fallback keeps it valid instead of reintroducing a
    // leading separator.
    let entry = QueueEntry::new(
        "---",
        "1.9",
        &"a".repeat(65),
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let plain = "a".repeat(64);
    gateway.branch_subproject_packages_by_key.insert(
        format!("home:scarabeus_iv:branches:{plain}"),
        Some(vec!["other".to_string()]),
    );
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let resolved = worker
        .resolve_branch_project(&gateway, &entry, "---")
        .unwrap()
        .expect("fallback resolves");
    let segment = resolved.rsplit(':').next().expect("segment");
    assert!(segment.len() <= 64, "fallback segment capped: {segment}");
    assert!(
        segment
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric()),
        "fallback keeps a leading alphanumeric: {segment}"
    );
    assert!(
        valid_branch_project(&resolved),
        "fallback stays a valid branch project"
    );
}

#[test]
fn batch_dependency_graph_requires_complete_proven_graph() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    // pkg-a is renamed in devel: the graph knows it as
    // pkg-a-devel, and only the devel name maps it.
    gateway.devel_project_by_key.insert(
        "pkg-a".to_string(),
        ("KDE:Gear".to_string(), "pkg-a-devel".to_string()),
    );
    gateway.devel_project_by_key.insert(
        "pkg-b".to_string(),
        ("KDE:Gear".to_string(), "pkg-b".to_string()),
    );
    gateway.repositories_by_project.borrow_mut().insert(
        "KDE:Gear".to_string(),
        Ok(vec![crate::test_support::repository(
            "openSUSE_Factory",
            &["x86_64", "aarch64"],
            &[],
        )]),
    );
    let deps = |name: &str, dependencies: &[&str]| geectl::obs::PackageDeps {
        name: name.to_string(),
        source: None,
        dependencies: dependencies.iter().map(|d| d.to_string()).collect(),
        subpackages: vec![name.to_string()],
    };
    for arch in ["x86_64", "aarch64"] {
        gateway.build_dependencies_by_key.insert(
            (
                "KDE:Gear".to_string(),
                "openSUSE_Factory".to_string(),
                arch.to_string(),
                None,
            ),
            Ok(vec![
                deps("pkg-a-devel", &[]),
                deps("pkg-b", &["pkg-a-devel"]),
            ]),
        );
    }
    let batch = crate::batch::BatchRecord {
        id: "batch-graph".to_string(),
        devel_project: "KDE:Gear".to_string(),
        factory_version: "24.08".to_string(),
        upstream_version: "24.12".to_string(),
        target: Target::Factory,
        members: vec!["pkg-a".to_string(), "pkg-b".to_string()],
        release_identity: None,
        status: "pending".to_string(),
        lock: None,
        attempts: 0,
        action_intent: None,
        pending_filing: None,
        member_filings: Vec::new(),
        member_outcomes: Vec::new(),
        sr_id: None,
        filed_at: None,
        branch_project: None,
        handoff: None,
        spawn_record: None,
        ocr_verdict: None,
        batch_stamp: None,
        testing: false,
        escalation_reason: None,
        escalated_at: None,
        blocking_member: None,
        partial_approved: false,
        decision: None,
        decided_by: None,
        testing_approved_stamp: None,
        nits_waived_stamp: None,
        budget_charged: Vec::new(),
        branch_residue: Vec::new(),
        decision_seq: 0,
        created_at: "100".to_string(),
        updated_at: "100".to_string(),
    };
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:alice", &dry);
    let (graph, devel_names) = worker.batch_dependency_graph(&gateway, &batch);
    let graph = graph.expect("complete graph across both cells");
    assert!(
        devel_names.iter().any(|name| name == "pkg-a-devel"),
        "renamed devel name rides along for the batch residue: {devel_names:?}"
    );
    assert!(graph["pkg-b"].contains("pkg-a"), "renamed devel dep maps");
    // A member absent from one cell: incomplete, unknown.
    gateway.build_dependencies_by_key.insert(
        (
            "KDE:Gear".to_string(),
            "openSUSE_Factory".to_string(),
            "aarch64".to_string(),
            None,
        ),
        Ok(vec![deps("pkg-b", &[])]),
    );
    let worker = Worker::new(&gateway, &executor, "home:alice", &dry);
    let (graph, devel_names) = worker.batch_dependency_graph(&gateway, &batch);
    assert!(graph.is_none());
    assert!(
        devel_names.iter().any(|name| name == "pkg-a-devel"),
        "an incomplete graph still returns the names it resolved"
    );
    // A dependency the graph does not know: incomplete.
    gateway.build_dependencies_by_key.insert(
        (
            "KDE:Gear".to_string(),
            "openSUSE_Factory".to_string(),
            "aarch64".to_string(),
            None,
        ),
        Ok(vec![
            deps("pkg-a-devel", &[]),
            deps("pkg-b", &["newly-introduced"]),
        ]),
    );
    let worker = Worker::new(&gateway, &executor, "home:alice", &dry);
    let (graph, devel_names) = worker.batch_dependency_graph(&gateway, &batch);
    assert!(graph.is_none());
    assert!(
        devel_names.iter().any(|name| name == "pkg-a-devel"),
        "an incomplete graph still returns the names it resolved"
    );
}

#[test]
fn resolve_branch_project_falls_back_on_foreign_occupancy() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    // The plain name already holds another package, the
    // fallback is free: the resolution carries the
    // entry-identity suffix, deterministically.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:foo-2.0".to_string(),
        Some(vec!["other".to_string()]),
    );
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:foo-2.0-5d2a49da".to_string(),
        None,
    );
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let first = worker
        .resolve_branch_project(&gateway, &entry("foo"), "foo")
        .unwrap();
    assert_eq!(
        first.as_deref(),
        Some("home:scarabeus_iv:branches:foo-2.0-5d2a49da")
    );
    let second = worker
        .resolve_branch_project(&gateway, &entry("foo"), "foo")
        .unwrap();
    assert_eq!(first, second, "the fallback is stable across resolutions");
}

#[test]
fn resolve_branch_project_refuses_a_shared_subproject() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    // Both the plain name and the fallback already hold
    // another package: the resolution fails instead of
    // sharing a subproject.
    gateway.branch_subproject_packages = Ok(Some(vec!["other".to_string()]));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let err = worker
        .resolve_branch_project(&gateway, &entry("foo"), "foo")
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    assert!(err.to_string().contains("foo-2.0"), "{err}");
}

#[test]
fn resolve_batch_branch_project_subset_foreign_and_refusal() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    let batch = crate::batch::BatchRecord {
        id: "batch-abcdef1234567890".to_string(),
        devel_project: "KDE:Gear".to_string(),
        factory_version: "24.08".to_string(),
        upstream_version: "24.12".to_string(),
        target: Target::Factory,
        members: vec!["pkg-a".to_string(), "pkg-b".to_string()],
        release_identity: None,
        status: "pending".to_string(),
        lock: None,
        attempts: 0,
        action_intent: None,
        pending_filing: None,
        member_filings: Vec::new(),
        member_outcomes: Vec::new(),
        sr_id: None,
        filed_at: None,
        branch_project: None,
        handoff: None,
        spawn_record: None,
        ocr_verdict: None,
        batch_stamp: None,
        testing: false,
        escalation_reason: None,
        escalated_at: None,
        blocking_member: None,
        partial_approved: false,
        decision: None,
        decided_by: None,
        testing_approved_stamp: None,
        nits_waived_stamp: None,
        budget_charged: Vec::new(),
        branch_residue: Vec::new(),
        decision_seq: 0,
        created_at: "100".to_string(),
        updated_at: "100".to_string(),
    };
    let mut batch = batch;
    // pkg-a branched under its renamed devel name before
    // splitting out: the residue keeps it known.
    batch.branch_residue = vec!["pkg-a-devel".to_string()];
    let packages = vec!["pkg-a".to_string(), "pkg-b".to_string()];
    let executor = DryRunExecutor;
    // Absent: the release-segment name.
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert_eq!(
        worker
            .resolve_batch_branch_project(&gateway, &batch, &packages)
            .unwrap()
            .as_deref(),
        Some("home:scarabeus_iv:branches:kde-gear-24.12")
    );
    // Holding only a subset of the batch (plus a flavor):
    // reused, a resumed run.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:kde-gear-24.12".to_string(),
        Some(vec!["pkg-a".to_string(), "pkg-b:flavor".to_string()]),
    );
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert_eq!(
        worker
            .resolve_batch_branch_project(&gateway, &batch, &packages)
            .unwrap()
            .as_deref(),
        Some("home:scarabeus_iv:branches:kde-gear-24.12")
    );
    // Holding only the split-out member's renamed branch
    // package (plus its flavor): residue, reused.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:kde-gear-24.12".to_string(),
        Some(vec![
            "pkg-a-devel".to_string(),
            "pkg-a-devel:flavor".to_string(),
            "pkg-b".to_string(),
        ]),
    );
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert_eq!(
        worker
            .resolve_batch_branch_project(&gateway, &batch, &packages)
            .unwrap()
            .as_deref(),
        Some("home:scarabeus_iv:branches:kde-gear-24.12")
    );
    // Foreign package: deterministic hash fallback from the
    // batch identity.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:kde-gear-24.12".to_string(),
        Some(vec!["foreign".to_string()]),
    );
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert_eq!(
        worker
            .resolve_batch_branch_project(&gateway, &batch, &packages)
            .unwrap()
            .as_deref(),
        Some("home:scarabeus_iv:branches:kde-gear-24.12-abcdef12")
    );
    // Both foreign: refuse.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:kde-gear-24.12-abcdef12".to_string(),
        Some(vec!["foreign".to_string()]),
    );
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let err = worker
        .resolve_batch_branch_project(&gateway, &batch, &packages)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    assert!(err.to_string().contains("kde-gear-24.12"), "{err}");
}

#[test]
fn resolve_branch_project_propagates_a_failed_occupancy_read() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    gateway.branch_subproject_packages = Err(GeectlError::new(
        ErrorKind::NetworkError,
        "the server is unreachable",
    ));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let err = worker
        .resolve_branch_project(&gateway, &entry("foo"), "foo")
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NetworkError);
}

#[test]
fn gateway_for_missing_instance_escalates_instead_of_routing_to_default() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway
        .by_instance
        .insert("default".to_string(), FakeObsGateway::new());
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "", &dry);
    let mut entry = leap_16_entry("foo");
    entry.instance = "missing".to_string();
    let outcome = match worker.gateway_for(&entry) {
        Ok(_) => panic!("gateway_for routed a tagged entry with no client"),
        Err(outcome) => outcome,
    };
    assert!(
        matches!(outcome, WorkerOutcome::Escalated { .. }),
        "a tagged entry with no client must escalate, got {outcome:?}"
    );
}

#[test]
fn run_skips_when_devel_already_new() {
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("2.0", false);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert!(matches!(
        worker.run(&entry("foo"), &mut test_queue()),
        WorkerOutcome::Skipped { .. }
    ));
}

#[test]
fn run_skips_when_open_sr_exists() {
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", true);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert!(matches!(
        worker.run(&entry("foo"), &mut test_queue()),
        WorkerOutcome::Skipped { .. }
    ));
}

#[test]
fn run_escalates_when_the_entry_instance_has_no_client() {
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway
        .by_instance
        .insert("default".to_string(), gateway_for_foo("1.9", false));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut entry = entry("foo");
    entry.instance = "missing".to_string();
    let outcome = worker.run(&entry, &mut test_queue());
    assert!(
        matches!(outcome, WorkerOutcome::Escalated { .. }),
        "unexpected outcome: {outcome:?}"
    );
}

#[test]
fn run_open_sr_check_names_renamed_devel_package() {
    // The open-SR pre-check names the devel package: the SR
    // targets the devel project under the devel name, so the
    // Factory name misses an open SR for a renamed target.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", true);
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "foo-renamed".to_string(),
    )));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert!(matches!(
        worker.run(&entry("foo"), &mut test_queue()),
        WorkerOutcome::Skipped { .. }
    ));
    assert_eq!(gateway.has_open_sr_calls(), vec!["foo-renamed".to_string()]);
}

#[test]
fn run_auth_rejected_on_open_sr_check() {
    // The open-SR check rejects the credentials (rotated
    // credentials): the worker reports AuthRejected — a run-level
    // failure — not an escalation of the package.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.has_open_sr = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert!(matches!(
        worker.run(&entry("foo"), &mut test_queue()),
        WorkerOutcome::AuthRejected { .. }
    ));
}

#[test]
fn run_transport_error_on_open_sr_check_escalates() {
    // A non-auth failure of the open-SR check still escalates the
    // package; only auth rejection is run-level.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.has_open_sr = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert!(matches!(
        worker.run(&entry("foo"), &mut test_queue()),
        WorkerOutcome::Escalated { .. }
    ));
}

#[test]
fn run_auth_rejected_on_changelog_read() {
    // A 401 on the gate changelog reads aborts the run: the
    // reads keep the failure kind instead of stringifying it
    // into an Unknown outcome, so the run reports AuthRejected
    // instead of escalating the package and exiting 0.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.source_file = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&entry("foo"), &mut test_queue()) {
        WorkerOutcome::AuthRejected { reason, forge } => {
            assert_eq!(forge, AuthForge::Obs);
            assert!(reason.contains("gate run failed"), "{reason}");
        }
        other => panic!("expected AuthRejected, got {other:?}"),
    }
}

#[test]
fn run_transport_error_on_changelog_read_escalates() {
    // A non-auth failure of the changelog reads still
    // escalates the package; only auth rejection is run-level.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.source_file = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&entry("foo"), &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("gate run failed"), "{reason}");
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn run_no_devel_project() {
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert!(matches!(
        worker.run(&entry("foo"), &mut test_queue()),
        WorkerOutcome::NoDevelProject
    ));
}

#[test]
fn run_dry_run_plans_with_payload() {
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&entry("foo"), &mut test_queue()) {
        WorkerOutcome::Planned { plan, payload } => {
            assert_eq!(plan.package, "foo");
            let payload = payload.expect("payload built in dry-run");
            match &payload {
                FilingPayload::Submit(payload) => {
                    assert_eq!(payload.target_project(), "devel:languages:python");
                    assert_eq!(
                        payload.source_project(),
                        "home:scarabeus_iv:branches:foo-2.0"
                    );
                    assert!(payload.validate_xml().is_ok());
                }
                other => panic!("expected Submit payload, got {other:?}"),
            }
            // The dry-run plan records the would-do steps.
            assert!(
                dry.plan()
                    .iter()
                    .any(|l| l.contains("would branch foo from devel:languages:python"))
            );
        }
        other => panic!("expected Planned, got {other:?}"),
    }
}

#[test]
fn run_dry_run_with_completed_executor_stays_planned() {
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    // A completed executor in dry-run mode: the worker takes the
    // Completed arm, the gateway files nothing (Ok(None)), and the
    // outcome stays Planned — with the submit payload carried for
    // the plan record. (The would-file lines geectl's filing
    // produces live behind the gateway, so they are not asserted
    // here: geectl's behaviour is tested in geectl.)
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&entry("foo"), &mut test_queue()) {
        WorkerOutcome::Planned { plan, payload } => {
            assert_eq!(plan.package, "foo");
            assert!(matches!(payload, Some(FilingPayload::Submit(_))));
        }
        other => panic!("expected Planned, got {other:?}"),
    }
}

#[test]
fn run_live_without_live_executor_escalates() {
    let dry = DryRun::new(false);
    let gateway = gateway_for_foo("1.9", false);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    assert!(matches!(
        worker.run(&entry("foo"), &mut test_queue()),
        WorkerOutcome::Escalated { .. }
    ));
}

/// A spec that passes geectl's changelog validation, at the
/// given version: the shape the `gates` fixtures use.
fn changelog_spec(version: &str) -> String {
    format!(
        "Name:           foo\nVersion:        {version}\nRelease:        0\nSummary:        Foo test package\nLicense:        MIT\nSource0:        foo-{version}.tar.gz\n\n%description\nFoo test package.\n\n%changelog\n"
    )
}

/// A `.changes` file with one entry for the target version: the
/// target snapshot a changelog check reads.
fn changelog_target_changes() -> String {
    "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string()
}

/// A `.changes` file with one new entry for 2.0 on top of the
/// target's entry: the branch snapshot a changelog check reads.
/// A security entry names its CVE, like the plan's generated
/// entry does. The new entry carries a detail line: geectl's
/// `entry-needs-detail` fails a bare `Update to <version>` line,
/// so a plain bump states `* No user-visible changes` and a
/// security bump names the fix.
fn changelog_branch_changes(cve: Option<&str>) -> String {
    let (detail, cve_suffix) = match cve {
        Some(cve) => (format!("  * Fix {cve}."), format!(" ({cve})")),
        // The marker is a nested bullet: a top-level `*` fails
        // `changes-file-format` — use `-` at the first level and
        // `*` only nested under it.
        None => ("  * No user-visible changes.".to_string(), String::new()),
    };
    format!(
        "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 2.0{cve_suffix}.\n{detail}\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
    )
}
/// A `.changes` file with one new entry for the Leap plan on top
/// of the target entry: the branch snapshot a Leap changelog
/// check reads. The entry body is the generated backport line
/// from the plan verbatim; a backport line names no version
/// update, so the entry-needs-detail
/// rule does not fire on it the way it would on a bare
/// `Update to <version>` line. The entry is authored by the
/// submitter identity.
fn changelog_branch_changes_backport() -> String {
    format!(
        "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {CHANGELOG_AUTHOR}\n\n- Backport the upstream fix (Release bump, no version change).\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
    )
}

/// A `.changes` file with one new entry for the Leap plan on
/// top of the target entry, the backport entry naming `cve`:
/// the branch snapshot a Leap changelog check reads when the
/// plan claims a CVE.
fn changelog_branch_changes_backport_cve(cve: &str) -> String {
    format!(
        "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {CHANGELOG_AUTHOR}\n\n- Backport the upstream fix (Release bump, no version change).\n  * Fix {cve}.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
    )
}

/// The devel base listing for the canned `foo` target
/// snapshot (spec 1.9, target changes), keyed apart from
/// the branch listing: the grader verifies the target
/// snapshot against it.
fn can_devel_base_listing(gateway: &mut FakeObsGateway) {
    gateway.source_files_by_key.insert(
        ("devel:languages:python".to_string(), "foo".to_string()),
        gate_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes()),
    );
}

/// The Leap update base listing for the canned `foo`
/// target snapshot, keyed apart from the branch listing.
fn can_leap_base_listing(gateway: &mut FakeObsGateway) {
    gateway.source_files_by_key.insert(
        ("openSUSE:Leap:16.0".to_string(), "foo".to_string()),
        gate_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes()),
    );
}

/// The pool base snapshot the Gitea arm validates against:
/// the base branch's spec and .changes for the fix branch's
/// package.
fn can_gitea_base_target(gateway: &mut FakeObsGateway) {
    // The pool base listing, keyed apart from the fix
    // branch listing: the grader verifies the base
    // snapshot against it.
    gateway.gitea_branch_files_by_key.insert(
        (
            "pool".to_string(),
            "foo".to_string(),
            "slfo-1.2".to_string(),
        ),
        gitea_tree_files_for(&changelog_spec("1.9"), &changelog_target_changes()),
    );
    gateway.gitea_file_by_key.insert(
        (
            "pool".to_string(),
            "foo".to_string(),
            "slfo-1.2".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.gitea_file_by_key.insert(
        (
            "pool".to_string(),
            "foo".to_string(),
            "slfo-1.2".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
}

/// A `.changes` file with one new entry for 2.0 on top of the
/// target's entry: the branch snapshot a Factory changelog check
/// reads. The entry body is the plan's generated entry verbatim;
/// the plan entry carries the version move as its detail line, so
/// entry-needs-detail does not
/// fire on it the way it would on a bare `Update to <version>`
/// line. The entry is authored by the submitter identity.
fn changelog_branch_changes_from_plan() -> String {
    format!(
        "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {CHANGELOG_AUTHOR}\n\n- Update to version 2.0.\n- Update foo from 1.9 to 2.0.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
    )
}

/// A `.changes` file with one new entry for 1.9 on top of the
/// target's entry, the new entry authored by `author`: the
/// branch snapshot the Gitea-arm changelog test reads. A Leap
/// backport is a Release bump, so the entry keeps version 1.9.
fn changelog_branch_changes_under_author(author: &str) -> String {
    format!(
        "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - {author}\n\n- Update to 1.9.\n  * No user-visible changes.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
    )
}

/// The two-file tree the gate stamps read for the given branch
/// contents, with the listing hashes computed from those
/// contents: the gate verifies the validated snapshot bytes
/// against these hashes, so a placeholder hash would read as a
/// moved branch.
fn tree_files_for(
    stem: &str,
    spec: &str,
    changes: &str,
    hash: fn(&str) -> String,
) -> std::collections::BTreeMap<String, String> {
    // The listing a real branch carries: spec, changes, and
    // the Source0 tarball the daemon source validator resolves.
    let mut files = std::collections::BTreeMap::from([
        (format!("{stem}.spec"), hash(spec)),
        (format!("{stem}.changes"), hash(changes)),
    ]);
    if let Some(source) = spec.lines().find_map(|line| {
        line.strip_prefix("Source0:")
            .map(|value| value.trim().rsplit("/").next().unwrap_or("").to_string())
    }) && !source.is_empty()
    {
        files.insert(source.clone(), hash(&format!("tarball:{source}")));
    }
    files
}

/// The OBS-arm listing for the `foo` branch files.
fn gate_tree_files_for(spec: &str, changes: &str) -> std::collections::BTreeMap<String, String> {
    tree_files_for("foo", spec, changes, obs_content_md5)
}

/// The Gitea-arm equivalent of `gate_tree_files_for`: blob SHAs,
/// not md5s.
fn gitea_tree_files_for(spec: &str, changes: &str) -> std::collections::BTreeMap<String, String> {
    tree_files_for("foo", spec, changes, gitea_blob_sha)
}

#[test]
fn run_live_with_completed_executor_files_generated_entry() {
    // A completed executor in live mode files: the changelog
    // check passes (the worker threads the submitter
    // identity, so the author rule judges; the
    // upstream-releases skip is whitelisted by version
    // match), and the branch entry carries the detail line
    // the plan entry lacks — a generated entry, not the
    // plan template — with no plan-entry match asked for.
    // The abbreviated gate is the validator alone, so the
    // run is ReadyToFile and the filing is handed to the
    // submitter.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.source_files = Ok(gate_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes(None),
    ));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("2.0"),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_branch_changes(None),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_devel_base_listing(&mut gateway);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // The gate run stamps the queue entry, like the dispatcher
    // dispatches entries that are in the queue: seat it first.
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::ReadyToFile { filing, .. } => {
            assert_eq!(
                filing.source_project, "home:scarabeus_iv:branches:foo-2.0",
                "the filing files from the branch project"
            );
            assert_eq!(
                filing.target_project, "devel:languages:python",
                "the filing files to the devel project"
            );
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
}

#[test]
fn run_factory_resolves_changelog_target_through_gateway() {
    // The Factory path resolves the changelog target through
    // the gateway's server-side precedence, not the plan: the
    // call names Factory as `own`, the entry package, and the
    // devel pair the step-1 lookup already resolved. A worker
    // that answered the plan target instead would fail this
    // pin on the args, not on the outcome. The run files: the
    // generated branch entry passes the validator, and no
    // plan-entry match is asked for.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.source_files = Ok(gate_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes(None),
    ));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("2.0"),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_branch_changes(None),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_devel_base_listing(&mut gateway);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::ReadyToFile { .. } => {}
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
    assert_eq!(
        gateway.resolve_changelog_target_server_calls(),
        vec![(
            "openSUSE:Factory".to_string(),
            "foo".to_string(),
            Some(("devel:languages:python".to_string(), "foo".to_string(),)),
        )],
        "the target resolves through the gateway with the step-1 pair"
    );
}

#[test]
fn run_factory_target_resolution_failure_escalates() {
    // A failed target resolution escalates fail-closed: no gate
    // run is recorded and no filing is handed over. The
    // escalation names the target step, so the remediation
    // points at the resolution read, not the gate.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.resolve_changelog_target_server =
        Err(GeectlError::new(ErrorKind::InternalError, "boom"));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("changelog target resolution failed for foo"),
                "escalation names the target step: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    assert_eq!(
        gateway.resolve_changelog_target_server_calls().len(),
        1,
        "the resolution was attempted once before escalating"
    );
}

#[test]
fn run_renamed_devel_reads_target_by_devel_name() {
    // A renamed devel package (Factory `foo`, devel
    // `foo-renamed`): the changelog target reads under the
    // devel name, so the target snapshot resolves and the
    // generated branch entry passes the validator against
    // it — no target-less skip, and no plan-entry match is
    // asked for. The branch snapshot reads under the devel
    // name too (see the sibling test): a branch fixture
    // keyed under the Factory name 404s the local read into
    // Unknown before the validator ever runs, so this test
    // keys the branch files under the devel name as well.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "foo-renamed".to_string(),
    )));
    gateway.resolve_changelog_target_server = Ok(Some((
        "devel:languages:python".to_string(),
        "foo-renamed".to_string(),
    )));
    let branch_spec = "Name:           foo-renamed\nVersion:        2.0\nRelease:        0\nSummary:        foo-renamed test package\nLicense:        MIT\nSource0:        foo-renamed-2.0.tar.gz\n\n%description\nfoo-renamed test package.\n\n%changelog\n"
        .to_string();
    gateway.source_files = Ok(tree_files_for(
        "foo-renamed",
        &branch_spec,
        &changelog_branch_changes(None),
        obs_content_md5,
    ));
    // The subproject already holds the renamed branch package:
    // the resolution must see it as this submission's own, not
    // fall back on a foreign occupancy.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:foo-2.0".to_string(),
        Some(vec!["foo-renamed".to_string()]),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.spec".to_string(),
        ),
        branch_spec,
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.changes".to_string(),
        ),
        changelog_branch_changes(None),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    gateway.source_files_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        ),
        tree_files_for(
            "foo-renamed",
            &changelog_spec("1.9"),
            &changelog_target_changes(),
            obs_content_md5,
        ),
    );
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // The gate run stamps the queue entry, like the dispatcher
    // dispatches entries that are in the queue: seat it first.
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::ReadyToFile { filing, .. } => {
            assert_eq!(
                filing.source_packages,
                vec!["foo-renamed".to_string()],
                "the filing files the branch package under the devel name"
            );
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
}

#[test]
fn run_unchanged_entry_escalates_instead_of_filing() {
    // A renamed devel package whose branch entry is unchanged
    // from the target: the validator refuses it
    // (`submission-carries-entry`), so the gate reads RED and
    // the run escalates instead of filing. The direct
    // changelog_outcome tests pin the validator's verdict;
    // this pins the filing decision on it.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "foo-renamed".to_string(),
    )));
    gateway.resolve_changelog_target_server = Ok(Some((
        "devel:languages:python".to_string(),
        "foo-renamed".to_string(),
    )));
    let branch_spec = "Name:           foo-renamed\nVersion:        2.0\nRelease:        0\nSummary:        foo-renamed test package\nLicense:        MIT\nSource0:        foo-renamed-2.0.tar.gz\n\n%description\nfoo-renamed test package.\n\n%changelog\n"
        .to_string();
    gateway.source_files = Ok(tree_files_for(
        "foo-renamed",
        &branch_spec,
        &changelog_target_changes(),
        obs_content_md5,
    ));
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:foo-2.0".to_string(),
        Some(vec!["foo-renamed".to_string()]),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.spec".to_string(),
        ),
        branch_spec,
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    gateway.source_files_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        ),
        tree_files_for(
            "foo-renamed",
            &changelog_spec("1.9"),
            &changelog_target_changes(),
            obs_content_md5,
        ),
    );
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("changelog-validate"),
                "escalation names the failed changelog check: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn run_renamed_devel_reads_branch_by_devel_name() {
    // A renamed devel package (Factory `foo`, devel
    // `foo-renamed`): the gate reads the branch snapshot under
    // the devel name too, so the changelog check resolves
    // against the real baseline. Without the fix the branch
    // read 404s under the Factory name and the changelog check
    // reads Unknown instead. The run files: the generated
    // branch entry passes the validator, and no plan-entry
    // match is asked for.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "foo-renamed".to_string(),
    )));
    gateway.resolve_changelog_target_server = Ok(Some((
        "devel:languages:python".to_string(),
        "foo-renamed".to_string(),
    )));
    let branch_spec = "Name:           foo-renamed\nVersion:        2.0\nRelease:        0\nSummary:        foo-renamed test package\nLicense:        MIT\nSource0:        foo-renamed-2.0.tar.gz\n\n%description\nfoo-renamed test package.\n\n%changelog\n"
    .to_string();
    gateway.source_files = Ok(tree_files_for(
        "foo-renamed",
        &branch_spec,
        &changelog_branch_changes(None),
        obs_content_md5,
    ));
    // The subproject already holds the renamed branch package:
    // the resolution must see it as this submission's own, not
    // fall back on a foreign occupancy.
    gateway.branch_subproject_packages_by_key.insert(
        "home:scarabeus_iv:branches:foo-2.0".to_string(),
        Some(vec!["foo-renamed".to_string()]),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.spec".to_string(),
        ),
        branch_spec,
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.changes".to_string(),
        ),
        changelog_branch_changes(None),
    );
    let target_spec = "Name:           foo-renamed\nVersion:        1.9\nRelease:        0\nSummary:        foo-renamed test package\nLicense:        MIT\nSource0:        foo-renamed-1.9.tar.gz\n\n%description\nfoo-renamed test package.\n\n%changelog\n"
        .to_string();
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.spec".to_string(),
        ),
        target_spec.clone(),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
            "foo-renamed.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    gateway.source_files_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo-renamed".to_string(),
        ),
        tree_files_for(
            "foo-renamed",
            &target_spec,
            &changelog_target_changes(),
            obs_content_md5,
        ),
    );
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // The gate run stamps the queue entry, like the dispatcher
    // dispatches entries that are in the queue: seat it first.
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::ReadyToFile { filing, .. } => {
            assert_eq!(
                filing.source_packages,
                vec!["foo-renamed".to_string()],
                "the filing files the branch package under the devel name"
            );
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
}

#[test]
fn own_home_project_refuses_a_foreign_config_home() {
    // Identity fail-closed: a configured home_project that
    // is not the acting login's home proves nothing about
    // the acting user and must not judge cleanup or branch
    // placement.
    assert!(
        own_home_project("home:mallory", Some("alice")).is_err(),
        "foreign config home must not be the acting home"
    );
    assert!(
        own_home_project("home:alice", None).is_err(),
        "config home without an acting login proves no identity"
    );
    assert_eq!(
        own_home_project("home:alice", Some("alice")).unwrap(),
        Some("home:alice".to_string())
    );
    assert_eq!(
        own_home_project("", Some("alice")).unwrap(),
        Some("home:alice".to_string())
    );
    assert_eq!(own_home_project("", None).unwrap(), None);
    assert_eq!(own_home_project("", Some("  ")).unwrap(), None);
}

#[test]
fn payload_from_plan_renamed_devel_names_devel_package() {
    // A renamed devel package (Factory `foo`, devel
    // `foo-renamed`): the SR files the devel package under its
    // own name on both ends — the branch source and the devel
    // target — not the Factory name.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            Some("foo-renamed"),
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    let payload = payload_from_plan(&plan, Some("home:scarabeus_iv")).expect("payload builds");
    assert_eq!(payload.source_package(), "foo-renamed");
    assert_eq!(payload.target_package(), "foo-renamed");
    assert_eq!(payload.target_project(), "devel:languages:python");
    // OBS deletes the branch package (and its project when it
    // was the last package) when the request is accepted.
    assert_eq!(payload.source_update(), SourceUpdate::Cleanup);
}

#[test]
fn payload_from_plan_refuses_foreign_cleanup_source() {
    // The SR payload carries cleanup by default, deleting the
    // source on acceptance: a plan whose branch project is a
    // devel project or another user's home branch refuses
    // instead of filing a request whose acceptance deletes
    // that source.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    for source in ["devel:languages:python", "home:someoneelse:branches:foo"] {
        let plan = worker
            .build_plan(
                &entry("foo"),
                Some("devel:languages:python"),
                None,
                Some(source.to_string()),
            )
            .unwrap();
        let err = payload_from_plan(&plan, Some("home:scarabeus_iv")).unwrap_err();
        assert!(format!("{err}").contains("cleanup"), "{source}: {err}");
    }
}

#[test]
fn filing_for_submit_renamed_devel_names_devel_package() {
    // The pending filing hands the submitter the branch package
    // under the devel name: the branch holds the renamed
    // package, so naming the Factory name would file from a
    // package that is not there.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &entry("foo"),
            Some("devel:languages:python"),
            Some("foo-renamed"),
            Some("home:scarabeus_iv".to_string()),
        )
        .unwrap();
    let filing = filing_for_submit(
        &plan,
        "home:scarabeus_iv",
        "devel:languages:python",
        "tree".to_string(),
        "0123456789abcdef0123456789abcdef",
    );
    assert_eq!(filing.source_packages, vec!["foo-renamed".to_string()]);
    assert_eq!(
        filing
            .identity
            .source_revs
            .get("foo-renamed")
            .map(String::as_str),
        Some("0123456789abcdef0123456789abcdef")
    );
    assert_eq!(filing.target_project, "devel:languages:python");
}

#[test]
fn filing_for_maintenance_gitea_carries_only_its_own_pin() {
    // The Gitea maintenance filing pins the checked head
    // and carries no OBS revision pin: a cross-arm pin
    // would drop the filing at the submitter's shape
    // judgement.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(&leap_16_entry("foo"), None, None, None)
        .unwrap();
    let options = PrCreateOptions::new(
        "scarabeus_iv:foo-leap-16.0",
        "slfo-1.2",
        "Update foo to 2.0",
    )
    .unwrap();
    let filing = filing_for_maintenance_gitea(
        &plan,
        "pool",
        "foo",
        &options,
        "tree".to_string(),
        "0123456789abcdef0123456789abcdef01234567",
    );
    assert_eq!(
        filing.identity.gitea_head_sha.as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    assert!(filing.identity.source_revs.is_empty());
}

#[test]
fn run_escalates_when_devel_version_recheck_fails() {
    // Dispatch-time dedup re-check: the devel project resolves,
    // but the devel-version check fails — the worker escalates
    // fail-closed instead of filing on an unchecked dedup.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.devel_version = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&entry("foo"), &mut test_queue()) {
        WorkerOutcome::Escalated {
            reason, handoff, ..
        } => {
            assert!(reason.contains("devel version check failed"));
            // The escalation carries the handoff record for the
            // LLM: kind, step, and fingerprint identify the
            // unknown; no lock is held in this test, so no time
            // remainder is measured.
            let record = handoff.expect("escalation carries a handoff record");
            assert_eq!(record.kind, HandoffKind::Llm);
            assert_eq!(record.step, "dedup");
            assert_eq!(record.fingerprint, format!("dedup:{reason}"),);
            assert_eq!(record.attempt, 1);
            assert_eq!(record.time_remaining_secs, None);
            assert_eq!(record.tokens_remaining, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn run_escalates_when_open_sr_recheck_fails() {
    // The devel version check passes, but the open-SR check fails
    // — escalate fail-closed.
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.has_open_sr = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&entry("foo"), &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("open-SR check failed"));
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn run_live_without_credentials_escalates_at_open_sr_check() {
    // No credentials: the open-SR re-check reports the missing
    // credentials, so the run escalates fail-closed there and
    // never reaches filing. The filing-level no-creds fail-closed
    // is covered by tests/test_sr.rs.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.has_open_sr = Err(GeectlError::new(
        ErrorKind::MissingCredentials,
        "checking for open submit requests requires OBS credentials (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY)",
    ));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&entry("foo"), &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("open-SR check failed"), "{reason}");
            // The geectl no-credentials error names GEECTL_OBS_*;
            // freshcrab reads the same variables, so the worker
            // reason names them verbatim.
            assert!(reason.contains("GEECTL_OBS_USERNAME"), "{reason}");
            assert!(reason.contains("GEECTL_OBS_SSH_KEY"), "{reason}");
            assert!(!reason.contains("OSC_USERNAME"), "{reason}");
            assert!(!reason.contains("OSC_PASSWORD"), "{reason}");
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn map_failure_to_outcome_names_geectl_credential_vars_and_preserves_kind() {
    // A fake geectl error naming GEECTL_OBS_* variables: the
    // outcome reason names them verbatim — freshcrab reads the
    // same variables — and the kind still decides auth-reject
    // vs escalate. One mapper serves both the OBS-check and the
    // filing paths; only `what` differs.
    let err = GeectlError::new(
        ErrorKind::MissingCredentials,
        "checking for open submit requests requires OBS credentials (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY)",
    );
    match map_failure_to_outcome(&err, "open-SR check failed for foo", AuthForge::Obs) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("open-SR check failed for foo"), "{reason}");
            assert!(
                reason.contains("(GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY)"),
                "{reason}"
            );
            assert!(!reason.contains("OSC_"), "{reason}");
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    match map_failure_to_outcome(&err, "SR filing failed", AuthForge::Obs) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("SR filing failed"), "{reason}");
            assert!(
                reason.contains("(GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY)"),
                "{reason}"
            );
            assert!(!reason.contains("OSC_"), "{reason}");
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    let auth_err = GeectlError::new(
        ErrorKind::AuthFailed,
        "set GEECTL_OBS_USERNAME and GEECTL_OBS_SSH_KEY",
    );
    match map_failure_to_outcome(&auth_err, "open-SR check failed for foo", AuthForge::Obs) {
        WorkerOutcome::AuthRejected { reason, forge } => {
            assert_eq!(forge, AuthForge::Obs);
            assert!(reason.contains("GEECTL_OBS_USERNAME"), "{reason}");
            assert!(reason.contains("GEECTL_OBS_SSH_KEY"), "{reason}");
            assert!(!reason.contains("OSC_USERNAME"), "{reason}");
            assert!(!reason.contains("OSC_PASSWORD"), "{reason}");
        }
        other => panic!("expected AuthRejected, got {other:?}"),
    }
    match map_failure_to_outcome(&auth_err, "SR filing failed", AuthForge::Obs) {
        WorkerOutcome::AuthRejected { reason, forge } => {
            assert_eq!(forge, AuthForge::Obs);
            assert!(reason.contains("GEECTL_OBS_USERNAME"), "{reason}");
            assert!(reason.contains("GEECTL_OBS_SSH_KEY"), "{reason}");
            assert!(!reason.contains("OSC_USERNAME"), "{reason}");
            assert!(!reason.contains("OSC_PASSWORD"), "{reason}");
        }
        other => panic!("expected AuthRejected, got {other:?}"),
    }
    // A Gitea auth failure carries the Gitea forge: the
    // dispatcher renders the Gitea token remediation from it,
    // never the OBS one. The Gitea wording passes through
    // unchanged.
    let gitea_auth_err = GeectlError::new(
        ErrorKind::AuthFailed,
        "Gitea authentication failed: check GEECTL_GITEA_TOKEN",
    );
    match map_failure_to_outcome(
        &gitea_auth_err,
        "maintenance target build failed",
        AuthForge::Gitea,
    ) {
        WorkerOutcome::AuthRejected { reason, forge } => {
            assert_eq!(forge, AuthForge::Gitea);
            assert!(reason.contains("GEECTL_GITEA_TOKEN"), "{reason}");
        }
        other => panic!("expected AuthRejected, got {other:?}"),
    }
}

#[test]
fn escalate_failure_maps_once_and_attaches_the_handoff() {
    // The failure maps to its outcome once: a non-auth
    // failure escalates with the handoff record for the
    // step attached, and an auth failure stays run-level
    // (`AuthRejected`, no record) — the batch stops instead
    // of escalating one package.
    let dry = DryRun::new(false);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = entry("foo");
    let err = GeectlError::new(ErrorKind::NetworkError, "transport error");
    match worker.escalate_failure(
        &entry,
        &err,
        "open-SR check failed for foo",
        AuthForge::Obs,
        "dedup",
        None,
    ) {
        WorkerOutcome::Escalated { reason, handoff } => {
            assert!(reason.contains("open-SR check failed for foo"), "{reason}");
            let record = handoff.expect("escalation carries a handoff record");
            assert_eq!(record.step, "dedup");
            assert_eq!(record.kind, HandoffKind::Llm);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    let auth_err = GeectlError::new(
        ErrorKind::AuthFailed,
        "set GEECTL_OBS_USERNAME and GEECTL_OBS_SSH_KEY",
    );
    match worker.escalate_failure(
        &entry,
        &auth_err,
        "open-SR check failed for foo",
        AuthForge::Obs,
        "dedup",
        None,
    ) {
        WorkerOutcome::AuthRejected { reason, forge } => {
            assert_eq!(forge, AuthForge::Obs);
            assert!(reason.contains("GEECTL_OBS_USERNAME"), "{reason}");
            assert!(!reason.contains("OSC_USERNAME"), "{reason}");
            assert!(!reason.contains("OSC_PASSWORD"), "{reason}");
        }
        other => panic!("expected AuthRejected, got {other:?}"),
    }
}

#[test]
fn build_plan_parses_entry_cves_through_cve_id() {
    // Queue entries carry CVE ids as strings; the plan carries
    // them as geectl CveIds, parsed here — a mistyped id fails
    // the plan instead of flowing into the payload raw.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "", &dry);
    let good = entry("foo").with_cves(vec![
        "cve-2026-12345".to_string(),
        "CVE-2024-1234".to_string(),
    ]);
    let plan = worker
        .build_plan(&good, Some("devel:languages:python"), None, None)
        .unwrap();
    assert_eq!(
        plan.cves.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
        vec!["CVE-2026-12345", "CVE-2024-1234"]
    );
    // A mistyped CVE fails the plan, never the payload.
    let bad = entry("foo").with_cves(vec!["not-a-cve".to_string()]);
    assert!(
        worker
            .build_plan(&bad, Some("devel:languages:python"), None, None)
            .is_err()
    );
}

#[test]
fn payload_from_plan_without_branch_project_errors() {
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "", &dry);
    let plan = worker
        .build_plan(&entry("foo"), Some("devel:languages:python"), None, None)
        .unwrap();
    let err = payload_from_plan(&plan, Some("home:scarabeus_iv")).unwrap_err();
    assert!(
        format!("{err}").contains("branch project is unresolved"),
        "{err}"
    );
    assert!(format!("{err}").contains("GEECTL_OBS_SSH_KEY"), "{err}");
    assert!(format!("{err}").contains("SSH-only"), "{err}");
}

/// A Leap 15.6 security entry for `package`: end-of-life, so
/// maintenance runs refuse it; plan and embargo tests use it
/// as the Leap shape (see docs/leap-and-cve.md).
fn leap_entry(package: &str) -> QueueEntry {
    let mut e = QueueEntry::new(
        package,
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "15.6".to_string(),
        },
        UpdateKind::Security,
    );
    e.cves = vec!["CVE-2026-12345".to_string()];
    e
}

/// The SLE incident plan fixture: every coordinate is a
/// proven input, including the maintenance target, which
/// the fixture supplies explicitly — production has no
/// proven source for it and escalates instead.
fn sle_incident_plan_fixture() -> SleIncidentPlan {
    SleIncidentPlan {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
        update_project: "SUSE:SLE-15-SP6:Update".to_string(),
        source_project: "SUSE:SLE-15-SP6:Update".to_string(),
        source_package: "foo".to_string(),
        target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
        target_package: "foo.SUSE_SLE-15-SP6_Update".to_string(),
        proven_maintenance_target: "fixture:Maintenance".to_string(),
    }
}

/// A fresh single store for one `run`: a unique temp path so
/// parallel tests never share a queue file (and its flock).
/// The store file itself is never saved by a `run`, so only
/// the empty lock file is left behind in the temp dir.
fn test_queue() -> Queue {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = format!(
        "{}/freshcrab-worker-test-queue-{}-{n}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id()
    );
    Queue::open(&path).expect("test queue")
}

/// A Leap 16.0 security entry for `package`: the git-maintained
/// release, so `run_maintenance` routes it to the Gitea arm.
fn leap_16_entry(package: &str) -> QueueEntry {
    let mut e = QueueEntry::new(
        package,
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Security,
    );
    e.cves = vec!["CVE-2026-12345".to_string()];
    e
}

/// A Leap 16.0 entry whose tree carries a GREEN gate stamp with
/// the build and the review recorded: the worker binds the
/// build and the review from this stamp to the filed base in
/// the pool-stamp store, and the exact-tree pool gate reads
/// the store record.
fn stamped_leap_16_entry(package: &str) -> QueueEntry {
    let mut entry = leap_16_entry(package);
    let files = std::collections::BTreeMap::from([
        (
            "foo.spec".to_string(),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ),
        (
            "foo.changes".to_string(),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ),
    ]);
    assert!(entry.record_gate_green_stamped(
        files,
        crate::provenance::EvidenceProvenance::Attested,
        crate::test_support::attested_gate_checks(),
    ));
    let tree = entry
        .gate_stamp
        .as_ref()
        .expect("stamped entry")
        .tree
        .clone();
    assert!(
        entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
    );
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        &"e".repeat(64),
        crate::provenance::EvidenceProvenance::Proven
    ));
    entry
}

#[test]
fn pool_gate_reads_the_fresh_stamp_for_the_planned_instance() {
    let dry = DryRun::new(false);
    let mut queue = test_queue();
    let mut other = leap_16_entry("foo");
    other.instance = "other".into();
    queue.add(other.clone(), DedupChecks::none(), &dry).unwrap();
    let mut stamped = stamped_leap_16_entry("foo");
    stamped.instance = "planned".into();
    let mut batch = stamped.clone();
    batch.gate_stamp = None;
    queue.add(stamped, DedupChecks::none(), &dry).unwrap();
    let fresh = Worker::fresh_pool_entry(&queue, &batch).unwrap();
    assert!(crate::gates::record_pool_stamp_from_gate(
        &mut queue, &fresh, "slfo-1.2", &dry
    ));
    assert!(crate::gates::pool_gate_input(&queue, &fresh, "slfo-1.2", false).is_some());
    assert!(
        Worker::fresh_pool_entry(&queue, &other)
            .unwrap()
            .gate_stamp
            .is_none()
    );
}

#[test]
fn build_plan_leap_has_no_devel_project() {
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let plan = worker
        .build_plan(
            &leap_entry("foo"),
            None,
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    assert_eq!(plan.devel_project, None);
    assert_eq!(
        plan.target,
        Target::Leap {
            version: "15.6".to_string()
        }
    );
    assert!(plan.description.contains("Leap 15.6 ships 1.9"));
    assert!(plan.description.contains("CVE-2026-12345"));
    // A Leap plan is a backport: its description and .changes
    // entry must not claim a version bump.
    assert!(
        plan.description
            .contains("Backport the fix for foo to Leap 15.6")
    );
    assert!(!plan.description.contains("Bumps Version"));
    assert!(
        plan.changes_entry
            .contains("Backport the fix for CVE-2026-12345")
    );
    assert!(!plan.changes_entry.contains("Update to version"));
}

#[test]
fn embargoed_entry_never_plans_or_runs() {
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut entry = leap_entry("foo");
    entry.embargoed = true;
    entry.cves = Vec::new();
    let err = worker.build_plan(&entry, None, None, None).unwrap_err();
    assert_eq!(err.0, crate::queue::EMBARGO_HOLD_REASON);
    assert!(!err.0.contains("CVE-2026-12345"));
    match worker.run(&entry, &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert_eq!(reason, crate::queue::EMBARGO_HOLD_REASON);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn shared_devel_alias_of_embargoed_package_holds() {
    // `foo` embargoed; `foo2` is the other Factory alias
    // of the same devel tree `devel:bar/bar`. A routine
    // foo2 bump would carry the embargoed tree publicly
    // under the devel name: the worker holds it.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.devel_project = Ok(Some(("devel:bar".to_string(), "bar".to_string())));
    gateway.factory_packages_for_devel = Ok(vec!["foo".to_string(), "foo2".to_string()]);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut queue = test_queue();
    let mut held = leap_entry("foo");
    held.embargoed = true;
    held.cves = Vec::new();
    queue
        .add(held, crate::queue::DedupChecks::none(), &DryRun::new(false))
        .unwrap();
    let entry = QueueEntry::new(
        "foo2",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Skipped { reason } => {
            assert_eq!(reason, crate::queue::EMBARGO_HOLD_REASON);
        }
        other => panic!("expected Skipped, got {other:?}"),
    }
}

#[test]
fn shared_devel_alias_config_marking_and_leap_hold() {
    // Config marking only, no held entry landed: the
    // Factory alias and the Leap alias both hold.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.devel_project = Ok(Some(("devel:bar".to_string(), "bar".to_string())));
    gateway.factory_packages_for_devel = Ok(vec!["foo".to_string(), "foo2".to_string()]);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_embargoed_packages(vec!["foo".to_string()]);
    let entry = QueueEntry::new(
        "foo2",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    match worker.run(&entry, &mut test_queue()) {
        WorkerOutcome::Skipped { reason } => {
            assert_eq!(reason, crate::queue::EMBARGO_HOLD_REASON);
        }
        other => panic!("expected Skipped, got {other:?}"),
    }
    match worker.run(&leap_entry("foo2"), &mut test_queue()) {
        WorkerOutcome::Skipped { reason } => {
            assert_eq!(reason, crate::queue::EMBARGO_HOLD_REASON);
        }
        other => panic!("expected Skipped, got {other:?}"),
    }
}

#[test]
fn build_plan_leap_only_same_version_claims_no_upstream() {
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut entry = leap_entry("foo");
    entry.upstream_version = "1.9".to_string();
    entry.source = "leap-cves".to_string();
    let plan = worker.build_plan(&entry, None, None, None).unwrap();
    assert!(
        plan.description
            .contains("no newer upstream release required"),
        "{}",
        plan.description
    );
    assert!(!plan.description.contains("is available"));
    assert!(plan.changes_entry.contains("CVE-2026-12345"));
}

#[test]
fn deferred_grading_strips_a_forged_proven_claim() {
    // Dry/report collect defers grading: the held filing
    // carries the worker claim capped attested with any
    // claimed daemon evidence stripped, and the stamp is
    // inconsistent for live filing. A forged proven verdict
    // for the exact tree never records daemon-proven and
    // never counts toward graduation.
    struct ForgedExecutor {
        verdict: OcrVerdict,
    }
    impl UpdateExecutor for ForgedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                self.verdict.clone(),
                CompletedEvidence::clean(),
            ))
        }
        fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
    }
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    let tree = QueueEntry::gate_tree_key(&gitea_tree_files_for(
        &changelog_spec("1.9"),
        &changelog_branch_changes_backport(),
    ));
    let forged = crate::test_support::daemon_go_for_tree(&tree);
    assert!(forged.is_daemon_proven());
    let executor = ForgedExecutor { verdict: forged };
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_daemon_grader_enabled(false);
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::ReadyToFile {
            filing,
            ocr_verdict,
            ..
        } => {
            assert_eq!(filing.tree, tree);
            assert_eq!(
                ocr_verdict.provenance(),
                crate::provenance::EvidenceProvenance::Attested
            );
            assert!(ocr_verdict.daemon_evidence().is_none());
            assert!(!ocr_verdict.is_daemon_proven());
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
    let stamp = queue
        .find("foo")
        .expect("entry")
        .gate_stamp
        .as_ref()
        .expect("deferred stamp");
    assert!(!stamp.provenance_consistent(), "deferred stamp: {stamp:?}");
    assert!(stamp.adversarial_evidence_digest().is_none());
}

#[test]
fn grader_is_not_spent_when_another_leg_is_not_green() {
    // The daemon grader is an agent run: it grades only
    // when every other leg passes. An incomplete built-RPM
    // set leaves spec-notices UNJUDGED — the executor's
    // clean reported counters prove nothing — so no grader
    // spend and no stamp.
    struct CountingGrader {
        calls: std::cell::Cell<usize>,
    }
    impl crate::grader::DaemonGrader for CountingGrader {
        fn grade(
            &self,
            _request: &crate::grader::GraderRequest<'_>,
        ) -> crate::grader::GradeOutcome {
            self.calls.set(self.calls.get() + 1);
            crate::grader::GradeOutcome::not_spawned("counting grader must not run".to_string())
        }
    }
    struct NoMetricsExecutor;
    impl UpdateExecutor for NoMetricsExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
            ))
        }
        fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
    }
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    gateway.candidate_rpms = Some(Ok(crate::gates::CandidateRpms {
        files: Vec::new(),
        complete: false,
        incomplete_reason: Some("judged build cells are not all settled".to_string()),
    }));
    let grader = CountingGrader {
        calls: std::cell::Cell::new(0),
    };
    let executor = NoMetricsExecutor;
    let worker =
        Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_daemon_grader(&grader);
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("spec-notices"), "{reason}");
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    assert_eq!(grader.calls.get(), 0, "grader spent on a non-green gate");
}

#[test]
fn daemon_no_go_is_recorded_with_ocr_review_handoff_and_reused() {
    // A daemon grader NO-GO is a verdict, not a gate string:
    // it records on the entry (streak reset, daemon-proven),
    // escalates with the `ocr-review` handoff carrying the
    // findings like a worker NO-GO, and a re-collect of the
    // same evidence reuses it instead of re-grading.
    struct CountingNoGoGrader {
        calls: std::cell::Cell<usize>,
    }
    impl crate::grader::DaemonGrader for CountingNoGoGrader {
        fn grade(&self, request: &crate::grader::GraderRequest<'_>) -> crate::grader::GradeOutcome {
            self.calls.set(self.calls.get() + 1);
            let evidence = crate::grader::DaemonGraderEvidence {
                tree: request.tree.clone(),
                evidence_digest: request.evidence_digest(),
                tree_digest: crate::grader::evidence_tree_digest(
                    &request.tree,
                    request.identity,
                    request.stamped_files,
                ),
                grader: "daemon-grader:test".to_string(),
                tool: "test grader".to_string(),
                model: "test/model".to_string(),
            };
            crate::grader::GradeOutcome::spawned(
                OcrVerdict::no_go(
                    request.tree.clone(),
                    "daemon-grader:test".to_string(),
                    Some("test/model".to_string()),
                    "2026-12-23T00:00:00Z".to_string(),
                    vec![OcrFinding {
                        file: "foo.spec".to_string(),
                        line: 3,
                        evidence: "daemon low finding".to_string(),
                        grade: OcrGrade::Low,
                    }],
                )
                .and_then(|verdict| verdict.with_daemon_evidence(evidence)),
            )
        }
        fn model(&self) -> Option<&str> {
            Some("test/model")
        }
    }
    // Pin the clock: the plan entry is dated at build time,
    // and the two runs below must rebuild the identical
    // filing regardless of wall-clock boundaries.
    let _clock = pin_collect_round_trip_clock();
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    let tree = QueueEntry::gate_tree_key(&gitea_tree_files_for(
        &changelog_spec("1.9"),
        &changelog_branch_changes_backport(),
    ));
    let grader = CountingNoGoGrader {
        calls: std::cell::Cell::new(0),
    };
    let executor = CompletedExecutor;
    let worker =
        Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_daemon_grader(&grader);
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    entry.testing_graduation_streak = 2;
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, handoff } => {
            assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
            let record = handoff.expect("daemon NO-GO carries a handoff record");
            assert_eq!(record.step, "ocr-review");
            assert_eq!(record.fingerprint, format!("ocr-review:{tree}"));
            assert!(
                record.evidence.contains("daemon low finding"),
                "handoff evidence carries the finding: {}",
                record.evidence
            );
            assert!(
                record.evidence.contains("daemon-grader:test"),
                "handoff evidence names the grader: {}",
                record.evidence
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    let stored = queue.find("foo").unwrap();
    let verdict = stored
        .ocr_verdict
        .as_ref()
        .expect("daemon NO-GO recorded on the entry");
    assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
    assert!(verdict.is_daemon_proven(), "recorded verdict: {verdict:?}");
    assert_eq!(verdict.tree(), tree);
    assert_eq!(
        stored.testing_graduation_streak, 0,
        "NO-GO resets the streak"
    );
    assert!(stored.gate_stamp.is_none(), "red run stamps nothing");
    assert_eq!(grader.calls.get(), 1);
    assert_eq!(worker.take_grader_spends().len(), 1, "one grader spend");
    // Re-collect of identical evidence reuses the recorded
    // NO-GO: no second grader spend, same handoff. Reuse
    // is free even when the budget decision denies a
    // fresh grader.
    worker.set_grader_budget(GraderBudget::Denied("month token budget spent".to_string()));
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, handoff } => {
            assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
            assert_eq!(
                handoff.expect("handoff").fingerprint,
                format!("ocr-review:{tree}")
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    assert_eq!(
        grader.calls.get(),
        1,
        "recorded NO-GO reused, not re-graded"
    );
    assert!(
        worker.take_grader_spends().is_empty(),
        "reuse spends nothing"
    );
}

#[test]
fn completed_no_go_claim_blocks_before_daemon_grading_and_deferred_stamping() {
    // A live synchronous executor reporting Completed with a
    // NO-GO claim is judged like a collect NO-GO: recorded
    // attested on the entry (streak reset), escalated with
    // the `ocr-review` handoff, and never graded over or
    // stamped beside — neither by a daemon grader GO nor by
    // deferred grading's held GREEN stamp.
    struct CountingGoGrader {
        calls: std::cell::Cell<usize>,
    }
    impl crate::grader::DaemonGrader for CountingGoGrader {
        fn grade(&self, request: &crate::grader::GraderRequest<'_>) -> crate::grader::GradeOutcome {
            self.calls.set(self.calls.get() + 1);
            let evidence = crate::grader::DaemonGraderEvidence {
                tree: request.tree.clone(),
                evidence_digest: request.evidence_digest(),
                tree_digest: crate::grader::evidence_tree_digest(
                    &request.tree,
                    request.identity,
                    request.stamped_files,
                ),
                grader: "daemon-grader:test".to_string(),
                tool: "test grader".to_string(),
                model: "test/model".to_string(),
            };
            crate::grader::GradeOutcome::spawned(
                OcrVerdict::go(
                    request.tree.clone(),
                    "daemon-grader:test".to_string(),
                    Some("test/model".to_string()),
                    "2026-12-23T00:00:00Z".to_string(),
                )
                .and_then(|verdict| verdict.with_daemon_evidence(evidence)),
            )
        }
        fn model(&self) -> Option<&str> {
            Some("test/model")
        }
    }
    struct NoGoExecutor {
        verdict: OcrVerdict,
    }
    impl UpdateExecutor for NoGoExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                self.verdict.clone(),
                CompletedEvidence::clean(),
            ))
        }
        fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
    }
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    let tree = QueueEntry::gate_tree_key(&gitea_tree_files_for(
        &changelog_spec("1.9"),
        &changelog_branch_changes_backport(),
    ));
    let claim = OcrVerdict::no_go(
        tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-23T00:00:00Z".to_string(),
        vec![OcrFinding {
            file: "foo.spec".to_string(),
            line: 3,
            evidence: "worker low finding".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .unwrap();
    let executor = NoGoExecutor { verdict: claim };
    let leap_entry = |streak: u32| {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "16.0".to_string(),
            },
            UpdateKind::Routine,
        );
        entry.testing_graduation_streak = streak;
        entry
    };
    // Live grading: the daemon GO never gets to file over
    // the claimed NO-GO — the grader is not even spent.
    let grader = CountingGoGrader {
        calls: std::cell::Cell::new(0),
    };
    let worker =
        Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_daemon_grader(&grader);
    let entry = leap_entry(2);
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, handoff } => {
            assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
            let record = handoff.expect("claimed NO-GO carries a handoff record");
            assert_eq!(record.step, "ocr-review");
            assert_eq!(record.fingerprint, format!("ocr-review:{tree}"));
            assert!(
                record.evidence.contains("worker low finding"),
                "handoff evidence carries the finding: {}",
                record.evidence
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    assert_eq!(grader.calls.get(), 0, "grader spent beside a claimed NO-GO");
    assert!(worker.take_grader_spends().is_empty());
    let stored = queue.find("foo").unwrap();
    let verdict = stored
        .ocr_verdict
        .as_ref()
        .expect("claimed NO-GO recorded on the entry");
    assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
    assert_eq!(verdict.tree(), tree);
    assert!(
        !verdict.is_daemon_proven(),
        "worker claim records attested, never daemon-proven: {verdict:?}"
    );
    assert_eq!(
        stored.testing_graduation_streak, 0,
        "NO-GO resets the streak"
    );
    assert!(
        stored.gate_stamp.is_none(),
        "no stamp beside a claimed NO-GO"
    );
    // Deferred grading: no held GREEN stamp beside the
    // attested NO-GO either — the same escalation.
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_daemon_grader_enabled(false);
    let entry = leap_entry(2);
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, handoff } => {
            assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
            assert_eq!(
                handoff.expect("handoff").fingerprint,
                format!("ocr-review:{tree}")
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    let stored = queue.find("foo").unwrap();
    assert_eq!(
        stored.ocr_verdict.as_ref().map(|verdict| verdict.kind()),
        Some(OcrVerdictKind::NoGo)
    );
    assert_eq!(
        stored.testing_graduation_streak, 0,
        "NO-GO resets the streak"
    );
    assert!(
        stored.gate_stamp.is_none(),
        "deferred grading stamps no GREEN beside a claimed NO-GO"
    );
}

#[test]
fn completed_no_go_claim_blocks_the_factory_finish() {
    // The Factory finish judges the claimed NO-GO the same
    // way: recorded, streak reset, `ocr-review` handoff, no
    // stamp and no ReadyToFile for the daemon GO to file.
    struct NoGoExecutor {
        verdict: OcrVerdict,
    }
    impl UpdateExecutor for NoGoExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                self.verdict.clone(),
                CompletedEvidence::clean(),
            ))
        }
        fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
    }
    let dry = DryRun::new(false);
    let mut gateway = forged_claim_gateway();
    can_devel_base_listing(&mut gateway);
    let tree = QueueEntry::gate_tree_key(&gate_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes(None),
    ));
    let claim = OcrVerdict::no_go(
        tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-23T00:00:00Z".to_string(),
        vec![OcrFinding {
            file: "foo.spec".to_string(),
            line: 3,
            evidence: "worker low finding".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .unwrap();
    let executor = NoGoExecutor { verdict: claim };
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut entry = entry("foo");
    entry.testing_graduation_streak = 2;
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, handoff } => {
            assert_eq!(reason, format!("OCR NO-GO on tree {tree}"));
            let record = handoff.expect("claimed NO-GO carries a handoff record");
            assert_eq!(record.step, "ocr-review");
            assert_eq!(record.fingerprint, format!("ocr-review:{tree}"));
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    let stored = queue.find("foo").unwrap();
    assert_eq!(
        stored.ocr_verdict.as_ref().map(|verdict| verdict.kind()),
        Some(OcrVerdictKind::NoGo)
    );
    assert_eq!(
        stored.testing_graduation_streak, 0,
        "NO-GO resets the streak"
    );
    assert!(
        stored.gate_stamp.is_none(),
        "no stamp beside a claimed NO-GO"
    );
}

#[test]
fn grader_target_snapshot_is_verified_against_the_base_listing() {
    // The target spec/changes snapshot is staged as the
    // grader's diff base, so it verifies against the base
    // listing like every other staged base file: bytes that
    // do not hash to their listing entry (mismatch), a file
    // the listing carries but the snapshot lacks beside a
    // branch file of the same name (missing), and a snapshot
    // file beside no listing entry or beside an absent base
    // (phantom) all leave the grader unavailable instead of
    // grading against an unverified base. Both arms, spec
    // and changes.
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let plan = factory_plan_with_instance("");
    let local = PackageSnapshot {
        files: BTreeMap::from([
            ("foo.spec".to_string(), "branch spec".to_string()),
            ("foo.changes".to_string(), "branch changes".to_string()),
        ]),
        ..Default::default()
    };
    let base_contents: &[(&str, &str)] =
        &[("foo.spec", "base spec"), ("foo.changes", "base changes")];
    let snapshot = |files: &[(&str, &str)]| PackageSnapshot {
        files: files
            .iter()
            .map(|(name, text)| (name.to_string(), text.to_string()))
            .collect(),
        ..Default::default()
    };
    // One arm's staging call: the base listing and target
    // snapshot under test, everything else verified-clean.
    // `base: None` is an absent base (the listing read
    // NotFound); `target: None` is no target snapshot.
    let stage_obs =
        |base: Option<&[(&str, &str)]>, target: Option<&PackageSnapshot>| -> GraderExtraFiles {
            let mut gateway = gateway_for_foo("1.9", false);
            match base {
                Some(files) => {
                    gateway.source_files_by_key.insert(
                        ("devel:languages:python".to_string(), "foo".to_string()),
                        files
                            .iter()
                            .map(|(name, text)| (name.to_string(), obs_content_md5(text)))
                            .collect(),
                    );
                }
                None => {
                    gateway.source_files_err_by_key.insert(
                        ("devel:languages:python".to_string(), "foo".to_string()),
                        GeectlError::new(ErrorKind::NotFound, "no such package"),
                    );
                }
            }
            let stamped: BTreeMap<String, String> = local
                .files
                .iter()
                .map(|(name, text)| (name.clone(), obs_content_md5(text)))
                .collect();
            let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
            worker
                .grader_extra_files(
                    &gateway,
                    &plan,
                    None,
                    Some(("devel:languages:python", "foo")),
                    "foo",
                    &stamped,
                    Some(&local),
                    target,
                )
                .expect("no auth error")
        };
    let stage_gitea =
        |base: Option<&[(&str, &str)]>, target: Option<&PackageSnapshot>| -> GraderExtraFiles {
            let mut gateway = gateway_for_leap_16_foo();
            match base {
                Some(files) => {
                    gateway.gitea_branch_files_by_key.insert(
                        (
                            "pool".to_string(),
                            "foo".to_string(),
                            "slfo-1.2".to_string(),
                        ),
                        files
                            .iter()
                            .map(|(name, text)| (name.to_string(), gitea_blob_sha(text)))
                            .collect(),
                    );
                }
                None => {
                    gateway.gitea_branch_files =
                        Err(GeectlError::new(ErrorKind::NotFound, "no such branch"));
                }
            }
            let target_arm = MaintenanceTarget::Gitea {
                owner: "pool".to_string(),
                repo: "foo".to_string(),
                options: PrCreateOptions::new(
                    "scarabeus_iv:foo-leap-16.0",
                    "slfo-1.2",
                    "Update foo to 2.0",
                )
                .unwrap(),
            };
            let stamped: BTreeMap<String, String> = local
                .files
                .iter()
                .map(|(name, text)| (name.clone(), gitea_blob_sha(text)))
                .collect();
            let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
            worker
                .grader_extra_files(
                    &gateway,
                    &plan,
                    Some(&target_arm),
                    None,
                    "foo",
                    &stamped,
                    Some(&local),
                    target,
                )
                .expect("no auth error")
        };
    type Stage<'a> =
        &'a dyn Fn(Option<&[(&str, &str)]>, Option<&PackageSnapshot>) -> GraderExtraFiles;
    for (arm, stage) in [
        ("obs", &stage_obs as Stage<'_>),
        ("gitea", &stage_gitea as Stage<'_>),
    ] {
        // Verified snapshot beside its listing stages.
        let staged = stage(Some(base_contents), Some(&snapshot(base_contents)))
            .unwrap_or_else(|reason| panic!("{arm}: verified target snapshot: {reason}"));
        assert!(staged.base_files.is_some(), "{arm}: base listing staged");
        assert!(
            staged.extra_target.is_empty(),
            "{arm}: snapshot files stage via the request, not extra: {:?}",
            staged.extra_target
        );
        for (index, (name, _)) in base_contents.iter().enumerate() {
            let other = base_contents[1 - index];
            // Mismatch: snapshot bytes moved past the listing.
            let moved = snapshot(&[(*name, "moved base bytes"), other]);
            let err = stage(Some(base_contents), Some(&moved))
                .expect_err("mismatched target snapshot never stages");
            assert!(
                err.contains(name) && err.contains("target snapshot"),
                "{arm} mismatch {name}: {err}"
            );
            // Missing: the listing and the branch carry the
            // file, the snapshot lacks it.
            let missing = snapshot(&[other]);
            let err = stage(Some(base_contents), Some(&missing))
                .expect_err("missing target snapshot file never stages");
            assert!(
                err.contains(name) && err.contains("target snapshot"),
                "{arm} missing {name}: {err}"
            );
            // Phantom: the snapshot carries a file the base
            // listing does not.
            let phantom = snapshot(base_contents);
            let err = stage(Some(&[other]), Some(&phantom))
                .expect_err("phantom target snapshot file never stages");
            assert!(
                err.contains(name) && err.contains("target snapshot"),
                "{arm} phantom {name}: {err}"
            );
        }
        // No snapshot beside a listing that carries the
        // branch's spec/changes is missing, not a new package.
        let err = stage(Some(base_contents), None)
            .expect_err("absent snapshot beside a base listing never stages");
        assert!(
            err.contains("target snapshot"),
            "{arm} absent snapshot: {err}"
        );
        // A snapshot beside an absent base is phantom; no
        // snapshot beside an absent base is the new package.
        let err = stage(None, Some(&snapshot(base_contents)))
            .expect_err("snapshot beside an absent base never stages");
        assert!(err.contains("target snapshot"), "{arm} phantom base: {err}");
        let staged = stage(None, None)
            .unwrap_or_else(|reason| panic!("{arm}: absent base, no snapshot: {reason}"));
        assert!(staged.base_files.is_none(), "{arm}: absent base stated");
    }
}

#[test]
fn grader_target_staging_is_hash_verified_and_never_silently_new() {
    // Target-side staging: an allowlist target file is
    // hash-verified against the base listing (mismatch,
    // missing beside a listing entry, or present beside no
    // listing entry all leave the grader unavailable), and
    // a changed non-allowlist file whose target side cannot
    // stage as verified text is named unstaged or fails
    // closed — never staged local-only as if it were new.
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let plan = factory_plan_with_instance("");
    let stage = |gateway: &FakeObsGateway,
                 stamped: &BTreeMap<String, String>|
     -> Result<GraderExtraFiles, GeectlError> {
        let worker = Worker::new(gateway, &executor, "home:scarabeus_iv", &dry);
        worker.grader_extra_files(
            gateway,
            &plan,
            None,
            Some(("devel:languages:python", "foo")),
            "foo",
            stamped,
            None,
            None,
        )
    };
    let branch = ("home:scarabeus_iv", "foo");
    let target = ("devel:languages:python", "foo");
    let can = |gateway: &mut FakeObsGateway, side: (&str, &str), name: &str, text: &str| {
        gateway.source_file_by_key.insert(
            (side.0.to_string(), side.1.to_string(), name.to_string()),
            text.to_string(),
        );
    };
    let base_listing = |gateway: &mut FakeObsGateway, files: &[(&str, &str)]| {
        gateway.source_files_by_key.insert(
            (target.0.to_string(), target.1.to_string()),
            files
                .iter()
                .map(|(name, text)| (name.to_string(), obs_content_md5(text)))
                .collect(),
        );
    };
    // Allowlist target hash mismatch against the base listing.
    let mut gateway = gateway_for_foo("1.9", false);
    can(&mut gateway, branch, "foo.patch", "new patch");
    can(&mut gateway, target, "foo.patch", "old patch");
    base_listing(&mut gateway, &[("foo.patch", "different patch")]);
    let stamped = BTreeMap::from([("foo.patch".to_string(), obs_content_md5("new patch"))]);
    let err = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect_err("unverified allowlist target never stages");
    assert!(err.contains("foo.patch"), "{err}");
    // Allowlist target missing beside a base listing entry.
    let mut gateway = gateway_for_foo("1.9", false);
    can(&mut gateway, branch, "foo.patch", "new patch");
    base_listing(&mut gateway, &[("foo.patch", "old patch")]);
    let err = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect_err("missing allowlist target never reads as new");
    assert!(err.contains("foo.patch"), "{err}");
    // Allowlist target present beside no base listing entry.
    let mut gateway = gateway_for_foo("1.9", false);
    can(&mut gateway, branch, "foo.patch", "new patch");
    can(&mut gateway, target, "foo.patch", "old patch");
    base_listing(&mut gateway, &[]);
    let err = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect_err("target beside no listing entry is unverified");
    assert!(err.contains("foo.patch"), "{err}");
    // Verified allowlist target stages on the base side.
    let mut gateway = gateway_for_foo("1.9", false);
    can(&mut gateway, branch, "foo.patch", "new patch");
    can(&mut gateway, target, "foo.patch", "old patch");
    base_listing(&mut gateway, &[("foo.patch", "old patch")]);
    let staged = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect("verified target stages");
    assert_eq!(
        staged.extra_target.get("foo.patch").map(String::as_str),
        Some("old patch")
    );
    assert!(
        staged.unstaged_changes.is_empty(),
        "{:?}",
        staged.unstaged_changes
    );
    // Changed non-allowlist file, binary target: named
    // unstaged, never silently new.
    let stamped = BTreeMap::from([("foo.dat".to_string(), obs_content_md5("new data"))]);
    let mut gateway = gateway_for_foo("1.9", false);
    can(&mut gateway, branch, "foo.dat", "new data");
    can(&mut gateway, target, "foo.dat", "old\0data");
    base_listing(&mut gateway, &[("foo.dat", "old\0data")]);
    let staged = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect("binary target names itself unstaged");
    assert!(staged.extra_local.contains_key("foo.dat"));
    assert!(!staged.extra_target.contains_key("foo.dat"));
    assert!(
        staged
            .unstaged_changes
            .iter()
            .any(|line| line.contains("foo.dat") && line.contains("target")),
        "unstaged names the target side: {:?}",
        staged.unstaged_changes
    );
    // Changed non-allowlist file, target hash mismatch:
    // fail closed.
    let mut gateway = gateway_for_foo("1.9", false);
    can(&mut gateway, branch, "foo.dat", "new data");
    can(&mut gateway, target, "foo.dat", "old data");
    base_listing(&mut gateway, &[("foo.dat", "different data")]);
    let err = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect_err("unverified non-allowlist target never stages");
    assert!(err.contains("foo.dat"), "{err}");
    // Changed non-allowlist file, target read error:
    // fail closed; an auth error propagates as an abort.
    for (kind, auth) in [
        (ErrorKind::ServerError, false),
        (ErrorKind::AuthFailed, true),
    ] {
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.dat", "new data");
        gateway.source_file_err_by_key.insert(
            (
                target.0.to_string(),
                target.1.to_string(),
                "foo.dat".to_string(),
            ),
            GeectlError::new(kind, "target read failed"),
        );
        base_listing(&mut gateway, &[("foo.dat", "old data")]);
        match stage(&gateway, &stamped) {
            Err(e) => {
                assert!(auth, "non-auth target error is grader-unavailable: {e}");
                assert_eq!(e.kind(), ErrorKind::AuthFailed);
            }
            Ok(Err(reason)) => {
                assert!(!auth, "auth target error must abort, not degrade: {reason}");
                assert!(reason.contains("foo.dat"), "{reason}");
            }
            Ok(Ok(staged)) => panic!(
                "target read error silently staged as new: {:?}",
                staged.unstaged_changes
            ),
        }
    }
    // Extra file with no verifiable hash on either side:
    // two `-` placeholders never read as unchanged — the
    // file names itself in `unstaged_changes`.
    let stamped = BTreeMap::from([("foo.dat".to_string(), "-".to_string())]);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.source_files_by_key.insert(
        (target.0.to_string(), target.1.to_string()),
        BTreeMap::from([("foo.dat".to_string(), "-".to_string())]),
    );
    let staged = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect("unverifiable extra file stages as unstaged, not unchanged");
    assert!(
        staged
            .unstaged_changes
            .iter()
            .any(|line| line.contains("foo.dat")),
        "two missing hashes name the file unstaged: {:?}",
        staged.unstaged_changes
    );
    assert!(!staged.extra_local.contains_key("foo.dat"));
    // Changed non-allowlist file, over-budget target:
    // named unstaged.
    let stamped = BTreeMap::from([("foo.dat".to_string(), obs_content_md5("new data"))]);
    let big = "x".repeat(2 * 1024 * 1024 + 1);
    let mut gateway = gateway_for_foo("1.9", false);
    can(&mut gateway, branch, "foo.dat", "new data");
    can(&mut gateway, target, "foo.dat", &big);
    base_listing(&mut gateway, &[("foo.dat", &big)]);
    let staged = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect("over-budget target names itself unstaged");
    assert!(!staged.extra_target.contains_key("foo.dat"));
    assert!(
        staged
            .unstaged_changes
            .iter()
            .any(|line| line.contains("foo.dat") && line.contains("target")),
        "unstaged names the target side: {:?}",
        staged.unstaged_changes
    );
    // Allowlisted binary content never stages as text: an
    // extensionless branch file whose matching-hash bytes
    // carry NUL leaves the grader unavailable, like the
    // non-allowlist branch rejects NUL.
    let stamped = BTreeMap::from([("LICENSE".to_string(), obs_content_md5("new\0text"))]);
    let mut gateway = gateway_for_foo("1.9", false);
    can(&mut gateway, branch, "LICENSE", "new\0text");
    base_listing(&mut gateway, &[]);
    let err = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect_err("binary allowlisted branch file never stages as text");
    assert!(err.contains("LICENSE"), "{err}");
    // The same check on the allowlisted target side.
    let stamped = BTreeMap::from([("foo.patch".to_string(), obs_content_md5("new patch"))]);
    let mut gateway = gateway_for_foo("1.9", false);
    can(&mut gateway, branch, "foo.patch", "new patch");
    can(&mut gateway, target, "foo.patch", "old\0patch");
    base_listing(&mut gateway, &[("foo.patch", "old\0patch")]);
    let err = stage(&gateway, &stamped)
        .expect("no auth error")
        .expect_err("binary allowlisted target file never stages as text");
    assert!(err.contains("foo.patch"), "{err}");
    // And on a deleted target file, allowlisted or
    // spec/changes alike.
    for name in ["LICENSE", "foo.spec"] {
        let stamped = BTreeMap::new();
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, target, name, "old\0text");
        base_listing(&mut gateway, &[(name, "old\0text")]);
        let err = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect_err("binary deleted file never stages as text");
        assert!(err.contains(name), "{err}");
    }
    // Snapshot spec/changes are staged text too: a
    // matching-hash branch or target snapshot carrying NUL
    // leaves the grader unavailable, never stages as text.
    for (label, local_files, base_files, target_files) in [
        ("branch", vec![("foo.spec", "branch\0spec")], vec![], None),
        (
            "target",
            vec![("foo.spec", "branch spec")],
            vec![("foo.spec", "base\0spec")],
            Some(vec![("foo.spec", "base\0spec")]),
        ),
    ] {
        let local = PackageSnapshot {
            files: local_files
                .iter()
                .map(|(name, text)| (name.to_string(), text.to_string()))
                .collect(),
            ..Default::default()
        };
        let target_snapshot = target_files.map(|files| PackageSnapshot {
            files: files
                .iter()
                .map(|(name, text)| (name.to_string(), text.to_string()))
                .collect(),
            ..Default::default()
        });
        let stamped: BTreeMap<String, String> = local
            .files
            .iter()
            .map(|(name, text)| (name.clone(), obs_content_md5(text)))
            .collect();
        let mut gateway = gateway_for_foo("1.9", false);
        base_listing(&mut gateway, &base_files);
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let err = worker
            .grader_extra_files(
                &gateway,
                &plan,
                None,
                Some(("devel:languages:python", "foo")),
                "foo",
                &stamped,
                Some(&local),
                target_snapshot.as_ref(),
            )
            .expect("no auth error")
            .expect_err("binary snapshot never stages as text");
        assert!(err.contains("foo.spec"), "{label}: {err}");
    }
    // A changed non-allowlisted file whose branch read
    // succeeds but hashes to other bytes than the stamped
    // listing fails the grade: the read disagrees with the
    // tree being graded, it is not an unstaged binary.
    for base in [vec![("foo.dat", "old data")], vec![]] {
        let stamped = BTreeMap::from([("foo.dat".to_string(), obs_content_md5("new data"))]);
        let mut gateway = gateway_for_foo("1.9", false);
        can(&mut gateway, branch, "foo.dat", "moved data");
        base_listing(&mut gateway, &base);
        let err = stage(&gateway, &stamped)
            .expect("no auth error")
            .expect_err("digest-mismatched branch read never stages unstaged");
        assert!(err.contains("foo.dat"), "{err}");
    }
}

#[test]
fn ensure_specified_repository_adds_missing_and_verifies() {
    // Production Gitea shape: the maintenance branch
    // created the candidate project with no repositories.
    // The route adds the specified repository building
    // against the release project's `standard`, for exactly
    // its architectures, and verifies what landed.
    let gateway = gateway_for_leap_16_foo();
    gateway
        .repositories_by_project
        .borrow_mut()
        .insert("home:alice:branches:foo-2.0".to_string(), Ok(Vec::new()));
    ensure_specified_repository(
        &gateway,
        "home:alice:branches:foo-2.0",
        "openSUSE:Leap:16.0",
        &DryRun::new(false),
    )
    .expect("ensure adds the specified repository");
    let calls = gateway.add_repository_calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "home:alice:branches:foo-2.0");
    assert_eq!(calls[0].1.name, "openSUSE_Leap_16.0");
    assert_eq!(
        calls[0].1.paths,
        vec![("openSUSE:Leap:16.0".to_string(), "standard".to_string())]
    );
    assert_eq!(calls[0].1.arch, vec!["x86_64", "aarch64", "ppc64le"]);
    drop(calls);
    // Already exact: verify passes, nothing re-added.
    ensure_specified_repository(
        &gateway,
        "home:alice:branches:foo-2.0",
        "openSUSE:Leap:16.0",
        &DryRun::new(false),
    )
    .expect("ensure verifies the exact repository");
    assert_eq!(gateway.add_repository_calls.borrow().len(), 1);
    // Dry-run plans the step and reads/adds nothing.
    let dry = DryRun::new(true);
    ensure_specified_repository(
        &gateway,
        "home:alice:branches:foo-2.0",
        "openSUSE:Leap:16.0",
        &dry,
    )
    .expect("dry-run ensure plans");
    assert!(
        dry.plan()
            .iter()
            .any(|line| line.contains("openSUSE_Leap_16.0")),
        "{:?}",
        dry.plan()
    );
    assert_eq!(gateway.add_repository_calls.borrow().len(), 1);
}

#[test]
fn specified_repository_verification_fails_closed() {
    // A candidate carrying only `standard`, a same-named
    // repository building against something else, and a
    // release project with no `standard` all fail closed
    // naming the gap; nothing is overwritten.
    let gateway = gateway_for_leap_16_foo();
    gateway.repositories_by_project.borrow_mut().insert(
        "home:alice:branches:foo-2.0".to_string(),
        Ok(vec![crate::test_support::repository(
            "standard",
            &["x86_64"],
            &[("openSUSE:Leap:16.0", "standard")],
        )]),
    );
    let err = verify_specified_repository(
        &gateway,
        "home:alice:branches:foo-2.0",
        "openSUSE:Leap:16.0",
    )
    .expect_err("standard-only candidate is not evidence");
    assert!(err.to_string().contains("openSUSE_Leap_16.0"), "{err}");
    gateway.repositories_by_project.borrow_mut().insert(
        "home:alice:branches:foo-2.0".to_string(),
        Ok(vec![crate::test_support::repository(
            "openSUSE_Leap_16.0",
            &["x86_64"],
            &[("openSUSE:Factory", "standard")],
        )]),
    );
    let err = ensure_specified_repository(
        &gateway,
        "home:alice:branches:foo-2.0",
        "openSUSE:Leap:16.0",
        &DryRun::new(false),
    )
    .expect_err("wrong definition is never overwritten");
    assert!(err.to_string().contains("refusing to overwrite"), "{err}");
    assert!(gateway.add_repository_calls.borrow().is_empty());
    gateway
        .repositories_by_project
        .borrow_mut()
        .insert("openSUSE:Leap:16.0".to_string(), Ok(Vec::new()));
    let err = verify_specified_repository(
        &gateway,
        "home:alice:branches:foo-2.0",
        "openSUSE:Leap:16.0",
    )
    .expect_err("no baseline standard fails closed");
    assert!(err.to_string().contains("no standard repository"), "{err}");
}

#[test]
fn specified_repository_definition_compares_every_field() {
    // Exact path and arch set is not the definition: an
    // extra download, hostsystem, rebuild/block/linkedbuild
    // mode, or release target builds in another
    // environment (a download can mask a regression, a
    // release target can auto-release) and fails verify
    // and ensure closed, naming the field. Arch order is
    // not identity; a duplicated arch is.
    let exact = crate::test_support::repository(
        "openSUSE_Leap_16.0",
        &["x86_64", "aarch64", "ppc64le"],
        &[("openSUSE:Leap:16.0", "standard")],
    );
    let mut reordered = exact.clone();
    reordered.arch.reverse();
    assert!(repository_definition_matches(&reordered, &exact));
    let mut variants: Vec<(&str, Repository)> = Vec::new();
    let mut variant = exact.clone();
    variant.downloads.push(geectl::obs::RepositoryDownload {
        arch: Some("x86_64".to_string()),
        url: "https://example.com/repo".to_string(),
        repotype: Some("rpmmd".to_string()),
        archfilter: None,
        pubkey: None,
        master: None,
    });
    variants.push(("downloads", variant));
    let mut variant = exact.clone();
    variant.release_targets.push(geectl::obs::ReleaseTarget {
        project: "openSUSE:Leap:16.0".to_string(),
        repository: "standard".to_string(),
        trigger: Some("manual".to_string()),
    });
    variants.push(("release_targets", variant));
    let mut variant = exact.clone();
    variant.hostsystem = vec![("openSUSE:Factory".to_string(), "standard".to_string())];
    variants.push(("hostsystem", variant));
    let mut variant = exact.clone();
    variant.rebuild = Some("local".to_string());
    variants.push(("rebuild", variant));
    let mut variant = exact.clone();
    variant.block = Some("all".to_string());
    variants.push(("block", variant));
    let mut variant = exact.clone();
    variant.linkedbuild = Some("all".to_string());
    variants.push(("linkedbuild", variant));
    for (field, variant) in variants {
        assert!(
            !repository_definition_matches(&variant, &exact),
            "{field} must not match"
        );
        let gateway = gateway_for_leap_16_foo();
        gateway
            .repositories_by_project
            .borrow_mut()
            .insert("home:alice:branches:foo-2.0".to_string(), Ok(vec![variant]));
        let err = verify_specified_repository(
            &gateway,
            "home:alice:branches:foo-2.0",
            "openSUSE:Leap:16.0",
        )
        .expect_err("extra definition field is not 1:1 evidence");
        assert!(err.to_string().contains(field), "{field}: {err}");
        let err = ensure_specified_repository(
            &gateway,
            "home:alice:branches:foo-2.0",
            "openSUSE:Leap:16.0",
            &DryRun::new(false),
        )
        .expect_err("extra definition field is never overwritten");
        assert!(err.to_string().contains("refusing to overwrite"), "{err}");
        assert!(gateway.add_repository_calls.borrow().is_empty());
    }
    let mut duplicated = exact.clone();
    duplicated.arch.push("x86_64".to_string());
    assert!(!repository_definition_matches(&duplicated, &exact));
    let mut renamed = exact.clone();
    renamed.name = "openSUSE_Leap_16.1".to_string();
    assert!(!repository_definition_matches(&renamed, &exact));
}

#[test]
fn run_maintenance_gitea_live_ready_to_file() {
    // A completed Leap 16.0 executor in live mode files: the
    // pool base gives the Gitea changelog check its target,
    // so a clean backport entry naming the claimed CVE reads
    // Pass, the gate goes GREEN, and the stamp binds the
    // fixture tree. Before the base target existed, this
    // shape read Note and escalated no matter how clean the
    // branch was.
    struct VerdictExecutor {
        verdict: OcrVerdict,
    }
    impl UpdateExecutor for VerdictExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                self.verdict.clone(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    let branch_spec = changelog_spec("1.9");
    let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec.clone(),
    );
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes.clone(),
    );
    can_gitea_base_target(&mut gateway);
    let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
    gateway.gitea_branch_files = Ok(listing.clone());
    let executor = VerdictExecutor {
        verdict: test_verdict(),
    };
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = leap_16_entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::ReadyToFile {
            plan,
            filing,
            ocr_verdict,
        } => {
            assert_eq!(plan.package, "foo");
            assert_eq!(
                plan.branch_project.as_deref(),
                Some("home:scarabeus_iv:branches:foo-2.0")
            );
            assert_eq!(filing.kind, "maintenance-gitea");
            assert_eq!(
                filing.source_project, "home:scarabeus_iv:branches:foo-2.0",
                "the filing carries the candidate build project"
            );
            assert_eq!(
                filing.tree,
                QueueEntry::gate_tree_key(&listing),
                "the stamp binds the validated fixture tree"
            );
            assert!(
                ocr_verdict.is_daemon_proven(),
                "daemon verdict: {ocr_verdict:?}"
            );
            assert_eq!(ocr_verdict.tree(), filing.tree);
            assert_eq!(ocr_verdict.grader(), "daemon-grader:test");
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
    // The daemon build leg read the candidate build
    // project and the plain package on the Gitea arm.
    assert!(
        gateway.build_results_calls.borrow().contains(&(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
        )),
        "gitea build read key: {:?}",
        gateway.build_results_calls.borrow()
    );
    // The duplicated-binaries leg ran through the production
    // call site with the maintenance discipline: candidate
    // enumeration in the specified repository, never devel.
    assert!(
        gateway.candidate_binaries_calls.borrow().contains(&(
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            ValidationContext::Maintenance,
            Some("openSUSE_Leap_16.0".to_string()),
        )),
        "candidate calls: {:?}",
        gateway.candidate_binaries_calls.borrow()
    );
}

#[test]
fn deferred_gitea_maintenance_holds_without_pool_stamp_replacement() {
    // Drain collect defers grading: the Gitea maintenance
    // completion holds as a pending filing with the attested
    // claim, never escalates on the pool gate, and never
    // replaces a pool stamp an earlier graded run bound for
    // the same tree and base. Live resumption re-runs graded:
    // only then does the daemon verdict record and the pool
    // stamp bind from the graded stamp.
    struct VerdictExecutor {
        verdict: OcrVerdict,
    }
    impl UpdateExecutor for VerdictExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                self.verdict.clone(),
                CompletedEvidence::clean(),
            ))
        }
        fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
    }
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    let branch_spec = changelog_spec("1.9");
    let branch_changes = changelog_branch_changes_backport_cve("CVE-2026-12345");
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.spec".to_string(),
        ),
        branch_spec.clone(),
    );
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.changes".to_string(),
        ),
        branch_changes.clone(),
    );
    can_gitea_base_target(&mut gateway);
    let listing = gitea_tree_files_for(&branch_spec, &branch_changes);
    gateway.gitea_branch_files = Ok(listing.clone());
    let tree = QueueEntry::gate_tree_key(&listing);
    let pool_key = crate::gates::pool_stamp_key(&tree, "slfo-1.2");
    let executor = VerdictExecutor {
        verdict: OcrVerdict::go(
            tree.clone(),
            "ocr-run-1".to_string(),
            Some("ocr-model".to_string()),
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("grader names the OCR run"),
    };
    let entry = leap_16_entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    // A pool stamp an earlier graded run bound for this exact
    // tree and base.
    queue
        .record_pool_stamp(
            &pool_key,
            true,
            true,
            crate::provenance::EvidenceProvenance::Proven,
            &dry,
        )
        .expect("pool stamp records");
    let deferred = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_daemon_grader_enabled(false);
    let outcome = deferred.run(&entry, &mut queue);
    match &outcome {
        WorkerOutcome::ReadyToFile {
            filing,
            ocr_verdict,
            ..
        } => {
            assert_eq!(filing.kind, "maintenance-gitea");
            assert_eq!(filing.tree, tree);
            assert_eq!(
                ocr_verdict.provenance(),
                crate::provenance::EvidenceProvenance::Attested
            );
            assert!(ocr_verdict.daemon_evidence().is_none());
            assert!(!ocr_verdict.is_daemon_proven());
        }
        other => panic!("deferred grading must hold, not escalate: {other:?}"),
    }
    let stamp = queue
        .find("foo")
        .expect("entry")
        .gate_stamp
        .as_ref()
        .expect("deferred stamp");
    assert!(!stamp.provenance_consistent(), "deferred stamp: {stamp:?}");
    assert!(stamp.adversarial_evidence_digest().is_none());
    let pool = queue.pool_stamp(&pool_key).expect("pool stamp stands");
    assert!(pool.build_green && pool.review_pass);
    assert_eq!(
        pool.provenance,
        crate::provenance::EvidenceProvenance::Proven,
        "deferred completion replaced the graded pool stamp"
    );
    // Drain collect routes the held completion: pending
    // filing recorded, testing hold marked, nothing filed.
    let config = crate::config::Config {
        report_only: true,
        ..crate::config::Config::default()
    };
    let router = crate::dispatcher::CollectRouter::new(
        &config,
        &dry,
        crate::live_gate::LiveGate::ReportOnly,
    );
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
        cap_remaining: None,
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes: Vec::new(),
    };
    let stored = queue.find("foo").expect("entry").clone();
    router
        .route(&mut queue, &None, &stored, outcome, &mut report)
        .expect("drain collect routes");
    assert_eq!(report.escalated, 0);
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    let held = queue.find("foo").expect("held entry");
    assert!(held.testing, "drain collect marks the hold");
    assert_eq!(
        held.pending_filing
            .as_ref()
            .map(|filing| filing.kind.as_str()),
        Some("maintenance-gitea")
    );
    let verdict = held.ocr_verdict.as_ref().expect("claim recorded");
    assert!(!verdict.is_daemon_proven());
    assert!(verdict.daemon_evidence().is_none());
    let pool = queue.pool_stamp(&pool_key).expect("pool stamp stands");
    assert_eq!(
        pool.provenance,
        crate::provenance::EvidenceProvenance::Proven,
        "drain collect replaced the graded pool stamp"
    );
    // Live resumption re-runs with grading: the daemon
    // verdict records proven and the pool stamp binds from
    // the graded stamp.
    let live_worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let resumed = queue.find("foo").expect("entry").clone();
    match live_worker.run(&resumed, &mut queue) {
        WorkerOutcome::ReadyToFile {
            filing,
            ocr_verdict,
            ..
        } => {
            assert_eq!(filing.tree, tree);
            assert!(
                ocr_verdict.is_daemon_proven(),
                "live resumption grades: {ocr_verdict:?}"
            );
        }
        other => panic!("live resumption must grade and hold ready: {other:?}"),
    }
    let stamp = queue
        .find("foo")
        .expect("entry")
        .gate_stamp
        .as_ref()
        .expect("graded stamp");
    assert!(stamp.provenance_consistent(), "graded stamp: {stamp:?}");
    assert!(stamp.adversarial_evidence_digest().is_some());
    let pool = queue.pool_stamp(&pool_key).expect("pool stamp bound");
    assert!(pool.build_green && pool.review_pass);
    assert!(pool.provenance.is_known());
}

#[test]
fn run_maintenance_gitea_routes_16x_to_pool_pr() {
    // A Leap 16.0 entry routes to the Gitea arm: the target
    // names the pool repo, the codestream branch, and the fix
    // branch in the token owner's fork — and the executor's
    // branch step requests the Gitea branch, not the OBS one.
    let dry = DryRun::new(true);
    let gateway = gateway_for_leap_16_foo();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::Planned { plan, payload } => {
            assert_eq!(plan.package, "foo");
            let payload = payload.expect("target built in dry-run");
            match &payload {
                FilingPayload::Maintenance(MaintenanceTarget::Gitea {
                    owner,
                    repo,
                    options,
                }) => {
                    assert_eq!(owner, "pool");
                    assert_eq!(repo, "foo");
                    assert_eq!(options.head, "scarabeus_iv:foo-leap-16.0");
                    assert_eq!(options.base, "slfo-1.2");
                    assert!(
                        options
                            .title
                            .starts_with("Backport the fix for foo to Leap 16.0"),
                        "{}",
                        options.title
                    );
                    assert_eq!(options.body.as_deref(), Some(plan.description.as_str()));
                }
                other => panic!("expected Gitea target, got {other:?}"),
            }
        }
        other => panic!("expected Planned, got {other:?}"),
    }
    assert_eq!(
        gateway.maintenance_branch_gitea_calls(),
        vec![(
            "foo".to_string(),
            "leap-16.0".to_string(),
            Some("home:scarabeus_iv:branches:foo-2.0".to_string())
        )]
    );
    assert_eq!(
        gateway.maintenance_pool_calls(),
        vec![("foo".to_string(), "leap-16.0".to_string())]
    );
}

#[test]
fn run_maintenance_gitea_escalates_on_unproven_gate() {
    // A completed Leap 16.0 executor in live mode escalates:
    // the changelog check reads Note, so the gate run stays
    // UNJUDGED — even with a GREEN gate stamp on the entry —
    // and no pool stamp is bound, no filing handed over.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    gateway.gitea_branch_files = Ok(gitea_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes(Some("CVE-2026-12345")),
    ));
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("2.0"),
    );
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_branch_changes(Some("CVE-2026-12345")),
    );
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = stamped_leap_16_entry("foo");
    let tree = entry
        .gate_stamp
        .as_ref()
        .expect("stamped entry")
        .tree
        .clone();
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("unjudged"),
                "escalation names the unproven gate: {reason}"
            );
            assert!(
                reason.contains("changelog-validate"),
                "escalation names the unproven changelog check: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    // No pool stamp is bound: the gate run stayed UNJUDGED,
    // so the worker escalated before the pool-gate bind.
    assert!(
        queue
            .pool_stamp(&crate::gates::pool_stamp_key(&tree, "slfo-1.2"))
            .is_none(),
        "no pool stamp without a proven gate"
    );
}

#[test]
fn run_maintenance_gitea_arm_never_resolves_changelog_target() {
    // The Gitea arm has no OBS target snapshot, so it never
    // calls the server-side resolution: the gate records with
    // no target and the changelog check reads as a note,
    // unjudged. A worker that resolved a target for the Gitea
    // arm anyway would fail this pin on the empty call record.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    gateway.gitea_branch_files = Ok(gitea_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes(Some("CVE-2026-12345")),
    ));
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("2.0"),
    );
    gateway.gitea_file_by_key.insert(
        (
            "scarabeus_iv".to_string(),
            "foo".to_string(),
            "foo-leap-16.0".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_branch_changes(Some("CVE-2026-12345")),
    );
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = stamped_leap_16_entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("unjudged"),
                "escalation names the unproven gate: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    assert!(
        gateway.resolve_changelog_target_server_calls().is_empty(),
        "the Gitea arm never resolves an OBS changelog target"
    );
}

#[test]
fn run_maintenance_gitea_auth_rejected_on_changelog_read() {
    // A 401 on the Gitea-arm changelog reads aborts the run
    // with the Gitea forge: the reads keep the failure kind
    // instead of stringifying it into an Unknown outcome, and
    // the remediation names the Gitea token, never OBS.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    gateway.gitea_file = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::AuthRejected { reason, forge } => {
            assert_eq!(forge, AuthForge::Gitea);
            assert!(reason.contains("gate run failed"), "{reason}");
        }
        other => panic!("expected AuthRejected, got {other:?}"),
    }
}

#[test]
fn run_maintenance_gitea_without_candidate_project_escalates_live() {
    // No home project and no acting login: no candidate
    // build project resolves, so a completed live run
    // escalates instead of handing over a filing with an
    // empty source project the submitter would defer on
    // every retry.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    gateway.acting_login = None;
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("no candidate build project resolved for foo"),
                "escalation names the missing candidate project: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn run_maintenance_gitea_incomplete_tree_escalates_without_filing() {
    // The worker caller boundary for an incomplete tree:
    // geectl's complete tree read refuses a partial listing,
    // the gate run cannot stamp a cut tree, and the worker
    // escalates with the refusal named — it does not defer
    // (the submitter boundary defers a recorded filing; here
    // no filing exists yet) and never hands a filing over.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    gateway.gitea_branch_files = Err(GeectlError::new(
        ErrorKind::ServerError,
        "Gitea tree listing for scarabeus_iv/foo@d0c6c7f90b3073d4768ae8eebb4fb2431e467c4 \
         does not match the advertised total: the server advertises 2 entries but 1 \
         were read; refusing a partial listing",
    ));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("gate run failed for foo"),
                "escalation names the gate run: {reason}"
            );
            assert!(
                reason.contains("gate tree read failed for foo"),
                "escalation names the tree read: {reason}"
            );
            assert!(
                reason.contains("refusing a partial listing"),
                "escalation carries the incomplete-tree refusal: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    assert!(gateway.file_maintenance_update_calls().is_empty());
}

#[test]
fn run_maintenance_gitea_without_gate_stamp_escalates_without_filing() {
    // No gate stamp and no readable changelog on the branch: the
    // worker records the gate run itself, the run is unjudged,
    // and the worker escalates instead of handing a filing to
    // the submitter — the gateway is never called.
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let gateway = gateway_for_leap_16_foo();
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("unjudged"),
                "escalation names the unproven gate: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    assert!(gateway.file_maintenance_update_calls().is_empty());
}

#[test]
fn run_maintenance_gitea_without_gitea_arm_plans_without_target() {
    // No Gitea client wired: the target cannot be built, so in
    // dry-run the outcome is Planned with no payload (and a
    // note), not an escalation — mirroring the submit arm's
    // payload-not-built shape.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::Planned { payload, .. } => {
            assert!(payload.is_none(), "{payload:?}");
        }
        other => panic!("expected Planned, got {other:?}"),
    }
    // The executor attempted the Gitea branch step and noted
    // the missing arm instead of escalating: the fake's
    // defaults are the real no-arm combination (all three
    // Gitea reads fail closed), so this pins the real path.
    assert_eq!(
        gateway.maintenance_branch_gitea_calls(),
        vec![(
            "foo".to_string(),
            "leap-16.0".to_string(),
            Some("home:scarabeus_iv:branches:foo-2.0".to_string())
        )]
    );
}

#[test]
fn gitea_fix_branch_name_is_package_and_release() {
    assert_eq!(
        gitea_fix_branch_name(
            "foo",
            &Target::Leap {
                version: "16.0".to_string()
            }
        ),
        "foo-leap-16.0"
    );
    assert_eq!(
        gitea_fix_branch_name(
            "vim",
            &Target::Leap {
                version: "16.1".to_string()
            }
        ),
        "vim-leap-16.1"
    );
}

#[test]
fn run_maintenance_not_maintained_escalates() {
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_entry("foo"), &mut test_queue()) {
        WorkerOutcome::NotMaintained { reason } => {
            assert!(
                reason.contains("leap-15.6 is not a maintained Leap release"),
                "{reason}"
            );
        }
        other => panic!("expected NotMaintained, got {other:?}"),
    }
    assert!(gateway.maintenance_pool_calls().is_empty());
    // The refusal precedes the SLE/SLFO membership read too:
    // an EOL target never escalates on a membership failure.
    assert!(gateway.sle_membership_calls().is_empty());
}

#[test]
fn run_maintenance_sle_base_refuses_before_pool() {
    // Leap 16.0 bash is SLE-base:
    // the community route refuses before any
    // pool read is spent on it, and with
    // no server-recorded OBS:UpdateProject the refusal names
    // no guessed SLE incident target.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("bash"), &mut test_queue()) {
        WorkerOutcome::NotMaintained { reason } => {
            assert!(reason.contains("SLE-base"), "{reason}");
            assert!(reason.contains("records no OBS:UpdateProject"), "{reason}");
            assert!(
                !reason.contains("maintenance incident to SUSE:SLE-15-SP6:Update"),
                "{reason}"
            );
        }
        other => panic!("expected NotMaintained, got {other:?}"),
    }
    assert_eq!(
        gateway.sle_membership_calls(),
        vec![("openSUSE:Leap:16.0".to_string(), "bash".to_string())]
    );
    // The proof read consulted the SLE project itself.
    assert_eq!(
        gateway.project_update_project_calls(),
        vec!["SUSE:SLE-15-SP6:GA".to_string()]
    );
    assert!(gateway.maintenance_pool_calls().is_empty());
    // No recorded proof: the instance listing is never spent.
    assert!(gateway.maintained_instances_calls().is_empty());
}

#[test]
fn run_maintenance_sle_proven_update_without_instance_refuses() {
    // A server-recorded OBS:UpdateProject matching the
    // derived sibling proves the update project; the proof
    // chain then lists maintained instances, and zero exact
    // matches refuse — no incident, no community fallback.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    gateway.project_update_project = Ok(Some("SUSE:SLE-15-SP6:Update".to_string()));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::NotMaintained { reason } => {
            assert!(
                reason.contains("no maintained instance for foo"),
                "{reason}"
            );
            assert!(reason.contains("SUSE:SLE-15-SP6:Update"), "{reason}");
        }
        other => panic!("expected NotMaintained, got {other:?}"),
    }
    assert_eq!(
        gateway.maintained_instances_calls(),
        vec!["foo".to_string()]
    );
    assert!(gateway.maintenance_pool_calls().is_empty());
    assert!(gateway.file_maintenance_update_calls().is_empty());
}

#[test]
fn run_maintenance_sle_full_live_proofs_escalate_target_unproven() {
    // Recorded update project proven and exactly one
    // maintained instance on it: the arm is judged, and
    // filing escalates on the unproven maintenance target
    // instead of guessing one or falling back to Gitea.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    gateway.project_update_project = Ok(Some("SUSE:SLE-15-SP6:Update".to_string()));
    gateway.maintained_instances = Ok(vec![crate::test_support::sle_15_sp6_instance()]);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::NotMaintained { reason } => {
            assert!(
                reason.contains("maintenance target is unproven"),
                "{reason}"
            );
            assert!(reason.contains("issues/1168"), "{reason}");
            assert!(!reason.contains("openSUSE:Maintenance"), "{reason}");
        }
        other => panic!("expected NotMaintained, got {other:?}"),
    }
    assert!(gateway.maintenance_pool_calls().is_empty());
    assert!(gateway.maintenance_branch_calls().is_empty());
    assert!(gateway.file_maintenance_update_calls().is_empty());
}

#[test]
fn run_maintenance_sle_ambiguous_instances_refuse() {
    // Two exact maintained instances are ambiguous: none is
    // chosen as the branch source.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    gateway.project_update_project = Ok(Some("SUSE:SLE-15-SP6:Update".to_string()));
    gateway.maintained_instances = Ok(vec![
        crate::test_support::sle_15_sp6_instance(),
        crate::test_support::sle_15_sp6_instance(),
    ]);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::NotMaintained { reason } => {
            assert!(reason.contains("multiple maintained instances"), "{reason}");
        }
        other => panic!("expected NotMaintained, got {other:?}"),
    }
    assert!(gateway.file_maintenance_update_calls().is_empty());
}

#[test]
fn sle_incident_payload_and_filing_carry_proven_coordinates() {
    // The payload builder takes the proven maintenance
    // target as explicit input (fixture here): source is
    // the instance target pair, release project the proven
    // SLE update project, cleanup opted in. The pending
    // filing carries the same plain parts for the
    // submitter's re-judgement.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let sle = sle_incident_plan_fixture();
    let mut plan = worker
        .build_plan(
            &leap_16_entry("foo"),
            None,
            None,
            Some(sle.target_project.clone()),
        )
        .unwrap();
    plan.sle_incident = Some(sle.clone());
    let payload = maintenance_incident_payload_from_plan(&plan, &sle).unwrap();
    assert_eq!(payload.target_project(), "fixture:Maintenance");
    assert_eq!(
        payload.source_packages(),
        ["foo.SUSE_SLE-15-SP6_Update".to_string()].as_slice()
    );
    assert_eq!(
        payload.source_update(),
        Some(geectl::obs::SourceUpdate::Cleanup)
    );
    // A branch project that is not the instance target
    // refuses instead of filing from another source.
    plan.branch_project = Some("home:scarabeus_iv:branches:foo-2.0".to_string());
    assert!(maintenance_incident_payload_from_plan(&plan, &sle).is_err());
    plan.branch_project = Some(sle.target_project.clone());
    let filing = filing_for_maintenance_obs(&plan, &sle, "tree".to_string(), "pin");
    assert_eq!(filing.kind, "maintenance-obs");
    assert_eq!(filing.target_project, "fixture:Maintenance");
    assert_eq!(
        filing.target_releaseproject.as_deref(),
        Some("SUSE:SLE-15-SP6:Update")
    );
    assert_eq!(
        filing.source_packages,
        vec!["foo.SUSE_SLE-15-SP6_Update".to_string()]
    );
}

#[test]
fn dry_run_executor_branches_sle_incident_plan() {
    // The branch step for an SLE incident plan requests the
    // maintenance branch for the plan package, never the
    // Gitea branch.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let sle = sle_incident_plan_fixture();
    let mut plan = worker
        .build_plan(
            &leap_16_entry("foo"),
            None,
            None,
            Some(sle.target_project.clone()),
        )
        .unwrap();
    plan.sle_incident = Some(sle);
    let execution = DryRunExecutor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert!(matches!(execution, Execution::Planned));
    assert_eq!(gateway.maintenance_branch_calls(), vec!["foo".to_string()]);
    assert!(gateway.maintenance_branch_gitea_calls().is_empty());
}

#[test]
fn sle_incident_plan_beside_eol_target_fails_closed() {
    // A present sle_incident beside a Leap 15.6 target (or
    // an unproven update shape) never branches, builds a
    // target, or files as SLE: the dry-run executor and
    // the maintenance-target builder refuse before any
    // forge read, and the evidence readers name nothing.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let sle = sle_incident_plan_fixture();
    let mut plan = worker
        .build_plan(
            &leap_16_entry("foo"),
            None,
            None,
            Some(sle.target_project.clone()),
        )
        .unwrap();
    plan.sle_incident = Some(sle.clone());
    plan.target = Target::Leap {
        version: "15.6".to_string(),
    };
    let err = DryRunExecutor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("leap-15.6"), "{err}");
    assert!(gateway.maintenance_branch_calls().is_empty());
    assert!(gateway.maintenance_branch_gitea_calls().is_empty());
    assert!(worker.maintenance_target(&gateway, &plan).is_err());
    assert_eq!(maintenance_release_project(&plan), None);
    assert!(soname_previous_projects(&plan, true, None, "foo").is_empty());
    // A Factory target beside the plan refuses the same way.
    plan.target = Target::Factory;
    assert!(
        DryRunExecutor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .is_err()
    );
    // A Gitea-route target with an unproven update shape
    // refuses instead of branching on the named project.
    plan.target = Target::Leap {
        version: "16.0".to_string(),
    };
    let mut bad_shape = sle;
    bad_shape.update_project = "openSUSE:Leap:15.6:Update".to_string();
    plan.sle_incident = Some(bad_shape);
    let err = DryRunExecutor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("openSUSE:Leap:15.6:Update"), "{err}");
    assert!(gateway.maintenance_branch_calls().is_empty());
    assert!(gateway.maintenance_pool_calls().is_empty());
}

#[test]
fn run_maintenance_sle_proof_read_failure_escalates() {
    // A failed proof read is fail-closed: escalate, never
    // refuse-or-file judged on the project name alone.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::SleBase {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
    });
    gateway.project_update_project = Err(GeectlError::new(
        ErrorKind::ServerError,
        "malformed attribute",
    ));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("bash"), &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("SLE incident proof"), "{reason}");
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    assert!(gateway.maintenance_pool_calls().is_empty());
}

#[test]
fn run_maintenance_slfo_refuses_before_pool() {
    // Leap 16.0 bash is SLFO (live packagelist verdict):
    // no community pool pull request; the refusal names
    // the feature-request route, before any pool read.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Ok(geectl::obs::SleMembershipKind::Slfo {
        pseudometa_project: "openSUSE:Leap:16.0:Staging".to_string(),
        pseudometa_package: "dashboard".to_string(),
        packagelist_file: "SLFO_Packagelist.group".to_string(),
    });
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("bash"), &mut test_queue()) {
        WorkerOutcome::NotMaintained { reason } => {
            assert!(reason.contains("SLFO"), "{reason}");
            assert!(
                reason.contains("https://code.opensuse.org/leap/features/issues"),
                "{reason}"
            );
        }
        other => panic!("expected NotMaintained, got {other:?}"),
    }
    assert!(gateway.maintenance_pool_calls().is_empty());
}

#[test]
fn run_maintenance_unjudgeable_membership_escalates() {
    // A membership read failure is fail-closed: escalate,
    // never default to the community route or spend the
    // pool lookup.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.sle_membership = Err(GeectlError::new(
        ErrorKind::ServerError,
        "malformed OSRT:Config",
    ));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(reason.contains("SLE/SLFO membership"), "{reason}");
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    assert!(gateway.maintenance_pool_calls().is_empty());
}

#[test]
fn run_maintenance_16_0_routes_to_gitea_arm() {
    // 16.0 is git-maintained: it routes to the Gitea arm
    // instead of ending at NotMaintained. With no Gitea arm
    // wired the target cannot be built, so the outcome is
    // Planned with no payload (and a note), not an
    // escalation.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut e = leap_entry("foo");
    e.target = Target::Leap {
        version: "16.0".to_string(),
    };
    match worker.run(&e, &mut test_queue()) {
        WorkerOutcome::Planned { payload, .. } => {
            assert!(payload.is_none(), "{payload:?}");
        }
        other => panic!("expected Planned, got {other:?}"),
    }
}

#[test]
fn run_maintenance_15_5_is_not_maintained_without_pool_lookup() {
    // 15.5 is not git-maintained, so it is refused before
    // any pool lookup and no Gitea filing may follow.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut e = leap_entry("foo");
    e.target = Target::Leap {
        version: "15.5".to_string(),
    };
    match worker.run(&e, &mut test_queue()) {
        WorkerOutcome::NotMaintained { reason } => {
            assert!(reason.contains("leap-15.5"), "{reason}");
        }
        other => panic!("expected NotMaintained, got {other:?}"),
    }
    assert!(gateway.maintenance_pool_calls().is_empty());
    // The refusal precedes the SLE/SLFO membership read too:
    // an EOL target never escalates on a membership failure.
    assert!(gateway.sle_membership_calls().is_empty());
}

#[test]
fn dry_run_executor_refuses_not_maintained_leap_plan() {
    // The executor routes by the same helper as the filing, so
    // a NotMaintained plan fails closed instead of planning
    // update steps for a target that can never be filed.
    // `run_maintenance` refuses these before execution, so this
    // pins the executor's own guard.
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let mut e = leap_entry("foo");
    e.target = Target::Leap {
        version: "15.5".to_string(),
    };
    let plan = worker
        .build_plan(
            &e,
            None,
            None,
            Some("home:scarabeus_iv:branches:foo-2.0".to_string()),
        )
        .unwrap();
    let err = DryRunExecutor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("not a maintained Leap release"), "{err}");
}

#[test]
fn run_maintenance_gitea_pool_read_failure_escalates() {
    // A failed Gitea read is not a payload failure: the pool
    // resolution is a network read, so it escalates — even
    // in dry-run, where a Planned
    // outcome would read as green. Only the deterministic
    // missing-arm refusal takes the payload path.
    let dry = DryRun::new(true);
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    gateway.maintenance_pool = Err(GeectlError::new(
        ErrorKind::NetworkError,
        "pool resolution failed: connection refused",
    ));
    gateway.gitea_login = Ok("scarabeus_iv".to_string());
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("maintenance target build failed"),
                "{reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn run_maintenance_gitea_login_auth_failure_rejects_with_gitea_forge() {
    // A bad Gitea token aborts the batch (run-level auth
    // rejection, Gitea forge) instead of escalating one package
    // — and the remediation names the Gitea token, never OBS.
    let dry = DryRun::new(false);
    let mut gateway = gateway_for_leap_16_foo();
    gateway.gitea_login = Err(GeectlError::new(
        ErrorKind::AuthFailed,
        "Gitea authentication failed: check GEECTL_GITEA_TOKEN",
    ));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::AuthRejected { reason, forge } => {
            assert_eq!(forge, AuthForge::Gitea);
            assert!(reason.contains("GEECTL_GITEA_TOKEN"), "{reason}");
        }
        other => panic!("expected AuthRejected, got {other:?}"),
    }
}

#[test]
fn run_maintenance_dry_run_completed_executor_stays_planned() {
    // CompletedExecutor in dry-run mode (mirrors the Factory
    // test).
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                test_verdict(),
                CompletedEvidence::clean(),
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
    // A completed executor in dry-run mode: the worker takes the
    // Completed arm, the gateway files nothing (Ok(None)), and the
    // outcome stays Planned — with the maintenance payload carried
    // for the plan record. (The would-file lines geectl's filing
    // produces live behind the gateway, so they are not asserted
    // here: geectl's behaviour is tested in geectl.)
    let dry = DryRun::new(true);
    let gateway = gateway_for_leap_16_foo();
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::Planned { payload, .. } => {
            assert!(matches!(payload, Some(FilingPayload::Maintenance(_))));
        }
        other => panic!("expected Planned, got {other:?}"),
    }
}

fn test_verdict() -> OcrVerdict {
    OcrVerdict::go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("grader names the OCR run")
}

struct CompletedExecutor;
impl UpdateExecutor for CompletedExecutor {
    fn execute(
        &self,
        _plan: &UpdatePlan,
        _gateway: &dyn ObsGateway,
        _dry_run: &DryRun,
        _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        _handoff: Option<&HandoffRecord>,
        _handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String> {
        Ok(Execution::Completed(
            CompletedSteps::all(),
            test_verdict(),
            CompletedEvidence::clean(),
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

/// Can the branch files and changelog snapshots the Leap
/// 16.0 gate reads: the fix branch in the acting login's
/// fork and the pool base, both at the old version with the
/// backport entry on the branch.
fn can_leap_branch_files(gateway: &mut FakeObsGateway) {
    gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no listing canned"));
    can_leap_16_gitea_foo_files(
        gateway,
        &changelog_spec("1.9"),
        &changelog_branch_changes_backport(),
        &changelog_spec("1.9"),
        &changelog_target_changes(),
    );
}

/// The shared fixed timestamp for the collect round-trips:
/// `run()` and `collect()` each rebuild the plan, and the
/// plan entry is dated at build time, so a clock crossing a
/// second between the two builds makes the rebuilt filing
/// differ from the attested one in `changes_entry` alone.
/// Noon on 2026-12-06 is the branch fixtures' entry instant,
/// so the plan entry and the branch entry agree verbatim.
fn pin_collect_round_trip_clock() -> crate::observer::PinnedToday {
    crate::observer::PinnedToday::pin_at((2026, 12, 6))
}

fn collect_completion(
    filing: PendingFiling,
    verdict: OcrVerdict,
    tree: String,
    branch_project: String,
) -> CompletionFile {
    CompletionFile {
        run_id: "run-1".to_string(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: tree,
        identity: crate::queue::StampIdentity {
            source_revs: filing.identity.source_revs.clone(),
            gitea_head_sha: filing.identity.gitea_head_sha.clone(),
        }
        .into(),
        branch_project,
        pending_filing: Some(filing),
        verdict: Some(verdict),
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: Some(crate::test_support::clean_rpmcrab_metrics()),
        rpmcrab_tool: Some("rpmcrab 0.4.7".to_string()),
        log_tail: vec![],
    }
}

#[test]
fn collect_rejects_incomplete_steps() {
    let gateway = gateway_for_foo("1.9", false);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut completion = collect_completion(
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:scarabeus_iv:branches:foo".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: "update foo".to_string(),
            changes_entry: "- update to 2.0".to_string(),
            cves: vec![],
            tree: "tree-abc".to_string(),
            identity: Default::default(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        },
        test_verdict(),
        "tree-abc".to_string(),
        "home:scarabeus_iv:branches:foo".to_string(),
    );
    completion.steps.bump = false;
    match worker.collect(&entry("foo"), &mut test_queue(), &completion) {
        WorkerOutcome::Escalated { reason, .. } => {
            // The reason is never interpolated into the message:
            // it can carry the branch project (home:{username}),
            // and CodeQL flags username-to-log flows
            // (rust/cleartext-logging) since the message prints
            // to stderr on failure. The username is a public
            // identifier, not a secret; the contains() check
            // already proves the point.
            assert!(
                reason.contains("all five steps"),
                "collect must escalate on incomplete steps"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn collect_rejects_missing_filing() {
    let gateway = gateway_for_foo("1.9", false);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut completion = collect_completion(
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:scarabeus_iv:branches:foo".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: "update foo".to_string(),
            changes_entry: "- update to 2.0".to_string(),
            cves: vec![],
            tree: "tree-abc".to_string(),
            identity: Default::default(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        },
        test_verdict(),
        "tree-abc".to_string(),
        "home:scarabeus_iv:branches:foo".to_string(),
    );
    completion.pending_filing = None;
    match worker.collect(&entry("foo"), &mut test_queue(), &completion) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("no pending filing"),
                "collect must escalate without a pending filing"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn collect_rejects_missing_verdict() {
    let gateway = gateway_for_foo("1.9", false);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut completion = collect_completion(
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:scarabeus_iv:branches:foo".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: "update foo".to_string(),
            changes_entry: "- update to 2.0".to_string(),
            cves: vec![],
            tree: "tree-abc".to_string(),
            identity: Default::default(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        },
        test_verdict(),
        "tree-abc".to_string(),
        "home:scarabeus_iv:branches:foo".to_string(),
    );
    completion.verdict = None;
    match worker.collect(&entry("foo"), &mut test_queue(), &completion) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("no OCR verdict"),
                "collect must escalate without an OCR verdict"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn collect_rejects_verdict_on_another_tree() {
    let gateway = gateway_for_foo("1.9", false);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let completion = collect_completion(
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:scarabeus_iv:branches:foo".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: "update foo".to_string(),
            changes_entry: "- update to 2.0".to_string(),
            cves: vec![],
            tree: "tree-abc".to_string(),
            identity: Default::default(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        },
        // test_verdict grades tree "abc123", not the
        // completion's "tree-abc".
        test_verdict(),
        "tree-abc".to_string(),
        "home:scarabeus_iv:branches:foo".to_string(),
    );
    match worker.collect(&entry("foo"), &mut test_queue(), &completion) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("verdict grades tree"),
                "collect must escalate when the verdict grades another tree"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

/// A completion carrying a NO-GO verdict on tree "tree-abc"
/// for the "foo" filing, for the collect NO-GO tests: the
/// filing is the one the rejects tests use.
fn no_go_completion() -> CompletionFile {
    let verdict = OcrVerdict::no_go(
        "tree-abc".to_string(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
        vec![OcrFinding {
            file: "foo.spec".to_string(),
            line: 3,
            evidence: "the spec still says 1.9".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .unwrap();
    collect_completion(
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:scarabeus_iv:branches:foo".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: "update foo".to_string(),
            changes_entry: "- update to 2.0".to_string(),
            cves: vec![],
            tree: "tree-abc".to_string(),
            identity: Default::default(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        },
        verdict,
        "tree-abc".to_string(),
        "home:scarabeus_iv:branches:foo".to_string(),
    )
}

#[test]
fn collect_rejects_no_go_verdict() {
    let gateway = gateway_for_foo("1.9", false);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut entry = entry("foo");
    entry.testing_graduation_streak = 2;
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let completion = no_go_completion();
    match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::Escalated { reason, handoff } => {
            assert!(
                reason.contains("OCR NO-GO"),
                "collect must escalate on an OCR NO-GO"
            );
            assert_eq!(reason, "OCR NO-GO on tree tree-abc");
            // The verdict is the handoff unknown: the
            // `ocr-review` step with the tree as the
            // question, so the fingerprint is
            // `ocr-review:<tree>` and the re-spawned agent
            // receives the verdict as context.
            let record = handoff.expect("a NO-GO escalation carries a handoff record");
            assert_eq!(record.kind, HandoffKind::Llm);
            assert_eq!(record.step, "ocr-review");
            assert_eq!(record.fingerprint, "ocr-review:tree-abc");
            assert_eq!(record.unknown, "tree-abc");
            assert_eq!(record.attempt, 1);
            assert!(
                record.evidence.contains("foo.spec:3"),
                "the handoff evidence must carry the low finding: {}",
                record.evidence
            );
            assert!(
                record.evidence.contains("the spec still says 1.9"),
                "the handoff evidence must carry the finding text: {}",
                record.evidence
            );
            assert!(
                record.evidence.contains("ocr-run-1"),
                "the handoff evidence must name the grader: {}",
                record.evidence
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    // The verdict is recorded on the entry, and the NO-GO
    // breaks the graduation streak.
    let stored = queue.find("foo").unwrap();
    assert_eq!(
        stored.ocr_verdict.as_ref().unwrap().kind(),
        OcrVerdictKind::NoGo
    );
    assert_eq!(stored.testing_graduation_streak, 0);
}

#[test]
fn collect_no_go_on_same_tree_bumps_attempt() {
    let gateway = gateway_for_foo("1.9", false);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let completion = no_go_completion();
    let first = match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::Escalated {
            handoff: Some(record),
            ..
        } => record,
        other => panic!("expected Escalated with a handoff, got {other:?}"),
    };
    assert_eq!(first.attempt, 1, "first NO-GO on a tree is attempt 1");
    assert_eq!(first.fingerprint, "ocr-review:tree-abc");
    // A second NO-GO on the same tree is the same unknown
    // again: the attempt bumps, so the per-fingerprint
    // re-spawn cap trips instead of the fix loop running
    // forever on one tree.
    let mut again = entry.clone();
    again.handoff = Some(first);
    let second = match worker.collect(&again, &mut queue, &completion) {
        WorkerOutcome::Escalated {
            handoff: Some(record),
            ..
        } => record,
        other => panic!("expected Escalated with a handoff, got {other:?}"),
    };
    assert_eq!(
        second.attempt, 2,
        "second NO-GO on the same tree is attempt 2"
    );
    assert_eq!(second.fingerprint, "ocr-review:tree-abc");
}

#[test]
fn collect_round_trips_a_completed_run() {
    let _clock = pin_collect_round_trip_clock();
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let metrics = Metrics::new();
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
    // A Leap 16.0 entry: the maintenance arm's plan entry is a
    // backport line, not an update line, so the changelog
    // validator passes it. The Factory arm is covered by
    // `collect_round_trips_a_completed_factory_run`: its plan
    // entry carries the version move as its detail line.
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    // Prove the filing first through the normal path: the
    // executor completes, the worker records the gate and
    // hands back the filing the submitter would file.
    let run_outcome = worker.run(&entry, &mut queue);
    let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
        panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
    };
    // The completion attests exactly that filing, on the
    // gate tree it carries, with a GO on that tree.
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let completion = collect_completion(
        (*filing).clone(),
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    // The spawn record the collect reads for the dwell: the
    // local entry is what collect sees (run wrote the queue's
    // copy, not this one).
    let mut spawn = SpawnRecord::new_muse("run-1", "/srv/handover/run-1.json", "/srv/work/run-1");
    spawn.started_at = (now_unix() - 5).to_string();
    entry.spawn_record = Some(spawn);
    match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::ReadyToFile {
            filing: collected, ..
        } => assert_eq!(*collected, *filing),
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
    // Collect alone records nothing: the run timings record
    // once, when the spawn clears in `route_collected_outcome`
    // — the once-per-run sequence is pinned at the pipeline
    // level (`collect_records_one_worker_run_across_capped_cycles`).
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "collect alone must not record the run"
    );
    assert!(
        metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none(),
        "collect alone must not record the dwell"
    );
    // The live Completed run did spawn: the spawn step
    // recorded once, from `run()`.
    let spawn = metrics.stage(STAGE_SPAWN).expect("spawn recorded");
    assert_eq!(spawn.count, 1);
}

#[test]
fn collect_escalates_when_the_checked_pin_moved() {
    // The agent checked one expanded identity at the
    // freeze and carried it on the completion's filing;
    // by collect the source expanded to another identity
    // while the gate tree key (which drops `_link` and
    // `_service:*`) stood still. The daemon's captured pin
    // names a tree nobody checked: collect escalates on
    // the pin instead of filing it.
    let _clock = pin_collect_round_trip_clock();
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let WorkerOutcome::ReadyToFile { filing, .. } = worker.run(&entry, &mut queue) else {
        panic!("expected run() to reach ReadyToFile");
    };
    assert!(
        filing.identity.gitea_head_sha.is_some(),
        "the run filing carries the captured pin"
    );
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    // The completion's checked identity is not the one
    // the daemon captures now: the expansion moved in the
    // window, the tree key did not.
    let mut checked = (*filing).clone();
    checked.identity.gitea_head_sha = Some("e".repeat(40));
    let mut completion = collect_completion(
        checked,
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    // The gate stamp judged the identity the daemon still
    // captures; only the freeze pin moved, so the pin leg
    // is the one that escalates.
    completion.identity.gitea_head_sha = filing.identity.gitea_head_sha.clone();
    match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("gitea_head_sha"),
                "collect must escalate on the moved pin: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn collect_escalates_when_stamp_identity_moved_before_freeze() {
    // Retarget between gate stamp and freeze: the stamp
    // judged one expanded identity, the freeze capture and
    // the daemon capture both take the moved identity and
    // agree, and the tree key stands still. Collect must
    // escalate on the stamp identity, never file the moved
    // tree on agreeing freeze/daemon pins.
    let _clock = pin_collect_round_trip_clock();
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let WorkerOutcome::ReadyToFile { filing, .. } = worker.run(&entry, &mut queue) else {
        panic!("expected run() to reach ReadyToFile");
    };
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let mut completion = collect_completion(
        (*filing).clone(),
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    completion.identity.gitea_head_sha = Some("e".repeat(40));
    match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("gate stamp"),
                "collect must escalate on the moved stamp identity: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn collect_escalates_without_stamp_identity() {
    // Legacy completion: no stamp identity, unknown
    // provenance. The freeze pin agreeing with the daemon
    // capture proves nothing about the gate-time expansion.
    let _clock = pin_collect_round_trip_clock();
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let WorkerOutcome::ReadyToFile { filing, .. } = worker.run(&entry, &mut queue) else {
        panic!("expected run() to reach ReadyToFile");
    };
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let mut completion = collect_completion(
        (*filing).clone(),
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    completion.identity.gitea_head_sha = None;
    match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("gate stamp"),
                "collect must escalate on missing stamp identity: {reason}"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn run_planned_records_no_spawn() {
    // A Planned execution never spawns a machine, so the
    // spawn step records nothing — the same rule as a
    // Completed execution in dry-run, which downgrades to
    // Planned without a spawn.
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    let dry = DryRun::new(true);
    let executor = DryRunExecutor;
    let metrics = Metrics::new();
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    match worker.run(&entry, &mut queue) {
        WorkerOutcome::Planned { .. } => {}
        other => panic!("expected Planned, got {other:?}"),
    }
    assert!(
        metrics.stage(STAGE_SPAWN).is_none(),
        "a Planned run must not record a spawn"
    );
}

pub(crate) fn factory_gateway() -> FakeObsGateway {
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.source_files = Ok(gate_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes_from_plan(),
    ));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("2.0"),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_branch_changes_from_plan(),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_devel_base_listing(&mut gateway);
    gateway
}

#[test]
fn collect_round_trips_a_completed_factory_run() {
    let _clock = pin_collect_round_trip_clock();
    let gateway = factory_gateway();
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // A Factory entry: the plan entry carries the version move
    // as its detail line, so the branch entry (the plan entry
    // verbatim) passes entry-needs-detail AND matches the plan
    // entry exactly - the gate stamps, and collect routes the
    // attested run to ReadyToFile.
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let run_outcome = worker.run(&entry, &mut queue);
    let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
        panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
    };
    assert!(
        filing.changes_entry.contains("Sun Dec 6 12:00:00 UTC 2026"),
        "the filing carries the shared fixed timestamp: {}",
        filing.changes_entry
    );
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let completion = collect_completion(
        (*filing).clone(),
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::ReadyToFile {
            filing: collected, ..
        } => assert_eq!(*collected, *filing),
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
}

/// The acpica-shaped handover, end to end with no LLM:
/// a valid Factory update whose branch listing is linked,
/// whose branch builds in `openSUSE_Tumbleweed` (x86_64)
/// and `openSUSE_Factory_ARM` (aarch64) under those branch
/// repository names, and whose subpackage name is also
/// claimed elsewhere (a foreign published row on a
/// non-colliding arch, and unrelated graph entries claiming
/// one debugsource subpackage) is collected, held for review, approved
/// through the decide queue API, and filed by the
/// submitter fake, with the SR id recorded on the entry.
/// Only external surfaces are faked (the OBS gateway, the
/// executor/grader attestation the collect harness already
/// fakes, and the pinned rpmcrab/spec-cleaner outcomes
/// that harness carries); every gate leg judges the
/// fixture evidence itself.
#[test]
fn collect_decide_file_acpica_shaped_factory_update() {
    let _clock = pin_collect_round_trip_clock();
    let branch = "home:scarabeus_iv:branches:foo-2.0";
    let mut gateway = factory_gateway();
    // Linked branch listing: the plain listing names
    // `_link` beside the expanded spec/changes/tarball the
    // gate stamps, and the expansion floats with the link
    // target, so the checked pin is the expanded srcmd5.
    let link = "<link project=\"devel:languages:python\" package=\"foo\"/>\n";
    let mut listing = gate_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes_from_plan(),
    );
    listing.insert("_link".to_string(), obs_content_md5(link));
    gateway.source_files = Ok(listing.clone());
    gateway.source_file_by_key.insert(
        (branch.to_string(), "foo".to_string(), "_link".to_string()),
        link.to_string(),
    );
    gateway.source_expansion_floats = true;
    // The proven expanded listing: the effective tree
    // without `_link`, judged for signing/source-binaries.
    let mut expanded = listing.clone();
    expanded.remove("_link");
    gateway
        .source_expanded_files_by_key
        .insert((branch.to_string(), "foo".to_string()), Some(expanded));
    // Branch build matrix under branch repository names:
    // Tumbleweed on x86_64, Factory_ARM on aarch64, both
    // settled succeeded. No `openSUSE_Factory` repository
    // exists in the branch project.
    gateway.build_results_by_key.insert(
        (branch.to_string(), "foo".to_string()),
        Ok(matrix_cells(
            branch,
            &[
                ("openSUSE_Tumbleweed", "x86_64", &[("foo", "succeeded")]),
                ("openSUSE_Factory_ARM", "aarch64", &[("foo", "succeeded")]),
            ],
        )),
    );
    // Candidate binaries: the main package and its two
    // subpackages, on both judged arches.
    gateway.candidate_binaries = Ok(CandidateBinaries {
        binaries: ["x86_64", "aarch64"]
            .into_iter()
            .flat_map(|arch| {
                ["foo", "libfoo1", "foo-tools"]
                    .into_iter()
                    .map(move |name| crate::duplicated_binaries::CandidateBinary {
                        name: name.to_string(),
                        arch: arch.to_string(),
                    })
            })
            .collect(),
        complete: true,
    });
    // Published rows in the target `standard` repository:
    // the candidate's own previous build on both arches,
    // plus a duplicate subpackage claim elsewhere — a
    // foreign source producing `libfoo1`/`foo-tools` on
    // arches this submission does not build, which shadow
    // nothing in the judged cells.
    let row = |name: &str, arch: &str, source: &str| PublishedBinaryRow {
        name: name.to_string(),
        arch: arch.to_string(),
        source: Some(source.to_string()),
    };
    gateway.published_binary_rows = Ok((
        vec![
            row("foo", "x86_64", "foo"),
            row("libfoo1", "x86_64", "foo"),
            row("foo-tools", "x86_64", "foo"),
            row("foo", "aarch64", "foo"),
            row("libfoo1", "aarch64", "foo"),
            row("foo-tools", "aarch64", "foo"),
            row("libfoo1", "ppc64le", "other-foo"),
            row("foo-tools", "s390x", "other-foo"),
        ],
        true,
    ));
    // Build graph: the target graph carries `foo` with its
    // subpackages, a consumer of `libfoo1`, and two unrelated
    // entries also claiming one debugsource; the
    // candidate entry is read from the branch repositories
    // that exist, never an `openSUSE_Factory` repository
    // the branch does not carry.
    let deps = |name: &str, dependencies: &[&str], subpackages: &[&str]| PackageDeps {
        name: name.to_string(),
        source: None,
        dependencies: dependencies.iter().map(|d| d.to_string()).collect(),
        subpackages: subpackages.iter().map(|d| d.to_string()).collect(),
    };
    let target_graph = || {
        vec![
            deps("foo", &["libbar"], &["foo", "libfoo1", "foo-tools"]),
            deps("bar", &["libfoo1"], &["bar"]),
            deps("other-foo", &[], &["other-foo", "libother-debugsource"]),
            deps("other-bar", &[], &["other-bar", "libother-debugsource"]),
            deps("libbar", &[], &["libbar"]),
        ]
    };
    let candidate_entry = || vec![deps("foo", &["libbar"], &["foo", "libfoo1", "foo-tools"])];
    for (project, repository, arch, package, entries) in [
        (
            "openSUSE:Factory",
            "standard",
            "x86_64",
            None,
            target_graph(),
        ),
        (
            "openSUSE:Factory",
            "standard",
            "aarch64",
            None,
            target_graph(),
        ),
        (
            "openSUSE:Factory:ARM",
            "standard",
            "aarch64",
            None,
            target_graph(),
        ),
        (
            branch,
            "openSUSE_Tumbleweed",
            "x86_64",
            Some("foo"),
            candidate_entry(),
        ),
        (
            branch,
            "openSUSE_Factory_ARM",
            "aarch64",
            Some("foo"),
            candidate_entry(),
        ),
    ] {
        gateway.build_dependencies_by_key.insert(
            (
                project.to_string(),
                repository.to_string(),
                arch.to_string(),
                package.map(str::to_string),
            ),
            Ok(entries),
        );
    }
    gateway.build_dependencies_by_key.insert(
        (
            branch.to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Err(GeectlError::new(
            ErrorKind::NotFound,
            "no openSUSE_Factory repository in the branch project",
        )),
    );
    // Soname surfaces: the candidate `libfoo1` in each
    // branch repository, judged against the shipped
    // previous build in each target project it lands in.
    for (project, repository, arch) in [
        (branch, "openSUSE_Tumbleweed", "x86_64"),
        (branch, "openSUSE_Factory_ARM", "aarch64"),
        ("openSUSE:Factory", "standard", "x86_64"),
        ("openSUSE:Factory:ARM", "standard", "aarch64"),
    ] {
        gateway.binary_abi_by_key.insert(
            (
                project.to_string(),
                "foo".to_string(),
                repository.to_string(),
            ),
            Ok(Some(vec![
                abi_binary("libfoo1", &["libfoo.so.1()(64bit)"], arch),
                abi_binary("foo", &[], arch),
                abi_binary("foo-tools", &[], arch),
            ])),
        );
    }
    // Installcheck cells under branch repository names,
    // each landing in its target project's `standard`
    // repository: Tumbleweed x86_64 into Factory, and
    // Factory_ARM aarch64 into Factory:ARM.
    let binary = |name: &str, arch: &str, evr: &str| crate::installcheck::BinaryPackage {
        name: name.to_string(),
        arch: arch.to_string(),
        evr: evr.to_string(),
        source: None,
        provides: if name == "libfoo1" {
            vec!["libfoo.so.1()(64bit)".to_string()]
        } else {
            Vec::new()
        },
        requires: if name == "foo" || name == "bar" {
            vec!["libfoo.so.1()(64bit)".to_string()]
        } else {
            Vec::new()
        },
        conflicts: Vec::new(),
        obsoletes: Vec::new(),
        files: vec![crate::installcheck::PackageFile {
            path: format!("/usr/bin/{name}"),
            is_dir: false,
            ghost: false,
            digest: Some(format!("digest-{name}-{evr}")),
            link_target: None,
            mode: Some("0100755".to_string()),
            owner: Some("root:root".to_string()),
        }],
    };
    let cell = |project: &str, repository: &str, arch: &str| crate::installcheck::RepoCell {
        project: project.to_string(),
        source_package: "foo".to_string(),
        repository: repository.to_string(),
        target_repository: "standard".to_string(),
        arch: arch.to_string(),
        complete: true,
        judged: true,
        target_identity: None,
        candidate: ["foo", "libfoo1", "foo-tools"]
            .into_iter()
            .map(|name| binary(name, arch, "2.0-1"))
            .collect(),
        target: ["foo", "libfoo1", "foo-tools", "bar"]
            .into_iter()
            .map(|name| binary(name, arch, "1.9-1"))
            .collect(),
    };
    gateway.merged_repo_cells = Some(Ok(vec![
        cell("openSUSE:Factory", "openSUSE_Tumbleweed", "x86_64"),
        cell("openSUSE:Factory:ARM", "openSUSE_Factory_ARM", "aarch64"),
    ]));
    gateway.file_submit = Ok(Some(("1400999".to_string(), Vec::new())));

    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_daemon_grader(&crate::test_support::CLEAN_GRADER);
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let run_outcome = worker.run(&entry, &mut queue);
    let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
        panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
    };
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let completion = collect_completion(
        (*filing).clone(),
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    let collected = match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::ReadyToFile {
            filing: collected, ..
        } => *collected,
        other => panic!("expected collect ReadyToFile, got {other:?}"),
    };
    assert_eq!(collected, *filing);
    // The installcheck reads were asked for the
    // branch-shape mappings, per cell: Tumbleweed x86_64
    // into Factory/standard, Factory_ARM aarch64 into
    // Factory:ARM/standard.
    let expected_mappings = vec![
        crate::installcheck::RepoCellMapping {
            candidate_repository: "openSUSE_Factory_ARM".to_string(),
            arch: "aarch64".to_string(),
            target_project: "openSUSE:Factory:ARM".to_string(),
            target_repository: "standard".to_string(),
        },
        crate::installcheck::RepoCellMapping {
            candidate_repository: "openSUSE_Tumbleweed".to_string(),
            arch: "x86_64".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            target_repository: "standard".to_string(),
        },
    ];
    assert_eq!(
        gateway
            .candidate_repo_cells_mappings
            .borrow()
            .last()
            .expect("candidate installcheck read"),
        &expected_mappings
    );
    assert_eq!(
        gateway
            .merged_repo_cells_mappings
            .borrow()
            .last()
            .expect("merged installcheck read"),
        &expected_mappings
    );
    // Held filing: the collected filing records on the
    // entry under the testing hold, nothing filed yet.
    // Routing records the daemon grader verdict bound
    // to the gate stamp; live filing requires it.
    let stamped = queue.find("foo").expect("stamped entry").clone();
    queue
        .record_daemon_ocr_verdict(
            "foo",
            "",
            crate::test_support::daemon_go_verdict(&stamped),
            &collected.tree,
            &dry,
        )
        .expect("record daemon verdict");
    queue
        .record_pending_filing("foo", collected.clone(), &dry)
        .expect("record held filing");
    queue
        .mark_testing_for("foo", "", &dry)
        .expect("mark testing");
    let held = queue.find("foo").expect("held entry");
    assert_eq!(held.pending_filing.as_ref(), Some(&collected));
    assert!(held.testing, "held filing carries the testing hold");
    assert!(held.sr_id.is_none(), "nothing filed before decide");
    assert!(gateway.file_submit_payloads.borrow().is_empty());
    // Decide approve through the queue API, bound to the
    // held filing's review fingerprint.
    let fingerprint = held
        .testing_review_fingerprint()
        .expect("held filing fingerprint");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &dry,
        )
        .expect("decide approve");
    assert!(
        queue.find("foo").expect("entry").testing_review_approved(),
        "decide approve records on the held filing"
    );
    // File through the submitter fake: the SR files, the
    // payload readback is the one submission, and the SR
    // id records on the entry.
    let config = crate::config::Config {
        daily_sr_cap: Some(10),
        report_only: false,
        ..crate::config::Config::default()
    };
    let report = crate::submitter::run_submitter(&mut queue, &gateway, &config, None, &dry, true)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 1, "{report:?}");
    assert_eq!(report.direct_held, 0, "{report:?}");
    assert_eq!(report.outcomes.len(), 1, "{report:?}");
    assert_eq!(report.outcomes[0].outcome, "filed", "{report:?}");
    assert_eq!(
        gateway.file_submit_payloads.borrow().len(),
        1,
        "exactly one SR submission"
    );
    let filed = queue.find("foo").expect("filed entry");
    assert_eq!(filed.status, "done");
    assert_eq!(filed.sr_id.as_deref(), Some("1400999"));
    assert!(filed.pending_filing.is_none());
}

#[test]
fn collect_go_with_nits_files() {
    let _clock = pin_collect_round_trip_clock();
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.source_files = Ok(gate_tree_files_for(
        &changelog_spec("2.0"),
        &changelog_branch_changes_from_plan(),
    ));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("2.0"),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_branch_changes_from_plan(),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.spec".to_string(),
        ),
        changelog_spec("1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            "foo".to_string(),
            "foo.changes".to_string(),
        ),
        changelog_target_changes(),
    );
    can_devel_base_listing(&mut gateway);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry)
        .with_daemon_grader(&crate::test_support::NITS_GRADER);
    let entry = entry("foo");
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let run_outcome = worker.run(&entry, &mut queue);
    let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
        panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
    };
    // A daemon GO carrying only nits is still a GO: collect
    // files it with the daemon verdict attached (the waiver,
    // if one is needed, is the submitter's `ocr_nits_waived`
    // check — collect does not hold a GO for its nits). The
    // worker's attested nits verdict is not what files.
    assert!(
        filing.changes_entry.contains("Sun Dec 6 12:00:00 UTC 2026"),
        "the filing carries the shared fixed timestamp: {}",
        filing.changes_entry
    );
    let verdict = OcrVerdict::go_with_nits(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
        vec![OcrFinding {
            file: "foo.spec".to_string(),
            line: 3,
            evidence: "trailing whitespace".to_string(),
            grade: OcrGrade::Nit,
        }],
    )
    .unwrap();
    let completion = collect_completion(
        (*filing).clone(),
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::ReadyToFile {
            filing: collected,
            ocr_verdict,
            ..
        } => {
            assert_eq!(*collected, *filing);
            assert_eq!(ocr_verdict.kind(), OcrVerdictKind::Go);
            assert_eq!(ocr_verdict.findings().len(), 1);
            assert_eq!(ocr_verdict.findings()[0].grade, OcrGrade::Nit);
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
}

#[test]
fn collect_rejects_a_tampered_filing() {
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    let mut queue = test_queue();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let run_outcome = worker.run(&entry, &mut queue);
    let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
        panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
    };
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let mut tampered = filing.clone();
    tampered.description = "a different description".to_string();
    let completion = collect_completion(
        *tampered,
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    match worker.collect(&entry, &mut queue, &completion) {
        WorkerOutcome::Escalated { reason, .. } => {
            assert!(
                reason.contains("disagrees with the rebuilt filing on description"),
                "collect must escalate when the rebuilt filing disagrees on description"
            );
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

fn muse_completion() -> MuseCompletion {
    MuseCompletion {
        run_id: "muse-run-1".to_string(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "abc123".to_string(),
        identity: Default::default(),
        branch_project: "home:scarabeus_iv".to_string(),
        pending_filing: None,
        verdict: None,
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1_797_069_509,
        finished_at: 1_797_069_600,
        model: None,
        rpmcrab_metrics: None,
        rpmcrab_tool: None,
        log_tail: vec!["done".to_string()],
    }
}

fn muse_completion_json() -> serde_json::Value {
    serde_json::json!({
        "run_id": "muse-run-1",
        "package": "foo",
        "steps": {"branch": true, "bump": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
        "gate_stamp_tree": "abc123",
        "gate_stamp_source_revs": {},
        "gate_stamp_gitea_head_sha": null,
        "branch_project": "home:scarabeus_iv",
        "pending_filing": null,
        "verdict": null,
        "tokens_input": null,
        "tokens_cache_read": null,
        "tokens_cache_write": null,
        "tokens_out": null,
        "started_at": 1797069509,
        "finished_at": 1797069600,
        "model": null,
        "rpmcrab_metrics": null,
        "rpmcrab_tool": null,
        "log_tail": ["done"]
    })
}

#[test]
fn check_branch_project_escalates_a_mismatch_and_passes_a_match() {
    // The one branch-project check: a completion from another
    // branch project than the plan escalates with the plan
    // value in the reason, and a matching one passes. Both
    // collect arms read this, so an arm that re-spelled the
    // comparison breaks the shared behaviour here.
    let gateway = gateway_for_foo("1.9", false);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let entry = entry("foo");
    let completion = muse_completion();
    assert!(
        worker
            .check_branch_project(&entry, &completion, Some("home:scarabeus_iv"))
            .is_none()
    );
    assert!(
        worker
            .check_branch_project(&entry, &completion, None)
            .is_some()
    );
    match worker.check_branch_project(&entry, &completion, Some("home:other:branches:foo")) {
        Some(WorkerOutcome::Escalated { reason, handoff }) => {
            assert_eq!(
                reason,
                "completion branch_project home:scarabeus_iv does not match the plan's home:other:branches:foo"
            );
            assert!(handoff.is_some());
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn muse_proof_failure_and_merge_agree_across_cases() {
    // The one proof gate: proven ⟺ merge is ReadyToFile or
    // Escalated-with-verdict; every failure kind maps to the
    // merge outcome the audit names, and the reasons are the
    // shared helpers' output — a re-spelled gate or reason in
    // either reader breaks this. The proven cases use a
    // delegate-graded verdict: the grader binding is the
    // check that the verdict came from the review agent for
    // this run, so a GO graded by anyone else escalates
    // (pinned below).
    let go = OcrVerdict::go(
        "abc123".to_string(),
        muse_delegate_grader(&muse_completion().run_id),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("GO builds");
    let completion = muse_completion();
    // Proven GO on the exact tree.
    assert_eq!(muse_completion_proof_failure(&completion, Some(&go)), None);
    assert!(muse_completion_proven(&completion, Some(&go)));
    match merge_muse_verdict(&completion, Some(&go)) {
        MuseVerdictMerge::ReadyToFile { verdict } => assert_eq!(verdict, go),
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
    // NO-GO on the exact tree: proven, but escalates with the verdict.
    let no_go = OcrVerdict::no_go(
        "abc123".to_string(),
        muse_delegate_grader(&completion.run_id),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
        vec![OcrFinding {
            file: "src/foo.rs".to_string(),
            line: 12,
            evidence: "drops the check".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .expect("NO-GO with a low builds");
    assert_eq!(
        muse_completion_proof_failure(&completion, Some(&no_go)),
        None
    );
    assert!(muse_completion_proven(&completion, Some(&no_go)));
    match merge_muse_verdict(&completion, Some(&no_go)) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert_eq!(reason, no_go_reason(&no_go));
            assert_eq!(verdict, Some(no_go.clone()));
        }
        other => panic!("expected Escalated with verdict, got {other:?}"),
    }
    // Proven GO, but the grader is not the delegate for
    // this run: the merge escalates without a verdict — a
    // worker forging a GO with a free-form grader cannot
    // file on it.
    let unbound = OcrVerdict::go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("GO builds");
    assert_eq!(
        muse_completion_proof_failure(&completion, Some(&unbound)),
        None
    );
    assert!(muse_completion_proven(&completion, Some(&unbound)));
    match merge_muse_verdict(&completion, Some(&unbound)) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert_eq!(
                reason,
                "verdict grader ocr-run-1 is not the OCR delegate for this run"
            );
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    // Own verdict.
    let mut own = muse_completion();
    own.verdict = Some(go.clone());
    assert_eq!(
        muse_completion_proof_failure(&own, Some(&go)),
        Some(MuseProofFailure::OwnVerdict)
    );
    assert!(!muse_completion_proven(&own, Some(&go)));
    match merge_muse_verdict(&own, Some(&go)) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert_eq!(reason, "completion carries its own verdict");
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    // Unattested steps.
    let mut partial = muse_completion();
    partial.steps.branch = false;
    assert_eq!(
        muse_completion_proof_failure(&partial, Some(&go)),
        Some(MuseProofFailure::UnattestedSteps)
    );
    assert!(!muse_completion_proven(&partial, Some(&go)));
    match merge_muse_verdict(&partial, Some(&go)) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert_eq!(reason, "completion does not attest all five steps");
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    // Missing sidecar: parked.
    assert_eq!(
        muse_completion_proof_failure(&completion, None),
        Some(MuseProofFailure::MissingSidecar)
    );
    assert!(!muse_completion_proven(&completion, None));
    assert_eq!(
        merge_muse_verdict(&completion, None),
        MuseVerdictMerge::Parked
    );
    // Tree mismatch.
    let other_tree = OcrVerdict::go(
        "def456".to_string(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("GO builds");
    assert_eq!(
        muse_completion_proof_failure(&completion, Some(&other_tree)),
        Some(MuseProofFailure::TreeMismatch)
    );
    assert!(!muse_completion_proven(&completion, Some(&other_tree)));
    match merge_muse_verdict(&completion, Some(&other_tree)) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert_eq!(
                reason,
                tree_mismatch_reason(&other_tree, &completion.gate_stamp_tree)
            );
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn muse_completion_shape_parses_and_round_trips() {
    let value = muse_completion_json();
    let completion: MuseCompletion =
        serde_json::from_value(value.clone()).expect("Muse-shaped completion parses");
    assert_eq!(completion, muse_completion());
    let back: serde_json::Value = serde_json::to_value(&completion).expect("completion serializes");
    assert_eq!(back, value);
}

#[test]
fn stable_merge_escalation_reason_strips_worker_controlled_values() {
    // The handoff fingerprint is step + reason: a merge reason
    // embedding the worker's grader or tree is a fresh
    // fingerprint every cycle, so the per-fingerprint respawn
    // cap never trips. The two worker-controlled reasons map
    // to fixed classes; the fixed-phrase reasons pass through.
    assert_eq!(
        stable_merge_escalation_reason(
            "verdict grader ocr-run-1 is not the expected grader for this run"
        ),
        "verdict grader is not the expected grader for this run"
    );
    // The Muse wording keeps its own class, so in-flight
    // Muse retry fingerprints keep matching.
    assert_eq!(
        stable_merge_escalation_reason(
            "verdict grader ocr-run-1 is not the OCR delegate for this run"
        ),
        "verdict grader is not the OCR delegate for this run"
    );
    assert_eq!(
        stable_merge_escalation_reason(
            "verdict grades tree abc123 but the completion's gate_stamp_tree is def456"
        ),
        "verdict grades a different tree than the completion"
    );
    assert_eq!(
        stable_merge_escalation_reason("completion carries its own verdict"),
        "completion carries its own verdict"
    );
    // The five-step reason (cleaning is daemon-side now)
    // keeps the pre-existing six-step fingerprint class.
    assert_eq!(
        stable_merge_escalation_reason("completion does not attest all five steps"),
        "completion does not attest all six steps"
    );
    assert_eq!(
        stable_merge_escalation_reason("completion does not attest all six steps"),
        "completion does not attest all six steps"
    );
}

#[test]
fn merge_escalation_reasons_keep_their_stable_fingerprints() {
    // The fingerprint contract, end to end: every reason the
    // merge can escalate without a verdict maps to the same
    // stable class it always had, so an upgrade that rewords
    // a reason breaks this test instead of silently changing
    // the fingerprint in-flight runs retry against. The
    // classes are the pre-existing ones — the Muse grader
    // class keeps the `the OCR delegate` wording, the
    // generic one `the expected grader` — and the mapping
    // is exact: a label the merge does not know passes
    // through unchanged rather than reclassifying. The NO-GO
    // reason is deliberately absent here: it carries a
    // verdict, so it never reaches this mapping — its
    // fingerprint is the tree-based ocr-review one.
    let completion = muse_completion();
    let go = OcrVerdict::go(
        "abc123".to_string(),
        muse_delegate_grader(&completion.run_id),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("GO builds");
    let stable_for = |merge: MuseVerdictMerge| -> String {
        match merge {
            MuseVerdictMerge::Escalated {
                reason,
                verdict: None,
            } => stable_merge_escalation_reason(&reason),
            other => panic!("expected Escalated without verdict, got {other:?}"),
        }
    };
    // Own verdict.
    let mut own = completion.clone();
    own.verdict = Some(go.clone());
    assert_eq!(
        stable_for(merge_muse_verdict(&own, Some(&go))),
        "completion carries its own verdict"
    );
    // Unattested steps.
    let mut partial = completion.clone();
    partial.steps.branch = false;
    assert_eq!(
        stable_for(merge_muse_verdict(&partial, Some(&go))),
        "completion does not attest all six steps"
    );
    // Tree mismatch.
    let other_tree = OcrVerdict::go(
        "def456".to_string(),
        muse_delegate_grader(&completion.run_id),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("GO builds");
    assert_eq!(
        stable_for(merge_muse_verdict(&completion, Some(&other_tree))),
        "verdict grades a different tree than the completion"
    );
    // Muse grader mismatch: the pre-existing class.
    let unbound = OcrVerdict::go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("GO builds");
    assert_eq!(
        stable_for(merge_muse_verdict(&completion, Some(&unbound))),
        "verdict grader is not the OCR delegate for this run"
    );
    // External grader mismatch: the generic class.
    let external_unbound = OcrVerdict::go(
        "abc123".to_string(),
        "someone-else:run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("GO builds");
    assert_eq!(
        stable_for(merge_handover_verdict(
            &completion,
            Some(&external_unbound),
            "skill-changes-review:muse-run-1",
            "the expected grader",
        )),
        "verdict grader is not the expected grader for this run"
    );
    // The pipeline-produced fixed phrases keep their classes.
    assert_eq!(
        stable_merge_escalation_reason(
            "handover file carries no expected grader for the external run"
        ),
        "handover file carries no expected grader for the external run"
    );
    assert_eq!(
        stable_merge_escalation_reason("handover file names a grader for another run"),
        "handover file names a grader for another run"
    );
    assert_eq!(
        stable_merge_escalation_reason("backend opencode has no handover grader binding"),
        "backend has no handover grader binding"
    );
    // A label the merge does not know passes through
    // unchanged: the enumeration above is the guard, not a
    // silent reclassification.
    assert_eq!(
        stable_merge_escalation_reason(
            "verdict grader ocr-run-1 is not the Muse delegate for this run"
        ),
        "verdict grader ocr-run-1 is not the Muse delegate for this run"
    );
}

#[test]
fn muse_completion_old_tokens_in_name_fails_the_read() {
    // The `tokens_in` field name is an unknown field, so a
    // completion carrying it fails the read instead of
    // silently dropping
    // the metered input tokens.
    let mut value = muse_completion_json();
    let tokens = value
        .as_object_mut()
        .expect("completion JSON is an object")
        .remove("tokens_input")
        .expect("tokens_input present");
    value
        .as_object_mut()
        .expect("completion JSON is an object")
        .insert("tokens_in".to_string(), tokens);
    let err = serde_json::from_value::<MuseCompletion>(value).unwrap_err();
    assert!(
        err.to_string().contains("unknown field `tokens_in`"),
        "unexpected error: {err}"
    );
}

#[test]
fn muse_completion_mistyped_optional_field_fails_the_read() {
    // Without deny_unknown_fields a typo in an optional field
    // silently drops it to None; the shared shape fails the
    // read instead — a mistyped `tokens_cache_read` must not
    // read as unreported cache.
    let mut value = muse_completion_json();
    let tokens = value
        .as_object_mut()
        .expect("completion JSON is an object")
        .remove("tokens_cache_read")
        .expect("tokens_cache_read present");
    value
        .as_object_mut()
        .expect("completion JSON is an object")
        .insert("tokens_cache_reed".to_string(), tokens);
    let err = serde_json::from_value::<MuseCompletion>(value).unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown field `tokens_cache_reed`"),
        "unexpected error: {err}"
    );
}

#[test]
fn muse_completion_validates_through_the_shared_validate_for() {
    // validate_for takes the shared shape: a Muse completion
    // validates against its spawn and entry like an opencode
    // one, with no second validation spelling.
    let spawn = SpawnRecord::new_muse("muse-run-1", "/tmp/handover.json", "/tmp/work");
    muse_completion()
        .validate_for(&spawn, &entry("foo"))
        .expect("Muse completion validates");
    let mut wrong_run = muse_completion();
    wrong_run.run_id = "other-run".to_string();
    assert!(wrong_run.validate_for(&spawn, &entry("foo")).is_err());
}

#[test]
fn external_completion_accepts_metered_tokens_and_model() {
    // An external watcher meters its own usage: a completion
    // carrying real token counts and a model validates, and
    // the same completion still fails the Muse validation —
    // the metered/unmetered line is the backend's, not the
    // shape's.
    let spawn = SpawnRecord::new_external("muse-run-1", "/tmp/handover.json", "/tmp/work");
    let mut completion = muse_completion();
    completion.gate_stamp_tree = "a".repeat(64);
    completion.tokens_input = Some(1_000);
    completion.tokens_cache_read = Some(500);
    completion.tokens_cache_write = Some(100);
    completion.tokens_out = Some(200);
    completion.model = Some("opencode-model".to_string());
    validate_external_completion(&completion, &spawn, &entry("foo"))
        .expect("external completion with metered usage validates");
    let muse_spawn = SpawnRecord::new_muse("muse-run-1", "/tmp/handover.json", "/tmp/work");
    assert!(validate_muse_completion(&completion, &muse_spawn, &entry("foo")).is_err());
    // Tokens without a model cannot be priced, for either
    // backend: the shared rule refuses them.
    completion.model = None;
    assert!(validate_external_completion(&completion, &spawn, &entry("foo")).is_err());
}

#[test]
fn muse_completion_missing_verdict_sidecar_is_unproven() {
    assert!(!muse_completion_proven(&muse_completion(), None));
}

#[test]
fn muse_completion_matching_sidecar_is_proven() {
    assert!(muse_completion_proven(
        &muse_completion(),
        Some(&test_verdict())
    ));
}

#[test]
fn muse_completion_tree_mismatch_is_unproven() {
    let sidecar = OcrVerdict::go(
        "different-tree".to_string(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("grader names the OCR run");
    assert!(!muse_completion_proven(&muse_completion(), Some(&sidecar)));
}

#[test]
fn muse_completion_worker_verdict_is_unproven() {
    let mut completion = muse_completion();
    completion.verdict = Some(test_verdict());
    assert!(!muse_completion_proven(&completion, Some(&test_verdict())));
}

#[test]
fn muse_completion_unattested_step_is_unproven() {
    let mut completion = muse_completion();
    completion.steps.rpmcrab = false;
    assert!(!muse_completion_proven(&completion, Some(&test_verdict())));
}

#[test]
fn muse_completion_nogo_sidecar_is_proven_but_refuses() {
    // Proven means complete and consistent, not fileable: a
    // NO-GO sidecar with a matching tree proves the run and
    // refuses the filing — collect routes it to Escalated.
    let sidecar = OcrVerdict::no_go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
        vec![test_finding()],
    )
    .expect("NO-GO carries a low");
    assert!(muse_completion_proven(&muse_completion(), Some(&sidecar)));
    assert_eq!(sidecar.kind(), OcrVerdictKind::NoGo);
}

fn muse_test_workdir() -> std::path::PathBuf {
    crate::test_support::test_tmp_fixture_dir("freshcrab-muse-m4").unwrap()
}

fn skill_tree() -> String {
    format!("abcdef012345{}", "ab".repeat(26))
}

#[test]
fn skill_verdict_changes_pass_parses_and_maps_to_go() {
    let parsed = parse_skill_verdict(
        "PASS — tree abcdef012345 — clean: no blockers found\n",
        "verdict.txt",
    )
    .expect("changes-review PASS parses");
    assert_eq!(parsed.kind(), SkillVerdictKind::Pass);
    assert_eq!(parsed.source(), SkillVerdictSource::ChangesReview);
    assert_eq!(parsed.named_key(), "abcdef012345");
    assert!(parsed.findings().is_empty());
    let verdict = parsed
        .to_ocr_verdict(&skill_tree(), "2026-12-14T18:00:00Z")
        .expect("PASS maps to Go");
    assert_eq!(verdict.kind(), OcrVerdictKind::Go);
    assert!(verdict.findings().is_empty());
    assert_eq!(verdict.grader(), "skill-changes-review");
    assert_eq!(verdict.tree(), skill_tree().as_str());
}

#[test]
fn skill_verdict_changes_block_carries_findings_to_nogo() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\n1. foo.spec:42 Version does not match the tarball; fix the Version line.\n2. The .changes entry claims a fix the diff does not make; rewrite the entry.\n3. The diff hunk in +++ b/foo.spec shows the rename; keep the old name.\n",
        "verdict.txt",
    )
    .expect("changes-review BLOCK parses");
    assert_eq!(parsed.kind(), SkillVerdictKind::Block);
    assert_eq!(parsed.findings().len(), 3);
    assert_eq!(parsed.findings()[0].file, "foo.spec");
    assert_eq!(parsed.findings()[0].line, 42);
    assert_eq!(parsed.findings()[0].grade, OcrGrade::Low);
    assert_eq!(parsed.findings()[1].file, "verdict.txt");
    assert_eq!(parsed.findings()[1].line, 3);
    assert_eq!(parsed.findings()[2].file, "verdict.txt");
    assert_eq!(parsed.findings()[2].line, 4);
    let verdict = parsed
        .to_ocr_verdict(&skill_tree(), "2026-12-14T18:00:00Z")
        .expect("BLOCK maps to NoGo");
    assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
    assert_eq!(verdict.findings().len(), 3);
    assert_eq!(verdict.grader(), "skill-changes-review");
}

#[test]
fn skill_verdict_incoming_fixable_maps_to_nogo() {
    let tree = skill_tree();
    let text = format!(
        "FIXABLE sr#123 key {tree}\nThe update to 3.1.0 is fine; two packaging points remain.\n\n- `foo.changes`: name the dropped `foo-fix-build.patch` and say it was merged upstream in 3.1.0.\n- foo.spec:12 ship `LICENSE` with `%license` instead of `%doc`.\n\nIt will be accepted, and the maintainer will make both changes in a follow-up.\n"
    );
    let parsed = parse_skill_verdict(&text, "verdict.txt").expect("incoming FIXABLE parses");
    assert_eq!(parsed.kind(), SkillVerdictKind::Fixable);
    assert_eq!(parsed.source(), SkillVerdictSource::IncomingReview);
    assert_eq!(parsed.named_key(), tree.as_str());
    assert_eq!(parsed.findings().len(), 2);
    assert_eq!(parsed.findings()[0].file, "verdict.txt");
    assert_eq!(parsed.findings()[0].line, 4);
    assert_eq!(parsed.findings()[1].file, "foo.spec");
    assert_eq!(parsed.findings()[1].line, 12);
    let verdict = parsed
        .to_ocr_verdict(&tree, "2026-12-14T18:00:00Z")
        .expect("FIXABLE maps to NoGo");
    assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
    assert_eq!(verdict.grader(), "skill-incoming-review");
}

#[test]
fn skill_verdict_incoming_pass_maps_to_go() {
    let tree = skill_tree();
    let text = format!(
        "PASS sr#123 key {tree}\nThe update to 2.4.1 looks good.\n\nIt will be accepted as is.\n"
    );
    let parsed = parse_skill_verdict(&text, "verdict.txt").expect("incoming PASS parses");
    assert_eq!(parsed.kind(), SkillVerdictKind::Pass);
    assert_eq!(parsed.source(), SkillVerdictSource::IncomingReview);
    assert!(parsed.findings().is_empty());
    let verdict = parsed
        .to_ocr_verdict(&tree, "2026-12-14T18:00:00Z")
        .expect("PASS maps to Go");
    assert_eq!(verdict.kind(), OcrVerdictKind::Go);
    assert_eq!(verdict.grader(), "skill-incoming-review");
}

#[test]
fn skill_verdict_wrong_tree_refused() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\n1. foo.spec:42 Fix the Version line.\n",
        "verdict.txt",
    )
    .expect("BLOCK parses");
    let other = "ff".repeat(32);
    let err = parsed
        .to_ocr_verdict(&other, "2026-12-14T18:00:00Z")
        .expect_err("another tree refused");
    assert!(err.contains("names tree"), "{err}");
}

#[test]
fn skill_verdict_pass_with_findings_refused() {
    let parsed = parse_skill_verdict(
        "PASS — tree abcdef012345 — clean\n1. foo.spec:42 Something is wrong.\n",
        "verdict.txt",
    )
    .expect("PASS with a blocker parses");
    let err = parsed
        .to_ocr_verdict(&skill_tree(), "2026-12-14T18:00:00Z")
        .expect_err("PASS with findings refused");
    assert!(err.contains("PASS"), "{err}");
}

#[test]
fn skill_verdict_block_without_findings_refused() {
    let parsed = parse_skill_verdict("BLOCK — tree abcdef012345\n", "verdict.txt")
        .expect("BLOCK without findings parses");
    assert!(parsed.findings().is_empty());
    let err = parsed
        .to_ocr_verdict(&skill_tree(), "2026-12-14T18:00:00Z")
        .expect_err("BLOCK without findings refused");
    assert!(err.contains("no findings"), "{err}");
}

#[test]
fn skill_verdict_no_key_refused() {
    let err = parse_skill_verdict("BLOCK something without a key\n", "verdict.txt")
        .expect_err("no key refused");
    assert!(err.contains("no tree key"), "{err}");
    // An uppercase prefix names no gate tree key: the key
    // is lowercase hex and the bind is case-sensitive.
    let err = parse_skill_verdict("BLOCK — tree ABCDEF012345\n", "verdict.txt")
        .expect_err("uppercase key refused");
    assert!(err.contains("no tree key"), "{err}");
}

#[test]
fn skill_verdict_unknown_kind_refused() {
    let err = parse_skill_verdict("MAYBE — tree abcdef012345\n", "verdict.txt")
        .expect_err("unknown kind refused");
    assert!(err.contains("no verdict"), "{err}");
}

#[test]
fn skill_verdict_fixable_without_findings_refused() {
    let tree = skill_tree();
    let text = format!(
        "FIXABLE sr#123 key {tree}\nThe update looks fine; one wording point remains.\n\nIt will be accepted once the wording is fixed.\n"
    );
    let parsed = parse_skill_verdict(&text, "verdict.txt").expect("prose-only FIXABLE parses");
    assert!(parsed.findings().is_empty());
    let err = parsed
        .to_ocr_verdict(&tree, "2026-12-14T18:00:00Z")
        .expect_err("FIXABLE without findings refused");
    assert!(err.contains("no findings"), "{err}");
}

#[test]
fn skill_verdict_intro_prose_is_not_carried() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\nThe change has one problem.\n\n1. foo.spec:42 Fix the Version line.\n",
        "verdict.txt",
    )
    .expect("BLOCK with intro prose parses");
    assert_eq!(parsed.findings().len(), 1);
    assert_eq!(parsed.findings()[0].file, "foo.spec");
    assert_eq!(parsed.findings()[0].line, 42);
}

#[test]
fn skill_verdict_backtick_path_locates() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\n1. See `foo.spec`:42 for the wrong Version.\n",
        "verdict.txt",
    )
    .expect("BLOCK with a backticked path parses");
    assert_eq!(parsed.findings().len(), 1);
    assert_eq!(parsed.findings()[0].file, "foo.spec");
    assert_eq!(parsed.findings()[0].line, 42);
}

#[test]
fn skill_verdict_url_is_not_located() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\n1. See https://src.opensuse.org/foo.spec:42 for the upstream file.\n",
        "verdict.txt",
    )
    .expect("BLOCK with a URL parses");
    assert_eq!(parsed.findings().len(), 1);
    assert_eq!(parsed.findings()[0].file, "verdict.txt");
    assert_eq!(parsed.findings()[0].line, 2);
}

#[test]
fn skill_verdict_short_key_refused() {
    let err = parse_skill_verdict(
        "BLOCK — tree abcdef01234\n1. foo.spec:42 Fix the Version line.\n",
        "verdict.txt",
    )
    .expect_err("an 11-hex key refused");
    assert!(err.contains("no tree key"), "{err}");
}

#[test]
fn skill_verdict_evidence_is_capped() {
    let long = "word ".repeat(500);
    let text = format!("BLOCK — tree abcdef012345\n1. foo.spec:42 {long}\n");
    let parsed =
        parse_skill_verdict(&text, "verdict.txt").expect("BLOCK with long evidence parses");
    assert_eq!(parsed.findings().len(), 1);
    let evidence = &parsed.findings()[0].evidence;
    assert!(evidence.ends_with("…[truncated]"), "{evidence}");
    assert_eq!(
        evidence.chars().count(),
        SKILL_FINDING_EVIDENCE_CAP + "…[truncated]".chars().count()
    );
}

#[test]
fn skill_verdict_star_bullet_is_an_item() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\n* foo.spec:42 Fix the Version line.\n",
        "verdict.txt",
    )
    .expect("BLOCK with a star bullet parses");
    assert_eq!(parsed.findings().len(), 1);
    assert_eq!(parsed.findings()[0].file, "foo.spec");
    assert_eq!(parsed.findings()[0].line, 42);
}

#[test]
fn skill_verdict_paren_numbering_is_an_item() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\n1) foo.spec:42 Fix the Version line.\n",
        "verdict.txt",
    )
    .expect("BLOCK with paren numbering parses");
    assert_eq!(parsed.findings().len(), 1);
    assert_eq!(parsed.findings()[0].file, "foo.spec");
    assert_eq!(parsed.findings()[0].line, 42);
}

#[test]
fn skill_verdict_wrapped_item_joins() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\n1. foo.spec:42 Version does not match\nthe tarball; fix the Version line.\n",
        "verdict.txt",
    )
    .expect("BLOCK with a wrapped item parses");
    assert_eq!(parsed.findings().len(), 1);
    assert_eq!(parsed.findings()[0].file, "foo.spec");
    assert_eq!(parsed.findings()[0].line, 42);
    assert!(
        parsed.findings()[0]
            .evidence
            .contains("does not match the tarball")
    );
}

#[test]
fn skill_verdict_hunk_line_stays_in_its_item() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\n1. foo.spec:42 Version is wrong; fix it.\n- Version: 1.0\n+ Version: 2.0\n",
        "verdict.txt",
    )
    .expect("BLOCK with a hunk parses");
    assert_eq!(parsed.findings().len(), 1);
    assert_eq!(parsed.findings()[0].file, "foo.spec");
    assert_eq!(parsed.findings()[0].line, 42);
    assert!(parsed.findings()[0].evidence.contains("Version: 2.0"));
}

#[test]
fn skill_verdict_date_token_is_not_located() {
    let parsed = parse_skill_verdict(
        "BLOCK — tree abcdef012345\n1. On 10/12:30 the build broke; foo.spec:42 is the cause.\n",
        "verdict.txt",
    )
    .expect("BLOCK with a date token parses");
    assert_eq!(parsed.findings().len(), 1);
    assert_eq!(parsed.findings()[0].file, "foo.spec");
    assert_eq!(parsed.findings()[0].line, 42);
}

fn muse_go_verdict_json() -> &'static str {
    r#"{"verdict": "Go", "findings": [], "tree": "abc123", "grader": "muse-ocr-delegate:muse-run-1", "model": null, "at": "2026-12-13T08:00:00Z"}"#
}

fn muse_nogo_verdict_json() -> &'static str {
    r#"{"verdict": "NoGo", "findings": [{"file": "foo.spec", "line": 42, "evidence": "version downgrade", "grade": "Low"}], "tree": "abc123", "grader": "muse-ocr-delegate:muse-run-1", "model": null, "at": "2026-12-13T08:00:00Z"}"#
}

fn muse_nogo_sidecar() -> OcrVerdict {
    OcrVerdict::no_go(
        "abc123".to_string(),
        "muse-ocr-delegate:muse-run-1".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
        vec![test_finding()],
    )
    .expect("NO-GO carries a low")
}

fn write_muse_run_files(
    dir: &std::path::Path,
    completion: &MuseCompletion,
    verdict_json: Option<&str>,
) {
    let completion_json = serde_json::to_string(completion).expect("completion serializes");
    std::fs::write(dir.join("completion.json"), completion_json).unwrap();
    if let Some(verdict) = verdict_json {
        std::fs::write(dir.join("verdict.json"), verdict).unwrap();
    }
}

#[test]
fn muse_delegate_verdict_merges_from_files() {
    // The delegate's output shape, read back through the
    // real readers: a verdict.json in OcrVerdictShape form
    // merges with the completion into a fileable pair.
    let dir = muse_test_workdir();
    write_muse_run_files(&dir, &muse_completion(), Some(muse_go_verdict_json()));
    let completion = MuseCompletion::read_from(&dir).expect("completion reads");
    assert_eq!(completion, muse_completion());
    let sidecar = read_verdict_sidecar(&dir)
        .expect("sidecar reads")
        .expect("sidecar present");
    assert_eq!(sidecar.tree(), "abc123");
    assert_eq!(sidecar.grader(), "muse-ocr-delegate:muse-run-1");
    match merge_muse_verdict(&completion, Some(&sidecar)) {
        MuseVerdictMerge::ReadyToFile { verdict } => {
            assert_eq!(verdict, sidecar);
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_verdict_sidecar_absent_parks() {
    let dir = muse_test_workdir();
    write_muse_run_files(&dir, &muse_completion(), None);
    let completion = MuseCompletion::read_from(&dir).expect("completion reads");
    assert_eq!(
        read_verdict_sidecar(&dir).expect("absent is not an error"),
        None
    );
    assert_eq!(
        merge_muse_verdict(&completion, None),
        MuseVerdictMerge::Parked
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_verdict_sidecar_contradictory_fails_closed() {
    // A GO carrying a low is contradictory: the validated
    // constructors refuse it at the read, never later.
    let dir = muse_test_workdir();
    write_muse_run_files(
        &dir,
        &muse_completion(),
        Some(
            r#"{"verdict": "Go", "findings": [{"file": "foo.spec", "line": 42, "evidence": "x", "grade": "Low"}], "tree": "abc123", "grader": "muse-ocr-delegate:muse-run-1", "model": null, "at": "2026-12-13T08:00:00Z"}"#,
        ),
    );
    let err = read_verdict_sidecar(&dir).unwrap_err();
    assert!(
        err.contains("GO verdict carries no lows"),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn muse_verdict_sidecar_symlink_refused() {
    let dir = muse_test_workdir();
    let outside = muse_test_workdir();
    std::fs::write(outside.join("verdict.json"), muse_go_verdict_json()).unwrap();
    std::os::unix::fs::symlink(outside.join("verdict.json"), dir.join("verdict.json")).unwrap();
    let err = read_verdict_sidecar(&dir).unwrap_err();
    assert!(
        err.contains("not a regular file"),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn muse_completion_read_rejects_oversized() {
    let dir = muse_test_workdir();
    std::fs::write(dir.join("completion.json"), "x".repeat(1_048_577)).unwrap();
    let err = MuseCompletion::read_from(&dir).unwrap_err();
    assert!(err.contains("over the"), "unexpected error: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_merge_nogo_escalates_with_verdict_attached() {
    let sidecar = muse_nogo_sidecar();
    match merge_muse_verdict(&muse_completion(), Some(&sidecar)) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert!(
                reason.contains("OCR NO-GO on tree abc123"),
                "unexpected reason: {reason}"
            );
            assert_eq!(verdict, Some(sidecar.clone()));
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    // The attached verdict builds the ocr-review handoff:
    // the fingerprint names the tree, the evidence carries
    // the low finding, so the re-spawned agent receives it.
    let handoff = ocr_no_go_handoff(&entry("foo"), &sidecar, "home:scarabeus_iv");
    assert_eq!(handoff.fingerprint, "ocr-review:abc123");
    assert_eq!(handoff.step, "ocr-review");
    assert!(
        handoff.evidence.contains("- Update to 2.0."),
        "evidence: {}",
        handoff.evidence
    );
}

#[test]
fn muse_merge_nogo_verdict_json_merges_from_files() {
    let dir = muse_test_workdir();
    write_muse_run_files(&dir, &muse_completion(), Some(muse_nogo_verdict_json()));
    let completion = MuseCompletion::read_from(&dir).expect("completion reads");
    let sidecar = read_verdict_sidecar(&dir)
        .expect("sidecar reads")
        .expect("sidecar present");
    match merge_muse_verdict(&completion, Some(&sidecar)) {
        MuseVerdictMerge::Escalated { verdict, .. } => {
            assert_eq!(verdict, Some(sidecar));
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_merge_tree_mismatch_escalates_without_verdict() {
    let sidecar = OcrVerdict::go(
        "different-tree".to_string(),
        "muse-ocr-delegate:muse-run-1".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
    )
    .expect("grader names the OCR run");
    match merge_muse_verdict(&muse_completion(), Some(&sidecar)) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert!(
                reason.contains("verdict grades tree different-tree"),
                "unexpected reason: {reason}"
            );
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn muse_merge_worker_verdict_escalates() {
    let mut completion = muse_completion();
    completion.verdict = Some(test_verdict());
    match merge_muse_verdict(&completion, Some(&test_verdict())) {
        MuseVerdictMerge::Escalated { verdict, .. } => {
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn muse_merge_unattested_steps_escalate() {
    let mut completion = muse_completion();
    completion.steps.rpmcrab = false;
    match merge_muse_verdict(&completion, Some(&test_verdict())) {
        MuseVerdictMerge::Escalated { verdict, .. } => {
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

const MUSE_GATE_TREE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A Muse completion that passes `validate_for`: the fixture
/// tree is a real 64-hex gate key, the branch project a valid
/// OBS name.
fn muse_valid_completion() -> MuseCompletion {
    let mut completion = muse_completion();
    completion.gate_stamp_tree = MUSE_GATE_TREE.to_string();
    completion
}

fn muse_spawn() -> SpawnRecord {
    SpawnRecord::new_muse(
        "muse-run-1",
        "/srv/handover/muse-run-1.json",
        "/srv/work/muse-run-1",
    )
}

#[test]
fn validate_muse_completion_accepts_a_well_formed_pair() {
    assert!(
        validate_muse_completion(&muse_valid_completion(), &muse_spawn(), &entry("foo")).is_ok()
    );
}

#[test]
fn validate_muse_completion_rejects_a_wrong_run_id() {
    let completion = muse_valid_completion();
    let mut spawn = muse_spawn();
    spawn.run_id = "muse-run-2".to_string();
    let err = validate_muse_completion(&completion, &spawn, &entry("foo")).unwrap_err();
    assert!(err.contains("run id"), "{err}");
}

#[test]
fn validate_muse_completion_rejects_a_wrong_package() {
    let err = validate_muse_completion(&muse_valid_completion(), &muse_spawn(), &entry("bar"))
        .unwrap_err();
    assert!(err.contains("package"), "{err}");
}

#[test]
fn validate_muse_completion_rejects_an_empty_model() {
    // A reported model is rejected whatever it says — like
    // the tokens check, which rejects any `Some(_)` value:
    // an empty string is still a reported model, not an
    // absent one.
    for model in ["", "   "] {
        let mut completion = muse_valid_completion();
        completion.model = Some(model.to_string());
        let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
        assert!(err.contains("model"), "{err}");
    }
}

#[test]
fn validate_muse_completion_rejects_a_misshapen_tree() {
    for tree in [
        "abc123",
        &MUSE_GATE_TREE[..63],
        &MUSE_GATE_TREE.to_uppercase(),
        &format!("g{}", &MUSE_GATE_TREE[1..]),
    ] {
        let mut completion = muse_valid_completion();
        completion.gate_stamp_tree = tree.to_string();
        let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
        assert!(err.contains("gate_stamp_tree"), "{tree}: {err}");
    }
}

#[test]
fn validate_muse_completion_rejects_a_misshapen_branch_project() {
    for project in [
        "",
        "foo/bar",
        "home:scarabeus_iv; rm -rf /",
        "home:scarabeus_iv has space",
        "-leading-dash",
        "trailing\"quote",
    ] {
        let mut completion = muse_valid_completion();
        completion.branch_project = project.to_string();
        let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
        assert!(err.contains("branch_project"), "{project}: {err}");
    }
}

#[test]
fn validate_muse_completion_rejects_reported_tokens_and_model() {
    let mut completion = muse_valid_completion();
    completion.tokens_input = Some(1000);
    let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
    assert!(err.contains("metered tokens"), "{err}");
    let mut completion = muse_valid_completion();
    completion.model = Some("some-model".to_string());
    let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
    assert!(err.contains("model"), "{err}");
}

#[test]
fn validate_muse_completion_rejects_bad_timestamps_and_tail() {
    let mut completion = muse_valid_completion();
    completion.finished_at = completion.started_at - 1;
    let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
    assert!(err.contains("finished_at"), "{err}");
    let mut completion = muse_valid_completion();
    completion.log_tail = vec!["x".to_string(); 101];
    let err = validate_muse_completion(&completion, &muse_spawn(), &entry("foo")).unwrap_err();
    assert!(err.contains("log_tail"), "{err}");
}

#[test]
fn muse_completion_rejects_unknown_field() {
    let mut value = muse_completion_json();
    value["surprise"] = serde_json::json!(true);
    let parsed: Result<MuseCompletion, _> = serde_json::from_value(value);
    assert!(
        parsed.is_err(),
        "unknown field must fail the read: {parsed:?}"
    );
}

#[test]
fn muse_merge_unbound_grader_escalates() {
    // A GO on the completion's exact tree, graded by a
    // free-form grader instead of the delegate for this run:
    // the binding fails and the run escalates without a
    // verdict — a worker forging a GO cannot file on it.
    let sidecar = OcrVerdict::go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
    )
    .expect("grader names the OCR run");
    match merge_muse_verdict(&muse_completion(), Some(&sidecar)) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert!(reason.contains("grader"), "unexpected reason: {reason}");
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn muse_merge_cross_run_grader_escalates() {
    // The grader names another run's delegate: the verdict
    // was copied across runs, so it escalates.
    let sidecar = OcrVerdict::go(
        "abc123".to_string(),
        "muse-ocr-delegate:other-run".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
    )
    .expect("grader names the OCR run");
    match merge_muse_verdict(&muse_completion(), Some(&sidecar)) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert!(reason.contains("grader"), "unexpected reason: {reason}");
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn external_merge_accepts_the_configured_grader() {
    // A GO on the completion's exact tree, graded by the
    // review agent the handover file names: the merge binds
    // it and the run is ready to file. Any other grader —
    // including the Muse delegate's — escalates.
    let sidecar = OcrVerdict::go(
        "abc123".to_string(),
        "skill-changes-review:muse-run-1".to_string(),
        Some("review-model".to_string()),
        "2026-12-13T08:00:00Z".to_string(),
    )
    .expect("grader names the review agent");
    match merge_handover_verdict(
        &muse_completion(),
        Some(&sidecar),
        "skill-changes-review:muse-run-1",
        "the expected grader",
    ) {
        MuseVerdictMerge::ReadyToFile { verdict } => {
            assert_eq!(verdict.grader(), "skill-changes-review:muse-run-1");
        }
        other => panic!("expected ReadyToFile, got {other:?}"),
    }
    match merge_handover_verdict(
        &muse_completion(),
        Some(&sidecar),
        "muse-ocr-delegate:muse-run-1",
        "the expected grader",
    ) {
        MuseVerdictMerge::Escalated { reason, verdict } => {
            assert!(reason.contains("grader"), "unexpected reason: {reason}");
            assert_eq!(verdict, None);
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
}

#[test]
fn muse_completion_read_opt_absent_is_none() {
    let dir = muse_test_workdir();
    assert_eq!(MuseCompletion::read_from_opt(&dir).unwrap(), None);
    let err = MuseCompletion::read_from(&dir).unwrap_err();
    assert!(err.contains("No such file"), "unexpected error: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_completion_read_opt_present_parses() {
    let dir = muse_test_workdir();
    write_muse_run_files(&dir, &muse_completion(), None);
    assert_eq!(
        MuseCompletion::read_from_opt(&dir).unwrap(),
        Some(muse_completion())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_completion_to_completion_file_carries_the_pair() {
    let verdict = OcrVerdict::go(
        "abc123".to_string(),
        "muse-ocr-delegate:muse-run-1".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
    )
    .expect("grader names the OCR run");
    let converted = muse_completion().to_completion_file(verdict.clone());
    assert_eq!(converted.run_id, "muse-run-1");
    assert_eq!(converted.package, "foo");
    assert_eq!(converted.steps, CompletedSteps::all());
    assert_eq!(converted.gate_stamp_tree, "abc123");
    assert_eq!(converted.branch_project, "home:scarabeus_iv");
    assert_eq!(converted.verdict, Some(verdict.clone()));
    assert_eq!(converted.tokens_input, None);
    assert_eq!(converted.tokens_cache_read, None);
    assert_eq!(converted.tokens_cache_write, None);
    assert_eq!(converted.tokens_out, None);
    assert_eq!(converted.model, None);
    // The converter enforces the Muse invariant: a completion
    // carrying fabricated metering still converts to nulls —
    // the wired path validates first, but the converter must
    // not depend on it.
    let mut metered = muse_completion();
    metered.tokens_input = Some(1000);
    metered.tokens_cache_read = Some(200);
    metered.tokens_cache_write = Some(300);
    metered.tokens_out = Some(400);
    metered.model = Some("some-model".to_string());
    let converted = metered.to_completion_file(verdict.clone());
    assert_eq!(converted.verdict, Some(verdict));
    assert_eq!(converted.tokens_input, None);
    assert_eq!(converted.tokens_cache_read, None);
    assert_eq!(converted.tokens_cache_write, None);
    assert_eq!(converted.tokens_out, None);
    assert_eq!(converted.model, None);
}

#[test]
fn external_completion_to_completion_file_metered_keeps_the_metering() {
    // The mirror of the Muse invariant: an external
    // completion's metered tokens and model survive the
    // conversion, so the collect spend commit sees them.
    let verdict = OcrVerdict::go(
        "abc123".to_string(),
        "skill-changes-review:muse-run-1".to_string(),
        Some("review-model".to_string()),
        "2026-12-13T08:00:00Z".to_string(),
    )
    .expect("grader names the review agent");
    let mut metered = muse_completion();
    metered.tokens_input = Some(1000);
    metered.tokens_cache_read = Some(200);
    metered.tokens_cache_write = Some(300);
    metered.tokens_out = Some(400);
    metered.model = Some("opencode-model".to_string());
    let converted = metered.to_completion_file_metered(verdict.clone());
    assert_eq!(converted.verdict, Some(verdict));
    assert_eq!(converted.tokens_input, Some(1000));
    assert_eq!(converted.tokens_cache_read, Some(200));
    assert_eq!(converted.tokens_cache_write, Some(300));
    assert_eq!(converted.tokens_out, Some(400));
    assert_eq!(converted.model, Some("opencode-model".to_string()));
}

#[test]
fn branch_project_shape_accepts_obs_names_and_refuses_the_rest() {
    assert!(valid_branch_project("home:scarabeus_iv"));
    assert!(valid_branch_project("openSUSE:Factory"));
    assert!(valid_branch_project("home:user:branches:foo-1.2+3"));
    assert!(!valid_branch_project(""));
    assert!(!valid_branch_project("foo/bar"));
    assert!(!valid_branch_project("home:scarabeus_iv; rm -rf /"));
    assert!(!valid_branch_project("has space"));
    assert!(!valid_branch_project("-leading-dash"));
    assert!(!valid_branch_project("trailing\"quote"));
}

#[test]
fn gate_stamp_tree_shape_accepts_64_hex_only() {
    assert!(valid_gate_stamp_tree(MUSE_GATE_TREE));
    assert!(!valid_gate_stamp_tree("abc123"));
    assert!(!valid_gate_stamp_tree(&MUSE_GATE_TREE[..63]));
    assert!(!valid_gate_stamp_tree(&MUSE_GATE_TREE.to_uppercase()));
    assert!(!valid_gate_stamp_tree(&format!(
        "g{}",
        &MUSE_GATE_TREE[1..]
    )));
}

fn test_finding() -> OcrFinding {
    OcrFinding {
        file: "foo.spec".to_string(),
        line: 12,
        evidence: "- Update to 2.0.".to_string(),
        grade: OcrGrade::Low,
    }
}

#[test]
fn ocr_verdict_go_carries_no_findings() {
    // The `go` constructor takes no findings, so a clean GO
    // carries none; nits ride on `go_with_nits` instead.
    let verdict = test_verdict();
    assert_eq!(verdict.kind(), OcrVerdictKind::Go);
    assert!(verdict.findings().is_empty());
}

#[test]
fn bounded_ocr_cleans_metadata_before_display_and_persistence() {
    let mut verdict = no_go_completion().verdict.unwrap();
    verdict.grader = "\u{1b}\u{2028}".into();
    verdict.at = "noon\r\n".into();
    verdict.model = Some("model\u{2029}".into());
    verdict.tree = "bad\tkey".into();
    verdict.findings[0].file = "foo\u{0}.spec".into();
    for summary in [
        OcrSummary::bounded(&verdict, false),
        OcrSummary::blocked(&verdict),
    ] {
        let v = summary.verdict;
        assert!(v.validate().is_ok());
        assert_eq!(v.findings()[0].file, "foo.spec");
        for value in [v.grader(), v.tree(), v.at(), v.model().unwrap_or("")] {
            assert!(
                !value
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
            );
        }
    }
    verdict.findings[0].file = "private/sample.spec".into();
    let summary = OcrSummary::bounded(&verdict, false);
    assert_eq!(summary.verdict.findings()[0].file, "[withheld]");
    assert_eq!(summary.verdict.findings()[0].evidence, "[withheld]");
}

#[test]
fn bounded_ocr_handles_an_incomplete_no_go_without_panicking() {
    // Exercise the display boundary independently of the sidecar validator.
    let mut verdict = test_verdict();
    verdict.verdict = OcrVerdictKind::NoGo;
    verdict.findings.clear();
    assert!(verdict.validate().is_err());
    let summary = OcrSummary::bounded(&verdict, true);
    assert!(summary.verdict.findings().is_empty());
    assert_eq!(summary.verdict.kind(), OcrVerdictKind::NoGo);
}

#[test]
fn ocr_verdict_no_go_carries_findings() {
    let verdict = OcrVerdict::no_go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
        vec![test_finding()],
    )
    .expect("a Low builds a NO-GO");
    assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
    assert_eq!(verdict.findings().len(), 1);
    assert_eq!(verdict.findings()[0].grade, OcrGrade::Low);
    assert_eq!(verdict.findings()[0].file, "foo.spec");
}

#[test]
fn ocr_verdict_serde_round_trip() {
    // The verdict crosses the executor return; the shape must
    // survive JSON.
    let verdict = OcrVerdict::no_go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![test_finding()],
    )
    .expect("a Low builds a NO-GO");
    let text = serde_json::to_string(&verdict).expect("verdict serializes");
    let back: OcrVerdict = serde_json::from_str(&text).expect("verdict deserializes");
    assert_eq!(back, verdict);
    let go = test_verdict();
    let text = serde_json::to_string(&go).expect("go verdict serializes");
    let back: OcrVerdict = serde_json::from_str(&text).expect("go verdict deserializes");
    assert_eq!(back, go);
}

fn test_nit() -> OcrFinding {
    OcrFinding {
        file: "foo.spec".to_string(),
        line: 20,
        evidence: "trailing whitespace".to_string(),
        grade: OcrGrade::Nit,
    }
}

#[test]
fn ocr_verdict_go_with_nits_permits_nits_only() {
    let verdict = OcrVerdict::go_with_nits(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![test_nit(), test_nit()],
    )
    .expect("nits-only GO builds");
    assert_eq!(verdict.kind(), OcrVerdictKind::Go);
    assert_eq!(verdict.findings().len(), 2);
}

#[test]
fn ocr_verdict_go_with_nits_rejects_a_low() {
    let err = OcrVerdict::go_with_nits(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![test_finding()],
    )
    .expect_err("a Low on GO is refused");
    assert!(err.contains("no lows"), "{err}");
}

#[test]
fn ocr_verdict_empty_grader_is_rejected() {
    // A verdict that cannot name its grader cannot gate
    // a filing — the grader identity is what the independence
    // rule compares.
    assert!(
        OcrVerdict::go_with_nits(
            "abc123".to_string(),
            String::new(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![OcrFinding {
                file: "foo.spec".to_string(),
                line: 1,
                evidence: "nit".to_string(),
                grade: OcrGrade::Nit,
            }],
        )
        .is_err()
    );
    let mut shape = serde_json::to_value(test_verdict()).expect("verdict serializes");
    shape["grader"] = serde_json::json!("   ");
    assert!(serde_json::from_value::<OcrVerdict>(shape).is_err());
}

#[test]
fn ocr_verdict_no_go_empty_is_rejected() {
    let err = OcrVerdict::no_go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        Vec::new(),
    )
    .expect_err("an empty NO-GO is refused");
    assert!(err.contains("at least one low"), "{err}");
}

#[test]
fn ocr_verdict_no_go_nits_only_is_rejected() {
    let err = OcrVerdict::no_go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![test_nit()],
    )
    .expect_err("a nits-only NO-GO is refused");
    assert!(err.contains("at least one low"), "{err}");
}

#[test]
fn ocr_verdict_no_go_with_low_and_nit_builds() {
    let verdict = OcrVerdict::no_go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![test_finding(), test_nit()],
    )
    .expect("a Low with a riding nit builds");
    assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
    assert_eq!(verdict.findings().len(), 2);
}

#[test]
fn ocr_verdict_contradictions_fail_deserialization() {
    // A contradictory verdict fails to load instead of failing
    // later: the queue file is hand-editable, so deserialization
    // is a real input surface.
    let go_with_low = serde_json::json!({
        "verdict": "Go",
        "findings": [test_finding()],
        "tree": "abc123",
        "grader": "ocr-run-1",
        "model": null,
        "at": "2026-12-09T17:30:00Z",
    });
    let err =
        serde_json::from_value::<OcrVerdict>(go_with_low).expect_err("GO with a Low fails to load");
    assert!(err.to_string().contains("no lows"), "{err}");
    let empty_no_go = serde_json::json!({
        "verdict": "NoGo",
        "findings": [],
        "tree": "abc123",
        "grader": "ocr-run-1",
        "model": null,
        "at": "2026-12-09T17:30:00Z",
    });
    let err =
        serde_json::from_value::<OcrVerdict>(empty_no_go).expect_err("empty NO-GO fails to load");
    assert!(err.to_string().contains("at least one low"), "{err}");
    let nits_no_go = serde_json::json!({
        "verdict": "NoGo",
        "findings": [test_nit()],
        "tree": "abc123",
        "grader": "ocr-run-1",
        "model": null,
        "at": "2026-12-09T17:30:00Z",
    });
    let err = serde_json::from_value::<OcrVerdict>(nits_no_go)
        .expect_err("nits-only NO-GO fails to load");
    assert!(err.to_string().contains("at least one low"), "{err}");
    // A GO with nits round-trips: it is a valid verdict.
    let go_nits = OcrVerdict::go_with_nits(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![test_nit()],
    )
    .expect("nits-only GO builds");
    let text = serde_json::to_string(&go_nits).expect("GO with nits serializes");
    let back: OcrVerdict = serde_json::from_str(&text).expect("GO with nits deserializes");
    assert_eq!(back, go_nits);
}

#[test]
fn executor_return_carries_verdict_with_completed_steps() {
    // The executor reports the OCR verdict with
    // its CompletedSteps through the executor return. A fake
    // executor returning a GO verdict surfaces it intact.
    struct VerdictExecutor {
        verdict: OcrVerdict,
    }
    impl UpdateExecutor for VerdictExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _handoff: Option<&HandoffRecord>,
            _handoff_decision: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                self.verdict.clone(),
                CompletedEvidence::clean(),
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
    let dry = DryRun::new(false);
    let gateway = gateway_for_foo("1.9", false);
    let plan = factory_plan_with_instance("");
    let executor = VerdictExecutor {
        verdict: test_verdict(),
    };
    match executor.execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None) {
        Ok(Execution::Completed(steps, verdict, _)) => {
            assert_eq!(steps, CompletedSteps::all());
            assert_eq!(verdict, test_verdict());
        }
        other => panic!("expected Completed with a verdict, got {other:?}"),
    }
}

fn cycle_pkg(name: &str, deps: &[&str]) -> geectl::obs::PackageDeps {
    geectl::obs::PackageDeps {
        name: name.to_string(),
        source: None,
        dependencies: deps.iter().map(|dep| dep.to_string()).collect(),
        subpackages: Vec::new(),
    }
}

/// The build-cycle verdict through the shared evidence
/// read, in the shape the leg tests pin.
fn build_cycle_gate_outcome(
    gateway: &dyn ObsGateway,
    plan: &UpdatePlan,
    maintenance_target: Option<&MaintenanceTarget>,
    branch_package: &str,
    allowlist: &[Vec<String>],
) -> Result<CheckOutcome, GeectlError> {
    match candidate_graph_evidence(gateway, plan, maintenance_target, branch_package)? {
        CandidateGraphEvidenceOutcome::Read(evidence) => Ok(build_cycle_gate_verdict(
            &evidence,
            &plan.package,
            allowlist,
        )),
        CandidateGraphEvidenceOutcome::Unknown { outcome, .. } => Ok(outcome),
    }
}

#[test]
fn build_cycle_gate_fails_a_closing_submission() {
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "standard".to_string(),
            "x86_64".to_string(),
            None,
        ),
        Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
    );
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![cycle_pkg("foo", &["bar"])]),
    );
    let outcome =
        build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
            .unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
}

#[test]
fn build_cycle_gate_passes_an_allowlisted_intentional_cycle() {
    // The operator config names the whole foo-bar cycle:
    // closing it passes. Naming foo alone never masks bar.
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "standard".to_string(),
            "x86_64".to_string(),
            None,
        ),
        Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
    );
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![cycle_pkg("foo", &["bar"])]),
    );
    let whole = vec![vec!["bar".to_string(), "foo".to_string()]];
    let outcome = build_cycle_gate_outcome(
        &gateway,
        &factory_plan_with_instance(""),
        None,
        "foo",
        &whole,
    )
    .unwrap();
    assert_eq!(outcome, CheckOutcome::Pass);
    let partial = vec![vec!["foo".to_string()]];
    let outcome = build_cycle_gate_outcome(
        &gateway,
        &factory_plan_with_instance(""),
        None,
        "foo",
        &partial,
    )
    .unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
}

#[test]
fn build_cycle_gate_falls_back_past_a_repository_without_the_entry() {
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(Vec::new()),
    );
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Tumbleweed".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![cycle_pkg("foo", &[])]),
    );
    let outcome =
        build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
            .unwrap();
    assert_eq!(outcome, CheckOutcome::Pass);
}

#[test]
fn build_cycle_gate_falls_back_to_aarch64_graph() {
    // An aarch64-only instance carries no standard/x86_64
    // graph cell: the target graph and candidate entry are
    // read on aarch64 instead, on one arch, never pooled.
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "standard".to_string(),
            "x86_64".to_string(),
            None,
        ),
        Err(GeectlError::new(
            ErrorKind::NotFound,
            "no standard repository".to_string(),
        )),
    );
    gateway.build_dependencies_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "standard".to_string(),
            "aarch64".to_string(),
            None,
        ),
        Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
    );
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "aarch64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(Vec::new()),
    );
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Tumbleweed".to_string(),
            "aarch64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![cycle_pkg("foo", &["bar"])]),
    );
    let outcome =
        build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
            .unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Fail { .. }),
        "aarch64 graph must judge the closing cycle: {outcome:?}"
    );
}

#[test]
fn build_cycle_gate_readable_x86_64_graph_never_falls_back() {
    // A readable non-empty x86_64 target graph stands even
    // when the x86_64 candidate entry cannot be read or
    // lists the build package twice: a clean aarch64 read
    // must not mask that Unknown.
    let gateway_with_clean_aarch64 = || {
        let mut gateway = FakeObsGateway::new();
        for arch in ["x86_64", "aarch64"] {
            gateway.build_dependencies_by_key.insert(
                (
                    "openSUSE:Factory".to_string(),
                    "standard".to_string(),
                    arch.to_string(),
                    None,
                ),
                Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
            );
        }
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Factory".to_string(),
                "aarch64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![cycle_pkg("foo", &[])]),
        );
        gateway
    };
    // No x86_64 candidate entry in any repository.
    let mut gateway = gateway_with_clean_aarch64();
    for repository in ["openSUSE_Factory", "openSUSE_Tumbleweed", "standard"] {
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                repository.to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(Vec::new()),
        );
    }
    let outcome =
        build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
            .unwrap();
    let CheckOutcome::Unknown { reason } = &outcome else {
        panic!("unread x86_64 candidate entry must stay Unknown: {outcome:?}");
    };
    assert!(reason.contains("name no foo"), "{reason}");
    // Duplicate x86_64 candidate entry.
    let mut gateway = gateway_with_clean_aarch64();
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("foo", &[])]),
    );
    let outcome =
        build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
            .unwrap();
    let CheckOutcome::Unknown { reason } = &outcome else {
        panic!("duplicate x86_64 candidate entry must stay Unknown: {outcome:?}");
    };
    assert!(reason.contains("list foo 2 times"), "{reason}");
}

#[test]
fn build_cycle_gate_partial_aarch64_fallback_still_judges() {
    // SLE incident filing on an aarch64-only instance: the
    // proven update graph has no aarch64 cell, the SLE GA
    // graph under it reads. The readable graph's closing
    // cycle fails beside the unread sibling graph, and an
    // acyclic readable graph reads Unknown naming the
    // unread one, never Pass.
    let sle = sle_incident_plan_fixture();
    let mut plan = factory_plan_with_instance("");
    plan.target = Target::Leap {
        version: "16.0".to_string(),
    };
    plan.branch_project = Some(sle.target_project.clone());
    plan.sle_incident = Some(sle.clone());
    let target =
        MaintenanceTarget::Obs(maintenance_incident_payload_from_plan(&plan, &sle).unwrap());
    let gateway_with = |candidate_deps: &[&str]| {
        let mut gateway = FakeObsGateway::new();
        for project in ["SUSE:SLE-15-SP6:Update", "SUSE:SLE-15-SP6:GA"] {
            gateway.build_dependencies_by_key.insert(
                (
                    project.to_string(),
                    "standard".to_string(),
                    "x86_64".to_string(),
                    None,
                ),
                Err(GeectlError::new(
                    ErrorKind::NotFound,
                    "no standard/x86_64 cell".to_string(),
                )),
            );
        }
        gateway.build_dependencies_by_key.insert(
            (
                sle.target_project.clone(),
                "SUSE_SLE-15-SP6_Update".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Err(GeectlError::new(
                ErrorKind::NotFound,
                "no x86_64 candidate cell".to_string(),
            )),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "SUSE:SLE-15-SP6:Update".to_string(),
                "standard".to_string(),
                "aarch64".to_string(),
                None,
            ),
            Err(GeectlError::new(
                ErrorKind::NotFound,
                "no aarch64 cell".to_string(),
            )),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "SUSE:SLE-15-SP6:GA".to_string(),
                "standard".to_string(),
                "aarch64".to_string(),
                None,
            ),
            Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
        );
        gateway.build_dependencies_by_key.insert(
            (
                sle.target_project.clone(),
                "SUSE_SLE-15-SP6_Update".to_string(),
                "aarch64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![cycle_pkg("foo", candidate_deps)]),
        );
        gateway
    };
    let gateway = gateway_with(&["bar"]);
    let outcome = build_cycle_gate_outcome(&gateway, &plan, Some(&target), "foo", &[]).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Fail { .. }),
        "readable aarch64 graph must judge beside the unread one: {outcome:?}"
    );
    let gateway = gateway_with(&[]);
    let outcome = build_cycle_gate_outcome(&gateway, &plan, Some(&target), "foo", &[]).unwrap();
    let CheckOutcome::Unknown { reason } = &outcome else {
        panic!("acyclic readable graph beside unread one: {outcome:?}");
    };
    assert!(reason.contains("SUSE:SLE-15-SP6:Update"), "{reason}");
}

#[test]
fn build_cycle_gate_propagates_auth_failure_and_defaults_pass() {
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "standard".to_string(),
            "x86_64".to_string(),
            None,
        ),
        Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected")),
    );
    assert!(
        build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
            .is_err()
    );
    // Unpinned fake evidence passes: an acyclic default graph
    // and a dependency-free candidate entry.
    let gateway = FakeObsGateway::new();
    let outcome =
        build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
            .unwrap();
    assert_eq!(outcome, CheckOutcome::Pass);
}

#[test]
fn build_cycle_gate_fails_a_renamed_candidate_self_dependency() {
    // The candidate entry is the renamed devel package; its
    // self-dep token is that name, judged via the alias.
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("python-foo".to_string()),
        ),
        Ok(vec![cycle_pkg("python-foo", &["python-foo"])]),
    );
    let outcome = build_cycle_gate_outcome(
        &gateway,
        &factory_plan_with_instance(""),
        None,
        "python-foo",
        &[],
    )
    .unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
}

#[test]
fn build_cycle_gate_judges_the_maintenance_target_graph() {
    // Gitea maintenance: the Leap graph carries bar -> foo, so
    // the candidate dep on bar closes a cycle there.

    let mut plan = factory_plan_with_instance("");
    plan.target = Target::Leap {
        version: "16.0".to_string(),
    };
    let target = MaintenanceTarget::Gitea {
        owner: "pool".to_string(),
        repo: "foo".to_string(),
        options: PrCreateOptions::new("me:foo-leap", "slfo-1.2", "foo").unwrap(),
    };
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "openSUSE:Leap:16.0".to_string(),
            "standard".to_string(),
            "x86_64".to_string(),
            None,
        ),
        Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
    );
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Leap_16.0".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![cycle_pkg("foo", &["bar"])]),
    );
    let outcome = build_cycle_gate_outcome(&gateway, &plan, Some(&target), "foo", &[]).unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
}

#[test]
fn build_cycle_gate_unread_target_graph_reads_unknown() {
    // The maintenance target graph unread on both judged
    // arches is partial evidence: the leg reads Unknown
    // naming the unread graph, never Pass, and an auth
    // failure on the graph read propagates instead of
    // reading Unknown.
    let mut plan = factory_plan_with_instance("");
    plan.target = Target::Leap {
        version: "16.0".to_string(),
    };
    let target = MaintenanceTarget::Gitea {
        owner: "pool".to_string(),
        repo: "foo".to_string(),
        options: PrCreateOptions::new("me:foo-leap", "slfo-1.2", "foo").unwrap(),
    };
    let gateway_with = |graph: Result<Vec<geectl::obs::PackageDeps>, GeectlError>| {
        let mut gateway = FakeObsGateway::new();
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Leap:16.0".to_string(),
                "standard".to_string(),
                "x86_64".to_string(),
                None,
            ),
            graph,
        );
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Leap_16.0".to_string(),
                "x86_64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![cycle_pkg("foo", &[])]),
        );
        // The fallback arch reads no graph either: a
        // readable aarch64 graph would answer instead, so
        // the Unknown pin names both arches unread.
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Leap:16.0".to_string(),
                "standard".to_string(),
                "aarch64".to_string(),
                None,
            ),
            Err(GeectlError::new(
                ErrorKind::ServerError,
                "graph unavailable".to_string(),
            )),
        );
        gateway.build_dependencies_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "openSUSE_Leap_16.0".to_string(),
                "aarch64".to_string(),
                Some("foo".to_string()),
            ),
            Ok(vec![cycle_pkg("foo", &[])]),
        );
        gateway
    };
    let gateway = gateway_with(Err(GeectlError::new(
        ErrorKind::ServerError,
        "graph unavailable".to_string(),
    )));
    let outcome = build_cycle_gate_outcome(&gateway, &plan, Some(&target), "foo", &[]).unwrap();
    let CheckOutcome::Unknown { reason } = &outcome else {
        panic!("unread target graph: {outcome:?}");
    };
    assert!(reason.contains("openSUSE:Leap:16.0"), "{reason}");
    assert!(reason.contains("graph unavailable"), "{reason}");
    let gateway = gateway_with(Err(GeectlError::new(
        ErrorKind::AuthFailed,
        "auth rejected".to_string(),
    )));
    let err = build_cycle_gate_outcome(&gateway, &plan, Some(&target), "foo", &[]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
}

#[test]
fn build_cycle_gate_propagates_candidate_auth_failure() {
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected")),
    );
    assert!(
        build_cycle_gate_outcome(&gateway, &factory_plan_with_instance(""), None, "foo", &[])
            .is_err()
    );
}

#[test]
fn build_cycle_gate_reads_the_plan_package_on_the_gitea_arm() {
    // Gitea arm: the candidate entry is keyed by the plan
    // package, not the (renamed) devel branch package.
    let mut plan = factory_plan_with_instance("");
    plan.target = Target::Leap {
        version: "16.0".to_string(),
    };
    let target = MaintenanceTarget::Gitea {
        owner: "pool".to_string(),
        repo: "foo".to_string(),
        options: PrCreateOptions::new("me:foo-leap", "slfo-1.2", "foo").unwrap(),
    };
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Leap_16.0".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![cycle_pkg("foo", &["foo"])]),
    );
    let outcome =
        build_cycle_gate_outcome(&gateway, &plan, Some(&target), "python-foo", &[]).unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
}

fn rdeps_pkg(name: &str, subpackages: &[&str]) -> geectl::obs::PackageDeps {
    geectl::obs::PackageDeps {
        name: name.to_string(),
        source: None,
        dependencies: Vec::new(),
        subpackages: subpackages.iter().map(|sub| sub.to_string()).collect(),
    }
}

fn rdeps_gateway(target_subpackages: &[&str], candidate_subpackages: &[&str]) -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "standard".to_string(),
            "x86_64".to_string(),
            None,
        ),
        Ok(vec![rdeps_pkg("foo", target_subpackages)]),
    );
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![rdeps_pkg("foo", candidate_subpackages)]),
    );
    gateway
}

#[test]
fn rdeps_gate_fails_a_dropped_name_with_dependents() {
    let mut gateway = rdeps_gateway(&["foo", "libfoo1"], &["foo"]);
    gateway.rdeps_by_key.insert(
        (
            vec!["openSUSE:Factory".to_string()],
            "foo".to_string(),
            vec![vec!["libfoo1".to_string()]],
        ),
        Ok(CheckOutcome::Fail {
            reason: "rdeps: bar (standard/x86_64) still build-require libfoo1 in openSUSE:Factory"
                .to_string(),
        }),
    );
    let CandidateGraphEvidenceOutcome::Read(evidence) =
        candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo").unwrap()
    else {
        panic!("expected read evidence");
    };
    let outcome = rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap();
    match outcome {
        CheckOutcome::Fail { reason } => assert!(reason.contains("bar"), "{reason}"),
        other => panic!("expected Fail, got {other:?}"),
    }
    assert_eq!(
        gateway.rdeps_calls.borrow().as_slice(),
        [(
            vec!["openSUSE:Factory".to_string()],
            "foo".to_string(),
            vec![vec!["libfoo1".to_string()]]
        )]
    );
}

#[test]
fn rdeps_gate_no_drop_passes_with_no_query() {
    let gateway = rdeps_gateway(&["foo", "libfoo1"], &["foo", "libfoo1", "libfoo2"]);
    let CandidateGraphEvidenceOutcome::Read(evidence) =
        candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo").unwrap()
    else {
        panic!("expected read evidence");
    };
    assert_eq!(
        rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap(),
        CheckOutcome::Pass
    );
    assert!(gateway.rdeps_calls.borrow().is_empty());
}

#[test]
fn rdeps_gate_unread_candidate_is_unknown_never_pass() {
    // The candidate entry lists no subpackages: its provided
    // names are unread, so the leg is Unknown and no
    // whatdependson query runs over an unproven drop set.
    let gateway = rdeps_gateway(&["foo", "libfoo1"], &[]);
    let CandidateGraphEvidenceOutcome::Read(evidence) =
        candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo").unwrap()
    else {
        panic!("expected read evidence");
    };
    assert!(matches!(
        rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap(),
        CheckOutcome::Unknown { .. }
    ));
    assert!(gateway.rdeps_calls.borrow().is_empty());
    // No candidate entry in any repository: the shared
    // evidence read itself is Unknown for both legs.
    let mut gateway = FakeObsGateway::new();
    for repository in ["openSUSE_Factory", "openSUSE_Tumbleweed", "standard"] {
        for arch in ["x86_64", "aarch64"] {
            gateway.build_dependencies_by_key.insert(
                (
                    "home:scarabeus_iv".to_string(),
                    repository.to_string(),
                    arch.to_string(),
                    Some("foo".to_string()),
                ),
                Ok(Vec::new()),
            );
        }
    }
    let unknown =
        match candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo")
            .unwrap()
        {
            CandidateGraphEvidenceOutcome::Unknown { outcome, .. } => outcome,
            CandidateGraphEvidenceOutcome::Read(_) => panic!("expected Unknown evidence"),
        };
    assert!(
        matches!(unknown, CheckOutcome::Unknown { .. }),
        "{unknown:?}"
    );
}

#[test]
fn rdeps_gate_empty_target_graph_is_unknown_never_pass() {
    // A successful target read naming no packages is
    // missing evidence, not a package new to the target:
    // both legs sharing the evidence read Unknown and no
    // whatdependson query runs over an unproven drop set.
    let mut gateway = FakeObsGateway::new();
    for arch in ["x86_64", "aarch64"] {
        gateway.build_dependencies_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "standard".to_string(),
                arch.to_string(),
                None,
            ),
            Ok(Vec::new()),
        );
    }
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![rdeps_pkg("foo", &["foo"])]),
    );
    let CandidateGraphEvidenceOutcome::Read(evidence) =
        candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo").unwrap()
    else {
        panic!("expected read evidence");
    };
    assert!(matches!(
        rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap(),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        build_cycle_gate_verdict(&evidence, "foo", &[]),
        CheckOutcome::Unknown { .. }
    ));
    assert!(gateway.rdeps_calls.borrow().is_empty());
}

#[test]
fn rdeps_gate_ambiguous_provider_is_unknown_never_fail() {
    // libfoo1 is provided by foo and by bar in the target
    // graph: the candidate omitting it is not a proven
    // drop, so the leg reads Unknown and no whatdependson
    // query runs over the unproven attribution.
    let mut gateway = FakeObsGateway::new();
    gateway.build_dependencies_by_key.insert(
        (
            "openSUSE:Factory".to_string(),
            "standard".to_string(),
            "x86_64".to_string(),
            None,
        ),
        Ok(vec![
            rdeps_pkg("foo", &["foo", "libfoo1"]),
            rdeps_pkg("bar", &["bar", "libfoo1"]),
        ]),
    );
    gateway.build_dependencies_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "openSUSE_Factory".to_string(),
            "x86_64".to_string(),
            Some("foo".to_string()),
        ),
        Ok(vec![rdeps_pkg("foo", &["foo"])]),
    );
    let CandidateGraphEvidenceOutcome::Read(evidence) =
        candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo").unwrap()
    else {
        panic!("expected read evidence");
    };
    match rdeps_gate_outcome(&gateway, "foo", &evidence).unwrap() {
        CheckOutcome::Unknown { reason } => {
            assert!(reason.contains("libfoo1"), "{reason}");
            assert!(reason.contains("bar"), "{reason}");
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
    assert!(gateway.rdeps_calls.borrow().is_empty());
}

#[test]
fn rdeps_gate_propagates_auth_failure() {
    let mut gateway = rdeps_gateway(&["foo", "libfoo1"], &["foo"]);
    gateway.rdeps_by_key.insert(
        (
            vec!["openSUSE:Factory".to_string()],
            "foo".to_string(),
            vec![vec!["libfoo1".to_string()]],
        ),
        Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected")),
    );
    let CandidateGraphEvidenceOutcome::Read(evidence) =
        candidate_graph_evidence(&gateway, &factory_plan_with_instance(""), None, "foo").unwrap()
    else {
        panic!("expected read evidence");
    };
    assert!(rdeps_gate_outcome(&gateway, "foo", &evidence).is_err());
}

#[test]
fn duplicated_binaries_leg_judges_candidate_against_published_rows() {
    use crate::duplicated_binaries::{CandidateBinaries, CandidateBinary, PublishedBinaryRow};
    use crate::test_support::FakeObsGateway;
    let plan = factory_plan_with_instance("");
    let mut gateway = FakeObsGateway::new();
    gateway.candidate_binaries = Ok(CandidateBinaries {
        binaries: vec![CandidateBinary {
            name: "libfoo1".to_string(),
            arch: "x86_64".to_string(),
        }],
        complete: true,
    });
    // Own previous build: Pass.
    gateway.published_binary_rows = Ok((
        vec![PublishedBinaryRow {
            name: "libfoo1".to_string(),
            arch: "x86_64".to_string(),
            source: Some("foo".to_string()),
        }],
        true,
    ));
    let outcome =
        Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None).unwrap();
    assert_eq!(outcome, CheckOutcome::Pass);
    assert_eq!(
        gateway.published_binary_calls.borrow().as_slice(),
        [(
            "openSUSE:Factory".to_string(),
            "standard".to_string(),
            "libfoo1".to_string()
        )]
    );
    // Another source produces the same binary: Fail, named.
    gateway.published_binary_rows = Ok((
        vec![PublishedBinaryRow {
            name: "libfoo1".to_string(),
            arch: "x86_64".to_string(),
            source: Some("bar".to_string()),
        }],
        true,
    ));
    let outcome =
        Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None).unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    // A failed published search is a partial listing: Unknown
    // naming the target project, the binary, and the error.
    gateway.published_binary_rows = Err(GeectlError::new(
        ErrorKind::ServerError,
        "search unavailable".to_string(),
    ));
    let outcome =
        Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None).unwrap();
    let CheckOutcome::Unknown { reason } = &outcome else {
        panic!("{outcome:?}");
    };
    assert!(reason.contains("openSUSE:Factory"), "{reason}");
    assert!(reason.contains("libfoo1"), "{reason}");
    assert!(reason.contains("search unavailable"), "{reason}");
    // A failed candidate read is Unknown naming the candidate
    // project, build package, and error.
    let mut gateway = FakeObsGateway::new();
    gateway.candidate_binaries = Err(GeectlError::new(
        ErrorKind::ServerError,
        "results unavailable".to_string(),
    ));
    let outcome =
        Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None).unwrap();
    let CheckOutcome::Unknown { reason } = &outcome else {
        panic!("{outcome:?}");
    };
    assert!(reason.contains("home:scarabeus_iv"), "{reason}");
    assert!(reason.contains("foo"), "{reason}");
    assert!(reason.contains("results unavailable"), "{reason}");
    // The production-shaped default — a published listing
    // whose completeness cannot be proven — reads Unknown
    // through the leg, never Pass; only an explicit complete
    // fixture passes.
    let gateway = FakeObsGateway::new();
    let outcome =
        Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "default incomplete listing must not pass: {outcome:?}"
    );
    let mut gateway = FakeObsGateway::new();
    gateway.complete_gate_listings();
    gateway.candidate_binaries = Ok(CandidateBinaries {
        binaries: vec![CandidateBinary {
            name: "libfoo1".to_string(),
            arch: "x86_64".to_string(),
        }],
        complete: true,
    });
    let outcome =
        Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None).unwrap();
    assert_eq!(outcome, CheckOutcome::Pass);
    // An unproven-complete listing is partial: own row only
    // still reads Unknown, never Pass.
    gateway.published_binary_rows = Ok((
        vec![PublishedBinaryRow {
            name: "libfoo1".to_string(),
            arch: "x86_64".to_string(),
            source: Some("foo".to_string()),
        }],
        false,
    ));
    let outcome =
        Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None).unwrap();
    assert!(
        matches!(outcome, CheckOutcome::Unknown { .. }),
        "{outcome:?}"
    );
    // A renamed devel name in the target repository is a
    // foreign source, not own: the duplicate is proven.
    let mut renamed = factory_plan_with_instance("");
    renamed.devel_package = Some("foo-renamed".to_string());
    gateway.published_binary_rows = Ok((
        vec![PublishedBinaryRow {
            name: "libfoo1".to_string(),
            arch: "x86_64".to_string(),
            source: Some("foo-renamed".to_string()),
        }],
        true,
    ));
    let outcome =
        Worker::duplicated_binaries_leg(&gateway, &renamed, "home:scarabeus_iv", "foo", None)
            .unwrap();
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    // Auth failure on the published search propagates.
    gateway.published_binary_rows = Err(GeectlError::new(
        ErrorKind::AuthFailed,
        "auth rejected".to_string(),
    ));
    let err = Worker::duplicated_binaries_leg(&gateway, &plan, "home:scarabeus_iv", "foo", None)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    // Maintenance wiring: a Leap 16.0 pull request judges the
    // Leap project in its specified repository; a Factory
    // submission judges Factory in the devel subset.
    let mut leap = factory_plan_with_instance("");
    leap.target = Target::Leap {
        version: "16.0".to_string(),
    };
    assert_eq!(
        Worker::duplicated_binaries_target(&leap, true),
        (
            "openSUSE:Leap:16.0".to_string(),
            ValidationContext::Maintenance,
            Some("openSUSE_Leap_16.0".to_string())
        )
    );
    assert_eq!(
        Worker::duplicated_binaries_target(&plan, false),
        (
            "openSUSE:Factory".to_string(),
            ValidationContext::Devel,
            None
        )
    );
    // Candidate enumeration receives the judged discipline
    // and the candidate project/package unswapped.
    assert!(gateway.candidate_binaries_calls.borrow().iter().all(
        |(project, package, context, specified)| {
            project == "home:scarabeus_iv"
                && package == "foo"
                && *context == ValidationContext::Devel
                && specified.is_none()
        }
    ));
    // The leg itself with a maintenance target judges the
    // Leap project in the specified repository. The
    // complete listing is explicit: the default fake mirrors
    // the production adapter's unproven completeness.
    let mut gateway = FakeObsGateway::new();
    gateway.complete_gate_listings();
    gateway.candidate_binaries = Ok(CandidateBinaries {
        binaries: vec![CandidateBinary {
            name: "libfoo1".to_string(),
            arch: "x86_64".to_string(),
        }],
        complete: true,
    });
    let target = MaintenanceTarget::Gitea {
        owner: "pool".to_string(),
        repo: "foo".to_string(),
        options: geectl::gitea::PrCreateOptions::new("head", "base", "title").unwrap(),
    };
    let outcome =
        Worker::duplicated_binaries_leg(&gateway, &leap, "home:scarabeus_iv", "foo", Some(&target))
            .unwrap();
    assert_eq!(outcome, CheckOutcome::Pass);
    assert_eq!(
        *gateway.candidate_binaries_calls.borrow(),
        vec![(
            "home:scarabeus_iv".to_string(),
            "foo".to_string(),
            ValidationContext::Maintenance,
            Some("openSUSE_Leap_16.0".to_string())
        )]
    );
    assert_eq!(
        *gateway.published_binary_calls.borrow(),
        vec![(
            "openSUSE:Leap:16.0".to_string(),
            "standard".to_string(),
            "libfoo1".to_string()
        )]
    );
}

#[test]
fn duplicated_binaries_search_continues_past_a_failed_name() {
    use crate::duplicated_binaries::{CandidateBinary, PublishedBinaryRow};
    let candidate = CandidateBinaries {
        binaries: ["aaa", "zzz"]
            .iter()
            .map(|name| CandidateBinary {
                name: name.to_string(),
                arch: "x86_64".to_string(),
            })
            .collect(),
        complete: true,
    };
    let row = |name: &str, source: &str| PublishedBinaryRow {
        name: name.to_string(),
        arch: "x86_64".to_string(),
        source: Some(source.to_string()),
    };
    // A failed search never drops the other name's
    // evidence: the proven duplicate fails the leg
    // whichever name sorts first, and both searches run.
    for (failed, colliding) in [("aaa", "zzz"), ("zzz", "aaa")] {
        let calls = std::cell::RefCell::new(Vec::new());
        let outcome = duplicated_binaries_search_outcome(
            &["foo".to_string()],
            &candidate,
            "openSUSE:Factory",
            |name| {
                calls.borrow_mut().push(name.to_string());
                if name == failed {
                    Err(GeectlError::new(
                        ErrorKind::ServerError,
                        "search unavailable".to_string(),
                    ))
                } else {
                    Ok((vec![row(colliding, "bar")], true))
                }
            },
        )
        .unwrap();
        assert!(
            matches!(outcome, CheckOutcome::Fail { .. }),
            "{failed} failed, {colliding} collides: {outcome:?}"
        );
        assert_eq!(*calls.borrow(), ["aaa", "zzz"]);
    }
    // No duplicate beside the failure: Unknown carrying
    // the failed search, both searches still run.
    let calls = std::cell::RefCell::new(Vec::new());
    let outcome = duplicated_binaries_search_outcome(
        &["foo".to_string()],
        &candidate,
        "openSUSE:Factory",
        |name| {
            calls.borrow_mut().push(name.to_string());
            if name == "aaa" {
                Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "search unavailable".to_string(),
                ))
            } else {
                Ok((vec![row("zzz", "foo")], true))
            }
        },
    )
    .unwrap();
    let CheckOutcome::Unknown { reason } = &outcome else {
        panic!("{outcome:?}");
    };
    assert!(reason.contains("aaa"), "{reason}");
    assert!(reason.contains("search unavailable"), "{reason}");
    assert_eq!(*calls.borrow(), ["aaa", "zzz"]);
    // An auth failure on a later search propagates past
    // an earlier non-auth failure.
    let calls = std::cell::RefCell::new(Vec::new());
    let err = duplicated_binaries_search_outcome(
        &["foo".to_string()],
        &candidate,
        "openSUSE:Factory",
        |name| {
            calls.borrow_mut().push(name.to_string());
            if name == "aaa" {
                Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "search unavailable".to_string(),
                ))
            } else {
                Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected"))
            }
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    assert_eq!(*calls.borrow(), ["aaa", "zzz"]);
    // Every search failed: Unknown naming every failure.
    let outcome = duplicated_binaries_search_outcome(
        &["foo".to_string()],
        &candidate,
        "openSUSE:Factory",
        |_name| {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                "search unavailable".to_string(),
            ))
        },
    )
    .unwrap();
    let CheckOutcome::Unknown { reason } = &outcome else {
        panic!("{outcome:?}");
    };
    assert!(reason.contains("aaa"), "{reason}");
    assert!(reason.contains("zzz"), "{reason}");
}

#[test]
fn dry_run_executor_reports_each_step_in_order() {
    // The shipped executor reports per step through the
    // reporter: branch (with the branch project), bump, build,
    // validate — the step vocabulary the handoff uses, in
    // pipeline order. The gate-stamp tree and pending filing
    // stay empty here: the gate runs after execution, the
    // submitter owns the filing.
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let plan = factory_plan_with_instance("");
    let mut reported: Vec<(String, HandoffProgress)> = Vec::new();
    match DryRunExecutor.execute(
        &plan,
        &gateway,
        &dry,
        &mut |step, progress| {
            reported.push((step.to_string(), progress));
            Ok(())
        },
        None,
        None,
    ) {
        Ok(Execution::Planned) => {}
        other => panic!("expected Planned, got {other:?}"),
    }
    let steps: Vec<&str> = reported.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(steps, ["branch", "bump", "build", "validate"]);
    assert_eq!(
        reported[0].1.branch_project.as_deref(),
        Some("home:scarabeus_iv")
    );
    assert!(
        reported
            .iter()
            .skip(1)
            .all(|(_, p)| p == &HandoffProgress::default())
    );
}

#[test]
fn dry_run_executor_report_failure_fails_execution() {
    // A failed report fails the execution: a worker that
    // cannot report progress must not keep mutating.
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let err = DryRunExecutor
        .execute(
            &factory_plan_with_instance(""),
            &gateway,
            &dry,
            &mut |_, _| Err("lock gone".to_string()),
            None,
            None,
        )
        .unwrap_err();
    assert!(err.contains("lock gone"), "{err}");
}

#[test]
fn run_threads_the_entry_handoff_to_the_executor() {
    // A re-dispatched entry carries its parked handoff
    // record (and the decision answering it) into the
    // executor, so the re-spawned agent resumes from the
    // unknown instead of starting cold. The NO-GO case:
    // the record's unknown is the OCR verdict, fingerprint
    // `ocr-review:<tree>`.
    struct CapturingExecutor {
        seen: std::rc::Rc<
            std::cell::RefCell<(Option<HandoffRecord>, Option<crate::queue::HandoffDecision>)>,
        >,
    }
    impl UpdateExecutor for CapturingExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            handoff: Option<&HandoffRecord>,
            handoff_decision: Option<&crate::queue::HandoffDecision>,
        ) -> Result<Execution, String> {
            *self.seen.borrow_mut() = (handoff.cloned(), handoff_decision.cloned());
            Ok(Execution::Planned)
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
    let seen = std::rc::Rc::new(std::cell::RefCell::new((None, None)));
    let executor = CapturingExecutor { seen: seen.clone() };
    let dry = DryRun::new(false);
    let gateway = gateway_for_foo("1.9", false);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut e = entry("foo");
    let record = HandoffRecord::new(
        HandoffKind::Llm,
        OCR_REVIEW_STEP,
        HandoffProgress::default(),
        vec![],
        "tree-abc",
        "OCR NO-GO: low finding on the final diff",
        1,
        "dispatcher",
        Some(3000),
    );
    assert_eq!(record.fingerprint, "ocr-review:tree-abc");
    let decision =
        crate::queue::HandoffDecision::new(&record.fingerprint, "retry", "human", None, None);
    e.handoff = Some(record.clone());
    e.handoff_decision = Some(decision.clone());
    let _outcome = worker.run(&e, &mut test_queue());
    assert_eq!(seen.borrow().0, Some(record));
    assert_eq!(seen.borrow().1, Some(decision));
}

#[test]
fn crash_reclaim_then_redispatch_delivers_the_parked_handoff() {
    // The crash path end to end — the handoff an earlier
    // stop parked survives the reclaim reset AND reaches the
    // executor on re-dispatch, so the re-spawned agent
    // resumes from the unknown. The queue-side test only
    // pins the reset half (it passes without the delivery);
    // this test pins the thread-through, and fails if either
    // half drops the record.
    struct CapturingExecutor {
        seen: std::rc::Rc<
            std::cell::RefCell<(Option<HandoffRecord>, Option<crate::queue::HandoffDecision>)>,
        >,
    }
    impl UpdateExecutor for CapturingExecutor {
        fn execute(
            &self,
            _plan: &UpdatePlan,
            _gateway: &dyn ObsGateway,
            _dry_run: &DryRun,
            _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            handoff: Option<&HandoffRecord>,
            handoff_decision: Option<&crate::queue::HandoffDecision>,
        ) -> Result<Execution, String> {
            *self.seen.borrow_mut() = (handoff.cloned(), handoff_decision.cloned());
            Ok(Execution::Planned)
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
    let dry = DryRun::new(false);
    let mut q = test_queue();
    q.add(entry("foo"), DedupChecks::none(), &dry).unwrap();
    let record = HandoffRecord::new(
        HandoffKind::Llm,
        "build",
        HandoffProgress::default(),
        vec!["ran the OBS build".to_string()],
        "is this build failure mechanical?",
        "build log line 42",
        1,
        "dispatcher",
        Some(3000),
    );
    q.record_stuck_handoff("foo", record.clone(), &dry).unwrap();
    // Simulate a crash mid-dispatch: the entry was marked
    // in_progress and the run never saved its outcome.
    q.set_status("foo", "in_progress", &dry).unwrap();
    assert_eq!(q.reset_stale_in_progress(&dry).unwrap(), 1);
    let reclaimed = q.find("foo").unwrap().clone();
    assert_eq!(reclaimed.status, "pending");
    assert_eq!(reclaimed.handoff, Some(record.clone()));
    // Re-dispatch the reclaimed entry: the executor must
    // receive the parked record, with no decision parked.
    let seen = std::rc::Rc::new(std::cell::RefCell::new((None, None)));
    let executor = CapturingExecutor { seen: seen.clone() };
    let gateway = gateway_for_foo("1.9", false);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let _outcome = worker.run(&reclaimed, &mut q);
    assert_eq!(seen.borrow().0, Some(record));
    assert_eq!(seen.borrow().1, None);
}

#[test]
fn run_dry_run_reports_progress_per_step() {
    // The worker wires the executor's reports to the entry's
    // lock: dry on the live test store logs the would-do,
    // one per step boundary reached. (Dry on the shadow
    // heartbeats the preview lock.)
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&entry("foo"), &mut test_queue()) {
        WorkerOutcome::Planned { .. } => {}
        other => panic!("expected Planned, got {other:?}"),
    }
    let heartbeats = dry
        .plan()
        .iter()
        .filter(|l| l.contains("would: heartbeat foo"))
        .count();
    assert_eq!(heartbeats, 4);
}

#[test]
fn run_maintenance_dry_run_reports_progress_per_step() {
    // The Leap arm reports the same four steps through the
    // same wiring: branch (with the maintenance branch
    // project), bump, build, validate.
    let dry = DryRun::new(true);
    let gateway = gateway_for_leap_16_foo();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    match worker.run(&leap_16_entry("foo"), &mut test_queue()) {
        WorkerOutcome::Planned { .. } => {}
        other => panic!("expected Planned, got {other:?}"),
    }
    let heartbeats = dry
        .plan()
        .iter()
        .filter(|l| l.contains("would: heartbeat foo"))
        .count();
    assert_eq!(heartbeats, 4);
}

fn test_filing(changes_entry: &str) -> PendingFiling {
    PendingFiling {
        kind: "submit".to_string(),
        source_project: "home:scarabeus_iv:branches:foo".to_string(),
        source_packages: vec!["foo".to_string()],
        target_project: "devel:languages:python".to_string(),
        target_releaseproject: None,
        description: "Update foo to 2.0.".to_string(),
        changes_entry: changes_entry.to_string(),
        cves: vec![],
        tree: "abc123".to_string(),
        identity: Default::default(),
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
fn pending_filing_mismatch_ignores_changes_entry() {
    // The plan carries the generated template entry while the
    // agent carries the real entry it generated from upstream,
    // so the two are expected to differ — the validator already
    // judged the branch entry, and a body difference here
    // proves nothing about the filing. Every other field
    // still compares.
    let template = "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to version 2.0.\n- Update foo from 1.9 to 2.0.\n";
    let generated = "-------------------------------------------------------------------\nWed Dec 2 07:00:05 UTC 2026 - bob@example.com\n\n- Update to 2.0.\n  * No user-visible changes.\n";
    let expected = test_filing(template);
    assert_eq!(
        pending_filing_mismatch(&expected, &test_filing(generated)),
        None
    );
}

#[test]
fn pending_filing_mismatch_binds_the_checked_pin() {
    // The completion's pin is the identity the agent
    // checked at the freeze; the daemon's rebuilt pin is
    // captured at collect. The gate tree key drops `_link`
    // and `_service:*`, so a link retarget, a service
    // rerun, or a fork head move between the freeze and
    // collect leaves the tree equal while the captured pin
    // names a tree nobody checked. The pins compare like
    // every other field, on both arms, and a completion
    // carrying no pin binds nothing.
    let entry = "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n";
    let mut expected = test_filing(entry);
    expected.identity.source_revs.insert(
        "foo".to_string(),
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
    );
    let mut moved = test_filing(entry);
    moved.identity.source_revs.insert(
        "foo".to_string(),
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string(),
    );
    assert_eq!(
        pending_filing_mismatch(&expected, &moved),
        Some("source_revs")
    );
    assert_eq!(
        pending_filing_mismatch(&expected, &test_filing(entry)),
        Some("source_revs"),
        "a completion with no pin binds nothing"
    );
    let mut expected = test_filing(entry);
    expected.identity.gitea_head_sha = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
    let mut moved = test_filing(entry);
    moved.identity.gitea_head_sha = Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string());
    assert_eq!(
        pending_filing_mismatch(&expected, &moved),
        Some("gitea_head_sha")
    );
    assert_eq!(
        pending_filing_mismatch(&expected, &test_filing(entry)),
        Some("gitea_head_sha")
    );
    // Pin case proves nothing: every later leg compares
    // digests case-insensitively, so an agent carrying an
    // uppercase pin agrees with the daemon capture instead
    // of escalating on spelling.
    let mut expected = test_filing(entry);
    expected.identity.source_revs.insert(
        "foo".to_string(),
        "abcdefabcdefabcdefabcdefabcdefab".to_string(),
    );
    let mut upper = test_filing(entry);
    upper.identity.source_revs.insert(
        "foo".to_string(),
        "ABCDEFABCDEFABCDEFABCDEFABCDEFAB".to_string(),
    );
    assert_eq!(pending_filing_mismatch(&expected, &upper), None);
    let mut expected = test_filing(entry);
    expected.identity.gitea_head_sha = Some("abcdefabcdefabcdefabcdefabcdefabcdefabcd".to_string());
    let mut upper = test_filing(entry);
    upper.identity.gitea_head_sha = Some("ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD".to_string());
    assert_eq!(pending_filing_mismatch(&expected, &upper), None);
}

#[test]
fn pending_filing_mismatch_catches_forged_streak_fields() {
    // The streak travels with the retry, so a
    // forged rule/count must fail the same check that catches
    // a forged retry_after.
    let entry = "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n";
    let expected = test_filing(entry);
    let mut forged = test_filing(entry);
    forged.validator_refusal_rule = Some("version-downgrade".to_string());
    forged.validator_refusal_count = 2;
    assert_eq!(
        pending_filing_mismatch(&expected, &forged),
        Some("validator_refusal_rule")
    );
    let mut forged = test_filing(entry);
    forged.validator_refusal_count = 1;
    assert_eq!(
        pending_filing_mismatch(&expected, &forged),
        Some("validator_refusal_count")
    );
}
