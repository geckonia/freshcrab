use super::*;

fn file(path: &str) -> PackageFile {
    PackageFile {
        path: path.to_string(),
        is_dir: false,
        ghost: false,
        digest: Some(format!("digest-{path}")),
        link_target: None,
        mode: Some("0100644".to_string()),
        owner: Some("root:root".to_string()),
    }
}

fn pkg(name: &str, evr: &str) -> BinaryPackage {
    BinaryPackage {
        name: name.to_string(),
        arch: "x86_64".to_string(),
        evr: evr.to_string(),
        source: None,
        provides: vec![],
        requires: vec![],
        conflicts: vec![],
        obsoletes: vec![],
        files: vec![file(&format!("/usr/bin/{name}"))],
    }
}

fn sourced(
    mut pkg: BinaryPackage,
    name: &str,
    version: Option<&str>,
    release: Option<&str>,
) -> BinaryPackage {
    pkg.source = Some(SourceIdentity {
        name: name.to_string(),
        version: version.map(str::to_string),
        release: release.map(str::to_string),
    });
    pkg
}

fn cell(candidate: Vec<BinaryPackage>, target: Vec<BinaryPackage>) -> RepoCell {
    RepoCell {
        project: "openSUSE:Factory".to_string(),
        source_package: "foo".to_string(),
        repository: "standard".to_string(),
        target_repository: "standard".to_string(),
        arch: "x86_64".to_string(),
        complete: true,
        judged: true,
        target_identity: None,
        candidate,
        target,
    }
}

fn hex64(seed: &str) -> String {
    let mut hex: String = seed.bytes().map(|byte| format!("{byte:02x}")).collect();
    while hex.len() < 64 {
        hex.push('0');
    }
    hex.truncate(64);
    hex
}

fn identity(tag: &str) -> SnapshotIdentity {
    SnapshotIdentity {
        project: "openSUSE:Factory".to_string(),
        repository: "standard".to_string(),
        arch: "x86_64".to_string(),
        sources: vec![SnapshotSource {
            url: format!("https://example.invalid/{tag}"),
            arch: Some("x86_64".to_string()),
            archfilter: None,
            repomd_revision: Some(tag.to_string()),
            primary_checksum: SnapshotChecksum {
                algorithm: "sha256".to_string(),
                value: hex64(&format!("primary-{tag}")),
            },
            filelists_checksum: SnapshotChecksum {
                algorithm: "sha256".to_string(),
                value: hex64(&format!("filelists-{tag}")),
            },
        }],
    }
}

fn outcome(candidate: Vec<BinaryPackage>, target: Vec<BinaryPackage>) -> CheckOutcome {
    installcheck_outcome(Some(&[cell(candidate, target)]))
}

#[test]
fn dependency_bound_omits_release_and_epoch_like_rpm() {
    // rpmverOverlap: a provider 2.0-1 satisfies `= 2.0`
    // and a provider 2.0 satisfies `= 2.0-1` (release
    // compares only when both sides name it), but epoch
    // always compares with absent as 0, so 3:2.0-1 does
    // not satisfy `= 2.0`.
    for (provider_evr, bound, passes) in [
        ("2.0-1", "foo = 2.0", true),
        ("2.0", "foo = 2.0-1", true),
        ("3:2.0-1", "foo = 2.0", false),
        ("3:2.0-1", "foo = 3:2.0", true),
        ("3:2.0-1", "foo = 2:2.0", false),
        ("2.0-2", "foo = 2.0-1", false),
        ("2.0-1", "foo = 2.0-1", true),
    ] {
        let mut cand = pkg("bar", "1.0-1");
        cand.requires = vec![bound.to_string()];
        let result = outcome(vec![cand], vec![pkg("foo", provider_evr)]);
        if passes {
            assert_eq!(result, CheckOutcome::Pass, "{provider_evr} vs {bound}");
        } else {
            assert!(
                matches!(result, CheckOutcome::Fail { .. }),
                "{provider_evr} vs {bound}: {result:?}"
            );
        }
    }
}

#[test]
fn malformed_capability_evr_reads_unknown_never_decides() {
    // The shared EVR grammar rejects a second dash and a
    // version naming no alphanumeric head; capability
    // validation uses the same grammar.
    for bound in ["foo = 1.0-1-2", "foo = .1", "foo = 1.0-", "foo = :1.0"] {
        let mut cand = pkg("bar", "1.0-1");
        cand.requires = vec![bound.to_string()];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1")]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{bound}: {result:?}"
        );
    }
    // An unparsable comparison itself is unknown.
    let req = Capability::parse("foo = 2.0").expect("bound parses");
    let provide = Capability {
        name: "foo".to_string(),
        op: Some(CapOp::Equal),
        evr: Some("1.0-1-2".to_string()),
    };
    assert_eq!(req.satisfied_by(&provide), None);
}

#[test]
fn snapshot_binds_source_identity_not_binary_names() {
    // A dotted maintenance source producing only a
    // differently named subpackage binds; a snapshot
    // for another source, another target project or
    // repository, another candidate repository or arch,
    // or with no judged candidate cell does not. The
    // branch shape binds per cell: Tumbleweed x86_64
    // into Factory/standard beside Factory_ARM aarch64
    // into Factory:ARM/standard.
    let mapping = |candidate: &str, arch: &str, project: &str| RepoCellMapping {
        candidate_repository: candidate.to_string(),
        arch: arch.to_string(),
        target_project: project.to_string(),
        target_repository: "standard".to_string(),
    };
    let mappings = vec![
        mapping("openSUSE_Tumbleweed", "x86_64", "openSUSE:Factory"),
        mapping("openSUSE_Factory_ARM", "aarch64", "openSUSE:Factory:ARM"),
    ];
    let mut judged = cell(vec![pkg("libfoo1", "2.0-1")], vec![pkg("libfoo1", "1.0-1")]);
    judged.source_package = "foo.openSUSE_Leap_16.0_Update".to_string();
    judged.repository = "openSUSE_Tumbleweed".to_string();
    let mut arm = judged.clone();
    arm.project = "openSUSE:Factory:ARM".to_string();
    arm.repository = "openSUSE_Factory_ARM".to_string();
    arm.arch = "aarch64".to_string();
    assert!(snapshot_bound(
        &[judged.clone(), arm],
        &mappings,
        "foo.openSUSE_Leap_16.0_Update"
    ));
    assert!(!snapshot_bound(
        std::slice::from_ref(&judged),
        &mappings,
        "foo"
    ));
    // A subset of the mapped cells binds nothing: the
    // aarch64 mapping returned no cell, so that cell
    // went unjudged however clean x86_64 reads.
    assert!(!snapshot_bound(
        std::slice::from_ref(&judged),
        &mappings,
        "foo.openSUSE_Leap_16.0_Update"
    ));
    // No mapping requested binds nothing.
    assert!(!snapshot_bound(
        std::slice::from_ref(&judged),
        &[],
        "foo.openSUSE_Leap_16.0_Update"
    ));
    // A cell landing in a target project no mapping
    // named, or in a target repository no mapping
    // named, or built in a candidate repository/arch
    // no mapping named, is unbound however clean.
    for mutate in [
        |cell: &mut RepoCell| cell.project = "devel:foo".to_string(),
        |cell: &mut RepoCell| cell.target_repository = "openSUSE_Tumbleweed".to_string(),
        |cell: &mut RepoCell| cell.repository = "openSUSE_Factory".to_string(),
        |cell: &mut RepoCell| cell.arch = "aarch64".to_string(),
    ] {
        let mut foreign = judged.clone();
        mutate(&mut foreign);
        assert!(!snapshot_bound(
            &[foreign],
            &mappings,
            "foo.openSUSE_Leap_16.0_Update"
        ));
    }
    let mut empty = judged.clone();
    empty.candidate.clear();
    assert!(!snapshot_bound(
        &[empty],
        &mappings,
        "foo.openSUSE_Leap_16.0_Update"
    ));
    let mut unjudged = judged;
    unjudged.judged = false;
    assert!(!snapshot_bound(
        &[unjudged],
        &mappings,
        "foo.openSUSE_Leap_16.0_Update"
    ));
}

#[test]
fn clean_replacement_passes() {
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["libbar.so.1()(64bit)".to_string()];
    let mut lib = pkg("libbar1", "1.0-1");
    lib.provides = vec!["libbar.so.1()(64bit)".to_string()];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), lib]),
        CheckOutcome::Pass
    );
}

#[test]
fn foreign_arch_candidate_or_provider_is_unknown() {
    // A candidate arch outside the cell, noarch and the
    // cell's compat arches is Unknown, never Pass: the
    // snapshot does not describe this cell's build.
    for arch in ["aarch64", "armv7l", "src", "nosrc"] {
        let mut cand = pkg("foo", "2.0-1");
        cand.arch = arch.to_string();
        let outcome = outcome(vec![cand], vec![pkg("foo", "1.0-1")]);
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{arch}: {outcome:?}"
        );
    }
    // Compat and noarch candidates judge normally.
    for arch in ["i586", "noarch"] {
        let mut cand = pkg("foo", "2.0-1");
        cand.arch = arch.to_string();
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Pass,
            "{arch}"
        );
    }
    // A sole provider on a foreign arch does not satisfy
    // the candidate requirement: it is not installable
    // in this cell.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["libbar.so.1()(64bit)".to_string()];
    let mut lib = pkg("libbar1", "1.0-1");
    lib.arch = "aarch64".to_string();
    lib.provides = vec!["libbar.so.1()(64bit)".to_string()];
    let outcome = outcome(vec![cand], vec![pkg("foo", "1.0-1"), lib]);
    assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
}

#[test]
fn unresolved_candidate_requirement_fails() {
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["libgone.so.2()(64bit)".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn unversioned_provide_satisfies_versioned_requirement() {
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["bar >= 2.0".to_string()];
    // The unversioned alias satisfies by name; the
    // self-provide at 3.0-1 satisfies by version.
    let mut bar = pkg("bar", "3.0-1");
    bar.provides = vec!["bar".to_string()];
    assert_eq!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), bar]),
        CheckOutcome::Pass
    );
    let old_bar = pkg("bar", "1.0-1");
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), old_bar]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn candidate_sibling_requirement_shapes_pass() {
    // Recorded intra-source sibling requirement
    // shapes from the published repository. A
    // `-lang` sibling requires the base name at the
    // build version; the sibling providing it
    // carries the alias unversioned. A dictionary
    // sibling requires the base package, which
    // obsoletes a virtual provide the sibling
    // carries. Both pass; the same shapes against a
    // surviving target provider stay strict.
    let mut lang = pkg("foo-lang", "2.0-1");
    lang.arch = "noarch".to_string();
    lang.provides = vec!["locale(foo:ar)".to_string()];
    lang.requires = vec!["foo-base = 2.0".to_string()];
    let mut lib = pkg("libfoo", "2.0-1");
    lib.provides = vec!["foo-base".to_string()];
    assert_eq!(
        outcome(
            vec![lang.clone(), lib],
            vec![pkg("foo-lang", "1.0-1"), pkg("libfoo", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    // The unversioned alias on a survivor satisfies
    // the versioned requirement by name as well: the
    // solver resolves the published shape either way.
    let mut survivor_lib = pkg("barfoo", "1.0-1");
    survivor_lib.provides = vec!["foo-base".to_string()];
    assert_eq!(
        outcome(vec![lang], vec![pkg("foo-lang", "1.0-1"), survivor_lib]),
        CheckOutcome::Pass
    );
    let mut dict = pkg("dict-af", "2.0-1");
    dict.arch = "noarch".to_string();
    dict.provides = vec![
        "locale(spellchecker:af)".to_string(),
        "dict-african".to_string(),
    ];
    dict.requires = vec!["dict-base".to_string()];
    let mut base = pkg("dict-base", "2.0-1");
    base.obsoletes = vec!["dict-african".to_string()];
    assert_eq!(
        outcome(
            vec![dict, base],
            vec![pkg("dict-af", "1.0-1"), pkg("dict-base", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn candidate_sibling_version_mismatch_fails() {
    // A sibling provide is still version-tested: the
    // intra-source shape skips obsoletes only,
    // never `satisfied_by`.
    let mut app = pkg("app", "2.0-1");
    app.requires = vec!["foo >= 99".to_string()];
    let mut foo = pkg("foo", "1.0-1");
    foo.provides = vec!["foo = 1.0".to_string()];
    assert!(matches!(
        outcome(
            vec![app, foo],
            vec![pkg("app", "1.0-1"), pkg("foo", "1.0-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn candidate_sibling_explicit_conflict_fails() {
    // The recorded dictionary shape obsoletes a virtual
    // provide; an explicit Conflicts between siblings
    // is not that shape and must not pass, in either
    // direction.
    for provider_conflicts in [true, false] {
        let mut app = pkg("app", "2.0-1");
        app.requires = vec!["foo".to_string()];
        let mut foo = pkg("foo", "2.0-1");
        if provider_conflicts {
            foo.conflicts = vec!["app".to_string()];
        } else {
            app.conflicts = vec!["foo".to_string()];
        }
        assert!(
            matches!(
                outcome(
                    vec![app, foo],
                    vec![pkg("app", "1.0-1"), pkg("foo", "1.0-1")]
                ),
                CheckOutcome::Fail { .. }
            ),
            "provider_conflicts={provider_conflicts}"
        );
    }
}

#[test]
fn dropped_capability_breaking_survivor_fails() {
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.provides = vec!["libfoo.so.2()(64bit)".to_string()];
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    assert!(matches!(
        outcome(vec![new_lib], vec![old_lib, user]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn preexisting_unresolved_does_not_fail() {
    let mut broken = pkg("broken", "1.0-1");
    broken.requires = vec!["libgone.so.9()(64bit)".to_string()];
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), broken]),
        CheckOutcome::Pass
    );
}

#[test]
fn singlespec_rename_with_obsoletes_and_provides_passes() {
    // Renamed candidate obsoletes and provides the old
    // name: the old binary leaves the merged set, its
    // files do not clash, and dependents still resolve.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["oldfoo".to_string()];
    let mut cand = pkg("newfoo", "2.0-1");
    cand.obsoletes = vec!["oldfoo < 2.0".to_string()];
    cand.provides = vec!["oldfoo = 2.0-1".to_string()];
    cand.files = vec![file("/usr/bin/oldfoo")];
    assert_eq!(
        outcome(vec![cand], vec![pkg("oldfoo", "1.0-1"), user]),
        CheckOutcome::Pass
    );
}

#[test]
fn rename_without_provides_breaks_dependent() {
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["oldfoo".to_string()];
    let mut cand = pkg("newfoo", "2.0-1");
    cand.obsoletes = vec!["oldfoo".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("oldfoo", "1.0-1"), user]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn co_installable_file_conflict_fails() {
    let mut cand = pkg("foo", "2.0-1");
    cand.files.push(PackageFile {
        digest: Some("candidate-bytes".to_string()),
        ..file("/usr/share/shared")
    });
    let mut other = pkg("other", "1.0-1");
    other.files.push(PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/share/shared")
    });
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn identical_file_and_shared_dir_pass() {
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![
        PackageFile {
            is_dir: true,
            digest: None,
            ..file("/usr/share/foo")
        },
        file("/usr/share/foo/data"),
    ];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![
        PackageFile {
            is_dir: true,
            digest: None,
            ..file("/usr/share/foo")
        },
        file("/usr/share/foo/data"),
    ];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Pass
    );
}

#[test]
fn conflicting_packages_may_share_files() {
    let mut cand = pkg("foo", "2.0-1");
    cand.conflicts = vec!["other".to_string()];
    cand.files = vec![PackageFile {
        digest: Some("a".to_string()),
        ..file("/usr/bin/shared")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![PackageFile {
        digest: Some("b".to_string()),
        ..file("/usr/bin/shared")
    }];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Pass
    );
}

#[test]
fn ghost_symlink_clash_is_not_hidden() {
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        ghost: true,
        digest: None,
        link_target: Some("/etc/foo.conf".to_string()),
        ..file("/etc/alternatives/foo")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![PackageFile {
        digest: Some("real".to_string()),
        ..file("/etc/alternatives/foo")
    }];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn empty_unread_and_partial_are_unknown_never_pass() {
    assert!(matches!(
        installcheck_outcome(None),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        installcheck_outcome(Some(&[])),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        outcome(vec![], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        outcome(vec![pkg("foo", "2.0-1")], vec![]),
        CheckOutcome::Unknown { .. }
    ));
    let mut partial = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
    partial.complete = false;
    assert!(matches!(
        installcheck_outcome(Some(&[partial])),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn unjudged_cell_is_ignored_and_no_judged_cell_is_unknown() {
    let mut unjudged = cell(vec![], vec![]);
    unjudged.judged = false;
    unjudged.arch = "ppc64le".to_string();
    assert!(matches!(
        installcheck_outcome(Some(&[unjudged.clone()])),
        CheckOutcome::Unknown { .. }
    ));
    let judged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
    assert_eq!(
        installcheck_outcome(Some(&[unjudged, judged])),
        CheckOutcome::Pass
    );
}

#[test]
fn unparsable_inputs_are_unknown() {
    for bad in [
        "(foo unless bar)",
        "foo >=",
        "foo >= ",
        "foo => 1.0",
        "foo >= x:y",
        "",
    ] {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec![bad.to_string()];
        assert!(
            matches!(
                outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
                CheckOutcome::Unknown { .. }
            ),
            "{bad:?}"
        );
    }
    // Duplicate candidate binary.
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1"), pkg("foo", "2.0-2")],
            vec![pkg("foo", "1.0-1")]
        ),
        CheckOutcome::Unknown { .. }
    ));
    // Relative file path.
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![file("usr/bin/foo")];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn proven_failure_beats_unknown_cell() {
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["libgone.so.2()(64bit)".to_string()];
    let failing = cell(vec![cand], vec![pkg("foo", "1.0-1")]);
    let mut unknown = cell(vec![pkg("bar", "2.0-1")], vec![pkg("bar", "1.0-1")]);
    unknown.repository = "standard".to_string();
    unknown.arch = "aarch64".to_string();
    unknown.complete = false;
    assert!(matches!(
        installcheck_outcome(Some(&[failing, unknown])),
        CheckOutcome::Fail { .. }
    ));
}
#[test]
fn parenthesised_capabilities_parse_and_resolve() {
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec![
        "pkgconfig(bar)".to_string(),
        "cmake(Baz)".to_string(),
        "perl(Module::Name)".to_string(),
        "python3dist(qux)".to_string(),
        "foo(x86-64) = 2.0-1".to_string(),
    ];
    cand.provides = vec!["foo(x86-64) = 2.0-1".to_string()];
    let mut lib = pkg("libbar", "1.0-1");
    lib.provides = vec![
        "pkgconfig(bar)".to_string(),
        "cmake(Baz)".to_string(),
        "perl(Module::Name)".to_string(),
        "python3dist(qux)".to_string(),
    ];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), lib]),
        CheckOutcome::Pass
    );
}

#[test]
fn range_with_requirement_judges_same_provider() {
    // The recorded Factory shape: a version range as
    // . One provider in
    // range resolves it; providers only outside it
    // fail, even when two provider versions would
    // satisfy the bounds separately (that is the
    // false Pass expanding  into two plain
    // requirements would earn).
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar >= 1.0 with bar < 2.0)".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "1.5-1")]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "0.5-1"),
                pkg("bar", "2.5-1")
            ]
        ),
        CheckOutcome::Fail { .. }
    ));
    // A parenthesised plain requirement is the plain
    // requirement, judged the same way.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar >= 1.0)".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "1.5-1")]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "0.5-1")]),
        CheckOutcome::Fail { .. }
    ));
    // The recorded generator-name shape, an
    // unversioned provide satisfying both bounds by
    // name (the plain-requirement reading), a sibling
    // provider, and a conflicting sole in-range
    // provider all judge as their plain forms do.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(python3.13dist(bar) < 2.0 with python3.13dist(bar) >= 1.0)".to_string()];
    let mut provider = pkg("provider", "1.0-1");
    provider.provides = vec!["python3.13dist(bar) = 1.5".to_string()];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), provider]),
        CheckOutcome::Pass
    );
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar >= 1.0 with bar < 2.0)".to_string()];
    let mut provider = pkg("provider", "1.0-1");
    provider.provides = vec!["bar".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), provider.clone()]
        ),
        CheckOutcome::Pass
    );
    provider.conflicts = vec!["foo".to_string()];
    assert!(matches!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), provider]),
        CheckOutcome::Fail { .. }
    ));
    let mut sibling = pkg("foo-lib", "2.0-1");
    sibling.provides = vec!["bar = 1.5".to_string()];
    assert_eq!(
        outcome(
            vec![cand, sibling],
            vec![pkg("foo", "1.0-1"), pkg("foo-lib", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    // A survivor range requirement the replacement
    // moves out of range is a proven dropped Fail;
    // staying in range passes.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo >= 1.0 with foo < 2.0)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.5-1"), user.clone()]
        ),
        CheckOutcome::Fail { .. }
    ));
    assert_eq!(
        outcome(vec![pkg("foo", "1.6-1")], vec![pkg("foo", "1.5-1"), user]),
        CheckOutcome::Pass
    );
    // Every other rich shape stays unjudged: a
    // nested group and a mixed shape read Unknown
    // on the candidate, never a guessed verdict. A
    // different-name `with` and unversioned `with`
    // sides are judged in
    // `with_requirement_judges_same_provider`, and
    // `and` and else branches in their own tests.
    for bad in [
        "(bar >= 1.0 unless bar < 2.0)",
        "((bar >= 1.0 with bar < 2.0))",
        "(bar >= 1.0 with bar < 2.0 or baz)",
    ] {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec![bad.to_string()];
        assert!(
            matches!(
                outcome(
                    vec![cand],
                    vec![
                        pkg("foo", "1.0-1"),
                        pkg("bar", "1.5-1"),
                        pkg("baz", "1.0-1")
                    ]
                ),
                CheckOutcome::Unknown { .. }
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn or_requirement_judges_alternatives() {
    // The recorded rich alternative shape: one
    // alternative satisfied by a co-installable
    // provider resolves the requirement, versioned
    // alternatives take the version test, and no
    // alternative satisfied is a proven unresolved
    // Fail, never an unparsable Unknown.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar >= 2.0 or baz)".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "2.5-1")]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
    // Three alternatives, a file-path alternative, and
    // a sibling provider judge as their plain forms do.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar or /usr/bin/baz or qux >= 1.0)".to_string()];
    let mut provider = pkg("provider", "1.0-1");
    provider.files = vec![file("/usr/bin/baz")];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), provider]),
        CheckOutcome::Pass
    );
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar or baz)".to_string()];
    let mut sibling = pkg("foo-lib", "2.0-1");
    sibling.provides = vec!["baz = 1.0".to_string()];
    assert_eq!(
        outcome(
            vec![cand, sibling],
            vec![pkg("foo", "1.0-1"), pkg("foo-lib", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    // A conflicting sole provider of one alternative
    // does not resolve it; the other alternative's
    // clean provider still does.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar or baz)".to_string()];
    let mut bar = pkg("bar", "1.0-1");
    bar.conflicts = vec!["foo".to_string()];
    assert!(matches!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), bar.clone()]),
        CheckOutcome::Fail { .. }
    ));
    assert_eq!(
        outcome(
            vec![cand],
            vec![pkg("foo", "1.0-1"), bar, pkg("baz", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    // A survivor alternative requirement the
    // replacement drops one side of still resolves on
    // the other; dropping both is a proven Fail.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo >= 2.0 or baz)".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "1.5-1")],
            vec![pkg("foo", "2.5-1"), pkg("baz", "1.0-1"), user.clone()]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(vec![pkg("foo", "1.5-1")], vec![pkg("foo", "2.5-1"), user]),
        CheckOutcome::Fail { .. }
    ));
    // Sole satisfaction by a plausible dropped
    // output is unproven for an alternatives
    // requirement too; the other alternative's clean
    // provider resolves it.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo-tools or baz)".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user.clone()],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                pkg("baz", "1.0-1"),
                user
            ],
        ),
        CheckOutcome::Pass
    );
    // Replay classification: an alternatives
    // requirement recorded on a snapshot row that
    // neither alternative satisfies in the snapshot
    // counts snapshot-broken; the same requirement on
    // a candidate the snapshot does not carry stays a
    // false positive.
    let mut broken = pkg("foo", "1.0-1");
    broken.requires = vec!["(bar or baz)".to_string()];
    let mut broken_cand = pkg("foo", "2.0-1");
    broken_cand.requires = vec!["(bar or baz)".to_string()];
    let mut missing_cand = pkg("newpkg", "2.0-1");
    missing_cand.requires = vec!["(bar or baz)".to_string()];
    let report = replay_candidate_set(
        "openSUSE:Factory",
        "standard",
        "x86_64",
        Some(identity("replay-or")),
        vec![broken, pkg("newpkg", "1.0-1")],
        &[
            ReplayCase {
                name: "broken-or".to_string(),
                source_package: "foo".to_string(),
                candidate: vec![broken_cand],
                expected: ReplayExpectation::Pass,
            },
            ReplayCase {
                name: "missing-or".to_string(),
                source_package: "newpkg".to_string(),
                candidate: vec![missing_cand],
                expected: ReplayExpectation::Pass,
            },
        ],
    );
    assert_eq!(
        (report.snapshot_broken, report.false_positives),
        (1, 1),
        "{report:?}"
    );
    // Same-name alternatives judge per provider
    // version: a version between them satisfies
    // neither, either side satisfies one.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar < 1.0 or bar >= 2.0)".to_string()];
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "1.5-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "2.5-1")]),
        CheckOutcome::Pass
    );
    // An alternatives requirement is not an exact-EVR
    // pin: the old build naming the survivor only as
    // one alternative does not bind it as a plausible
    // dropped output.
    let mut old = pkg("foo", "1.0-1");
    old.requires = vec!["(otherlib = 1.0-1 or baz)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["otherlib".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, pkg("otherlib", "1.0-1"), user],
        ),
        CheckOutcome::Pass
    );
    // Rich alternatives in conflicts stay unparsable:
    // the judged shape is a requirement shape only.
    let mut cand = pkg("foo", "2.0-1");
    cand.conflicts = vec!["(bar or baz)".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    // Mixed and nested rich shapes stay unjudged: an
    // alternative carrying its own boolean operator
    // reads Unknown on the candidate, never a guessed
    // verdict.
    for bad in [
        "(bar or baz and qux)",
        "(bar or (baz or qux))",
        "(bar or)",
        "(or bar)",
        "(bar or baz >= )",
    ] {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec![bad.to_string()];
        assert!(
            matches!(
                outcome(
                    vec![cand],
                    vec![
                        pkg("foo", "1.0-1"),
                        pkg("bar", "1.0-1"),
                        pkg("baz", "1.0-1"),
                        pkg("qux", "1.0-1")
                    ]
                ),
                CheckOutcome::Unknown { .. }
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn conditional_requirement_judges_trigger() {
    // The recorded rich conditional shape: the required
    // capability resolving through a co-installable
    // provider resolves `(bar if baz)` whatever the
    // trigger, and no trigger provider in the judged
    // set resolves it vacuously. The required
    // capability proven unresolvable while a trigger
    // provider merely exists is Unknown, never a
    // guessed Fail: the trigger may not be installed
    // beside the requirer.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar >= 2.0 if baz)".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "2.5-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Unknown { .. }
    ));
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Pass
    );
    // A versioned trigger takes the version test: a
    // trigger provider below the bound cannot fire it.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if baz >= 2.0)".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("baz", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("baz", "2.5-1")]),
        CheckOutcome::Unknown { .. }
    ));
    // A trigger the requirer itself satisfies definitely
    // fires: the required capability proven
    // unresolvable is then a proven Fail.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if foo)".to_string()];
    assert!(matches!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Fail { .. }
    ));
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]),
        CheckOutcome::Pass
    );
    // A conflicting sole provider of the required
    // capability does not resolve it, and with the
    // trigger merely present that is Unknown; without
    // a trigger provider it is vacuous.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if baz)".to_string()];
    let mut bar = pkg("bar", "1.0-1");
    bar.conflicts = vec!["foo".to_string()];
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), bar.clone(), pkg("baz", "1.0-1")]
        ),
        CheckOutcome::Unknown { .. }
    ));
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), bar]),
        CheckOutcome::Pass
    );
    // A file-path required capability and a sibling
    // provider judge as their plain forms do; a
    // foreign-arch trigger provider cannot fire in
    // this cell.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(/usr/bin/bar if baz)".to_string()];
    assert_eq!(
        outcome(
            vec![cand],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if baz)".to_string()];
    let mut sibling = pkg("foo-lib", "2.0-1");
    sibling.provides = vec!["bar = 1.0".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone(), sibling],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-lib", "1.0-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    let mut foreign_baz = pkg("baz", "1.0-1");
    foreign_baz.arch = "aarch64".to_string();
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), foreign_baz]),
        CheckOutcome::Pass
    );
    // A survivor conditional the replacement moves out
    // of range is Unknown while the trigger merely
    // exists, Pass when the required capability still
    // resolves or the trigger cannot fire, and a
    // proven dropped Fail when the trigger definitely
    // fires: satisfied by the candidate replacement,
    // or by the survivor itself.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo >= 2.0 if baz)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "1.5-1")],
            vec![pkg("foo", "2.5-1"), pkg("baz", "1.0-1"), user.clone()]
        ),
        CheckOutcome::Unknown { .. }
    ));
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.6-1")],
            vec![pkg("foo", "2.5-1"), pkg("baz", "1.0-1"), user.clone()]
        ),
        CheckOutcome::Pass
    );
    assert_eq!(
        outcome(vec![pkg("foo", "1.5-1")], vec![pkg("foo", "2.5-1"), user]),
        CheckOutcome::Pass
    );
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["bar".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(bar if foo)".to_string()];
    assert!(matches!(
        outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]),
        CheckOutcome::Fail { .. }
    ));
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(bar if user)".to_string()];
    assert!(matches!(
        outcome(vec![pkg("foo", "2.0-1")], vec![old, user]),
        CheckOutcome::Fail { .. }
    ));
    // Sole satisfaction by a plausible dropped output
    // is unproven for a conditional requirement while
    // the trigger can fire; a clean provider resolves
    // it, and no trigger provider makes it vacuous
    // however the required capability is provided.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo-tools if baz)".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![
            pkg("foo", "1.0-1"),
            pkg("foo-tools", "1.0-1"),
            pkg("baz", "1.0-1"),
            user.clone(),
        ],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut clean = pkg("tools-provider", "1.0-1");
    clean.provides = vec!["foo-tools".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                pkg("baz", "1.0-1"),
                clean,
                user.clone()
            ],
        ),
        CheckOutcome::Pass
    );
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user],
        ),
        CheckOutcome::Pass
    );
    // A sibling candidate output satisfying the
    // trigger is not definitely installed beside a
    // candidate requirer: Unknown, never a Fail.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if baz)".to_string()];
    assert!(matches!(
        outcome(
            vec![cand, pkg("baz", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg("baz", "1.0-1")]
        ),
        CheckOutcome::Unknown { .. }
    ));
    // Unparsable provide text naming a judged
    // survivor conditional's trigger hides whether
    // the trigger fires, so the vacuous reading is
    // unproven: Unknown, on the dropped-requirement
    // arm and on the dropped-output arm alike. The
    // same text beside a conditional this cell does
    // not judge poisons nothing.
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["(baz or qux)".to_string()];
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["bar".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(bar if baz)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, user.clone(), other.clone()]
        ),
        CheckOutcome::Unknown { .. }
    ));
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo-tools if baz)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                user,
                other.clone()
            ]
        ),
        CheckOutcome::Unknown { .. }
    ));
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(bar if baz)".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1"), user, other]
        ),
        CheckOutcome::Pass
    );
    // Replay classification: a self-triggered
    // conditional recorded on a snapshot row that
    // nothing in the snapshot satisfies counts
    // snapshot-broken; the same shape on a candidate
    // the snapshot does not carry stays a false
    // positive.
    let mut broken = pkg("foo", "1.0-1");
    broken.requires = vec!["(bar if foo)".to_string()];
    let mut broken_cand = pkg("foo", "2.0-1");
    broken_cand.requires = vec!["(bar if foo)".to_string()];
    let mut missing_cand = pkg("newpkg", "2.0-1");
    missing_cand.requires = vec!["(bar if newpkg)".to_string()];
    let report = replay_candidate_set(
        "openSUSE:Factory",
        "standard",
        "x86_64",
        Some(identity("replay-if")),
        vec![broken, pkg("newpkg", "1.0-1")],
        &[
            ReplayCase {
                name: "broken-if".to_string(),
                source_package: "foo".to_string(),
                candidate: vec![broken_cand],
                expected: ReplayExpectation::Pass,
            },
            ReplayCase {
                name: "missing-if".to_string(),
                source_package: "newpkg".to_string(),
                candidate: vec![missing_cand],
                expected: ReplayExpectation::Pass,
            },
        ],
    );
    assert_eq!(
        (report.snapshot_broken, report.false_positives),
        (1, 1),
        "{report:?}"
    );
    // A conditional requirement is not an exact-EVR
    // pin: the old build naming the survivor only
    // conditionally does not bind it as a plausible
    // dropped output.
    let mut old = pkg("foo", "1.0-1");
    old.requires = vec!["(otherlib = 1.0-1 if baz)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["otherlib".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, pkg("otherlib", "1.0-1"), pkg("baz", "1.0-1"), user],
        ),
        CheckOutcome::Pass
    );
    // Rich conditionals in conflicts stay unparsable:
    // the judged shape is a requirement shape only.
    let mut cand = pkg("foo", "2.0-1");
    cand.conflicts = vec!["(bar if baz)".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    // Mixed or nested rich shapes stay unjudged: a
    // side carrying its own boolean operator reads
    // Unknown on the candidate, never a guessed
    // verdict. Else branches are judged in
    // `else_requirement_judges_branches`.
    for bad in [
        "(bar or baz if qux)",
        "(bar if baz and qux)",
        "((bar if baz))",
        "(bar if)",
        "(if baz)",
        "(bar if baz >= )",
    ] {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec![bad.to_string()];
        assert!(
            matches!(
                outcome(
                    vec![cand],
                    vec![
                        pkg("foo", "1.0-1"),
                        pkg("bar", "1.0-1"),
                        pkg("baz", "1.0-1"),
                        pkg("qux", "1.0-1")
                    ]
                ),
                CheckOutcome::Unknown { .. }
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn with_requirement_judges_same_provider() {
    // The rich `with` shape: both sides must be
    // provided by one provider binary together. One
    // co-installable joint provider resolves it;
    // split providers are a proven unresolved Fail,
    // never the false Pass expanding `with` into two
    // plain requirements would earn, and a joint
    // provider failing one side's version test does
    // not resolve it beside a separate provider of
    // that side.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar >= 2.0 with baz)".to_string()];
    let mut joint = pkg("bar", "2.5-1");
    joint.provides = vec!["baz".to_string()];
    assert_eq!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), joint]),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "2.5-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut low_joint = pkg("provider", "1.0-1");
    low_joint.provides = vec!["bar = 1.0".to_string(), "baz".to_string()];
    assert!(matches!(
        outcome(
            vec![cand],
            vec![pkg("foo", "1.0-1"), low_joint, pkg("bar", "2.5-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
    // Unversioned sides are the same shape, on
    // different names and on one name alike.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar with baz >= 1.0)".to_string()];
    let mut joint = pkg("provider", "1.0-1");
    joint.provides = vec!["bar".to_string(), "baz = 1.5".to_string()];
    assert_eq!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), joint]),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(
            vec![cand],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.5-1")
            ]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar >= 1.0 with bar)".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "1.5-1")]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "0.5-1")]),
        CheckOutcome::Fail { .. }
    ));
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar with bar)".to_string()];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]),
        CheckOutcome::Pass
    );
    // A file-path side, a sibling provider, a
    // conflicting sole joint provider, and a
    // foreign-arch joint provider judge as their
    // plain forms do.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(/usr/bin/bar with baz)".to_string()];
    let mut joint = pkg("provider", "1.0-1");
    joint.files = vec![file("/usr/bin/bar")];
    joint.provides = vec!["baz".to_string()];
    assert_eq!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), joint]),
        CheckOutcome::Pass
    );
    let mut owner = pkg("owner", "1.0-1");
    owner.files = vec![file("/usr/bin/bar")];
    assert!(matches!(
        outcome(
            vec![cand],
            vec![pkg("foo", "1.0-1"), owner, pkg("baz", "1.0-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar with baz)".to_string()];
    let mut sibling = pkg("foo-lib", "2.0-1");
    sibling.provides = vec!["bar".to_string(), "baz".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone(), sibling],
            vec![pkg("foo", "1.0-1"), pkg("foo-lib", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    let mut joint = pkg("provider", "1.0-1");
    joint.provides = vec!["bar".to_string(), "baz".to_string()];
    joint.conflicts = vec!["foo".to_string()];
    assert!(matches!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), joint.clone()]),
        CheckOutcome::Fail { .. }
    ));
    joint.conflicts = Vec::new();
    joint.arch = "aarch64".to_string();
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), joint]),
        CheckOutcome::Fail { .. }
    ));
    // A survivor `with` requirement the replacement
    // splits across two providers is a proven
    // dropped Fail, whichever side names the
    // replaced capability; the replacement still
    // providing both sides passes.
    let mut old = pkg("foo", "1.5-1");
    old.provides = vec!["qux".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo >= 1.0 with qux)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old.clone(), pkg("qux", "1.0-1"), user.clone()]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut user_swapped = pkg("user", "1.0-1");
    user_swapped.requires = vec!["(qux with foo >= 1.0)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old.clone(), pkg("qux", "1.0-1"), user_swapped]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut cand = pkg("foo", "2.0-1");
    cand.provides = vec!["qux".to_string()];
    assert_eq!(
        outcome(vec![cand], vec![old, pkg("qux", "1.0-1"), user]),
        CheckOutcome::Pass
    );
    // Sole satisfaction by a plausible dropped
    // output is unproven for a `with` requirement
    // too; a clean joint provider resolves it.
    let mut dropped = pkg("foo-tools", "1.0-1");
    dropped.provides = vec!["baz".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo-tools with baz)".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![pkg("foo", "1.0-1"), dropped.clone(), user.clone()],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut clean = pkg("tools-provider", "1.0-1");
    clean.provides = vec!["foo-tools".to_string(), "baz".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), dropped, clean, user]
        ),
        CheckOutcome::Pass
    );
    // Unparsable survivor text naming the second
    // side touches the candidate requirement and
    // poisons the cell; text naming neither side
    // stays lenient.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar with baz)".to_string()];
    let mut joint = pkg("bar", "1.0-1");
    joint.provides = vec!["baz".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.requires = vec!["(baz unless qux)".to_string()];
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), joint.clone(), other]
        ),
        CheckOutcome::Unknown { .. }
    ));
    let mut other = pkg("other", "1.0-1");
    other.requires = vec!["(qux unless zap)".to_string()];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), joint, other]),
        CheckOutcome::Pass
    );
    // The requirer itself as joint provider
    // resolves it, and unparsable co-installability
    // text beside the surviving joint provider of a
    // replaced capability poisons the cell: the
    // pair-scoped arm reads both sides too.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar with baz)".to_string()];
    cand.provides = vec!["bar".to_string(), "baz".to_string()];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Pass
    );
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["baz".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(baz with qux)".to_string()];
    let mut joint = pkg("provider", "1.0-1");
    joint.provides = vec!["baz".to_string(), "qux".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old.clone(), user.clone(), joint.clone()]
        ),
        CheckOutcome::Pass
    );
    joint.conflicts = vec!["(user and zap)".to_string()];
    assert!(matches!(
        outcome(vec![pkg("foo", "2.0-1")], vec![old, user, joint]),
        CheckOutcome::Unknown { .. }
    ));
    // Replay classification: a `with` requirement
    // recorded on a snapshot row that only split
    // providers name in the snapshot counts
    // snapshot-broken; the same requirement on a
    // candidate the snapshot does not carry stays a
    // false positive.
    let mut broken = pkg("foo", "1.0-1");
    broken.requires = vec!["(bar with baz)".to_string()];
    let mut broken_cand = pkg("foo", "2.0-1");
    broken_cand.requires = vec!["(bar with baz)".to_string()];
    let mut missing_cand = pkg("newpkg", "2.0-1");
    missing_cand.requires = vec!["(bar with baz)".to_string()];
    let report = replay_candidate_set(
        "openSUSE:Factory",
        "standard",
        "x86_64",
        Some(identity("replay-with")),
        vec![
            broken,
            pkg("newpkg", "1.0-1"),
            pkg("bar", "1.0-1"),
            pkg("baz", "1.0-1"),
        ],
        &[
            ReplayCase {
                name: "broken-with".to_string(),
                source_package: "foo".to_string(),
                candidate: vec![broken_cand],
                expected: ReplayExpectation::Pass,
            },
            ReplayCase {
                name: "missing-with".to_string(),
                source_package: "newpkg".to_string(),
                candidate: vec![missing_cand],
                expected: ReplayExpectation::Pass,
            },
        ],
    );
    assert_eq!(
        (report.snapshot_broken, report.false_positives),
        (1, 1),
        "{report:?}"
    );
    // An equality side binds, so a `with`
    // requirement is an exact-EVR pin in both
    // directions, unlike an alternative or a
    // conditional trigger: the old build naming the
    // survivor in a `with` binds it as a plausible
    // dropped output, and a derived survivor pinning
    // the old build in a `with` reads its broken
    // requirement Unknown, never a proven Fail.
    let mut old = pkg("foo", "1.0-1");
    old.requires = vec!["(otherlib = 1.0-1 with baz)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["otherlib".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![old, pkg("otherlib", "1.0-1"), pkg("baz", "1.0-1"), user],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Both equality sides pin: the second side
    // binds its survivor the same way.
    let mut old = pkg("foo", "1.0-1");
    old.requires = vec!["(otherlib = 1.0-1 with bazlib = 1.0-1)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["bazlib".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![old, pkg("otherlib", "1.0-1"), pkg("bazlib", "1.0-1"), user],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["baz".to_string()];
    let mut tools = pkg("foo-tools", "0.9-1");
    tools.requires = vec!["(foo = 1.0-1 with baz)".to_string()];
    let mut cand = pkg("foo", "2.0-1");
    cand.provides = vec!["baz".to_string()];
    let result = outcome(vec![cand], vec![old, tools]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Rich `with` in conflicts stays unparsable:
    // the judged shape is a requirement shape only.
    let mut cand = pkg("foo", "2.0-1");
    cand.conflicts = vec!["(bar with baz)".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    // Mixed and nested rich shapes stay unjudged: a
    // side carrying its own boolean operator reads
    // Unknown on the candidate, never a guessed
    // verdict.
    for bad in [
        "(bar unless baz)",
        "(bar with baz else qux)",
        "(bar with baz with qux)",
        "(bar with baz or qux)",
        "(bar with baz if qux)",
        "((bar with baz))",
        "(bar with)",
        "(with baz)",
        "(bar with baz >= )",
    ] {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec![bad.to_string()];
        assert!(
            matches!(
                outcome(
                    vec![cand],
                    vec![
                        pkg("foo", "1.0-1"),
                        pkg("bar", "1.0-1"),
                        pkg("baz", "1.0-1"),
                        pkg("qux", "1.0-1")
                    ]
                ),
                CheckOutcome::Unknown { .. }
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn and_requirement_judges_each_side() {
    // The rich `and` shape: every side is required,
    // each through any co-installable provider, so
    // split providers resolve it - the exact reading
    // that would be a false Pass for `with`. One side
    // proven unresolvable is a proven unresolved
    // Fail, never an unparsable Unknown.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar >= 2.0 and baz)".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "2.5-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "2.5-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
    assert!(matches!(
        outcome(
            vec![cand],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Fail { .. }
    ));
    // Three sides, a file-path side, a sibling
    // provider, and a conflicting sole provider of
    // one side judge as their plain forms do.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar and baz and qux >= 1.0)".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1"),
                pkg("qux", "1.5-1")
            ]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(
            vec![cand],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(/usr/bin/bar and baz)".to_string()];
    let mut owner = pkg("owner", "1.0-1");
    owner.files = vec![file("/usr/bin/bar")];
    assert_eq!(
        outcome(
            vec![cand],
            vec![pkg("foo", "1.0-1"), owner, pkg("baz", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar and baz)".to_string()];
    let mut sibling = pkg("foo-lib", "2.0-1");
    sibling.provides = vec!["bar".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone(), sibling],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-lib", "1.0-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    let mut bar = pkg("bar", "1.0-1");
    bar.conflicts = vec!["foo".to_string()];
    assert!(matches!(
        outcome(
            vec![cand],
            vec![pkg("foo", "1.0-1"), bar, pkg("baz", "1.0-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
    // A survivor `and` requirement the replacement
    // drops one side of is a proven dropped Fail,
    // whichever side names the replaced capability;
    // the replacement still providing it passes.
    let mut old = pkg("foo", "1.5-1");
    old.provides = vec!["qux".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(qux and baz)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old.clone(), pkg("baz", "1.0-1"), user.clone()]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut user_swapped = pkg("user", "1.0-1");
    user_swapped.requires = vec!["(baz and qux)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old.clone(), pkg("baz", "1.0-1"), user_swapped]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut cand = pkg("foo", "2.0-1");
    cand.provides = vec!["qux".to_string()];
    assert_eq!(
        outcome(vec![cand], vec![old, pkg("baz", "1.0-1"), user]),
        CheckOutcome::Pass
    );
    // Sole satisfaction of one side by a plausible
    // dropped output is unproven; a clean provider
    // of that side resolves it.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(bar and foo-tools)".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![
            pkg("foo", "1.0-1"),
            pkg("foo-tools", "1.0-1"),
            pkg("bar", "1.0-1"),
            user.clone(),
        ],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut clean = pkg("tools-provider", "1.0-1");
    clean.provides = vec!["foo-tools".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                pkg("bar", "1.0-1"),
                clean,
                user
            ],
        ),
        CheckOutcome::Pass
    );
    // Unparsable survivor text naming the second
    // side touches the candidate requirement and
    // poisons the cell; text naming neither side
    // stays lenient.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar and baz)".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.requires = vec!["(baz unless qux)".to_string()];
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1"),
                other
            ]
        ),
        CheckOutcome::Unknown { .. }
    ));
    let mut other = pkg("other", "1.0-1");
    other.requires = vec!["(qux unless zap)".to_string()];
    assert_eq!(
        outcome(
            vec![cand],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1"),
                other
            ]
        ),
        CheckOutcome::Pass
    );
    // Replay classification: an `and` requirement
    // recorded on a snapshot row with one side
    // unsatisfied in the snapshot counts
    // snapshot-broken; the same requirement on a
    // candidate the snapshot does not carry stays a
    // false positive.
    let mut broken = pkg("foo", "1.0-1");
    broken.requires = vec!["(bar and baz)".to_string()];
    let mut broken_cand = pkg("foo", "2.0-1");
    broken_cand.requires = vec!["(bar and baz)".to_string()];
    let mut missing_cand = pkg("newpkg", "2.0-1");
    missing_cand.requires = vec!["(bar and baz)".to_string()];
    let report = replay_candidate_set(
        "openSUSE:Factory",
        "standard",
        "x86_64",
        Some(identity("replay-and")),
        vec![broken, pkg("newpkg", "1.0-1"), pkg("bar", "1.0-1")],
        &[
            ReplayCase {
                name: "broken-and".to_string(),
                source_package: "foo".to_string(),
                candidate: vec![broken_cand],
                expected: ReplayExpectation::Pass,
            },
            ReplayCase {
                name: "missing-and".to_string(),
                source_package: "newpkg".to_string(),
                candidate: vec![missing_cand],
                expected: ReplayExpectation::Pass,
            },
        ],
    );
    assert_eq!(
        (report.snapshot_broken, report.false_positives),
        (1, 1),
        "{report:?}"
    );
    // An equality side binds, so an `and`
    // requirement is an exact-EVR pin in both
    // directions, like a plain equality: the old
    // build naming the survivor in an `and` binds
    // it as a plausible dropped output, and a
    // derived survivor pinning the old build in an
    // `and` reads its broken requirement Unknown,
    // never a proven Fail.
    let mut old = pkg("foo", "1.0-1");
    old.requires = vec!["(otherlib = 1.0-1 and baz)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["otherlib".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![old, pkg("otherlib", "1.0-1"), pkg("baz", "1.0-1"), user],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["baz".to_string()];
    let mut tools = pkg("foo-tools", "0.9-1");
    tools.requires = vec!["(foo = 1.0-1 and baz)".to_string()];
    let mut cand = pkg("foo", "2.0-1");
    cand.provides = vec!["baz".to_string()];
    let result = outcome(vec![cand], vec![old, tools]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Rich `and` in conflicts stays unparsable: the
    // judged shape is a requirement shape only.
    let mut cand = pkg("foo", "2.0-1");
    cand.conflicts = vec!["(bar and baz)".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    // Mixed and nested rich shapes stay unjudged: a
    // side carrying its own boolean operator reads
    // Unknown on the candidate, never a guessed
    // verdict.
    for bad in [
        "(bar and baz or qux)",
        "(bar and baz with qux)",
        "(bar and baz if qux)",
        "(bar unless baz)",
        "((bar and baz))",
        "(bar and)",
        "(and baz)",
        "(bar and baz >= )",
    ] {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec![bad.to_string()];
        assert!(
            matches!(
                outcome(
                    vec![cand],
                    vec![
                        pkg("foo", "1.0-1"),
                        pkg("bar", "1.0-1"),
                        pkg("baz", "1.0-1"),
                        pkg("qux", "1.0-1")
                    ]
                ),
                CheckOutcome::Unknown { .. }
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn else_requirement_judges_branches() {
    // The rich `else` shape `(bar if baz else qux)`:
    // both branches resolving resolves it whatever
    // the trigger, no trigger provider makes the
    // else branch the requirement, and a definitely
    // firing trigger makes the required branch the
    // requirement. A trigger merely existing beside
    // one unresolvable branch is Unknown, never a
    // guessed verdict; both branches unresolvable
    // is a proven Fail.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar >= 2.0 if baz else qux)".to_string()];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "2.5-1"),
                pkg("baz", "1.0-1"),
                pkg("qux", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    // No trigger provider: the else branch alone
    // judges, the required branch irrelevant either
    // way.
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("qux", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "2.5-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
    // Trigger merely present: one branch
    // unresolvable is Unknown in either direction,
    // both unresolvable is a proven Fail.
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "2.5-1"),
                pkg("baz", "1.0-1")
            ]
        ),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![
                pkg("foo", "1.0-1"),
                pkg("baz", "1.0-1"),
                pkg("qux", "1.0-1")
            ]
        ),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("baz", "1.0-1")]),
        CheckOutcome::Fail { .. }
    ));
    // A trigger the requirer itself satisfies
    // definitely fires: the required branch alone
    // judges, the else branch irrelevant either way.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if foo else qux)".to_string()];
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("qux", "1.0-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]),
        CheckOutcome::Pass
    );
    // A versioned trigger below its bound cannot
    // fire, and a foreign-arch trigger provider
    // cannot fire in this cell: the else branch
    // judges.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if baz >= 2.0 else qux)".to_string()];
    assert_eq!(
        outcome(
            vec![cand],
            vec![
                pkg("foo", "1.0-1"),
                pkg("baz", "1.0-1"),
                pkg("qux", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if baz else qux)".to_string()];
    let mut foreign_baz = pkg("baz", "1.0-1");
    foreign_baz.arch = "aarch64".to_string();
    assert_eq!(
        outcome(
            vec![cand],
            vec![pkg("foo", "1.0-1"), foreign_baz, pkg("qux", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    // A file-path else branch and a sibling provider
    // of the required branch judge as their plain
    // forms do.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if baz else /usr/bin/qux)".to_string()];
    let mut owner = pkg("owner", "1.0-1");
    owner.files = vec![file("/usr/bin/qux")];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), owner]),
        CheckOutcome::Pass
    );
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["(bar if baz else qux)".to_string()];
    let mut sibling = pkg("foo-lib", "2.0-1");
    sibling.provides = vec!["bar".to_string()];
    assert_eq!(
        outcome(
            vec![cand, sibling],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-lib", "1.0-1"),
                pkg("baz", "1.0-1"),
                pkg("qux", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    // A survivor else requirement whose else branch
    // the replacement drops, with no trigger
    // provider, is a proven dropped Fail; the
    // replacement still providing it passes. With
    // the trigger merely present the same drop is
    // Unknown, and with the trigger definitely
    // firing through the replacement a dropped
    // required branch fails proven however the else
    // branch resolves.
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["qux".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(bar if baz else qux)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old.clone(), pkg("bar", "1.0-1"), user.clone()]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut cand = pkg("foo", "2.0-1");
    cand.provides = vec!["qux".to_string()];
    assert_eq!(
        outcome(
            vec![cand],
            vec![old.clone(), pkg("bar", "1.0-1"), user.clone()]
        ),
        CheckOutcome::Pass
    );
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, pkg("bar", "1.0-1"), pkg("baz", "1.0-1"), user]
        ),
        CheckOutcome::Unknown { .. }
    ));
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["bar".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(bar if foo else qux)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, pkg("qux", "1.0-1"), user]
        ),
        CheckOutcome::Fail { .. }
    ));
    // Sole satisfaction of either branch by a
    // plausible dropped output is unproven while
    // that branch can be the operative one: the
    // else branch beside a clean required branch
    // and a present trigger, the else branch with
    // no trigger provider at all, and the required
    // branch beside a clean else branch. A clean
    // provider of the dropped branch resolves it.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(bar if baz else foo-tools)".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![
            pkg("foo", "1.0-1"),
            pkg("foo-tools", "1.0-1"),
            pkg("bar", "1.0-1"),
            pkg("baz", "1.0-1"),
            user.clone(),
        ],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user.clone()],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut clean = pkg("tools-provider", "1.0-1");
    clean.provides = vec!["foo-tools".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1"),
                clean,
                user
            ],
        ),
        CheckOutcome::Pass
    );
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo-tools if baz else qux)".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![
            pkg("foo", "1.0-1"),
            pkg("foo-tools", "1.0-1"),
            pkg("baz", "1.0-1"),
            pkg("qux", "1.0-1"),
            user,
        ],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Unparsable provide text naming a judged
    // survivor else requirement's trigger hides
    // which branch is operative: Unknown. The same
    // text beside an else requirement this cell
    // does not judge poisons nothing.
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["(baz or zap)".to_string()];
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["bar".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(bar if baz else qux)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, pkg("qux", "1.0-1"), user.clone(), other.clone()]
        ),
        CheckOutcome::Unknown { .. }
    ));
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("qux", "1.0-1"),
                user,
                other
            ]
        ),
        CheckOutcome::Pass
    );
    // Unparsable co-installability text beside the
    // surviving provider of either branch of a
    // judged else requirement poisons the cell: the
    // pair-scoped arm reads both branches.
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["baz".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(baz if qux else zap)".to_string()];
    let mut provider = pkg("provider", "1.0-1");
    provider.provides = vec!["baz".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                old.clone(),
                user.clone(),
                provider.clone(),
                pkg("qux", "1.0-1"),
                pkg("zap", "1.0-1")
            ]
        ),
        CheckOutcome::Pass
    );
    provider.conflicts = vec!["(user unless zap)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                old.clone(),
                user.clone(),
                provider,
                pkg("qux", "1.0-1"),
                pkg("zap", "1.0-1")
            ]
        ),
        CheckOutcome::Unknown { .. }
    ));
    let mut provider = pkg("provider", "1.0-1");
    provider.provides = vec!["zap".to_string()];
    provider.conflicts = vec!["(user unless baz)".to_string()];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                old,
                user,
                pkg("baz", "1.0-1"),
                provider,
                pkg("qux", "1.0-1")
            ]
        ),
        CheckOutcome::Unknown { .. }
    ));
    // Replay classification: a self-triggered else
    // requirement recorded on a snapshot row with
    // its required branch unsatisfied in the
    // snapshot counts snapshot-broken; the same
    // shape on a candidate the snapshot does not
    // carry stays a false positive.
    let mut broken = pkg("foo", "1.0-1");
    broken.requires = vec!["(bar if foo else qux)".to_string()];
    let mut broken_cand = pkg("foo", "2.0-1");
    broken_cand.requires = vec!["(bar if foo else qux)".to_string()];
    let mut missing_cand = pkg("newpkg", "2.0-1");
    missing_cand.requires = vec!["(bar if newpkg else qux)".to_string()];
    let report = replay_candidate_set(
        "openSUSE:Factory",
        "standard",
        "x86_64",
        Some(identity("replay-else")),
        vec![broken, pkg("newpkg", "1.0-1"), pkg("qux", "1.0-1")],
        &[
            ReplayCase {
                name: "broken-else".to_string(),
                source_package: "foo".to_string(),
                candidate: vec![broken_cand],
                expected: ReplayExpectation::Pass,
            },
            ReplayCase {
                name: "missing-else".to_string(),
                source_package: "newpkg".to_string(),
                candidate: vec![missing_cand],
                expected: ReplayExpectation::Pass,
            },
        ],
    );
    assert_eq!(
        (report.snapshot_broken, report.false_positives),
        (1, 1),
        "{report:?}"
    );
    // An else requirement is not an exact-EVR pin:
    // the old build naming the survivor only in an
    // else branch does not bind it as a plausible
    // dropped output.
    let mut old = pkg("foo", "1.0-1");
    old.requires = vec!["(bar if baz else otherlib = 1.0-1)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["otherlib".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                old,
                pkg("otherlib", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1"),
                user
            ],
        ),
        CheckOutcome::Pass
    );
    // Rich else in conflicts stays unparsable: the
    // judged shape is a requirement shape only.
    let mut cand = pkg("foo", "2.0-1");
    cand.conflicts = vec!["(bar if baz else qux)".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    // Mixed and nested rich shapes stay unjudged: a
    // side carrying its own boolean operator, an
    // else arm with no trigger, and a second else
    // arm all read Unknown on the candidate, never
    // a guessed verdict.
    for bad in [
        "(bar else qux)",
        "(bar if baz else qux else zap)",
        "(bar if baz else qux or zap)",
        "(bar or baz if qux else zap)",
        "((bar if baz else qux))",
        "(bar if baz else)",
        "(bar if else qux)",
        "(bar if baz else qux >= )",
    ] {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec![bad.to_string()];
        assert!(
            matches!(
                outcome(
                    vec![cand],
                    vec![
                        pkg("foo", "1.0-1"),
                        pkg("bar", "1.0-1"),
                        pkg("baz", "1.0-1"),
                        pkg("qux", "1.0-1"),
                        pkg("zap", "1.0-1")
                    ]
                ),
                CheckOutcome::Unknown { .. }
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn unrelated_rich_dep_and_multilib_target_do_not_poison() {
    let mut other = pkg("other", "1.0-1");
    other.arch = "i586".to_string();
    other.requires = vec!["(liba or libb)".to_string()];
    other.provides = vec!["pkgconfig(other)".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg("foo", "0.9-1"), other]
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn conflicting_sole_provider_does_not_resolve() {
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["virt".to_string()];
    let mut provider = pkg("provider", "1.0-1");
    provider.provides = vec!["virt".to_string()];
    provider.conflicts = vec!["foo".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), provider]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn arch_switch_replaces_and_obsoletes_by_provide_replaces() {
    let mut cand = pkg("foo", "2.0-1");
    cand.arch = "noarch".to_string();
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Pass
    );
    let mut old = pkg("oldfoo", "1.0-1");
    old.provides = vec!["virtfoo".to_string()];
    let mut cand = pkg("newfoo", "2.0-1");
    cand.obsoletes = vec!["virtfoo".to_string()];
    cand.files = vec![file("/usr/bin/oldfoo")];
    assert_eq!(outcome(vec![cand], vec![old]), CheckOutcome::Pass);
}

#[test]
fn malformed_provide_operator_and_evr_are_unknown() {
    let mut cand = pkg("foo", "2.0-1");
    cand.provides = vec!["bar < 3.0".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    let mut cand = pkg("foo", "1:2:3");
    cand.evr = "1:2:3".to_string();
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn dir_against_file_and_identical_symlink() {
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        is_dir: true,
        digest: None,
        ..file("/usr/share/foo")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![file("/usr/share/foo")];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Fail { .. }
    ));
    let link = |digest: Option<String>| PackageFile {
        ghost: true,
        digest,
        link_target: Some("/etc/foo.conf".to_string()),
        ..file("/etc/alternatives/foo")
    };
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![link(None)];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![link(None)];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Pass
    );
}

#[test]
fn malformed_survivor_identity_touching_candidate_is_unknown() {
    // A survivor whose arch is malformed (padded, empty,
    // control bearing) rather than foreign, owning a
    // candidate path: the clash evidence is in the
    // snapshot and only the malformed arch hides it.
    // Unknown, never dropped as foreign.
    for arch in [" x86_64", "x86_64 ", "", "x86_64\u{1}"] {
        let mut other = pkg("other", "1.0-1");
        other.arch = arch.to_string();
        other.files = vec![file("/usr/bin/foo")];
        let outcome = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{arch:?}: {outcome:?}"
        );
    }
    // A malformed survivor owning the usrmerge
    // alias spelling of a candidate path touches it,
    // either direction.
    for (cand_path, surv_path) in [("/bin/foo", "/usr/bin/foo"), ("/usr/bin/foo", "/bin/foo")] {
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![file(cand_path)];
        let mut other = pkg("other", "1.0-1");
        other.arch = " x86_64".to_string();
        other.files = vec![file(surv_path)];
        let outcome = outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]);
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{cand_path} vs {surv_path}: {outcome:?}"
        );
    }
    // A case variant of the cell arch is a malformed
    // spelling, not a foreign arch.
    let mut other = pkg("other", "1.0-1");
    other.arch = "X86_64".to_string();
    other.files = vec![file("/usr/bin/foo")];
    assert!(matches!(
        outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Unknown { .. }
    ));
    // A survivor name outside the RPM name charset
    // collapsing to the replaced name touches it.
    let mut slashed = pkg("f/oo", "1.0-1");
    slashed.files = vec![file("/usr/share/other")];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), slashed]
        ),
        CheckOutcome::Unknown { .. }
    ));
    assert!(matches!(
        outcome(vec![pkg("foo/bar", "2.0-1")], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    // A well-formed foreign or source arch survivor is
    // not installable in the cell: its files clash with
    // nothing here.
    for arch in ["aarch64", "src", "nosrc"] {
        let mut other = pkg("other", "1.0-1");
        other.arch = arch.to_string();
        other.files = vec![file("/usr/bin/foo")];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Pass,
            "{arch}"
        );
    }
    // A malformed survivor that touches nothing the
    // candidate replaces or owns stays lenient: the
    // whole-repository target does not poison the cell.
    let mut other = pkg("other", "1.0-1");
    other.arch = " x86_64".to_string();
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Pass
    );
    // A survivor whose name is a malformed spelling of
    // the replaced name, or of a name the candidate
    // obsoletes, touches the replacement.
    let mut padded = pkg("foo ", "1.0-1");
    padded.files = vec![file("/usr/share/other")];
    assert!(matches!(
        outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), padded]),
        CheckOutcome::Unknown { .. }
    ));
    let mut cand = pkg("newfoo", "2.0-1");
    cand.obsoletes = vec!["oldfoo".to_string()];
    let mut padded = pkg("oldfoo ", "1.0-1");
    padded.files = vec![file("/usr/share/other")];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("oldfoo", "1.0-1"), padded]),
        CheckOutcome::Unknown { .. }
    ));
    // An empty-name survivor owning a candidate path
    // is malformed evidence touching the candidate; an
    // empty-name survivor touching nothing is lenient.
    let mut nameless = pkg("", "1.0-1");
    nameless.files = vec![file("/usr/bin/foo")];
    assert!(matches!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), nameless]
        ),
        CheckOutcome::Unknown { .. }
    ));
    let mut nameless = pkg("", "1.0-1");
    nameless.files = vec![file("/usr/bin/other")];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), nameless]
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn malformed_identity_hides_no_broken_requirement() {
    // A malformed-identity survivor requiring the
    // capability the replacement drops: its requirement
    // cannot be judged satisfied-before/after, so the
    // cell is Unknown, never a skipped Pass.
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.provides = vec!["libfoo.so.2()(64bit)".to_string()];
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    for mutate in [
        (|p: &mut BinaryPackage| p.arch = " x86_64".to_string()) as fn(&mut BinaryPackage),
        |p: &mut BinaryPackage| p.evr = "1:2:3".to_string(),
        |p: &mut BinaryPackage| p.name = "user ".to_string(),
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        mutate(&mut user);
        let outcome = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]);
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
    }
    // A control-bearing spelling of the dropped
    // capability in a survivor requirement touches the
    // replacement the same way.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1\u{1}()(64bit)".to_string()];
    assert!(matches!(
        outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]),
        CheckOutcome::Unknown { .. }
    ));
    // The replaced binary itself carrying a malformed
    // arch or EVR: what the replacement removes cannot
    // be read whole, so a dependent on its capability
    // is Unknown, never Pass.
    for mutate in [
        (|p: &mut BinaryPackage| p.arch = " x86_64".to_string()) as fn(&mut BinaryPackage),
        |p: &mut BinaryPackage| p.evr = "1:2:3".to_string(),
    ] {
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        mutate(&mut old);
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        let outcome = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
    }
}

#[test]
fn malformed_provider_satisfies_nothing_and_proven_fail_dominates() {
    // A malformed-identity provider satisfies no
    // candidate requirement, by provide or by owned
    // file path: unresolved on trustworthy evidence
    // fails, it does not pass on malformed evidence.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["/usr/bin/bar".to_string()];
    let mut padded = pkg("bar ", "1.0-1");
    padded.files = vec![file("/usr/bin/bar")];
    assert!(matches!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), padded]),
        CheckOutcome::Fail { .. }
    ));
    let mut bad_evr = pkg("bar", "1:2:3");
    bad_evr.files = vec![file("/usr/bin/bar")];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), bad_evr]),
        CheckOutcome::Fail { .. }
    ));
    // A proven failure in the cell dominates the
    // malformed-survivor Unknown.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["libgone.so.2()(64bit)".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.arch = " x86_64".to_string();
    other.files = vec![file("/usr/bin/foo")];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Fail { .. }
    ));
    // Candidate identity and capability names carrying
    // control characters are malformed, like
    // whitespace.
    assert!(matches!(
        outcome(vec![pkg("foo\u{1}", "2.0-1")], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["bar\u{1}".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![file("/usr/bin/foo\u{1}")];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn empty_replaced_path_touches_no_unparsable_survivor() {
    let mut old = pkg("foo", "1.0-1");
    old.files = vec![file("")];
    let mut other = pkg("other", "1.0-1");
    other.requires = vec!["(liba or libb)".to_string()];
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![old, other]),
        CheckOutcome::Pass
    );
}

#[test]
fn malformed_survivor_path_spelling_hides_no_clash() {
    // A survivor file path spelled so it only
    // lexically names the candidate path is malformed
    // evidence touching the candidate: Unknown, never
    // a non-matching Pass.
    for path in [
        "/usr/bin//foo",
        "/usr/lib/../bin/foo",
        "/usr/bin/./foo",
        "/usr/bin/foo\u{1}",
    ] {
        let mut other = pkg("other", "1.0-1");
        other.files = vec![file(path)];
        let outcome = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{path:?}: {outcome:?}"
        );
    }
}

#[test]
fn malformed_survivor_requirement_text_touch_is_unknown() {
    // The dropped capability named past the first token
    // of a malformed-identity survivor's requirement -
    // second rich alternative, split spelling - touches
    // the replacement the same as the plain spelling.
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.provides = vec!["libfoo.so.2()(64bit)".to_string()];
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    for req in [
        "(libbar or libfoo.so.1()(64bit))",
        "libfoo.so.1 ()(64bit)",
        "libfoo.so.1\u{1}()(64bit)",
    ] {
        let mut user = pkg("user", "1.0-1");
        user.arch = " x86_64".to_string();
        user.requires = vec![req.to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{req:?}: {result:?}"
        );
    }
    // A malformed survivor whose requirement text names
    // nothing the replacement drops stays lenient.
    for req in ["(libbar or libbaz)", "libbar.so.1 ()(64bit)"] {
        let mut user = pkg("user", "1.0-1");
        user.arch = " x86_64".to_string();
        user.requires = vec![req.to_string()];
        assert_eq!(
            outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]),
            CheckOutcome::Pass,
            "{req:?}"
        );
    }
}

#[test]
fn malformed_or_split_provide_hides_no_obsoleted_replacement() {
    // Candidate obsoletes by provide: a malformed or
    // split provide spelling on the obsoleted binary
    // hides the replacement, never a surviving Pass.
    let mut cand = pkg("libfoo2", "2.0-1");
    cand.provides = vec!["libfoo.so.2()(64bit)".to_string()];
    cand.obsoletes = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    // Well-formed provide: replaced, dropped, Fail.
    let mut old = pkg("libfoo1", "1.0-1");
    old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    assert!(matches!(
        outcome(vec![cand.clone()], vec![old, user.clone()]),
        CheckOutcome::Fail { .. }
    ));
    for (arch, provide) in [
        (" x86_64", "libfoo.so.1()(64bit)"),
        ("x86_64", "libfoo.so.1 ()(64bit)"),
        ("x86_64", "libfoo.so.1\u{1}()(64bit)"),
    ] {
        let mut old = pkg("libfoo1", "1.0-1");
        old.arch = arch.to_string();
        old.provides = vec![provide.to_string()];
        let result = outcome(vec![cand.clone()], vec![old, user.clone()]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{arch:?} {provide:?}: {result:?}"
        );
    }
    // A malformed survivor providing nothing the
    // candidate obsoletes stays lenient.
    let mut old = pkg("libfoo1", "1.0-1");
    old.arch = " x86_64".to_string();
    old.provides = vec!["libbar.so.1()(64bit)".to_string()];
    assert_eq!(outcome(vec![cand], vec![old]), CheckOutcome::Pass);
}

#[test]
fn replaced_unparsable_capability_touch_is_unknown() {
    // A replaced binary's split/control provide spelling
    // naming the capability a survivor requires,
    // obsoletes or conflicts: what the replacement
    // removes cannot be read whole.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    for provide in ["libfoo.so.1 ()(64bit)", "libfoo.so.1\u{1}()(64bit)"] {
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec![provide.to_string()];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user.clone()]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{provide:?}: {result:?}"
        );
    }
    for kind in ["obsoletes", "conflicts"] {
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["libfoo.so.1 ()(64bit)".to_string()];
        let mut other = pkg("other", "1.0-1");
        if kind == "obsoletes" {
            other.obsoletes = vec!["libfoo.so.1()(64bit)".to_string()];
        } else {
            other.conflicts = vec!["libfoo.so.1()(64bit)".to_string()];
        }
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, other]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{kind}: {result:?}"
        );
    }
    // A replaced split provide naming nothing a survivor
    // touches stays lenient.
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["libbaz.so.1 ()(64bit)".to_string()];
    let mut lib = pkg("libbar1", "1.0-1");
    lib.provides = vec!["libbar.so.1()(64bit)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libbar.so.1()(64bit)".to_string()];
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![old, lib, user]),
        CheckOutcome::Pass
    );
    // A replaced rich provide and a survivor rich
    // requirement naming the same capability in second
    // position touch each other whole-text.
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["(liba or libb)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(libx or libb)".to_string()];
    let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // A replaced binary's split conflict naming the
    // requirer hides whether the dropped requirement
    // was ever satisfied: Unknown, never a proven Fail.
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    old.conflicts = vec!["user ()".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user.clone()]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // The mirror: a survivor's split conflict naming
    // the dropped capability.
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.conflicts = vec!["libfoo.so.1 ()(64bit)".to_string()];
    let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
}

#[test]
fn unparsable_conflict_and_provide_spellings_hide_nothing() {
    // A sole provider's split/rich conflict naming the
    // candidate hides co-installability: Unknown, never
    // a resolved Pass.
    let mut cand = pkg("newfoo", "2.0-1");
    cand.requires = vec!["virt".to_string()];
    cand.obsoletes = vec!["oldfoo".to_string()];
    for conflict in ["newfoo ()", "(newfoo or bar)"] {
        let mut provider = pkg("provider", "1.0-1");
        provider.provides = vec!["virt".to_string()];
        provider.conflicts = vec![conflict.to_string()];
        let result = outcome(vec![cand.clone()], vec![pkg("oldfoo", "1.0-1"), provider]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{conflict:?}: {result:?}"
        );
    }
    // A survivor's split conflict naming the candidate
    // beside a file clash: the clash is unproven
    // co-installable.
    let mut other = pkg("other", "1.0-1");
    other.conflicts = vec!["foo ()".to_string()];
    other.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/bin/foo")
    }];
    let result = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // A survivor's split provide naming a candidate
    // conflict beside a file clash, the same.
    let mut cand = pkg("foo", "2.0-1");
    cand.conflicts = vec!["virt".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["virt ()".to_string()];
    other.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/bin/foo")
    }];
    let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // A survivor's split provide naming the dropped
    // capability: Unknown, never a proven dropped Fail.
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1 ()(64bit)".to_string()];
    let result = outcome(
        vec![new_lib.clone()],
        vec![old_lib.clone(), user.clone(), other],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // A surviving provider's split conflict naming the
    // requirer of the dropped capability hides whether
    // the requirement still resolves.
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    other.conflicts = vec!["user ()".to_string()];
    let result = outcome(
        vec![new_lib.clone()],
        vec![old_lib.clone(), user.clone(), other],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // A surviving provider's split provide naming a
    // requirer conflict, the same co-installability arm.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.conflicts = vec!["virt".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string(), "virt ()".to_string()];
    let result = outcome(vec![new_lib], vec![old_lib, user, other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
}

#[test]
fn malformed_path_capability_spelling_hides_nothing() {
    // A path capability or owned path spelled so it only
    // lexically names the required path is malformed
    // evidence touching the requirement, on every side.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["/usr/bin/bar".to_string()];
    let mut bar = pkg("bar", "1.0-1");
    bar.files = vec![file("/usr//bin/bar")];
    let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), bar]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Candidate requirement spelled as a malformed path:
    // strict Unknown.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["/usr//bin/bar".to_string()];
    let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Survivor requirement spelled as a malformed path
    // naming the replaced file.
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![file("/usr/bin/foo2")];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["/usr//bin/foo".to_string()];
    let result = outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Replaced binary owning the malformed spelling of
    // the required path.
    let mut old = pkg("foo", "1.0-1");
    old.files = vec![file("/usr//bin/foo")];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["/usr/bin/foo".to_string()];
    let result = outcome(vec![cand.clone()], vec![old, user.clone()]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Survivor owning the malformed spelling of the
    // dropped required path: Unknown, never dropped Fail.
    let mut other = pkg("other", "1.0-1");
    other.files = vec![file("/usr//bin/foo")];
    let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), user, other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
}

#[test]
fn foreign_arch_unparsable_capability_does_not_poison() {
    // A well-formed foreign/source arch survivor is not
    // installable in the cell: its unparsable capability
    // text touching the replacement is not this cell's.
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.arch = "aarch64".to_string();
    user.requires = vec!["(libbar or libfoo.so.1()(64bit))".to_string()];
    assert_eq!(
        outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]),
        CheckOutcome::Pass
    );
    // A foreign split provide of an obsoleted capability
    // never satisfied the in-cell requirer.
    let mut cand = pkg("libfoo2", "2.0-1");
    cand.obsoletes = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    // A foreign survivor with a malformed name or path
    // spelling beside a candidate path, and a foreign
    // replaced binary with a malformed EVR: the arch
    // establishes exclusion, nothing here is judged.
    let mut other = pkg("other ", "1.0-1");
    other.arch = "aarch64".to_string();
    other.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr//bin/foo")
    }];
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Pass
    );
    let mut old = pkg("foo", "1:2:3");
    old.arch = "aarch64".to_string();
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![old]),
        CheckOutcome::Pass
    );
    for arch in ["aarch64", "src", "nosrc"] {
        let mut old = pkg("libfoo1", "1.0-1");
        old.arch = arch.to_string();
        old.provides = vec!["libfoo.so.1 ()(64bit)".to_string()];
        assert_eq!(
            outcome(vec![cand.clone()], vec![old, user.clone()]),
            CheckOutcome::Pass,
            "{arch}"
        );
    }
}

#[test]
fn requirer_provider_co_installability_text_touch_matrix() {
    // Pairwise matrix, requirer x surviving provider of
    // the replaced capability: unparsable conflicts,
    // obsoletes or provides text on either side naming
    // the other side's name, provides, files or
    // conflict names hides co-installability, in split,
    // rich and control spellings, text against parsed
    // names and text against text.
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    for case in [
        "conflicts-split",
        "conflicts-rich",
        "conflicts-control",
        "obsoletes-split",
        "conflicts-virt-split",
        "provides-virt-split",
        "both-conflicts-provides",
        "both-provides-conflicts",
        "provider-conflicts-requirer-file",
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        match case {
            "conflicts-split" => user.conflicts = vec!["other ()".to_string()],
            "conflicts-rich" => user.conflicts = vec!["(other or x)".to_string()],
            "conflicts-control" => user.conflicts = vec!["other\u{1} ()".to_string()],
            "obsoletes-split" => user.obsoletes = vec!["other ()".to_string()],
            "conflicts-virt-split" => {
                user.conflicts = vec!["virt ()".to_string()];
                other.provides.push("virt".to_string());
            }
            "provides-virt-split" => {
                user.provides = vec!["virt ()".to_string()];
                other.conflicts = vec!["virt".to_string()];
            }
            "both-conflicts-provides" => {
                user.conflicts = vec!["virt ()".to_string()];
                other.provides.push("virt ()".to_string());
            }
            "both-provides-conflicts" => {
                user.provides = vec!["virt ()".to_string()];
                other.conflicts = vec!["virt ()".to_string()];
            }
            _ => {
                user.files = vec![file("/usr/bin/zzz")];
                other.conflicts = vec!["/usr/bin/zzz ()".to_string()];
            }
        }
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{case}: {result:?}"
        );
    }
    // Controls: no text resolves and passes, the
    // well-formed conflict fails, a version-unsatisfying
    // provider is no provider of the requirement so the
    // dropped Fail stands, and text naming a third
    // party or the requirer itself poisons nothing.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    assert_eq!(
        outcome(
            vec![new_lib.clone()],
            vec![old_lib.clone(), user.clone(), other.clone()]
        ),
        CheckOutcome::Pass
    );
    let mut conflicting = user.clone();
    conflicting.conflicts = vec!["other".to_string()];
    assert!(matches!(
        outcome(
            vec![new_lib.clone()],
            vec![old_lib.clone(), conflicting, other.clone()]
        ),
        CheckOutcome::Fail { .. }
    ));
    let mut self_provider = user.clone();
    self_provider.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    self_provider.conflicts = vec!["(user or x)".to_string()];
    assert_eq!(
        outcome(vec![new_lib.clone()], vec![old_lib.clone(), self_provider]),
        CheckOutcome::Pass
    );
    let mut old_versioned = pkg("libfoo1", "1.0-1");
    old_versioned.provides = vec!["libfoo.so.1()(64bit) = 2.0-1".to_string()];
    let mut user_versioned = pkg("user", "1.0-1");
    user_versioned.requires = vec!["libfoo.so.1()(64bit) >= 2.0".to_string()];
    user_versioned.conflicts = vec!["(other or x)".to_string()];
    let mut other_old = pkg("other", "1.0-1");
    other_old.provides = vec!["libfoo.so.1()(64bit) = 1.0-1".to_string()];
    assert!(matches!(
        outcome(
            vec![new_lib.clone()],
            vec![old_versioned, user_versioned, other_old]
        ),
        CheckOutcome::Fail { .. }
    ));
    // Third party: requirer A naming provider B, who
    // provides only requirer B's capability, is not a
    // requirer/provider pair.
    let mut old_both = pkg("libfoo1", "1.0-1");
    old_both.provides = vec!["liba".to_string(), "libb".to_string()];
    let mut user_a = pkg("user-a", "1.0-1");
    user_a.requires = vec!["liba".to_string()];
    user_a.conflicts = vec!["(provider-b or x)".to_string()];
    let mut provider_a = pkg("provider-a", "1.0-1");
    provider_a.provides = vec!["liba".to_string()];
    let mut user_b = pkg("user-b", "1.0-1");
    user_b.requires = vec!["libb".to_string()];
    let mut provider_b = pkg("provider-b", "1.0-1");
    provider_b.provides = vec!["libb".to_string()];
    assert_eq!(
        outcome(
            vec![new_lib.clone()],
            vec![old_both, user_a, provider_a, user_b, provider_b]
        ),
        CheckOutcome::Pass
    );
    // File-path provider: the requirer's split conflict
    // naming the provider, or the path it owns, hides
    // whether the path requirement still resolves.
    let mut cand = pkg("foo2", "2.0-1");
    cand.obsoletes = vec!["foo".to_string()];
    cand.files = vec![file("/usr/bin/foo2")];
    for conflict in ["(other or x)", "/usr/bin/foo ()"] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["/usr/bin/foo".to_string()];
        user.conflicts = vec![conflict.to_string()];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![file("/usr/bin/foo")];
        let result = outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), user, other]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{conflict:?}: {result:?}"
        );
    }
    // Survivor x candidate identity includes owned
    // files: a split conflict naming only the candidate
    // path beside a clash on that path is Unknown.
    let mut cand = pkg("bar", "2.0-1");
    cand.files = vec![file("/usr/bin/zzz")];
    let mut other = pkg("other", "1.0-1");
    other.conflicts = vec!["/usr/bin/zzz ()".to_string()];
    other.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/bin/zzz")
    }];
    let result = outcome(vec![cand], vec![pkg("oldbar", "1.0-1"), other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Parsed arm of the same cell: a candidate conflict
    // naming the survivor's owned path means the pair
    // cannot co-install, so the shared path is no
    // proven file conflict.
    let mut cand = pkg("bar", "2.0-1");
    cand.conflicts = vec!["/usr/bin/zzz".to_string()];
    cand.files = vec![file("/usr/bin/zzz")];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/bin/zzz")
    }];
    assert_eq!(
        outcome(vec![cand], vec![pkg("oldbar", "1.0-1"), other]),
        CheckOutcome::Pass
    );
}

#[test]
fn replaced_requirer_pair_text_touch_is_unknown() {
    // Replaced x requirer pair: text hiding whether the
    // requirement was satisfied before the replacement
    // reads Unknown, never a proven dropped Fail, in
    // both directions.
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    old_lib.conflicts = vec!["virt".to_string()];
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.provides = vec!["virt ()".to_string()];
    let result = outcome(vec![new_lib.clone()], vec![old_lib, user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string(), "virt ()".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.conflicts = vec!["virt".to_string()];
    let result = outcome(vec![new_lib], vec![old_lib, user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
}

#[test]
fn malformed_survivor_text_vs_replaced_unparsable_provide_matrix() {
    // Malformed-identity survivor raw requires,
    // conflicts and obsoletes naming a replaced rich or
    // split provide past its first token, or a replaced
    // malformed path spelling, read Unknown whole-text.
    for kind in ["requires", "conflicts", "obsoletes"] {
        for text in ["libb", "(libx or libb)"] {
            let mut old = pkg("foo", "1.0-1");
            old.provides = vec!["(liba or libb)".to_string()];
            let mut user = pkg("user", "1.0-1");
            user.arch = " x86_64".to_string();
            match kind {
                "requires" => user.requires = vec![text.to_string()],
                "conflicts" => user.conflicts = vec![text.to_string()],
                _ => user.obsoletes = vec![text.to_string()],
            }
            let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{kind} {text:?}: {result:?}"
            );
        }
    }
    for kind in ["conflicts", "obsoletes"] {
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["libfoo.so.1 ()(64bit)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.arch = " x86_64".to_string();
        if kind == "conflicts" {
            user.conflicts = vec!["libfoo.so.1()(64bit)".to_string()];
        } else {
            user.obsoletes = vec!["libfoo.so.1()(64bit)".to_string()];
        }
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{kind}: {result:?}"
        );
    }
    // Replaced malformed path spelling against a
    // malformed survivor conflict naming the path.
    let mut old = pkg("foo", "1.0-1");
    old.files = vec![file("/usr//bin/foo")];
    let mut user = pkg("user", "1.0-1");
    user.arch = " x86_64".to_string();
    user.conflicts = vec!["/usr/bin/foo".to_string()];
    let result = outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Controls: naming nothing dropped stays lenient,
    // and a well-formed foreign arch excludes even
    // malformed-name evidence.
    let mut user = pkg("user", "1.0-1");
    user.arch = " x86_64".to_string();
    user.conflicts = vec!["/usr/bin/bar".to_string()];
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![old, user]),
        CheckOutcome::Pass
    );
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["(liba or libb)".to_string()];
    let mut user = pkg("user ", "1.0-1");
    user.arch = "aarch64".to_string();
    user.conflicts = vec!["libb".to_string()];
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![old, user]),
        CheckOutcome::Pass
    );
}

#[test]
fn capability_name_charset_collapsing_spellings_are_unparsable() {
    // A capability name outside the RPM charset is not a
    // distinct capability: it is malformed evidence
    // collapsing to the identity it lexically names, so
    // it parses as unparsable text and every touch arm
    // judges it Unknown. The recorded forms - absolute
    // paths, sonames, pkgconfig/cmake/perl names - parse.
    for bad in [
        "oth/er",
        "oth;er",
        "oth,er",
        "oth[er]",
        "oth:er",
        "oth@er",
        "oth%er",
        "oth#er",
        "oth*er",
        "oth?er",
        "oth{er}",
        "oth^er",
        "oth`er",
        "oth'er",
        "oth\"er",
        "oth$er",
        "oth\\er",
        "usr/bin/foo",
        "lib/foo.so.1()(64bit)",
        "perl(Foo:::Bar)",
        "perl(::Foo)",
        "perl(Foo::)",
        "foo((bar))",
        "foo(bar)baz/qux",
    ] {
        assert!(Capability::parse(bad).is_none(), "{bad:?}");
    }
    for good in [
        "other",
        "libfoo.so.1()(64bit)",
        "libfoo.so.1(GLIBC_2.2.5)(64bit)",
        "libstdc++.so.6()(64bit)",
        "pkgconfig(gtk+-3.0)",
        "cmake(Foo::Bar)",
        "perl(Foo::Bar::Baz)",
        "perl(Foo::Bar) >= 1.0",
        "python3dist(qux)",
        "perl(Foo:Bar)",
        "pkgconfig(foo/bar)",
        "foo(bar(baz))",
        "foo(x86-64)",
        "/usr/bin/foo",
        "foo~bar",
        "foo_bar",
        "libstdc++6",
    ] {
        assert!(Capability::parse(good).is_some(), "{good:?}");
    }
    // Requirer x surviving provider: a charset spelling
    // of the provider name or its owned path in the
    // requirer's conflicts, and of the requirer name or
    // path in the provider's conflicts, hides
    // co-installability.
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    for conflict in [
        "oth/er",
        "oth;er",
        "oth,er",
        "oth[er]",
        "oth:er",
        "usr/bin/foo",
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec![conflict.to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        other.files = vec![file("/usr/bin/foo")];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{conflict:?}: {result:?}"
        );
    }
    for conflict in ["us/er", "usr/bin/user"] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        other.conflicts = vec![conflict.to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{conflict:?}: {result:?}"
        );
    }
    // Provides against conflicts, both directions of the
    // requirer/provider pair.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.provides = vec!["vi/rt".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    other.conflicts = vec!["virt".to_string()];
    let result = outcome(
        vec![new_lib.clone()],
        vec![old_lib.clone(), user.clone(), other.clone()],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.conflicts = vec!["virt".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string(), "vi/rt".to_string()];
    let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Survivor provides against candidate conflicts,
    // candidate requirements and the candidate identity,
    // and survivor requires/obsoletes against
    // candidate-obsoleted and candidate names.
    let mut cand = new_lib.clone();
    cand.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    cand.conflicts = vec!["virt".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string(), "vi/rt".to_string()];
    let result = outcome(vec![cand], vec![old_lib.clone(), other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut cand = pkg("foo2", "2.0-1");
    cand.requires = vec!["virt".to_string()];
    cand.obsoletes = vec!["foo".to_string()];
    let mut provider = pkg("provider", "1.0-1");
    provider.provides = vec!["virt".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["vi/rt".to_string()];
    let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), provider, other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut cand = pkg("foo2", "2.0-1");
    cand.provides = vec!["virt".to_string()];
    cand.obsoletes = vec!["foo".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.conflicts = vec!["vi/rt".to_string()];
    let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut other = pkg("other", "1.0-1");
    other.obsoletes = vec!["lib/foo2".to_string()];
    let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["lib/foo1".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Requirement arm: a charset spelling of the dropped
    // soname or path with no surviving provider is
    // unparsable text touching the replacement, never a
    // requirement the recheck never sees.
    for requirement in ["lib/foo.so.1()(64bit)", "lib;foo.so.1()(64bit)"] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![requirement.to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{requirement:?}: {result:?}"
        );
    }
    let mut cand = pkg("foo2", "2.0-1");
    cand.obsoletes = vec!["foo".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["usr/bin/foo".to_string()];
    let result = outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["/usr/bin/foo".to_string()];
    let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), user]);
    assert!(matches!(result, CheckOutcome::Fail { .. }), "{result:?}");
    // A replaced charset provide against a survivor
    // requirement on the capability it lexically names.
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["lib/foo.so.1()(64bit)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    let result = outcome(vec![new_lib.clone()], vec![old_lib, user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Candidate capabilities are strict in every kind.
    for kind in ["requires", "provides", "conflicts", "obsoletes"] {
        let mut cand = pkg("foo2", "2.0-1");
        match kind {
            "requires" => cand.requires = vec!["vi/rt".to_string()],
            "provides" => cand.provides = vec!["vi/rt".to_string()],
            "conflicts" => cand.conflicts = vec!["vi/rt".to_string()],
            _ => cand.obsoletes = vec!["oth/er".to_string()],
        }
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1")]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{kind}: {result:?}"
        );
    }
    // Controls: charset text naming a third party, and
    // charset text on a well-formed foreign arch, poison
    // nothing; the recorded forms resolve.
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.conflicts = vec!["zzz/yyy".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    assert_eq!(
        outcome(
            vec![new_lib.clone()],
            vec![old_lib.clone(), user, other.clone()]
        ),
        CheckOutcome::Pass
    );
    let mut user = pkg("user", "1.0-1");
    user.arch = "aarch64".to_string();
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.conflicts = vec!["oth/er".to_string()];
    assert_eq!(
        outcome(vec![new_lib.clone()], vec![old_lib, user, other]),
        CheckOutcome::Pass
    );
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec![
        "pkgconfig(gtk+-3.0)".to_string(),
        "cmake(Foo::Bar)".to_string(),
        "perl(Foo::Bar::Baz)".to_string(),
        "libfoo.so.1(GLIBC_2.2.5)(64bit)".to_string(),
        "/usr/bin/foo".to_string(),
    ];
    let mut lib = pkg("libbar", "1.0-1");
    lib.provides = vec![
        "pkgconfig(gtk+-3.0)".to_string(),
        "cmake(Foo::Bar)".to_string(),
        "perl(Foo::Bar::Baz)".to_string(),
        "libfoo.so.1(GLIBC_2.2.5)(64bit)".to_string(),
    ];
    lib.files = vec![file("/usr/bin/foo")];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), lib]),
        CheckOutcome::Pass
    );
}

#[test]
fn capability_name_parenthesis_placement_collapsing_spellings_are_unparsable() {
    // Parentheses are recorded only as suffix groups - a
    // name, `name(content)`, the empty recorded group
    // alone (`application()`), and the soname
    // `name()(64bit)` / `name(SYMBOL)(64bit)` /
    // `name(element)()(64bit)`. An empty group anywhere
    // else, a second empty group, a fourth group, or text
    // between or after the groups is not a distinct
    // capability: it is malformed evidence collapsing to
    // the identity it lexically names, so it parses as
    // unparsable text and every touch arm judges it
    // Unknown.
    for bad in [
        "oth()er",
        "vi()rt",
        "libfoo.so.1()64bit",
        "libfoo.so.1(64)bit",
        "libfoo.so.1()(64bit)extra",
        "libfoo.so.1(GLIBC_2.2.5)()",
        "foo(bar)baz",
        "foo(bar)baz(qux)",
        "foo(bar)(baz)(qux)",
        "foo(bar)()",
        "foo()()",
        "oth()(er)",
        "vi()(rt)",
        "foo()(bar)",
        "oth[er]",
        "oth;er",
        "foo(bar[baz])",
        "foo(:)",
        "foo(/bar)",
        "bundled(golang((pkg)))",
        "bash:usr/bin/bash",
        "bash:/usr/../etc/passwd",
        "foo(bar)()(64bit)(extra)",
    ] {
        assert!(Capability::parse(bad).is_none(), "{bad:?}");
    }
    for good in [
        "oth(er)",
        "other(x)",
        "other()",
        "application()",
        "metainfo()",
        "pkgconfig(foo)",
        "perl(Foo::Bar)",
        "locale(pkg:lang)",
        "locale(pkg:sr@latin)",
        "font(:lang=aa)",
        "mimehandler(image/jpeg)",
        "mvn(group:artifact)",
        "bundled(rust-crate:adler2)",
        "bundled(golang(example.com/pkg))",
        "postscriptdriver(vendor;model;)",
        "bash:/usr/share/info/bash.info.gz",
        "libfoo.so.1()(64bit)",
        "libfoo.so.1(GLIBC_2.2.5)(64bit)",
        "gstreamer1(element-x)()(64bit)",
        "mvn(group:artifact:pom:)",
        "perl(:MODULE_COMPAT_5.44.0)",
        "rpm_macro(_libdir)",
        "pkgconfig(grpc++)",
        "foo(bar)(baz)",
    ] {
        assert!(Capability::parse(good).is_some(), "{good:?}");
    }
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    // Requirer x surviving provider: a parenthesis
    // spelling of the provider name in the requirer's
    // conflicts hides co-installability. The well-formed
    // conflict is the Fail control.
    for conflict in ["oth()er", "oth()(er)"] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec![conflict.to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{conflict:?}: {result:?}"
        );
    }
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.conflicts = vec!["other".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
    assert!(matches!(result, CheckOutcome::Fail { .. }), "{result:?}");
    // Provides against conflicts, both directions of the
    // requirer/provider pair.
    for provide in ["vi()rt", "vi()(rt)"] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.provides = vec![provide.to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        other.conflicts = vec!["virt".to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{provide:?}: {result:?}"
        );
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec!["virt".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string(), provide.to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{provide:?}: {result:?}"
        );
    }
    // Requirement arm: a parenthesis spelling of the
    // dropped soname with no surviving provider is
    // unparsable text touching the replacement, never a
    // requirement the recheck never sees.
    for requirement in ["libfoo.so.1()64bit", "libfoo.so.1(64)bit"] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![requirement.to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{requirement:?}: {result:?}"
        );
    }
    // Candidate capabilities are strict: a parenthesis
    // spelling in obsoletes reads Unknown, never a
    // distinct capability that obsoletes nothing.
    for obsolete in ["oth()er", "oth()(er)"] {
        let mut cand = pkg("foo2", "2.0-1");
        cand.obsoletes = vec![obsolete.to_string()];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1")]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{obsolete:?}: {result:?}"
        );
    }
    // Control: parenthesis text naming a third party
    // poisons nothing.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    user.conflicts = vec!["zzz()(yyy)".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    assert_eq!(
        outcome(vec![new_lib], vec![old_lib, user, other]),
        CheckOutcome::Pass
    );
}

#[test]
fn dropped_subpackage_output_ownership_unproven_is_unknown() {
    // The candidate source stops shipping foo-tools: the
    // stale target copy is plausibly the old build's
    // output (name under the source name, the replaced
    // build's EVR), but the snapshot carries no source
    // ownership, so a dependent it alone satisfies reads
    // Unknown, never a Pass on the stale copy and never a
    // proven Fail on unproven ownership.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["foo-tools".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user.clone()],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Still shipped by the candidate: replaced by name,
    // the dependent resolves on the new copy.
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1"), pkg("foo-tools", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user.clone()],
        ),
        CheckOutcome::Pass
    );
    // Another provider remains: dropping the stale copy
    // breaks nothing the leg judges.
    let mut other = pkg("other", "1.0-1");
    other.provides = vec!["foo-tools".to_string()];
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                user.clone(),
                other
            ],
        ),
        CheckOutcome::Pass
    );
    // A different EVR with no pin to the old build is not
    // bound to it: the survivor stays an ordinary
    // provider.
    assert_eq!(
        outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.1-1"), user],
        ),
        CheckOutcome::Pass
    );
    // The candidate itself requiring the stale copy is
    // the same unproven satisfaction.
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["foo-tools".to_string()];
    let result = outcome(
        vec![cand],
        vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1")],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // A file overlap with the plausible dropped output
    // is not a proven clash either.
    let mut cand = pkg("foo", "2.0-1");
    let mut clash = file("/usr/bin/foo-tools");
    clash.digest = Some("digest-candidate".to_string());
    cand.files.push(clash);
    let result = outcome(
        vec![cand],
        vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1")],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Its own requirement broken by the replacement is
    // not a proven dropped Fail: it may leave with the
    // old build.
    let mut new_lib = pkg("libfoo2", "2.0-1");
    new_lib.provides = vec!["libfoo.so.2()(64bit)".to_string()];
    new_lib.obsoletes = vec!["libfoo1".to_string()];
    let mut old_lib = pkg("libfoo1", "1.0-1");
    old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    let mut tools = pkg("foo-tools", "1.0-1");
    tools.requires = vec!["libfoo.so.1()(64bit)".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1"), new_lib],
        vec![pkg("foo", "1.0-1"), tools, old_lib],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    // Conventional derived names derive from the source
    // without the `<base>-` shape: libfoo1 and
    // python3-foo at the replaced EVR are plausible
    // dropped outputs the same way.
    for derived in [
        "libfoo1",
        "libfoo-devel",
        "python3-foo",
        "foo1",
        "libfoo1_0",
        "libfoo_1",
        "foo1_0",
        "libfoo2_1",
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![derived.to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg(derived, "1.0-1"), user],
        );
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{derived}: {result:?}"
        );
    }
    // Hyphenated and digit-carrying bases derive the
    // same way: python3-requests-devel from the
    // candidate, foo-bar1/libfoo-bar1 from foo-bar,
    // libgtk-3-0 from gtk3, libglib-2_0-0 from glib2.
    for (candidate_name, derived) in [
        ("python3-requests", "python3-requests-devel"),
        ("foo-bar", "foo-bar1"),
        ("foo-bar", "libfoo-bar1"),
        ("gtk3", "libgtk-3-0"),
        ("glib2", "libglib-2_0-0"),
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![derived.to_string()];
        let result = outcome(
            vec![pkg(candidate_name, "2.0-1")],
            vec![pkg(candidate_name, "1.0-1"), pkg(derived, "1.0-1"), user],
        );
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{candidate_name} / {derived}: {result:?}"
        );
    }
    // A hyphenated base embedded in the derived name:
    // libfoo-bar(-devel) and python3-foo-bar from
    // foo-bar, libgtk-3-devel from gtk3,
    // libglib-2_0-devel from glib2,
    // libpython3-requests from python3-requests.
    for (candidate_name, derived) in [
        ("foo-bar", "libfoo-bar"),
        ("foo-bar", "libfoo-bar-devel"),
        ("foo-bar", "python3-foo-bar"),
        ("gtk3", "libgtk-3-devel"),
        ("glib2", "libglib-2_0-devel"),
        ("python3-requests", "libpython3-requests"),
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![derived.to_string()];
        let result = outcome(
            vec![pkg(candidate_name, "2.0-1")],
            vec![pkg(candidate_name, "1.0-1"), pkg(derived, "1.0-1"), user],
        );
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{candidate_name} / {derived}: {result:?}"
        );
    }
    for (candidate_name, derived) in [
        ("foo", "mingw64-libfoo"),
        ("foo", "mingw64-libfoo1"),
        ("foo", "python3-libfoo"),
        ("foo", "something-libfoo-devel"),
        ("foo-bar", "python3-libfoo-bar"),
        ("foo-bar", "mingw64-libfoo-bar-devel"),
        ("bar", "x-libbar-devel"),
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![derived.to_string()];
        let result = outcome(
            vec![pkg(candidate_name, "2.0-1")],
            vec![pkg(candidate_name, "1.0-1"), pkg(derived, "1.0-1"), user],
        );
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{candidate_name} / {derived}: {result:?}"
        );
    }
    // Case-transformed and separator-variant derived
    // names derive the same way: typelib/perl shapes
    // carry the base capitalised, a Qt sibling shares
    // the digit-ending stem, and underscore, plus,
    // lib64 and digit-letter suffix forms bind.
    for (candidate_name, derived) in [
        ("gtk3", "typelib-1_0-Gtk-3_0"),
        ("foo", "typelib-1_0-Foo-1_0"),
        ("foo-bar", "perl-Foo-Bar"),
        ("foo", "perl-Foo"),
        ("libQt5Core5", "libQt5Gui5"),
        ("foo", "foo_bar"),
        ("foo", "libfoo1a"),
        ("foo", "foo+libs"),
        ("foo", "lib64foo1"),
        ("libQt5Core5", "libQt5Concurrent5"),
        ("libQt5Core5", "libQt5Charts5"),
        ("libKF5ConfigCore5", "libKF5ConfigGui5"),
        ("qt5", "libQt5Gui5"),
        ("qt5-base", "libQt5Gui5"),
        ("libbar1_0", "bar1.0"),
        ("64-bar", "lib64-bar"),
        ("32-bar", "lib32-bar"),
        ("64bar", "lib64bar1"),
        ("32bar", "lib32bar1"),
        ("gtk+3.0", "typelib-1_0-Gtk-3_0"),
        ("python3.11", "python3_11-foo"),
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![derived.to_string()];
        let result = outcome(
            vec![pkg(candidate_name, "2.0-1")],
            vec![pkg(candidate_name, "1.0-1"), pkg(derived, "1.0-1"), user],
        );
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{candidate_name} / {derived}: {result:?}"
        );
    }
    // False-positive bounds: a name merely containing
    // the base letters derives from nothing.
    for unrelated in [
        "libbar1",
        "foobar",
        "foo2bar",
        "libfoo2bar",
        "python3-foobar",
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![unrelated.to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), pkg(unrelated, "1.0-1"), user],
            ),
            CheckOutcome::Pass,
            "{unrelated}"
        );
    }
    // A bare shared prefix is not a stem: python3
    // siblings and a Qt major-version sibling derive
    // from nothing here.
    for (candidate_name, unrelated) in [
        ("python3-foo", "python3-bar"),
        ("python3-foo1", "python3-bar1"),
        ("mingw64-foo1", "mingw64-bar1"),
        ("libQt5Core5", "libQt6Gui6"),
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![unrelated.to_string()];
        assert_eq!(
            outcome(
                vec![pkg(candidate_name, "2.0-1")],
                vec![pkg(candidate_name, "1.0-1"), pkg(unrelated, "1.0-1"), user],
            ),
            CheckOutcome::Pass,
            "{candidate_name} / {unrelated}"
        );
    }
    // An output with an unrelated name bound only by the
    // old build pinning it at its EVR: sole satisfaction
    // of a dependent is still unproven.
    let mut old = pkg("foo", "1.0-1");
    old.requires = vec!["libfoo1 = 1.0-1".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["libfoo1".to_string()];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![old, pkg("libfoo1", "1.0-1"), user],
    );
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
}

#[test]
fn foreign_replaced_binary_names_do_not_touch_cell() {
    // A same-name foreign or source row is replaced in
    // name only: its provides were never installable in
    // this cell, so a rich requirement naming one is not
    // affected by the replacement.
    for arch in ["aarch64", "src"] {
        let mut foreign = pkg("foo", "1.0-1");
        foreign.arch = arch.to_string();
        foreign.provides = vec!["libforeign.so.1()(64bit)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(libforeign.so.1()(64bit) or fallback)".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), foreign, user],
            ),
            CheckOutcome::Pass,
            "{arch}"
        );
    }
    // The same provide on the replaced in-cell binary
    // is judged: the requirement resolved through it
    // before and neither alternative resolves after,
    // a proven dropped Fail.
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["libforeign.so.1()(64bit)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(libforeign.so.1()(64bit) or fallback)".to_string()];
    let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
    assert!(matches!(result, CheckOutcome::Fail { .. }), "{result:?}");
    // A foreign binary obsoleted by a provide does not
    // put its name in the replacement touch set either:
    // a malformed survivor collapsing to that name alone
    // stays lenient.
    let mut cand = pkg("newfoo", "2.0-1");
    cand.obsoletes = vec!["virt".to_string()];
    let mut foreign = pkg("other", "1.0-1");
    foreign.arch = "aarch64".to_string();
    foreign.provides = vec!["virt".to_string()];
    let mut malformed = pkg("other ", "1.0-1");
    malformed.files = vec![file("/usr/share/other")];
    assert_eq!(
        outcome(vec![cand], vec![foreign, malformed]),
        CheckOutcome::Pass
    );
}

#[test]
fn rich_text_touch_matches_whole_capability_atoms() {
    // A rich alternative naming a longer capability does
    // not touch the replacement named by its prefix.
    for req in [
        "(foobar or fallback)",
        "(foo-tools or fallback)",
        "(/usr/bin/foobar or fallback)",
    ] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![req.to_string()];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), user]),
            CheckOutcome::Pass,
            "{req:?}"
        );
    }
    // The whole atom itself is judged in any
    // position: the candidate satisfies the second
    // alternative, so the requirement resolves.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(fallback or foo)".to_string()];
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), user]),
        CheckOutcome::Pass
    );
    // Malformed spellings of the whole atom still touch:
    // a split soname, and a charset spelling.
    let mut old = pkg("foo", "1.0-1");
    old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
    for req in ["libfoo.so.1 ()(64bit)", "lib/foo.so.1()(64bit)"] {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec![req.to_string()];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{req:?}: {result:?}"
        );
    }
    // Two unparsable texts touch on whole atoms too: a
    // replaced rich provide naming foobar does not touch
    // a survivor rich requirement naming foo, and does
    // touch one naming the shared atom.
    let mut old = pkg("bar", "1.0-1");
    old.provides = vec!["(foobar or libb)".to_string()];
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo or libx)".to_string()];
    assert_eq!(
        outcome(vec![pkg("bar", "2.0-1")], vec![old.clone(), user]),
        CheckOutcome::Pass
    );
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(foo or libb)".to_string()];
    let result = outcome(vec![pkg("bar", "2.0-1")], vec![old, user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
}

#[test]
fn malformed_survivor_file_overlap_is_unknown_unproven_clash() {
    // A survivor on a valid arch with a malformed EVR or
    // name: its conflicts were stripped with its parsed
    // capabilities, so an overlapping candidate path is
    // Unknown, never a proven co-installable clash.
    for mutate in [
        (|p: &mut BinaryPackage| p.evr = "1:2:3".to_string()) as fn(&mut BinaryPackage),
        |p: &mut BinaryPackage| p.name = "other ".to_string(),
    ] {
        let mut other = pkg("other", "1.0-1");
        other.conflicts = vec!["foo".to_string()];
        let mut clash = file("/usr/bin/foo");
        clash.digest = Some("digest-other".to_string());
        other.files = vec![clash];
        mutate(&mut other);
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    }
    // Controls: the well-formed survivor's conflict
    // exempts the overlap, and without it the clash is
    // proven.
    let mut other = pkg("other", "1.0-1");
    let mut clash = file("/usr/bin/foo");
    clash.digest = Some("digest-other".to_string());
    other.files = vec![clash];
    let result = outcome(
        vec![pkg("foo", "2.0-1")],
        vec![pkg("foo", "1.0-1"), other.clone()],
    );
    assert!(matches!(result, CheckOutcome::Fail { .. }), "{result:?}");
    other.conflicts = vec!["foo".to_string()];
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Pass
    );
}

#[test]
fn replaced_malformed_path_touches_rich_survivor_requirement() {
    // The replaced binary's file path spelled so it only
    // lexically names /opt/shared, against a valid
    // survivor naming that path inside a rich
    // requirement or conflict: the raw text is in the
    // unparsable collection, and the touch reads
    // Unknown, never a silent Pass.
    let mut old = pkg("foo", "1.0-1");
    old.files = vec![file("/opt/old/../shared")];
    for kind in ["requires", "conflicts"] {
        let mut user = pkg("user", "1.0-1");
        if kind == "requires" {
            user.requires = vec!["(fallback or /opt/shared)".to_string()];
        } else {
            user.conflicts = vec!["(fallback or /opt/shared)".to_string()];
        }
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]);
        assert!(
            matches!(result, CheckOutcome::Unknown { .. }),
            "{kind}: {result:?}"
        );
    }
    // A rich requirement naming another path stays
    // lenient, and the parsed spelling was already
    // judged.
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["(fallback or /opt/other)".to_string()];
    assert_eq!(
        outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]),
        CheckOutcome::Pass
    );
    let mut user = pkg("user", "1.0-1");
    user.requires = vec!["/opt/shared".to_string()];
    let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
}

#[test]
fn empty_candidate_cell_beside_a_judged_cell_is_unknown() {
    let judged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
    let mut empty = cell(vec![], vec![pkg("foo", "1.0-1")]);
    empty.arch = "aarch64".to_string();
    assert!(matches!(
        installcheck_outcome(Some(&[judged, empty])),
        CheckOutcome::Unknown { .. }
    ));
}
#[test]
fn snapshot_index_cache_reuses_identity_and_never_passes_unread() {
    // Build once per identity, lookup after: the second
    // submission names the same identity with no target
    // supplied and judges against the cached index,
    // verdict identical to the supplied-target run. A
    // new identity with no target, an identity for
    // another cell, and an identity with no source
    // checksum all read Unknown, never Pass.
    let cache = SnapshotCache::new();
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["/usr/bin/bar".to_string()];
    let mut first = cell(
        vec![cand.clone()],
        vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")],
    );
    first.target_identity = Some(identity("snap-1"));
    assert_eq!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
        CheckOutcome::Pass
    );
    assert_eq!(cache.stats(), (1, 0, 1));
    let mut second = cell(vec![cand.clone()], Vec::new());
    second.target_identity = Some(identity("snap-1"));
    assert_eq!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&second)), &cache),
        CheckOutcome::Pass
    );
    assert_eq!(cache.stats(), (1, 1, 1));
    // A changed identity is a changed snapshot: no
    // cached index and no supplied target is unread.
    let mut changed = cell(vec![cand.clone()], Vec::new());
    changed.target_identity = Some(identity("snap-2"));
    assert!(matches!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&changed)), &cache),
        CheckOutcome::Unknown { .. }
    ));
    // An identity naming another project does not bind
    // this cell, supplied target or not.
    let mut foreign = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1")]);
    let mut foreign_identity = identity("snap-1");
    foreign_identity.project = "openSUSE:Leap".to_string();
    foreign.target_identity = Some(foreign_identity);
    assert!(matches!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&foreign)), &cache),
        CheckOutcome::Unknown { .. }
    ));
    // No source checksum material binds nothing.
    let mut empty = cell(vec![cand], vec![pkg("foo", "1.0-1")]);
    let mut empty_identity = identity("snap-3");
    empty_identity.sources.clear();
    empty.target_identity = Some(empty_identity);
    assert!(matches!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&empty)), &cache),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn candidate_only_outcome_needs_a_cached_identity() {
    // The candidate-only leaf's cells judge only on a
    // cache hit: a miss, an unbound identity, and no
    // judged cell all read None so the caller reads the
    // target whole; a hit judges with no target supplied
    // and builds no second index.
    let cache = SnapshotCache::new();
    let mut candidate_only = cell(vec![pkg("foo", "2.0-1")], Vec::new());
    candidate_only.target_identity = Some(identity("candidate-only"));
    assert_eq!(
        installcheck_outcome_if_cached_with_cache(std::slice::from_ref(&candidate_only), &cache),
        None,
        "a cache miss must not judge an unread target"
    );
    let mut merged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
    merged.target_identity = Some(identity("candidate-only"));
    assert_eq!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&merged)), &cache),
        CheckOutcome::Pass
    );
    assert_eq!(
        installcheck_outcome_if_cached_with_cache(std::slice::from_ref(&candidate_only), &cache),
        Some(CheckOutcome::Pass)
    );
    assert_eq!(cache.stats(), (1, 1, 1), "the hit builds nothing");
    let mut foreign = candidate_only.clone();
    foreign.target_identity.as_mut().expect("identity").project = "openSUSE:Leap".to_string();
    assert_eq!(
        installcheck_outcome_if_cached_with_cache(std::slice::from_ref(&foreign), &cache),
        None
    );
    let mut unjudged = candidate_only.clone();
    unjudged.judged = false;
    assert_eq!(
        installcheck_outcome_if_cached_with_cache(std::slice::from_ref(&unjudged), &cache),
        None
    );
    assert_eq!(installcheck_outcome_if_cached_with_cache(&[], &cache), None);
}

#[test]
fn snapshot_index_cache_evicts_beyond_judged_cells() {
    // The cache is bounded: past the resident cap the
    // least-recently-used index is evicted and its
    // identity without a supplied target reads Unknown
    // again, never a stale Pass.
    let cache = SnapshotCache::new();
    for at in 0..=MAX_CACHED_SNAPSHOTS {
        let mut judged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
        judged.target_identity = Some(identity(&format!("evict-{at}")));
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
            CheckOutcome::Pass
        );
    }
    assert_eq!(cache.stats().2, MAX_CACHED_SNAPSHOTS);
    let mut evicted = cell(vec![pkg("foo", "2.0-1")], Vec::new());
    evicted.target_identity = Some(identity("evict-0"));
    assert!(matches!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&evicted)), &cache),
        CheckOutcome::Unknown { .. }
    ));
    let mut resident = cell(vec![pkg("foo", "2.0-1")], Vec::new());
    resident.target_identity = Some(identity(&format!("evict-{MAX_CACHED_SNAPSHOTS}")));
    assert_eq!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&resident)), &cache),
        CheckOutcome::Pass
    );
}

#[test]
fn snapshot_index_lookup_judges_file_conflicts_and_exemptions() {
    // Candidate-path lookup over the cached index: a
    // clashing survivor file fails, a survivor the
    // candidate conflicts with is exempt, and a shared
    // directory is not a conflict - the same verdicts
    // the supplied-target judge gives, from the index.
    let cache = SnapshotCache::new();
    let mut other = pkg("other", "1.0-1");
    other.files = vec![file("/usr/bin/foo"), file("/usr/share/doc")];
    other.files[0].digest = Some("other-digest".to_string());
    other.files[1].is_dir = true;
    let mut cand = pkg("foo", "2.0-1");
    cand.files.push({
        let mut dir = file("/usr/share/doc");
        dir.is_dir = true;
        dir
    });
    let mut judged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
    judged.target_identity = Some(identity("clash-1"));
    assert!(matches!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
        CheckOutcome::Fail { .. }
    ));
    let mut exempt = cand;
    exempt.conflicts = vec!["other".to_string()];
    let mut judged = cell(vec![exempt], Vec::new());
    judged.target_identity = Some(identity("clash-1"));
    assert_eq!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
        CheckOutcome::Pass
    );
}

#[test]
fn trailing_slash_survivor_path_touches_candidate_and_requirement() {
    // `/usr/bin/foo/` only lexically names
    // `/usr/bin/foo`: a survivor spelling it that way
    // hides both a candidate file clash and whether a
    // candidate file requirement resolves, so both
    // arms read Unknown, never Pass or proven Fail.
    let mut other = pkg("other", "1.0-1");
    other.files = vec![file("/usr/bin/foo/")];
    let result = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    let mut cand = pkg("foo", "2.0-1");
    cand.requires = vec!["/usr/bin/bar".to_string()];
    let mut bar = pkg("bar", "1.0-1");
    bar.files = vec![file("/usr/bin/bar/")];
    let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), bar]);
    assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
}

#[test]
fn malformed_snapshot_identity_material_binds_nothing() {
    // Whitespace or garbage in the url or checksum
    // material is not identity evidence: the cell reads
    // Unknown with a supplied target and nothing is
    // cached under the malformed identity.
    let cache = SnapshotCache::new();
    let mut mutations: Vec<SnapshotIdentity> = Vec::new();
    let mut bad = identity("bad-url");
    bad.sources[0].url = " https://example.invalid/x ".to_string();
    mutations.push(bad);
    let mut bad = identity("bad-algo");
    bad.sources[0].primary_checksum.algorithm = "bogus".to_string();
    mutations.push(bad);
    let mut bad = identity("bad-algo-ws");
    bad.sources[0].filelists_checksum.algorithm = " sha256".to_string();
    mutations.push(bad);
    let mut bad = identity("bad-value-ws");
    bad.sources[0].primary_checksum.value = format!(" {} ", hex64("x"));
    mutations.push(bad);
    let mut bad = identity("bad-value-hex");
    bad.sources[0].primary_checksum.value = "z".repeat(64);
    mutations.push(bad);
    let mut bad = identity("bad-value-short");
    bad.sources[0].filelists_checksum.value = "abcd".to_string();
    mutations.push(bad);
    let mut bad = identity("bad-value-empty");
    bad.sources[0].primary_checksum.value = String::new();
    mutations.push(bad);
    for bad in mutations {
        let mut judged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
        judged.target_identity = Some(bad);
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
            CheckOutcome::Unknown { .. }
        ));
    }
    assert_eq!(cache.stats(), (0, 0, 0));
}

#[test]
fn invalid_cell_neither_builds_nor_evicts_cached_index() {
    // A cell that reads Unknown on its own evidence -
    // malformed cell arch, foreign, duplicate or
    // unparsable candidate - must not build, insert or
    // evict a snapshot index on its way there.
    let cache = SnapshotCache::new();
    let mut resident = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
    resident.target_identity = Some(identity("resident"));
    assert_eq!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&resident)), &cache),
        CheckOutcome::Pass
    );
    assert_eq!(cache.stats(), (1, 0, 1));
    let mut invalid: Vec<RepoCell> = Vec::new();
    let mut bad_arch = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
    bad_arch.arch = "x86_64!".to_string();
    bad_arch.target_identity = Some(identity("bad-arch"));
    // Identity arch must name the cell arch to reach
    // the cache at all.
    bad_arch.target_identity.as_mut().expect("identity").arch = "x86_64!".to_string();
    invalid.push(bad_arch);
    let mut foreign = pkg("foo", "2.0-1");
    foreign.arch = "aarch64".to_string();
    let mut judged = cell(vec![foreign], vec![pkg("foo", "1.0-1")]);
    judged.target_identity = Some(identity("foreign-cand"));
    invalid.push(judged);
    let mut judged = cell(
        vec![pkg("foo", "2.0-1"), pkg("foo", "2.0-1")],
        vec![pkg("foo", "1.0-1")],
    );
    judged.target_identity = Some(identity("dup-cand"));
    invalid.push(judged);
    let mut unparsable = pkg("foo", "2.0-1");
    unparsable.requires = vec!["(a unless b)".to_string()];
    let mut judged = cell(vec![unparsable], vec![pkg("foo", "1.0-1")]);
    judged.target_identity = Some(identity("unparsable-cand"));
    invalid.push(judged);
    for judged in &invalid {
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(judged)), &cache),
            CheckOutcome::Unknown { .. }
        ));
    }
    assert_eq!(cache.stats(), (1, 0, 1));
    let mut again = cell(vec![pkg("foo", "2.0-1")], Vec::new());
    again.target_identity = Some(identity("resident"));
    assert_eq!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&again)), &cache),
        CheckOutcome::Pass
    );
    assert_eq!(cache.stats(), (1, 1, 1));
}

#[test]
fn concurrent_same_identity_builds_one_index() {
    // A snapshot roll lands many submissions on the
    // same new identity at once: one build, the rest
    // wait and judge against the resident index.
    let cache = std::sync::Arc::new(SnapshotCache::new());
    let target: Vec<BinaryPackage> = (0..2_000)
        .map(|at| {
            let mut binary = pkg(&format!("pkg{at}"), "1.0-1");
            binary.files = (0..20)
                .map(|file_at| file(&format!("/usr/lib64/pkg{at}/file{file_at}")))
                .collect();
            binary
        })
        .collect();
    let mut judged = cell(vec![pkg("pkg0", "2.0-1")], target);
    judged.target_identity = Some(identity("concurrent"));
    let judged = std::sync::Arc::new(judged);
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let cache = cache.clone();
            let judged = judged.clone();
            std::thread::spawn(move || {
                installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache)
            })
        })
        .collect();
    for thread in threads {
        assert_eq!(thread.join().expect("judge thread"), CheckOutcome::Pass);
    }
    let (builds, _hits, resident) = cache.stats();
    assert_eq!((builds, resident), (1, 1));
}

#[test]
fn concurrent_distinct_identities_bound_in_flight_builds() {
    // A snapshot roll across judged cells names more
    // distinct identities than stay resident: in-flight
    // builds are bounded by the same cap, so transient
    // whole-distro indexes cannot pile up unbounded
    // beside the resident ones.
    let cache = std::sync::Arc::new(SnapshotCache::new());
    let target: Vec<BinaryPackage> = (0..2_000)
        .map(|at| {
            let mut binary = pkg(&format!("pkg{at}"), "1.0-1");
            binary.files = (0..20)
                .map(|file_at| file(&format!("/usr/lib64/pkg{at}/file{file_at}")))
                .collect();
            binary
        })
        .collect();
    let threads: Vec<_> = (0..8)
        .map(|at| {
            let cache = cache.clone();
            let mut judged = cell(vec![pkg("pkg0", "2.0-1")], target.clone());
            judged.target_identity = Some(identity(&format!("distinct-{at}")));
            std::thread::spawn(move || {
                installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache)
            })
        })
        .collect();
    for thread in threads {
        assert_eq!(thread.join().expect("judge thread"), CheckOutcome::Pass);
    }
    let (builds, _hits, resident) = cache.stats();
    assert_eq!((builds, resident), (8, MAX_CACHED_SNAPSHOTS));
    assert!(
        cache.max_concurrent_builds() <= MAX_CACHED_SNAPSHOTS,
        "max in-flight builds {} exceeds resident cap",
        cache.max_concurrent_builds()
    );
}

/// A repodata-shaped file: kind only, no digest, link
/// target, mode or owner — the target-side evidence a
/// published snapshot actually carries.
fn repodata_file(path: &str, kind: &str) -> PackageFile {
    PackageFile {
        path: path.to_string(),
        is_dir: kind == "dir",
        ghost: kind == "ghost",
        digest: None,
        link_target: None,
        mode: None,
        owner: None,
    }
}

#[test]
fn exemption_alternatives_ghost_and_32bit_pass() {
    // Alternatives: every provider owns the ghost
    // /etc/alternatives link and the /usr/bin symlink
    // into it. Ghost against ghost passes however the
    // link targets spell, and the alternatives link
    // passes against a survivor whose repodata
    // metadata proves no real file there.
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![
        PackageFile {
            ghost: true,
            digest: None,
            link_target: Some("/usr/bin/foo-new".to_string()),
            ..file("/etc/alternatives/foo")
        },
        PackageFile {
            digest: None,
            link_target: Some("/etc/alternatives/foo".to_string()),
            ..file("/usr/bin/foo")
        },
    ];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![
        repodata_file("/etc/alternatives/foo", "ghost"),
        repodata_file("/usr/bin/foo", "file"),
    ];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Pass
    );
    // The same alternatives link against a proven
    // real file is a clash, not an exemption.
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        digest: None,
        link_target: Some("/etc/alternatives/foo".to_string()),
        ..file("/usr/bin/foo")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![PackageFile {
        digest: Some("real-bytes".to_string()),
        ..file("/usr/bin/foo")
    }];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Fail { .. }
    ));
    // Ghost against an unproven co-owner is Unknown:
    // the ghost spelling hides nothing, and repodata
    // proves neither identity nor difference.
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        ghost: true,
        digest: None,
        link_target: Some("/etc/foo.conf".to_string()),
        ..file("/etc/alternatives/foo")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![repodata_file("/etc/alternatives/foo", "file")];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Unknown { .. }
    ));
    // A -32bit pair at one EVR shares its
    // architecture-independent files by construction;
    // the same pairing across EVRs proves nothing.
    for (survivor_evr, expected_pass) in [("2.0-1", true), ("1.0-1", false)] {
        let mut cand = pkg("libfoo1", "2.0-1");
        cand.files = vec![file("/usr/share/doc/libfoo/README")];
        let mut pair = pkg("libfoo1-32bit", survivor_evr);
        pair.files = vec![repodata_file("/usr/share/doc/libfoo/README", "file")];
        let result = outcome(vec![cand], vec![pkg("libfoo1", "1.0-1"), pair]);
        if expected_pass {
            assert_eq!(result, CheckOutcome::Pass, "{survivor_evr}");
        } else {
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{survivor_evr}: {result:?}"
            );
        }
    }
    // Proven difference defeats the exemptions: an
    // alternatives link against a proven different
    // symlink or a proven directory, and ghost
    // against ghost with a mode clash, all Fail.
    for other_file in [
        PackageFile {
            digest: None,
            link_target: Some("/usr/bin/foo-real".to_string()),
            ..file("/usr/bin/foo")
        },
        PackageFile {
            is_dir: true,
            digest: None,
            ..file("/usr/bin/foo")
        },
    ] {
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: None,
            link_target: Some("/etc/alternatives/foo".to_string()),
            ..file("/usr/bin/foo")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![other_file];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Fail { .. }
        ));
    }
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        ghost: true,
        digest: None,
        mode: Some("0755".to_string()),
        ..file("/etc/alternatives/foo")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![PackageFile {
        ghost: true,
        digest: None,
        mode: Some("0644".to_string()),
        ..file("/etc/alternatives/foo")
    }];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Fail { .. }
    ));
    // A link into a sibling tree spelling the farm
    // suffix is no alternatives link: unproven
    // co-ownership reads Unknown, never Pass.
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        digest: None,
        link_target: Some("/opt/etc/alternatives/foo".to_string()),
        ..file("/usr/bin/foo")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![repodata_file("/usr/bin/foo", "file")];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Unknown { .. }
    ));
    // Ghost symlink against ghost proven real file
    // is a kind clash, not target variance.
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        ghost: true,
        digest: None,
        link_target: Some("/usr/bin/foo-new".to_string()),
        mode: Some("0777".to_string()),
        ..file("/etc/alternatives/foo")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![PackageFile {
        ghost: true,
        digest: Some("real-bytes".to_string()),
        mode: Some("0777".to_string()),
        ..file("/etc/alternatives/foo")
    }];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Fail { .. }
    ));
    // Relative alternatives spelling resolves
    // against path depth: wrong depth is Unknown,
    // correct depth still Passes.
    for (path, target, pass) in [
        ("/usr/share/foo/foo", "../etc/alternatives/foo", false),
        ("/usr/bin/foo", "../../etc/alternatives/foo", true),
        ("/bin/foo", "../etc/alternatives/foo", true),
    ] {
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: None,
            link_target: Some(target.to_string()),
            ..file(path)
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![repodata_file(path, "file")];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]);
        if pass {
            assert_eq!(result, CheckOutcome::Pass, "{path} -> {target}");
        } else {
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{path} -> {target}: {result:?}"
            );
        }
    }
    // Plain co-ownership with no per-file identity
    // on the survivor side is unproven, never a
    // proven Fail; proven-different digests still
    // Fail (co_installable_file_conflict_fails).
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        digest: Some("candidate-bytes".to_string()),
        ..file("/usr/share/shared")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![repodata_file("/usr/share/shared", "file")];
    assert!(matches!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn exemption_otherproviders_conflict_is_not_co_installable() {
    // The wine-32bit shape: two providers of one
    // capability, each conflicting with
    // otherproviders(<capability>), co-owning files
    // whose recorded identity proves them different.
    // The pair cannot co-install, so the co-ownership
    // is not a file clash.
    let mut cand = pkg("foo-32bit", "2.0-1");
    cand.provides = vec!["foo-32bit = 2.0-1".to_string()];
    cand.conflicts = vec!["otherproviders(foo-32bit)".to_string()];
    cand.files = vec![PackageFile {
        digest: Some("candidate-bytes".to_string()),
        ..file("/usr/lib/foo.so")
    }];
    let mut other = pkg("bar-32bit", "2.0-1");
    other.provides = vec!["foo-32bit = 2.0".to_string()];
    other.conflicts = vec!["otherproviders(foo-32bit)".to_string()];
    other.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/lib/foo.so")
    }];
    assert_eq!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo-32bit", "1.0-1"), other.clone()]
        ),
        CheckOutcome::Pass
    );
    // A survivor providing some other capability is
    // not named by the conflict: the same proven-
    // different co-ownership still Fails.
    let mut unrelated = other.clone();
    unrelated.provides = vec!["bar-32bit = 2.0-1".to_string()];
    unrelated.conflicts = vec![];
    assert!(matches!(
        outcome(
            vec![cand.clone()],
            vec![pkg("foo-32bit", "1.0-1"), unrelated]
        ),
        CheckOutcome::Fail { .. }
    ));
    // The recorded shape is an unversioned Conflicts
    // entry. A versioned, empty or nested spelling,
    // and the same text outside Conflicts, is
    // unjudged and reads Unknown, never a guessed
    // co-installability either way.
    for conflict in [
        "otherproviders(foo-32bit) = 2.0",
        "otherproviders()",
        "otherproviders(otherproviders(foo-32bit))",
    ] {
        let mut exotic = cand.clone();
        exotic.conflicts = vec![conflict.to_string()];
        assert!(
            matches!(
                outcome(vec![exotic], vec![pkg("foo-32bit", "1.0-1"), other.clone()]),
                CheckOutcome::Unknown { .. }
            ),
            "{conflict}"
        );
    }
    let mut exotic = cand.clone();
    exotic.conflicts = vec![];
    exotic.obsoletes = vec!["otherproviders(foo-32bit)".to_string()];
    assert!(matches!(
        outcome(vec![exotic], vec![pkg("foo-32bit", "1.0-1"), other.clone()]),
        CheckOutcome::Unknown { .. }
    ));
    // The same exotic spellings on the survivor side
    // hide co-installability with a candidate
    // providing the named capability: Unknown, never
    // a proven file-clash Fail on unjudged text.
    for (conflicts, obsoletes) in [
        (vec!["otherproviders(foo-32bit) = 2.0".to_string()], vec![]),
        (vec![], vec!["otherproviders(foo-32bit)".to_string()]),
    ] {
        let mut survivor = other.clone();
        survivor.conflicts = conflicts;
        survivor.obsoletes = obsoletes;
        let mut plain = cand.clone();
        plain.conflicts = vec![];
        assert!(
            matches!(
                outcome(vec![plain], vec![pkg("foo-32bit", "1.0-1"), survivor]),
                CheckOutcome::Unknown { .. }
            ),
            "survivor exotic otherproviders"
        );
    }
    // One-sided well-formed conflicts name the pair
    // either direction, and a path inner names the
    // survivor owning that file.
    let mut plain = cand.clone();
    plain.conflicts = vec![];
    assert_eq!(
        outcome(vec![plain], vec![pkg("foo-32bit", "1.0-1"), other.clone()]),
        CheckOutcome::Pass
    );
    let mut path_conflict = cand;
    path_conflict.conflicts = vec!["otherproviders(/usr/lib/foo.so)".to_string()];
    let mut survivor = other;
    survivor.provides = vec!["bar-32bit = 2.0-1".to_string()];
    survivor.conflicts = vec![];
    assert_eq!(
        outcome(
            vec![path_conflict],
            vec![pkg("foo-32bit", "1.0-1"), survivor]
        ),
        CheckOutcome::Pass
    );
}

#[test]
fn exemption_multibuild_and_usrmerge_shapes() {
    // Multibuild flavors built together share
    // identical files as candidates; a flavor
    // survivor at the replaced EVR is a plausible
    // dropped output and reads Unknown, never a
    // proven clash or a silent Pass.
    let mut flavor1 = pkg("foo-flavor1", "2.0-1");
    flavor1.files = vec![file("/usr/share/foo/data")];
    let mut flavor2 = pkg("foo-flavor2", "2.0-1");
    flavor2.files = vec![file("/usr/share/foo/data")];
    assert_eq!(
        outcome(
            vec![flavor1.clone(), flavor2],
            vec![pkg("foo-flavor1", "1.0-1"), pkg("foo-flavor2", "1.0-1")]
        ),
        CheckOutcome::Pass
    );
    let mut stale = pkg("foo-flavor2", "1.0-1");
    stale.files = vec![repodata_file("/usr/share/foo/data", "file")];
    assert!(matches!(
        outcome(vec![flavor1], vec![pkg("foo-flavor1", "1.0-1"), stale]),
        CheckOutcome::Unknown { .. }
    ));
    // Usrmerge: /bin/foo and /usr/bin/foo are one
    // path. Unproven identity across the alias is
    // Unknown, proven difference Fails, identical
    // passes, and candidate binaries spelling the
    // alias both ways clash with each other.
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        digest: Some("candidate-bytes".to_string()),
        ..file("/bin/foo")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![repodata_file("/usr/bin/foo", "file")];
    assert!(matches!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Unknown { .. }
    ));
    let mut other = pkg("other", "1.0-1");
    other.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/bin/foo")
    }];
    assert!(matches!(
        outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Fail { .. }
    ));
    let mut other = pkg("other", "1.0-1");
    other.files = vec![PackageFile {
        digest: Some("candidate-bytes".to_string()),
        ..file("/usr/bin/foo")
    }];
    assert_eq!(
        outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
        CheckOutcome::Pass
    );
    let mut legacy = pkg("foo-legacybin", "2.0-1");
    legacy.files = vec![PackageFile {
        digest: Some("legacy-bytes".to_string()),
        ..file("/bin/foo")
    }];
    let mut merged = pkg("foo", "2.0-1");
    merged.files = vec![PackageFile {
        digest: Some("merged-bytes".to_string()),
        ..file("/usr/bin/foo")
    }];
    assert!(matches!(
        outcome(
            vec![merged, legacy],
            vec![pkg("foo", "1.0-1"), pkg("foo-legacybin", "1.0-1")]
        ),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn proven_dropped_output_leaves_the_merged_set() {
    // foo-tools is the exact old source build's other
    // output and the candidate set does not carry it:
    // it leaves with the replaced foo, so its file
    // clashes with nothing and its own broken
    // requirement is not judged.
    let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
    cand.files = vec![file("/usr/share/foo/data")];
    let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
    let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
    tools.provides = vec!["baz".to_string()];
    tools.requires = vec!["missing-cap".to_string()];
    tools.files = vec![PackageFile {
        digest: Some("old-bytes".to_string()),
        ..file("/usr/share/foo/data")
    }];
    assert_eq!(
        outcome(vec![cand.clone()], vec![old.clone(), tools.clone()]),
        CheckOutcome::Pass
    );
    // A survivor requirement only the dropped output
    // satisfied is a proven dropped capability.
    let mut bar = pkg("bar", "1.0-1");
    bar.requires = vec!["baz".to_string()];
    assert!(matches!(
        outcome(vec![cand.clone()], vec![old.clone(), tools.clone(), bar]),
        CheckOutcome::Fail { .. }
    ));
    // The candidate requiring the dropped capability
    // is unresolved, never satisfied by the stale copy.
    cand.requires = vec!["baz".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![old, tools]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn recorded_other_source_survivor_is_ordinary() {
    // A derived name at the replaced EVR reads
    // plausible dropped on name evidence alone; the
    // recorded other source decides ownership, so
    // sole satisfaction passes and a proven file
    // clash fails, neither reading Unknown.
    let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
    cand.requires = vec!["baz".to_string()];
    cand.files = vec![file("/usr/share/foo/data")];
    let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
    let mut tools = sourced(pkg("foo-tools", "1.0-1"), "other", Some("1.0"), Some("1"));
    tools.provides = vec!["baz".to_string()];
    assert_eq!(
        outcome(vec![cand.clone()], vec![old.clone(), tools.clone()]),
        CheckOutcome::Pass
    );
    tools.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/share/foo/data")
    }];
    assert!(matches!(
        outcome(vec![cand], vec![old, tools]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn same_source_other_build_and_name_only_stay_plausible() {
    // Another build of the candidate's source, and a
    // name-only source identity, prove no drop: sole
    // satisfaction by either reads Unknown.
    for tools_source in [
        (Some("0.9"), Some("1")),
        (Some("2.0"), Some("1")),
        (None, None),
    ] {
        let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
        cand.requires = vec!["baz".to_string()];
        let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
        let mut tools = sourced(
            pkg("foo-tools", "1.0-1"),
            "foo",
            tools_source.0,
            tools_source.1,
        );
        tools.provides = vec!["baz".to_string()];
        assert!(
            matches!(
                outcome(vec![cand], vec![old, tools]),
                CheckOutcome::Unknown { .. }
            ),
            "{tools_source:?}"
        );
    }
}

#[test]
fn foreign_obsoleted_source_sibling_stays() {
    // Obsoleting one binary of a foreign source does
    // not remove that source's other outputs: the
    // sibling satisfies and clashes as an ordinary
    // survivor.
    let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
    cand.obsoletes = vec!["oldfoo".to_string()];
    cand.requires = vec!["baz".to_string()];
    cand.files = vec![file("/usr/share/foo/data")];
    let oldfoo = sourced(pkg("oldfoo", "1.0-1"), "oldsrc", Some("1.0"), Some("1"));
    let mut tools = sourced(
        pkg("oldfoo-tools", "1.0-1"),
        "oldsrc",
        Some("1.0"),
        Some("1"),
    );
    tools.provides = vec!["baz".to_string()];
    assert_eq!(
        outcome(vec![cand.clone()], vec![oldfoo.clone(), tools.clone()]),
        CheckOutcome::Pass
    );
    tools.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/share/foo/data")
    }];
    assert!(matches!(
        outcome(vec![cand], vec![oldfoo, tools]),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn supplied_co_owner_identity_overlays_the_cached_index() {
    // The cached index carries no per-file identity
    // for the co-owner, so the candidate-only verdict
    // is Unknown; a merged read supplying that
    // identity judges the same identity through the
    // overlay, identical passing and different
    // failing, without rebuilding the index.
    let cache = SnapshotCache::new();
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        digest: Some("shared-bytes".to_string()),
        ..file("/usr/share/data")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![repodata_file("/usr/share/data", "file")];
    let mut first = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
    first.target_identity = Some(identity("co-owner-overlay"));
    assert!(matches!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
        CheckOutcome::Unknown { .. }
    ));
    assert_eq!(cache.stats(), (1, 0, 1));
    for (digest, passes) in [("shared-bytes", true), ("other-bytes", false)] {
        let mut identified = other.clone();
        identified.files = vec![PackageFile {
            digest: Some(digest.to_string()),
            ..file("/usr/share/data")
        }];
        let mut merged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), identified]);
        merged.target_identity = Some(identity("co-owner-overlay"));
        let outcome = installcheck_outcome_with_cache(Some(&[merged]), &cache);
        if passes {
            assert_eq!(outcome, CheckOutcome::Pass, "{digest}");
        } else {
            assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{digest}");
        }
    }
    assert_eq!(cache.stats().0, 1, "the overlay builds no second index");
}

#[test]
fn supplied_co_owner_identity_requires_kind_agreement_and_binds_alias() {
    // The supplied identity fills the cached entry
    // only where the file kind agrees: a supplied
    // ghost or directory identity over a cached
    // regular file overlays nothing, so the co-owned
    // identity stays unproven Unknown instead of
    // proving identical. The usrmerge alias spelling
    // is the same file, so identity supplied under
    // the candidate spelling fills a cached entry
    // recorded under the legacy spelling.
    let cache = SnapshotCache::new();
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        digest: Some("shared-bytes".to_string()),
        ..file("/usr/bin/data")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![repodata_file("/bin/data", "file")];
    let mut first = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
    first.target_identity = Some(identity("co-owner-kind-alias"));
    assert!(matches!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
        CheckOutcome::Unknown { .. }
    ));
    for (digest, passes) in [("shared-bytes", true), ("other-bytes", false)] {
        let mut identified = other.clone();
        identified.files = vec![PackageFile {
            digest: Some(digest.to_string()),
            ..file("/usr/bin/data")
        }];
        let mut merged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), identified]);
        merged.target_identity = Some(identity("co-owner-kind-alias"));
        let outcome = installcheck_outcome_with_cache(Some(&[merged]), &cache);
        if passes {
            assert_eq!(outcome, CheckOutcome::Pass, "{digest}");
        } else {
            assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{digest}");
        }
    }
    for (is_dir, ghost) in [(false, true), (true, false)] {
        let mut identified = other.clone();
        identified.files = vec![PackageFile {
            is_dir,
            ghost,
            digest: Some("shared-bytes".to_string()),
            ..file("/bin/data")
        }];
        let mut merged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), identified]);
        merged.target_identity = Some(identity("co-owner-kind-alias"));
        assert!(
            matches!(
                installcheck_outcome_with_cache(Some(&[merged]), &cache),
                CheckOutcome::Unknown { .. }
            ),
            "is_dir={is_dir} ghost={ghost}"
        );
    }
    assert_eq!(cache.stats().0, 1, "the overlay builds no second index");
}

#[test]
fn supplied_co_owner_identity_requires_symlink_real_agreement() {
    // Symlink against real file is a kind
    // disagreement like directory/ghost: a cached
    // link target with a supplied digest-only
    // identity, and a cached digest with a supplied
    // link target, composite neither. The first
    // stays unproven Unknown (the cached link
    // carries no mode/owner for the supplied real
    // file to fill); the second leaves the cached
    // real file standing against the candidate
    // symlink, a proven clash. Neither passes on a
    // composite identity no single read carried.
    let cache = SnapshotCache::new();
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        digest: None,
        link_target: Some("/usr/share/target".to_string()),
        mode: Some("0120777".to_string()),
        ..file("/usr/share/data")
    }];
    let cached_link = PackageFile {
        digest: None,
        link_target: Some("/usr/share/target".to_string()),
        mode: None,
        owner: None,
        ..file("/usr/share/data")
    };
    let supplied_real = PackageFile {
        digest: Some("shared-bytes".to_string()),
        link_target: None,
        mode: Some("0120777".to_string()),
        ..file("/usr/share/data")
    };
    let cached_real = PackageFile {
        digest: Some("shared-bytes".to_string()),
        link_target: None,
        mode: None,
        owner: None,
        ..file("/usr/share/data")
    };
    let supplied_link = PackageFile {
        digest: None,
        link_target: Some("/usr/share/target".to_string()),
        mode: Some("0120777".to_string()),
        ..file("/usr/share/data")
    };
    for (tag, cached, supplied, stays_unknown) in [
        ("co-owner-link-real", cached_link, supplied_real, true),
        ("co-owner-real-link", cached_real, supplied_link, false),
    ] {
        let mut other = pkg("other", "1.0-1");
        other.files = vec![cached];
        let mut first = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
        first.target_identity = Some(identity(tag));
        let _ = installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache);
        other.files = vec![supplied];
        let mut merged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other]);
        merged.target_identity = Some(identity(tag));
        let outcome = installcheck_outcome_with_cache(Some(&[merged]), &cache);
        if stays_unknown {
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{tag}: {outcome:?}"
            );
        } else {
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{tag}: {outcome:?}"
            );
        }
    }
    assert_eq!(cache.stats().0, 2, "the overlay builds no second index");
}

#[test]
fn duplicate_co_owner_rows_overlay_nothing() {
    // Duplicate supplied rows for one co-owner NEVRA
    // disagree on identity: neither reading may fill
    // the cached entry by row order, so the verdict
    // stays Unknown in both orders. Rows recorded
    // under different sources are not duplicates of
    // the cached row: the matching source identity
    // overlays and a proven difference fails.
    let cache = SnapshotCache::new();
    let mut cand = pkg("foo", "2.0-1");
    cand.files = vec![PackageFile {
        digest: Some("shared-bytes".to_string()),
        ..file("/usr/share/data")
    }];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![repodata_file("/usr/share/data", "file")];
    let mut first = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
    first.target_identity = Some(identity("co-owner-duplicate"));
    assert!(matches!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
        CheckOutcome::Unknown { .. }
    ));
    for digests in [
        ["other-bytes", "shared-bytes"],
        ["shared-bytes", "other-bytes"],
    ] {
        let rows: Vec<BinaryPackage> = digests
            .iter()
            .map(|digest| {
                let mut row = other.clone();
                row.files = vec![PackageFile {
                    digest: Some(digest.to_string()),
                    ..file("/usr/share/data")
                }];
                row
            })
            .collect();
        let mut target = vec![pkg("foo", "1.0-1")];
        target.extend(rows);
        let mut merged = cell(vec![cand.clone()], target);
        merged.target_identity = Some(identity("co-owner-duplicate"));
        assert!(
            matches!(
                installcheck_outcome_with_cache(Some(&[merged]), &cache),
                CheckOutcome::Unknown { .. }
            ),
            "{digests:?}"
        );
    }
    let sourced_other = sourced(other.clone(), "other-src", Some("1.0"), Some("1"));
    let mut first = cell(
        vec![cand.clone()],
        vec![pkg("foo", "1.0-1"), sourced_other.clone()],
    );
    first.target_identity = Some(identity("co-owner-source-keyed"));
    assert!(matches!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
        CheckOutcome::Unknown { .. }
    ));
    let identified = |source: &str, digest: &str| {
        let mut row = sourced(other.clone(), source, Some("1.0"), Some("1"));
        row.files = vec![PackageFile {
            digest: Some(digest.to_string()),
            ..file("/usr/share/data")
        }];
        row
    };
    let mut merged = cell(
        vec![cand],
        vec![
            pkg("foo", "1.0-1"),
            identified("foreign-src", "shared-bytes"),
            identified("other-src", "other-bytes"),
        ],
    );
    merged.target_identity = Some(identity("co-owner-source-keyed"));
    assert!(matches!(
        installcheck_outcome_with_cache(Some(&[merged]), &cache),
        CheckOutcome::Fail { .. }
    ));
}

#[test]
fn dotted_and_multibuild_source_names_bind_only_their_base() {
    // A dotted maintenance or multibuild cell source
    // binds its base source name when the candidate
    // carries no source identity of its own: the old
    // build's other output is a proven drop and the
    // capability only it provided is unresolved.
    for source_package in ["foo.openSUSE_Leap_16.0_Update", "foo:flavor"] {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["baz".to_string()];
        let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
        tools.provides = vec!["baz".to_string()];
        let mut judged = cell(vec![cand], vec![old, tools]);
        judged.source_package = source_package.to_string();
        assert!(
            matches!(
                installcheck_outcome(Some(&[judged])),
                CheckOutcome::Fail { .. }
            ),
            "{source_package}"
        );
    }
    // The candidate carrying the base source name
    // binds it under a dotted cell source too.
    let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
    cand.requires = vec!["baz".to_string()];
    let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
    let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
    tools.provides = vec!["baz".to_string()];
    let mut judged = cell(vec![cand], vec![old, tools]);
    judged.source_package = "foo.openSUSE_Leap_16.0_Update".to_string();
    assert!(matches!(
        installcheck_outcome(Some(&[judged])),
        CheckOutcome::Fail { .. }
    ));
    // foo.bar is a source in its own right: when the
    // candidate carries it, the foreign source foo
    // does not bind by prefix, so its other output
    // stays an ordinary survivor and satisfies.
    let mut cand = sourced(pkg("foo", "2.0-1"), "foo.bar", Some("2.0"), Some("1"));
    cand.requires = vec!["baz".to_string()];
    let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
    let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
    tools.provides = vec!["baz".to_string()];
    let mut judged = cell(vec![cand], vec![old, tools]);
    judged.source_package = "foo.bar".to_string();
    assert_eq!(installcheck_outcome(Some(&[judged])), CheckOutcome::Pass);
}

#[test]
fn malformed_or_conflicting_candidate_source_binds_only_plausibly() {
    // A malformed-only candidate source identity never
    // enables the dotted prefix fallback as a proven
    // bind, and a recorded candidate source that
    // contradicts the cell source name never lets the
    // cell name prove the drop either: ownership is
    // unproven, so sole satisfaction by the old
    // build's other output reads Unknown, never a
    // proven Fail and never an ordinary-survivor Pass.
    for (candidate_source, source_package) in [
        ("foo bar", "foo.openSUSE_Leap_16.0_Update"),
        ("baz", "foo"),
        ("baz", "foo.openSUSE_Leap_16.0_Update"),
        ("foo.bar", "foo"),
    ] {
        let mut cand = sourced(
            pkg("foo", "2.0-1"),
            candidate_source,
            Some("2.0"),
            Some("1"),
        );
        cand.requires = vec!["baz".to_string()];
        let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
        tools.provides = vec!["baz".to_string()];
        let mut judged = cell(vec![cand], vec![old, tools]);
        judged.source_package = source_package.to_string();
        assert!(
            matches!(
                installcheck_outcome(Some(&[judged])),
                CheckOutcome::Unknown { .. }
            ),
            "{candidate_source} vs {source_package}"
        );
    }
}

#[test]
fn malformed_candidate_source_version_binds_plausibly_under_its_name() {
    // A candidate source identity whose name is
    // usable but whose version or release is
    // malformed binds plausibly under its own name,
    // never proven and never ordinary: sole
    // satisfaction by a survivor recorded under
    // that name reads Unknown, not a proven-drop
    // Fail and not an ordinary-survivor Pass. The
    // mirror shape - a survivor whose own source
    // version is malformed under the candidate's
    // source name - reads Unknown too, and a
    // malformed foreign survivor name does not
    // prove ordinary ownership over derived-name
    // evidence either.
    for (version, release) in [
        (Some(""), Some("1")),
        (Some("2.0"), Some("")),
        (Some(" "), Some("1")),
        (Some("2.0"), Some("1 ")),
    ] {
        let mut cand = sourced(pkg("foo", "2.0-1"), "baz", version, release);
        cand.requires = vec!["baz-cap".to_string()];
        let old = sourced(pkg("foo", "1.0-1"), "baz", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("tools", "1.0-1"), "baz", Some("1.0"), Some("1"));
        tools.provides = vec!["baz-cap".to_string()];
        assert!(
            matches!(
                outcome(vec![cand], vec![old, tools]),
                CheckOutcome::Unknown { .. }
            ),
            "{version:?} {release:?}"
        );
    }
    // A well-formed sibling candidate source does
    // not erase the malformed one's plausible bind.
    let mut cand = sourced(pkg("foo", "2.0-1"), "baz", Some(""), Some("1"));
    cand.requires = vec!["baz-cap".to_string()];
    let sibling = sourced(pkg("bar", "2.0-1"), "foo", Some("2.0"), Some("1"));
    let old = sourced(pkg("foo", "1.0-1"), "baz", Some("1.0"), Some("1"));
    let mut tools = sourced(pkg("tools", "1.0-1"), "baz", Some("1.0"), Some("1"));
    tools.provides = vec!["baz-cap".to_string()];
    assert!(matches!(
        outcome(vec![cand, sibling], vec![old, tools]),
        CheckOutcome::Unknown { .. }
    ));
    // Survivor-side mirror: the survivor's source
    // name is the candidate's, its version malformed.
    let mut cand = sourced(pkg("foo", "2.0-1"), "baz", Some("2.0"), Some("1"));
    cand.requires = vec!["baz-cap".to_string()];
    let old = sourced(pkg("foo", "1.0-1"), "baz", Some("1.0"), Some("1"));
    let mut tools = sourced(pkg("tools", "1.0-1"), "baz", Some(""), Some("1"));
    tools.provides = vec!["baz-cap".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![old, tools]),
        CheckOutcome::Unknown { .. }
    ));
    // A malformed foreign survivor name proves no
    // ordinary ownership over derived-name evidence.
    let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
    cand.requires = vec!["baz-cap".to_string()];
    let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
    let mut tools = sourced(pkg("foo-tools", "1.0-1"), "other", Some(""), Some("1"));
    tools.provides = vec!["baz-cap".to_string()];
    assert!(matches!(
        outcome(vec![cand], vec![old, tools]),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn replay_candidate_set_records_fp_fn_and_unproven() {
    // Candidate replay over one pinned snapshot:
    // an alternatives candidate (expected Pass), a
    // planted proven clash (expected Fail), a plain
    // co-ownership the snapshot cannot decide
    // (expected Unknown) and a clean candidate.
    let mut provider = pkg("other", "1.0-1");
    provider.files = vec![
        repodata_file("/etc/alternatives/foo", "ghost"),
        repodata_file("/usr/bin/foo", "file"),
        PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/share/shared")
        },
        repodata_file("/usr/share/unproven", "file"),
    ];
    let target = vec![pkg("foo", "1.0-1"), provider];
    let mut alternatives = pkg("foo", "2.0-1");
    alternatives.files = vec![
        repodata_file("/etc/alternatives/foo", "ghost"),
        PackageFile {
            digest: None,
            link_target: Some("/etc/alternatives/foo".to_string()),
            ..file("/usr/bin/foo")
        },
    ];
    let mut clash = pkg("foo", "2.0-1");
    clash.files = vec![PackageFile {
        digest: Some("candidate-bytes".to_string()),
        ..file("/usr/share/shared")
    }];
    let mut unproven = pkg("foo", "2.0-1");
    unproven.files = vec![PackageFile {
        digest: Some("candidate-bytes".to_string()),
        ..file("/usr/share/unproven")
    }];
    let mut clean = pkg("foo", "2.0-1");
    clean.files = vec![file("/usr/bin/foo-clean")];
    let case = |name: &str, candidate: BinaryPackage, expected: ReplayExpectation| ReplayCase {
        name: name.to_string(),
        source_package: "foo".to_string(),
        candidate: vec![candidate],
        expected,
    };
    let report = replay_candidate_set(
        "openSUSE:Factory",
        "standard",
        "x86_64",
        Some(identity("replay")),
        target.clone(),
        &[
            case("alternatives", alternatives, ReplayExpectation::Pass),
            case("planted-clash", clash.clone(), ReplayExpectation::Fail),
            case("plain-coown", unproven.clone(), ReplayExpectation::Unknown),
            case("clean", clean.clone(), ReplayExpectation::Pass),
        ],
    );
    assert_eq!(
        (
            report.correct,
            report.false_positives,
            report.false_negatives,
            report.snapshot_broken,
            report.unproven
        ),
        (4, 0, 0, 0, 0),
        "{report:?}"
    );
    assert_eq!(report.false_positive_rate(), 0.0);
    assert_eq!(report.false_negative_rate(), 0.0);
    assert_eq!(report.snapshot_broken_rate(), 0.0);
    // Mislabelled expectations land in the rates:
    // a clash expected Pass is a false positive, a
    // clean candidate expected Fail is a false
    // negative, and an undecidable shape expected
    // Pass is unproven, counted apart from both.
    let report = replay_candidate_set(
        "openSUSE:Factory",
        "standard",
        "x86_64",
        Some(identity("replay")),
        target,
        &[
            case("clash-as-pass", clash, ReplayExpectation::Pass),
            case("clean-as-fail", clean, ReplayExpectation::Fail),
            case("unproven-as-pass", unproven, ReplayExpectation::Pass),
        ],
    );
    assert_eq!(
        (
            report.correct,
            report.false_positives,
            report.false_negatives,
            report.snapshot_broken,
            report.unproven
        ),
        (0, 1, 1, 0, 1),
        "{report:?}"
    );
    assert_eq!(
        report.unproven_by_reason.get("co-owned-file-identity"),
        Some(&1),
        "{report:?}"
    );
}

#[test]
fn replay_snapshot_broken_counts_apart_from_false_positives() {
    // Snapshot breakage is not a judge false
    // positive: a candidate row the snapshot carries
    // requiring a capability nothing provides, and a
    // verbatim candidate whose replacement drops a
    // survivor requirement only a replaced duplicate
    // version satisfied, count snapshot-broken. A
    // candidate the snapshot does not carry with a
    // missing requirement, and a planted clash, stay
    // false positives; expected-Fail and
    // expected-Unknown Fails classify as before.
    let mut broken = pkg("broken", "1.0-1");
    broken.requires = vec!["this-is-only-for-build-envs".to_string()];
    let mut soup_new = pkg("libsoup", "2.0-1");
    soup_new.provides = vec!["libsoup.so.0()(64bit)".to_string()];
    let mut soup_old = pkg("libsoup", "1.0-1");
    soup_old.provides = vec!["pkgconfig(libsoup-2.4)".to_string()];
    let mut soup_user = pkg("soup-user", "3.0-1");
    soup_user.requires = vec!["pkgconfig(libsoup-2.4)".to_string()];
    let mut other = pkg("other", "1.0-1");
    other.files = vec![PackageFile {
        digest: Some("other-bytes".to_string()),
        ..file("/usr/share/shared")
    }];
    let target = vec![
        broken.clone(),
        soup_new.clone(),
        soup_old,
        soup_user,
        other,
        pkg("foo", "1.0-1"),
        pkg("newpkg", "1.0-1"),
    ];
    // Same recorded broken requirement, not a
    // verbatim row: the requirement arm alone
    // classifies it.
    let mut broken_variant = broken.clone();
    broken_variant.files.push(file("/usr/bin/broken-extra"));
    let mut missing = pkg("newpkg", "2.0-1");
    missing.requires = vec!["missing-cap".to_string()];
    let mut clash = pkg("foo", "2.0-1");
    clash.files = vec![PackageFile {
        digest: Some("candidate-bytes".to_string()),
        ..file("/usr/share/shared")
    }];
    let case = |name: &str, source: &str, candidate: BinaryPackage, expected: ReplayExpectation| {
        ReplayCase {
            name: name.to_string(),
            source_package: source.to_string(),
            candidate: vec![candidate],
            expected,
        }
    };
    let report = replay_candidate_set(
        "openSUSE:Factory",
        "standard",
        "x86_64",
        Some(identity("replay-snapshot-broken")),
        target,
        &[
            case(
                "broken-verbatim",
                "broken",
                broken.clone(),
                ReplayExpectation::Pass,
            ),
            case(
                "broken-variant",
                "broken",
                broken_variant,
                ReplayExpectation::Pass,
            ),
            case(
                "soup-verbatim",
                "libsoup",
                soup_new,
                ReplayExpectation::Pass,
            ),
            case(
                "missing-not-in-snapshot",
                "newpkg",
                missing,
                ReplayExpectation::Pass,
            ),
            case("clash-as-pass", "foo", clash, ReplayExpectation::Pass),
            case(
                "broken-as-fail",
                "broken",
                broken.clone(),
                ReplayExpectation::Fail,
            ),
            case(
                "broken-as-unknown",
                "broken",
                broken,
                ReplayExpectation::Unknown,
            ),
        ],
    );
    assert_eq!(
        (
            report.correct,
            report.false_positives,
            report.false_negatives,
            report.snapshot_broken,
            report.unproven
        ),
        (1, 3, 0, 3, 0),
        "{report:?}"
    );
    assert_eq!(report.snapshot_broken_rate(), 3.0 / 7.0);
    let broken_reason = |name: &str| {
        report
            .cases
            .iter()
            .find(|result| result.name == name)
            .unwrap_or_else(|| panic!("case {name} in {report:?}"))
            .snapshot_broken
            .clone()
    };
    assert!(
        broken_reason("broken-verbatim")
            .is_some_and(|reason| reason.contains("this-is-only-for-build-envs")),
        "{report:?}"
    );
    assert!(
        broken_reason("broken-variant")
            .is_some_and(|reason| reason.contains("this-is-only-for-build-envs")),
        "{report:?}"
    );
    assert!(
        broken_reason("soup-verbatim")
            .is_some_and(|reason| reason.contains("pkgconfig(libsoup-2.4)")),
        "{report:?}"
    );
    for name in [
        "missing-not-in-snapshot",
        "clash-as-pass",
        "broken-as-fail",
        "broken-as-unknown",
    ] {
        assert_eq!(broken_reason(name), None, "{name}: {report:?}");
    }
    // Every snapshot-broken case still judges Fail:
    // classification never changes the outcome.
    for result in &report.cases {
        if result.snapshot_broken.is_some() {
            assert!(
                matches!(result.outcome, CheckOutcome::Fail { .. }),
                "{result:?}"
            );
        }
    }
}

#[test]
fn snapshot_broken_reason_names_preexisting_survivor_requirement() {
    // A Fail reason naming a survivor requirement
    // nothing in the unmodified snapshot satisfies
    // classifies snapshot-broken even when the
    // candidate set is not verbatim in the snapshot.
    let mut survivor = pkg("survivor", "1.0-1");
    survivor.requires = vec!["missing-cap".to_string()];
    let target = vec![survivor, pkg("foo", "1.0-1")];
    let index = TargetIndex::build(None, target.clone());
    let case = ReplayCase {
        name: "survivor-broken".to_string(),
        source_package: "foo".to_string(),
        candidate: vec![pkg("foo", "2.0-1")],
        expected: ReplayExpectation::Pass,
    };
    let outcome = CheckOutcome::Fail {
        reason: "installcheck: standard/x86_64: survivor requires missing-cap, \
                 which nothing co-installable in the merged repo provides"
            .to_string(),
    };
    assert_eq!(
        snapshot_broken_reason("x86_64", &target, &index, &case, &outcome).as_deref(),
        Some("survivor requires missing-cap, unsatisfied in the unmodified snapshot")
    );
}

#[test]
fn replay_snapshot_broken_match_is_anchored_to_the_judge_segment() {
    // A snapshot row's broken requirement must not
    // mask a candidate Fail whose reason merely
    // contains it as a substring: a candidate name
    // ending in the snapshot name, a capability
    // extending the snapshot capability, and a
    // version extending the snapshot version all
    // stay false positives.
    let mut foo = pkg("foo", "1.0-1");
    foo.requires = vec!["missing-cap".to_string()];
    let mut bar = pkg("bar", "1.0-1");
    bar.requires = vec!["cap2".to_string()];
    let mut baz = pkg("baz", "1.0-1");
    baz.requires = vec!["capv >= 1".to_string()];
    let target = vec![foo, bar, baz];
    let mut libfoo = pkg("libfoo", "1.0-1");
    libfoo.requires = vec!["missing-cap".to_string()];
    let mut bar_new = pkg("bar", "2.0-1");
    bar_new.requires = vec!["cap22".to_string()];
    let mut baz_new = pkg("baz", "2.0-1");
    baz_new.requires = vec!["capv >= 10".to_string()];
    let case = |name: &str, candidate: BinaryPackage| ReplayCase {
        name: name.to_string(),
        source_package: candidate.name.clone(),
        candidate: vec![candidate],
        expected: ReplayExpectation::Pass,
    };
    let report = replay_candidate_set(
        "openSUSE:Factory",
        "standard",
        "x86_64",
        Some(identity("replay-snapshot-broken-anchoring")),
        target,
        &[
            case("suffix-name", libfoo),
            case("cap-prefix", bar_new),
            case("version-prefix", baz_new),
        ],
    );
    assert_eq!(
        (report.false_positives, report.snapshot_broken),
        (3, 0),
        "{report:?}"
    );
    for result in &report.cases {
        assert_eq!(result.snapshot_broken, None, "{result:?}");
        assert!(
            matches!(result.outcome, CheckOutcome::Fail { .. }),
            "{result:?}"
        );
    }
}

#[test]
fn index_bytes_counts_source_identity_strings() {
    // The scale measurement accounts for the recorded
    // source identity strings resident on binary rows:
    // name, version and release at the flat per-string
    // allowance.
    let plain = TargetIndex::build(None, vec![pkg("foo", "1.0-1")]);
    let with_source = TargetIndex::build(
        None,
        vec![sourced(
            pkg("foo", "1.0-1"),
            "foo-source",
            Some("1.0"),
            Some("1"),
        )],
    );
    assert_eq!(
        with_source.index_bytes() - plain.index_bytes(),
        ("foo-source".len() + 24) + ("1.0".len() + 24) + ("1".len() + 24)
    );
}

#[test]
#[ignore = "whole-distro scale measurement, run on demand"]
fn snapshot_index_scale_measurement() {
    // Synthetic whole-distro shape: 30k binaries,
    // 150 files each under a directory per binary,
    // shared basenames, no per-file metadata (the
    // repodata shape). Build
    // once, then judge candidate lookups against the
    // cached index; timings and index bytes print for
    // gate evidence.
    let target: Vec<BinaryPackage> = (0..30_000)
        .map(|at| {
            let mut binary = pkg(&format!("pkg{at}"), "1.0-1");
            binary.provides = vec![format!("libpkg{at}.so.1()(64bit)")];
            binary.files = (0..150)
                .map(|file_at| {
                    let mut entry = file(&format!("/usr/lib64/pkg{at}/file{file_at}"));
                    entry.digest = None;
                    entry.mode = None;
                    entry.owner = None;
                    entry
                })
                .collect();
            binary
        })
        .collect();
    let cache = SnapshotCache::new();
    let mut cand = pkg("pkg0", "2.0-1");
    cand.requires = vec!["libpkg29999.so.1()(64bit)".to_string()];
    cand.files = vec![file("/usr/lib64/pkg0/file0")];
    let mut judged = cell(vec![cand.clone()], target);
    judged.target_identity = Some(identity("scale-1"));
    let started = std::time::Instant::now();
    assert_eq!(
        installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
        CheckOutcome::Pass
    );
    let build = started.elapsed();
    let mut lookup_cell = cell(vec![cand], Vec::new());
    lookup_cell.target_identity = Some(identity("scale-1"));
    let started = std::time::Instant::now();
    for _ in 0..100 {
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&lookup_cell)), &cache),
            CheckOutcome::Pass
        );
    }
    let lookup = started.elapsed() / 100;
    let inner = cache.lock();
    let index = &inner.entries[0];
    println!(
        "scale: {} binaries, {} files, build+first judge {build:?}, cached judge {lookup:?}, index {} bytes ({:.1} B/file)",
        index.binaries.len(),
        index.files.len(),
        index.index_bytes(),
        index.index_bytes() as f64 / index.files.len() as f64
    );
}

#[test]
fn touch_names_match_whole_atoms_only() {
    let names = TouchNames::new(["/usr/bin/foo", "libfoo.so.1()(64bit)", "quux", ""].into_iter());
    // Exact atom, normalized spelling, and a split
    // spelling joined back together all touch.
    assert!(names.touches("(/usr/bin/foo or other)"));
    assert!(names.touches("(usr/bin/foo or other)"));
    assert!(names.touches("(libfoo.so.1()(64bit) or other)"));
    assert!(names.touches("(qu ux or other)"));
    // A longer capability naming a set member only
    // as a prefix touches nothing.
    assert!(!names.touches("(foobar or other)"));
    assert!(!names.touches("(/usr/bin/foobar or other)"));
    assert!(!names.touches("(other or another)"));
    // The union form judges the same way.
    let mut forms = TextForms::default();
    forms.add_text("(foo >= 1.0 or /usr/bin/foo)");
    assert!(forms.touches_text("(other or foo)"));
    assert!(forms.touches_name("/usr/bin/foo"));
    assert!(forms.touches_name("usr/bin/foo"));
    assert!(!forms.touches_name("foobar"));
    assert!(!forms.touches_text("(foobar or other)"));
    // Equivalence with the per-name scan the index
    // replaces, over a fixed shape matrix: exact,
    // normalized, split, prefixed and bound-glued
    // spellings against every set member.
    let members = [
        "/usr/bin/foo",
        "libfoo.so.1()(64bit)",
        "quux",
        "perl(Foo::Bar)",
        "",
        "/",
        "foo-bar_baz+qux",
    ];
    let texts = [
        "(/usr/bin/foo or other)",
        "(usr/bin/foo or other)",
        "(/usr /bin/foo or other)",
        "(libfoo.so.1()(64bit) or other)",
        "(libfoo.so.1() (64bit) or other)",
        "(bar>=1.0 or other)",
        "(qu ux or other)",
        "(foobar or other)",
        "(perl(Foo::Bar) or other)",
        "(perlFooBar or other)",
        "(foo-bar_baz+qux or other)",
        "(foo bar_baz+qux or other)",
        "(/ or other)",
        "(other or another)",
    ];
    let indexed = TouchNames::new(members.into_iter());
    let mut union = TextForms::default();
    for text in texts {
        union.add_text(text);
    }
    for text in texts {
        let (forms, normalized_forms) = cap_text_forms(text);
        let scanned = members.iter().any(|name| {
            !name.is_empty()
                && (forms.contains(*name)
                    || (!normalized_name(name).is_empty()
                        && normalized_forms.contains(&normalized_name(name))))
        });
        assert_eq!(indexed.touches(text), scanned, "{text}");
    }
    for member in members {
        let scanned = texts.iter().any(|text| {
            let (forms, normalized_forms) = cap_text_forms(text);
            !member.is_empty()
                && (forms.contains(member)
                    || (!normalized_name(member).is_empty()
                        && normalized_forms.contains(&normalized_name(member))))
        });
        assert_eq!(union.touches_name(member), scanned, "{member}");
    }
}

#[test]
#[ignore = "whole-distro judge scale measurement, run on demand"]
fn judge_scale_unparsable_touch_measurement() {
    // Factory shape: many survivors carrying rich
    // (unparsable) deps, candidate replacing a binary
    // with thousands of files. The touch arms judge
    // against indexed name sets, so the cached judge
    // stays a per-survivor lookup, never a scan of
    // every replaced file path per survivor.
    let mut target: Vec<BinaryPackage> = (0..20_000)
        .map(|at| {
            let mut binary = pkg(&format!("surv{at}"), "1.0-1");
            binary.requires = vec!["(libfoo or libbar)".to_string()];
            binary.files = vec![repodata_file(&format!("/usr/lib64/surv{at}.so"), "file")];
            binary
        })
        .collect();
    let mut old = pkg("bigpkg", "1.0-1");
    old.files = (0..5_000)
        .map(|at| repodata_file(&format!("/usr/share/bigpkg/file{at}"), "file"))
        .collect();
    target.push(old);
    let mut cand = pkg("bigpkg", "2.0-1");
    cand.files = vec![file("/usr/share/bigpkg/file0")];
    let cache = SnapshotCache::new();
    let mut judged = cell(vec![cand.clone()], target);
    judged.target_identity = Some(identity("scale-touch-1"));
    let started = std::time::Instant::now();
    let first = installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache);
    println!(
        "scale first judge (index build + judge): {:?} {first:?}",
        started.elapsed()
    );
    let mut lookup_cell = cell(vec![cand.clone()], Vec::new());
    lookup_cell.target_identity = Some(identity("scale-touch-1"));
    let started = std::time::Instant::now();
    let second = installcheck_outcome_with_cache(Some(std::slice::from_ref(&lookup_cell)), &cache);
    println!("scale cached judge: {:?} {second:?}", started.elapsed());
    assert_eq!(second, CheckOutcome::Pass);
    // A rich dep naming a replaced file is judged
    // at this scale: it resolved through the replaced
    // file before and neither alternative resolves
    // after, a proven dropped Fail, never a Pass the
    // indexed lookup waved through.
    let mut touching = pkg("touching", "1.0-1");
    touching.requires = vec!["(/usr/share/bigpkg/file4999 or libfoo)".to_string()];
    let mut target = vec![touching];
    let mut old = pkg("bigpkg", "1.0-1");
    old.files = (0..5_000)
        .map(|at| repodata_file(&format!("/usr/share/bigpkg/file{at}"), "file"))
        .collect();
    target.push(old);
    assert!(matches!(
        outcome(vec![cand], target),
        CheckOutcome::Fail { .. }
    ));
}
