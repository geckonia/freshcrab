use super::*;
use geectl::auth::Credentials;
use geectl::obs::{JobHistoryEntry, PackageBuildStatus, Repository};

fn repo_named(name: &str, paths: Vec<(String, String)>) -> Repository {
    Repository {
        name: name.to_string(),
        arch: vec!["x86_64".to_string()],
        paths,
        rebuild: None,
        block: None,
        linkedbuild: None,
        downloads: vec![],
        release_targets: vec![],
        hostsystem: vec![],
    }
}

fn status(package: &str, code: &str) -> PackageBuildStatus {
    PackageBuildStatus {
        package: package.to_string(),
        code: code.to_string(),
        details: None,
    }
}

fn job(code: &str, endtime: Option<u64>) -> JobHistoryEntry {
    job_full(code, endtime, None, None)
}

fn job_full(
    code: &str,
    endtime: Option<u64>,
    starttime: Option<u64>,
    readytime: Option<u64>,
) -> JobHistoryEntry {
    JobHistoryEntry {
        repository: None,
        arch: None,
        package: "foo".to_string(),
        rev: None,
        srcmd5: None,
        versrel: None,
        bcnt: None,
        readytime,
        starttime,
        endtime,
        code: code.to_string(),
        uri: None,
        workerid: None,
        hostarch: None,
        reason: None,
        verifymd5: None,
    }
}

#[test]
fn aging_report_orders_oldest_first_with_buckets() {
    const DAY: u64 = 24 * 60 * 60;
    let now = 1_000 * DAY;
    let package = |name: &str, last_success_days_ago: Option<u64>| BrokenPackage {
        project: "devel:example".to_string(),
        package: name.to_string(),
        in_factory: true,
        disposition: BrokenDisposition::LongBroken,
        failures_dated: true,
        healthy_repositories: Vec::new(),
        failures: vec![
            RepoFailure {
                repository: "openSUSE_Tumbleweed".to_string(),
                codes: vec!["unresolvable".to_string(), "failed".to_string()],
                last_success_unix: last_success_days_ago.map(|days| now - days * DAY),
            },
            RepoFailure {
                repository: "openSUSE_Leap_15.6".to_string(),
                codes: vec!["failed".to_string()],
                // An older dated success in another counting
                // repository does not lower the minimum age:
                // the most recent success bounds it.
                last_success_unix: last_success_days_ago.map(|days| now - (days + 30) * DAY),
            },
        ],
    };
    let report = HygieneReport::new(
        now,
        vec![ProjectHygiene {
            project: "devel:example".to_string(),
            obsolete_repositories: Vec::new(),
            long_broken_packages: Vec::new(),
            broken_packages: vec![
                package("young", Some(100)),
                package("undated", None),
                package("ancient", Some(400)),
                package("middle", Some(200)),
                // A success dated after the report time is
                // inconsistent evidence: age unknown.
                BrokenPackage {
                    failures: vec![RepoFailure {
                        repository: "openSUSE_Tumbleweed".to_string(),
                        codes: vec!["failed".to_string()],
                        last_success_unix: Some(now + DAY),
                    }],
                    ..package("future", Some(10))
                },
                // Partial dating claims no age, however old
                // the dated repository's success is.
                BrokenPackage {
                    disposition: BrokenDisposition::NotSustained,
                    failures_dated: false,
                    ..package("partial", Some(400))
                },
            ],
            dating_truncated: 3,
            partial_dating_truncated: 2,
            not_sustained_dating_truncated: 1,
        }],
    );
    let names: Vec<&str> = report
        .aging
        .entries
        .iter()
        .map(|entry| entry.package.as_str())
        .collect();
    assert_eq!(
        names,
        ["ancient", "middle", "young", "future", "partial", "undated"]
    );
    assert_eq!(report.aging.entries[0].min_age_days, Some(400));
    assert_eq!(report.aging.entries[3].min_age_days, None);
    assert_eq!(
        report.aging.entries[0].codes,
        ["failed".to_string(), "unresolvable".to_string()]
    );
    assert_eq!(report.aging.buckets.under_90_days, 0);
    assert_eq!(report.aging.buckets.days_90_to_179, 1);
    assert_eq!(report.aging.buckets.days_180_to_364, 1);
    assert_eq!(report.aging.buckets.days_365_plus, 1);
    assert_eq!(report.aging.buckets.unknown_age, 3);
    assert_eq!(report.aging.dating_truncated, 3);
    assert_eq!(report.aging.partial_dating_truncated, 2);
    assert_eq!(report.aging.not_sustained_dating_truncated, 1);
    assert_eq!(
        report.aging.entries[4].disposition,
        BrokenDisposition::NotSustained
    );
    assert_eq!(report.aging.entries[4].min_age_days, None);
}

#[test]
fn aging_report_empty_without_findings() {
    let report = HygieneReport::new(1000, Vec::new());
    assert!(report.aging.entries.is_empty());
    assert_eq!(report.aging.buckets, BrokenAgingBuckets::default());
}

#[test]
fn require_credentials_accepts_signature() {
    let http = crate::http::FakeHttpClient::new();
    let signature = SshObsClient::with_base_and_credentials(
        &http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "alice".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    assert!(require_credentials(&signature).is_ok());
}

#[test]
fn failure_codes_are_exact() {
    assert!(is_failure_code("failed"));
    assert!(is_failure_code("unresolvable"));
    assert!(is_failure_code("broken"));
    assert!(!is_failure_code("succeeded"));
    assert!(!is_failure_code("disabled"));
    assert!(!is_failure_code("blocked"));
    assert!(is_success_code("succeeded"));
    assert!(!is_success_code("failed"));
}

#[test]
fn settled_failure_needs_every_status_a_settled_failure() {
    let failed = |settled: bool| (String::from("x86_64"), settled, status("foo", "failed"));
    // One settled failure is evidence.
    assert_eq!(
        settled_failure_codes(&[failed(true)]),
        Some(vec!["failed".to_string()])
    );
    // No status at all is missing evidence.
    assert_eq!(settled_failure_codes(&[]), None);
    // A success vetoes, as does a neutral status.
    assert_eq!(
        settled_failure_codes(&[
            failed(true),
            (String::from("aarch64"), true, status("foo", "succeeded"),),
        ]),
        None
    );
    assert_eq!(
        settled_failure_codes(&[
            failed(true),
            (String::from("aarch64"), true, status("foo", "disabled"),),
        ]),
        None
    );
    // A failure in an unsettled cell vetoes.
    assert_eq!(settled_failure_codes(&[failed(false)]), None);
    // Distinct failure codes are collected in order.
    assert_eq!(
        settled_failure_codes(&[
            failed(true),
            (String::from("aarch64"), true, status("foo", "unresolvable"),),
        ]),
        Some(vec!["failed".to_string(), "unresolvable".to_string()])
    );
}

#[test]
fn settled_repo_state_judges_healthy_only_on_settled_success() {
    let entry = |settled: bool, code: &str| (String::from("x86_64"), settled, status("foo", code));
    assert_eq!(settled_repo_state(None), SettledRepoState::Unproven);
    assert_eq!(settled_repo_state(Some(&[])), SettledRepoState::Unproven);
    assert_eq!(
        settled_repo_state(Some(&[entry(true, "failed")])),
        SettledRepoState::Failure(vec!["failed".to_string()])
    );
    // Success beside excluded/disabled architectures is
    // healthy; only excluded/disabled is no evidence.
    assert_eq!(
        settled_repo_state(Some(&[
            entry(true, "succeeded"),
            entry(true, "excluded"),
            entry(true, "disabled"),
        ])),
        SettledRepoState::Healthy
    );
    assert_eq!(
        settled_repo_state(Some(&[entry(true, "excluded")])),
        SettledRepoState::Unproven
    );
    // Mixed success/failure, waiting, and unsettled success
    // are all unproven, never healthy or partial evidence.
    assert_eq!(
        settled_repo_state(Some(&[entry(true, "succeeded"), entry(true, "failed"),])),
        SettledRepoState::Unproven
    );
    assert_eq!(
        settled_repo_state(Some(&[entry(true, "succeeded"), entry(true, "blocked"),])),
        SettledRepoState::Unproven
    );
    assert_eq!(
        settled_repo_state(Some(&[entry(false, "succeeded")])),
        SettledRepoState::Unproven
    );
}

#[test]
fn base_package_strips_the_multibuild_flavor() {
    assert_eq!(base_package("foo"), "foo");
    assert_eq!(base_package("foo:flavor"), "foo");
}

fn cell(project: &str, code: &str, dirty: bool) -> BuildResult {
    BuildResult {
        project: project.to_string(),
        repository: "r".to_string(),
        arch: "x86_64".to_string(),
        code: code.to_string(),
        state: code.to_string(),
        dirty,
        details: None,
        statuses: vec![],
    }
}

#[test]
fn cell_settled_needs_own_project_clean_and_not_waiting() {
    let project = "devel:languages:python";
    assert!(cell_is_settled(&cell(project, "published", false), project));
    assert!(!cell_is_settled(&cell(project, "published", true), project));
    // A scheduling cell still carries the previous build's
    // statuses, so it is not settled evidence either.
    assert!(!cell_is_settled(
        &cell(project, "scheduling", false),
        project
    ));
    assert!(!cell_is_settled(
        &cell("other:project", "published", false),
        project
    ));
    // A broken or excluded repository cell is OBS-side state:
    // never settled failure evidence, however clean.
    assert!(!cell_is_settled(&cell(project, "broken", false), project));
    assert!(!cell_is_settled(&cell(project, "excluded", false), project));
    // Published, unpublished, building and publishing prove
    // the repository state is known: unknown, locked,
    // dispatching, disabled, empty and unrecognized
    // repository codes are unsettled, however clean the
    // cell. Dirty unsettles a building repository too.
    assert!(!cell_is_settled(&cell(project, "building", true), project));
    assert!(cell_is_settled(
        &cell(project, "unpublished", false),
        project
    ));
    assert!(cell_is_settled(&cell(project, "building", false), project));
    assert!(cell_is_settled(
        &cell(project, "publishing", false),
        project
    ));
    for code in [
        "unknown",
        "locked",
        "dispatching",
        "disabled",
        "frobnicate",
        "",
    ] {
        assert!(
            !cell_is_settled(&cell(project, code, false), project),
            "{code:?}"
        );
    }
}

#[test]
fn tumbleweed_is_the_factory_family_on_the_first_path() {
    // The Factory project itself, the Tumbleweed distribution
    // project, and every Factory subproject count — the ports,
    // the Legacy ports, the NonFree tree, and any future port
    // the prefix covers.
    for project in [
        "openSUSE:Factory",
        "openSUSE:Tumbleweed",
        "openSUSE:Factory:zSystems",
        "openSUSE:Factory:PowerPC",
        "openSUSE:Factory:ARM",
        "openSUSE:Factory:RISCV",
        "openSUSE:Factory:LegacyX86",
        "openSUSE:Factory:LegacyARM",
        "openSUSE:Factory:NonFree",
        "openSUSE:Factory:RISCV:NonFree",
        "openSUSE:Factory:LegacyX86:NonFree",
    ] {
        assert!(
            repo_is_tumbleweed(&repo_named(
                "repo",
                vec![(project.to_string(), "standard".to_string())]
            )),
            "{project} should count as Tumbleweed"
        );
    }
    assert!(!repo_is_tumbleweed(&repo_named(
        "openSUSE_Leap_15.6",
        vec![("openSUSE:Leap:15.6".to_string(), "standard".to_string())]
    )));
    // Slowroll is a distinct distribution, not Tumbleweed.
    assert!(!repo_is_tumbleweed(&repo_named(
        "openSUSE_Slowroll",
        vec![("openSUSE:Slowroll".to_string(), "standard".to_string())]
    )));
    assert!(!repo_is_tumbleweed(&repo_named("standard", vec![])));
    // Only the first path decides: a secondary Factory path on a
    // Leap repo does not make it Tumbleweed.
    assert!(!repo_is_tumbleweed(&repo_named(
        "openSUSE_Leap_15.6",
        vec![
            ("openSUSE:Leap:15.6".to_string(), "standard".to_string()),
            ("openSUSE:Factory".to_string(), "standard".to_string()),
        ]
    )));
    // And a Factory first path with a Leap second path is Tumbleweed.
    assert!(repo_is_tumbleweed(&repo_named(
        "openSUSE_Tumbleweed",
        vec![
            ("openSUSE:Tumbleweed".to_string(), "standard".to_string()),
            ("openSUSE:Leap:15.6".to_string(), "standard".to_string()),
        ]
    )));
}

#[test]
fn branch_detection_is_exact() {
    assert!(is_branch_of(
        "devel:languages:python",
        "devel:languages:python"
    ));
    assert!(is_branch_of(
        "home:bob:branches:devel:languages:python",
        "devel:languages:python"
    ));
    assert!(is_branch_of(
        "home:bob:branches:home:bob:branches:devel:languages:python",
        "devel:languages:python"
    ));
    assert!(!is_branch_of(
        "devel:languages:ruby",
        "devel:languages:python"
    ));
    // A subproject of another project is not a branch of this one.
    assert!(!is_branch_of("bar:foo", "foo"));
    assert!(!is_branch_of(
        "home:other:branches:devel:languages:ruby",
        "devel:languages:python"
    ));
}

#[test]
fn sustained_needs_no_success_in_threshold() {
    let now = 1_800_000_000u64;
    let cutoff = now - BROKEN_DURATION_SECS;
    // Last success just inside the threshold: not sustained.
    assert!(!sustained_broken(
        &[job("succeeded", Some(cutoff + 1))],
        now
    ));
    // Last success just outside: sustained.
    assert!(sustained_broken(&[job("succeeded", Some(cutoff - 1))], now));
    // Failures only, window reaching past the cutoff: sustained.
    assert!(sustained_broken(
        &[
            job("failed", Some(cutoff + 100)),
            job("failed", Some(cutoff - 100)),
        ],
        now
    ));
    // Failures only, window not reaching the cutoff: unproven.
    assert!(!sustained_broken(&[job("failed", Some(cutoff + 100))], now));
    // A success exactly at the cutoff counts as in the threshold:
    // not sustained (the boundary is exclusive).
    assert!(!sustained_broken(&[job("succeeded", Some(cutoff))], now));
    // A failure exactly at the cutoff with no success does not
    // reach past it: not sustained either.
    assert!(!sustained_broken(&[job("failed", Some(cutoff))], now));
    // No jobs at all: unproven.
    assert!(!sustained_broken(&[], now));
    // An undated success: unproven.
    assert!(!sustained_broken(&[job("succeeded", None)], now));
}

#[test]
fn sustained_broken_trusts_newest_first() {
    let now = 1_800_000_000u64;
    let cutoff = now - BROKEN_DURATION_SECS;
    // Entries arrive newest-first:
    // the first success is the latest success, dated by its
    // endtime, and the window's reach is the earliest endtime.
    // The order is the contract, not a tolerance — an
    // oldest-first list is a geectl bug, and the job_history
    // contract test pins the order at the boundary.
    // The newest success is inside the threshold and an older
    // success is past it: not sustained.
    assert!(!sustained_broken(
        &[
            job("succeeded", Some(cutoff + 100)),
            job("succeeded", Some(cutoff - 100)),
            job("failed", Some(cutoff - 200)),
        ],
        now
    ));
    // Failures-only: the window reaches past the cutoff, so the
    // break is sustained.
    assert!(sustained_broken(
        &[
            job("failed", Some(cutoff + 100)),
            job("failed", Some(cutoff - 100)),
        ],
        now
    ));
    // An undated latest success vetoes: its time is unknown, so
    // the duration is unproven.
    assert!(!sustained_broken(
        &[job("succeeded", None), job("succeeded", Some(cutoff - 100)),],
        now
    ));
    // An undated entry last does not defeat the no-success
    // proof: an earlier entry past the cutoff already proves the
    // window reaches back.
    assert!(sustained_broken(
        &[
            job("failed", Some(cutoff + 100)),
            job("failed", Some(cutoff - 100)),
            job("failed", None),
        ],
        now
    ));
    // An endtime-less success vetoes even after a dated one:
    // it sorts last whatever its starttime is, so its time is
    // unknown and the duration is unproven. This is the
    // reachable mixed case (undated first can never arrive).
    assert!(!sustained_broken(
        &[job("succeeded", Some(cutoff - 100)), job("succeeded", None),],
        now
    ));
    // A success dated only by starttime vetoes too: only
    // endtime dates a success (the sort key).
    assert!(!sustained_broken(
        &[job_full("succeeded", None, Some(cutoff - 100), None)],
        now
    ));
    // The window's reach is the earliest endtime, not the tail
    // entry's starttime.
    assert!(sustained_broken(
        &[
            job("failed", Some(cutoff + 100)),
            job("failed", Some(cutoff - 100)),
            job_full("failed", None, Some(cutoff + 100), None),
        ],
        now
    ));
}

#[test]
fn resolve_projects_prefers_cli_then_lookup_minus_exclusions() {
    use crate::config::load_config_text;
    // CLI wins over everything — and the lookup never runs.
    let cfg =
        load_config_text("hygiene_projects:\n  - devel:languages:python\nhome_project: home:bob\n")
            .unwrap();
    let never_called = |_: &str| -> Result<Vec<String>, String> {
        Err("lookup must not run for a CLI override".to_string())
    };
    assert_eq!(
        resolve_hygiene_projects(&cfg, &["home:bob".to_string()], None, &never_called).unwrap(),
        vec!["home:bob".to_string()]
    );
    // Otherwise the lookup supplies the list and the config
    // list excludes from it; the login reaches the lookup
    // trimmed.
    let lookup = |login: &str| {
        assert_eq!(login, "bob");
        Ok(vec![
            "home:bob".to_string(),
            "devel:languages:python".to_string(),
        ])
    };
    assert_eq!(
        resolve_hygiene_projects(&cfg, &[], Some("  bob  "), &lookup).unwrap(),
        vec!["home:bob".to_string()]
    );
    // An empty lookup sweeps nothing: a valid empty answer, not
    // a reason to fall back to the home project.
    let empty = |_: &str| Ok(Vec::new());
    assert!(
        resolve_hygiene_projects(&cfg, &[], Some("bob"), &empty)
            .unwrap()
            .is_empty()
    );
}

/// A project that is not publicly visible is swept: the
/// package listing is geectl's authenticated read, so the
/// listing URL is fetched with credentials, not anonymously.
#[test]
fn sweep_lists_a_private_project_with_credentials() {
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/home:bob/_meta",
            "<project name=\"home:bob\"><title>home:bob</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"snapshot\"/><arch>x86_64</arch></repository></project>",
        )
        .with(
            "https://api.opensuse.org/source/home:bob",
            "<directory name=\"home:bob\"><entry name=\"foo\"/></directory>",
        )
        .with(
            "https://api.opensuse.org/build/home:bob/_result?multibuild=1&locallink=1",
            "<resultlist state=\"abc\"></resultlist>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let broken = sweep_long_broken(&obs, "home:bob", &HashSet::new(), 1_700_000_000)
        .expect("a private project lists and sweeps");
    assert!(broken.is_empty());
    assert!(
        http.authed_gets()
            .iter()
            .any(|url| url == "https://api.opensuse.org/source/home:bob"),
        "the package listing must carry credentials: {:?}",
        http.authed_gets()
    );
}

#[test]
fn resolve_projects_rejects_an_invalid_cli_project() {
    use crate::config::load_config_text;
    let cfg = load_config_text("").unwrap();
    let never_called = |_: &str| -> Result<Vec<String>, String> {
        Err("lookup must not run for a rejected CLI project".to_string())
    };
    for bad in ["..", ".", "---", "devel::foo", "devel:"] {
        let err =
            resolve_hygiene_projects(&cfg, &[bad.to_string()], None, &never_called).unwrap_err();
        assert!(err.contains(bad), "invalid CLI project was not rejected");
    }
    // A valid CLI project still resolves.
    assert_eq!(
        resolve_hygiene_projects(&cfg, &["home:bob".to_string()], None, &never_called).unwrap(),
        vec!["home:bob".to_string()]
    );
}

#[test]
fn maintained_projects_lookup_preserves_auth_kind() {
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/group?login=test",
            "<directory></directory>",
        )
        .with_status(
        "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27test%27&limit=1000&offset=0",
        401,
        "unauthorized",
    );
    let obs = crate::test_support::test_obs_client(&http);
    let config = crate::config::Config::default();
    let err = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap_err();
    assert_eq!(
        err,
        format!(
            "{MAINTAINED_PROJECTS_LOOKUP_FAILED}: {}",
            crate::error::AUTH_REJECTED_MARKER
        )
    );
    assert!(crate::error::auth_rejection_reason(&err).is_some());
}

#[test]
fn resolve_projects_fails_closed_when_the_lookup_fails() {
    use crate::config::load_config_text;
    let cfg = load_config_text("").unwrap();
    let failing = |_: &str| Err(MAINTAINED_PROJECTS_LOOKUP_FAILED.to_string());
    let err = resolve_hygiene_projects(&cfg, &[], Some("bob"), &failing).unwrap_err();
    assert_eq!(err, MAINTAINED_PROJECTS_LOOKUP_FAILED);
}

#[test]
fn skipped_maintained_project_line_names_the_reference_and_reason() {
    let line = skipped_maintained_project_line(&SkippedMembership {
        reference: "home:gone\n".to_string(),
        kind: ErrorKind::NotFound,
        error: "http status: 404 for https://api.opensuse.org/source/home:gone/_meta\n".to_string(),
    });
    assert_eq!(
        line,
        "hygiene: skipped maintained project home:gone: http status: 404 for https://api.opensuse.org/source/home:gone/_meta"
    );
}

#[test]
fn lookup_maintained_projects_skips_a_404_project_and_keeps_the_live_one() {
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/group?login=bob",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
            "<collection matches=\"2\"><project name=\"home:bob\"><title>home:bob</title></project><project name=\"home:gone\"><title>home:gone</title></project></collection>",
        )
        .with(
            "https://api.opensuse.org/source/home:bob/_meta",
            "<project name=\"home:bob\"><person userid=\"bob\" role=\"maintainer\"/></project>",
        )
        .with_status(
            "https://api.opensuse.org/source/home:gone/_meta",
            404,
            "",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    // The 404 project is skipped, not failed: the lookup
    // succeeds with the live project only. The skip itself is
    // reported on stderr by the lookup (one line per skipped
    // project); stderr is not captured here, so the line's
    // shape is pinned by
    // `skipped_maintained_project_line_names_the_reference_and_reason`
    // above.
    assert_eq!(
        lookup_maintained_projects(&obs, "bob").unwrap(),
        vec!["home:bob".to_string()]
    );
}

#[test]
fn lookup_maintained_projects_auth_skipped_item_fails_with_kind() {
    // A meta read-back skipped as AuthFailed is a rejected
    // credential, not a vanished project: the lookup fails
    // with the kind preserved and the rejection noted, so
    // the sweep stops instead of sweeping the partial list.
    let _ = crate::error::take_auth_rejection();
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/group?login=bob",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
            "<collection matches=\"2\"><project name=\"home:bob\"><title>home:bob</title></project><project name=\"home:gone\"><title>home:gone</title></project></collection>",
        )
        .with(
            "https://api.opensuse.org/source/home:bob/_meta",
            "<project name=\"home:bob\"><person userid=\"bob\" role=\"maintainer\"/></project>",
        )
        .with_status(
            "https://api.opensuse.org/source/home:gone/_meta",
            401,
            "unauthorized",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let err = lookup_maintained_projects(&obs, "bob").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed, "{err}");
    assert!(crate::error::take_auth_rejection().is_some());
}

#[test]
fn skipped_maintained_package_line_names_the_reference_and_reason() {
    let line = skipped_maintained_package_line(&SkippedMembership {
        reference: "devel:gone/gone\n".to_string(),
        kind: ErrorKind::NotFound,
        error: "http status: 404 for https://api.opensuse.org/source/devel:gone/gone/_meta\n"
            .to_string(),
    });
    assert_eq!(
        line,
        "maintainer scope: skipped maintained package devel:gone/gone: http status: 404 for https://api.opensuse.org/source/devel:gone/gone/_meta"
    );
}

#[test]
fn lookup_maintained_packages_skips_a_404_package_and_keeps_the_live_one() {
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/group?login=bob",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
            "<collection matches=\"2\"><package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package><package name=\"gone\" project=\"devel:gone\"><title>Gone</title></package></collection>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            "<package name=\"foo\" project=\"devel:foo\"><person userid=\"bob\" role=\"maintainer\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:gone/gone/_meta",
            404,
            "",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    // The 404 package is skipped, not failed: the lookup
    // succeeds with the live package only. The skip itself is
    // reported on stderr by the lookup (one line per skipped
    // package); stderr is not captured here, so the line's
    // shape is pinned by
    // `skipped_maintained_package_line_names_the_reference_and_reason`
    // above.
    assert_eq!(
        lookup_maintained_packages(&obs, "bob").unwrap(),
        vec!["foo".to_string()]
    );
}

#[test]
fn lookup_maintained_packages_auth_skipped_item_fails_with_kind() {
    let _ = crate::error::take_auth_rejection();
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/group?login=bob",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
            "<collection matches=\"2\"><package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package><package name=\"gone\" project=\"devel:gone\"><title>Gone</title></package></collection>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            "<package name=\"foo\" project=\"devel:foo\"><person userid=\"bob\" role=\"maintainer\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:gone/gone/_meta",
            401,
            "unauthorized",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let err = lookup_maintained_packages(&obs, "bob").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed, "{err}");
    assert!(crate::error::take_auth_rejection().is_some());
}

#[test]
fn lookup_maintained_packages_admits_direct_and_group_grants() {
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/group?login=alice",
            "<directory count=\"1\"><entry name=\"factory-maintainers\"/></directory>",
        )
        .with(
            "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
            "<collection matches=\"3\"><package name=\"howdy\" project=\"hardware\"><title>Howdy</title></package><package name=\"qux\" project=\"devel:foo\"><title>Qux</title></package><package name=\"nope\" project=\"devel:bar\"><title>Nope</title></package></collection>",
        )
        .with(
            "https://api.opensuse.org/source/hardware/howdy/_meta",
            "<package name=\"howdy\" project=\"hardware\"><person userid=\"alice\" role=\"maintainer\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo/qux/_meta",
            "<package name=\"qux\" project=\"devel:foo\"><group groupid=\"factory-maintainers\" role=\"maintainer\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/nope/_meta",
            "<package name=\"nope\" project=\"devel:bar\"><person userid=\"alice\" role=\"reviewer\"/></package>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "alice");
    // howdy: a direct maintainer grant. qux: the grant sits
    // on factory-maintainers, a group alice belongs to.
    // nope: the search names it but its meta gives alice
    // only a reviewer role, so the role filter drops it. The
    // list sorts by project/name, not bare name, so qux
    // (devel:foo) precedes howdy (hardware).
    assert_eq!(
        lookup_maintained_packages(&obs, "alice").unwrap(),
        vec!["qux".to_string(), "howdy".to_string()]
    );
}

#[test]
fn resolve_projects_rejects_an_invalid_login() {
    use crate::config::load_config_text;
    let cfg = load_config_text("").unwrap();
    let never_called = |_: &str| -> Result<Vec<String>, String> {
        Err("lookup must not run for a rejected login".to_string())
    };
    // The rejection stays; the value never reaches the error:
    // it is a credential, and the error is logged — the message
    // names the variable, never the login.
    for bad in ["foo/bar", "foo:bar"] {
        let err = resolve_hygiene_projects(&cfg, &[], Some(bad), &never_called).unwrap_err();
        assert_eq!(
            err,
            "invalid GEECTL_OBS_USERNAME: expected a valid OBS username"
        );
        assert!(!err.contains(bad), "error leaks the invalid login");
    }
}

#[test]
fn resolve_projects_uses_the_login_shape_not_the_project_shape() {
    use crate::config::load_config_text;
    let cfg = load_config_text("").unwrap();
    // `valid_obs_login` is the server login shape, not the
    // project shape: a space is server-valid, so "bad login"
    // must resolve, while a single-character login is not
    // server-valid and must fail — the project shape would
    // have decided both the other way round.
    let lookup = |login: &str| {
        assert_eq!(login, "bad login");
        Ok(vec!["home:bad".to_string()])
    };
    assert_eq!(
        resolve_hygiene_projects(&cfg, &[], Some("bad login"), &lookup).unwrap(),
        vec!["home:bad".to_string()]
    );
    let never_called = |_: &str| -> Result<Vec<String>, String> {
        Err("lookup must not run for a rejected login".to_string())
    };
    let err = resolve_hygiene_projects(&cfg, &[], Some("a"), &never_called).unwrap_err();
    assert_eq!(
        err,
        "invalid GEECTL_OBS_USERNAME: expected a valid OBS username"
    );
}

#[test]
fn resolve_projects_errors_with_no_login() {
    use crate::config::load_config_text;
    let cfg = load_config_text("").unwrap();
    let never_called = |_: &str| -> Result<Vec<String>, String> {
        Err("lookup must not run without a login".to_string())
    };
    // No login: an error, not a guessed project. Hermetic: the
    // login is passed explicitly, so the ambient environment
    // cannot change it. Explicit --project bypasses
    // discovery (below).
    let err = resolve_hygiene_projects(&cfg, &[], None, &never_called).unwrap_err();
    assert_eq!(err, MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY);
    assert!(err.contains("SSH-only"), "{err}");
    assert!(err.contains("GEECTL_OBS_SSH_KEY"), "{err}");
    // The shared diagnostic names no --project: the daemon
    // path has no such flag; the CLI hint adds it.
    assert!(!err.contains("--project"), "{err}");
    // A blank login is the same as unset.
    let err = resolve_hygiene_projects(&cfg, &[], Some("   "), &never_called).unwrap_err();
    assert_eq!(err, MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY);
    // The home project is no fallback either: the lookup is the
    // only source once the CLI is empty.
    let cfg = load_config_text("home_project: home:bob\n").unwrap();
    let err = resolve_hygiene_projects(&cfg, &[], None, &never_called).unwrap_err();
    assert_eq!(err, MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY);
    // A bearer-only client cannot be built: the SSH-only
    // policy refuses the form at construction, so
    // discovery never presents it. Explicit --project
    // values present nothing and resolve as given on a
    // proven client.
    let http = crate::http::FakeHttpClient::new();
    let bearer_err = match SshObsClient::with_base_and_credentials(
        &http,
        "https://api.opensuse.org",
        Credentials::Bearer {
            token: "probe-secret".into(),
        },
    ) {
        Ok(_) => panic!("Bearer client built"),
        Err(err) => err,
    };
    assert!(bearer_err.to_string().contains("SSH"), "{bearer_err}");
    assert!(!bearer_err.to_string().contains("probe-secret"));
    assert!(http.gets().is_empty());
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    assert_eq!(
        resolve_hygiene_projects_for_obs(&cfg, &["home:bob".to_string()], &obs).unwrap(),
        vec!["home:bob".to_string()]
    );
}
/// A package read failure is remembered while the remaining
/// packages are tried: when none resolves, the project fails
/// with the FIRST package's error, not a later one.
#[test]
fn resolve_git_repo_groups_remembers_first_package_error() {
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
            "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
            "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
            500,
            "first boom",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
            500,
            "second boom",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let err = resolve_git_repo_groups(
        &obs,
        "devel:bar",
        &["bar1".to_string(), "bar2".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap_err();
    assert!(
        err.contains("bar1"),
        "first package's error is remembered: {err}"
    );
    assert!(
        !err.contains("bar2"),
        "later package's error does not replace it: {err}"
    );
}

/// Package probes run bounded-parallel: a large devel
/// project must not hold scope resolution for the sum of
/// every package's two OBS reads. Thirty-two packages whose
/// obsinfo reads each take 100 ms resolve in a few probe
/// waves, not the 3.2 s a sequential probe pays, and the
/// outcome is the sequential one: no groups, nothing
/// unresolved, every devel link cached.
#[test]
fn resolve_git_repo_groups_probes_packages_in_parallel() {
    use crate::http::FakeHttpClient;
    let packages: Vec<String> = (0..32).map(|index| format!("bar{index}")).collect();
    let mut http = FakeHttpClient::new().with(
        "https://api.opensuse.org/source/devel:bar/_meta",
        "<project name=\"devel:bar\"><title>devel:bar</title></project>",
    );
    for package in &packages {
        http = http
            .with(
                &format!("https://api.opensuse.org/source/openSUSE:Factory/{package}/_meta"),
                &format!(
                    "<package name=\"{package}\" project=\"openSUSE:Factory\">\
                     <devel project=\"devel:bar\" package=\"{package}\"/></package>"
                ),
            )
            .with_status(
                &format!("https://api.opensuse.org/source/devel:bar/{package}/_scmsync.obsinfo"),
                404,
                "not found",
            )
            .with_delay(
                &format!("https://api.opensuse.org/source/devel:bar/{package}/_scmsync.obsinfo"),
                std::time::Duration::from_millis(100),
            );
    }
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let mut cache = DevelNameCache::new();
    let started = std::time::Instant::now();
    let resolved = resolve_git_repo_groups(&obs, "devel:bar", &packages, &mut cache).unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_millis(1600),
        "32 probes at 100 ms must overlap, took {elapsed:?}"
    );
    assert!(resolved.groups.is_empty());
    assert!(resolved.unresolved_packages.is_empty());
    assert!(resolved.unresolved_error.is_none());
    assert_eq!(cache.len(), packages.len());
}

/// A rejected credential during parallel probes is noted
/// on the calling thread: the latch is thread-local, so a
/// worker-noted rejection must be re-noted after the join or
/// later projects and the daemon breaker never see it. Every
/// package reports unresolved and presentations stay bounded
/// by the worker count, never one per package.
#[test]
fn resolve_git_repo_groups_parallel_probe_notes_auth_rejection() {
    use crate::http::FakeHttpClient;
    let _ = crate::error::take_auth_rejection();
    let packages: Vec<String> = (0..64).map(|index| format!("bar{index}")).collect();
    let mut http = FakeHttpClient::new().with(
        "https://api.opensuse.org/source/devel:bar/_meta",
        "<project name=\"devel:bar\"><title>devel:bar</title></project>",
    );
    for package in &packages {
        http = http
            .with(
                &format!("https://api.opensuse.org/source/openSUSE:Factory/{package}/_meta"),
                &format!(
                    "<package name=\"{package}\" project=\"openSUSE:Factory\">\
                     <devel project=\"devel:bar\" package=\"{package}\"/></package>"
                ),
            )
            .with_status(
                &format!("https://api.opensuse.org/source/devel:bar/{package}/_scmsync.obsinfo"),
                401,
                "authentication rejected",
            );
    }
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let err = resolve_git_repo_groups(&obs, "devel:bar", &packages, &mut DevelNameCache::new())
        .unwrap_err();
    assert!(!err.is_empty());
    assert!(
        crate::error::take_auth_rejection().is_some(),
        "worker-noted rejection is re-noted on the caller"
    );
    let obsinfo_gets = http
        .authed_gets()
        .iter()
        .filter(|url| url.contains("_scmsync.obsinfo"))
        .count();
    assert!(
        obsinfo_gets <= super::core::GIT_SCOPE_PROBE_WORKERS,
        "presentations bounded by workers, got {obsinfo_gets}"
    );
}

/// A worker held in its devel-link read while another worker
/// notes a rejection must not start the scmsync read once the
/// link lands: the shared stop is rechecked before the second
/// read, so the credential is not presented again, and the
/// held package reports unresolved with the rejection reason.
#[test]
fn probe_package_scmsyncs_held_link_stops_before_scmsync_read() {
    use super::core::{PackageScmsyncProbe, probe_package_scmsyncs};
    use crate::http::FakeHttpClient;
    let _ = crate::error::take_auth_rejection();
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/held/_meta",
            "<package name=\"held\" project=\"openSUSE:Factory\">\
             <devel project=\"devel:bar\" package=\"held\"/></package>",
        )
        .with_delay(
            "https://api.opensuse.org/source/openSUSE:Factory/held/_meta",
            std::time::Duration::from_millis(1000),
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/held/_scmsync.obsinfo",
            404,
            "not found",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/rejecter/_meta",
            "<package name=\"rejecter\" project=\"openSUSE:Factory\">\
             <devel project=\"devel:bar\" package=\"rejecter\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/rejecter/_scmsync.obsinfo",
            401,
            "authentication rejected",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let packages = vec!["held".to_string(), "rejecter".to_string()];
    let outcomes = probe_package_scmsyncs(&obs, "devel:bar", &packages, &mut DevelNameCache::new());
    assert_eq!(
        outcomes
            .iter()
            .map(|(package, _)| package.as_str())
            .collect::<Vec<_>>(),
        vec!["held", "rejecter"]
    );
    for (package, outcome) in &outcomes {
        match outcome {
            PackageScmsyncProbe::Unresolved(reason) => assert!(
                reason.contains("rejecter"),
                "{package} unresolved with the rejection reason: {reason}"
            ),
            _ => panic!("{package} must report unresolved after the rejection"),
        }
    }
    assert!(
        !http
            .authed_gets()
            .iter()
            .any(|url| url.contains("devel:bar/held/_scmsync.obsinfo")),
        "no scmsync read for the held package: {:?}",
        http.authed_gets()
    );
    let rejection = crate::error::take_auth_rejection().expect("rejection restored on caller");
    assert!(rejection.contains("rejecter"), "{rejection}");
}

/// A rejection already noted on the caller before the probe
/// skips every package, sequentially or in parallel: each one
/// reports unresolved in input order with the original reason,
/// and no credential is presented at all.
#[test]
fn probe_package_scmsyncs_preexisting_rejection_skips_in_input_order() {
    use super::core::{PackageScmsyncProbe, probe_package_scmsyncs};
    use crate::http::FakeHttpClient;
    let _ = crate::error::take_auth_rejection();
    crate::error::note_auth_rejection("original rejection marker".to_string());
    let http = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    for packages in [
        vec!["one".to_string()],
        vec!["one".to_string(), "two".to_string(), "three".to_string()],
    ] {
        let outcomes =
            probe_package_scmsyncs(&obs, "devel:bar", &packages, &mut DevelNameCache::new());
        assert_eq!(
            outcomes
                .iter()
                .map(|(package, _)| package.as_str())
                .collect::<Vec<_>>(),
            packages.iter().map(String::as_str).collect::<Vec<_>>()
        );
        for (package, outcome) in &outcomes {
            match outcome {
                PackageScmsyncProbe::Unresolved(reason) => assert!(
                    reason.contains("original rejection marker"),
                    "{package} keeps the original reason: {reason}"
                ),
                _ => panic!("{package} must report unresolved"),
            }
        }
    }
    assert!(
        http.authed_gets().is_empty(),
        "no presentation after a noted rejection: {:?}",
        http.authed_gets()
    );
    assert_eq!(
        crate::error::take_auth_rejection().as_deref(),
        Some("original rejection marker")
    );
}

/// Two workers noting distinct rejections restore the lowest
/// package index's reason on the caller, even when the later
/// package's rejection lands first: the restored reason must
/// not depend on worker scheduling or join order.
#[test]
fn probe_package_scmsyncs_restores_lowest_index_rejection() {
    use super::core::{PackageScmsyncProbe, probe_package_scmsyncs};
    use crate::http::FakeHttpClient;
    let _ = crate::error::take_auth_rejection();
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/aaa/_meta",
            "<package name=\"aaa\" project=\"openSUSE:Factory\">\
             <devel project=\"devel:bar\" package=\"aaa\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/aaa/_scmsync.obsinfo",
            401,
            "authentication rejected",
        )
        .with_delay(
            "https://api.opensuse.org/source/devel:bar/aaa/_scmsync.obsinfo",
            std::time::Duration::from_millis(1200),
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bbb/_meta",
            "<package name=\"bbb\" project=\"openSUSE:Factory\">\
             <devel project=\"devel:bar\" package=\"bbb\"/></package>",
        )
        .with_delay(
            "https://api.opensuse.org/source/openSUSE:Factory/bbb/_meta",
            std::time::Duration::from_millis(400),
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/bbb/_scmsync.obsinfo",
            401,
            "authentication rejected",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let packages = vec!["aaa".to_string(), "bbb".to_string()];
    let outcomes = probe_package_scmsyncs(&obs, "devel:bar", &packages, &mut DevelNameCache::new());
    assert_eq!(
        outcomes
            .iter()
            .map(|(package, _)| package.as_str())
            .collect::<Vec<_>>(),
        vec!["aaa", "bbb"]
    );
    for (package, outcome) in &outcomes {
        assert!(
            matches!(outcome, PackageScmsyncProbe::Unresolved(_)),
            "{package} must report unresolved"
        );
    }
    let rejection = crate::error::take_auth_rejection().expect("rejection restored on caller");
    assert!(
        rejection.contains("aaa") && !rejection.contains("bbb"),
        "lowest package index wins: {rejection}"
    );
}

/// Warming shares the probe's rejection restore: distinct
/// worker rejections restore the lowest package index's reason
/// even when the later package's rejection lands first.
#[test]
fn warm_devel_cache_restores_lowest_index_rejection() {
    use super::core::warm_devel_cache;
    use crate::http::FakeHttpClient;
    let _ = crate::error::take_auth_rejection();
    let http = FakeHttpClient::new()
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/aaa/_meta",
            401,
            "authentication rejected",
        )
        .with_delay(
            "https://api.opensuse.org/source/openSUSE:Factory/aaa/_meta",
            std::time::Duration::from_millis(1200),
        )
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/bbb/_meta",
            401,
            "authentication rejected",
        )
        .with_delay(
            "https://api.opensuse.org/source/openSUSE:Factory/bbb/_meta",
            std::time::Duration::from_millis(400),
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let packages = vec!["aaa".to_string(), "bbb".to_string()];
    let mut cache = DevelNameCache::new();
    warm_devel_cache(&obs, &packages, &mut cache);
    assert_eq!(cache.len(), packages.len());
    let rejection = crate::error::take_auth_rejection().expect("rejection restored on caller");
    assert!(
        rejection.contains("aaa") && !rejection.contains("bbb"),
        "lowest package index wins: {rejection}"
    );
}

/// The shared restore selects the lowest observed index
/// whatever order the workers are joined in, and restores
/// nothing when no worker noted a rejection.
#[test]
fn renote_lowest_rejection_selects_lowest_index_in_any_order() {
    use super::core::renote_lowest_rejection;
    let rejection = |reason: &str| crate::error::AuthRejection {
        kind: None,
        reason: reason.to_string(),
    };
    let _ = crate::error::take_auth_rejection();
    renote_lowest_rejection([None, None]);
    assert!(!crate::error::auth_rejection_noted());
    renote_lowest_rejection([
        Some((5, rejection("later package"))),
        None,
        Some((2, rejection("earliest package"))),
        Some((9, rejection("latest package"))),
    ]);
    assert_eq!(
        crate::error::take_auth_rejection().as_deref(),
        Some("earliest package")
    );
}

/// A resolved devel link wins over a cached error for the same
/// package in both merge orders, so duplicate names probed
/// concurrently cannot keep an error over a success. A no-link
/// success counts as a success the same way.
#[test]
fn merge_devel_cache_success_wins_over_error_in_both_orders() {
    use super::core::merge_devel_cache;
    let success = || Ok(Some(("devel:bar".to_string(), "bar".to_string())));
    let mut into = DevelNameCache::new();
    into.insert("foo".to_string(), Err("boom".to_string()));
    let mut from = DevelNameCache::new();
    from.insert("foo".to_string(), success());
    merge_devel_cache(&mut into, from);
    assert_eq!(into.get("foo"), Some(&success()));

    let mut into = DevelNameCache::new();
    into.insert("foo".to_string(), success());
    let mut from = DevelNameCache::new();
    from.insert("foo".to_string(), Err("boom".to_string()));
    merge_devel_cache(&mut into, from);
    assert_eq!(into.get("foo"), Some(&success()));

    let mut into = DevelNameCache::new();
    into.insert("foo".to_string(), Err("boom".to_string()));
    let mut from = DevelNameCache::new();
    from.insert("foo".to_string(), Ok(None));
    merge_devel_cache(&mut into, from);
    assert_eq!(into.get("foo"), Some(&Ok(None)));
    let mut from = DevelNameCache::new();
    from.insert("foo".to_string(), Err("boom".to_string()));
    merge_devel_cache(&mut into, from);
    assert_eq!(into.get("foo"), Some(&Ok(None)));
}

/// Warming reads only the uncached packages: a package already
/// in the cache is not re-read, the uncached ones are, and the
/// cached entry survives the merge unchanged.
#[test]
fn warm_devel_cache_does_not_read_cached_packages() {
    use super::core::warm_devel_cache;
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/fresh1/_meta",
            "<package name=\"fresh1\" project=\"openSUSE:Factory\">\
             <devel project=\"devel:bar\" package=\"fresh1\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/fresh2/_meta",
            "<package name=\"fresh2\" project=\"openSUSE:Factory\">\
             <devel project=\"devel:bar\" package=\"fresh2\"/></package>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let mut cache = DevelNameCache::new();
    cache.insert(
        "cached".to_string(),
        Ok(Some(("devel:bar".to_string(), "cached".to_string()))),
    );
    let packages = vec![
        "cached".to_string(),
        "fresh1".to_string(),
        "fresh2".to_string(),
    ];
    warm_devel_cache(&obs, &packages, &mut cache);
    let gets = http.authed_gets();
    assert!(
        !gets.iter().any(|url| url.contains("/cached/_meta")),
        "cached package is not re-read: {gets:?}"
    );
    assert!(
        gets.iter().any(|url| url.contains("/fresh1/_meta")),
        "{gets:?}"
    );
    assert!(
        gets.iter().any(|url| url.contains("/fresh2/_meta")),
        "{gets:?}"
    );
    assert_eq!(cache.len(), packages.len());
    assert_eq!(
        cache.get("cached"),
        Some(&Ok(Some(("devel:bar".to_string(), "cached".to_string()))))
    );
}

/// Probes seed each worker from the pass cache: a package
/// whose devel link is already cached costs no link read, only
/// its scmsync read.
#[test]
fn probe_package_scmsyncs_seeded_cache_skips_link_reads() {
    use super::core::{PackageScmsyncProbe, probe_package_scmsyncs};
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with_status(
            "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
            404,
            "not found",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
            404,
            "not found",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let mut cache = DevelNameCache::new();
    cache.insert(
        "bar1".to_string(),
        Ok(Some(("devel:bar".to_string(), "bar1".to_string()))),
    );
    cache.insert("bar2".to_string(), Ok(None));
    let packages = vec!["bar1".to_string(), "bar2".to_string()];
    let outcomes = probe_package_scmsyncs(&obs, "devel:bar", &packages, &mut cache);
    assert_eq!(
        outcomes
            .iter()
            .map(|(package, _)| package.as_str())
            .collect::<Vec<_>>(),
        vec!["bar1", "bar2"]
    );
    for (package, outcome) in &outcomes {
        assert!(
            matches!(outcome, PackageScmsyncProbe::None),
            "{package} has no scmsync"
        );
    }
    let gets = http.authed_gets();
    assert!(
        !gets.iter().any(|url| url.contains("openSUSE:Factory")),
        "seeded links are not re-read: {gets:?}"
    );
    assert_eq!(
        gets.iter()
            .filter(|url| url.contains("_scmsync.obsinfo"))
            .count(),
        packages.len()
    );
}

/// The remembered error does not fail the project when a later
/// package resolves: the obsinfo fallback returns `url#revision`
/// and the repo parses without the fragment. The resolving
/// package's group is returned, and the failed package is
/// reported as unresolved with the remembered error.
#[test]
fn resolve_git_repo_groups_later_package_resolving_beats_remembered_error() {
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
            "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
            "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
            500,
            "boom",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/bar2\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let resolved = resolve_git_repo_groups(
        &obs,
        "devel:bar",
        &["bar1".to_string(), "bar2".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap();
    assert_eq!(resolved.groups.len(), 1);
    assert_eq!(resolved.groups[0].owner, "devel:bar");
    assert_eq!(resolved.groups[0].repo, "bar2");
    assert_eq!(resolved.groups[0].packages, vec!["bar2".to_string()]);
    assert_eq!(resolved.unresolved_packages, vec!["bar1".to_string()]);
    assert!(
        resolved
            .unresolved_error
            .as_deref()
            .unwrap_or("")
            .contains("bar1"),
        "remembered error names the failed package: {:?}",
        resolved.unresolved_error
    );
}

/// An unparsable package URL is remembered like a read
/// error: a later package that resolves still wins, and the
/// remembered unparsable URL is reported for its package,
/// not failed at once — and without the raw URL.
#[test]
fn resolve_git_repo_groups_unparsable_package_url_tried_next() {
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
            "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
            "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/onlyone\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/bar2\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let resolved = resolve_git_repo_groups(
        &obs,
        "devel:bar",
        &["bar1".to_string(), "bar2".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap();
    assert_eq!(resolved.groups.len(), 1);
    assert_eq!(resolved.groups[0].repo, "bar2");
    assert_eq!(resolved.unresolved_packages, vec!["bar1".to_string()]);
    let error = resolved.unresolved_error.unwrap();
    assert!(
        error.contains("bar1") && error.contains("unparsable"),
        "first package's unparsable URL is remembered: {error}"
    );
    assert!(
        !error.contains("bar2"),
        "later package's error does not replace it: {error}"
    );
    assert!(
        !error.contains("src.opensuse.org/onlyone"),
        "error must not carry the raw URL: {error}"
    );
}

/// A malformed URL names no coordinates geectl accepts, so
/// its package is unresolved instead of merging into the
/// bare-path package's group and getting its scope decided
/// by a read its URL never named.
#[test]
fn resolve_git_repo_groups_malformed_url_unresolved_bare_resolves() {
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
            "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
            "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: git@host/org/repo\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: org/repo\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let resolved = resolve_git_repo_groups(
        &obs,
        "devel:bar",
        &["bar1".to_string(), "bar2".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap();
    // The malformed URL names no coordinates geectl
    // accepts, so its package is unresolved (partial
    // failure) instead of grouping under a malformed
    // endpoint a read could be decided through; the bare
    // path resolves as its own group.
    assert_eq!(resolved.groups.len(), 1);
    let bare = resolved
        .groups
        .iter()
        .find(|group| group.endpoint == crate::obs_gateway::ScmsyncEndpoint::BarePath)
        .expect("bare-path group");
    assert_eq!(bare.packages, vec!["bar2".to_string()]);
    assert_eq!(resolved.unresolved_packages, vec!["bar1".to_string()]);
    assert!(resolved.unresolved_error.is_some());
}

/// When no package resolves, the remembered error is the
/// FIRST package's unparsable URL, not a later one.
#[test]
fn resolve_git_repo_groups_unparsable_package_urls_fail_with_first() {
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
            "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
            "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/onlyone\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/alsone\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let err = resolve_git_repo_groups(
        &obs,
        "devel:bar",
        &["bar1".to_string(), "bar2".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap_err();
    assert!(
        err.contains("bar1") && err.contains("unparsable"),
        "first package's unparsable URL is remembered: {err}"
    );
    assert!(
        !err.contains("bar2"),
        "later package's error does not replace it: {err}"
    );
}

/// Two package-level repos in one project group separately:
/// each package's repo is its own group, with its own
/// packages — never the first package's repo for the whole
/// project.
#[test]
fn resolve_git_repo_groups_split_two_package_repos() {
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
            "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
            "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/one\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/two\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let resolved = resolve_git_repo_groups(
        &obs,
        "devel:bar",
        &["bar1".to_string(), "bar2".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap();
    assert_eq!(resolved.groups.len(), 2);
    assert_eq!(resolved.groups[0].repo, "one");
    assert_eq!(resolved.groups[0].packages, vec!["bar1".to_string()]);
    assert_eq!(resolved.groups[1].repo, "two");
    assert_eq!(resolved.groups[1].packages, vec!["bar2".to_string()]);
    assert!(resolved.unresolved_packages.is_empty());
    assert!(resolved.unresolved_error.is_none());
}

/// One broken `_scmsync.obsinfo` with no resolving package
/// is a partial failure for that package only when another
/// package is determined not git-backed: empty groups, the
/// broken package unresolved, no whole-project failure.
#[test]
fn resolve_git_repo_groups_broken_obsinfo_partial_when_other_determined() {
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
            "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
            "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
            500,
            "broken obsinfo",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
            404,
            "no obsinfo",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let resolved = resolve_git_repo_groups(
        &obs,
        "devel:bar",
        &["bar1".to_string(), "bar2".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap();
    assert!(resolved.groups.is_empty(), "{resolved:?}");
    assert_eq!(resolved.unresolved_packages, vec!["bar1".to_string()]);
    assert!(
        resolved
            .unresolved_error
            .as_deref()
            .unwrap_or("")
            .contains("bar1"),
        "partial error names the broken package: {:?}",
        resolved.unresolved_error
    );
}

/// A project-meta NotFound falls through to the per-package
/// reads; any other project-meta failure fails at once.
#[test]
fn resolve_git_repo_groups_project_meta_not_found_falls_through() {
    use crate::http::FakeHttpClient;
    let package_meta = |http: FakeHttpClient| {
        http.with(
            "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
            "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/bar1\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
    };
    let http = package_meta(FakeHttpClient::new().with_status(
        "https://api.opensuse.org/source/devel:bar/_meta",
        404,
        "no such project",
    ));
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let resolved = resolve_git_repo_groups(
        &obs,
        "devel:bar",
        &["bar1".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap();
    assert_eq!(resolved.groups.len(), 1, "{resolved:?}");
    assert_eq!(resolved.groups[0].repo, "bar1");
    assert!(resolved.unresolved_packages.is_empty());
    // A non-NotFound meta failure still fails the project
    // before any package read stands in for it.
    let http = package_meta(FakeHttpClient::new().with_status(
        "https://api.opensuse.org/source/devel:bar/_meta",
        500,
        "meta boom",
    ));
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let err = resolve_git_repo_groups(
        &obs,
        "devel:bar",
        &["bar1".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap_err();
    assert!(!err.is_empty(), "meta failure fails the project");
}

/// Two Factory aliases of one renamed devel package resolve
/// through the devel name, not the Factory name: `foo` and
/// `foo2` both devel-link to `devel:bar/bar`, and scmsync
/// lives only on `bar`. Discovery must query
/// `devel:bar/bar`, and the reverse mapping must return both
/// aliases — not just the first.
#[test]
fn git_scope_two_aliases_of_a_renamed_devel_package_resolve() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nfoo2 devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
            "<package name=\"foo2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/bar\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let scope = lookup_git_maintained_packages(
        &obs,
        Some(&gitea),
        None,
        &["foo".to_string(), "foo2".to_string()],
        "alice",
    );
    assert!(
        scope.failures.is_empty(),
        "failures: {:?}",
        scope
            .failures
            .iter()
            .map(|failure| failure.error.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(scope.packages, vec!["foo".to_string(), "foo2".to_string()]);
}

/// A rename listed in another repo group's file stays with
/// its owning repo: `baz` devel-links to `devel:bar/qux`
/// and syncs from repo-b, and the maintainership file of
/// repo-a (foo's repo) still lists `qux` for the login --
/// but repo-b's own file lists nothing, so the login gains
/// nothing: one repo's file cannot put another repo's
/// package in scope.
#[test]
fn git_scope_cross_group_rename_stays_with_owning_repo() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nbaz devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
            "<package name=\"baz\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"qux\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/foo/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-a\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/qux/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-b\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/org/repo-a/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"qux": {"users": ["alice"], "groups": []}}}"#,
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/org/repo-b/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let scope = lookup_git_maintained_packages(
        &obs,
        Some(&gitea),
        None,
        &["foo".to_string(), "baz".to_string()],
        "alice",
    );
    assert!(
        scope.failures.is_empty(),
        "failures: {:?}",
        scope
            .failures
            .iter()
            .map(|failure| failure.error.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        scope.packages.is_empty(),
        "another repo's file must not put baz in scope: {:?}",
        scope.packages
    );
}

/// The same rename resolves through the owning repo: `baz`
/// devel-links to `devel:bar/qux` and syncs from repo-b,
/// and repo-b's own file lists `qux` for the login -- the
/// listing in repo-a's file contributes nothing, but the
/// owning repo's listing brings `baz` into scope.
#[test]
fn git_scope_cross_group_rename_resolves_through_owning_repo() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nbaz devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
            "<package name=\"baz\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"qux\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/foo/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-a\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/qux/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-b\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/org/repo-a/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"qux": {"users": ["alice"], "groups": []}}}"#,
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/org/repo-b/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"qux": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let scope = lookup_git_maintained_packages(
        &obs,
        Some(&gitea),
        None,
        &["foo".to_string(), "baz".to_string()],
        "alice",
    );
    assert!(
        scope.failures.is_empty(),
        "failures: {:?}",
        scope
            .failures
            .iter()
            .map(|failure| failure.error.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(scope.packages, vec!["baz".to_string()]);
}

/// Overlapping names across two files resolve through the
/// owning repo only: repo-a's file lists `foo` and `qux`,
/// repo-b's file lists `qux`; `foo` syncs from repo-a and
/// `baz` (devel `qux`) from repo-b. Both enter scope --
/// `foo` through repo-a, `baz` through repo-b -- and the
/// `qux` listing in repo-a's file adds nothing on its own.
#[test]
fn git_scope_overlapping_names_across_two_files() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nbaz devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
            "<package name=\"baz\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"qux\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/foo/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-a\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/qux/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-b\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/org/repo-a/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}, "qux": {"users": ["alice"], "groups": []}}}"#,
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/org/repo-b/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"qux": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let scope = lookup_git_maintained_packages(
        &obs,
        Some(&gitea),
        None,
        &["foo".to_string(), "baz".to_string()],
        "alice",
    );
    assert!(
        scope.failures.is_empty(),
        "failures: {:?}",
        scope
            .failures
            .iter()
            .map(|failure| failure.error.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(scope.packages, vec!["baz".to_string(), "foo".to_string()]);
}

/// A failed read of the other repo's file fails only that
/// repo's packages: repo-b's file 500s, so `baz` is
/// reported partial with only its own packages, while `foo`
/// still resolves through repo-a's file.
#[test]
fn git_scope_failed_other_repo_read_is_group_scoped() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nbaz devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
            "<package name=\"baz\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"qux\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/foo/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-a\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/qux/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-b\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/org/repo-a/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
        )
        .with_status(
            "https://src.opensuse.org/api/v1/repos/org/repo-b/raw/_maintainership.json",
            500,
            "boom",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let scope = lookup_git_maintained_packages(
        &obs,
        Some(&gitea),
        None,
        &["foo".to_string(), "baz".to_string()],
        "alice",
    );
    assert_eq!(scope.packages, vec!["foo".to_string()]);
    assert_eq!(scope.failures.len(), 1);
    assert_eq!(scope.failures[0].packages, vec!["baz".to_string()]);
}

/// Two Gitea instances on one host with different ports are
/// different endpoints: a group on :8443 must not read its
/// maintainership through a :9443 client, and must proceed
/// through the :8443 one.
#[test]
fn git_scope_group_on_another_port_does_not_share_maintainership() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
        )
        .with(
            "https://host.example:8443/api/v1/repos/org/repo/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let group = GitRepoGroup {
        endpoint: crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://host.example:8443".to_string(),
        ),
        owner: "org".to_string(),
        repo: "repo".to_string(),
        packages: vec!["foo".to_string()],
    };
    // Wrong port: the leg must refuse, not read through the other instance.
    let wrong = GiteaClient::with_base(
        &http,
        "https://host.example:9443",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let mut caches = GitPassCaches {
        group_members: HashMap::new(),
        files: HashMap::new(),
        devel: HashMap::new(),
    };
    let outcome =
        git_maintained_packages_for_group(&obs, &wrong, "devel:bar", &group, "alice", &mut caches);
    assert!(
        outcome.packages.is_empty(),
        "wrong-port client must not read the file: {:?}",
        outcome.packages
    );
    assert_eq!(outcome.partial_failures.len(), 1);
    assert!(
        outcome.partial_failures[0].error.contains("does not match"),
        "failure must name the host mismatch: {}",
        outcome.partial_failures[0].error
    );
    // Right port: the leg proceeds and maps foo.
    let right = GiteaClient::with_base(
        &http,
        "https://host.example:8443",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let mut caches = GitPassCaches {
        group_members: HashMap::new(),
        files: HashMap::new(),
        devel: HashMap::new(),
    };
    let outcome =
        git_maintained_packages_for_group(&obs, &right, "devel:bar", &group, "alice", &mut caches);
    assert!(
        outcome.partial_failures.is_empty(),
        "failures: {:?}",
        outcome
            .partial_failures
            .iter()
            .map(|failure| failure.error.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(outcome.packages, vec!["foo".to_string()]);
}

/// A group whose scmsync URL has a malformed explicit host
/// never reads its maintainership: the endpoint is
/// `Malformed`, not a bare path, even though the URL still
/// parses coordinates (`git@host/...` has no separator colon
/// but the bare-path rule reads owner/repo from it). The leg
/// records a partial failure for the group's packages.
#[test]
fn git_scope_group_with_malformed_endpoint_does_not_read_maintainership() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let group = GitRepoGroup {
        endpoint: crate::obs_gateway::ScmsyncEndpoint::Malformed,
        owner: "org".to_string(),
        repo: "repo".to_string(),
        packages: vec!["foo".to_string()],
    };
    let client = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let mut caches = GitPassCaches {
        group_members: HashMap::new(),
        files: HashMap::new(),
        devel: HashMap::new(),
    };
    let outcome =
        git_maintained_packages_for_group(&obs, &client, "devel:bar", &group, "alice", &mut caches);
    assert!(
        outcome.packages.is_empty(),
        "malformed-endpoint group must not read the file: {:?}",
        outcome.packages
    );
    assert_eq!(outcome.partial_failures.len(), 1);
    assert!(
        outcome.partial_failures[0].error.contains("malformed"),
        "failure must name the malformed endpoint: {}",
        outcome.partial_failures[0].error
    );
}

/// The reverse mapping returns every matching Factory alias:
/// `foo` and `foo2` both devel-link to `devel:bar/bar`, so a
/// file naming `bar` brings both into scope -- not just the
/// first.
#[test]
fn factory_name_for_devel_returns_every_matching_factory_alias() {
    use crate::http::FakeHttpClient;
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
            "<package name=\"foo2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let mut cache = DevelNameCache::new();
    let mapping = factory_name_for_devel(
        &obs,
        "devel:bar",
        "bar",
        &["foo".to_string(), "foo2".to_string()],
        &mut cache,
    )
    .unwrap();
    assert_eq!(mapping.found, vec!["foo".to_string(), "foo2".to_string()]);
    assert!(mapping.failed.is_empty());
}

/// A rename target whose name collides with a Factory
/// package of another project still expands its groups
/// here: the filter must ask the devel link, not the
/// index, whether the entry belongs to this project.
/// `bar` is foo's devel name in devel:bar, and also a
/// Factory package mapped to devel:other; alice reaches
/// it only through the entry's @-group.
#[test]
fn git_scope_group_expansion_uses_the_devel_link_not_the_index() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nbar devel:other\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
        )
        .with(
            "https://host.example/api/v1/repos/org/repo/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": [], "groups": ["team-x"]}}}"#,
        )
        .with(
            "https://api.opensuse.org/group/team-x",
            "<group><person userid=\"alice\"/></group>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://host.example",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let group = GitRepoGroup {
        endpoint: crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://host.example:443".to_string(),
        ),
        owner: "org".to_string(),
        repo: "repo".to_string(),
        packages: vec!["foo".to_string()],
    };
    let mut caches = GitPassCaches {
        group_members: HashMap::new(),
        files: HashMap::new(),
        devel: HashMap::new(),
    };
    let outcome =
        git_maintained_packages_for_group(&obs, &gitea, "devel:bar", &group, "alice", &mut caches);
    assert!(
        outcome.partial_failures.is_empty(),
        "failures: {:?}",
        outcome
            .partial_failures
            .iter()
            .map(|failure| failure.error.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(outcome.packages, vec!["foo".to_string()]);
}

/// A default port spelled out on the scmsync side names
/// the same endpoint as the bare client base: a project
/// scmsync URL on :443 resolves through a bare client.
/// Without effective-port normalisation the leg
/// partial-fails on a host mismatch.
#[test]
fn git_scope_default_port_spelling_resolves_scmsync_side() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://host.example:443/org/repo</scmsync></project>",
        )
        .with(
            "https://host.example/api/v1/repos/org/repo/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://host.example",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let scope =
        lookup_git_maintained_packages(&obs, Some(&gitea), None, &["foo".to_string()], "alice");
    assert!(
        scope.failures.is_empty(),
        "failures: {:?}",
        scope
            .failures
            .iter()
            .map(|failure| failure.error.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(scope.packages, vec!["foo".to_string()]);
}

/// A credential rejection while warming the devel-link
/// cache on the project-scmsync path records a partial
/// failure: the file names only a group entry, so with the
/// latch noted the groups loop breaks before collecting it
/// and nothing maps -- the scope is undetermined, never
/// silently complete.
#[test]
fn git_scope_warm_auth_rejection_records_partial_failure() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\n",
        )
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            401,
            "unauthorized",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://host.example/org/repo</scmsync></project>",
        )
        .with(
            "https://host.example/api/v1/repos/org/repo/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": [], "groups": ["@team"]}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://host.example",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let scope =
        lookup_git_maintained_packages(&obs, Some(&gitea), None, &["foo".to_string()], "alice");
    assert!(scope.packages.is_empty(), "packages: {:?}", scope.packages);
    assert_eq!(scope.failures.len(), 1, "failures: {:?}", scope.failures);
    assert_eq!(scope.failures[0].packages, vec!["foo".to_string()]);
    let _ = crate::error::take_auth_rejection();
}

/// A default port spelled out on the client side names the
/// same endpoint as the bare scmsync URL: a bare project
/// scmsync URL resolves through a :443 client base.
#[test]
fn git_scope_default_port_spelling_resolves_client_side() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://host.example/org/repo</scmsync></project>",
        )
        .with(
            "https://host.example:443/api/v1/repos/org/repo/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://host.example:443",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let scope =
        lookup_git_maintained_packages(&obs, Some(&gitea), None, &["foo".to_string()], "alice");
    assert!(
        scope.failures.is_empty(),
        "failures: {:?}",
        scope
            .failures
            .iter()
            .map(|failure| failure.error.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(scope.packages, vec!["foo".to_string()]);
}

/// A leading-zero port on the client side names the same
/// endpoint as its numeric spelling: a bare project scmsync
/// URL resolves through a :0443 client base, because the
/// parsed port is what compares, never the original
/// spelling.
#[test]
fn git_scope_leading_zero_port_spelling_resolves_client_side() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://host.example/org/repo</scmsync></project>",
        )
        .with(
            "https://host.example:0443/api/v1/repos/org/repo/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://host.example:0443",
        Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .unwrap();
    let scope =
        lookup_git_maintained_packages(&obs, Some(&gitea), None, &["foo".to_string()], "alice");
    assert!(
        scope.failures.is_empty(),
        "failures: {:?}",
        scope
            .failures
            .iter()
            .map(|failure| failure.error.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(scope.packages, vec!["foo".to_string()]);
}

/// An alias whose devel link cannot be read is a partial
/// failure, not a silent drop: `foo` and `foo2` both
/// devel-link to `devel:bar/bar`, the file names `bar` for
/// alice, and `foo2`'s Factory meta read 500s. The scope
/// keeps `foo` and records `foo2` as failed.
#[test]
fn git_scope_alias_with_unreadable_link_is_partial_not_silent() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nfoo2 devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
            500,
            "boom",
        )
        .with(
            "https://host.example/api/v1/repos/org/repo/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://host.example",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let group = GitRepoGroup {
        endpoint: crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://host.example:443".to_string(),
        ),
        owner: "org".to_string(),
        repo: "repo".to_string(),
        packages: vec!["foo".to_string(), "foo2".to_string()],
    };
    let mut caches = GitPassCaches {
        group_members: HashMap::new(),
        files: HashMap::new(),
        devel: HashMap::new(),
    };
    let outcome =
        git_maintained_packages_for_group(&obs, &gitea, "devel:bar", &group, "alice", &mut caches);
    assert_eq!(outcome.packages, vec!["foo".to_string()]);
    assert_eq!(outcome.partial_failures.len(), 1);
    assert_eq!(
        outcome.partial_failures[0].packages,
        vec!["foo2".to_string()]
    );
}

/// A devel-link error in the group-expansion filter expands
/// optimistically instead of deferring to the index: `bar`
/// is `foo`'s devel name in `devel:bar` and also a Factory
/// package of `devel:other`, alice reaches it only through
/// the entry's @team-x group, and `foo`'s Factory meta read
/// 500s. The group fails closed with `foo` recorded, never
/// silently dropped.
#[test]
fn git_scope_group_filter_link_error_expands_optimistically() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nbar devel:other\n",
        )
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            500,
            "boom",
        )
        .with(
            "https://host.example/api/v1/repos/org/repo/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": [], "groups": ["team-x"]}}}"#,
        )
        .with(
            "https://api.opensuse.org/group/team-x",
            "<group><person userid=\"alice\"/></group>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://host.example",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let group = GitRepoGroup {
        endpoint: crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://host.example:443".to_string(),
        ),
        owner: "org".to_string(),
        repo: "repo".to_string(),
        packages: vec!["foo".to_string()],
    };
    let mut caches = GitPassCaches {
        group_members: HashMap::new(),
        files: HashMap::new(),
        devel: HashMap::new(),
    };
    let outcome =
        git_maintained_packages_for_group(&obs, &gitea, "devel:bar", &group, "alice", &mut caches);
    assert!(outcome.packages.is_empty());
    assert_eq!(outcome.partial_failures.len(), 1);
    assert_eq!(
        outcome.partial_failures[0].packages,
        vec!["foo".to_string()]
    );
}

/// An unreadable alias is recorded exactly once on the
/// package-scmsync path: `foo` and `foo2` both devel-link
/// to `devel:bar/bar`, the file names `bar` for alice, and
/// `foo2`'s Factory meta read 500s. Discovery already
/// records the unreadable link as unresolved, so the
/// matched-names loop must not record the same failed
/// alias a second time -- one warning, one failure entry.
#[test]
fn git_scope_unreadable_alias_is_recorded_once_on_the_package_path() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nfoo2 devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
        )
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
            500,
            "boom",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title></project>",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/bar/_scmsync.obsinfo",
            "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/bar\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["alice"], "groups": []}}}"#,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer { token: "t".into() },
    )
    .unwrap();
    let scope = lookup_git_maintained_packages(
        &obs,
        Some(&gitea),
        None,
        &["foo".to_string(), "foo2".to_string()],
        "alice",
    );
    assert_eq!(scope.packages, vec!["foo".to_string()]);
    assert_eq!(scope.failures.len(), 1);
    assert_eq!(scope.failures[0].packages, vec!["foo2".to_string()]);
}
/// A failed maintainership read is cached like a success:
/// two devel projects sharing one repo read the file once
/// per pass, not once per project — while each project still
/// records its own undetermined packages.
#[test]
fn git_scope_failed_file_read_is_cached_across_projects() {
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let http = large_traditional_scope_http().with_status(
        "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json",
        500,
        "boom",
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer {
            token: "token".into(),
        },
    )
    .unwrap();
    let packages: Vec<String> = (0..30).map(|i| format!("pkg{i:02}")).collect();
    let scope = lookup_git_maintained_packages(&obs, Some(&gitea), None, &packages, "alice");
    assert!(
        scope.packages.is_empty(),
        "a failed file read contributes no packages: {:?}",
        scope.packages
    );
    assert_eq!(
        scope.failures.len(),
        2,
        "each project records its own undetermined packages: {:?}",
        scope.failures
    );
    assert_eq!(
        get_count(
            &http,
            "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json"
        ),
        1,
        "a failed file read must be read once per pass, not once per project"
    );
}

/// A failed group read is cached like a success: two devel
/// projects sharing one repo and one `@`-group read the group
/// once per pass, not once per project — while each project
/// still records its own undetermined packages.
#[test]
fn git_scope_failed_group_read_is_cached_across_projects() {
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let packages: Vec<String> = (0..30).map(|i| format!("pkg{i:02}")).collect();
    let http = large_traditional_scope_http()
        .with(
            "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json",
            &maintainership_json_for(&packages, &[], &["team-x"]),
        )
        .with_status("https://api.opensuse.org/group/team-x", 500, "boom");
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer {
            token: "token".into(),
        },
    )
    .unwrap();
    let scope = lookup_git_maintained_packages(&obs, Some(&gitea), None, &packages, "alice");
    assert!(
        scope.packages.is_empty(),
        "a failed group read contributes no packages: {:?}",
        scope.packages
    );
    assert_eq!(
        scope.failures.len(),
        2,
        "each project records its own undetermined packages: {:?}",
        scope.failures
    );
    assert_eq!(
        get_count(&http, "https://api.opensuse.org/group/team-x"),
        1,
        "a failed group read must be read once per pass, not once per project"
    );
    assert_eq!(
        get_count(
            &http,
            "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json"
        ),
        1,
        "the shared file is read once per pass"
    );
}

/// The lookup work on a large traditional project is bounded
/// by repos and groups, not by packages: thirty packages
/// across two devel projects sharing one repo read the devel
/// index once, each package meta once, each project meta
/// once, and the shared file once.
#[test]
fn git_scope_large_traditional_project_bounds_package_lookups() {
    use geectl::auth::Credentials;
    use geectl::gitea::GiteaClient;
    let packages: Vec<String> = (0..30).map(|i| format!("pkg{i:02}")).collect();
    let http = large_traditional_scope_http().with(
        "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json",
        &maintainership_json_for(&packages, &["alice"], &[]),
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer {
            token: "token".into(),
        },
    )
    .unwrap();
    let scope = lookup_git_maintained_packages(&obs, Some(&gitea), None, &packages, "alice");
    assert_eq!(scope.packages, packages);
    assert!(scope.failures.is_empty(), "failures: {:?}", scope.failures);
    assert_eq!(
        get_count(
            &http,
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages"
        ),
        1,
        "the devel index is fetched once per pass"
    );
    assert_eq!(
        get_count(
            &http,
            "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json"
        ),
        1,
        "the shared file is read once per pass"
    );
    for i in 0..30 {
        assert_eq!(
            get_count(
                &http,
                &format!("https://api.opensuse.org/source/openSUSE:Factory/pkg{i:02}/_meta")
            ),
            1,
            "package pkg{i:02} meta is read once per pass"
        );
    }
    for project in ["devel:bar", "devel:baz"] {
        assert_eq!(
            get_count(
                &http,
                &format!("https://api.opensuse.org/source/{project}/_meta")
            ),
            1,
            "project {project} meta is read once per pass"
        );
    }
}

/// The fake HTTP reads for one URL, across the plain, authed
/// and bearer lists: the transport a call takes must not
/// matter to a lookup count.
fn get_count(http: &crate::http::FakeHttpClient, url: &str) -> usize {
    http.gets()
        .iter()
        .chain(http.authed_gets().iter())
        .chain(http.bearer_gets().iter())
        .filter(|got| got.as_str() == url)
        .count()
}

/// A `_maintainership.json` body naming every package in
/// `packages` with the same users and groups.
fn maintainership_json_for(packages: &[String], users: &[&str], groups: &[&str]) -> String {
    let users = users
        .iter()
        .map(|user| format!("\"{user}\""))
        .collect::<Vec<_>>()
        .join(",");
    let groups = groups
        .iter()
        .map(|group| format!("\"{group}\""))
        .collect::<Vec<_>>()
        .join(",");
    let entries = packages
        .iter()
        .map(|name| format!("\"{name}\": {{\"users\": [{users}], \"groups\": [{groups}]}}"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"header\": {{\"document\": \"obs-maintainers\", \"version\": \"1.0\"}}, \"project\": {{\"users\": [], \"groups\": []}}, \"packages\": {{{entries}}}}}"
    )
}

/// The canned HTTP state for a large traditional project:
/// thirty Factory packages across two devel projects sharing
/// one repo — the devel index, each package's devel link
/// (unrenamed), and each project's scmsync to the shared
/// repo. The maintainership file itself is canned per test.
fn large_traditional_scope_http() -> crate::http::FakeHttpClient {
    use crate::http::FakeHttpClient;
    let mut http = FakeHttpClient::new();
    let mut index = String::new();
    for i in 0..15 {
        index.push_str(&format!("pkg{i:02} devel:bar\n"));
    }
    for i in 15..30 {
        index.push_str(&format!("pkg{i:02} devel:baz\n"));
    }
    http = http.with(
        "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
        &index,
    );
    for i in 0..30 {
        let project = if i < 15 { "devel:bar" } else { "devel:baz" };
        http = http.with(
            &format!("https://api.opensuse.org/source/openSUSE:Factory/pkg{i:02}/_meta"),
            &format!(
                "<package name=\"pkg{i:02}\" project=\"openSUSE:Factory\"><devel project=\"{project}\" package=\"pkg{i:02}\"/></package>"
            ),
        );
    }
    for project in ["devel:bar", "devel:baz"] {
        http = http.with(
            &format!("https://api.opensuse.org/source/{project}/_meta"),
            &format!(
                "<project name=\"{project}\"><title>{project}</title><scmsync>https://src.opensuse.org/org/repo</scmsync></project>"
            ),
        );
    }
    http
}

// ---- Mutants batch: direct unit coverage for the sweeps and
// git-scope helpers the integration suite exercises only
// through the public entry points. ----

const MUT_NOW: u64 = 1_800_000_000;
// 90 days in seconds, spelled out so the fixtures do not move
// with the constant they help pin.
const MUT_CUTOFF: u64 = MUT_NOW - 7_776_000;

fn mut_path(project: &str, repo: &str) -> (String, String) {
    (project.to_string(), repo.to_string())
}

fn mut_meta(name: &str, repositories: Vec<Repository>) -> ProjectMeta {
    ProjectMeta {
        name: name.to_string(),
        kind: None,
        title: None,
        description: None,
        url: None,
        scmsync: None,
        devel: None,
        persons: Vec::new(),
        groups: Vec::new(),
        repositories,
        maintenance: Vec::new(),
    }
}

fn mut_meta_url(project: &str) -> String {
    format!("https://api.opensuse.org/source/{project}/_meta")
}

fn mut_meta_xml(name: &str, repos: &[(&str, &[(&str, &str)])]) -> String {
    let mut out = format!("<project name=\"{name}\">");
    for (repo, paths) in repos {
        out.push_str(&format!("<repository name=\"{repo}\">"));
        for (path_project, path_repo) in *paths {
            out.push_str(&format!(
                "<path project=\"{path_project}\" repository=\"{path_repo}\"/>"
            ));
        }
        out.push_str("<arch>x86_64</arch></repository>");
    }
    out.push_str("</project>");
    out
}

fn mut_search_url(package: &str) -> String {
    format!(
        "https://api.opensuse.org/search/request?match=source%5B%40package%3D%27{package}%27%5D%20and%20state%5B%40name%3D%27accepted%27%5D%20and%20action%5B%40type%3D%27submit%27%5D"
    )
}

fn mut_accepted_xml(source_project: &str, package: &str) -> String {
    format!(
        "<collection matches=\"1\"><request id=\"1400001\" creator=\"bob\"><action type=\"submit\"><source project=\"{source_project}\" package=\"{package}\"/><target project=\"openSUSE:Factory\" package=\"{package}\"/></action><state name=\"accepted\" who=\"factory-auto\" when=\"2026-01-01T00:00:00\"/></request></collection>"
    )
}

#[test]
fn broken_duration_is_ninety_days_in_seconds() {
    assert_eq!(BROKEN_DURATION_DAYS, 90);
    assert_eq!(BROKEN_DURATION_SECS, 7_776_000);
}

#[test]
fn require_credentials_refuses_refused_forms() {
    // The construction seam judges the credential form
    // itself: a Basic pair, a Bearer key, and a
    // blank-username Signature are refused before a
    // client exists, so a caller that resolved around a
    // policy boundary still cannot sweep with a refused
    // form. `None` and a bare SSH key keep geectl's
    // MissingCredentials refusal. The hygiene gate
    // re-checks the proven client as defense in depth.
    let http = crate::http::FakeHttpClient::new();
    for credentials in [
        Credentials::Basic {
            username: "alice".to_string(),
            password: "probe-secret".into(),
        },
        Credentials::Bearer {
            token: "probe-secret".into(),
        },
        Credentials::Signature {
            username: "  ".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    ] {
        let err = match SshObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            credentials,
        ) {
            Ok(_) => panic!("refused form built a client"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.to_string().contains("SSH"), "{err}");
        assert!(!err.to_string().contains("probe-secret"), "{err}");
    }
    assert!(http.gets().is_empty());
    assert!(http.authed_gets().is_empty());
    assert!(http.bearer_gets().is_empty());
    for credentials in [
        Credentials::None,
        Credentials::SshKey {
            path: "id_ed25519".into(),
        },
    ] {
        let err = match SshObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            credentials,
        ) {
            Ok(_) => panic!("client built without usable credentials"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }
}

#[test]
fn hygiene_discovery_and_maintainer_lookups_refuse_refused_forms() {
    // Defense in depth at the construction seam: a
    // refused form (Basic, Bearer, blank Signature) cannot
    // build the client maintained-project discovery or
    // either maintainer-scope lookup leg takes, so the
    // refused credential is never presented through them.
    for credentials in [
        Credentials::Basic {
            username: "bob".to_string(),
            password: "probe-secret".into(),
        },
        Credentials::Bearer {
            token: "probe-secret".into(),
        },
        Credentials::Signature {
            username: "  ".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    ] {
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group?login=bob",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"1\"><project name=\"home:bob\"><title>home:bob</title></project></collection>",
            )
            .with(
                "https://api.opensuse.org/source/home:bob/_meta",
                "<project name=\"home:bob\"><person userid=\"bob\" role=\"maintainer\"/></project>",
            );
        let err = match SshObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            credentials,
        ) {
            Ok(_) => panic!("refused form built a client"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ConfigError, "{err}");
        assert!(err.to_string().contains("SSH"), "{err}");
        assert!(!err.to_string().contains("probe-secret"), "{err}");
        assert!(http.gets().is_empty(), "presented: {:?}", http.gets());
        assert!(
            http.authed_gets().is_empty(),
            "presented: {:?}",
            http.authed_gets()
        );
        assert!(
            http.bearer_gets().is_empty(),
            "presented: {:?}",
            http.bearer_gets()
        );
    }
}

#[test]
fn repo_is_tumbleweed_resolved_follows_only_own_tree_indirection() {
    let http = crate::http::FakeHttpClient::new().with(
        &mut_meta_url("devel:foo:backports"),
        &mut_meta_xml(
            "devel:foo:backports",
            &[
                ("other", &[("openSUSE:Leap:15.6", "standard")]),
                ("py315", &[("openSUSE:Tumbleweed", "standard")]),
            ],
        ),
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let project = "devel:foo";
    // Direct targets decide at once, and a pathless repo is
    // non-Tumbleweed.
    let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
    assert!(
        repo_is_tumbleweed_resolved(
            &obs,
            project,
            &repo_named("tw", vec![mut_path("openSUSE:Tumbleweed", "standard")]),
            &mut cache,
            None,
        )
        .unwrap()
    );
    assert!(
        !repo_is_tumbleweed_resolved(
            &obs,
            project,
            &repo_named("leap", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
            &mut cache,
            None,
        )
        .unwrap()
    );
    assert!(
        !repo_is_tumbleweed_resolved(&obs, project, &repo_named("bare", vec![]), &mut cache, None)
            .unwrap()
    );
    // Indirection through a subproject resolves transitively:
    // the referenced repo is `py315`, not the first repo in
    // the target meta.
    assert!(
        repo_is_tumbleweed_resolved(
            &obs,
            project,
            &repo_named("py315", vec![mut_path("devel:foo:backports", "py315")]),
            &mut cache,
            None,
        )
        .unwrap()
    );
    // The fetched target meta is cached: a second walk over
    // the same indirection reads nothing again.
    let fetched = get_count(&http, &mut_meta_url("devel:foo:backports"));
    assert!(
        repo_is_tumbleweed_resolved(
            &obs,
            project,
            &repo_named("py315", vec![mut_path("devel:foo:backports", "py315")]),
            &mut cache,
            None,
        )
        .unwrap()
    );
    assert_eq!(
        get_count(&http, &mut_meta_url("devel:foo:backports")),
        fetched
    );
    // Indirection through the project itself resolves too.
    let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
    cache.insert(
        project.to_string(),
        Some(mut_meta(
            project,
            vec![
                repo_named("a", vec![mut_path(project, "b")]),
                repo_named("b", vec![mut_path("openSUSE:Factory", "standard")]),
            ],
        )),
    );
    assert!(
        repo_is_tumbleweed_resolved(
            &obs,
            project,
            &repo_named("a", vec![mut_path(project, "b")]),
            &mut cache,
            None,
        )
        .unwrap()
    );
    // A referenced repo missing from the target counts the
    // repo (non-Tumbleweed, fail-closed).
    let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
    cache.insert(
        "devel:foo:backports".to_string(),
        Some(mut_meta(
            "devel:foo:backports",
            vec![repo_named(
                "other",
                vec![mut_path("openSUSE:Tumbleweed", "standard")],
            )],
        )),
    );
    assert!(
        !repo_is_tumbleweed_resolved(
            &obs,
            project,
            &repo_named("gone", vec![mut_path("devel:foo:backports", "py315")]),
            &mut cache,
            None,
        )
        .unwrap()
    );
    // A cycle counts the repo instead of looping.
    let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
    cache.insert(
        project.to_string(),
        Some(mut_meta(
            project,
            vec![repo_named(
                "loop",
                vec![mut_path("devel:foo:backports", "loop")],
            )],
        )),
    );
    cache.insert(
        "devel:foo:backports".to_string(),
        Some(mut_meta(
            "devel:foo:backports",
            vec![repo_named("loop", vec![mut_path(project, "loop")])],
        )),
    );
    assert!(
        !repo_is_tumbleweed_resolved(
            &obs,
            project,
            &repo_named("loop", vec![mut_path("devel:foo:backports", "loop")]),
            &mut cache,
            None,
        )
        .unwrap()
    );
}

#[test]
fn repo_is_tumbleweed_resolved_missing_target_counts_server_error_fails() {
    let project = "devel:foo";
    let repo = repo_named("py315", vec![mut_path("devel:foo:backports", "py315")]);
    // A 404 target is unresolvable indirection: the repo
    // counts as non-Tumbleweed and the miss is cached.
    let http = crate::http::FakeHttpClient::new().with_status(
        &mut_meta_url("devel:foo:backports"),
        404,
        "",
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
    assert!(!repo_is_tumbleweed_resolved(&obs, project, &repo, &mut cache, None).unwrap());
    assert_eq!(cache.get("devel:foo:backports"), Some(&None));
    // Any other read failure fails loudly, never as a
    // silently counted repo.
    let http = crate::http::FakeHttpClient::new().with_status(
        &mut_meta_url("devel:foo:backports"),
        500,
        "boom",
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
    assert!(repo_is_tumbleweed_resolved(&obs, project, &repo, &mut cache, None).is_err());
}

fn mut_submit(source_project: &str, source_package: &str) -> RequestAction {
    RequestAction::Submit {
        source_project: source_project.to_string(),
        source_package: source_package.to_string(),
        source_rev: None,
        target_project: Some("openSUSE:Factory".to_string()),
        target_package: Some(source_package.to_string()),
        sourceupdate: None,
        updatelink: false,
        makeoriginolder: false,
        acceptinfo: None,
    }
}

fn mut_request(actions: Vec<RequestAction>) -> Request {
    Request {
        id: 1400001,
        creator: "bob".to_string(),
        title: None,
        description: String::new(),
        actions,
        action_diffs: Vec::new(),
        priority: None,
        state: geectl::obs::RequestStateInfo {
            name: RequestState::Accepted,
            who: "factory-auto".to_string(),
            when: "2026-01-01T00:00:00".to_string(),
            created: None,
            superseded_by: None,
            approver: None,
            comment: String::new(),
        },
        reviews: Vec::new(),
        history: Vec::new(),
        accept_at: None,
    }
}

#[test]
fn request_integrated_package_needs_submit_of_this_package_from_this_project() {
    let project = "devel:foo";
    assert!(request_integrated_package(
        &mut_request(vec![mut_submit(project, "foo")]),
        project,
        "foo"
    ));
    assert!(request_integrated_package(
        &mut_request(vec![mut_submit("home:bob:branches:devel:foo", "foo")]),
        project,
        "foo"
    ));
    // Same package from another project is not integration
    // out of this one, and another package from this project
    // is not integration of this package: both halves matter.
    assert!(!request_integrated_package(
        &mut_request(vec![mut_submit("devel:bar", "foo")]),
        project,
        "foo"
    ));
    assert!(!request_integrated_package(
        &mut_request(vec![mut_submit(project, "bar")]),
        project,
        "foo"
    ));
    // A non-submit action never integrates, and any matching
    // action among several counts.
    assert!(!request_integrated_package(
        &mut_request(vec![RequestAction::Delete {
            target_project: project.to_string(),
            target_package: Some("foo".to_string()),
            target_repository: None,
        }]),
        project,
        "foo"
    ));
    assert!(!request_integrated_package(
        &mut_request(vec![]),
        project,
        "foo"
    ));
    assert!(request_integrated_package(
        &mut_request(vec![
            mut_submit("devel:bar", "foo"),
            mut_submit(project, "foo"),
        ]),
        project,
        "foo"
    ));
}

#[test]
fn ever_integrated_reads_the_accepted_submit_search() {
    let project = "devel:foo";
    let empty = crate::http::FakeHttpClient::new().with(
        &mut_search_url("foo"),
        "<collection matches=\"0\"></collection>",
    );
    let obs = crate::test_support::test_obs_client_as(&empty, "bob");
    assert!(!ever_integrated(&obs, &mut SearchCache::new(), project, "foo").unwrap());

    let branch = crate::http::FakeHttpClient::new().with(
        &mut_search_url("foo"),
        &mut_accepted_xml("home:bob:branches:devel:foo", "foo"),
    );
    let obs = crate::test_support::test_obs_client_as(&branch, "bob");
    assert!(ever_integrated(&obs, &mut SearchCache::new(), project, "foo").unwrap());

    // An accepted request for the same package out of another
    // project, or for another package out of this project,
    // does not count.
    let other_project = crate::http::FakeHttpClient::new().with(
        &mut_search_url("foo"),
        &mut_accepted_xml("devel:bar", "foo"),
    );
    let obs = crate::test_support::test_obs_client_as(&other_project, "bob");
    assert!(!ever_integrated(&obs, &mut SearchCache::new(), project, "foo").unwrap());
    let other_package = crate::http::FakeHttpClient::new()
        .with(&mut_search_url("foo"), &mut_accepted_xml(project, "bar"));
    let obs = crate::test_support::test_obs_client_as(&other_package, "bob");
    assert!(!ever_integrated(&obs, &mut SearchCache::new(), project, "foo").unwrap());

    let failing =
        crate::http::FakeHttpClient::new().with_status(&mut_search_url("foo"), 500, "boom");
    let obs = crate::test_support::test_obs_client_as(&failing, "bob");
    assert!(ever_integrated(&obs, &mut SearchCache::new(), project, "foo").is_err());
}

#[test]
fn sweep_obsolete_with_meta_flags_missing_project_and_repository_only() {
    let project = "devel:foo";
    let meta = mut_meta(
        project,
        vec![
            repo_named("leap", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
            repo_named("gone", vec![mut_path("openSUSE:Leap:15.5", "standard")]),
            repo_named("sle", vec![mut_path("SUSE:SLE-15-SP5:Update", "standard")]),
            repo_named("self", vec![mut_path(project, "leap")]),
            repo_named(
                "multi",
                vec![
                    mut_path("openSUSE:Leap:15.6", "standard"),
                    mut_path("openSUSE:Leap:15.5", "standard"),
                ],
            ),
        ],
    );
    let http = crate::http::FakeHttpClient::new()
        .with(
            &mut_meta_url("openSUSE:Leap:15.6"),
            &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
        )
        .with_status(&mut_meta_url("openSUSE:Leap:15.5"), 404, "")
        .with(
            &mut_meta_url("SUSE:SLE-15-SP5:Update"),
            &mut_meta_xml("SUSE:SLE-15-SP5:Update", &[("update", &[])]),
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let findings =
        sweep_obsolete_repositories_with_meta(&obs, project, &meta, &mut MetaCache::new(), None)
            .unwrap();
    assert_eq!(
        findings,
        vec![
            ObsoleteRepository {
                project: project.to_string(),
                repository: "gone".to_string(),
                path_project: "openSUSE:Leap:15.5".to_string(),
                path_repository: "standard".to_string(),
                reason: AMBIGUOUS_TARGET_PROJECT_REASON.to_string(),
                total_paths: 1,
            },
            ObsoleteRepository {
                project: project.to_string(),
                repository: "multi".to_string(),
                path_project: "openSUSE:Leap:15.5".to_string(),
                path_repository: "standard".to_string(),
                reason: AMBIGUOUS_TARGET_PROJECT_REASON.to_string(),
                total_paths: 2,
            },
            ObsoleteRepository {
                project: project.to_string(),
                repository: "sle".to_string(),
                path_project: "SUSE:SLE-15-SP5:Update".to_string(),
                path_repository: "standard".to_string(),
                reason: "target repository does not exist in target project".to_string(),
                total_paths: 1,
            },
        ]
    );
    // Each distinct target is read once however many paths
    // name it, and the swept project's own meta is never
    // re-fetched for the self path.
    assert_eq!(get_count(&http, &mut_meta_url("openSUSE:Leap:15.5")), 1);
    assert_eq!(get_count(&http, &mut_meta_url(project)), 0);
}

#[test]
fn sweep_obsolete_fails_loudly_on_target_server_error_and_reads_meta() {
    let project = "devel:foo";
    // A 500 reading a target is not a missing target.
    let meta = mut_meta(
        project,
        vec![repo_named(
            "gone",
            vec![mut_path("openSUSE:Leap:15.5", "standard")],
        )],
    );
    let http = crate::http::FakeHttpClient::new().with_status(
        &mut_meta_url("openSUSE:Leap:15.5"),
        500,
        "boom",
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    assert!(
        sweep_obsolete_repositories_with_meta(&obs, project, &meta, &mut MetaCache::new(), None)
            .is_err()
    );
    // The public sweep fetches the project meta itself and
    // reports the same finding.
    let http = crate::http::FakeHttpClient::new()
        .with(
            &mut_meta_url(project),
            &mut_meta_xml(project, &[("gone", &[("openSUSE:Leap:15.5", "standard")])]),
        )
        .with_status(&mut_meta_url("openSUSE:Leap:15.5"), 404, "");
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let findings = sweep_obsolete_repositories(&obs, project).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].repository, "gone");
    assert_eq!(findings[0].reason, AMBIGUOUS_TARGET_PROJECT_REASON);
}

fn mut_jobhist_url(repo: &str, package: &str) -> String {
    format!(
        "https://api.opensuse.org/build/devel:foo/{repo}/x86_64/_jobhistory?package={package}&limit=200"
    )
}

fn mut_jobhist_xml(jobs: &[(&str, u64)]) -> String {
    let mut out = String::from("<jobhistlist>");
    for (code, endtime) in jobs {
        out.push_str(&format!(
            "<jobhist repository=\"r\" arch=\"x86_64\" package=\"p\" endtime=\"{endtime}\" code=\"{code}\"/>"
        ));
    }
    out.push_str("</jobhistlist>");
    out
}

/// Canned state for the long-broken unit scenarios: project
/// `devel:foo` with a Leap repo and a Tumbleweed repo,
/// packages `foo` (devel-only) and `bar` (in Factory), old
/// failure histories everywhere and no accepted requests.
/// A test overrides one canned answer by re-canning its URL.
fn mut_long_broken_http(results: &str) -> crate::http::FakeHttpClient {
    let old = mut_jobhist_xml(&[("failed", MUT_CUTOFF - 1000)]);
    crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:foo",
            "<directory><entry name=\"foo\"/><entry name=\"bar\"/></directory>",
        )
        .with(
            "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
            results,
        )
        .with(&mut_jobhist_url("leap", "foo"), &old)
        .with(&mut_jobhist_url("tw", "foo"), &old)
        .with(&mut_jobhist_url("leap", "bar"), &old)
        .with(&mut_jobhist_url("tw", "bar"), &old)
        .with(
            &mut_search_url("foo"),
            "<collection matches=\"0\"></collection>",
        )
        .with(
            &mut_search_url("bar"),
            "<collection matches=\"0\"></collection>",
        )
}

fn mut_long_broken_meta() -> ProjectMeta {
    mut_meta(
        "devel:foo",
        vec![
            repo_named("leap", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
            repo_named("tw", vec![mut_path("openSUSE:Tumbleweed", "standard")]),
        ],
    )
}

fn mut_cell_xml(repo: &str, project: &str, code: &str, statuses: &[(&str, &str)]) -> String {
    let mut out = format!(
        "<result project=\"{project}\" repository=\"{repo}\" arch=\"x86_64\" code=\"{code}\" state=\"{code}\" dirty=\"false\">"
    );
    for (package, status) in statuses {
        out.push_str(&format!(
            "<status package=\"{package}\" code=\"{status}\"/>"
        ));
    }
    out.push_str("</result>");
    out
}

#[test]
fn sweep_long_broken_counts_tumbleweed_only_for_factory_packages() {
    // Both packages fail in both repos. A success cell from
    // another project and a broken-repository cell in the
    // Leap repo carry no evidence about this project and
    // must not veto either listing.
    let results = format!(
        "<resultlist state=\"abc\">{}{}{}{}</resultlist>",
        mut_cell_xml(
            "leap",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "failed")],
        ),
        mut_cell_xml(
            "tw",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "failed")],
        ),
        mut_cell_xml("leap", "other:proj", "published", &[("foo", "succeeded")]),
        mut_cell_xml("leap", "devel:foo", "broken", &[("bar", "failed")]),
    );
    let http = mut_long_broken_http(&results);
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
    let broken = sweep_long_broken_with_meta(
        &obs,
        "devel:foo",
        MUT_NOW,
        &mut_long_broken_meta(),
        &mut SweepCaches {
            factory: Some(factory.clone()),
            ..Default::default()
        },
        None,
        true,
    )
    .unwrap();
    let broken = broken.long_broken;
    assert_eq!(broken.len(), 2, "{broken:?}");
    // foo is devel-only: Tumbleweed does not count for it.
    assert_eq!(broken[0].package, "bar");
    assert!(broken[0].in_factory);
    assert_eq!(
        broken[0]
            .failures
            .iter()
            .map(|failure| failure.repository.as_str())
            .collect::<Vec<_>>(),
        vec!["leap", "tw"]
    );
    assert_eq!(broken[1].package, "foo");
    assert!(!broken[1].in_factory);
    assert_eq!(
        broken[1]
            .failures
            .iter()
            .map(|failure| failure.repository.as_str())
            .collect::<Vec<_>>(),
        vec!["leap"]
    );
    assert_eq!(broken[1].failures[0].codes, vec!["failed".to_string()]);
    assert_eq!(broken[1].failures[0].last_success_unix, None);
}

#[test]
fn aging_surfaces_integrated_and_not_sustained_broken_packages() {
    // foo and bar both fail in every counting repository.
    // foo was integrated once, bar succeeded inside the
    // threshold: neither is long-broken, but both are
    // currently broken everywhere and the aging view must
    // surface them instead of discarding them at the veto.
    let results = format!(
        "<resultlist state=\"abc\">{}{}</resultlist>",
        mut_cell_xml(
            "leap",
            "devel:foo",
            "published",
            &[("foo", "unresolvable"), ("bar", "failed")],
        ),
        mut_cell_xml(
            "tw",
            "devel:foo",
            "published",
            &[("foo", "unresolvable"), ("bar", "failed")],
        ),
    );
    let dated_success = mut_jobhist_xml(&[
        ("failed", MUT_NOW - 1000),
        ("succeeded", MUT_NOW - 200 * 24 * 60 * 60),
    ]);
    let recent = mut_jobhist_xml(&[("failed", MUT_NOW - 1000), ("succeeded", MUT_CUTOFF + 1000)]);
    let http = mut_long_broken_http(&results)
        .with(
            &mut_meta_url("devel:foo"),
            &mut_meta_xml(
                "devel:foo",
                &[
                    ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                    ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                ],
            ),
        )
        .with(
            &mut_meta_url("openSUSE:Leap:15.6"),
            &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
        )
        .with(
            &mut_meta_url("openSUSE:Tumbleweed"),
            &mut_meta_xml("openSUSE:Tumbleweed", &[("standard", &[])]),
        )
        .with(&mut_jobhist_url("leap", "foo"), &dated_success)
        .with(
            &mut_search_url("foo"),
            &mut_accepted_xml("devel:foo", "foo"),
        )
        .with(&mut_jobhist_url("leap", "bar"), &recent)
        .with(&mut_jobhist_url("tw", "bar"), &recent);
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
    let report = HygieneReport::new(
        MUT_NOW,
        vec![sweep_project(&obs, "devel:foo", &factory, MUT_NOW).unwrap()],
    );
    assert!(
        report.projects[0].long_broken_packages.is_empty(),
        "{:?}",
        report.projects[0].long_broken_packages
    );
    let names: Vec<&str> = report
        .aging
        .entries
        .iter()
        .map(|entry| entry.package.as_str())
        .collect();
    assert_eq!(names, ["foo", "bar"], "{:?}", report.aging.entries);
    assert_eq!(report.aging.entries[0].min_age_days, Some(200));
    assert_eq!(report.aging.entries[0].codes, ["unresolvable".to_string()]);
    assert_eq!(
        report.aging.entries[0].disposition,
        BrokenDisposition::Integrated
    );
    assert_eq!(
        report.aging.entries[1].disposition,
        BrokenDisposition::NotSustained
    );
    // bar is dated completely, past the Leap veto, so
    // its age is the days since the recent success both
    // repositories carry.
    assert_eq!(report.aging.entries[1].min_age_days, Some(89));
    assert_eq!(report.projects[0].broken_packages.len(), 2);
    assert_eq!(report.aging.dating_truncated, 0);
    assert_eq!(report.aging.not_sustained_dating_truncated, 0);
}

#[test]
fn aging_surfaces_partial_repository_broken_packages() {
    // bar is in Factory: unresolvable on Tumbleweed while
    // still building on Leap. It is not broken everywhere,
    // so never long-broken, but the partial failure must
    // surface and age in the report. foo is devel-only and
    // builds on Leap, its only counting repository, so its
    // Tumbleweed failure lists nothing.
    let results = format!(
        "<resultlist state=\"abc\">{}{}</resultlist>",
        mut_cell_xml(
            "leap",
            "devel:foo",
            "published",
            &[("foo", "succeeded"), ("bar", "succeeded")],
        ),
        mut_cell_xml(
            "tw",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "unresolvable")],
        ),
    );
    let dated_success = mut_jobhist_xml(&[
        ("unresolvable", MUT_NOW - 1000),
        ("succeeded", MUT_NOW - 200 * 24 * 60 * 60),
    ]);
    let http = mut_long_broken_http(&results)
        .with(
            &mut_meta_url("devel:foo"),
            &mut_meta_xml(
                "devel:foo",
                &[
                    ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                    ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                ],
            ),
        )
        .with(
            &mut_meta_url("openSUSE:Leap:15.6"),
            &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
        )
        .with(
            &mut_meta_url("openSUSE:Tumbleweed"),
            &mut_meta_xml("openSUSE:Tumbleweed", &[("standard", &[])]),
        )
        .with(&mut_jobhist_url("tw", "bar"), &dated_success);
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
    let report = HygieneReport::new(
        MUT_NOW,
        vec![sweep_project(&obs, "devel:foo", &factory, MUT_NOW).unwrap()],
    );
    assert!(report.projects[0].long_broken_packages.is_empty());
    let names: Vec<&str> = report
        .aging
        .entries
        .iter()
        .map(|entry| entry.package.as_str())
        .collect();
    assert_eq!(names, ["bar"], "{:?}", report.aging.entries);
    assert_eq!(report.aging.entries[0].min_age_days, Some(200));
    assert_eq!(report.aging.entries[0].codes, ["unresolvable".to_string()]);
    assert_eq!(
        report.aging.entries[0].disposition,
        BrokenDisposition::PartialRepository
    );
    assert_eq!(
        report.aging.entries[0].healthy_repositories,
        ["leap".to_string()]
    );
    assert_eq!(report.projects[0].broken_packages.len(), 1);
    assert_eq!(
        report.projects[0].broken_packages[0].healthy_repositories,
        ["leap".to_string()]
    );
    assert_eq!(report.projects[0].partial_dating_truncated, 0);
    assert_eq!(report.aging.partial_dating_truncated, 0);
    // Partial classification needs no integration search:
    // the disposition is partial either way.
    assert_eq!(get_count(&http, &mut_search_url("bar")), 0);
}

#[test]
fn partial_broken_with_an_unproven_repository_lists_nothing() {
    // bar fails on Tumbleweed and builds on Leap, but a
    // third counting repository carries no status for it:
    // partial means every counting repository judged, so
    // nothing lists.
    let results = format!(
        "<resultlist state=\"abc\">{}{}</resultlist>",
        mut_cell_xml("leap", "devel:foo", "published", &[("bar", "succeeded")]),
        mut_cell_xml("tw", "devel:foo", "published", &[("bar", "unresolvable")]),
    );
    let http = mut_long_broken_http(&results);
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let meta = mut_meta(
        "devel:foo",
        vec![
            repo_named("leap", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
            repo_named("tw", vec![mut_path("openSUSE:Tumbleweed", "standard")]),
            repo_named("extra", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
        ],
    );
    let sweep = sweep_long_broken_with_meta(
        &obs,
        "devel:foo",
        MUT_NOW,
        &meta,
        &mut SweepCaches {
            factory: Some(["bar".to_string()].into_iter().collect()),
            ..Default::default()
        },
        None,
        true,
    )
    .unwrap();
    assert!(sweep.broken.is_empty(), "{:?}", sweep.broken);
    assert!(sweep.long_broken.is_empty());
}

#[test]
fn sweep_long_broken_does_not_read_partial_packages() {
    // bar is partial (unresolvable on Tumbleweed, building
    // on Leap): the long-broken surface discards it before
    // any history or search read.
    let results = format!(
        "<resultlist state=\"abc\">{}{}</resultlist>",
        mut_cell_xml(
            "leap",
            "devel:foo",
            "published",
            &[("foo", "succeeded"), ("bar", "succeeded")],
        ),
        mut_cell_xml(
            "tw",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "unresolvable")],
        ),
    );
    let http = mut_long_broken_http(&results)
        .with(
            &mut_meta_url("devel:foo"),
            &mut_meta_xml(
                "devel:foo",
                &[
                    ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                    ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                ],
            ),
        )
        .with(
            &mut_meta_url("openSUSE:Leap:15.6"),
            &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
        )
        .with(
            &mut_meta_url("openSUSE:Tumbleweed"),
            &mut_meta_xml("openSUSE:Tumbleweed", &[("standard", &[])]),
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
    let broken = sweep_long_broken(&obs, "devel:foo", &factory, MUT_NOW).unwrap();
    assert!(broken.is_empty(), "{broken:?}");
    assert_eq!(get_count(&http, &mut_jobhist_url("tw", "bar")), 0);
    assert_eq!(get_count(&http, &mut_search_url("bar")), 0);
}

#[test]
fn partial_broken_dating_cap_lists_the_rest_undated() {
    // One past the cap: every partial candidate is listed,
    // the sorted prefix is dated, the rest is counted as
    // partial-dating-truncated with no age claimed and its
    // history never read.
    let count = MAX_PARTIAL_BROKEN_DATED_PER_PROJECT + 1;
    let names: Vec<String> = (0..count).map(|index| format!("pkg{index:02}")).collect();
    let directory = format!(
        "<directory>{}</directory>",
        names
            .iter()
            .map(|name| format!("<entry name=\"{name}\"/>"))
            .collect::<String>()
    );
    let healthy: Vec<(&str, &str)> = names
        .iter()
        .map(|name| (name.as_str(), "succeeded"))
        .collect();
    let failing: Vec<(&str, &str)> = names
        .iter()
        .map(|name| (name.as_str(), "unresolvable"))
        .collect();
    let results = format!(
        "<resultlist state=\"abc\">{}{}</resultlist>",
        mut_cell_xml("leap", "devel:foo", "published", &healthy),
        mut_cell_xml("tw", "devel:foo", "published", &failing)
    );
    let dated = mut_jobhist_xml(&[
        ("unresolvable", MUT_NOW - 1000),
        ("succeeded", MUT_NOW - 200 * 24 * 60 * 60),
    ]);
    let mut http = crate::http::FakeHttpClient::new()
        .with("https://api.opensuse.org/source/devel:foo", &directory)
        .with(
            "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
            &results,
        );
    for name in &names {
        http = http.with(&mut_jobhist_url("tw", name), &dated);
    }
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let sweep = sweep_long_broken_with_meta(
        &obs,
        "devel:foo",
        MUT_NOW,
        &mut_long_broken_meta(),
        &mut SweepCaches {
            factory: Some(names.iter().cloned().collect()),
            ..Default::default()
        },
        None,
        true,
    )
    .unwrap();
    assert!(sweep.long_broken.is_empty());
    assert_eq!(sweep.broken.len(), count);
    assert!(sweep.broken.iter().all(|package| package.disposition
        == BrokenDisposition::PartialRepository
        && package.healthy_repositories == ["leap".to_string()]));
    assert_eq!(sweep.partial_dating_truncated, 1);
    assert_eq!(sweep.dating_truncated, 0);
    assert!(
        sweep.broken[..count - 1]
            .iter()
            .all(|package| package.failures_dated)
    );
    let undated = &sweep.broken[count - 1];
    assert_eq!(undated.package, names[count - 1]);
    assert!(!undated.failures_dated);
    assert_eq!(undated.failures[0].last_success_unix, None);
    assert_eq!(
        get_count(&http, &mut_jobhist_url("tw", &names[count - 1])),
        0
    );
}

#[test]
fn integrated_broken_dating_cap_lists_the_rest_undated() {
    // One past the cap: every integrated candidate is
    // listed, the sorted prefix is dated, the rest is
    // counted as dating-truncated with no age claimed.
    let count = MAX_INTEGRATED_BROKEN_DATED_PER_PROJECT + 1;
    let names: Vec<String> = (0..count).map(|index| format!("pkg{index:02}")).collect();
    let directory = format!(
        "<directory>{}</directory>",
        names
            .iter()
            .map(|name| format!("<entry name=\"{name}\"/>"))
            .collect::<String>()
    );
    let statuses: Vec<(&str, &str)> = names
        .iter()
        .map(|name| (name.as_str(), "unresolvable"))
        .collect();
    let results = format!(
        "<resultlist state=\"abc\">{}</resultlist>",
        mut_cell_xml("leap", "devel:foo", "published", &statuses)
    );
    let dated = mut_jobhist_xml(&[
        ("failed", MUT_NOW - 1000),
        ("succeeded", MUT_NOW - 200 * 24 * 60 * 60),
    ]);
    let mut http = crate::http::FakeHttpClient::new()
        .with("https://api.opensuse.org/source/devel:foo", &directory)
        .with(
            "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
            &results,
        );
    for name in &names {
        http = http
            .with(&mut_jobhist_url("leap", name), &dated)
            .with(&mut_search_url(name), &mut_accepted_xml("devel:foo", name));
    }
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let meta = mut_meta(
        "devel:foo",
        vec![repo_named(
            "leap",
            vec![mut_path("openSUSE:Leap:15.6", "standard")],
        )],
    );
    let sweep = sweep_long_broken_with_meta(
        &obs,
        "devel:foo",
        MUT_NOW,
        &meta,
        &mut SweepCaches {
            factory: Some(HashSet::new()),
            ..Default::default()
        },
        None,
        true,
    )
    .unwrap();
    assert!(sweep.long_broken.is_empty());
    assert_eq!(sweep.broken.len(), count);
    assert_eq!(sweep.dating_truncated, 1);
    assert!(
        sweep.broken[..count - 1]
            .iter()
            .all(|package| package.failures_dated)
    );
    let undated = &sweep.broken[count - 1];
    assert_eq!(undated.package, names[count - 1]);
    assert!(!undated.failures_dated);
    assert_eq!(undated.failures[0].last_success_unix, None);
    // The undated package's history was never read.
    assert_eq!(
        get_count(&http, &mut_jobhist_url("leap", &names[count - 1])),
        0
    );
}

#[test]
fn not_sustained_broken_dating_cap_stops_at_the_veto() {
    // One past the cap: every not-sustained candidate is
    // listed, the sorted prefix is dated completely past
    // the Leap veto, and the rest stops at the veto,
    // counted as not-sustained-dating-truncated with no
    // age claimed and its Tumbleweed history never read.
    // None of them is long-broken: the cap bounds dating,
    // never classification.
    let count = MAX_NOT_SUSTAINED_BROKEN_DATED_PER_PROJECT + 1;
    let names: Vec<String> = (0..count).map(|index| format!("pkg{index:02}")).collect();
    let directory = format!(
        "<directory>{}</directory>",
        names
            .iter()
            .map(|name| format!("<entry name=\"{name}\"/>"))
            .collect::<String>()
    );
    let statuses: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "failed")).collect();
    let results = format!(
        "<resultlist state=\"abc\">{}{}</resultlist>",
        mut_cell_xml("leap", "devel:foo", "published", &statuses),
        mut_cell_xml("tw", "devel:foo", "published", &statuses)
    );
    let recent = mut_jobhist_xml(&[("failed", MUT_NOW - 1000), ("succeeded", MUT_CUTOFF + 1000)]);
    let mut http = crate::http::FakeHttpClient::new()
        .with("https://api.opensuse.org/source/devel:foo", &directory)
        .with(
            "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
            &results,
        );
    for name in &names {
        http = http
            .with(&mut_jobhist_url("leap", name), &recent)
            .with(&mut_jobhist_url("tw", name), &recent)
            .with(
                &mut_search_url(name),
                "<collection matches=\"0\"></collection>",
            );
    }
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let sweep = sweep_long_broken_with_meta(
        &obs,
        "devel:foo",
        MUT_NOW,
        &mut_long_broken_meta(),
        &mut SweepCaches {
            factory: Some(names.iter().cloned().collect()),
            ..Default::default()
        },
        None,
        true,
    )
    .unwrap();
    assert!(sweep.long_broken.is_empty());
    assert_eq!(sweep.broken.len(), count);
    assert!(
        sweep
            .broken
            .iter()
            .all(|package| package.disposition == BrokenDisposition::NotSustained)
    );
    assert_eq!(sweep.not_sustained_dating_truncated, 1);
    assert_eq!(sweep.dating_truncated, 0);
    assert_eq!(sweep.partial_dating_truncated, 0);
    assert!(sweep.broken[..count - 1].iter().all(|package| {
        package.failures_dated
            && package
                .failures
                .iter()
                .all(|failure| failure.last_success_unix == Some(MUT_CUTOFF + 1000))
    }));
    let undated = &sweep.broken[count - 1];
    assert_eq!(undated.package, names[count - 1]);
    assert!(!undated.failures_dated);
    // Dating stopped at the Leap veto: the Tumbleweed
    // history was never read and carries no date.
    assert_eq!(
        get_count(&http, &mut_jobhist_url("tw", &names[count - 1])),
        0
    );
    assert_eq!(undated.failures[1].last_success_unix, None);
}

#[test]
fn sweep_long_broken_does_not_date_integrated_packages() {
    // foo was integrated once: the long-broken surface
    // discards it, so its job history is never read and a
    // history failure there cannot fail the sweep. bar is
    // never-integrated and sustained, and still lists.
    let results = format!(
        "<resultlist state=\"abc\">{}{}</resultlist>",
        mut_cell_xml(
            "leap",
            "devel:foo",
            "published",
            &[("foo", "unresolvable"), ("bar", "failed")],
        ),
        mut_cell_xml(
            "tw",
            "devel:foo",
            "published",
            &[("foo", "unresolvable"), ("bar", "failed")],
        ),
    );
    let http = mut_long_broken_http(&results)
        .with(
            &mut_meta_url("devel:foo"),
            &mut_meta_xml(
                "devel:foo",
                &[
                    ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                    ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                ],
            ),
        )
        .with(
            &mut_meta_url("openSUSE:Leap:15.6"),
            &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
        )
        .with(
            &mut_meta_url("openSUSE:Tumbleweed"),
            &mut_meta_xml("openSUSE:Tumbleweed", &[("standard", &[])]),
        )
        .with(
            &mut_search_url("foo"),
            &mut_accepted_xml("devel:foo", "foo"),
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
    let broken = sweep_long_broken(&obs, "devel:foo", &factory, MUT_NOW).unwrap();
    assert_eq!(broken.len(), 1, "{broken:?}");
    assert_eq!(broken[0].package, "bar");
    assert_eq!(get_count(&http, &mut_jobhist_url("leap", "foo")), 0);
    assert_eq!(get_count(&http, &mut_jobhist_url("tw", "foo")), 0);
}

#[test]
fn sweep_long_broken_recent_success_vetoes_but_dates_completely() {
    let results = format!(
        "<resultlist state=\"abc\">{}{}</resultlist>",
        mut_cell_xml(
            "leap",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "failed")],
        ),
        mut_cell_xml(
            "tw",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "failed")],
        ),
    );
    // Both packages succeeded inside the threshold on Leap:
    // neither is sustained, however old the Tumbleweed
    // failure history is.
    let recent = mut_jobhist_xml(&[
        ("failed", MUT_CUTOFF - 1000),
        ("succeeded", MUT_CUTOFF + 1000),
    ]);
    let http = mut_long_broken_http(&results)
        .with(&mut_jobhist_url("leap", "foo"), &recent)
        .with(&mut_jobhist_url("leap", "bar"), &recent);
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
    let broken = sweep_long_broken_with_meta(
        &obs,
        "devel:foo",
        MUT_NOW,
        &mut_long_broken_meta(),
        &mut SweepCaches {
            factory: Some(factory.clone()),
            ..Default::default()
        },
        None,
        true,
    )
    .unwrap();
    assert!(broken.long_broken.is_empty(), "{:?}", broken.long_broken);
    // Both candidates still surface as broken, not-sustained.
    assert_eq!(broken.broken.len(), 2, "{:?}", broken.broken);
    assert!(
        broken
            .broken
            .iter()
            .all(|package| package.disposition == BrokenDisposition::NotSustained)
    );
    // The Leap history already vetoes bar, but dating
    // continues past the veto under the cap, so its
    // Tumbleweed history is read and the dating is
    // complete.
    assert_eq!(get_count(&http, &mut_jobhist_url("tw", "bar")), 1);
    assert!(broken.broken.iter().all(|package| package.failures_dated));
    assert_eq!(broken.not_sustained_dating_truncated, 0);
    // A caller that discards the broken surface reads
    // nothing past the veto: the Tumbleweed history count
    // does not move, the dating stays partial, and the
    // discarded surface counts no truncation.
    let enforcement_only = sweep_long_broken_with_meta(
        &obs,
        "devel:foo",
        MUT_NOW,
        &mut_long_broken_meta(),
        &mut SweepCaches {
            factory: Some(factory),
            ..Default::default()
        },
        None,
        false,
    )
    .unwrap();
    assert!(enforcement_only.long_broken.is_empty());
    assert_eq!(get_count(&http, &mut_jobhist_url("tw", "bar")), 1);
    // bar counts Tumbleweed too, so its dating is the
    // partial one; foo counts only Leap, where the veto
    // is also the last read.
    let bar = enforcement_only
        .broken
        .iter()
        .find(|package| package.package == "bar")
        .unwrap();
    assert!(!bar.failures_dated);
    assert_eq!(enforcement_only.not_sustained_dating_truncated, 0);
}

#[test]
fn sweep_long_broken_reads_a_repeated_failure_cell_history_once() {
    // The same settled failure cell reported twice for one
    // repository is one (architecture, flavor) history:
    // the duplicate must not re-read it.
    let leap = mut_cell_xml(
        "leap",
        "devel:foo",
        "published",
        &[("foo", "failed"), ("bar", "failed")],
    );
    let results = format!(
        "<resultlist state=\"abc\">{leap}{leap}{}</resultlist>",
        mut_cell_xml(
            "tw",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "failed")],
        ),
    );
    let http = mut_long_broken_http(&results);
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
    let broken = sweep_long_broken_with_meta(
        &obs,
        "devel:foo",
        MUT_NOW,
        &mut_long_broken_meta(),
        &mut SweepCaches {
            factory: Some(factory),
            ..Default::default()
        },
        None,
        true,
    )
    .unwrap();
    assert_eq!(broken.long_broken.len(), 2, "{:?}", broken.long_broken);
    assert_eq!(get_count(&http, &mut_jobhist_url("leap", "foo")), 1);
    assert_eq!(get_count(&http, &mut_jobhist_url("leap", "bar")), 1);
}

#[test]
fn run_hygiene_empty_projects_skips_the_factory_scan() {
    // Zero candidates: no Factory package list fetch, no
    // OBS call at all.
    let http = crate::http::FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let report = run_hygiene(&obs, &[], MUT_NOW).unwrap();
    assert!(report.projects.is_empty());
    assert!(http.gets().is_empty(), "empty sweep presented to OBS");
}

#[test]
fn run_hygiene_deadline_aborts_without_a_partial_report() {
    let http = crate::http::FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let err = run_hygiene_with_deadline(
        &obs,
        &["devel:foo".to_string()],
        MUT_NOW,
        Some(std::time::Instant::now()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("deadline"), "{err}");
    assert!(http.gets().is_empty(), "deadline sweep presented to OBS");
}

#[test]
fn sweep_deadline_bounds_the_obsolete_target_fan_out() {
    // The deadline passes during the first target-meta
    // fetch: the second target is never fetched, however
    // many path targets the project carries.
    let project = "devel:foo";
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory",
            "<directory></directory>",
        )
        .with(
            &mut_meta_url(project),
            &mut_meta_xml(
                project,
                &[
                    ("leap", &[("target:a", "standard")]),
                    ("tw", &[("target:b", "standard")]),
                ],
            ),
        )
        .with(
            &mut_meta_url("target:a"),
            &mut_meta_xml("target:a", &[("standard", &[])]),
        )
        .with(
            &mut_meta_url("target:b"),
            &mut_meta_xml("target:b", &[("standard", &[])]),
        )
        .with_delay(
            &mut_meta_url("target:a"),
            std::time::Duration::from_millis(80),
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let err = run_hygiene_with_deadline(
        &obs,
        &[project.to_string()],
        MUT_NOW,
        Some(std::time::Instant::now() + std::time::Duration::from_millis(20)),
    )
    .unwrap_err();
    assert!(err.to_string().contains("deadline"), "{err}");
    assert_eq!(
        get_count(&http, &mut_meta_url("target:b")),
        0,
        "fan-out continued past the deadline"
    );
}

#[test]
fn sweep_deadline_bounds_the_job_history_fan_out() {
    // The deadline passes during the first repository's
    // job-history read: the second repository's history
    // is never read for that package.
    let results = format!(
        "<resultlist state=\"abc\">{}{}</resultlist>",
        mut_cell_xml(
            "leap",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "failed")],
        ),
        mut_cell_xml(
            "tw",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "failed")],
        ),
    );
    let http = mut_long_broken_http(&results).with_delay(
        &mut_jobhist_url("leap", "foo"),
        std::time::Duration::from_millis(80),
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let factory: HashSet<String> = ["foo".to_string(), "bar".to_string()].into_iter().collect();
    let err = sweep_long_broken_with_meta(
        &obs,
        "devel:foo",
        MUT_NOW,
        &mut_long_broken_meta(),
        &mut SweepCaches {
            factory: Some(factory.clone()),
            ..Default::default()
        },
        Some(std::time::Instant::now() + std::time::Duration::from_millis(20)),
        true,
    )
    .unwrap_err();
    assert!(err.to_string().contains("deadline"), "{err}");
    assert_eq!(
        get_count(&http, &mut_jobhist_url("tw", "foo")),
        0,
        "fan-out continued past the deadline"
    );
}

#[test]
fn run_hygiene_reports_each_project_once() {
    let project = "devel:foo";
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory",
            "<directory></directory>",
        )
        .with(
            &mut_meta_url(project),
            &mut_meta_xml(project, &[("leap", &[("openSUSE:Leap:15.6", "standard")])]),
        )
        .with(
            &mut_meta_url("openSUSE:Leap:15.6"),
            &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
        )
        .with(
            "https://api.opensuse.org/source/devel:foo",
            "<directory><entry name=\"foo\"/></directory>",
        )
        .with(
            "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
            &format!(
                "<resultlist state=\"abc\">{}</resultlist>",
                mut_cell_xml("leap", project, "published", &[("foo", "failed")])
            ),
        )
        .with(
            &mut_jobhist_url("leap", "foo"),
            &mut_jobhist_xml(&[("failed", MUT_CUTOFF - 1000)]),
        )
        .with(
            &mut_search_url("foo"),
            "<collection matches=\"0\"></collection>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let report = run_hygiene(&obs, &[project.to_string()], MUT_NOW).unwrap();
    assert_eq!(report.generated_unix, MUT_NOW);
    assert_eq!(report.projects.len(), 1);
    assert_eq!(report.projects[0].project, project);
    assert!(report.projects[0].obsolete_repositories.is_empty());
    assert_eq!(report.projects[0].long_broken_packages.len(), 1);
    assert_eq!(report.projects[0].long_broken_packages[0].package, "foo");
    // A duplicate project is swept once, first occurrence wins.
    let report = run_hygiene(&obs, &[project.to_string(), project.to_string()], MUT_NOW).unwrap();
    assert_eq!(report.projects.len(), 1);
}

#[test]
fn run_hygiene_zero_work_reads_shared_targets_once() {
    // Zero-work fixture: eight projects, every package
    // succeeding, every path target present, so the sweep
    // finds nothing. The regression bound is the read
    // count, asserted per URL below: shared path-target
    // metas and the Factory list are read once for the
    // whole run, not once per project.
    let mut http = crate::http::FakeHttpClient::new().with(
        "https://api.opensuse.org/source/openSUSE:Factory",
        "<directory></directory>",
    );
    for target in ["openSUSE:Leap:15.6", "openSUSE:Tumbleweed"] {
        http = http.with(
            &mut_meta_url(target),
            &mut_meta_xml(target, &[("standard", &[])]),
        );
    }
    let mut projects = Vec::new();
    for i in 0..8 {
        let project = format!("devel:p{i}");
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml("leap", &project, "published", &[("foo", "succeeded")],),
            mut_cell_xml("tw", &project, "published", &[("foo", "succeeded")]),
        );
        http = http
            .with(
                &mut_meta_url(&project),
                &mut_meta_xml(
                    &project,
                    &[
                        ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                        ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                    ],
                ),
            )
            .with(
                &format!("https://api.opensuse.org/source/{project}"),
                "<directory><entry name=\"foo\"/></directory>",
            )
            .with(
                &format!(
                    "https://api.opensuse.org/build/{project}/_result?multibuild=1&locallink=1"
                ),
                &results,
            );
        projects.push(project);
    }
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let report = run_hygiene(&obs, &projects, MUT_NOW).unwrap();
    assert_eq!(report.projects.len(), 8);
    assert!(
        report
            .projects
            .iter()
            .all(|p| p.obsolete_repositories.is_empty() && p.long_broken_packages.is_empty()),
        "{report:?}"
    );
    for target in ["openSUSE:Leap:15.6", "openSUSE:Tumbleweed"] {
        assert_eq!(
            get_count(&http, &mut_meta_url(target)),
            1,
            "shared target {target} re-read per project"
        );
    }
    // 27 reads in total: the Factory list and the two
    // shared targets once each, plus each project's own
    // meta, package listing, and build results.
    // Re-reading the shared targets per project adds 14.
    assert_eq!(
        get_count(&http, "https://api.opensuse.org/source/openSUSE:Factory"),
        1
    );
    for project in &projects {
        assert_eq!(
            get_count(&http, &mut_meta_url(project)),
            1,
            "{project} meta"
        );
        assert_eq!(
            get_count(&http, &format!("https://api.opensuse.org/source/{project}")),
            1,
            "{project} listing"
        );
        assert_eq!(
            get_count(
                &http,
                &format!(
                    "https://api.opensuse.org/build/{project}/_result?multibuild=1&locallink=1"
                )
            ),
            1,
            "{project} results"
        );
    }
}

#[test]
fn run_hygiene_searches_a_candidate_package_once() {
    // The accepted-request search is keyed by package
    // alone; the project filter runs locally. Two
    // projects carrying the same failing package share
    // one search, and each project still judges
    // integration against itself.
    let mut http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory",
            "<directory></directory>",
        )
        .with(
            &mut_meta_url("openSUSE:Leap:15.6"),
            &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
        )
        .with(&mut_search_url("foo"), &mut_accepted_xml("devel:p0", "foo"));
    for project in ["devel:p0", "devel:p1"] {
        let results = format!(
            "<resultlist state=\"abc\">{}</resultlist>",
            mut_cell_xml("leap", project, "published", &[("foo", "failed")]),
        );
        http = http
            .with(
                &mut_meta_url(project),
                &mut_meta_xml(
                    project,
                    &[("leap", &[("openSUSE:Leap:15.6", "standard")])],
                ),
            )
            .with(
                &format!("https://api.opensuse.org/source/{project}"),
                "<directory><entry name=\"foo\"/></directory>",
            )
            .with(
                &format!(
                    "https://api.opensuse.org/build/{project}/_result?multibuild=1&locallink=1"
                ),
                &results,
            )
            .with(
                &format!(
                    "https://api.opensuse.org/build/{project}/leap/x86_64/_jobhistory?package=foo&limit=200"
                ),
                &mut_jobhist_xml(&[("failed", MUT_CUTOFF - 1000)]),
            );
    }
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let report = run_hygiene(
        &obs,
        &["devel:p0".to_string(), "devel:p1".to_string()],
        MUT_NOW,
    )
    .unwrap();
    assert!(report.projects[0].long_broken_packages.is_empty());
    assert_eq!(report.projects[1].long_broken_packages.len(), 1);
    assert_eq!(get_count(&http, &mut_search_url("foo")), 1);
}

#[test]
fn sweep_long_broken_skips_reads_with_nothing_to_judge() {
    // No repositories: the package listing, the Factory
    // list, and the build results are not read. No
    // packages (known from the listing, canned empty
    // below): the Factory list and the build results are
    // not read. The results and Factory reads are not
    // canned, so fetching either fails the sweep.
    let http = crate::http::FakeHttpClient::new().with(
        "https://api.opensuse.org/source/devel:empty",
        "<directory></directory>",
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let no_repos = mut_meta("devel:empty", Vec::new());
    let broken = sweep_long_broken_with_meta(
        &obs,
        "devel:empty",
        MUT_NOW,
        &no_repos,
        &mut SweepCaches::default(),
        None,
        true,
    )
    .unwrap();
    assert!(broken.long_broken.is_empty() && broken.broken.is_empty());
    let with_repo = mut_meta(
        "devel:empty",
        vec![repo_named(
            "leap",
            vec![mut_path("openSUSE:Leap:15.6", "standard")],
        )],
    );
    let broken = sweep_long_broken_with_meta(
        &obs,
        "devel:empty",
        MUT_NOW,
        &with_repo,
        &mut SweepCaches::default(),
        None,
        true,
    )
    .unwrap();
    assert!(broken.long_broken.is_empty() && broken.broken.is_empty());
}

#[test]
fn run_hygiene_reads_a_swept_target_meta_once() {
    // A project first read as another project's path
    // target is swept from the cache: its own meta is
    // not re-read.
    let http = crate::http::FakeHttpClient::new()
        .with(
            &mut_meta_url("devel:p0"),
            &mut_meta_xml("devel:p0", &[("leap", &[("devel:shared", "standard")])]),
        )
        .with(
            &mut_meta_url("devel:shared"),
            &mut_meta_xml(
                "devel:shared",
                &[("standard", &[("openSUSE:Leap:15.6", "standard")])],
            ),
        )
        .with(
            &mut_meta_url("openSUSE:Leap:15.6"),
            &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
        )
        .with(
            "https://api.opensuse.org/source/devel:p0",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/source/devel:shared",
            "<directory></directory>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let report = run_hygiene(
        &obs,
        &["devel:p0".to_string(), "devel:shared".to_string()],
        MUT_NOW,
    )
    .unwrap();
    assert_eq!(report.projects.len(), 2);
    assert_eq!(get_count(&http, &mut_meta_url("devel:shared")), 1);
}

#[test]
fn run_hygiene_rereads_a_cached_not_found_swept_project() {
    // A target that answered not-found is cached as such
    // for path judging, but sweeping that project itself
    // re-reads it and fails with the read's own error.
    let http = crate::http::FakeHttpClient::new()
        .with(
            &mut_meta_url("devel:p0"),
            &mut_meta_xml("devel:p0", &[("leap", &[("devel:gone", "standard")])]),
        )
        .with(
            "https://api.opensuse.org/source/devel:p0",
            "<directory></directory>",
        )
        .with_status(&mut_meta_url("devel:gone"), 404, "not found");
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let err = run_hygiene(
        &obs,
        &["devel:p0".to_string(), "devel:gone".to_string()],
        MUT_NOW,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound, "{err:?}");
    assert_eq!(get_count(&http, &mut_meta_url("devel:gone")), 2);
}

#[test]
fn run_hygiene_reads_a_lone_not_found_swept_project_once() {
    // A swept project answering not-found on its first
    // read fails with that read's error: one meta read,
    // not a cached-None re-read.
    let http = crate::http::FakeHttpClient::new().with_status(
        &mut_meta_url("devel:gone"),
        404,
        "not found",
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let err = run_hygiene(&obs, &["devel:gone".to_string()], MUT_NOW).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound, "{err:?}");
    assert_eq!(get_count(&http, &mut_meta_url("devel:gone")), 1);
}

#[test]
fn run_hygiene_tumbleweed_walk_shares_the_run_meta_cache() {
    // The repo paths through a subproject: the obsolete
    // sweep reads the subproject meta as a path target,
    // and the Tumbleweed-indirection walk in the
    // long-broken sweep reuses that read instead of
    // fetching the subproject meta again.
    let results = format!(
        "<resultlist state=\"abc\">{}</resultlist>",
        mut_cell_xml("py", "devel:foo", "published", &[("foo", "failed")]),
    );
    let http = crate::http::FakeHttpClient::new()
        .with(
            &mut_meta_url("devel:foo"),
            &mut_meta_xml("devel:foo", &[("py", &[("devel:foo:backports", "py")])]),
        )
        .with(
            &mut_meta_url("devel:foo:backports"),
            &mut_meta_xml(
                "devel:foo:backports",
                &[("py", &[("openSUSE:Tumbleweed", "snapshot")])],
            ),
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/source/devel:foo",
            "<directory><entry name=\"foo\"/></directory>",
        )
        .with(
            "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
            &results,
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let report = run_hygiene(&obs, &["devel:foo".to_string()], MUT_NOW).unwrap();
    // Devel-only package, Tumbleweed repo: not counted,
    // so nothing is long-broken.
    assert!(report.projects[0].long_broken_packages.is_empty());
    assert_eq!(
        get_count(&http, &mut_meta_url("devel:foo:backports")),
        1,
        "subproject meta re-read by the Tumbleweed walk"
    );
}

#[test]
fn run_hygiene_skips_the_factory_list_with_nothing_to_judge() {
    // The only project carries no repositories, so no
    // package can be judged and the Factory package
    // list is never read. It is not canned, so reading
    // it fails the sweep.
    let project = "devel:empty";
    let http = crate::http::FakeHttpClient::new()
        .with(&mut_meta_url(project), &mut_meta_xml(project, &[]));
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let report = run_hygiene(&obs, &[project.to_string()], MUT_NOW).unwrap();
    assert_eq!(report.projects.len(), 1);
    assert!(report.projects[0].long_broken_packages.is_empty());
    assert_eq!(
        get_count(&http, "https://api.opensuse.org/source/openSUSE:Factory"),
        0
    );
}

#[test]
fn reject_skipped_auth_fails_only_on_auth_failed() {
    let _ = crate::error::take_auth_rejection();
    assert!(reject_skipped_auth(&[]).is_ok());
    assert!(
        reject_skipped_auth(&[SkippedMembership {
            reference: "home:gone".to_string(),
            kind: ErrorKind::NotFound,
            error: "not found".to_string(),
        }])
        .is_ok()
    );
    assert!(crate::error::take_auth_rejection().is_none());
    let result = reject_skipped_auth(&[
        SkippedMembership {
            reference: "home:gone".to_string(),
            kind: ErrorKind::NotFound,
            error: "not found".to_string(),
        },
        SkippedMembership {
            reference: "home:secret".to_string(),
            kind: ErrorKind::AuthFailed,
            error: "unauthorized".to_string(),
        },
    ]);
    let noted = crate::error::take_auth_rejection();
    let err = result.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    assert!(noted.is_some(), "the rejection is noted for the guard");
}

#[test]
fn git_scope_lines_name_project_and_reason_without_newlines() {
    assert_eq!(
        git_scope_failure_line(&GitScopeFailure {
            project: "devel:bar\n".to_string(),
            packages: vec!["foo".to_string()],
            error: "boom\n".to_string(),
        }),
        "maintainer scope: git maintainership read failed for devel:bar: boom"
    );
    assert_eq!(
        git_scope_skipped_project_line("devel:bar\n", "no repo\n"),
        "maintainer scope: skipped git-maintained project devel:bar: no repo"
    );
}

#[test]
fn lookup_git_maintained_noted_rejection_records_all_remaining_projects() {
    use geectl::gitea::GiteaClient;
    let _ = crate::error::take_auth_rejection();
    let http = crate::http::FakeHttpClient::new().with(
        "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
        "foo devel:bar\nbar devel:baz\n",
    );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        Credentials::Bearer {
            token: "token".into(),
        },
    )
    .unwrap();
    crate::error::note_geectl_auth_rejection(&GeectlError::new(
        ErrorKind::AuthFailed,
        "unauthorized",
    ));
    let scope = lookup_git_maintained_packages(
        &obs,
        Some(&gitea),
        None,
        &["foo".to_string(), "bar".to_string()],
        "alice",
    );
    let _ = crate::error::take_auth_rejection();
    assert!(scope.packages.is_empty());
    assert_eq!(scope.failures.len(), 1, "{:?}", scope.failures);
    assert_eq!(scope.failures[0].project, "git maintainership");
    // The remaining set starts at the first unprocessed
    // project, not after it.
    assert_eq!(
        scope.failures[0].packages,
        vec!["foo".to_string(), "bar".to_string()]
    );
}

fn mut_git_group(packages: &[&str]) -> GitRepoGroup {
    GitRepoGroup {
        endpoint: crate::obs_gateway::ScmsyncEndpoint::BarePath,
        owner: "org".to_string(),
        repo: "repo".to_string(),
        packages: packages.iter().map(|package| package.to_string()).collect(),
    }
}

fn mut_git_caches() -> GitPassCaches {
    GitPassCaches {
        group_members: HashMap::new(),
        files: HashMap::new(),
        devel: HashMap::new(),
    }
}

fn mut_gitea(http: &crate::http::FakeHttpClient) -> geectl::gitea::GiteaClient<'_> {
    geectl::gitea::GiteaClient::with_base(
        http,
        "https://src.opensuse.org",
        Credentials::Bearer {
            token: "token".into(),
        },
    )
    .unwrap()
}

const MUT_MAINTAINERSHIP_URL: &str =
    "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json";

#[test]
fn git_group_missing_maintainership_file_is_not_a_failure() {
    let http = crate::http::FakeHttpClient::new().with_status(MUT_MAINTAINERSHIP_URL, 404, "");
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = mut_gitea(&http);
    let outcome = git_maintained_packages_for_group(
        &obs,
        &gitea,
        "devel:bar",
        &mut_git_group(&["foo"]),
        "alice",
        &mut mut_git_caches(),
    );
    assert!(outcome.packages.is_empty());
    assert!(
        outcome.partial_failures.is_empty(),
        "an absent file abstains: {:?}",
        outcome.partial_failures
    );
    // Any other read failure is partial, never an abstain.
    let http = crate::http::FakeHttpClient::new().with_status(MUT_MAINTAINERSHIP_URL, 500, "boom");
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let gitea = mut_gitea(&http);
    let outcome = git_maintained_packages_for_group(
        &obs,
        &gitea,
        "devel:bar",
        &mut_git_group(&["foo"]),
        "alice",
        &mut mut_git_caches(),
    );
    assert!(outcome.packages.is_empty());
    assert_eq!(outcome.partial_failures.len(), 1);
    assert_eq!(
        outcome.partial_failures[0].packages,
        vec!["foo".to_string()]
    );
}

#[test]
fn git_group_expands_groups_only_for_entries_belonging_here() {
    // The file names `otherpkg` under @team; `foo` is this
    // group's only Factory package and devel-links to
    // `devel:bar/foo`, so `otherpkg` maps nowhere here. The
    // index decides where it belongs: another devel project
    // means its group is not expanded here at all, this
    // project means it is.
    let file = r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"otherpkg": {"users": [], "groups": ["team"]}}}"#;
    for (index, expands) in [
        ("foo devel:bar\notherpkg devel:other\n", false),
        ("foo devel:bar\notherpkg devel:bar\n", true),
    ] {
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                index,
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(MUT_MAINTAINERSHIP_URL, file)
            .with(
                "https://api.opensuse.org/group/team",
                "<group><person userid=\"alice\"/></group>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = mut_gitea(&http);
        let outcome = git_maintained_packages_for_group(
            &obs,
            &gitea,
            "devel:bar",
            &mut_git_group(&["foo"]),
            "alice",
            &mut mut_git_caches(),
        );
        assert!(
            outcome.packages.is_empty(),
            "{index:?}: {:?}",
            outcome.packages
        );
        assert!(
            outcome.partial_failures.is_empty(),
            "{index:?}: {:?}",
            outcome.partial_failures
        );
        assert_eq!(
            get_count(&http, "https://api.opensuse.org/group/team"),
            usize::from(expands),
            "index {index:?}"
        );
    }
}

#[test]
fn affected_factory_packages_maps_group_entries_back_to_factory() {
    use geectl::maintainership::{MaintainerInfo, Maintainership};
    let file = Maintainership {
        version: "1.0".to_string(),
        project: MaintainerInfo::default(),
        packages: BTreeMap::from([
            (
                "bar".to_string(),
                MaintainerInfo {
                    users: Vec::new(),
                    groups: vec!["team".to_string()],
                },
            ),
            (
                "baz".to_string(),
                MaintainerInfo {
                    users: Vec::new(),
                    groups: vec!["team".to_string()],
                },
            ),
        ]),
    };
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
            "<package name=\"foo2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/qux/_meta",
            "<package name=\"qux\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"baz\"/></package>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let group_packages = vec!["foo".to_string(), "foo2".to_string(), "qux".to_string()];
    assert_eq!(
        affected_factory_packages(
            &obs,
            "devel:bar",
            &file,
            "team",
            &group_packages,
            &mut DevelNameCache::new(),
        ),
        vec!["foo".to_string(), "foo2".to_string(), "qux".to_string()]
    );
    // A group the file does not name affects the whole
    // group, sorted and deduplicated: the affected set
    // cannot be enumerated from the file.
    assert_eq!(
        affected_factory_packages(
            &obs,
            "devel:bar",
            &file,
            "nosuchteam",
            &["foo2".to_string(), "foo".to_string(), "foo".to_string()],
            &mut DevelNameCache::new(),
        ),
        vec!["foo".to_string(), "foo2".to_string()]
    );
}

#[test]
fn devel_name_for_factory_uses_link_only_for_its_own_project() {
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:other\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"bar\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/plain/_meta",
            "<package name=\"plain\" project=\"openSUSE:Factory\"></package>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let mut cache = DevelNameCache::new();
    // The link names another project: the Factory name is
    // the degraded read, never the other project's name.
    assert_eq!(
        devel_name_for_factory(&obs, "devel:bar", "foo", &mut cache).unwrap(),
        "foo"
    );
    assert_eq!(
        devel_name_for_factory(&obs, "devel:other", "foo", &mut cache).unwrap(),
        "bar"
    );
    // No link at all reads as the Factory name.
    assert_eq!(
        devel_name_for_factory(&obs, "devel:bar", "plain", &mut cache).unwrap(),
        "plain"
    );
}

#[test]
fn factory_name_for_devel_scans_the_unrenamed_candidate_first() {
    // `zoo` is both a Factory package in the group and the
    // devel name `aaa` renames to: the unrenamed candidate
    // scans first even though it sorts after `aaa`, so the
    // found order is `zoo`, then `aaa`, whatever order the
    // group lists them in.
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/zoo/_meta",
            "<package name=\"zoo\" project=\"openSUSE:Factory\"><devel project=\"devel:zoo\" package=\"zoo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/aaa/_meta",
            "<package name=\"aaa\" project=\"openSUSE:Factory\"><devel project=\"devel:zoo\" package=\"zoo\"/></package>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let mapping = factory_name_for_devel(
        &obs,
        "devel:zoo",
        "zoo",
        &["aaa".to_string(), "zoo".to_string()],
        &mut DevelNameCache::new(),
    )
    .unwrap();
    assert_eq!(mapping.found, vec!["zoo".to_string(), "aaa".to_string()]);
    assert!(mapping.failed.is_empty());
}
