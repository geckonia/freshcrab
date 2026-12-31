//! Integration tests for the project-hygiene sweeps:
//! the obsolete-platforms sweep and the long-broken sweep, and the
//! enforcement executor that deletes the due entries, over canned
//! OBS responses through geectl's client.
//!
//! These tests pin freshcrab's side of the seam — the sweep logic
//! over geectl's parsed types — not geectl's parsers or URL building,
//! which geectl tests itself. The request-search URL is a literal
//! (geectl builds it; the test only needs the key to can a response
//! under), and the canned XML is fixture input, not a re-test of
//! geectl's parsing. The one exception is the `job_history` order
//! contract test: the sustained check trusts geectl's newest-first
//! order, so that contract is pinned here through the real client
//! (see the test).

// Uses the test doubles: packaging strips the path-only self
// dev-dependency that enables test-support in the workspace,
// so packaged runs need cargo test --features test-support.
#![cfg(feature = "test-support")]

use std::collections::{BTreeMap, HashSet};

use freshcrab::cleanup::{
    CLEANUP_GRACE_SECS, HygienePartition, QualifiedStale, execute_cleanup, partition_qualified,
    plan_cleanup,
};
use freshcrab::credential_policy::SshObsClient;
use freshcrab::http::FakeHttpClient;
use freshcrab::hygiene::{
    BROKEN_DURATION_SECS, HygieneReport, LongBrokenPackage, ObsoleteRepository, ProjectHygiene,
    RepoFailure, run_hygiene, sweep_long_broken, sweep_obsolete_repositories,
};
use freshcrab::queue::HygieneFirstSeen;
use geectl::auth::Credentials;

const PROJECT: &str = "devel:languages:python";
const FACTORY: &str = "openSUSE:Factory";
const NOW: u64 = 1_800_000_000;
const CUTOFF: u64 = NOW - BROKEN_DURATION_SECS;

fn factory_set(packages: &[&str]) -> HashSet<String> {
    packages.iter().map(|p| p.to_string()).collect()
}

fn obs_with_creds(http: &FakeHttpClient) -> SshObsClient<'_> {
    freshcrab::test_support::test_obs_client_as(http, "bob")
}

fn meta_url(project: &str) -> String {
    format!("https://api.opensuse.org/source/{project}/_meta")
}

fn list_url(project: &str) -> String {
    format!("https://api.opensuse.org/source/{project}")
}

fn results_url(project: &str) -> String {
    // The sweep expands multibuild flavors, so the results read
    // carries `multibuild=1&locallink=1`.
    format!("https://api.opensuse.org/build/{project}/_result?multibuild=1&locallink=1")
}

fn jobhist_url(project: &str, repo: &str, arch: &str, package: &str) -> String {
    format!(
        "https://api.opensuse.org/build/{project}/{repo}/{arch}/_jobhistory?package={package}&limit=200"
    )
}

/// The OBS search URL for accepted submit requests with `package` as
/// a source. A literal: the query is
/// `source[@package='...'] and state[@name='accepted'] and
/// action[@type='submit']`, and the package names used here need no
/// percent-encoding. Geectl builds this URL; the test only needs the
/// key to can a response under.
fn search_url_for(package: &str) -> String {
    format!(
        "https://api.opensuse.org/search/request?match=source%5B%40package%3D%27{package}%27%5D%20and%20state%5B%40name%3D%27accepted%27%5D%20and%20action%5B%40type%3D%27submit%27%5D"
    )
}

/// The devel-package search URL the delete guard reads
/// (search_packages_by_devel_package): the packages naming the
/// given project/package as their devel package. A literal, like
/// search_url_for: geectl builds this URL; the test only needs the
/// key to can a response under.
fn devel_package_search_url_for(project: &str, package: &str) -> String {
    // Geectl's search builder percent-encodes the colon in the
    // project name (%3A); the package name needs no encoding.
    format!(
        "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27{}%27%20and%20devel%2F%40package%3D%27{}%27",
        project.replace(':', "%3A"),
        package
    )
}

/// The Factory devel-packages index the delete guard also unions:
/// a literal, like `devel_package_search_url_for` — no geectl URL
/// builder exists for it. `broken` is recorded with no devel
/// project, so the union finds nothing and the delete proceeds.
const DEVEL_PACKAGES_INDEX_URL: &str =
    "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages";

/// A repository in a project meta document: (name, architectures,
/// paths as (project, repository) pairs).
type RepoSpec<'a> = (&'a str, &'a [&'a str], &'a [(&'a str, &'a str)]);

/// A project meta document: (repository, architectures, paths).
fn meta_xml(name: &str, repos: &[RepoSpec]) -> String {
    let mut out = format!("<project name=\"{name}\">");
    for (repo, arches, paths) in repos {
        out.push_str(&format!("<repository name=\"{repo}\">"));
        for (path_project, path_repo) in *paths {
            out.push_str(&format!(
                "<path project=\"{path_project}\" repository=\"{path_repo}\"/>"
            ));
        }
        for arch in *arches {
            out.push_str(&format!("<arch>{arch}</arch>"));
        }
        out.push_str("</repository>");
    }
    out.push_str("</project>");
    out
}

/// A build-results cell: (repository, arch, [(package, code)]).
type ResultCell<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);

/// A build-results cell with cell-level attributes: (repository,
/// arch, project, cell code, dirty, [(package, code)]).
type FullCell<'a> = (
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    bool,
    &'a [(&'a str, &'a str)],
);

/// A build-results document from full cells.
fn results_xml_full(cells: &[FullCell]) -> String {
    let mut out = String::from("<resultlist state=\"abc\">");
    for (repo, arch, project, code, dirty, statuses) in cells {
        out.push_str(&format!(
            "<result project=\"{project}\" repository=\"{repo}\" arch=\"{arch}\" code=\"{code}\" state=\"{code}\" dirty=\"{dirty}\">"
        ));
        for (package, code) in *statuses {
            out.push_str(&format!("<status package=\"{package}\" code=\"{code}\"/>"));
        }
        out.push_str("</result>");
    }
    out.push_str("</resultlist>");
    out
}

/// A build-results document: (repository, arch, [(package, code)]).
/// Every cell is a settled `published` cell of the swept project.
fn results_xml(cells: &[ResultCell]) -> String {
    results_xml_full(
        &cells
            .iter()
            .map(|(repo, arch, statuses)| (*repo, *arch, PROJECT, "published", false, *statuses))
            .collect::<Vec<_>>(),
    )
}

/// A job-history document: (code, endtime) pairs in wire order —
/// roughly oldest-first, as the OBS backend emits them. Geectl's
/// `job_history` returns them newest-first (endtime descending,
/// undated last).
fn jobhist_xml(jobs: &[(&str, u64)]) -> String {
    let mut out = String::from("<jobhistlist>");
    for (code, endtime) in jobs {
        out.push_str(&format!(
            "<jobhist repository=\"r\" arch=\"x86_64\" package=\"p\" endtime=\"{endtime}\" code=\"{code}\"/>"
        ));
    }
    out.push_str("</jobhistlist>");
    out
}

fn jobhist_url_flavor(project: &str, repo: &str, arch: &str, package: &str) -> String {
    jobhist_url(project, repo, arch, &package.replace(':', "%3A"))
}

fn directory_xml(packages: &[&str]) -> String {
    let mut out = String::from("<directory>");
    for package in packages {
        out.push_str(&format!("<entry name=\"{package}\"/>"));
    }
    out.push_str("</directory>");
    out
}

/// An accepted submit request from `source_project` for `package`.
fn accepted_request_xml(id: u64, source_project: &str, package: &str) -> String {
    format!(
        "<collection matches=\"1\"><request id=\"{id}\" creator=\"bob\"><action type=\"submit\"><source project=\"{source_project}\" package=\"{package}\"/><target project=\"{PROJECT}\" package=\"{package}\"/></action><state name=\"accepted\" who=\"factory-auto\" when=\"2026-01-01T00:00:00\"/></request></collection>"
    )
}

fn empty_collection() -> String {
    "<collection matches=\"0\"></collection>".to_string()
}

fn project_meta() -> String {
    // The real devel:languages:python shape: the Tumbleweed repo
    // paths to openSUSE:Tumbleweed (not openSUSE:Factory), there is
    // a Factory port repo (zSystems) alongside the Leap repo, and
    // two repos build against the backports subproject — py315 is
    // transitively Tumbleweed, 15.7 transitively Leap.
    meta_xml(
        PROJECT,
        &[
            (
                "openSUSE_Tumbleweed",
                &["x86_64"],
                &[("openSUSE:Tumbleweed", "standard")],
            ),
            (
                "openSUSE_Factory_zSystems",
                &["s390x"],
                &[("openSUSE:Factory:zSystems", "standard")],
            ),
            (
                "py315",
                &["x86_64"],
                &[("devel:languages:python:backports", "py315")],
            ),
            (
                "15.7",
                &["x86_64"],
                &[("devel:languages:python:backports", "15.7")],
            ),
            (
                "openSUSE_Leap_15.6",
                &["x86_64"],
                &[("openSUSE:Leap:15.6", "standard")],
            ),
        ],
    )
}

/// A single-repo project meta: one Leap repository with two
/// architectures. The only counting repository for a devel-only
/// package, so the evidence tests stay small.
fn single_leap_meta() -> String {
    meta_xml(
        PROJECT,
        &[(
            "openSUSE_Leap_15.6",
            &["x86_64", "aarch64"],
            &[("openSUSE:Leap:15.6", "standard")],
        )],
    )
}

/// The backports subproject meta the transitive Tumbleweed check
/// resolves through: its py315 repo paths to openSUSE:Tumbleweed,
/// its 15.7 repo to SUSE:SLE-15-SP7:Update.
fn backports_meta() -> String {
    meta_xml(
        "devel:languages:python:backports",
        &[
            ("py315", &["x86_64"], &[("openSUSE:Tumbleweed", "standard")]),
            (
                "15.7",
                &["x86_64"],
                &[("SUSE:SLE-15-SP7:Update", "standard")],
            ),
        ],
    )
}

#[test]
fn obsolete_sweep_flags_missing_target_project_and_repository() {
    let http = FakeHttpClient::new()
        .with(
            &meta_url(PROJECT),
            &meta_xml(
                PROJECT,
                &[
                    (
                        "openSUSE_Tumbleweed",
                        &["x86_64"],
                        &[("openSUSE:Tumbleweed", "standard")],
                    ),
                    (
                        "openSUSE_Leap_15.6",
                        &["x86_64"],
                        &[("openSUSE:Leap:15.6", "standard")],
                    ),
                    (
                        "openSUSE_Leap_15.5",
                        &["x86_64"],
                        &[("openSUSE:Leap:15.5", "standard")],
                    ),
                    (
                        "SLE_15_SP5",
                        &["x86_64"],
                        &[("SUSE:SLE-15-SP5:Update", "standard")],
                    ),
                ],
            ),
        )
        .with(
            &meta_url("openSUSE:Tumbleweed"),
            &meta_xml("openSUSE:Tumbleweed", &[("standard", &["x86_64"], &[])]),
        )
        .with(
            &meta_url("openSUSE:Leap:15.6"),
            &meta_xml("openSUSE:Leap:15.6", &[("standard", &["x86_64"], &[])]),
        )
        .with_status(&meta_url("openSUSE:Leap:15.5"), 404, "")
        .with(
            &meta_url("SUSE:SLE-15-SP5:Update"),
            &meta_xml("SUSE:SLE-15-SP5:Update", &[("update", &["x86_64"], &[])]),
        );
    let obs = obs_with_creds(&http);
    let findings = sweep_obsolete_repositories(&obs, PROJECT).unwrap();
    assert_eq!(findings.len(), 2);
    let by_repo = |repo: &str| {
        findings
            .iter()
            .find(|f| f.repository == repo)
            .unwrap_or_else(|| panic!("no finding for repository {repo}"))
    };
    // The missing target project.
    let missing_project = by_repo("openSUSE_Leap_15.5");
    assert_eq!(missing_project.path_project, "openSUSE:Leap:15.5");
    assert_eq!(
        missing_project.reason,
        "target project not found or not visible to these credentials"
    );
    // The target project exists but carries no such repository.
    let missing_repo = by_repo("SLE_15_SP5");
    assert_eq!(missing_repo.path_project, "SUSE:SLE-15-SP5:Update");
    assert_eq!(
        missing_repo.reason,
        "target repository does not exist in target project"
    );
    // Report-only: nothing was posted.
    assert!(http.posted().is_empty());
}

#[test]
fn obsolete_sweep_fails_loudly_on_target_server_error() {
    // A 500 reading a target is not a missing target: the sweep
    // errors instead of listing the path as obsolete.
    let http = FakeHttpClient::new()
        .with(
            &meta_url(PROJECT),
            &meta_xml(
                PROJECT,
                &[(
                    "openSUSE_Leap_15.5",
                    &["x86_64"],
                    &[("openSUSE:Leap:15.5", "standard")],
                )],
            ),
        )
        .with_status(&meta_url("openSUSE:Leap:15.5"), 500, "boom");
    let obs = obs_with_creds(&http);
    // The sweep fails loudly instead of listing the path as
    // obsolete. The error kind is not pinned: the test fake maps a
    // 500 to NetworkError, while the production transport (geectl's
    // UreqClient) retries then reports ServerError.
    let _err = sweep_obsolete_repositories(&obs, PROJECT).unwrap_err();
    assert!(http.posted().is_empty());
}

#[test]
fn job_history_returns_newest_first() {
    // `job_history` must return entries newest-first — endtime
    // descending, entries without an endtime last. The sustained
    // check trusts that order, so the contract is pinned here
    // through the real client, over a canned wire document whose
    // endtimes interleave (jobs from concurrent workers): a plain
    // reversal of the wire order does not put the newest job
    // first.
    let http = FakeHttpClient::new().with(
        &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "foo"),
        "<jobhistlist>\
            <jobhist repository=\"r\" arch=\"x86_64\" package=\"foo\" endtime=\"1700000100\" code=\"failed\"/>\
            <jobhist repository=\"r\" arch=\"x86_64\" package=\"foo\" endtime=\"1700000300\" code=\"succeeded\"/>\
            <jobhist repository=\"r\" arch=\"x86_64\" package=\"foo\" endtime=\"1700000200\" code=\"failed\"/>\
            <jobhist repository=\"r\" arch=\"x86_64\" package=\"foo\" code=\"failed\"/>\
        </jobhistlist>",
    );
    let obs = obs_with_creds(&http);
    let history = obs
        .job_history(
            PROJECT,
            "openSUSE_Leap_15.6",
            "x86_64",
            Some("foo"),
            Some(200),
            None,
        )
        .unwrap();
    assert_eq!(history.len(), 4);
    assert_eq!(history[0].endtime, Some(1_700_000_300));
    assert_eq!(history[1].endtime, Some(1_700_000_200));
    assert_eq!(history[2].endtime, Some(1_700_000_100));
    assert_eq!(history[3].endtime, None);
}

#[test]
fn long_broken_lists_only_sustained_never_integrated() {
    // foo: devel-only, fails on Leap (counts, both Leap repos) with
    // no success in the threshold, never integrated -> listed. Its
    // Tumbleweed failure does not count and is never history-checked:
    // there is no canned Tumbleweed job history for foo, so a call
    // there would fail.
    // bar: fails on Tumbleweed but builds on Leap -> not listed.
    // baz: fails everywhere that counts but succeeded recently ->
    // not listed.
    let http = FakeHttpClient::new()
        .with(&list_url(FACTORY), &directory_xml(&["bar"]))
        .with(&list_url(PROJECT), &directory_xml(&["foo", "bar", "baz"]))
        .with(&meta_url(PROJECT), &project_meta())
        .with(
            &meta_url("devel:languages:python:backports"),
            &backports_meta(),
        )
        .with(
            &results_url(PROJECT),
            &results_xml(&[
                (
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    &[("foo", "failed"), ("bar", "failed"), ("baz", "failed")],
                ),
                (
                    "openSUSE_Factory_zSystems",
                    "s390x",
                    &[("foo", "failed"), ("bar", "failed"), ("baz", "failed")],
                ),
                (
                    "openSUSE_Leap_15.6",
                    "x86_64",
                    &[("foo", "failed"), ("bar", "succeeded"), ("baz", "failed")],
                ),
                (
                    "15.7",
                    "x86_64",
                    &[("foo", "failed"), ("bar", "failed"), ("baz", "failed")],
                ),
            ]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "foo"),
            &jobhist_xml(&[("failed", CUTOFF - 1000), ("failed", CUTOFF + 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "15.7", "x86_64", "foo"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "baz"),
            &jobhist_xml(&[("failed", CUTOFF - 1000), ("succeeded", CUTOFF + 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "15.7", "x86_64", "baz"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("foo"), &empty_collection())
        .with(&search_url_for("baz"), &empty_collection());
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&["bar"]), NOW).unwrap();
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0].package, "foo");
    assert!(!broken[0].in_factory);
    assert_eq!(broken[0].failures.len(), 2);
    // Failures follow the project meta order: 15.7 is listed before
    // openSUSE_Leap_15.6 in project_meta().
    assert_eq!(broken[0].failures[0].repository, "15.7");
    assert_eq!(broken[0].failures[0].codes, vec!["failed"]);
    assert_eq!(broken[0].failures[0].last_success_unix, None);
    assert_eq!(broken[0].failures[1].repository, "openSUSE_Leap_15.6");
    assert_eq!(broken[0].failures[1].codes, vec!["failed"]);
    assert_eq!(broken[0].failures[1].last_success_unix, None);
    assert!(http.posted().is_empty());
}

#[test]
fn tumbleweed_counts_for_a_factory_package() {
    // qux is in Factory, so Tumbleweed counts: failing on both
    // repositories with no success in the threshold lists it with
    // both repositories as evidence.
    let http = FakeHttpClient::new()
        .with(&list_url(FACTORY), &directory_xml(&["qux"]))
        .with(&list_url(PROJECT), &directory_xml(&["qux"]))
        .with(&meta_url(PROJECT), &project_meta())
        .with(
            &meta_url("devel:languages:python:backports"),
            &backports_meta(),
        )
        .with(
            &results_url(PROJECT),
            &results_xml(&[
                ("openSUSE_Tumbleweed", "x86_64", &[("qux", "failed")]),
                ("openSUSE_Factory_zSystems", "s390x", &[("qux", "failed")]),
                ("py315", "x86_64", &[("qux", "failed")]),
                ("15.7", "x86_64", &[("qux", "failed")]),
                ("openSUSE_Leap_15.6", "x86_64", &[("qux", "unresolvable")]),
            ]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Tumbleweed", "x86_64", "qux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000), ("failed", CUTOFF + 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Factory_zSystems", "s390x", "qux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "py315", "x86_64", "qux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "15.7", "x86_64", "qux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "qux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("qux"), &empty_collection());
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&["qux"]), NOW).unwrap();
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0].package, "qux");
    assert!(broken[0].in_factory);
    assert_eq!(broken[0].failures.len(), 5);
    assert_eq!(broken[0].failures[0].repository, "openSUSE_Tumbleweed");
    assert_eq!(
        broken[0].failures[1].repository,
        "openSUSE_Factory_zSystems"
    );
    assert_eq!(broken[0].failures[2].repository, "py315");
    assert_eq!(broken[0].failures[3].repository, "15.7");
    assert_eq!(broken[0].failures[4].repository, "openSUSE_Leap_15.6");
    assert_eq!(broken[0].failures[4].codes, vec!["unresolvable"]);
    assert!(http.posted().is_empty());
}

#[test]
fn accepted_request_from_the_project_excludes_but_another_project_does_not() {
    // quux: an accepted submit request from a branch of the project
    // integrated it -> not listed. corge: the only accepted request
    // comes from another project -> still never integrated -> listed.
    let http = FakeHttpClient::new()
        .with(&list_url(FACTORY), &directory_xml(&[]))
        .with(&list_url(PROJECT), &directory_xml(&["quux", "corge"]))
        .with(&meta_url(PROJECT), &project_meta())
        .with(
            &meta_url("devel:languages:python:backports"),
            &backports_meta(),
        )
        .with(
            &results_url(PROJECT),
            &results_xml(&[
                (
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    &[("quux", "failed"), ("corge", "failed")],
                ),
                (
                    "openSUSE_Factory_zSystems",
                    "s390x",
                    &[("quux", "failed"), ("corge", "failed")],
                ),
                (
                    "openSUSE_Leap_15.6",
                    "x86_64",
                    &[("quux", "failed"), ("corge", "failed")],
                ),
                ("15.7", "x86_64", &[("quux", "failed"), ("corge", "failed")]),
            ]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "quux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "15.7", "x86_64", "quux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "corge"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "15.7", "x86_64", "corge"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &search_url_for("quux"),
            &accepted_request_xml(1400001, "home:bob:branches:devel:languages:python", "quux"),
        )
        .with(
            &search_url_for("corge"),
            &accepted_request_xml(1400002, "devel:languages:ruby", "corge"),
        );
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW).unwrap();
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0].package, "corge");
    assert!(!broken[0].in_factory);
    assert!(http.posted().is_empty());
}

#[test]
fn transitive_tumbleweed_repo_does_not_count() {
    // solo: devel-only, fails only on py315. py315 paths to the
    // backports py315 repo, which paths to openSUSE:Tumbleweed, so
    // py315 does not count for a devel-only package and solo has no
    // counting failure at all. No py315 job history is canned: the
    // sweep must never check it.
    let http = FakeHttpClient::new()
        .with(&list_url(FACTORY), &directory_xml(&[]))
        .with(&list_url(PROJECT), &directory_xml(&["solo"]))
        .with(&meta_url(PROJECT), &project_meta())
        .with(
            &meta_url("devel:languages:python:backports"),
            &backports_meta(),
        )
        .with(
            &results_url(PROJECT),
            &results_xml(&[("py315", "x86_64", &[("solo", "failed")])]),
        );
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW).unwrap();
    assert!(broken.is_empty());
    assert!(http.posted().is_empty());
}

#[test]
fn unresolvable_tumbleweed_indirection_counts_the_repo() {
    // solo: devel-only, fails on Leap with no success in the
    // threshold, never integrated. The `gone` repo paths to the
    // backports subproject, but the referenced repo does not exist
    // there: the indirection cannot be resolved, so the repo counts
    // (fail-closed) and its missing failure evidence vetoes the
    // listing. A fail-open reading (unresolvable means
    // Tumbleweed) would exclude `gone` and list solo.
    let http = FakeHttpClient::new()
        .with(&list_url(FACTORY), &directory_xml(&[]))
        .with(&list_url(PROJECT), &directory_xml(&["solo"]))
        .with(
            &meta_url(PROJECT),
            &meta_xml(
                PROJECT,
                &[
                    (
                        "openSUSE_Leap_15.6",
                        &["x86_64"],
                        &[("openSUSE:Leap:15.6", "standard")],
                    ),
                    (
                        "gone",
                        &["x86_64"],
                        &[("devel:languages:python:backports", "nosuchrepo")],
                    ),
                ],
            ),
        )
        .with(
            &meta_url("devel:languages:python:backports"),
            &backports_meta(),
        )
        .with(
            &results_url(PROJECT),
            &results_xml(&[("openSUSE_Leap_15.6", "x86_64", &[("solo", "failed")])]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "solo"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("solo"), &empty_collection());
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW).unwrap();
    assert!(broken.is_empty());
    assert!(http.posted().is_empty());
}

#[test]
fn cyclic_tumbleweed_indirection_counts_the_repo() {
    // solo: devel-only, fails on Leap with no success in the
    // threshold, never integrated. The `loop` repo paths to the
    // backports `loop` repo, which paths back to the project's
    // `loop` repo: the indirection cycles, so the repo counts
    // (fail-closed) and its missing failure evidence vetoes the
    // listing. A fail-open reading (a cycle means
    // Tumbleweed) would exclude `loop` and list solo.
    let http = FakeHttpClient::new()
        .with(&list_url(FACTORY), &directory_xml(&[]))
        .with(&list_url(PROJECT), &directory_xml(&["solo"]))
        .with(
            &meta_url(PROJECT),
            &meta_xml(
                PROJECT,
                &[
                    (
                        "openSUSE_Leap_15.6",
                        &["x86_64"],
                        &[("openSUSE:Leap:15.6", "standard")],
                    ),
                    (
                        "loop",
                        &["x86_64"],
                        &[("devel:languages:python:backports", "loop")],
                    ),
                ],
            ),
        )
        .with(
            &meta_url("devel:languages:python:backports"),
            &meta_xml(
                "devel:languages:python:backports",
                &[("loop", &["x86_64"], &[("devel:languages:python", "loop")])],
            ),
        )
        .with(
            &results_url(PROJECT),
            &results_xml(&[("openSUSE_Leap_15.6", "x86_64", &[("solo", "failed")])]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "solo"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("solo"), &empty_collection());
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW).unwrap();
    assert!(broken.is_empty());
    assert!(http.posted().is_empty());
}

#[test]
fn missing_tumbleweed_target_project_counts_the_repo() {
    // solo: devel-only, fails on Leap with no success in the
    // threshold, never integrated. The `gone` repo paths to the
    // backports subproject, but the subproject's meta is not found
    // (404): the indirection cannot be resolved, so the repo counts
    // (fail-closed) and its missing failure evidence vetoes the
    // listing.
    let http = FakeHttpClient::new()
        .with(&list_url(FACTORY), &directory_xml(&[]))
        .with(&list_url(PROJECT), &directory_xml(&["solo"]))
        .with(
            &meta_url(PROJECT),
            &meta_xml(
                PROJECT,
                &[
                    (
                        "openSUSE_Leap_15.6",
                        &["x86_64"],
                        &[("openSUSE:Leap:15.6", "standard")],
                    ),
                    (
                        "gone",
                        &["x86_64"],
                        &[("devel:languages:python:backports", "py315")],
                    ),
                ],
            ),
        )
        .with_status(&meta_url("devel:languages:python:backports"), 404, "")
        .with(
            &results_url(PROJECT),
            &results_xml(&[("openSUSE_Leap_15.6", "x86_64", &[("solo", "failed")])]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "solo"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("solo"), &empty_collection());
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW).unwrap();
    assert!(broken.is_empty());
    assert!(http.posted().is_empty());
}

#[test]
fn sweeps_without_credentials_fail_closed() {
    let http = FakeHttpClient::new();
    // No credentials: geectl 0.4.0 refuses to build the client at
    // all, so the sweeps never start and no read is attempted.
    let Err(err) = SshObsClient::with_credentials(&http, Credentials::None) else {
        panic!("client built without credentials");
    };
    assert_eq!(err.kind(), geectl::error::ErrorKind::MissingCredentials);
    assert!(http.gets().is_empty());
    assert!(http.authed_gets().is_empty());
}

#[test]
fn run_hygiene_reports_both_sweeps_per_project() {
    let http = FakeHttpClient::new()
        .with(
            &meta_url(PROJECT),
            &meta_xml(
                PROJECT,
                &[
                    (
                        "openSUSE_Tumbleweed",
                        &["x86_64"],
                        &[("openSUSE:Tumbleweed", "standard")],
                    ),
                    (
                        "openSUSE_Leap_15.5",
                        &["x86_64"],
                        &[("openSUSE:Leap:15.5", "standard")],
                    ),
                ],
            ),
        )
        .with(
            &meta_url("openSUSE:Tumbleweed"),
            &meta_xml("openSUSE:Tumbleweed", &[("standard", &["x86_64"], &[])]),
        )
        .with_status(&meta_url("openSUSE:Leap:15.5"), 404, "")
        .with(&list_url(FACTORY), &directory_xml(&[]))
        .with(&list_url(PROJECT), &directory_xml(&["foo"]))
        .with(
            &results_url(PROJECT),
            &results_xml(&[
                ("openSUSE_Tumbleweed", "x86_64", &[("foo", "failed")]),
                ("openSUSE_Leap_15.5", "x86_64", &[("foo", "failed")]),
            ]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.5", "x86_64", "foo"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("foo"), &empty_collection());
    let obs = obs_with_creds(&http);
    let report = run_hygiene(&obs, &[PROJECT.to_string()], NOW).unwrap();
    assert_eq!(report.generated_unix, NOW);
    assert_eq!(report.projects.len(), 1);
    assert_eq!(report.projects[0].project, PROJECT);
    assert_eq!(report.projects[0].obsolete_repositories.len(), 1);
    assert_eq!(report.projects[0].long_broken_packages.len(), 1);
    assert_eq!(report.projects[0].long_broken_packages[0].package, "foo");
    assert!(http.posted().is_empty());
    // A duplicate project is swept once, first occurrence wins.
    let report = run_hygiene(&obs, &[PROJECT.to_string(), PROJECT.to_string()], NOW).unwrap();
    assert_eq!(report.projects.len(), 1);
    assert_eq!(report.projects[0].project, PROJECT);
}

/// Run the long-broken sweep over one package in a single Leap
/// repository and return the listed packages. No history or request
/// search is canned, so a test whose package reaches either fails
/// loudly instead of passing silently.
fn sweep_one_package(results: &str) -> Vec<String> {
    let http = FakeHttpClient::new()
        .with(&list_url(PROJECT), &directory_xml(&["foo"]))
        .with(&meta_url(PROJECT), &single_leap_meta())
        .with(&results_url(PROJECT), results);
    let obs = obs_with_creds(&http);
    sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW)
        .unwrap()
        .iter()
        .map(|p| p.package.clone())
        .collect()
}

#[test]
fn missing_result_vetoes_long_broken() {
    // foo has no status at all in its only counting repository:
    // missing evidence is unproven, not a failure.
    let listed = sweep_one_package(&results_xml(&[]));
    assert!(listed.is_empty());
}

#[test]
fn neutral_result_vetoes_long_broken() {
    // foo is disabled in its only counting repository: a neutral
    // status is not settled failure evidence.
    let listed = sweep_one_package(&results_xml(&[(
        "openSUSE_Leap_15.6",
        "x86_64",
        &[("foo", "disabled")],
    )]));
    assert!(listed.is_empty());
}

#[test]
fn dirty_cell_vetoes_long_broken() {
    // foo fails, but the cell carrying the failure is dirty: the
    // result is stale, so it is not settled failure evidence.
    let listed = sweep_one_package(&results_xml_full(&[(
        "openSUSE_Leap_15.6",
        "x86_64",
        PROJECT,
        "published",
        true,
        &[("foo", "failed")],
    )]));
    assert!(listed.is_empty());
}

#[test]
fn unsettled_repository_cell_vetoes_long_broken() {
    // foo fails, but the repository carrying the failure is
    // unsettled (unknown, locked, dispatching, scheduling): its
    // statuses may be stale, so it is not settled failure
    // evidence and the sweep never reaches history or search.
    for repository_code in ["unknown", "locked", "dispatching", "scheduling"] {
        let listed = sweep_one_package(&results_xml_full(&[(
            "openSUSE_Leap_15.6",
            "x86_64",
            PROJECT,
            repository_code,
            false,
            &[("foo", "failed")],
        )]));
        assert!(listed.is_empty(), "repository {repository_code:?}");
    }
}

#[test]
fn building_repository_settled_failure_lists_long_broken() {
    // The repository code is aggregate scheduler activity: a
    // busy project reads building or publishing while unrelated
    // packages are scheduled or publish. A non-dirty terminal
    // failure there is settled failure evidence, so a sustained
    // never-integrated failure lists instead of vetoing.
    for repository_code in ["building", "publishing"] {
        let http = FakeHttpClient::new()
            .with(&list_url(PROJECT), &directory_xml(&["foo"]))
            .with(&meta_url(PROJECT), &single_leap_meta())
            .with(
                &results_url(PROJECT),
                &results_xml_full(&[(
                    "openSUSE_Leap_15.6",
                    "x86_64",
                    PROJECT,
                    repository_code,
                    false,
                    &[("foo", "failed")],
                )]),
            )
            .with(
                &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "foo"),
                &jobhist_xml(&[("failed", CUTOFF - 1000)]),
            )
            .with(&search_url_for("foo"), &empty_collection());
        let obs = obs_with_creds(&http);
        let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW).unwrap();
        assert_eq!(broken.len(), 1, "repository {repository_code:?}");
        assert_eq!(broken[0].package, "foo");
        assert_eq!(broken[0].failures[0].codes, vec!["failed"]);
        assert!(http.posted().is_empty());
    }
}

#[test]
fn foreign_project_cell_vetoes_long_broken() {
    // foo fails in a cell from another project: a foreign cell is
    // not evidence about this project, so the package has no
    // settled failure evidence here.
    let listed = sweep_one_package(&results_xml_full(&[(
        "openSUSE_Leap_15.6",
        "x86_64",
        "other:project",
        "published",
        false,
        &[("foo", "failed")],
    )]));
    assert!(listed.is_empty());
}

#[test]
fn recent_success_on_another_architecture_vetoes() {
    // multi fails on x86_64 with no success in the threshold, but
    // succeeds on aarch64 inside it -> not listed. solo fails on
    // both architectures with no success in the threshold -> listed.
    let http = FakeHttpClient::new()
        .with(&list_url(PROJECT), &directory_xml(&["multi", "solo"]))
        .with(&meta_url(PROJECT), &single_leap_meta())
        .with(
            &results_url(PROJECT),
            &results_xml(&[
                (
                    "openSUSE_Leap_15.6",
                    "x86_64",
                    &[("multi", "failed"), ("solo", "failed")],
                ),
                (
                    "openSUSE_Leap_15.6",
                    "aarch64",
                    &[("multi", "failed"), ("solo", "failed")],
                ),
            ]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "multi"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "aarch64", "multi"),
            &jobhist_xml(&[("succeeded", CUTOFF + 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "solo"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "aarch64", "solo"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("solo"), &empty_collection())
        .with(&search_url_for("multi"), &empty_collection());
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW).unwrap();
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0].package, "solo");
    assert_eq!(broken[0].failures[0].codes, vec!["failed"]);
    assert!(http.posted().is_empty());
}

#[test]
fn flavor_success_vetoes_and_flavor_failure_lists() {
    // flav fails as a base package but its flavor succeeded
    // recently -> not listed. plain fails as a base package and
    // its flavor fails too, with no success in the threshold ->
    // listed, with the base package's failure codes.
    let http = FakeHttpClient::new()
        .with(&list_url(PROJECT), &directory_xml(&["flav", "plain"]))
        .with(&meta_url(PROJECT), &single_leap_meta())
        .with(
            &results_url(PROJECT),
            &results_xml(&[(
                "openSUSE_Leap_15.6",
                "x86_64",
                &[
                    ("flav", "failed"),
                    ("flav:flavor", "failed"),
                    ("plain", "failed"),
                    ("plain:flavor", "failed"),
                ],
            )]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "flav"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url_flavor(PROJECT, "openSUSE_Leap_15.6", "x86_64", "flav:flavor"),
            &jobhist_xml(&[("succeeded", CUTOFF + 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "plain"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url_flavor(PROJECT, "openSUSE_Leap_15.6", "x86_64", "plain:flavor"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("plain"), &empty_collection())
        .with(&search_url_for("flav"), &empty_collection());
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW).unwrap();
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0].package, "plain");
    assert_eq!(broken[0].failures[0].codes, vec!["failed"]);
    assert_eq!(broken[0].failures[0].last_success_unix, None);
    assert!(http.posted().is_empty());
}

#[test]
fn flavor_only_listing_evaluates_the_base() {
    // The listing carries only the flavor (`solo:flavor`), no base
    // entry: the sweep still evaluates the base package `solo` and
    // lists it, with the flavor's failure as evidence.
    let http = FakeHttpClient::new()
        .with(&list_url(FACTORY), &directory_xml(&[]))
        .with(&list_url(PROJECT), &directory_xml(&["solo:flavor"]))
        .with(&meta_url(PROJECT), &single_leap_meta())
        .with(
            &results_url(PROJECT),
            &results_xml(&[("openSUSE_Leap_15.6", "x86_64", &[("solo:flavor", "failed")])]),
        )
        .with(
            &jobhist_url_flavor(PROJECT, "openSUSE_Leap_15.6", "x86_64", "solo:flavor"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("solo"), &empty_collection());
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&[]), NOW).unwrap();
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0].package, "solo");
    assert_eq!(broken[0].failures[0].codes, vec!["failed"]);
    assert!(http.posted().is_empty());
}

#[test]
fn factory_flavor_only_listing_counts_as_in_factory() {
    // qux is in Factory only as a multibuild flavor (`qux:flavor`):
    // the Factory set is normalized to base packages, so qux still
    // counts as in Factory and Tumbleweed counts for it. qux fails
    // everywhere except Tumbleweed, where it builds: the Tumbleweed
    // success vetoes the listing. Without the normalization qux
    // would be misclassified as devel-only, Tumbleweed excluded,
    // and qux wrongly listed.
    let http = FakeHttpClient::new()
        .with(&list_url(FACTORY), &directory_xml(&["qux:flavor"]))
        .with(&list_url(PROJECT), &directory_xml(&["qux"]))
        .with(&meta_url(PROJECT), &project_meta())
        .with(
            &meta_url("devel:languages:python:backports"),
            &backports_meta(),
        )
        .with(
            &results_url(PROJECT),
            &results_xml(&[
                ("openSUSE_Tumbleweed", "x86_64", &[("qux", "succeeded")]),
                ("openSUSE_Factory_zSystems", "s390x", &[("qux", "failed")]),
                ("py315", "x86_64", &[("qux", "failed")]),
                ("15.7", "x86_64", &[("qux", "failed")]),
                ("openSUSE_Leap_15.6", "x86_64", &[("qux", "failed")]),
            ]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Factory_zSystems", "s390x", "qux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "py315", "x86_64", "qux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "15.7", "x86_64", "qux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(
            &jobhist_url(PROJECT, "openSUSE_Leap_15.6", "x86_64", "qux"),
            &jobhist_xml(&[("failed", CUTOFF - 1000)]),
        )
        .with(&search_url_for("qux"), &empty_collection());
    let obs = obs_with_creds(&http);
    let broken = sweep_long_broken(&obs, PROJECT, &factory_set(&["qux:flavor"]), NOW).unwrap();
    assert!(broken.is_empty());
    assert!(http.posted().is_empty());
}

#[test]
fn kill_switch_prints_an_empty_report_before_any_obs_read() {
    // The kill switch fires before project resolution and before
    // any OBS read, and still prints an empty JSON report on
    // stdout. The config names no projects and the run has no
    // credentials, so any resolution or OBS read would fail
    // instead of exiting 0.
    let path = freshcrab::test_support::test_tmp_root()
        .join(format!("freshcrab-kill-switch-{}.yaml", std::process::id()));
    std::fs::write(&path, "kill_switch: true\n").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_freshcrab"))
        .args(["hygiene", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["projects"], serde_json::json!([]));
    assert!(report["generated_unix"].is_number());
}

#[test]
fn top_level_config_before_hygiene_reaches_the_run() {
    // A `--config` before `hygiene` is the top-level one: it reaches
    // the subcommand when the subcommand has none of its own. The
    // kill-switch config proves it: the empty report appears only
    // when that config is loaded by the hygiene run.
    let path = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-kill-switch-top-level-{}.yaml",
        std::process::id()
    ));
    std::fs::write(&path, "kill_switch: true\n").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_freshcrab"))
        .args(["--config"])
        .arg(&path)
        .arg("hygiene")
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["projects"], serde_json::json!([]));
    assert!(report["generated_unix"].is_number());
}

#[test]
fn subcommand_config_beats_top_level_config() {
    // Precedence is subcommand over top-level: a kill-switch config
    // on the subcommand wins over a top-level config that fails to
    // load, and the reverse fails to load. The two runs prove which
    // config the hygiene run actually read.
    let dir = freshcrab::test_support::test_tmp_root();
    let kill = dir.join(format!(
        "freshcrab-kill-switch-sub-{}.yaml",
        std::process::id()
    ));
    let bad = dir.join(format!(
        "freshcrab-bad-config-sub-{}.yaml",
        std::process::id()
    ));
    std::fs::write(&kill, "kill_switch: true\n").unwrap();
    std::fs::write(&bad, "kill_switch: [unclosed\n").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_freshcrab"))
        .args(["--config"])
        .arg(&bad)
        .args(["hygiene", "--config"])
        .arg(&kill)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["projects"], serde_json::json!([]));
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_freshcrab"))
        .args(["--config"])
        .arg(&kill)
        .args(["hygiene", "--config"])
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let _ = std::fs::remove_file(&kill);
    let _ = std::fs::remove_file(&bad);
}

/// A partition with one due stale package and one due obsolete
/// repository, both first seen exactly a grace period ago.
fn due_partition() -> HygienePartition {
    let report = HygieneReport::new(
        1000,
        vec![ProjectHygiene {
            project: "home:alice".to_string(),
            obsolete_repositories: vec![ObsoleteRepository {
                project: "home:alice".to_string(),
                repository: "openSUSE_Leap_15.6".to_string(),
                path_project: "openSUSE:Leap:15.6".to_string(),
                path_repository: "standard".to_string(),
                reason: "path target gone".to_string(),
                total_paths: 1,
            }],
            long_broken_packages: vec![LongBrokenPackage {
                project: "home:alice".to_string(),
                package: "broken".to_string(),
                in_factory: false,
                failures: vec![RepoFailure {
                    repository: "openSUSE_Tumbleweed".to_string(),
                    codes: vec!["failed".to_string()],
                    last_success_unix: None,
                }],
            }],
            broken_packages: Vec::new(),
            dating_truncated: 0,
            partial_dating_truncated: 0,
            not_sustained_dating_truncated: 0,
        }],
    );
    let plan = plan_cleanup(&report, &[]);
    let now = 1_700_000_000;
    // The records carry the reasons the entries were notified
    // with: the partition only treats a record as due on the
    // same evidence.
    let mut first_seen = BTreeMap::new();
    first_seen.insert(
        "pkg:home:alice/broken".to_string(),
        HygieneFirstSeen {
            first_seen: now - CLEANUP_GRACE_SECS,
            notified_reason: "long-broken in openSUSE_Tumbleweed (failed) (no successful build in 90 days), never integrated"
                .to_string(),
            held_never_enforce: false,
        },
    );
    first_seen.insert(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HygieneFirstSeen {
            first_seen: now - CLEANUP_GRACE_SECS,
            notified_reason: "path target gone (path openSUSE:Leap:15.6/standard)".to_string(),
            held_never_enforce: false,
        },
    );
    partition_qualified(&plan, &first_seen, now)
}

/// The delete URL geectl builds for the hygiene delete: the
/// comment is URL-encoded per geectl's encoder (space `%20`,
/// `:` `%3A`, `,` `%2C`, `(` `%28`, `)` `%29`).
const DELETE_URL: &str = "https://api.opensuse.org/source/home:alice/broken?comment=freshcrab%20hygiene%3A%20long-broken%20package%2C%20never%20integrated%20%28no%20successful%20build%20in%2090%20days%29";

/// The whatdependson URL the delete-rdeps judge reads for one
/// repository cell, in the shape geectl builds it; the test
/// cans a response under that key.
fn rdeps_url_for(project: &str, repo: &str, arch: &str, package: &str) -> String {
    format!(
        "https://api.opensuse.org/build/{project}/{repo}/{arch}/_builddepinfo?view=revpkgnames&package={package}"
    )
}

/// The open-requests search URL geectl builds for the delete
/// pre-check. The executor owns the call, geectl owns the URL
/// shape, so the test asks geectl for the key to can under.
fn open_requests_url_for() -> String {
    let http = FakeHttpClient::new();
    let probe = obs_with_creds(&http);
    probe
        .package_requests_search_url("home:alice", "broken")
        .unwrap()
}

/// `home:alice` meta with the obsolete repository and one live
/// repository, for the removal test.
fn alice_meta() -> String {
    meta_xml(
        "home:alice",
        &[
            (
                "openSUSE_Leap_15.6",
                &["x86_64"][..],
                &[("openSUSE:Leap:15.6", "standard")][..],
            ),
            (
                "openSUSE_Tumbleweed",
                &["x86_64"][..],
                &[("openSUSE:Factory", "snapshot")][..],
            ),
        ],
    )
}

#[test]
fn execute_cleanup_deletes_due_packages_and_removes_due_repositories() {
    let partition = due_partition();
    let http = FakeHttpClient::new()
        .with(&open_requests_url_for(), &empty_collection())
        .with(
            &devel_package_search_url_for("home:alice", "broken"),
            &empty_collection(),
        )
        .with(DEVEL_PACKAGES_INDEX_URL, "broken\n")
        .with_delete(DELETE_URL, "<status code=\"ok\"/>")
        .with(&meta_url("home:alice"), &alice_meta())
        .with(
            &rdeps_url_for("home:alice", "openSUSE_Tumbleweed", "x86_64", "broken"),
            "<builddepinfo/>",
        )
        .with(
            &rdeps_url_for("home:alice", "openSUSE_Leap_15.6", "x86_64", "broken"),
            "<builddepinfo/>",
        )
        .with_put(&meta_url("home:alice"), "<status code=\"ok\"/>");
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::Live),
    );
    assert_eq!(report.deleted_packages, vec!["pkg:home:alice/broken"]);
    assert_eq!(
        report.removed_repositories,
        vec!["repo:home:alice/openSUSE_Leap_15.6"]
    );
    assert!(report.failures.is_empty());
    assert!(report.skipped_dry_run.is_empty());
    // The delete carries the hygiene comment and no force flag.
    assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
    // The rendered meta keeps the live repository and drops the
    // obsolete one.
    let puts = http.puts();
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].0, meta_url("home:alice"));
    assert!(puts[0].1.contains("openSUSE_Tumbleweed"));
    assert!(!puts[0].1.contains("openSUSE_Leap_15.6"));
}

#[test]
fn execute_cleanup_dry_run_makes_no_obs_calls() {
    let partition = due_partition();
    let http = FakeHttpClient::new();
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::DryRun),
    );
    assert_eq!(
        report.skipped_dry_run,
        vec![
            "pkg:home:alice/broken".to_string(),
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        ]
    );
    assert!(report.deleted_packages.is_empty());
    assert!(report.removed_repositories.is_empty());
    assert!(report.failures.is_empty());
    assert!(http.authed_gets().is_empty());
    assert!(http.deletes().is_empty());
    assert!(http.puts().is_empty());
}

#[test]
fn execute_cleanup_open_request_blocks_delete_but_not_removal() {
    let partition = due_partition();
    let http = FakeHttpClient::new()
        .with(
            &open_requests_url_for(),
            "<collection matches=\"1\"><request id=\"1398492\" /></collection>",
        )
        .with(&meta_url("home:alice"), &alice_meta())
        .with(
            &rdeps_url_for("home:alice", "openSUSE_Tumbleweed", "x86_64", "broken"),
            "<builddepinfo/>",
        )
        .with(
            &rdeps_url_for("home:alice", "openSUSE_Leap_15.6", "x86_64", "broken"),
            "<builddepinfo/>",
        )
        .with_put(&meta_url("home:alice"), "<status code=\"ok\"/>");
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::Live),
    );
    // The guard stands: no delete attempted, the failure names
    // the blocking request.
    assert!(report.deleted_packages.is_empty());
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].key, "pkg:home:alice/broken");
    assert!(report.failures[0].error.contains("1398492"));
    assert!(http.deletes().is_empty());
    // The repository removal still runs.
    assert_eq!(
        report.removed_repositories,
        vec!["repo:home:alice/openSUSE_Leap_15.6"]
    );
}

#[test]
fn execute_cleanup_records_failures_and_continues() {
    let partition = due_partition();
    // The package delete succeeds (rdeps clear); the repository
    // removal fails (no canned meta write).
    let http = FakeHttpClient::new()
        .with(&open_requests_url_for(), &empty_collection())
        .with(
            &devel_package_search_url_for("home:alice", "broken"),
            &empty_collection(),
        )
        .with(DEVEL_PACKAGES_INDEX_URL, "broken\n")
        .with(&meta_url("home:alice"), &alice_meta())
        .with(
            &rdeps_url_for("home:alice", "openSUSE_Tumbleweed", "x86_64", "broken"),
            "<builddepinfo/>",
        )
        .with(
            &rdeps_url_for("home:alice", "openSUSE_Leap_15.6", "x86_64", "broken"),
            "<builddepinfo/>",
        )
        .with_delete(DELETE_URL, "<status code=\"ok\"/>");
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::Live),
    );
    assert_eq!(report.deleted_packages, vec!["pkg:home:alice/broken"]);
    assert!(report.removed_repositories.is_empty());
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].key, "repo:home:alice/openSUSE_Leap_15.6");
}

#[test]
fn execute_cleanup_repo_project_gone_is_already_gone() {
    // The project was deleted under the sweep: the repository
    // removal 404s, and that is already-gone, not a failure —
    // the same already-gone path the package delete has, so the
    // sweep does not retry the removal as a failure every
    // trigger. The package delete does not run: the same 404
    // meta leaves its reverse dependencies unread, and Unknown
    // refuses the delete (fail-closed), recorded as a failure.
    let partition = due_partition();
    let http = FakeHttpClient::new()
        .with(&open_requests_url_for(), &empty_collection())
        .with(
            &devel_package_search_url_for("home:alice", "broken"),
            &empty_collection(),
        )
        .with(DEVEL_PACKAGES_INDEX_URL, "broken\n")
        .with_delete(DELETE_URL, "<status code=\"ok\"/>")
        .with_status(&meta_url("home:alice"), 404, "");
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::Live),
    );
    assert!(report.deleted_packages.is_empty());
    assert_eq!(
        report.already_gone,
        vec!["repo:home:alice/openSUSE_Leap_15.6"]
    );
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].key, "pkg:home:alice/broken");
    assert!(report.failures[0].error.contains("delete-rdeps"));
    assert!(report.removed_repositories.is_empty());
    assert!(http.puts().is_empty());
}

#[test]
fn execute_cleanup_read_failure_blocks_delete() {
    let partition = due_partition();
    // Nothing canned: the open-requests search fails before any
    // delete is attempted, and the meta read fails too.
    let http = FakeHttpClient::new();
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::Live),
    );
    assert_eq!(report.failures.len(), 2);
    assert!(report.deleted_packages.is_empty());
    assert!(report.removed_repositories.is_empty());
    assert!(http.deletes().is_empty());
    assert!(http.puts().is_empty());
}

#[test]
fn execute_cleanup_rdeps_dependent_blocks_delete_but_not_removal() {
    let partition = due_partition();
    let http = FakeHttpClient::new()
        .with(&meta_url("home:alice"), &alice_meta())
        .with(
            &rdeps_url_for("home:alice", "openSUSE_Leap_15.6", "x86_64", "broken"),
            "<builddepinfo/>",
        )
        .with(
            &rdeps_url_for("home:alice", "openSUSE_Tumbleweed", "x86_64", "broken"),
            "<builddepinfo><package name=\"consumer\"><pkgdep>broken</pkgdep></package></builddepinfo>",
        )
        .with_put(&meta_url("home:alice"), "<status code=\"ok\"/>");
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::Live),
    );
    assert!(report.deleted_packages.is_empty());
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].key, "pkg:home:alice/broken");
    assert!(report.failures[0].error.contains("consumer"));
    assert!(http.deletes().is_empty());
    // The repository removal still runs.
    assert_eq!(
        report.removed_repositories,
        vec!["repo:home:alice/openSUSE_Leap_15.6"]
    );
}

#[test]
fn execute_cleanup_home_standard_only_package_deletes_when_rdeps_clear() {
    // Hygiene can qualify a home package whose only repository
    // is `standard`; the delete judge must be able to prove
    // that cell instead of refusing every such cleanup.
    let partition = HygienePartition {
        due_packages: vec![QualifiedStale {
            project: "home:alice".to_string(),
            package: "broken".to_string(),
            in_factory: false,
            failures: Vec::new(),
        }],
        due_repositories: Vec::new(),
        newly_qualified: Vec::new(),
        stale_keys: Vec::new(),
    };
    let meta = meta_xml(
        "home:alice",
        &[(
            "standard",
            &["x86_64"][..],
            &[("openSUSE:Leap:15.6", "standard")][..],
        )],
    );
    let http = FakeHttpClient::new()
        .with(&open_requests_url_for(), &empty_collection())
        .with(
            &devel_package_search_url_for("home:alice", "broken"),
            &empty_collection(),
        )
        .with(DEVEL_PACKAGES_INDEX_URL, "broken\n")
        .with_delete(DELETE_URL, "<status code=\"ok\"/>")
        .with(&meta_url("home:alice"), &meta)
        .with(
            &rdeps_url_for("home:alice", "standard", "x86_64", "broken"),
            "<builddepinfo/>",
        );
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::Live),
    );
    assert_eq!(report.deleted_packages, vec!["pkg:home:alice/broken"]);
    assert!(report.failures.is_empty(), "{:?}", report.failures);
}

#[test]
fn execute_cleanup_reuses_project_meta_across_due_packages() {
    // Two due packages in one project: the project meta (and
    // its resolved rdeps cells) is read once for the sweep,
    // while the dependency read stays per package. Both are
    // blocked by a dependent, so no delete guard reads the
    // meta again and the count is the judge's alone.
    let due = |package: &str| QualifiedStale {
        project: "home:alice".to_string(),
        package: package.to_string(),
        in_factory: false,
        failures: Vec::new(),
    };
    let partition = HygienePartition {
        due_packages: vec![due("broken"), due("other")],
        due_repositories: Vec::new(),
        newly_qualified: Vec::new(),
        stale_keys: Vec::new(),
    };
    let mut http = FakeHttpClient::new().with(&meta_url("home:alice"), &alice_meta());
    for package in ["broken", "other"] {
        http = http
            .with(
                &rdeps_url_for("home:alice", "openSUSE_Leap_15.6", "x86_64", package),
                "<builddepinfo/>",
            )
            .with(
                &rdeps_url_for("home:alice", "openSUSE_Tumbleweed", "x86_64", package),
                &format!(
                    "<builddepinfo><package name=\"consumer\"><pkgdep>{package}</pkgdep></package></builddepinfo>"
                ),
            );
    }
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::Live),
    );
    assert!(report.deleted_packages.is_empty());
    assert_eq!(report.failures.len(), 2, "{:?}", report.failures);
    let gets = http.authed_gets();
    let meta_gets = gets
        .iter()
        .filter(|url| *url == &meta_url("home:alice"))
        .count();
    assert_eq!(meta_gets, 1, "meta fetched per package: {gets:?}");
    for package in ["broken", "other"] {
        let url = rdeps_url_for("home:alice", "openSUSE_Tumbleweed", "x86_64", package);
        assert_eq!(
            gets.iter().filter(|get| *get == &url).count(),
            1,
            "dependency read for {package} not exactly once: {gets:?}"
        );
    }
}

#[test]
fn execute_cleanup_judges_each_project_against_its_own_cells() {
    // Two due packages with the same name in two projects
    // whose metas carry different cells: each project is
    // judged against its own meta/cells — the resolved-cells
    // cache is per project, never shared across projects.
    // Both are blocked by a dependent in their own cell, so
    // no delete guard reads either meta again.
    let due = |project: &str| QualifiedStale {
        project: project.to_string(),
        package: "broken".to_string(),
        in_factory: false,
        failures: Vec::new(),
    };
    let partition = HygienePartition {
        due_packages: vec![due("home:alice"), due("home:bob")],
        due_repositories: Vec::new(),
        newly_qualified: Vec::new(),
        stale_keys: Vec::new(),
    };
    let alice_meta = meta_xml(
        "home:alice",
        &[(
            "standard",
            &["x86_64"][..],
            &[("openSUSE:Leap:15.6", "standard")][..],
        )],
    );
    let bob_meta = meta_xml(
        "home:bob",
        &[(
            "custom",
            &["aarch64"][..],
            &[("openSUSE:Factory", "snapshot")][..],
        )],
    );
    let http = FakeHttpClient::new()
        .with(&meta_url("home:alice"), &alice_meta)
        .with(&meta_url("home:bob"), &bob_meta)
        .with(
            &rdeps_url_for("home:alice", "standard", "x86_64", "broken"),
            "<builddepinfo><package name=\"consumer\"><pkgdep>broken</pkgdep></package></builddepinfo>",
        )
        .with(
            &rdeps_url_for("home:bob", "custom", "aarch64", "broken"),
            "<builddepinfo><package name=\"consumer\"><pkgdep>broken</pkgdep></package></builddepinfo>",
        );
    let obs = obs_with_creds(&http);
    let report = execute_cleanup(
        &obs,
        &partition,
        freshcrab::test_support::may_act(freshcrab::live_gate::LiveGate::Live),
    );
    assert!(report.deleted_packages.is_empty());
    assert!(http.deletes().is_empty());
    assert_eq!(report.failures.len(), 2, "{:?}", report.failures);
    assert_eq!(report.failures[0].key, "pkg:home:alice/broken");
    assert!(
        report.failures[0]
            .error
            .contains("consumer (standard/x86_64)"),
        "{}",
        report.failures[0].error
    );
    assert_eq!(report.failures[1].key, "pkg:home:bob/broken");
    assert!(
        report.failures[1]
            .error
            .contains("consumer (custom/aarch64)"),
        "{}",
        report.failures[1].error
    );
    let gets = http.authed_gets();
    for url in [
        meta_url("home:alice"),
        meta_url("home:bob"),
        rdeps_url_for("home:alice", "standard", "x86_64", "broken"),
        rdeps_url_for("home:bob", "custom", "aarch64", "broken"),
    ] {
        assert_eq!(
            gets.iter().filter(|get| *get == &url).count(),
            1,
            "{url} not read exactly once: {gets:?}"
        );
    }
}
