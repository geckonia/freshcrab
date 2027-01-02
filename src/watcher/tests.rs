use super::*;
use crate::http::FakeHttpClient;

fn watcher_with_http(http: &'static FakeHttpClient, dry_run: &'static DryRun) -> Watcher<'static> {
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    Watcher::new(http, FactoryClient::new(obs), None, dry_run)
}

/// An HTTP client whose GETs block until the test replies:
/// the parallel-read tests withhold every reply until all
/// eligible GETs are in flight, proving the reads really
/// run concurrently.
struct ControlledHttp(std::sync::mpsc::Sender<(String, std::sync::mpsc::SyncSender<String>)>);

impl HttpClient for ControlledHttp {
    fn for_parallel_gets(&self) -> Option<&(dyn HttpClient + Sync)> {
        Some(self)
    }

    fn get(&self, url: &str) -> Result<String, HttpError> {
        let (send, receive) = std::sync::mpsc::sync_channel(0);
        self.0.send((url.into(), send)).unwrap();
        Ok(receive.recv().unwrap())
    }

    fn post(&self, _: &str, _: &str, _: Option<(&str, &str)>) -> Result<String, HttpError> {
        unreachable!()
    }
}

fn controlled_http() -> (
    ControlledHttp,
    std::sync::mpsc::Receiver<(String, std::sync::mpsc::SyncSender<String>)>,
) {
    let (send, requests) = std::sync::mpsc::channel();
    (ControlledHttp(send), requests)
}

/// Source names of the first package's coverage, in
/// collector order.
fn source_names(coverage: &WatchCoverage) -> Vec<&str> {
    coverage.packages[0]
        .sources
        .iter()
        .map(|(name, _)| name.as_str())
        .collect()
}

/// One package through the parallel collectors with its
/// Source0 registry answering `registry_body` at
/// `registry_url`: Repology reports a multi-source 3.0,
/// Anitya nothing, Distrowatch nothing for this package.
/// All four reads are withheld until every one is in
/// flight, so the registry probe runs in
/// `collect_parallel`, occupying the PyPI slot.
fn parallel_source0_check(
    package: &str,
    spec: &str,
    registry_url: &str,
    registry_body: &str,
) -> (Vec<QueueEntry>, WatchCoverage) {
    let (http, requests) = controlled_http();
    let specs = FakeHttpClient::new().with(
        &crate::test_support::obs_file_url(
            geectl::obs::OBS_API_BASE,
            "openSUSE:Factory",
            package,
            &format!("{package}.spec"),
        ),
        spec,
    );
    let obs = crate::test_support::test_obs_client(&specs);
    let mut watcher = Watcher::new(&http, FactoryClient::new(&obs), None, live());
    watcher.repology = RepologyCollector::with_interval(&http, std::time::Duration::ZERO);
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut pending = (0..4)
                .map(|_| {
                    requests
                        .recv_timeout(std::time::Duration::from_secs(30))
                        .unwrap()
                })
                .collect::<Vec<_>>();
            pending.sort_by_key(|(url, _)| url.contains("repology.org"));
            for (url, reply) in pending {
                let body = if url.contains("repology.org") {
                    r#"[{"repo":"a","version":"3.0","status":"newest"},{"repo":"b","version":"3.0","status":"newest"}]"#
                } else if url.contains("release-monitoring.org") {
                    r#"{"items":[]}"#
                } else if url == registry_url {
                    registry_body
                } else {
                    assert!(url.contains("distrowatch.com"));
                    "<table><tr><td>bar</td><td>1.0</td></tr></table>"
                };
                reply.send(body.into()).unwrap();
            }
        });
        watcher.check_packages(&[package], &[])
    })
}

/// Canned collector responses for one Source0 package:
/// Repology reports a multi-source `repology_version`,
/// Anitya nothing, the Distrowatch table names only
/// `bar`, and the Factory spec is `spec`. Each test adds
/// its registry (and any forge) routes on top: those are
/// the variable under test and stay at the call site.
fn source0_http(package: &str, repology_version: &str, spec: &str) -> FakeHttpClient {
    FakeHttpClient::new()
        .with(
            &format!(
                "https://repology.org/api/v1/project/{}",
                crate::collectors::encode_path(package)
            ),
            &format!(
                "[{{\"repo\": \"fedora_41\", \"version\": \"{repology_version}\", \"status\": \"newest\"}}, {{\"repo\": \"debian_12\", \"version\": \"{repology_version}\", \"status\": \"newest\"}}]"
            ),
        )
        .with(
            &format!(
                "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                crate::collectors::encode_query(package)
            ),
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            &crate::test_support::obs_file_url(
                geectl::obs::OBS_API_BASE,
                "openSUSE:Factory",
                package,
                &format!("{package}.spec"),
            ),
            spec,
        )
}

use crate::test_support::live_static as live;

use crate::test_support::dry_static as dry;

#[test]
fn repology_state_dir_bare_queue_path_is_cwd() {
    // Parity between the one-shot and daemon watchers: a
    // bare `queue.json` keeps its Repology state beside it
    // (the working directory), never in-memory only.
    assert_eq!(
        repology_state_dir("queue.json"),
        Some(std::path::PathBuf::from(""))
    );
    assert_eq!(
        repology_state_dir("state/queue.json"),
        Some(std::path::PathBuf::from("state"))
    );
    assert_eq!(repology_state_dir("/"), None);
}

#[test]
fn repology_state_dir_mismatch_writes_neither_namespace() {
    // Live daemon flipped to dry by reload: the watcher is
    // rebuilt each cycle with the dry gate over the live
    // namespace. Repology state must stay read-only — no
    // shadow dir seeded, no live counter written — until
    // a restart opens the shadow namespace.
    let dir = crate::test_support::test_tempdir().unwrap();
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new()));
    let watcher =
        watcher_with_http(http, dry()).with_repology_state_dir(dir.path().to_path_buf(), false);
    drop(watcher);
    assert!(
        !dir.path().join("repology.dry-run").exists(),
        "mismatch must not seed shadow Repology state"
    );
    assert!(
        !dir.path().join("repology-limiter.json").exists(),
        "mismatch must not write the live counter"
    );
    // Matching shadow namespace seeds the shadow dir.
    let watcher =
        watcher_with_http(http, dry()).with_repology_state_dir(dir.path().to_path_buf(), true);
    drop(watcher);
    assert!(dir.path().join("repology.dry-run").is_dir());
}

#[test]
fn repology_shared_dump_mismatch_and_match() {
    // The daemon-cycle watcher shape: the shared dump
    // handle is warmed by the background prefetch and
    // cycle lookups stay deferred. A gate/namespace
    // mismatch answers from the warmed map read-only
    // and seeds no shadow state; matching shadow seeds
    // the shadow dir; the one-shot opt-in is the only
    // inline shape.
    use crate::collectors::repology::dump_for_state_dir;
    use crate::collectors::repology_dump::{DUMP_BASE_URL, DUMP_LATEST_FILE, DumpDownloadPolicy};
    let sql = "COPY repology.packages (repo, family, subrepo, name, effname, version, origversion, versionclass, maintainers, category, comment, homepage, licenses, downloads, flags, shadow, verfixed, flavors, extrafields) FROM stdin;\ndebian\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\nfedora\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\n\\.\n";
    let body = zstd::stream::encode_all(sql.as_bytes(), 3).unwrap();
    let dump_url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
    let api_url = "https://repology.org/api/v1/project/tmux";
    // Mismatch: dry gate over the live namespace.
    let dir = crate::test_support::test_tempdir().unwrap();
    let http: &'static FakeHttpClient = Box::leak(Box::new(
        FakeHttpClient::new()
            .with_status(api_url, 403, "forbidden")
            .with_bytes(&dump_url, 200, body.clone()),
    ));
    let shared = dump_for_state_dir(http, dir.path().to_path_buf(), false);
    shared.prefetch().unwrap();
    let watcher = watcher_with_http(http, dry()).with_repology_shared_dump(
        dir.path().to_path_buf(),
        false,
        &shared,
    );
    assert_eq!(
        watcher.repology_download_policy(),
        DumpDownloadPolicy::Deferred
    );
    assert_eq!(
        watcher
            .repology
            .latest_version("tmux")
            .unwrap()
            .candidate()
            .unwrap()
            .version,
        "3.8a"
    );
    assert!(
        !dir.path().join("repology.dry-run").exists(),
        "mismatch must not seed shadow Repology state"
    );
    // Matching shadow namespace seeds the shadow dir
    // and answers from the warmed shadow map.
    let dir = crate::test_support::test_tempdir().unwrap();
    let http: &'static FakeHttpClient = Box::leak(Box::new(
        FakeHttpClient::new()
            .with_status(api_url, 403, "forbidden")
            .with_bytes(&dump_url, 200, body.clone()),
    ));
    let shared = dump_for_state_dir(http, dir.path().to_path_buf(), true);
    shared.prefetch().unwrap();
    let watcher = watcher_with_http(http, dry()).with_repology_shared_dump(
        dir.path().to_path_buf(),
        true,
        &shared,
    );
    assert_eq!(
        watcher.repology_download_policy(),
        DumpDownloadPolicy::Deferred
    );
    assert!(dir.path().join("repology.dry-run").is_dir());
    assert_eq!(
        watcher
            .repology
            .latest_version("tmux")
            .unwrap()
            .candidate()
            .unwrap()
            .version,
        "3.8a"
    );
    // The one-shot opt-in flips only this watcher to
    // inline; a fresh daemon-shape watcher stays
    // deferred.
    let watcher = watcher_with_http(http, live()).allow_inline_repology_download();
    assert_eq!(
        watcher.repology_download_policy(),
        DumpDownloadPolicy::Inline
    );
}

#[test]
fn parallel_reads_are_package_bounded_and_keep_priority() {
    use std::time::Duration;
    let (http, requests) = controlled_http();
    let mut specs = FakeHttpClient::new();
    for name in ["python-foo", "bar"] {
        specs = specs.with(
            &crate::test_support::obs_file_url(
                geectl::obs::OBS_API_BASE,
                "openSUSE:Factory",
                name,
                &format!("{name}.spec"),
            ),
            "Version: 1\n",
        );
    }
    let obs = crate::test_support::test_obs_client(&specs);
    let mut watcher = Watcher::new(&http, FactoryClient::new(&obs), None, live());
    watcher.repology = RepologyCollector::with_interval(&http, Duration::ZERO);
    let (entries, coverage) = std::thread::scope(|scope| {
        scope.spawn(move || {
            // Withhold all replies until every eligible GET is in flight.
            // The timeout only breaks deadlock on a serial regression.
            for (name, count) in [("python-foo", 4), ("bar", 2)] {
                let mut pending = (0..count)
                    .map(|_| requests.recv_timeout(Duration::from_secs(30)).unwrap())
                    .collect::<Vec<_>>();
                pending.sort_by_key(|(url, _)| url.contains("repology.org"));
                for (url, reply) in pending {
                    let body = if url.contains("repology.org") {
                        assert!(url.ends_with(name));
                        r#"[{"repo":"a","version":"2","status":"newest"},{"repo":"b","version":"2","status":"newest"}]"#
                    } else if url.contains("release-monitoring.org") {
                        assert!(url.contains(&format!("?name={name}&items_per_page=250")));
                        &format!(r#"{{"items":[{{"name":"{name}","stable_versions":["3"]}}]}}"#)
                    } else if url == "https://pypi.org/pypi/foo/json" {
                        assert_eq!(name, "python-foo");
                        r#"{"info":{"name":"foo","version":"3"}}"#
                    } else {
                        assert!(url.contains("distrowatch.com"));
                        assert_eq!(name, "python-foo");
                        "<table><tr><td>bar</td><td>2</td></tr></table>"
                    };
                    reply.send(body.into()).unwrap();
                }
            }
        });
        watcher.check_packages(&["python-foo", "bar"], &[])
    });
    assert_eq!(entries.len(), 2);
    // python-foo: Anitya and PyPI agree on the newer 3, which
    // confirms ahead of Repology's older multi-source 2. bar:
    // Anitya's lone 3 does not confirm, so Repology's 2 queues.
    assert_eq!(entries[0].source, "anitya");
    assert_eq!(entries[0].upstream_version, "3");
    assert_eq!(entries[1].source, "repology");
    assert_eq!(entries[1].upstream_version, "2");
    assert!(coverage.warnings.is_empty());
    let sources = |i: usize| {
        coverage.packages[i]
            .sources
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(sources(0), ["repology", "anitya", "pypi", "distrowatch"]);
    assert_eq!(sources(1), ["repology", "anitya", "distrowatch"]);
}

#[test]
fn parallel_reads_cover_source0_registry() {
    // The production path: the real client returns `Some` from
    // `for_parallel_gets`, so the registry probe must work in
    // `collect_parallel` too — the registry occupying the PyPI
    // slot, queried by the URL name, deciding the candidate.
    let (entries, coverage) = parallel_source0_check(
        "python3-requests",
        "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n",
        "https://pypi.org/pypi/requests/json",
        r#"{"info":{"name":"requests","version":"2.0"}}"#,
    );
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0");
    assert_eq!(entries[0].source, "pypi");
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    assert!(coverage.warnings.is_empty());
    assert_eq!(
        source_names(&coverage),
        ["repology", "anitya", "pypi", "distrowatch"]
    );
}

#[test]
fn parallel_reads_cover_source0_npm_registry() {
    // Same production path as the PyPI arm, through npm: the
    // Source0 registry occupies the PyPI slot, queried by the
    // URL name, deciding the candidate — a swapped npm arm
    // (probing PyPI for an npm name) must fail here, not
    // silently fall back to forge tags in production.
    let (entries, coverage) = parallel_source0_check(
        "nodejs-foo",
        "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n",
        "https://registry.npmjs.org/foo",
        r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
    );
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0.0");
    assert_eq!(entries[0].source, "npm");
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    assert!(coverage.warnings.is_empty());
    assert_eq!(
        source_names(&coverage),
        ["repology", "anitya", "npm", "distrowatch"]
    );
}

#[test]
fn prerelease_only_npm_registry_vetoes_repology_candidate() {
    // A successful npm response containing only prereleases
    // returns Ok(None),
    // exactly like HTTP 404 - both become NotFound and fall
    // through to confirmed_candidate, so a newer multi-source
    // Repology version queues even though Source0 has no stable
    // release to download. The deciding registry answering
    // present-but-no-stable must veto the fallback.
    let (entries, coverage) = parallel_source0_check(
        "nodejs-foo",
        "Name: nodejs-foo\nVersion: 1.0\nURL: https://example.com/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n",
        "https://registry.npmjs.org/foo",
        r#"{"name": "foo", "dist-tags": {"latest": "3.0.0-beta.1"}, "versions": {"3.0.0-beta.1": {}}, "time": {"3.0.0-beta.1": "2024-06-01T00:00:00Z"}}"#,
    );
    assert!(
        entries.is_empty(),
        "prerelease-only npm registry must veto the Repology candidate, got: {entries:?}"
    );
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    assert!(coverage.warnings.is_empty());
    // The suppression is named, never silent: the Registry note
    // says which candidate the registry's answer blocked.
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Registry);
    assert_eq!(coverage.notes[0].package, "nodejs-foo");
    assert!(
        coverage.notes[0].reason.contains("npm") && coverage.notes[0].reason.contains("3.0"),
        "unexpected note reason: {}",
        coverage.notes[0].reason
    );
    assert_eq!(
        source_names(&coverage),
        ["repology", "anitya", "npm", "distrowatch"]
    );
}

#[test]
fn npm_404_still_falls_back_to_repology_candidate() {
    // The real 404 keeps its meaning: the registry says "no
    // such package there", so the normal confirmation flow runs
    // and a newer multi-source Repology version queues. Only
    // present-but-no-stable vetoes.
    let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://example.com/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n")
        .with_status("https://registry.npmjs.org/foo", 404, "not found");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher.check_package("nodejs-foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "3.0");
    assert_eq!(entry.source, "repology");
}

#[test]
fn nostable_veto_without_other_ok_is_complete_not_partial() {
    // The NoStable veto determines the package even when no
    // other source returns a version: the authority answered
    // that there is no stable release, so there is nothing to
    // queue and nothing unknown — the sweep reads Complete,
    // never Partial with the package undetermined.
    let http = FakeHttpClient::new()
        .with_status(
            "https://repology.org/api/v1/project/nodejs-foo",
            404,
            "not found",
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=nodejs-foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://registry.npmjs.org/foo",
            r#"{"name": "foo", "dist-tags": {"latest": "3.0.0-beta.1"}, "versions": {"3.0.0-beta.1": {}}, "time": {"3.0.0-beta.1": "2024-06-01T00:00:00Z"}}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/nodejs-foo/nodejs-foo.spec",
            "Name: nodejs-foo\nVersion: 1.0\nURL: https://example.com/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["nodejs-foo"], &[]);
    assert!(entries.is_empty());
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    assert!(coverage.warnings.is_empty());
    assert!(coverage.notes.is_empty());
}

#[test]
fn prerelease_only_pypi_registry_vetoes_repology_candidate() {
    // Sibling of the npm finding, through PyPI: a prerelease-only
    // release set is present-but-no-stable, so the deciding
    // registry vetoes the newer multi-source Repology candidate.
    let (entries, coverage) = parallel_source0_check(
        "python3-requests",
        "Name: python3-requests\nVersion: 1.9\nURL: https://example.com/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n",
        "https://pypi.org/pypi/requests/json",
        r#"{"info": {"name": "requests", "version": "2.0rc1"}, "releases": {"2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]}}"#,
    );
    assert!(
        entries.is_empty(),
        "prerelease-only PyPI registry must veto the Repology candidate, got: {entries:?}"
    );
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    assert!(coverage.warnings.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Registry);
    assert!(
        coverage.notes[0].reason.contains("pypi") && coverage.notes[0].reason.contains("3.0"),
        "unexpected note reason: {}",
        coverage.notes[0].reason
    );
    assert_eq!(
        source_names(&coverage),
        ["repology", "anitya", "pypi", "distrowatch"]
    );
}

#[test]
fn prerelease_only_crates_registry_vetoes_repology_candidate() {
    // Sibling of the npm finding, through crates.io: a
    // prerelease-only crate is present-but-no-stable, so the
    // deciding registry vetoes the newer multi-source Repology
    // candidate.
    let (entries, coverage) = parallel_source0_check(
        "foo",
        "Name: foo\nVersion: 1.0.0\nURL: https://example.com/foo\nSource0: https://static.crates.io/crates/foo/foo-1.0.0.crate\n",
        "https://index.crates.io/3/f/foo",
        r#"{"name":"foo","vers":"3.0.0-beta.1","yanked":false,"pubtime":"2024-06-01T00:00:00Z"}"#,
    );
    assert!(
        entries.is_empty(),
        "prerelease-only crates.io registry must veto the Repology candidate, got: {entries:?}"
    );
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    assert!(coverage.warnings.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Registry);
    assert!(
        coverage.notes[0].reason.contains("crates") && coverage.notes[0].reason.contains("3.0"),
        "unexpected note reason: {}",
        coverage.notes[0].reason
    );
    assert_eq!(
        source_names(&coverage),
        ["repology", "anitya", "crates", "distrowatch"]
    );
}

#[test]
fn parallel_reads_cover_source0_crates_registry() {
    // Same production path as the PyPI arm, through crates.io:
    // the Source0 registry occupies the PyPI slot, queried by
    // the URL name, deciding the candidate.
    let (entries, coverage) = parallel_source0_check(
        "foo",
        "Name: foo\nVersion: 1.0.0\nURL: https://github.com/owner/foo\nSource0: https://static.crates.io/crates/foo/foo-1.0.0.crate\n",
        "https://index.crates.io/3/f/foo",
        "{\"name\":\"foo\",\"vers\":\"1.0.0\",\"yanked\":false,\"pubtime\":\"2022-01-01T00:00:00Z\"}\n{\"name\":\"foo\",\"vers\":\"2.0.0\",\"yanked\":false,\"pubtime\":\"2024-01-15T10:30:00Z\"}",
    );
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0.0");
    assert_eq!(entries[0].source, "crates");
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    assert!(coverage.warnings.is_empty());
    assert_eq!(
        source_names(&coverage),
        ["repology", "anitya", "crates", "distrowatch"]
    );
}

#[test]
fn parallel_forge_registry_reads_as_miss_not_panic() {
    // A code forge passed as the registry (a caller mistake, not
    // a real resolution) must degrade to a miss: the sweep keeps
    // going, and the prefix PyPI collector runs instead.
    use std::time::Duration;
    let http = FakeHttpClient::new();
    let repology = RepologyCollector::with_interval(&http, Duration::ZERO);
    let sweep = DistrowatchSweep::default();
    let forge = Forge::GitHub {
        owner: "owner".to_string(),
        repo: "foo".to_string(),
    };
    let (candidates, outcomes) =
        collect_parallel(&http, &repology, "python-foo", &sweep, Some(&forge));
    assert!(candidates.is_empty());
    // The forge is filtered out before spawning: no registry
    // outcome at all, and the prefix PyPI collector runs
    // instead, as in the sequential path.
    let names = outcomes
        .iter()
        .map(|outcome| outcome.name)
        .collect::<Vec<_>>();
    assert_eq!(names, ["repology", "anitya", "pypi", "distrowatch"]);
}

#[test]
fn parallel_collector_panic_degrades_to_lost() {
    // A collector worker panicking on a garbage answer is
    // a lost source, not a dead daemon: the other
    // collectors still answer and the outcome reads Lost.
    struct Panicking;
    impl HttpClient for Panicking {
        fn get(&self, url: &str) -> Result<String, HttpError> {
            if url.contains("release-monitoring.org") {
                panic!("garbage answer");
            }
            Err(HttpError::Other("down".to_string()))
        }
        fn post(&self, _: &str, _: &str, _: Option<(&str, &str)>) -> Result<String, HttpError> {
            unreachable!()
        }
    }
    let http = Panicking;
    let repology = RepologyCollector::with_interval(&http, std::time::Duration::ZERO);
    let sweep = DistrowatchSweep::default();
    let (candidates, outcomes) = collect_parallel(&http, &repology, "foo", &sweep, None);
    assert!(candidates.is_empty());
    let anitya = outcomes
        .iter()
        .find(|outcome| outcome.name == "anitya")
        .expect("anitya outcome");
    assert!(
        matches!(anitya.read, crate::collectors::CollectorRead::Lost(_)),
        "anitya read as {:?}, not Lost",
        anitya.read
    );
}

#[test]
fn join_probe_panicking_worker_reads_lost() {
    // The join arm itself, past `probe`'s own catch: a
    // worker panicking outside the probe still degrades
    // to that collector lost, under its own name.
    let (name, result) = std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .spawn_scoped(scope, || -> Probe { panic!("outside the probe") })
            .ok();
        join_probe("npm", worker, || ("npm", Ok(VersionOutcome::NotFound)))
    });
    assert_eq!(name, "npm");
    assert!(matches!(result, Err(HttpError::Other(_))));
}

#[test]
fn check_package_behind_is_queued() {
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(entry.package, "foo");
    assert_eq!(entry.factory_version, "1.9");
    assert_eq!(entry.upstream_version, "2.0");
}

#[test]
fn check_package_missing_spec_is_obs_not_found() {
    let http = FakeHttpClient::new().with_status(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
        404,
        "not found",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let err = watcher.check_package("foo").unwrap_err();
    assert!(matches!(
        err,
        WatchError::Obs(ref e) if e.kind() == geectl::error::ErrorKind::NotFound
    ));
}

#[test]
fn check_package_plus_name_is_queued() {
    // A `+` in the package name exercises the URL-encoding seam:
    // the collectors keep `+` raw (repology path) or encode it as
    // a query value (Anitya), while geectl percent-encodes it in
    // the spec path segment.
    let http = source0_http("libdbus-c++", "2.0", "Name: libdbus-c++\nVersion: 1.9\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher.check_package("libdbus-c++").unwrap().entry.unwrap();
    assert_eq!(entry.package, "libdbus-c++");
    assert_eq!(entry.factory_version, "1.9");
    assert_eq!(entry.upstream_version, "2.0");
}

#[test]
fn check_package_up_to_date_is_not_queued() {
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 2.0\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    assert!(watcher.check_package("foo").unwrap().entry.is_none());
}

#[test]
fn check_package_distrowatch_only_is_not_queued() {
    // Distrowatch alone (not multi-source, no second collector, no
    // upstream check) stays unconfirmed.
    let http = FakeHttpClient::new()
        .with("https://repology.org/api/v1/project/foo", "[]")
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>foo</td><td>2.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    assert!(watcher.check_package("foo").unwrap().entry.is_none());
}

#[test]
fn check_package_tilde_prerelease_is_not_newer() {
    let http = source0_http("foo", "1.0~rc1", "Name: foo\nVersion: 1.0\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    assert!(watcher.check_package("foo").unwrap().entry.is_none());
}

#[test]
fn dry_run_prints_would_queue_plan_with_source() {
    // In dry-run the watcher still polls the collectors and prints
    // exactly what it WOULD queue (package, versions, source).
    let dry_run = dry();
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, dry_run);
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(entry.source, "repology");
    assert_eq!(
        dry_run.plan(),
        vec!["[dry-run] would queue: foo 1.9 -> 2.0 (source: repology)"]
    );
}

#[test]
fn live_mode_records_no_plan() {
    let dry_run = live();
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, dry_run);
    assert!(watcher.check_package("foo").unwrap().entry.is_some());
    assert!(dry_run.plan().is_empty());
}

#[test]
fn check_package_entry_carries_factory_target_and_routine_kind() {
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(entry.target, Target::Factory);
    assert_eq!(entry.kind, UpdateKind::Routine);
}

/// A policy that always says an update is needed.
struct AlwaysUpdate;

impl UpdatePolicy for AlwaysUpdate {
    fn needs_update(&self, _current: &str, _candidate: &str) -> bool {
        true
    }
}

/// A policy that reports no update needed.
struct NeverUpdate;

impl UpdatePolicy for NeverUpdate {
    fn needs_update(&self, _current: &str, _candidate: &str) -> bool {
        false
    }
}

fn watcher_with_policy(
    http: &'static FakeHttpClient,
    dry_run: &'static DryRun,
    policy: Box<dyn UpdatePolicy + 'static>,
) -> Watcher<'static> {
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    Watcher::new(http, FactoryClient::new(obs), None, dry_run).with_policy(policy)
}

#[test]
fn custom_policy_is_honoured() {
    // An up-to-date package is queued when the policy says so, and
    // a behind package stays out of the queue when the policy says otherwise:
    // the version comparison is behind the policy hook.
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 2.0\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_policy(http, live(), Box::new(AlwaysUpdate));
    assert!(watcher.check_package("foo").unwrap().entry.is_some());
    let watcher = watcher_with_policy(http, live(), Box::new(NeverUpdate));
    assert!(watcher.check_package("foo").unwrap().entry.is_none());
}

#[test]
fn leap_target_produces_security_entry_for_unfixed_cve() {
    let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
            "- Update to 1.9.\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        }]);
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(
        entry.target,
        Target::Leap {
            version: "16.0".to_string()
        }
    );
    assert_eq!(entry.kind, UpdateKind::Security);
    assert_eq!(entry.factory_version, "1.9");
    assert_eq!(entry.upstream_version, "2.0");
    assert_eq!(entry.cves, vec!["CVE-2026-12345".to_string()]);
}

#[test]
fn multi_target_sweep_checks_each_target() {
    // Factory beside two Leap releases: one sweep checks
    // the package once per target and produces the routine
    // Factory entry plus a security entry per Leap release.
    let http = leap_http(Some("- Update to 1.9.\n"))
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.1/foo/foo.spec",
            "Name: foo\nVersion: 1.8\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.1/foo/foo.changes",
            "- Update to 1.8.\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let leap16 = Target::Leap {
        version: "16.0".to_string(),
    };
    let leap161 = Target::Leap {
        version: "16.1".to_string(),
    };
    let watcher = watcher_with_http(http, live())
        .with_targets(vec![Target::Factory, leap16.clone(), leap161.clone()])
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        }]);
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 3, "{entries:?}");
    let by_target = |target: &Target| {
        entries
            .iter()
            .find(|entry| &entry.target == target)
            .unwrap_or_else(|| panic!("no entry for {target}: {entries:?}"))
    };
    assert_eq!(by_target(&Target::Factory).kind, UpdateKind::Routine);
    assert!(by_target(&Target::Factory).cves.is_empty());
    for target in [&leap16, &leap161] {
        assert_eq!(by_target(target).kind, UpdateKind::Security);
        assert_eq!(by_target(target).cves, vec!["CVE-2026-12345".to_string()]);
    }
    assert_eq!(coverage.checked, 3);
    let covered: Vec<&Target> = coverage.packages.iter().map(|p| &p.target).collect();
    assert_eq!(covered, vec![&Target::Factory, &leap16, &leap161]);
}

#[test]
fn leap_target_not_maintained_fails_loudly() {
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live()).with_target(Target::Leap {
        version: "15.5".to_string(),
    });
    let err = watcher.check_package("foo").unwrap_err();
    assert!(matches!(err, WatchError::LeapNotMaintained));
}

fn leap_http(changes: Option<&str>) -> FakeHttpClient {
    let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        );
    match changes {
        Some(changes) => http.with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
            changes,
        ),
        None => http.with_status(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
            404,
            "not found",
        ),
    }
}

fn leap_watcher(http: &'static FakeHttpClient) -> Watcher<'static> {
    watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        }])
}

#[test]
fn leap_only_cve_queues_without_newer_upstream() {
    // A Leap-only CVE: no newer upstream release exists (the
    // collectors agree the shipped version is current), and
    // Factory has no entry for it. The operator-listed CVE
    // absent from the Leap changelog is the work: a security
    // entry at the shipped version, for a backport.
    let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "1.9", "status": "newest"}, {"repo": "debian_12", "version": "1.9", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
            "- Update to 1.9.\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let entry = leap_watcher(http)
        .check_package("foo")
        .unwrap()
        .entry
        .unwrap();
    assert_eq!(entry.kind, UpdateKind::Security);
    assert_eq!(entry.factory_version, "1.9");
    assert_eq!(entry.upstream_version, "1.9");
    assert_eq!(entry.source, "leap-cves");
    assert_eq!(entry.cves, vec!["CVE-2026-12345".to_string()]);
    assert!(!entry.embargoed);
}

/// A live-shaped CSAF document corroborating foo on
/// Leap 16.0 for CVE-2026-12345.
fn csaf_document() -> &'static str {
    r#"{"document": {"category": "csaf_vex", "csaf_version": "2.0"},
  "product_tree": {"relationships": [
{"category": "default_component_of",
 "full_product_name": {"name": "foo as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:foo"},
 "product_reference": "foo",
 "relates_to_product_reference": "openSUSE Leap 16.0"}]},
  "vulnerabilities": [{"cve": "CVE-2026-12345",
"product_status": {"known_affected": ["openSUSE Leap 16.0:foo"]}}]}"#
}

#[test]
fn leap_public_cve_csaf_corroboration_rides_the_check() {
    // The listed public CVE absent from the changelog is
    // corroborated per-CVE against CSAF: exact Leap 16.0
    // product/package known_affected rides the check as
    // evidence beside the queued entry.
    let http = leap_http(Some("- Update to 1.9.\n")).with(
        "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-12345.json",
        csaf_document(),
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let check = leap_watcher(http).check_package("foo").unwrap();
    assert!(check.entry.is_some());
    assert_eq!(check.csaf.len(), 1, "{:?}", check.csaf);
    assert_eq!(check.csaf[0].package, "foo");
    assert_eq!(check.csaf[0].leap_version, "16.0");
    assert_eq!(check.csaf[0].cve, "CVE-2026-12345");
    assert_eq!(
        check.csaf[0].verdict,
        crate::collectors::suse_cve::CsafVerdict::Corroborated(
            crate::collectors::suse_cve::CsafStatus::KnownAffected
        )
    );
}

#[test]
fn leap_156_target_refused_before_csaf_check() {
    // Leap 15.6 is end-of-life: the target refuses before
    // any check reads run, so no CSAF document is fetched
    // for it. The CSAF product mapping itself still
    // corroborates a 15.6 product name (collectors).
    let http = leap_http(Some("- Update to 1.9.\n"));
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let err = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "15.6".to_string(),
        })
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        }])
        .check_package("foo")
        .unwrap_err();
    assert!(matches!(err, WatchError::LeapNotMaintained));
    assert!(http.gets().is_empty(), "{:?}", http.gets());
}

#[test]
fn leap_public_cve_uncorroborated_still_queues() {
    // No CSAF document for the listed CVE: uncorroborated
    // evidence, and the operator listing still queues —
    // corroboration never suppresses Leap work.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
    let check = leap_watcher(http).check_package("foo").unwrap();
    assert!(check.entry.is_some());
    assert_eq!(check.csaf.len(), 1, "{:?}", check.csaf);
    assert!(
        matches!(
            &check.csaf[0].verdict,
            crate::collectors::suse_cve::CsafVerdict::Uncorroborated(_)
        ),
        "{:?}",
        check.csaf
    );
}

/// The maintained-set fixture for Leap 16.0, in the
/// live shape in miniature: the Leap project meta names
/// its scmsync repo and one Backports component in the
/// `standard` paths, each component repo tree holds one
/// submodule entry per maintained package.
fn with_maintained_set(
    http: FakeHttpClient,
    leap_packages: &[&str],
    component_packages: &[&str],
) -> FakeHttpClient {
    const HEAD: &str = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
    let tree = |packages: &[&str]| {
        let entries: Vec<String> = packages
            .iter()
            .map(|package| {
                format!(
                    r#"{{"path": "{package}", "mode": "160000", "type": "commit", "size": 0, "sha": "{HEAD}"}}"#
                )
            })
            .collect();
        format!(
            r#"{{"sha": "{HEAD}", "tree": [{}], "truncated": false, "total_count": {}}}"#,
            entries.join(","),
            entries.len()
        )
    };
    let branch = |name: &str| {
        format!(
            r#"{{"name": "{name}", "commit": {{"id": "{HEAD}", "message": "head"}}, "protected": true}}"#
        )
    };
    http.with(
        "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta",
        "<project name=\"openSUSE:Leap:16.0\">\
         <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync>\
         <repository name=\"standard\"><arch>x86_64</arch>\
         <path project=\"openSUSE:Backports:SLE-16.0\" repository=\"standard\"/>\
         </repository></project>",
    )
    .with(
        "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/_meta",
        "<project name=\"openSUSE:Backports:SLE-16.0\">\
         <scmsync>https://src.opensuse.org/products/PackageHub#leap-16.0</scmsync>\
         </project>",
    )
    .with(
        "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/branches/leap-16.0",
        &branch("leap-16.0"),
    )
    .with(
        "https://src.opensuse.org/api/v1/repos/products/PackageHub/branches/leap-16.0",
        &branch("leap-16.0"),
    )
    .with(
        &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
        &tree(leap_packages),
    )
    .with(
        &format!("https://src.opensuse.org/api/v1/repos/products/PackageHub/git/trees/{HEAD}"),
        &tree(component_packages),
    )
}

/// The Gitea client the maintained-set read reads trees
/// through, over the same fake HTTP layer.
fn leap_gitea(http: &'static FakeHttpClient) -> geectl::gitea::GiteaClient<'static> {
    geectl::gitea::GiteaClient::new(
        http,
        geectl::auth::Credentials::Bearer {
            token: "test-token".to_string().into(),
        },
    )
    .unwrap()
}

#[test]
fn leap_maintained_scope_testing_only_and_sweep_bounds() {
    // Testing mode: the maintained set is read through
    // the leaf and judged against the sweep. The
    // maintained package outside the sweep (extra) is
    // never checked on the sweep-list bound; the sweep
    // package outside the set (missing) is named.
    let http = with_maintained_set(
        leap_http(Some("- Update to 1.9.\n")),
        &["foo"],
        &["bar", "extra"],
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo", "missing"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].package, "foo");
    assert!(
        http.authed_gets().iter().all(|url| !url.contains("extra/")),
        "{:?}",
        http.authed_gets()
    );
    assert_eq!(
        coverage.maintained_scope.len(),
        1,
        "{:?}",
        coverage.maintained_scope
    );
    let scope = &coverage.maintained_scope[0];
    assert_eq!(scope.maintained_packages, Some(3));
    assert_eq!(scope.components, 2);
    assert_eq!(scope.sweep_packages, 2);
    assert_eq!(scope.sweep_in_maintained, 1);
    assert_eq!(scope.sweep_not_maintained, vec!["missing".to_string()]);
    assert_eq!(scope.leap_cve_packages, 1);
    assert_eq!(scope.leap_cve_packages_in_maintained, 1);
    assert_eq!(scope.error, None);
    // The CSAF evidence rides the coverage too.
    assert_eq!(coverage.csaf.len(), 1, "{:?}", coverage.csaf);
}

#[test]
fn leap_component_package_reads_component_project() {
    // A maintained package recorded only in the
    // Backports component does not exist in the Leap
    // project: the spec and changelog read from the
    // component, and the unfixed listed CVE queues.
    // The Leap-project spec read never happens.
    let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["bar"], &["foo"])
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
            "- Update to 1.9.\n",
        )
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            404,
            "not found",
        )
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
            404,
            "not found",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].factory_version, "1.9");
    assert_eq!(entries[0].cves, vec!["CVE-2026-12345".to_string()]);
    assert!(
        http.authed_gets()
            .iter()
            .all(|url| !url.contains("openSUSE:Leap:16.0/foo/")),
        "{:?}",
        http.authed_gets()
    );
    assert_eq!(coverage.maintained_scope[0].error, None);
}

#[test]
fn leap_multi_component_changelog_must_name_cve_everywhere() {
    // Recorded in both components: one changelog naming
    // the CVE leaves the other component's copy
    // unfixed, so the entry queues; both naming it is
    // the landed backport and queues nothing.
    let build = |leap_changes: &str, component_changes: &str| {
        let http = with_maintained_set(leap_http(Some(leap_changes)), &["foo"], &["foo"])
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
                component_changes,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        leap_watcher(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)))
    };
    let (entries, _) =
        build("- Fix CVE-2026-12345.\n", "- Update to 1.9.\n").check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    let (entries, coverage) =
        build("- Fix CVE-2026-12345.\n", "- Fix CVE-2026-12345.\n").check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.reason.contains("backport landed")),
        "{:?}",
        coverage.notes
    );
}

#[test]
fn leap_second_component_local_snapshot_reads_its_service() {
    // Only the second component (the Leap project,
    // after Backports in the sorted read order) carries
    // a local snapshot: its spec names no upstream, so
    // the `_service` obs_scm URL in that same component
    // is the fallback and wires the forge date veto.
    // The first component has no `Source0:` at all, so
    // its `_service` is never read — eligibility is
    // per component, and the service tried is the
    // eligible component's own.
    let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["foo"])
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
            "- Update to 1.9.\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\nSource0: foo-1.9.tar.gz\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/_service",
            "<services><service name=\"obs_scm\"><param name=\"url\">https://github.com/owner/foo.git</param></service></services>",
        )
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    // The date veto on the service-resolved forge
    // suppresses the 2.0 candidate, so the Leap-only
    // entry queues at the shipped version instead.
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].upstream_version, "1.9", "{entries:?}");
    assert_eq!(entries[0].cves, vec!["CVE-2026-12345".to_string()]);
    assert!(coverage.failed.is_empty(), "{coverage:?}");
    let gets = http.authed_gets();
    assert!(
        gets.iter()
            .any(|url| url == "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/_service"),
        "{gets:?}"
    );
    assert!(
        gets.iter()
            .all(|url| !url.contains("Backports:SLE-16.0/foo/_service")),
        "{gets:?}"
    );
}

#[test]
fn leap_component_version_mismatch_fails_closed() {
    // Components shipping different versions leave the
    // shipped copy unjudgeable: no entry, the package
    // records failed, and the warning carries neither
    // the package's versions nor a guessed verdict.
    let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["foo"])
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.8\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
            "- Update to 1.8.\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(coverage.failed, vec!["foo".to_string()]);
}

#[test]
fn leap_component_single_check_reads_component_project() {
    // The single-package check in testing mode spends
    // the maintained read and reads the component, like
    // the sweep: a Backports-only package queues
    // instead of 404ing in the Leap project.
    let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["bar"], &["foo"])
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
            "- Update to 1.9.\n",
        )
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            404,
            "not found",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let check = watcher.check_package("foo").unwrap();
    assert!(check.entry.is_some(), "{check:?}");
}

#[test]
fn leap_component_versionless_in_one_component_refuses() {
    // One component's spec carries no parseable
    // version, the other's does: which copy ships is
    // unjudgeable, so the check refuses fail-closed
    // instead of trusting the parseable copy.
    let http = with_maintained_set(leap_http(Some("- Update.\n")), &["foo"], &["foo"])
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nVersion: %{version}\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
            "- Update to 1.9.\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(coverage.failed, vec!["foo".to_string()]);
}

#[test]
fn leap_embargoed_component_mismatch_still_holds() {
    // An embargoed listing under a component version
    // mismatch: the held entry lands with no CVE id,
    // exactly as on any unread embargo state.
    let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["foo"])
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
            "Name: foo\nVersion: 1.8\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
            "- Update to 1.8.\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher_embargoed(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].embargoed);
    assert!(entries[0].cves.is_empty(), "{:?}", entries[0].cves);
    assert_eq!(coverage.failed, vec!["foo".to_string()]);
}

#[test]
fn leap_maintained_scope_absent_outside_testing() {
    // Without testing mode (and off the maintained
    // bound) no maintained read is spent.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
    let (_entries, coverage) = leap_watcher(http).check_packages(&["foo"], &[]);
    assert!(coverage.maintained_scope.is_empty());
    assert!(
        http.authed_gets()
            .iter()
            .all(|url| !url.ends_with("/_meta")),
        "{:?}",
        http.authed_gets()
    );
}

#[test]
fn leap_maintained_scope_empty_sweep_and_unmaintained_release() {
    // An empty sweep still reads the maintained set in
    // testing mode: the maintained bound augments from
    // it. An unmaintained release spends no read.
    let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["bar"]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (_entries, coverage) = watcher.check_packages(&[], &[]);
    assert_eq!(coverage.maintained_scope.len(), 1);
    assert_eq!(coverage.maintained_scope[0].maintained_packages, Some(2));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "15.5".to_string(),
        })
        .with_testing_mode(true);
    let (_entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(coverage.maintained_scope.is_empty());
}

#[test]
fn leap_maintained_scope_unavailable_fails_closed() {
    // No Gitea client: the maintained set is unavailable,
    // the derivation is unjudgeable, and on the
    // sweep-list bound the operator list stands — the
    // entry queues, nothing widens.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
    let watcher = leap_watcher(http).with_testing_mode(true);
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(coverage.maintained_scope.len(), 1);
    assert!(coverage.maintained_scope[0].error.is_some());
    assert_eq!(coverage.maintained_scope[0].maintained_packages, None);
}

#[test]
fn leap_156_target_refused_no_entries_queued() {
    // Leap 15.6 is end-of-life: the target refuses, no
    // entry queues for it and no maintained-scope read
    // is spent on it.
    let http = leap_http(Some("- Update to 1.9.\n"))
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.spec",
            "Name: foo\nVersion: 1.8\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.changes",
            "- Update to 1.8.\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "15.6".to_string(),
        })
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        }])
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(coverage.maintained_scope.is_empty(), "{coverage:?}");
    assert!(
        http.authed_gets()
            .iter()
            .all(|url| !url.ends_with("/_meta")),
        "{:?}",
        http.authed_gets()
    );
}

#[test]
fn leap_maintained_scope_embargoed_absent_is_redacted() {
    // An embargoed package absent from the maintained
    // set is counted, never named, in the scope report,
    // and its hold still lands.
    let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["bar"], &["baz"]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher_embargoed(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].embargoed);
    let scope = &coverage.maintained_scope[0];
    assert!(scope.sweep_not_maintained.is_empty(), "{scope:?}");
    assert_eq!(scope.sweep_not_maintained_redacted, 1);
    assert!(!scope.log_line().contains("foo"), "{}", scope.log_line());
    // The embargoed hold fetched no CSAF document.
    assert!(coverage.csaf.is_empty());
    assert!(
        http.gets().iter().all(|url| !url.contains("ftp.suse.com")),
        "{:?}",
        http.gets()
    );
}

#[test]
fn leap_maintained_bound_augments_listed_package() {
    // On the maintained bound a listed package inside
    // the maintained set is checked even when the
    // resolved sweep list does not name it — on its Leap
    // target only, never widening the Factory sweep.
    let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["bar"]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_targets(vec![
            Target::Factory,
            Target::Leap {
                version: "16.0".to_string(),
            },
        ])
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        }])
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] })
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&[], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].package, "foo");
    // The effective scope counts the listed Leap package the
    // sweep augmented in: an empty resolved list that checked
    // it is not watching nothing.
    assert_eq!(coverage.scope_packages, 1, "{coverage:?}");
    assert_eq!(coverage.checked, 1, "{coverage:?}");
    assert_eq!(
        entries[0].target,
        Target::Leap {
            version: "16.0".to_string()
        }
    );
    assert!(
        http.authed_gets()
            .iter()
            .all(|url| !url.contains("openSUSE:Factory/foo")),
        "{:?}",
        http.authed_gets()
    );
}

#[test]
fn leap_maintained_bound_skips_unmaintained_listed_package() {
    // A listed public package outside the maintained set
    // is not checked on the maintained bound, and the
    // note says so; no Leap spec is fetched for it.
    let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["bar"], &["baz"]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = leap_watcher(http)
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] })
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.reason.contains("not maintained for Leap 16.0")),
        "{:?}",
        coverage.notes
    );
    assert!(
        http.authed_gets()
            .iter()
            .all(|url| !url.contains("openSUSE:Leap:16.0/foo")),
        "{:?}",
        http.authed_gets()
    );
}

#[test]
fn leap_maintained_bound_unavailable_skips_public_holds_embargoed() {
    // Leaf unavailable on the maintained bound: public
    // Leap work is skipped fail-closed with a note, and
    // the embargoed hold still lands with no public
    // fetch.
    let http = leap_http(Some("- Update to 1.9.\n"))
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/baz/baz.spec",
            "Name: baz\nVersion: 1.0\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/baz/baz.changes",
            "- Update to 1.0.\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "baz".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ])
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
    let (entries, coverage) = watcher.check_packages(&[], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].package, "baz");
    assert!(entries[0].embargoed);
    assert!(entries[0].cves.is_empty());
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.reason.contains("unjudgeable")),
        "{:?}",
        coverage.notes
    );
    assert!(
        http.gets().iter().all(|url| !url.contains("ftp.suse.com")),
        "{:?}",
        http.gets()
    );
}

#[test]
fn leap_maintained_bound_public_embargoed_same_package_refusal_suppresses_public() {
    // A package carrying both a public and an embargoed
    // listing does not bypass the maintained-bound
    // refusal through the embargoed listing: when the
    // embargoed CVE is already named in the changelog
    // (no hold fires) and the package is unmaintained,
    // unjudgeable, or excluded, the public part is
    // suppressed under the refusal — no public entry,
    // no CSAF fetch, no collector probe.
    let listings = || {
        vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ]
    };
    let changes = Some("- Fix CVE-2026-99999.\n");
    // Unmaintained: the maintained set names other
    // packages only.
    let http = with_maintained_set(leap_http(changes), &["bar"], &["baz"]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(listings())
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] })
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.reason.contains("not maintained for Leap 16.0")),
        "{:?}",
        coverage.notes
    );
    assert!(
        http.gets()
            .iter()
            .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
        "{:?}",
        http.gets()
    );
    // Unjudgeable: no Gitea client, no maintained set.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(changes)));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(listings())
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.reason.contains("unjudgeable")),
        "{:?}",
        coverage.notes
    );
    assert!(
        http.gets()
            .iter()
            .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
        "{:?}",
        http.gets()
    );
    // Excluded: maintained, but the exclusion wins over
    // the public part; the fixed embargoed part queues
    // nothing either.
    let http = with_maintained_set(leap_http(changes), &["foo"], &["bar"]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(listings())
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained {
            exclusions: vec!["foo".to_string()],
        })
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.reason.contains("is excluded")),
        "{:?}",
        coverage.notes
    );
}

#[test]
fn leap_maintained_bound_public_embargoed_same_package_hold_still_lands() {
    // The same package shape with the embargoed CVE
    // absent from the changelog under an unjudgeable
    // maintained set: the hold still lands whole, the
    // public part queues nothing beside it, and no
    // public source is fetched.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ])
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
    let (entries, _coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].package, "foo");
    assert!(entries[0].embargoed);
    assert!(entries[0].cves.is_empty());
    assert!(
        http.gets()
            .iter()
            .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
        "{:?}",
        http.gets()
    );
}

#[test]
fn skip_public_embargoed_same_package_suppresses_public() {
    // A package carrying both a public and an embargoed
    // listing does not bypass the operator skip through
    // the embargoed listing: when the embargoed CVE is
    // already named in the changelog (no hold fires) the
    // public part is suppressed under the skip — no
    // public entry on either target, no CSAF fetch, no
    // collector probe, and the dry-run plan names no
    // embargoed package.
    let dry_run = dry();
    let http: &'static FakeHttpClient =
        Box::leak(Box::new(leap_http(Some("- Fix CVE-2026-99999.\n"))));
    let watcher = watcher_with_http(http, dry_run)
        .with_targets(vec![
            Target::Factory,
            Target::Leap {
                version: "16.0".to_string(),
            },
        ])
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ]);
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage.notes.iter().any(|note| {
            note.override_applied == OverrideKind::Skip
                && note.reason == "deliberately pinned upstream"
        }),
        "{:?}",
        coverage.notes
    );
    assert!(coverage.csaf.is_empty(), "{:?}", coverage.csaf);
    assert!(
        http.gets()
            .iter()
            .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
        "{:?}",
        http.gets()
    );
    assert!(
        dry_run.plan().iter().all(|line| !line.contains("foo")),
        "{:?}",
        dry_run.plan()
    );
}

#[test]
fn skip_embargoed_same_package_hold_still_lands() {
    // The same package shape with the embargoed CVE
    // absent from the changelog: the skip does not
    // suppress the embargoed hold, the public part
    // queues nothing beside it, no public source is
    // fetched, and the dry-run plan stays redacted.
    let dry_run = dry();
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
    let watcher = watcher_with_http(http, dry_run)
        .with_targets(vec![
            Target::Factory,
            Target::Leap {
                version: "16.0".to_string(),
            },
        ])
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ]);
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].package, "foo");
    assert!(entries[0].embargoed);
    assert!(entries[0].cves.is_empty());
    assert!(
        coverage.notes.iter().any(|note| {
            note.override_applied == OverrideKind::Skip
                && note.reason == "deliberately pinned upstream"
        }),
        "{:?}",
        coverage.notes
    );
    assert!(coverage.csaf.is_empty(), "{:?}", coverage.csaf);
    assert!(
        http.gets()
            .iter()
            .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
        "{:?}",
        http.gets()
    );
    assert!(
        dry_run.plan().iter().all(|line| !line.contains("foo")),
        "{:?}",
        dry_run.plan()
    );
}

#[test]
fn skip_embargoed_factory_only_still_notes_skip_redacted() {
    // No Leap target in the sweep: the Factory check
    // holds, nothing queues or probes, and the skip
    // note still rides the coverage with a redacted
    // dry-run line.
    let dry_run = dry();
    let http: &'static FakeHttpClient =
        Box::leak(Box::new(leap_http(Some("- Fix CVE-2026-99999.\n"))));
    let watcher = watcher_with_http(http, dry_run).with_leap_cves(vec![
        crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: false,
        },
        crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-99999".to_string(),
            embargoed: true,
        },
    ]);
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage.notes.iter().any(|note| {
            note.override_applied == OverrideKind::Skip
                && note.reason == "deliberately pinned upstream"
        }),
        "{:?}",
        coverage.notes
    );
    assert!(http.gets().is_empty(), "{:?}", http.gets());
    assert!(
        dry_run.plan().iter().all(|line| !line.contains("foo")),
        "{:?}",
        dry_run.plan()
    );
}

#[test]
fn skip_wins_over_maintained_bound_refusal_for_embargoed_package() {
    // Skip and an unmaintained refusal both stand: the
    // public part is suppressed under the skip (skip
    // wins over every other field), so the note is the
    // skip, not the maintained-bound refusal.
    let http = with_maintained_set(
        leap_http(Some("- Fix CVE-2026-99999.\n")),
        &["bar"],
        &["baz"],
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ])
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] })
        .with_leap_gitea_client(Some(leap_gitea(http)));
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage.notes.iter().any(|note| {
            note.override_applied == OverrideKind::Skip
                && note.reason == "deliberately pinned upstream"
        }),
        "{:?}",
        coverage.notes
    );
    assert!(
        coverage
            .notes
            .iter()
            .all(|note| !note.reason.contains("not maintained")),
        "{:?}",
        coverage.notes
    );
    assert!(
        http.gets()
            .iter()
            .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
        "{:?}",
        http.gets()
    );
}

#[test]
fn skip_embargoed_leap_check_error_still_notes_skip_redacted() {
    // The Leap changelog read fails before the refusal
    // note is built: the embargoed held entry still
    // lands from the sweep's error arm, and the skip
    // note rides with it — the public suppression is
    // noted with the skip reason even on the error path,
    // dry-run redacted.
    let dry_run = dry();
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(None)));
    let watcher = watcher_with_http(http, dry_run)
        .with_targets(vec![
            Target::Factory,
            Target::Leap {
                version: "16.0".to_string(),
            },
        ])
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ]);
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].embargoed);
    assert!(entries[0].cves.is_empty());
    assert_eq!(coverage.failed, vec!["foo".to_string()]);
    assert_eq!(
        coverage
            .notes
            .iter()
            .filter(|note| note.override_applied == OverrideKind::Skip
                && note.reason == "deliberately pinned upstream")
            .count(),
        1,
        "{:?}",
        coverage.notes
    );
    assert!(
        dry_run
            .plan()
            .iter()
            .any(|line| line.contains("operator skip (redacted)")),
        "{:?}",
        dry_run.plan()
    );
    assert!(
        dry_run.plan().iter().all(|line| !line.contains("foo")),
        "{:?}",
        dry_run.plan()
    );
}

#[test]
fn maintained_bound_embargoed_leap_check_error_still_notes_refusal() {
    // The maintained-bound sibling of the same hole: an
    // unjudgeable maintained set refuses the public
    // part, the Leap changelog read then fails, and the
    // refusal note still rides the held entry the error
    // arm queues, dry-run redacted.
    let dry_run = dry();
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(None)));
    let watcher = watcher_with_http(http, dry_run)
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ])
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].embargoed);
    assert!(entries[0].cves.is_empty());
    assert_eq!(coverage.failed, vec!["foo".to_string()]);
    assert_eq!(
        coverage
            .notes
            .iter()
            .filter(|note| note.reason.contains("unjudgeable"))
            .count(),
        1,
        "{:?}",
        coverage.notes
    );
    assert!(
        dry_run
            .plan()
            .iter()
            .any(|line| line.contains("maintained bound (redacted)")),
        "{:?}",
        dry_run.plan()
    );
    assert!(
        dry_run.plan().iter().all(|line| !line.contains("foo")),
        "{:?}",
        dry_run.plan()
    );
}

#[test]
fn skip_embargoed_versionless_leap_spec_still_queues_held() {
    // The Leap spec carries no Version field, so the
    // check returns before the changelog read: the
    // embargoed state is unread, and the held entry
    // still lands (empty versions, no CVE ids, as the
    // sweep error arm queues it) beside the skip note,
    // dry-run redacted. The Factory target holds.
    let dry_run = dry();
    let http = leap_http(Some("- Fix CVE-2026-99999.\n")).with(
        "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
        "Name: foo\nRelease: 1\n",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, dry_run)
        .with_targets(vec![
            Target::Factory,
            Target::Leap {
                version: "16.0".to_string(),
            },
        ])
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ]);
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(
        entries[0].target,
        Target::Leap {
            version: "16.0".to_string()
        }
    );
    assert!(entries[0].embargoed);
    assert_eq!(entries[0].factory_version, "");
    assert_eq!(entries[0].upstream_version, "");
    assert!(entries[0].cves.is_empty());
    assert_eq!(coverage.failed, vec!["foo".to_string()]);
    assert!(
        matches!(coverage.verdict, CoverageVerdict::Partial { .. }),
        "{:?}",
        coverage.verdict
    );
    assert_eq!(
        coverage
            .notes
            .iter()
            .filter(|note| note.override_applied == OverrideKind::Skip
                && note.reason == "deliberately pinned upstream")
            .count(),
        1,
        "{:?}",
        coverage.notes
    );
    assert_eq!(
        coverage
            .notes
            .iter()
            .filter(|note| note.reason == crate::queue::EMBARGO_HOLD_REASON)
            .count(),
        1,
        "{:?}",
        coverage.notes
    );
    // No public source and no changelog read: the
    // versionless return precedes both.
    assert!(
        http.gets().iter().all(|url| !url.contains("ftp.suse.com")
            && !url.contains("repology.org")
            && !url.ends_with(".changes")),
        "{:?}",
        http.gets()
    );
    assert!(
        dry_run
            .plan()
            .iter()
            .any(|line| line.contains("operator skip (redacted)")),
        "{:?}",
        dry_run.plan()
    );
    assert!(
        dry_run
            .plan()
            .iter()
            .any(|line| line.contains("would queue: embargoed security update held")),
        "{:?}",
        dry_run.plan()
    );
    assert!(
        dry_run
            .plan()
            .iter()
            .all(|line| !line.contains("foo") && !line.contains("99999")),
        "{:?}",
        dry_run.plan()
    );
}

#[test]
fn maintained_bound_embargoed_versionless_leap_spec_still_queues_held() {
    // The maintained-bound sibling: an unjudgeable
    // maintained set refuses the public part, the Leap
    // spec then carries no Version field, and the held
    // entry still lands beside the refusal note,
    // dry-run redacted.
    let dry_run = dry();
    let http = leap_http(Some("- Fix CVE-2026-99999.\n")).with(
        "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
        "Name: foo\nRelease: 1\n",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, dry_run)
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ])
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].embargoed);
    assert_eq!(entries[0].factory_version, "");
    assert_eq!(entries[0].upstream_version, "");
    assert!(entries[0].cves.is_empty());
    assert_eq!(coverage.failed, vec!["foo".to_string()]);
    assert!(
        matches!(coverage.verdict, CoverageVerdict::Partial { .. }),
        "{:?}",
        coverage.verdict
    );
    assert_eq!(
        coverage
            .notes
            .iter()
            .filter(|note| note.reason.contains("unjudgeable"))
            .count(),
        1,
        "{:?}",
        coverage.notes
    );
    assert_eq!(
        coverage
            .notes
            .iter()
            .filter(|note| note.reason == crate::queue::EMBARGO_HOLD_REASON)
            .count(),
        1,
        "{:?}",
        coverage.notes
    );
    assert!(
        dry_run
            .plan()
            .iter()
            .any(|line| line.contains("maintained bound (redacted)")),
        "{:?}",
        dry_run.plan()
    );
    assert!(
        dry_run
            .plan()
            .iter()
            .all(|line| !line.contains("foo") && !line.contains("99999")),
        "{:?}",
        dry_run.plan()
    );
}

#[test]
fn embargoed_versionless_leap_spec_still_queues_held() {
    // No refusal standing: a plain embargoed listing
    // whose Leap spec carries no Version field still
    // queues the held entry — unread embargo state
    // fails closed, never a silent Complete sweep with
    // no hold.
    let dry_run = dry();
    let http = leap_http(Some("- Fix CVE-2026-99999.\n")).with(
        "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
        "Name: foo\nRelease: 1\n",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, dry_run)
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-99999".to_string(),
            embargoed: true,
        }]);
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].embargoed);
    assert_eq!(entries[0].factory_version, "");
    assert_eq!(entries[0].upstream_version, "");
    assert!(entries[0].cves.is_empty());
    assert_eq!(coverage.failed, vec!["foo".to_string()]);
    assert!(
        matches!(coverage.verdict, CoverageVerdict::Partial { .. }),
        "{:?}",
        coverage.verdict
    );
    assert_eq!(
        coverage
            .notes
            .iter()
            .filter(|note| note.reason == crate::queue::EMBARGO_HOLD_REASON)
            .count(),
        1,
        "{:?}",
        coverage.notes
    );
    assert!(
        dry_run
            .plan()
            .iter()
            .all(|line| !line.contains("foo") && !line.contains("99999")),
        "{:?}",
        dry_run.plan()
    );
}

#[test]
fn skip_embargoed_note_deduped_across_leap_targets() {
    // Two Leap targets refuse the same public part under
    // the same skip: the note carries no target, so the
    // coverage (and the feed it rides) carries it once,
    // not once per target.
    let dry_run = dry();
    let http = leap_http(Some("- Fix CVE-2026-99999.\n"))
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.1/foo/foo.spec",
            "Name: foo\nVersion: 1.8\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.1/foo/foo.changes",
            "- Fix CVE-2026-99999.\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, dry_run)
        .with_targets(vec![
            Target::Leap {
                version: "16.0".to_string(),
            },
            Target::Leap {
                version: "16.1".to_string(),
            },
        ])
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ]);
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Skip);
    assert_eq!(coverage.notes[0].reason, "deliberately pinned upstream");
    assert!(
        dry_run.plan().iter().all(|line| !line.contains("foo")),
        "{:?}",
        dry_run.plan()
    );
}

#[test]
fn leap_maintained_scope_log_line_caps_not_maintained_names() {
    // The sweep on the maintained bound is the resolved
    // Factory scope, so the not-maintained naming in the
    // discovery log line is capped: the count plus the
    // first five names, never the whole list.
    let scope = LeapMaintainedScope {
        target: Target::Leap {
            version: "16.0".to_string(),
        },
        sweep_packages: 8,
        maintained_packages: Some(2),
        components: 2,
        sweep_in_maintained: 0,
        sweep_not_maintained: (0..8).map(|index| format!("pkg{index}")).collect(),
        sweep_not_maintained_redacted: 0,
        leap_cve_packages: 0,
        leap_cve_packages_in_maintained: 0,
        error: None,
    };
    let line = scope.log_line();
    assert!(
        line.contains(
            "8 sweep package(s) not maintained for this release: \
             pkg0, pkg1, pkg2, pkg3, pkg4, and 3 more"
        ),
        "{line}"
    );
    assert!(!line.contains("pkg5"), "{line}");
}

fn csaf_discovery_http() -> FakeHttpClient {
    leap_http(Some("- Update to 1.9.\n"))
        .with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/changes.csv",
            "\"2026/cve-2026-22222.json\",\"2026-12-27T00:43:33Z\"\n\"2026/cve-2026-33333.json\",\"2026-12-26T00:43:33Z\"\n",
        )
        .with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-22222.json",
            r#"{"document": {"category": "csaf_vex", "csaf_version": "2.0"}, "product_tree": {"relationships": [{"category": "default_component_of", "full_product_name": {"name": "foo as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:foo"}, "product_reference": "foo", "relates_to_product_reference": "openSUSE Leap 16.0"}]}, "vulnerabilities": [{"cve": "CVE-2026-22222", "product_status": {"known_affected": ["openSUSE Leap 16.0:foo"]}}]}"#,
        )
        .with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-33333.json",
            r#"{"document": {"category": "csaf_vex", "csaf_version": "2.0"}, "product_tree": {"relationships": [{"category": "default_component_of", "full_product_name": {"name": "bar as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:bar"}, "product_reference": "bar", "relates_to_product_reference": "openSUSE Leap 16.0"}]}, "vulnerabilities": [{"cve": "CVE-2026-33333", "product_status": {"known_affected": ["openSUSE Leap 16.0:bar"]}}]}"#,
        )
}

#[test]
fn leap_csaf_discovery_admits_explicit_package_hit() {
    // A discovered exact known_affected hit for a
    // maintained sweep package joins the operator list:
    // the changelog does not name it, so the security
    // entry carries it. A maintained hit outside the
    // sweep list (bar) admits nothing on the sweep-list
    // bound and widens nothing.
    let http = with_maintained_set(csaf_discovery_http(), &["foo"], &["bar"]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dir = crate::test_support::test_tempdir().unwrap();
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)))
        .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].cves, vec!["CVE-2026-22222".to_string()]);
    let discovery = coverage.csaf_discovery.expect("discovery report");
    assert_eq!(discovery.hits.len(), 1, "{discovery:?}");
    assert_eq!(discovery.hits[0].package, "foo");
    assert!(discovery.complete, "{discovery:?}");
}

#[test]
fn leap_csaf_discovery_absent_outside_testing() {
    // Without testing mode no discovery scan is spent,
    // even with state wired.
    let http: &'static FakeHttpClient = Box::leak(Box::new(csaf_discovery_http()));
    let dir = crate::test_support::test_tempdir().unwrap();
    let watcher = leap_watcher(http).with_csaf_discovery_state(dir.path().join("csaf.json"), false);
    let (_entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(coverage.csaf_discovery.is_none());
    assert!(
        http.gets().iter().all(|url| !url.contains("changes.csv")),
        "{:?}",
        http.gets()
    );
}

#[test]
fn leap_csaf_discovery_embargoed_package_suppressed() {
    // A public hit for an embargoed package admits
    // nothing and is counted redacted, never named; the
    // held entry stands.
    let http = with_maintained_set(csaf_discovery_http(), &["foo"], &["bar"]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dir = crate::test_support::test_tempdir().unwrap();
    let watcher = leap_watcher_embargoed(http)
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)))
        .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].embargoed);
    assert!(entries[0].cves.is_empty());
    let discovery = coverage.csaf_discovery.expect("discovery report");
    assert!(discovery.hits.is_empty(), "{discovery:?}");
    assert!(discovery.redacted >= 1, "{discovery:?}");
    assert!(
        !discovery.log_line().contains("foo"),
        "{}",
        discovery.log_line()
    );
}

#[test]
fn leap_csaf_discovery_outside_maintained_set_admits_nothing() {
    // A hit for a sweep package outside the maintained
    // set admits nothing: discovery is scoped to the
    // maintained set on every bound.
    let http = with_maintained_set(csaf_discovery_http(), &["bar"], &["baz"]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dir = crate::test_support::test_tempdir().unwrap();
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_testing_mode(true)
        .with_leap_gitea_client(Some(leap_gitea(http)))
        .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    let discovery = coverage.csaf_discovery.expect("discovery report");
    assert!(discovery.hits.is_empty(), "{discovery:?}");
}

#[test]
fn leap_csaf_discovery_leaf_unavailable_admits_nothing() {
    // No Gitea client, no maintained set: discovery
    // admits nothing rather than widening on an
    // unjudgeable scope.
    let http: &'static FakeHttpClient = Box::leak(Box::new(csaf_discovery_http()));
    let dir = crate::test_support::test_tempdir().unwrap();
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_testing_mode(true)
        .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    let discovery = coverage.csaf_discovery.expect("discovery report");
    assert!(discovery.hits.is_empty(), "{discovery:?}");
    assert_eq!(coverage.maintained_scope.len(), 1);
    assert!(coverage.maintained_scope[0].error.is_some());
}

#[test]
fn leap_csaf_discovery_maintained_bound_augments() {
    // On the maintained bound a discovered hit inside
    // the maintained set is checked even when the sweep
    // list is empty; an excluded maintained package
    // admits nothing.
    let http = with_maintained_set(
        csaf_discovery_http()
            .with(
                "https://repology.org/api/v1/project/bar",
                r#"[{"repo": "fedora_41", "version": "1.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=bar&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/bar/bar.spec",
                "Name: bar\nVersion: 1.0\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/bar/bar.changes",
                "- Update to 1.0.\n",
            ),
        &["foo"],
        &["bar"],
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dir = crate::test_support::test_tempdir().unwrap();
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_testing_mode(true)
        .with_leap_scope_bound(LeapScopeBound::Maintained {
            exclusions: vec!["bar".to_string()],
        })
        .with_leap_gitea_client(Some(leap_gitea(http)))
        .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
    let (entries, coverage) = watcher.check_packages(&[], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].package, "foo");
    assert_eq!(entries[0].cves, vec!["CVE-2026-22222".to_string()]);
    let discovery = coverage.csaf_discovery.expect("discovery report");
    assert_eq!(discovery.hits.len(), 1, "{discovery:?}");
    assert_eq!(discovery.hits[0].package, "foo");
}

#[test]
fn leap_accepted_maintenance_update_fixture_admits_then_closes() {
    // Synthetic maintenance admission on composite
    // excerpts from an accepted pool update
    // (tests/fixtures/maintenance-accepted-curl; the
    // spec/changelog excerpts are the pool assets, the
    // watcher reads them through the Leap project route
    // in miniature): the CSAF document in
    // its live shape (plain-package known_affected beside
    // recommended NEVRA ids) admits the hit inside the
    // maintained set, the pre-update changelog queues a
    // Leap security entry at the shipped version, and
    // the accepted changelog naming the CVE closes it.
    // The manifest patches are the spec Patch lines and
    // the changelog patch list of the accepted update;
    // none of its CVEs is named before it.
    const MANIFEST: &str =
        include_str!("../../tests/fixtures/maintenance-accepted-curl/accepted-update.json");
    const SPEC_BEFORE: &str =
        include_str!("../../tests/fixtures/maintenance-accepted-curl/curl.spec.before");
    const SPEC_AFTER: &str =
        include_str!("../../tests/fixtures/maintenance-accepted-curl/curl.spec.after");
    const CHANGES_BEFORE: &str =
        include_str!("../../tests/fixtures/maintenance-accepted-curl/curl.changes.before");
    const CHANGES_AFTER: &str =
        include_str!("../../tests/fixtures/maintenance-accepted-curl/curl.changes.after");
    const CSAF_INDEX: &str =
        include_str!("../../tests/fixtures/maintenance-accepted-curl/csaf-changes.csv");
    const CSAF_DOC: &str =
        include_str!("../../tests/fixtures/maintenance-accepted-curl/csaf-cve-2026-13608.json");
    let manifest: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
    assert_eq!(manifest["source_repo"], "pool/curl");
    assert_eq!(manifest["source_branch"], "slfo-1.2");
    assert_eq!(
        manifest["accepted_commit"],
        "70ab7b5eade358a1b680a3762ebc9ebd2d36dff0b5f3c1143f6551cecefadd50"
    );
    assert_eq!(manifest["package"], "curl");
    assert_eq!(manifest["version"], "8.14.1");
    let manifest_cves: Vec<&str> = manifest["cves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|cve| cve.as_str().unwrap())
        .collect();
    let manifest_patches: Vec<&str> = manifest["patches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|patch| patch.as_str().unwrap())
        .collect();
    assert_eq!(manifest_cves.len(), 6, "{manifest_cves:?}");
    assert_eq!(
        manifest_patches,
        manifest_cves
            .iter()
            .map(|cve| format!("curl-{cve}.patch"))
            .collect::<Vec<_>>()
    );
    for (cve, patch) in manifest_cves.iter().zip(&manifest_patches) {
        assert!(!CHANGES_BEFORE.contains(cve), "{cve} unnamed before");
        assert!(CHANGES_AFTER.contains(cve), "{cve} named after");
        assert!(!SPEC_BEFORE.contains(patch), "{patch} absent before");
        assert!(SPEC_AFTER.contains(patch), "{patch} in spec after");
        assert!(CHANGES_AFTER.contains(patch), "{patch} in changelog after");
    }
    let http_for = |changes: &str| {
        with_maintained_set(
            FakeHttpClient::new()
                .with(
                    "https://repology.org/api/v1/project/curl",
                    r#"[{"repo": "fedora_41", "version": "8.14.1", "status": "newest"}, {"repo": "debian_12", "version": "8.14.1", "status": "newest"}]"#,
                )
                .with(
                    "https://release-monitoring.org/api/v2/projects/?name=curl&items_per_page=250",
                    r#"{"items": []}"#,
                )
                .with(
                    "https://distrowatch.com/table.php?distribution=opensuse",
                    "<table><tr><td>bar</td><td>1.0</td></tr></table>",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0/curl/curl.spec",
                    SPEC_BEFORE,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0/curl/curl.changes",
                    changes,
                )
                .with(
                    "https://ftp.suse.com/pub/projects/security/csaf-vex/changes.csv",
                    CSAF_INDEX,
                )
                .with(
                    "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-13608.json",
                    CSAF_DOC,
                ),
            &["curl"],
            &["bar"],
        )
    };
    let run = |changes: &str| {
        let http: &FakeHttpClient = Box::leak(Box::new(http_for(changes)));
        let dir = crate::test_support::test_tempdir().unwrap();
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] })
            .with_leap_gitea_client(Some(leap_gitea(http)))
            .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
        watcher.check_packages(&[], &[])
    };
    let (entries, coverage) = run(CHANGES_BEFORE);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].package, "curl");
    assert_eq!(entries[0].kind, UpdateKind::Security);
    assert_eq!(entries[0].cves, vec!["CVE-2026-13608".to_string()]);
    assert_eq!(entries[0].factory_version, "8.14.1");
    assert_eq!(entries[0].upstream_version, "8.14.1");
    assert_eq!(
        entries[0].target,
        Target::Leap {
            version: "16.0".to_string()
        }
    );
    let discovery = coverage.csaf_discovery.expect("discovery report");
    assert!(discovery.complete, "{discovery:?}");
    assert_eq!(discovery.hits.len(), 1, "{discovery:?}");
    assert_eq!(discovery.hits[0].package, "curl");
    let (entries, coverage) = run(CHANGES_AFTER);
    assert!(entries.is_empty(), "{entries:?}");
    let discovery = coverage.csaf_discovery.expect("discovery report");
    assert!(discovery.complete, "{discovery:?}");
    assert_eq!(discovery.hits.len(), 1, "{discovery:?}");
    assert_eq!(discovery.hits[0].package, "curl");
}

fn leap_watcher_embargoed(http: &'static FakeHttpClient) -> Watcher<'static> {
    watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: true,
        }])
}

#[test]
fn leap_embargoed_cve_queues_held_without_public_probe() {
    // An embargoed CVE absent from the changelog queues a
    // held entry at the shipped version, carrying no CVE
    // id, before any collector probes a public source: the
    // only reads are the Leap spec and changelog.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
    let check = leap_watcher_embargoed(http).check_package("foo").unwrap();
    let entry = check.entry.unwrap();
    assert!(entry.embargoed);
    assert_eq!(entry.kind, UpdateKind::Security);
    assert_eq!(entry.factory_version, "1.9");
    assert_eq!(entry.upstream_version, "1.9");
    assert!(entry.cves.is_empty(), "{:?}", entry.cves);
    assert!(!check.probed);
    assert!(http.gets().is_empty(), "{:?}", http.gets());
    assert!(
        http.authed_gets()
            .iter()
            .all(|url| url.contains("api.opensuse.org")),
        "{:?}",
        http.authed_gets()
    );
    assert!(
        check
            .notes
            .iter()
            .all(|note| !note.reason.contains("CVE-2026-12345")),
        "{:?}",
        check.notes
    );
    assert!(!would_queue_note(&entry).contains("foo"));
    assert!(!would_queue_note(&entry).contains("CVE-2026-12345"));
}

#[test]
fn leap_embargoed_cve_holds_public_cve_too() {
    // A public CVE beside an embargoed one does not file
    // around the embargo: the package holds whole, and the
    // held entry names neither CVE.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: true,
            },
        ]);
    let check = watcher.check_package("foo").unwrap();
    let entry = check.entry.unwrap();
    assert!(entry.embargoed);
    assert!(entry.cves.is_empty(), "{:?}", entry.cves);
    // Zero CSAF fetch while the embargo holds, public
    // CVE beside it or not: neither id reaches the tree.
    assert!(check.csaf.is_empty());
    assert!(
        http.gets().iter().all(|url| !url.contains("ftp.suse.com")
            && !url.contains("12345")
            && !url.contains("99999")),
        "{:?}",
        http.gets()
    );
}

#[test]
fn leap_embargoed_cve_named_in_changelog_does_not_hold() {
    // The changelog naming the CVE is disclosure in the
    // package record: the public path proceeds and the
    // entry carries only the public CVE.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some(
        "- Backport the fix for CVE-2026-12345.\n",
    ))));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: true,
            },
        ]);
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert!(!entry.embargoed);
    assert_eq!(entry.cves, vec!["CVE-2026-99999".to_string()]);
    assert_eq!(entry.upstream_version, "2.0");
}

#[test]
fn leap_embargoed_cve_holds_factory_target_too() {
    // Factory beside Leap: the embargoed package queues
    // only the held Leap entry, never a Factory entry.
    let http = leap_http(Some("- Update to 1.9.\n")).with(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
        "Name: foo\nVersion: 1.9\n",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_targets(vec![
            Target::Factory,
            Target::Leap {
                version: "16.0".to_string(),
            },
        ])
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "CVE-2026-12345".to_string(),
            embargoed: true,
        }]);
    let (entries, _coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert!(entries[0].embargoed);
    assert_eq!(
        entries[0].target,
        Target::Leap {
            version: "16.0".to_string()
        }
    );
}

#[test]
fn leap_changelog_naming_the_cve_queues_nothing() {
    // The backport landed: a newer upstream alone is not
    // Leap work, and the suppression notes.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some(
        "- Backport the fix for CVE-2026-12345.\n",
    ))));
    let check = leap_watcher(http).check_package("foo").unwrap();
    assert!(check.entry.is_none());
    assert!(check.probed);
    assert!(
        check
            .notes
            .iter()
            .any(|note| note.override_applied == OverrideKind::Leap
                && note.reason.contains("backport landed")),
        "{:?}",
        check.notes
    );
}

#[test]
fn leap_custom_policy_decline_emits_no_backport_note() {
    // A custom policy replaces the Leap decision: its
    // decline must not carry the built-in backport note,
    // even when the changelog names every listed CVE.
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some(
        "- Backport the fix for CVE-2026-12345.\n",
    ))));
    let watcher = leap_watcher(http).with_policy(Box::new(NeverUpdate));
    let check = watcher.check_package("foo").unwrap();
    assert!(check.entry.is_none());
    assert!(
        check
            .notes
            .iter()
            .all(|note| note.override_applied != OverrideKind::Leap),
        "{:?}",
        check.notes
    );
}

#[test]
fn leap_package_without_listed_cve_is_not_probed() {
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
    let watcher = watcher_with_http(http, live()).with_target(Target::Leap {
        version: "16.0".to_string(),
    });
    let check = watcher.check_package("foo").unwrap();
    assert!(check.entry.is_none());
    assert!(!check.probed);
    assert_eq!(check.notes.len(), 1);
    assert_eq!(check.notes[0].override_applied, OverrideKind::Leap);
    assert!(http.gets().is_empty(), "{:?}", http.gets());
}

#[test]
fn leap_unread_changelog_fails_closed() {
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(None)));
    let err = leap_watcher(http).check_package("foo").unwrap_err();
    assert!(matches!(
        err,
        WatchError::Obs(ref e) if e.kind() == geectl::error::ErrorKind::NotFound
    ));
}

#[test]
fn leap_invalid_listed_cve_fails_loudly() {
    let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
    let watcher = watcher_with_http(http, live())
        .with_target(Target::Leap {
            version: "16.0".to_string(),
        })
        .with_leap_cves(vec![crate::config::LeapCve {
            package: "foo".to_string(),
            cve: "not-a-cve".to_string(),
            embargoed: false,
        }]);
    let err = watcher.check_package("foo").unwrap_err();
    assert!(matches!(err, WatchError::InvalidLeapCve));
}

#[test]
fn single_anitya_only_is_not_queued() {
    // A single non-multi-source collector (Anitya alone) confirms only
    // with a second collector agreeing or an upstream check.
    let http = FakeHttpClient::new()
        .with("https://repology.org/api/v1/project/foo", "[]")
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}]}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    assert!(watcher.check_package("foo").unwrap().entry.is_none());
}

#[test]
fn check_packages_skips_failed_package_and_continues() {
    // One bad package (its Factory spec is unavailable) is logged
    // and skipped; the good package behind it is still checked.
    // "bad" has no canned spec URL, so its check errors; "good"
    // has every URL canned.
    let http = source0_http("good", "2.0", "Name: good\nVersion: 1.9\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["bad", "good"], &[]);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].package, "good");
    // "bad" errored before probing, so only "good" counts as
    // checked — but the failed package still folds into the
    // verdict's undetermined: no source determined it, so the
    // sweep reads Partial naming it instead of a clean Complete
    // that would hide the Factory 404.
    assert_eq!(coverage.checked, 1);
    assert_eq!(coverage.packages.len(), 1);
    assert_eq!(coverage.packages[0].package, "good");
    assert_eq!(coverage.failed, vec!["bad".to_string()]);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec![],
            undetermined: vec!["bad".to_string()],
        }
    );
}

#[test]
fn distrowatch_retries_losses_and_refreshes_between_sweeps() {
    use crate::collectors::distrowatch::DISTROWATCH_URL;
    use std::cell::Cell;

    struct Pages(Cell<usize>);
    impl HttpClient for Pages {
        fn get(&self, url: &str) -> Result<String, HttpError> {
            if url.starts_with("https://repology.org/") {
                return Ok(r#"[{"repo":"fedora_41","version":"2","status":"newest"}]"#.into());
            }
            if url.starts_with("https://release-monitoring.org/") {
                return Ok(r#"{"items":[]}"#.into());
            }
            assert_eq!(url, DISTROWATCH_URL);
            let call = self.0.get() + 1;
            self.0.set(call);
            match call {
                1 => Err(HttpError::Other("offline".into())),
                2 => Ok("<table><tr><td>b</td><td>2</td></tr>".into()),
                3 => Ok("<table><tr><td>c</td><td>2</td></tr></table>".into()),
                _ => Ok("<table><tr><td>d</td><td>2</td></tr></table>".into()),
            }
        }

        fn post(&self, _: &str, _: &str, _: Option<(&str, &str)>) -> Result<String, HttpError> {
            unreachable!()
        }
    }

    let mut specs = FakeHttpClient::new();
    for name in ["a", "b", "c", "d"] {
        specs = specs.with(
            &crate::test_support::obs_file_url(
                geectl::obs::OBS_API_BASE,
                "openSUSE:Factory",
                name,
                &format!("{name}.spec"),
            ),
            "Version: 1\n",
        );
    }
    let obs = crate::test_support::test_obs_client(&specs);
    let pages = Pages(Cell::new(0));
    let watcher = Watcher::new(&pages, FactoryClient::new(&obs), None, live());
    let (entries, coverage) = watcher.check_packages(&["a", "b", "c", "d"], &[]);
    assert_eq!(pages.0.get(), 3);
    assert_eq!(coverage.packages[0].lost, ["distrowatch"]);
    assert_eq!(coverage.packages[1].lost, ["distrowatch"]);
    assert!(coverage.packages[2..].iter().all(|p| p.lost.is_empty()));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].package, "c");

    let (entries, coverage) = watcher.check_packages(&["c", "d"], &[]);
    assert_eq!(pages.0.get(), 4);
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].package, "d");
    watcher.check_package("d").unwrap();
    assert_eq!(pages.0.get(), 5);
}

#[test]
fn spec_without_version_is_not_probed() {
    // A spec with no Version field: the Factory read gives no
    // version, so no collector runs — the check is explicitly
    // not probed (and the sweep skips it, never counts it as
    // checked). A missing spec is different: it 404s and takes
    // the Err arm, never this branch.
    let http = FakeHttpClient::new().with(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
        "Name: foo\nRelease: 1\n",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let check = watcher.check_package("foo").unwrap();
    assert!(check.entry.is_none());
    assert!(!check.probed);
    assert!(check.outcomes.is_empty());
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(http.gets().iter().all(|url| !url.contains("distrowatch")));
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 0);
    assert!(coverage.failed.is_empty());
    // Not probed, not failed: the sweep reads Complete —
    // there is nothing to report, never an empty Partial.
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
}

#[test]
fn empty_sweep_reads_complete() {
    // Nothing to check, nothing failed, nothing lost: the
    // verdict is Complete, never a Partial naming nobody.
    let http = FakeHttpClient::new();
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&[], &[]);
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 0);
    assert!(coverage.failed.is_empty());
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
}

fn coverage_with(verdict: CoverageVerdict) -> WatchCoverage {
    WatchCoverage {
        checked: 0,
        scope_packages: 0,
        packages: vec![],
        warnings: vec![],
        failed: vec![],
        verdict,
        notes: vec![],
        csaf: vec![],
        maintained_scope: vec![],
        csaf_discovery: None,
    }
}

fn git_failure(project: &str, packages: &[&str]) -> crate::hygiene::GitScopeFailure {
    crate::hygiene::GitScopeFailure {
        project: project.to_string(),
        packages: packages.iter().map(|p| p.to_string()).collect(),
        error: "boom".to_string(),
    }
}

#[test]
fn merge_git_scope_failures_degrades_complete_to_partial() {
    // A clean sweep with a failed git read is Partial, not
    // Complete: the git-maintainership source is lost and
    // the unread package is undetermined, with one warning
    // naming the failure.
    let mut coverage = coverage_with(CoverageVerdict::Complete);
    coverage.merge_git_scope_failures(&[git_failure("devel:bar", &["bar"])]);
    assert_eq!(coverage.warnings.len(), 1);
    assert!(
        coverage.warnings[0].contains("devel:bar"),
        "warning names no project: {}",
        coverage.warnings[0]
    );
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec!["git-maintainership".to_string()],
            undetermined: vec!["bar".to_string()],
        }
    );
}

#[test]
fn merge_git_scope_failures_collapses_to_one_warning_line() {
    // Many failed projects are one banner line with a
    // count and examples, not one line per project.
    let mut coverage = coverage_with(CoverageVerdict::Complete);
    let projects = [
        "Archiving",
        "M17N:fonts",
        "X11:common:Factory",
        "devel:LLDC",
        "devel:languages:python",
        "devel:libraries:c_c++",
        "devel:tools",
    ];
    let mut failures: Vec<_> = projects
        .iter()
        .map(|project| git_failure(project, &[]))
        .collect();
    failures.push(git_failure("Archiving", &[]));
    failures[6].error = "other boom".to_string();
    coverage.merge_git_scope_failures(&failures);
    assert_eq!(coverage.warnings.len(), 1, "{:?}", coverage.warnings);
    let warning = &coverage.warnings[0];
    assert!(warning.contains("for 7 project(s):"), "{warning}");
    assert!(warning.contains("Archiving, M17N:fonts"), "{warning}");
    assert!(warning.contains("(+2 more)"), "{warning}");
    assert!(warning.contains("boom (+1 other error(s))"), "{warning}");
}

#[test]
fn merge_git_scope_failures_skips_packages_the_sweep_checked() {
    // A package the OBS leg also maintains was checked
    // anyway: the git failure does not make it undetermined
    // — its coverage is already recorded. Only the unchecked
    // package lands in undetermined.
    let mut coverage = coverage_with(CoverageVerdict::Complete);
    coverage.packages.push(crate::discovery::PackageCoverage {
        target: crate::target::Target::Factory,
        package: "foo".to_string(),
        sources: vec![],
        lost: vec![],
    });
    coverage.merge_git_scope_failures(&[git_failure("devel:bar", &["foo", "bar"])]);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec!["git-maintainership".to_string()],
            undetermined: vec!["bar".to_string()],
        }
    );
}

#[test]
fn merge_git_scope_failures_merges_into_an_existing_partial() {
    // An already-Partial verdict keeps its lost sources and
    // undetermined packages, with the git leg merged in —
    // and a leg-level failure (no packages) degrades the
    // verdict without naming undetermined packages.
    let mut coverage = coverage_with(CoverageVerdict::Partial {
        lost: vec!["repology".to_string()],
        undetermined: vec!["qux".to_string()],
    });
    coverage.merge_git_scope_failures(&[git_failure("devel:bar", &["bar"])]);
    coverage.merge_git_scope_failures(&[git_failure("no Gitea client", &[])]);
    assert_eq!(coverage.warnings.len(), 2);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec!["repology".to_string(), "git-maintainership".to_string(),],
            undetermined: vec!["qux".to_string(), "bar".to_string()],
        }
    );
}

#[test]
fn merge_git_scope_failures_is_a_noop_without_failures() {
    // A clean git leg changes nothing: the verdict stands
    // and no warning appears.
    let mut coverage = coverage_with(CoverageVerdict::Complete);
    coverage.merge_git_scope_failures(&[]);
    assert!(coverage.warnings.is_empty());
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
}

struct FailingUpstream;

impl crate::collectors::upstream::UpstreamChecker for FailingUpstream {
    fn confirm(&self, _package: &str, _version: &str) -> Result<bool, HttpError> {
        Err(HttpError::Other("garbage upstream body".to_string()))
    }
}

#[test]
fn upstream_confirm_error_is_partial_coverage_not_complete() {
    // A single-source candidate whose upstream confirm errors
    // is not a clean unconfirmed read: the sweep reports
    // Partial with the failure named, never Complete with zero
    // entries.
    let http = FakeHttpClient::new()
        .with("https://repology.org/api/v1/project/foo", r#"[]"#)
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}]}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    let watcher = Watcher::new(
        http,
        FactoryClient::new(obs),
        Some(Box::new(FailingUpstream)),
        live(),
    );
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 1);
    assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
    assert!(
        coverage
            .warnings
            .iter()
            .any(|w| w.contains("upstream confirm failed for foo"))
    );
}

#[test]
fn upstream_confirm_errors_collapse_to_one_warning_line() {
    // Two packages failing confirm the same way are one
    // warning line naming both, not one line each.
    let mut http = FakeHttpClient::new().with(
        "https://distrowatch.com/table.php?distribution=opensuse",
        "<table><tr><td>baz</td><td>1.0</td></tr></table>",
    );
    for package in ["foo", "bar"] {
        http = http
            .with(
                &format!("https://repology.org/api/v1/project/{package}"),
                r#"[]"#,
            )
            .with(
                &format!(
                    "https://release-monitoring.org/api/v2/projects/?name={package}&items_per_page=250"
                ),
                &format!(
                    "{{\"items\": [{{\"name\": \"{package}\", \"stable_versions\": [\"2.0\"]}}]}}"
                ),
            )
            .with(
                &format!(
                    "https://api.opensuse.org/source/openSUSE:Factory/{package}/{package}.spec"
                ),
                &format!("Name: {package}\nVersion: 1.9\n"),
            );
    }
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    let watcher = Watcher::new(
        http,
        FactoryClient::new(obs),
        Some(Box::new(FailingUpstream)),
        live(),
    );
    let (_entries, coverage) = watcher.check_packages(&["foo", "bar"], &[]);
    let confirm: Vec<_> = coverage
        .warnings
        .iter()
        .filter(|w| w.contains("upstream confirm failed"))
        .collect();
    assert_eq!(confirm.len(), 1, "{:?}", coverage.warnings);
    assert!(
        confirm[0].contains("for 2 package(s): foo, bar"),
        "{}",
        confirm[0]
    );
}

#[test]
fn confirm_error_on_newer_stays_visible_when_older_queues() {
    // The lone Anitya 2.1 reaches the upstream check and
    // errors; the older multi-source Repology 2.0 still
    // queues, but the error is not dropped with the fallback:
    // coverage stays Partial and names the failure, so a
    // possibly-missed newer release never reads Complete.
    let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": [{"name": "foo", "stable_versions": ["2.1"]}]}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    let watcher = Watcher::new(
        http,
        FactoryClient::new(obs),
        Some(Box::new(FailingUpstream)),
        live(),
    );
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0");
    assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
    assert!(
        coverage
            .warnings
            .iter()
            .any(|w| w.contains("upstream confirm failed for foo")),
        "{:?}",
        coverage.warnings
    );
}

#[test]
fn probed_package_counts_as_checked() {
    // The positive side of the flag: a package whose collectors
    // ran is probed even when no candidate confirms.
    let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let check = watcher.check_package("foo").unwrap();
    assert!(check.probed);
    assert!(!check.outcomes.is_empty());
}

#[test]
fn all_error_sweep_reads_partial_not_complete() {
    // Every package errors before probing (no canned spec
    // URL): the sweep checked nothing, so it never reads
    // Complete — and the failed package is named, not just
    // logged.
    let http = FakeHttpClient::new();
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["bad"], &[]);
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 0);
    assert_eq!(coverage.failed, vec!["bad".to_string()]);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec![],
            undetermined: vec!["bad".to_string()],
        }
    );
}

#[test]
fn lost_source_reads_partial_not_silent() {
    // A lost source read: Anitya fails (no canned
    // response — the retry-then-swallow path in the skill), but
    // Repology determines the package, so the entry is still
    // queued — and the sweep reads Partial with the lost source
    // named, never a clean Complete.
    let http = FakeHttpClient::new()
    .with(
        "https://repology.org/api/v1/project/good",
        r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
    )
    .with(
        "https://distrowatch.com/table.php?distribution=opensuse",
        "<table><tr><td>bar</td><td>1.0</td></tr></table>",
    )
    .with(
        "https://api.opensuse.org/source/openSUSE:Factory/good/good.spec",
        "Name: good\nVersion: 1.9\n",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["good"], &[]);
    assert_eq!(entries.len(), 1);
    assert_eq!(coverage.checked, 1);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec!["anitya".to_string()],
            undetermined: vec![],
        }
    );
    assert_eq!(coverage.packages[0].lost, vec!["anitya".to_string()]);
    assert_eq!(coverage.warnings.len(), 1);
    assert!(coverage.warnings[0].contains("anitya"));
}

#[test]
fn spec_resolved_github_confirm_presents_the_configured_token() {
    // The production checker is built per package from the
    // spec's forge: it must carry the watcher's forge
    // token, or the confirm reads unauthenticated at
    // 60/hour and a sweep confirm-fails on quota timing.
    // The fake serves the releases list only to the
    // fixture token, so an unauthenticated read cannot
    // confirm the lone Anitya candidate.
    let http = sweep_http(&[("foo", "1.9", "1.9")])
        .with("https://repology.org/api/v1/project/foo", "[]")
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}], "total_items": 1}"#,
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: %{name}-%{version}.tar.zst\n",
        )
        .with_bearer(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            "tok-fixture",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_forge_tokens(Some("tok-fixture".to_string()), Default::default());
    let check = watcher.check_package("foo").unwrap();
    let entry = check.entry.expect("token-confirmed candidate queues");
    assert_eq!(entry.upstream_version, "2.0");
    assert_eq!(http.bearer_gets().len(), 1);
}

#[test]
fn forbidden_is_repository_local_in_the_sweep() {
    // Two packages, same forge token: foo's repository
    // answers 403, bar's is accessible. The denial is
    // foo's alone — bar still confirms and queues,
    // while foo reads undetermined.
    let mut http = sweep_http(&[("foo", "1.9", "1.9"), ("bar", "1.9", "1.9")]);
    for package in ["foo", "bar"] {
        http = http
            .with(
                &format!(
                    "https://repology.org/api/v1/project/{}",
                    crate::collectors::encode_path(package)
                ),
                "[]",
            )
            .with(
                &format!(
                    "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                    crate::collectors::encode_query(package)
                ),
                &format!(
                    r#"{{"items": [{{"name": "{package}", "stable_versions": ["2.0"]}}], "total_items": 1}}"#
                ),
            )
            .with(
                &crate::test_support::obs_file_url(
                    geectl::obs::OBS_API_BASE,
                    "openSUSE:Factory",
                    package,
                    &format!("{package}.spec"),
                ),
                &format!(
                    "Name: {package}\nVersion: 1.9\nURL: https://github.com/owner/{package}\nSource0: %{{name}}-%{{version}}.tar.zst\n"
                ),
            );
    }
    let http = http
        .with_status(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            403,
            "forbidden",
        )
        .with(
            "https://api.github.com/repos/owner/bar/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_forge_tokens(Some("tok-fixture".to_string()), Default::default());
    let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &[]);
    assert_eq!(entries.len(), 1, "accessible bar must queue: {entries:?}");
    assert_eq!(entries[0].package, "bar");
    assert_eq!(http.bearer_gets().len(), 2, "{:?}", http.bearer_gets());
    assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
}

#[test]
fn unauthenticated_401_confirm_does_not_stop_the_sweep() {
    // No forge token: foo's public confirm read answers
    // 401 (a proxy refusal, no credential presented).
    // That is a plain failure, never an auth rejection:
    // bar still confirms and queues and no auth note
    // trips the sweep breaker.
    let mut http = sweep_http(&[("foo", "1.9", "1.9"), ("bar", "1.9", "1.9")]);
    for package in ["foo", "bar"] {
        http = http
            .with(
                &format!(
                    "https://repology.org/api/v1/project/{}",
                    crate::collectors::encode_path(package)
                ),
                "[]",
            )
            .with(
                &format!(
                    "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                    crate::collectors::encode_query(package)
                ),
                &format!(
                    r#"{{"items": [{{"name": "{package}", "stable_versions": ["2.0"]}}], "total_items": 1}}"#
                ),
            )
            .with(
                &crate::test_support::obs_file_url(
                    geectl::obs::OBS_API_BASE,
                    "openSUSE:Factory",
                    package,
                    &format!("{package}.spec"),
                ),
                &format!(
                    "Name: {package}\nVersion: 1.9\nURL: https://github.com/owner/{package}\nSource0: %{{name}}-%{{version}}.tar.zst\n"
                ),
            );
    }
    let http = http
        .with_status(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            401,
            "unauthorized",
        )
        .with(
            "https://api.github.com/repos/owner/bar/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let _ = crate::error::take_auth_rejection();
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &[]);
    assert_eq!(entries.len(), 1, "accessible bar must queue: {entries:?}");
    assert_eq!(entries[0].package, "bar");
    assert_eq!(http.bearer_gets().len(), 0, "{:?}", http.bearer_gets());
    assert_eq!(crate::error::take_auth_rejection(), None);
    assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
}

#[test]
fn unauthenticated_401_date_veto_does_not_trip_the_auth_note() {
    // Multi-source candidate confirms without the forge;
    // the date veto asks unauthenticated and gets 401.
    // No credential was presented: the string verdict
    // stands, coverage reads Partial, and no auth note
    // trips the breaker.
    let http = sweep_http(&[("foo", "1.9", "2.0")])
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: %{name}-%{version}.tar.zst\n",
        )
        .with_status(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            401,
            "unauthorized",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let _ = crate::error::take_auth_rejection();
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "string verdict stands: {entries:?}");
    assert_eq!(crate::error::take_auth_rejection(), None);
    assert!(
        coverage
            .warnings
            .iter()
            .any(|warning| warning.contains("date check failed")),
        "{:?}",
        coverage.warnings
    );
}

#[test]
fn unauthenticated_401_collector_lost_does_not_stop_the_sweep() {
    // A public collector read answers 401 for foo: the
    // source is lost for foo, bar still queues, and no
    // auth note trips for a credential never presented.
    let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "1.9", "2.0")]).with_status(
        "https://repology.org/api/v1/project/foo",
        401,
        "unauthorized",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let _ = crate::error::take_auth_rejection();
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &[]);
    assert_eq!(coverage.checked, 2, "{coverage:?}");
    assert!(
        entries.iter().any(|entry| entry.package == "bar"),
        "bar must queue: {entries:?}"
    );
    assert_eq!(crate::error::take_auth_rejection(), None);
}

#[test]
fn credentialed_401_confirm_still_stops_the_sweep() {
    // With a forge token, foo's 401 is a typed auth
    // rejection: the sweep notes it and stops before
    // presenting the rejected credential for bar.
    let mut http = sweep_http(&[("foo", "1.9", "1.9"), ("bar", "1.9", "1.9")]);
    for package in ["foo", "bar"] {
        http = http
            .with(
                &format!(
                    "https://repology.org/api/v1/project/{}",
                    crate::collectors::encode_path(package)
                ),
                "[]",
            )
            .with(
                &format!(
                    "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                    crate::collectors::encode_query(package)
                ),
                &format!(
                    r#"{{"items": [{{"name": "{package}", "stable_versions": ["2.0"]}}], "total_items": 1}}"#
                ),
            )
            .with(
                &crate::test_support::obs_file_url(
                    geectl::obs::OBS_API_BASE,
                    "openSUSE:Factory",
                    package,
                    &format!("{package}.spec"),
                ),
                &format!(
                    "Name: {package}\nVersion: 1.9\nURL: https://github.com/owner/{package}\nSource0: %{{name}}-%{{version}}.tar.zst\n"
                ),
            );
    }
    let http = http
        .with_status(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            401,
            "unauthorized",
        )
        .with(
            "https://api.github.com/repos/owner/bar/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let _ = crate::error::take_auth_rejection();
    let watcher = watcher_with_http(http, live())
        .with_forge_tokens(Some("tok-fixture".to_string()), Default::default());
    let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &[]);
    assert!(entries.is_empty(), "sweep must stop: {entries:?}");
    assert_eq!(http.bearer_gets().len(), 1, "{:?}", http.bearer_gets());
    assert!(crate::error::take_auth_rejection().is_some());
    assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
}

#[test]
fn date_veto_credential_error_surfaces_as_confirm_error() {
    // Multi-source candidate confirms without the forge;
    // the date veto then asks and gets 403. The string
    // verdict stands (entry queues) but the error rides
    // confirm_error, so coverage reads Partial instead
    // of a logged line hiding it.
    let http = sweep_http(&[("foo", "1.9", "2.0")])
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: %{name}-%{version}.tar.zst\n",
        )
        .with_status(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            403,
            "forbidden",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live())
        .with_forge_tokens(Some("tok-fixture".to_string()), Default::default());
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "string verdict stands");
    assert!(
        matches!(&coverage.verdict, CoverageVerdict::Partial { undetermined, .. } if undetermined == &vec!["foo".to_string()])
    );
    assert!(
        coverage
            .warnings
            .iter()
            .any(|warning| warning.contains("date check failed")),
        "{:?}",
        coverage.warnings
    );
}

fn watcher_with_upstream(
    http: &'static FakeHttpClient,
    dry_run: &'static DryRun,
    repo: &'static str,
) -> Watcher<'static> {
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    let checker = crate::collectors::upstream::GithubReleasesChecker::new(http, repo);
    Watcher::new(
        http,
        FactoryClient::new(obs),
        Some(Box::new(checker)),
        dry_run,
    )
}

#[test]
fn check_package_older_by_date_is_not_queued() {
    // flowgrind: 0.12 sorts higher than 0.8.2 but dates to 2009
    // while 0.8.2 dates to 2021 — a higher string that is an older
    // release does not read as newer.
    let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\n")
        .with(
            "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
            r#"[{"tag_name": "v0.12", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_upstream(http, live(), "owner/flowgrind");
    assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
}

#[test]
fn date_veto_is_noted_in_dry_run() {
    let dry_run = dry();
    let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\n")
        .with(
            "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
            r#"[{"tag_name": "v0.12", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_upstream(http, dry_run, "owner/flowgrind");
    assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
    assert_eq!(
        dry_run.plan(),
        vec!["[dry-run] would-skip flowgrind: 0.12 is older by release date than 0.8.2"]
    );
}

#[test]
fn tag_tracked_package_older_by_date_is_not_queued() {
    // The tag-tracked twin of the flowgrind veto: 2.0 sorts
    // higher than 1.9 but the `rust-v2.0` release dates to
    // 2009 while `rust-v1.9` dates to 2021, so the candidate
    // is not an update. The confirm passes (the tag is on the
    // tracked stream); only the date veto blocks it.
    let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
        "https://api.github.com/repos/owner/rust/releases?per_page=100",
        r#"[{"tag_name": "rust-v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  rust:\n    track:\n      forge: github\n      repo: owner/rust\n      tag_prefix: rust-v\n",
    );
    let (entries, _) = watcher.check_packages(&["rust"], &overrides);
    assert!(entries.is_empty());
    // The same candidate with newer dates queues: the veto,
    // not the confirm, is what blocked it above.
    let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
        "https://api.github.com/repos/owner/rust/releases?per_page=100",
        r#"[{"tag_name": "rust-v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, _) = watcher.check_packages(&["rust"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0");
}

#[test]
fn check_package_newer_by_date_is_queued() {
    // 2.0 sorts higher than 1.9 AND dates later — queued.
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n")
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_upstream(http, live(), "owner/foo");
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "2.0");
}

#[test]
fn check_package_equal_date_is_not_queued() {
    // Strictly newer by date: the candidate sorts higher than 1.9
    // but both releases share one date, so it is not an update.
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n")
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_upstream(http, live(), "owner/foo");
    assert!(watcher.check_package("foo").unwrap().entry.is_none());
}

#[test]
fn check_package_unknown_date_keeps_string_verdict() {
    // The candidate has a dated release but the current version has
    // none: no date evidence, so the string verdict stands.
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n")
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_upstream(http, live(), "owner/foo");
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "2.0");
}

#[test]
fn check_package_date_check_error_keeps_string_verdict() {
    // No canned releases URL: the date fetch errors, the string
    // verdict stands.
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_upstream(http, live(), "owner/foo");
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "2.0");
}

/// Canned collector responses for a sweep: each package gets a
/// multi-source Repology candidate at `repology_version`, an
/// empty Anitya list, and a spec at `factory_version`. The
/// Distrowatch table names only `bar`, so it answers for
/// nothing here unless a package is `bar`.
fn sweep_http(packages: &[(&str, &str, &str)]) -> FakeHttpClient {
    let mut http = FakeHttpClient::new().with(
        "https://distrowatch.com/table.php?distribution=opensuse",
        "<table><tr><td>bar</td><td>1.0</td></tr></table>",
    );
    for (package, factory_version, repology_version) in packages {
        let repology = format!(
            "[{{\"repo\": \"fedora_41\", \"version\": \"{repology_version}\", \"status\": \"newest\"}}, {{\"repo\": \"debian_12\", \"version\": \"{repology_version}\", \"status\": \"newest\"}}]"
        );
        http = http
            .with(
                &format!(
                    "https://repology.org/api/v1/project/{}",
                    crate::collectors::encode_path(package)
                ),
                &repology,
            )
            .with(
                &format!(
                    "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                    crate::collectors::encode_query(package)
                ),
                r#"{"items": []}"#,
            )
            .with(
                &crate::test_support::obs_file_url(
                    geectl::obs::OBS_API_BASE,
                    "openSUSE:Factory",
                    package,
                    &format!("{package}.spec"),
                ),
                &format!("Name: {package}\nVersion: {factory_version}\n"),
            )
            // No `_service` unless a test cans one: the
            // git-snapshot probe reads it for local-`Source0:`
            // components and a 404 means no snapshot shape.
            .with_status(
                &crate::test_support::obs_file_url(
                    geectl::obs::OBS_API_BASE,
                    "openSUSE:Factory",
                    package,
                    "_service",
                ),
                404,
                "not found",
            );
    }
    http
}

fn overrides_for(text: &str) -> Vec<PackageOverride> {
    crate::config::load_config_text(text)
        .unwrap()
        .package_overrides
}

#[test]
fn sibling_prefix_tag_is_never_a_candidate() {
    // The `rust` package tracks the `rust-v*` stream of a monorepo
    // whose sibling stream is `rusty-v8-*`: Repology reports 2.0
    // (multi-source, so it would confirm on its own), the releases
    // list has the sibling tag for 2.0 but no `rust-v2.0` tag.
    let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
        "https://api.github.com/repos/owner/rust/releases?per_page=100",
        r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false}]"#,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  rust:\n    track:\n      forge: github\n      repo: owner/rust\n      tag_prefix: rust-v\n",
    );
    let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].package, "rust");
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
    assert!(
        coverage.notes[0].reason.contains("rust-v"),
        "note names the stream: {}",
        coverage.notes[0].reason
    );
    // The tracked stream does have 2.0: the same candidate queues.
    let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
        "https://api.github.com/repos/owner/rust/releases?per_page=100",
        r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v2.0", "draft": false, "prerelease": false}]"#,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0");
    assert!(coverage.notes.is_empty());
}

#[test]
fn tag_suppression_stays_visible_when_fallback_needs_no_update() {
    // Repology reports 2.0, which the tracked stream does not
    // carry; Anitya reports the tracked 1.9, already packaged.
    // Confirmation returns the 1.9 fallback, so nothing queues
    // — the passed-over 2.0 must still be named, not dropped
    // with the no-update return.
    let http = sweep_http(&[("rust", "1.9", "2.0")])
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=rust&items_per_page=250",
            r#"{"items": [{"name": "rust", "stable_versions": ["1.9"]}], "total_items": 1}"#,
        )
        .with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  rust:\n    track:\n      forge: github\n      repo: owner/rust\n      tag_prefix: rust-v\n",
    );
    let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
    assert!(
        coverage.notes[0].reason.contains("2.0") && coverage.notes[0].reason.contains("rust-v"),
        "note names the suppressed candidate and stream: {}",
        coverage.notes[0].reason
    );
}

#[test]
fn tag_suppression_survives_a_lockstep_drop() {
    // The tracked fallback 1.9 queues over Factory 1.8, then
    // lockstep drops the entry (partner bar has none): nothing
    // queues in the end, so the passed-over 2.0 is named
    // alongside the lockstep note, not lost with the entry.
    let http = sweep_http(&[("rust", "1.8", "2.0"), ("bar", "2.0", "2.0")])
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=rust&items_per_page=250",
            r#"{"items": [{"name": "rust", "stable_versions": ["1.9"]}], "total_items": 1}"#,
        )
        .with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dry_run = dry();
    let watcher = watcher_with_http(http, dry_run);
    let overrides = overrides_for(
        "package_overrides:\n  rust:\n    lockstep_with: bar\n    track:\n      forge: github\n      repo: owner/rust\n      tag_prefix: rust-v\n",
    );
    let (entries, coverage) = watcher.check_packages(&["rust", "bar"], &overrides);
    assert!(entries.is_empty());
    assert!(
        coverage.notes.iter().any(|note| {
            note.package == "rust" && note.override_applied == OverrideKind::Lockstep
        }),
        "{:?}",
        coverage.notes
    );
    assert!(
        coverage.notes.iter().any(|note| {
            note.package == "rust"
                && note.override_applied == OverrideKind::Track
                && note.reason.contains("2.0")
        }),
        "tag suppression named after the drop: {:?}",
        coverage.notes
    );
    // Both suppressions print in the dry-run plan too.
    assert_eq!(
        dry_run.plan(),
        vec![
            "[dry-run] would-skip rust: lockstep partner bar has no surviving entry in this sweep",
            "[dry-run] would-skip rust: no release for 2.0 on the rust-v tag stream",
        ]
    );
}

#[test]
fn mixed_tag_error_and_rejection_names_both() {
    // Newest candidate errors, the next is proven absent from
    // the stream, the tracked fallback is already packaged:
    // the rejection note names the proven-absent version and
    // the error surfaces in coverage — neither hides the other.
    struct MixedTaggedUpstream;
    impl crate::collectors::upstream::UpstreamChecker for MixedTaggedUpstream {
        fn confirm(&self, _package: &str, _version: &str) -> Result<bool, HttpError> {
            Ok(false)
        }
        fn confirm_tagged(
            &self,
            _package: &str,
            version: &str,
            _filter: &crate::collectors::upstream::TagFilter,
        ) -> Result<bool, HttpError> {
            match version {
                "2.1" => Err(HttpError::Other("garbage upstream body".to_string())),
                "1.9" => Ok(true),
                _ => Ok(false),
            }
        }
    }
    let http = sweep_http(&[("rust", "1.9", "2.1")])
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=rust&items_per_page=250",
            r#"{"items": [{"name": "rust", "stable_versions": ["2.0"]}], "total_items": 1}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>rust</td><td>1.9</td></tr></table>",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    let watcher = Watcher::new(
        http,
        FactoryClient::new(obs),
        Some(Box::new(MixedTaggedUpstream)),
        live(),
    );
    let overrides =
        overrides_for("package_overrides:\n  rust:\n    track:\n      tag_prefix: rust-v\n");
    let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
    assert!(
        coverage.notes[0].reason.contains("2.0"),
        "note names the proven-absent candidate: {}",
        coverage.notes[0].reason
    );
    assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
    assert!(
        coverage
            .warnings
            .iter()
            .any(|w| w.contains("upstream confirm failed for rust")),
        "{:?}",
        coverage.warnings
    );
}

#[test]
fn tag_confirm_error_is_not_a_tag_rejection_note() {
    // The tag checker errors: absence from the stream is
    // unknown, so no note may claim "no release on the stream"
    // — the confirm error surfaces in coverage instead.
    struct FailingTaggedUpstream;
    impl crate::collectors::upstream::UpstreamChecker for FailingTaggedUpstream {
        fn confirm(&self, _package: &str, _version: &str) -> Result<bool, HttpError> {
            Err(HttpError::Other("garbage upstream body".to_string()))
        }
        fn confirm_tagged(
            &self,
            package: &str,
            version: &str,
            _filter: &crate::collectors::upstream::TagFilter,
        ) -> Result<bool, HttpError> {
            self.confirm(package, version)
        }
    }
    let http = sweep_http(&[("rust", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
    let watcher = Watcher::new(
        http,
        FactoryClient::new(obs),
        Some(Box::new(FailingTaggedUpstream)),
        live(),
    );
    let overrides =
        overrides_for("package_overrides:\n  rust:\n    track:\n      tag_prefix: rust-v\n");
    let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
    assert!(entries.is_empty());
    assert!(coverage.notes.is_empty(), "{:?}", coverage.notes);
    assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
    assert!(
        coverage
            .warnings
            .iter()
            .any(|w| w.contains("upstream confirm failed for rust")),
        "{:?}",
        coverage.warnings
    );
}

#[test]
fn tag_track_without_a_checker_notes_instead_of_queueing() {
    // A tag prefix with no forge/repo and no attached checker
    // cannot be verified: the candidate never queues, and the
    // note says so instead of silently dropping the package.
    let http = sweep_http(&[("rust", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides =
        overrides_for("package_overrides:\n  rust:\n    track:\n      tag_prefix: rust-v\n");
    let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
    assert!(
        coverage.notes[0].reason.contains("cannot be verified"),
        "note names the missing checker: {}",
        coverage.notes[0].reason
    );
}

#[test]
fn tag_regex_track_filters_the_stream() {
    let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
        "https://api.github.com/repos/owner/rust/releases?per_page=100",
        r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}]"#,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  rust:\n    track:\n      forge: github\n      repo: owner/rust\n      tag_regex: ^rust-v\n",
    );
    let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
}

#[test]
fn registry_track_ignores_other_collectors() {
    // Only PyPI counts for this package, and PyPI has no
    // candidate for a non-Python name — Repology's 2.0 is noted,
    // never queued.
    let http = sweep_http(&[("foo", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for("package_overrides:\n  foo:\n    track:\n      registry: pypi\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
    assert!(
        coverage.notes[0].reason.contains("repology") && coverage.notes[0].reason.contains("2.0"),
        "note names the ignored candidate: {}",
        coverage.notes[0].reason
    );
    // Tracking repology queues the same candidate.
    let http = sweep_http(&[("foo", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    track:\n      registry: repology\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert_eq!(entries.len(), 1);
    assert!(coverage.notes.is_empty());
}

#[test]
fn crates_track_originates_candidate_for_service_tarball_package() {
    // A `_service` tar_scm Rust package: local `Source0:`
    // naming no registry, GitHub `URL:`, no Anitya project,
    // Repology empty. Without a track no collector originates
    // a candidate and the GitHub checker has nothing to
    // confirm; `track: {registry: crates}` runs the crates.io
    // collector by package name and the checker confirms it.
    let make_http = || {
        sweep_http(&[("geectl", "0.4.4", "0.4.4")])
        .with("https://repology.org/api/v1/project/geectl", "[]")
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/geectl/geectl.spec",
            "Name: geectl\nVersion: 0.4.4\nURL: https://github.com/geckonia/geectl\nSource0: %{name}-%{version}.tar.zst\n",
        )
        .with(
            "https://index.crates.io/ge/ec/geectl",
            "{\"name\":\"geectl\",\"vers\":\"0.4.5\",\"yanked\":false}\n",
        )
        .with(
            "https://api.github.com/repos/geckonia/geectl/releases?per_page=100",
            r#"[{"tag_name": "v0.4.5", "draft": false, "prerelease": false}]"#,
        )
    };
    let http: &'static FakeHttpClient = Box::leak(Box::new(make_http()));
    let watcher = watcher_with_http(http, live());
    let (entries, _) = watcher.check_packages(&["geectl"], &[]);
    assert!(
        entries.is_empty(),
        "no track: nothing originates a candidate"
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(make_http()));
    let watcher = watcher_with_http(http, live());
    let overrides =
        overrides_for("package_overrides:\n  geectl:\n    track:\n      registry: crates\n");
    let (entries, coverage) = watcher.check_packages(&["geectl"], &overrides);
    assert_eq!(
        entries.len(),
        1,
        "notes: {:?} verdict: {:?}",
        coverage.notes,
        coverage.verdict
    );
    assert_eq!(entries[0].upstream_version, "0.4.5");
    assert_eq!(entries[0].source, "crates");
    assert!(coverage.notes.is_empty());
}

#[test]
fn npm_track_originates_candidate_and_routes_around_source0_registry() {
    // Track npm on a local-`Source0:` package originates the
    // candidate; track crates differing from a PyPI
    // `Source0:` runs the crates collector instead of
    // partitioning an always-empty set.
    let http = sweep_http(&[("foo", "1.9", "1.9")])
        .with("https://repology.org/api/v1/project/foo", "[]")
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: %{name}-%{version}.tar.zst\n",
        )
        .with(
            "https://registry.npmjs.org/foo",
            r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
        )
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0.0", "draft": false, "prerelease": false}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for("package_overrides:\n  foo:\n    track:\n      registry: npm\n");
    let (entries, _) = watcher.check_packages(&["foo"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].source, "npm");

    let http = sweep_http(&[("geectl", "0.4.4", "0.4.4")])
        .with("https://repology.org/api/v1/project/geectl", "[]")
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/geectl/geectl.spec",
            "Name: geectl\nVersion: 0.4.4\nURL: https://github.com/geckonia/geectl\nSource0: https://files.pythonhosted.org/packages/geectl-0.4.4.tar.gz\n",
        )
        .with(
            "https://index.crates.io/ge/ec/geectl",
            "{\"name\":\"geectl\",\"vers\":\"0.4.5\",\"yanked\":false}\n",
        )
        .with(
            "https://api.github.com/repos/geckonia/geectl/releases?per_page=100",
            r#"[{"tag_name": "v0.4.5", "draft": false, "prerelease": false}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides =
        overrides_for("package_overrides:\n  geectl:\n    track:\n      registry: crates\n");
    let (entries, _) = watcher.check_packages(&["geectl"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].source, "crates");

    // Track pypi differing from a crates `Source0:` runs the
    // PyPI collector by package name.
    let http = sweep_http(&[("foo", "1.9", "1.9")])
        .with("https://repology.org/api/v1/project/foo", "[]")
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: https://crates.io/api/v1/crates/foo/%{version}/download\n",
        )
        .with(
            "https://pypi.org/pypi/foo/json",
            r#"{"info": {"name": "foo", "version": "2.0"}}"#,
        )
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for("package_overrides:\n  foo:\n    track:\n      registry: pypi\n");
    let (entries, _) = watcher.check_packages(&["foo"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].source, "pypi");
}

#[test]
fn registry_track_keeps_other_collectors_for_confirmation() {
    // A registry-only track must not discard every other
    // collector: a single-source PyPI candidate could never
    // confirm — PyPI has no upstream checker and nothing left
    // to agree with it. The track selects the candidate; the
    // other collectors still corroborate it.
    let http = sweep_http(&[("python3-requests", "1.9", "2.0")]).with(
        "https://pypi.org/pypi/requests/json",
        r#"{"info": {"name": "requests", "version": "2.0"}}"#,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n",
    );
    let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0");
    assert_eq!(entries[0].source, "pypi");
    assert!(coverage.notes.is_empty());
}

#[test]
fn registry_track_disagreeing_collectors_do_not_confirm() {
    // The disagreeing control: PyPI says 2.0, Repology says
    // 2.1 — no same-version agreement and no upstream checker,
    // so nothing queues; the dropped Repology candidate is
    // noted, never silent.
    let http = sweep_http(&[("python3-requests", "1.9", "2.1")]).with(
        "https://pypi.org/pypi/requests/json",
        r#"{"info": {"name": "requests", "version": "2.0"}}"#,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n",
    );
    let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
    assert!(
        coverage.notes[0].reason.contains("repology") && coverage.notes[0].reason.contains("2.1"),
        "note names the ignored candidate: {}",
        coverage.notes[0].reason
    );
}

#[test]
fn stale_repology_does_not_suppress_agreeing_newer_secondaries() {
    // Repology is stale at 2.0 with a single `newest` repo, so
    // it does not confirm on its own; Anitya and PyPI agree on
    // the newer 2.1, which queues instead of being suppressed
    // by the primary.
    let http = sweep_http(&[("python3-requests", "1.9", "2.0")])
        .with(
            "https://repology.org/api/v1/project/python3-requests",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=python3-requests&items_per_page=250",
            r#"{"items": [{"name": "python3-requests", "stable_versions": ["2.1"]}], "total_items": 1}"#,
        )
        .with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.1"}}"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["python3-requests"], &[]);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.1");
    assert_eq!(entries[0].source, "anitya");
    assert!(coverage.notes.is_empty());
}

#[test]
fn registry_track_dropped_agreement_never_queues() {
    // The track selects PyPI: Repology and Anitya agreeing on a
    // newer 2.1 corroborate each other, never the tracked 2.0,
    // so nothing queues and the note names the passed-over
    // version.
    let http = sweep_http(&[("python3-requests", "1.9", "2.1")])
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=python3-requests&items_per_page=250",
            r#"{"items": [{"name": "python3-requests", "stable_versions": ["2.1"]}], "total_items": 1}"#,
        )
        .with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0"}}"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n",
    );
    let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
    assert!(
        coverage.notes[0].reason.contains("2.1"),
        "note names the ignored candidate: {}",
        coverage.notes[0].reason
    );
}

#[test]
fn registry_track_corroborating_candidate_is_not_noted_as_ignored() {
    // The corroborating Repology candidate confirmed the
    // tracked PyPI version; the pin suppresses the entry, so
    // only the pin note appears — the registry note must not
    // claim the corroborator was ignored.
    let http = sweep_http(&[("python3-requests", "1.9", "2.0")]).with(
        "https://pypi.org/pypi/requests/json",
        r#"{"info": {"name": "requests", "version": "2.0"}}"#,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n    pin: 1.9\n",
    );
    let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Pin);
}

#[test]
fn registry_note_survives_alongside_a_pin_in_dry_run() {
    // The pin suppresses the tracked PyPI candidate, but the
    // track also passed over a newer Anitya candidate: the
    // dry-run plan names both suppressions, not just the pin.
    // Repology agrees with the tracked version, so the
    // candidate confirms and reaches the pin; Anitya disagrees,
    // so it is the registry note.
    let http = sweep_http(&[("python3-requests", "1.9", "2.0")])
        .with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0"}}"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=python3-requests&items_per_page=250",
            r#"{"items": [{"name": "python3-requests", "version": "2.1", "stable_versions": ["2.1"], "versions": ["2.1"]}], "items_per_page": 250, "page": 1, "total_items": 1}"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dry_run = dry();
    let watcher = watcher_with_http(http, dry_run);
    let overrides = overrides_for(
        "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n    pin: 1.9\n",
    );
    let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 2);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
    assert!(
        coverage.notes[0].reason.contains("anitya") && coverage.notes[0].reason.contains("2.1"),
        "note names the ignored candidate: {}",
        coverage.notes[0].reason
    );
    assert_eq!(coverage.notes[1].override_applied, OverrideKind::Pin);
    assert_eq!(
        dry_run.plan(),
        vec![
            "[dry-run] would-skip python3-requests: pinned at 1.9; candidate 2.0 not queued",
            "[dry-run] would-skip python3-requests: track registry pypi ignored candidate 2.1 from anitya (newer than Factory 1.9)",
        ]
    );
}

#[test]
fn pinned_package_yields_a_note_not_an_entry() {
    let http = sweep_http(&[("foo", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for("package_overrides:\n  foo:\n    pin: 1.9\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].package, "foo");
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Pin);
    assert!(
        coverage.notes[0].reason.contains("1.9") && coverage.notes[0].reason.contains("2.0"),
        "note names the pin and the candidate: {}",
        coverage.notes[0].reason
    );
    // A candidate at the pin queues normally.
    let http = sweep_http(&[("foo", "1.8", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for("package_overrides:\n  foo:\n    pin: 2.0\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert_eq!(entries.len(), 1);
    assert!(coverage.notes.is_empty());
    // A suffixed-major package pinned to its line: the new major
    // notes, never queues.
    let http = sweep_http(&[("ffmpeg-4", "4.6", "5.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for("package_overrides:\n  ffmpeg-4:\n    pin: 4.7.1\n");
    let (entries, coverage) = watcher.check_packages(&["ffmpeg-4"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Pin);
}

#[test]
fn v_prefixed_pin_at_the_candidate_queues() {
    // A pin spelled `v2.0` caps at the 2.0 release: the
    // plain-spelled candidate at the pin queues, it does
    // not read as newer than the pin and suppress.
    let http = sweep_http(&[("foo", "1.8", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for("package_overrides:\n  foo:\n    pin: v2.0\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert_eq!(entries.len(), 1);
    assert!(coverage.notes.is_empty(), "{:?}", coverage.notes);
}

#[test]
fn skipped_package_yields_a_note_with_its_reason() {
    let http = sweep_http(&[("foo", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dry_run = dry();
    let watcher = watcher_with_http(http, dry_run);
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 0);
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Skip);
    assert_eq!(coverage.notes[0].reason, "deliberately pinned upstream");
    assert_eq!(
        dry_run.plan(),
        vec!["[dry-run] would-skip foo: deliberately pinned upstream"]
    );
    // The skip never probed the package: no collector read ran.
    assert!(http.gets().is_empty());
}

#[test]
fn skip_beats_pin_for_the_same_package() {
    let http = sweep_http(&[("foo", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides =
        overrides_for("package_overrides:\n  foo:\n    skip: skip wins\n    pin: 1.9\n");
    let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
    assert!(entries.is_empty());
    // One note, the skip — never probed, so no pin note either.
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Skip);
    assert_eq!(coverage.notes[0].reason, "skip wins");
    assert!(http.gets().is_empty());
}

#[test]
fn lockstep_entry_needs_its_partner_in_the_same_sweep() {
    let overrides = overrides_for(
        "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n",
    );
    // Both have candidates: both queue.
    let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
    assert_eq!(entries.len(), 2);
    assert!(coverage.notes.is_empty());
    // Only foo has a candidate: foo notes the missing partner.
    let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "2.0", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(coverage.notes[0].package, "foo");
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Lockstep);
    assert!(
        coverage.notes[0].reason.contains("bar"),
        "note names the missing partner: {}",
        coverage.notes[0].reason
    );
    // A chain drops in order: C is up to date, so B drops, then
    // A drops on B — one pass would keep A on B's pre-drop entry.
    let overrides = overrides_for(
        "packages:\n  - a\n  - b\n  - c\npackage_overrides:\n  a:\n    lockstep_with: b\n  b:\n    lockstep_with: c\n",
    );
    let http = sweep_http(&[
        ("a", "1.9", "2.0"),
        ("b", "1.9", "2.0"),
        ("c", "2.0", "2.0"),
    ]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["a", "b", "c"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 2);
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.package == "a" && note.override_applied == OverrideKind::Lockstep)
    );
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.package == "b" && note.override_applied == OverrideKind::Lockstep)
    );
}

#[test]
fn lockstep_drop_reports_a_skip_without_a_queue_message_in_dry_run() {
    // The finding: the sweep printed "would queue" when the
    // candidate was found, before the lockstep filter dropped
    // it — the dry run said it would queue A while the sweep
    // removed A. A missing partner now yields only its skip
    // reason, never a queue message.
    let overrides = overrides_for(
        "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n",
    );
    let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "2.0", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dry_run = dry();
    let watcher = watcher_with_http(http, dry_run);
    let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 1);
    assert_eq!(
        dry_run.plan(),
        vec!["[dry-run] would-skip foo: lockstep partner bar has no surviving entry in this sweep"]
    );
}

#[test]
fn lockstep_transitive_drop_reports_each_skip_without_queue_messages_in_dry_run() {
    // A chain drops in order (C up to date, so B drops, then A
    // drops on B): every suppression reports its skip reason
    // and no dropped package prints a queue message.
    let overrides = overrides_for(
        "packages:\n  - a\n  - b\n  - c\npackage_overrides:\n  a:\n    lockstep_with: b\n  b:\n    lockstep_with: c\n",
    );
    let http = sweep_http(&[
        ("a", "1.9", "2.0"),
        ("b", "1.9", "2.0"),
        ("c", "2.0", "2.0"),
    ]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dry_run = dry();
    let watcher = watcher_with_http(http, dry_run);
    let (entries, coverage) = watcher.check_packages(&["a", "b", "c"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 2);
    assert_eq!(
        dry_run.plan(),
        vec![
            "[dry-run] would-skip a: lockstep partner b has no surviving entry in this sweep",
            "[dry-run] would-skip b: lockstep partner c has no surviving entry in this sweep",
        ]
    );
}

#[test]
fn lockstep_survivors_still_report_queue_decisions_in_dry_run() {
    // Both partners have candidates: both survive lockstep and
    // both queue decisions print, with no skip reason.
    let overrides = overrides_for(
        "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n",
    );
    let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dry_run = dry();
    let watcher = watcher_with_http(http, dry_run);
    let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
    assert_eq!(entries.len(), 2);
    assert!(coverage.notes.is_empty());
    assert_eq!(
        dry_run.plan(),
        vec![
            "[dry-run] would queue: bar 1.9 -> 2.0 (source: repology)",
            "[dry-run] would queue: foo 1.9 -> 2.0 (source: repology)",
        ]
    );
}

#[test]
fn lockstep_partner_suppressed_by_a_pin_has_no_surviving_entry() {
    // The partner DID have a candidate — the pin ate it — so
    // the lockstep note must not claim it had none: it has no
    // surviving entry. Both suppressions show in the dry run.
    let overrides = overrides_for(
        "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n  bar:\n    pin: 1.9\n",
    );
    let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "1.9", "2.0")]);
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let dry_run = dry();
    let watcher = watcher_with_http(http, dry_run);
    let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
    assert!(entries.is_empty());
    assert_eq!(coverage.notes.len(), 2);
    assert_eq!(coverage.notes[0].package, "bar");
    assert_eq!(coverage.notes[0].override_applied, OverrideKind::Pin);
    assert_eq!(coverage.notes[1].package, "foo");
    assert_eq!(coverage.notes[1].override_applied, OverrideKind::Lockstep);
    assert!(
        coverage.notes[1].reason.contains("no surviving entry"),
        "note describes the missing entry, not a missing candidate: {}",
        coverage.notes[1].reason
    );
    assert_eq!(
        dry_run.plan(),
        vec![
            "[dry-run] would-skip bar: pinned at 1.9; candidate 2.0 not queued",
            "[dry-run] would-skip foo: lockstep partner bar has no surviving entry in this sweep",
        ]
    );
}

#[test]
fn source0_pypi_behind_newer_github_tag_yields_pypi_version() {
    // The issue's first fixture: PyPI serves Source0 while a
    // GitHub tag (via Repology) is newer — the PyPI version
    // decides, the tag is not a consumable release. The GitHub
    // releases URL is deliberately NOT canned: the forge checker
    // is never consulted for a registry-decided candidate.
    let http = source0_http("python3-requests", "3.0", "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n")
        .with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0"}}"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    // No injected checker: this is the production shape
    // (`Watcher::new(..., None, ...)` in main.rs).
    let watcher = watcher_with_http(http, live());
    let entry = watcher
        .check_package("python3-requests")
        .unwrap()
        .entry
        .unwrap();
    assert_eq!(entry.upstream_version, "2.0");
    assert_eq!(entry.source, "pypi");
}

#[test]
fn tag_filter_does_not_gate_registry_decided_candidate() {
    // Registry authority over the tag track: the spec's
    // Source0 registry decides, and a track tag filter never
    // gates its candidate — the registry's latest stable is
    // the consumable release by definition, so no tag stream
    // applies. The `rust-v` prefix would reject `2.0` if it
    // were applied; the entry still queues, with no
    // tag-rejection note, and the track forge is never
    // consulted (its releases URL is not canned).
    let http = source0_http("python3-requests", "3.0", "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n")
        .with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0"}}"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  python3-requests:\n    track:\n      forge: github\n      repo: owner/requests\n      tag_prefix: rust-v\n",
    );
    let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0");
    assert_eq!(entries[0].source, "pypi");
    assert!(coverage.notes.is_empty());
    assert!(
        !http
            .gets()
            .iter()
            .any(|u| u.contains("api.github.com/repos/owner/requests/releases"))
    );
}

#[test]
fn production_wired_watcher_skips_older_by_date_tag() {
    // The issue's second fixture: a newer-by-string but
    // older-by-date tag is skipped by a watcher built the way
    // production builds it (no injected checker) — the forge is
    // resolved from the spec itself.
    let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://github.com/owner/flowgrind\nSource0: https://github.com/owner/flowgrind/archive/refs/tags/v%{version}.tar.gz\n")
        .with(
            "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
            r#"[{"tag_name": "v0.12", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
}

#[test]
fn production_wired_gitlab_watcher_skips_older_by_date_tag() {
    // The GitLab twin of the GitHub skip fixture: the tags
    // checker is wired from the spec's URL:, and the older-by-
    // date tag is skipped in a production-wired watcher.
    let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://gitlab.com/owner/flowgrind\n")
        .with(
            "https://gitlab.com/api/v4/projects/owner%2Fflowgrind/repository/tags?per_page=100",
            r#"[{"name": "v0.12", "commit": {"committed_date": "2009-01-15T00:00:00Z"}}, {"name": "v0.8.2", "commit": {"committed_date": "2021-06-01T00:00:00Z"}}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
}

#[test]
fn lost_source0_registry_is_partial_with_package_undetermined() {
    // The issue's third fixture: the Source0 registry does not
    // answer (no canned PyPI response — a transport failure, so
    // the read is Lost), while Repology answers 2.0. The package
    // is undetermined anyway: a forge tag is not a release this
    // package can consume, so there is no fallback.
    let http = source0_http(
        "foo",
        "2.0",
        "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: https://files.pythonhosted.org/packages/source/f/foo/foo-1.9.tar.gz\n",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 1);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec!["pypi".to_string()],
            undetermined: vec!["foo".to_string()],
        }
    );
    assert_eq!(coverage.packages[0].lost, vec!["pypi".to_string()]);
    assert!(
        coverage
            .warnings
            .iter()
            .any(|w| w.contains("pypi") && w.contains("foo"))
    );
}

#[test]
fn malformed_source0_npm_is_partial_with_package_undetermined() {
    // A 200-with-`{}` from the Source0 registry is a failed
    // read, not a miss: Repology answers a newer 3.0, but the
    // package stays undetermined instead of falling back to it.
    let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n")
        .with("https://registry.npmjs.org/foo", "{}")
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v3.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.0", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["nodejs-foo"], &[]);
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 1);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec!["npm".to_string()],
            undetermined: vec!["nodejs-foo".to_string()],
        }
    );
    assert_eq!(coverage.packages[0].lost, vec!["npm".to_string()]);
}

#[test]
fn malformed_source0_crates_is_partial_with_package_undetermined() {
    // Same, through crates.io: a sparse-index body that is
    // not an index entry is structurally incomplete, so the
    // newer Repology 3.0 must not win by fallback.
    let http = source0_http("foo", "3.0", "Name: foo\nVersion: 1.0.0\nURL: https://github.com/owner/foo\nSource0: https://static.crates.io/crates/foo/foo-1.0.0.crate\n")
        .with(
            "https://index.crates.io/3/f/foo",
            r#"{"crate": {"name": "foo", "max_stable_version": "2.0.0"}, "versions": null}"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 1);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec!["crates".to_string()],
            undetermined: vec!["foo".to_string()],
        }
    );
    assert_eq!(coverage.packages[0].lost, vec!["crates".to_string()]);
}

#[test]
fn malformed_source0_pypi_is_partial_with_package_undetermined() {
    // Same, through PyPI: a response naming a pre-release
    // version but listing no releases is structurally
    // incomplete, so the newer Repology 3.0 must not win by
    // fallback.
    let http = source0_http("foo", "3.0", "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: https://files.pythonhosted.org/packages/source/f/foo/foo-1.9.tar.gz\n")
        .with(
            "https://pypi.org/pypi/foo/json",
            r#"{"info": {"name": "foo", "version": "2.0rc1"}}"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 1);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec!["pypi".to_string()],
            undetermined: vec!["foo".to_string()],
        }
    );
    assert_eq!(coverage.packages[0].lost, vec!["pypi".to_string()]);
}

#[test]
fn source0_registry_404_falls_back_to_other_collectors() {
    // A 404 from the registry is an answer ("no such package
    // there"), not a loss: the normal confirmation flow runs.
    let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: https://files.pythonhosted.org/packages/source/f/foo/foo-1.9.tar.gz\n")
        .with_status("https://pypi.org/pypi/foo/json", 404, "not found")
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0");
    assert_eq!(entries[0].source, "repology");
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
}

#[test]
fn source0_npm_behind_newer_tag_yields_npm_version() {
    let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n")
        .with(
            "https://registry.npmjs.org/foo",
            r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
        )
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v3.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.0", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher.check_package("nodejs-foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "2.0.0");
    assert_eq!(entry.source, "npm");
}

#[test]
fn source0_npm_encoded_scope_behind_newer_tag_yields_npm_version() {
    // The scoped Source0 arrives percent-encoded
    // (`@scope%2Fpkg`): the registry lookup and the candidate
    // must be the same `@scope/pkg` the literal form yields.
    let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/@scope%2Fpkg/-/pkg-1.0.0.tgz\n")
        .with(
            "https://registry.npmjs.org/@scope%2Fpkg",
            r#"{"name": "@scope/pkg", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher.check_package("nodejs-foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "2.0.0");
    assert_eq!(entry.source, "npm");
}

#[test]
fn source0_npm_literal_scope_behind_newer_tag_yields_npm_version() {
    // The literal form of the same scoped Source0 must reach
    // the same registry lookup and candidate as the encoded
    // form above.
    let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz\n")
        .with(
            "https://registry.npmjs.org/@scope%2Fpkg",
            r#"{"name": "@scope/pkg", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher.check_package("nodejs-foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "2.0.0");
    assert_eq!(entry.source, "npm");
}

#[test]
fn source0_crates_behind_newer_tag_yields_crates_version() {
    let http = source0_http("foo", "3.0", "Name: foo\nVersion: 1.0.0\nURL: https://github.com/owner/foo\nSource0: https://static.crates.io/crates/foo/foo-1.0.0.crate\n")
        .with(
            "https://index.crates.io/3/f/foo",
            "{\"name\":\"foo\",\"vers\":\"1.0.0\",\"yanked\":false,\"pubtime\":\"2022-01-01T00:00:00Z\"}\n{\"name\":\"foo\",\"vers\":\"2.0.0\",\"yanked\":false,\"pubtime\":\"2024-01-15T10:30:00Z\"}",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "2.0.0");
    assert_eq!(entry.source, "crates");
}

#[test]
fn service_fallback_wires_forge_checker() {
    // A pinned-snapshot package: homepage URL:, bare local
    // Source0: — the real upstream is the `_service` obs_scm
    // URL, and the date veto runs on the forge it names.
    let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://flowgrind.example.com\nSource0: flowgrind-0.8.2.tar.gz\n")
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/flowgrind/_service",
            "<services><service name=\"obs_scm\"><param name=\"url\">https://github.com/owner/flowgrind.git</param></service></services>",
        )
        .with(
            "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
            r#"[{"tag_name": "v0.12", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
}

#[test]
fn service_fallback_missing_service_proceeds_normally() {
    // A missing `_service` (a 404) just means no fallback: the
    // package proceeds through normal confirmation instead of
    // failing the check. A failed lookup is a different arm —
    // see the sibling test below — so the fixture cans a
    // genuine 404, not an uncanned URL: the fake maps an
    // uncanned URL to a transport error, which must fail.
    // Here the multi-source Repology 0.12 confirms on its own
    // and, with no forge checker wired, no date veto runs, so
    // the entry queues.
    let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://flowgrind.example.com\nSource0: flowgrind-0.8.2.tar.gz\n")
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/flowgrind/_service",
            404,
            "",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["flowgrind"], &[]);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "0.12");
    assert_eq!(entries[0].source, "repology");
    assert_eq!(coverage.checked, 1);
    assert!(coverage.failed.is_empty());
    assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    assert!(coverage.packages[0].lost.is_empty());
}

#[test]
fn service_fallback_failed_lookup_is_partial_with_package_undetermined() {
    // A failed `_service` lookup (here a 500) is not absence:
    // the forge date veto it would have wired is unknown, so
    // the check fails and the package reports as partial
    // coverage instead of silently queueing without the veto.
    let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://flowgrind.example.com\nSource0: flowgrind-0.8.2.tar.gz\n")
        .with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/flowgrind/_service",
            500,
            "",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["flowgrind"], &[]);
    assert!(entries.is_empty());
    assert_eq!(coverage.checked, 0);
    assert_eq!(coverage.failed, vec!["flowgrind".to_string()]);
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec![],
            undetermined: vec!["flowgrind".to_string()],
        }
    );
}

/// Canned OpenXcom-shaped snapshot package: shipped
/// `1.0.0.1780693619.630130c5c`, local `Source0:`, a GitHub
/// `URL:` (the forge resolves without the `_service`), and
/// Repology reporting the bare `1.0` tag, which loses the
/// RPM comparison against the shipped snapshot. The
/// `_service` text and the HEAD body are the variables.
fn git_snapshot_http(service: &str, head_url: &str, head_body: &str) -> FakeHttpClient {
    source0_http(
        "openxcom",
        "1.0",
        "Name: openxcom\nVersion: 1.0.0.1780693619.630130c5c\nURL: https://github.com/OpenXcom/OpenXcom\nSource0: openxcom-1.0.0.1780693619.630130c5c.tar.xz\n",
    )
    .with(
        "https://api.opensuse.org/source/openSUSE:Factory/openxcom/_service",
        service,
    )
    .with(head_url, head_body)
}

const OPENXCOM_SERVICE: &str = "<services>\n  <service name=\"tar_scm\" mode=\"manual\">\n    <param name=\"url\">https://github.com/OpenXcom/OpenXcom</param>\n    <param name=\"scm\">git</param>\n    <param name=\"versionprefix\">1.0.0</param>\n    <param name=\"changesgenerate\">enable</param>\n  </service>\n  <service name=\"recompress\" mode=\"manual\">\n    <param name=\"file\">*.tar</param>\n    <param name=\"compression\">xz</param>\n  </service>\n  <service name=\"set_version\" mode=\"manual\"/>\n</services>\n";

const OPENXCOM_HEAD_URL: &str = "https://api.github.com/repos/OpenXcom/OpenXcom/commits/HEAD";

fn github_head(sha: &str, committer_date: &str) -> String {
    format!(
        r#"{{"sha": "{sha}", "commit": {{"committer": {{"date": "{committer_date}"}}, "author": {{"date": "{committer_date}"}}}}}}"#
    )
}

#[test]
fn git_snapshot_queues_openxcom_snapshot() {
    // HEAD moved 114 days past the packaged snapshot: the
    // snapshot candidate decides alone, exact version from
    // prefix, committer epoch and abbreviated sha.
    let http = git_snapshot_http(
        OPENXCOM_SERVICE,
        OPENXCOM_HEAD_URL,
        &github_head(
            "4a4bae5fa0000000000000000000000000000000",
            "2026-09-28T12:00:00Z",
        ),
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert_eq!(entries.len(), 1, "notes: {:?}", coverage.notes);
    assert_eq!(entries[0].factory_version, "1.0.0.1780693619.630130c5c");
    assert_eq!(entries[0].upstream_version, "1.0.0.1790596800.4a4bae5fa");
    assert_eq!(entries[0].source, "git-snapshot");
    assert!(coverage.notes.is_empty(), "{:?}", coverage.notes);
    assert!(
        coverage.packages[0]
            .sources
            .iter()
            .any(|(name, _)| name == "git-snapshot"),
        "{:?}",
        coverage.packages[0].sources
    );
}

#[test]
fn git_snapshot_too_young_notes_and_queues_nothing() {
    // HEAD moved, but only days past the packaged snapshot:
    // under the 30-day minimum age, noted, never silent.
    let http = git_snapshot_http(
        OPENXCOM_SERVICE,
        OPENXCOM_HEAD_URL,
        &github_head(
            "4a4bae5fa0000000000000000000000000000000",
            "2026-06-20T12:00:00Z",
        ),
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
    assert_eq!(
        coverage.notes[0].override_applied,
        OverrideKind::GitSnapshot
    );
    assert!(
        coverage.notes[0].reason.contains("git-snapshot")
            && coverage.notes[0].reason.contains("30"),
        "{}",
        coverage.notes[0].reason
    );
}

#[test]
fn git_snapshot_same_sha_notes_and_queues_nothing() {
    let http = git_snapshot_http(
        OPENXCOM_SERVICE,
        OPENXCOM_HEAD_URL,
        &github_head(
            "630130c5c0000000000000000000000000000000",
            "2026-09-28T12:00:00Z",
        ),
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
    assert!(
        coverage.notes[0].reason.contains("630130c5c"),
        "{}",
        coverage.notes[0].reason
    );
}

#[test]
fn git_snapshot_pinned_revision_skips_with_note() {
    // A 40-hex revision and a tag-shaped revision are pins:
    // no HEAD read (no route canned), a note, no entry.
    for revision in ["4a4bae5fa0000000000000000000000000000000", "v1.0"] {
        let service = OPENXCOM_SERVICE.replace(
            "<param name=\"changesgenerate\">enable</param>",
            &format!(
                "<param name=\"revision\">{revision}</param>\n    <param name=\"changesgenerate\">enable</param>"
            ),
        );
        let http = git_snapshot_http(&service, OPENXCOM_HEAD_URL, "{}");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
        assert!(entries.is_empty(), "{revision}: {entries:?}");
        assert_eq!(coverage.notes.len(), 1, "{revision}: {:?}", coverage.notes);
        assert!(
            coverage.notes[0].reason.contains("pinned"),
            "{revision}: {}",
            coverage.notes[0].reason
        );
    }
}

#[test]
fn git_snapshot_versionformat_fails_closed_with_note() {
    let service = OPENXCOM_SERVICE.replace(
        "<param name=\"versionprefix\">1.0.0</param>",
        "<param name=\"versionprefix\">1.0.0</param>\n    <param name=\"versionformat\">%ct.%h</param>",
    );
    let http = git_snapshot_http(&service, OPENXCOM_HEAD_URL, "{}");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
    assert!(
        coverage.notes[0].reason.contains("versionformat"),
        "{}",
        coverage.notes[0].reason
    );
}

#[test]
fn git_snapshot_generic_git_fails_closed_with_note() {
    let service = OPENXCOM_SERVICE.replace(
        "https://github.com/OpenXcom/OpenXcom",
        "https://git.example.com/openxcom/openxcom.git",
    );
    let http = git_snapshot_http(&service, OPENXCOM_HEAD_URL, "{}");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
    assert!(
        coverage.notes[0].reason.contains("forge"),
        "{}",
        coverage.notes[0].reason
    );
}

#[test]
fn git_snapshot_multiple_scm_services_fail_closed_with_note() {
    let service = OPENXCOM_SERVICE.replace(
        "</services>",
        "  <service name=\"obs_scm\" mode=\"manual\">\n    <param name=\"url\">https://github.com/OpenXcom/OpenXcom</param>\n    <param name=\"versionprefix\">1.0.0</param>\n  </service>\n</services>",
    );
    let http = git_snapshot_http(&service, OPENXCOM_HEAD_URL, "{}");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
    assert!(
        coverage.notes[0].reason.contains("exactly one"),
        "{}",
        coverage.notes[0].reason
    );
}

#[test]
fn git_snapshot_gitlab_head_queues() {
    // The GitLab arm: branch revision rides `ref_name`, the
    // commit list's first entry is HEAD.
    let service = OPENXCOM_SERVICE
        .replace(
            "https://github.com/OpenXcom/OpenXcom",
            "https://gitlab.com/group/openxcom",
        )
        .replace(
            "<param name=\"changesgenerate\">enable</param>",
            "<param name=\"revision\">main</param>\n    <param name=\"changesgenerate\">enable</param>",
        );
    let http = git_snapshot_http(
        &service,
        "https://gitlab.com/api/v4/projects/group%2Fopenxcom/repository/commits?ref_name=main&per_page=1",
        r#"[{"id": "4a4bae5fa0000000000000000000000000000000", "committed_date": "2026-09-28T12:00:00Z"}]"#,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert_eq!(entries.len(), 1, "notes: {:?}", coverage.notes);
    assert_eq!(entries[0].upstream_version, "1.0.0.1790596800.4a4bae5fa");
    assert_eq!(entries[0].source, "git-snapshot");
}

#[test]
fn git_snapshot_lost_head_blocks_fallback_candidate() {
    // HEAD unreadable: the snapshot authority is lost, so
    // even a multi-source newer tag candidate does not
    // queue in its place and coverage reads partial.
    let http = git_snapshot_http(OPENXCOM_SERVICE, OPENXCOM_HEAD_URL, "{}")
        .with(
            "https://repology.org/api/v1/project/openxcom",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
        )
        .with_status(OPENXCOM_HEAD_URL, 500, "");
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage.packages[0]
            .lost
            .iter()
            .any(|name| name == "git-snapshot"),
        "{:?}",
        coverage.packages[0].lost
    );
    assert_ne!(coverage.verdict, CoverageVerdict::Complete);
}

#[test]
fn git_snapshot_pin_cap_still_applies() {
    let http = git_snapshot_http(
        OPENXCOM_SERVICE,
        OPENXCOM_HEAD_URL,
        &github_head(
            "4a4bae5fa0000000000000000000000000000000",
            "2026-09-28T12:00:00Z",
        ),
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides =
        overrides_for("package_overrides:\n  openxcom:\n    pin: 1.0.0.1790000000.aaaaaaaaa\n");
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &overrides);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.override_applied == OverrideKind::Pin),
        "{:?}",
        coverage.notes
    );
}

#[test]
fn git_snapshot_track_registry_partition_still_applies() {
    // A registry track selects only that collector: the
    // snapshot candidate is dropped and noted, never queued
    // around the operator's track.
    let http = git_snapshot_http(
        OPENXCOM_SERVICE,
        OPENXCOM_HEAD_URL,
        &github_head(
            "4a4bae5fa0000000000000000000000000000000",
            "2026-09-28T12:00:00Z",
        ),
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides =
        overrides_for("package_overrides:\n  openxcom:\n    track:\n      registry: crates\n");
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &overrides);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage.notes.iter().any(|note| {
            note.override_applied == OverrideKind::Track && note.reason.contains("git-snapshot")
        }),
        "{:?}",
        coverage.notes
    );
}

#[test]
fn git_snapshot_set_version_must_run_with_service() {
    // No set_version, or one the worker's service-run mode
    // does not select, can never land the generated version
    // in the spec: rejected with a note, never queued. A
    // localonly service with a manual set_version queues:
    // precommit selects both.
    let head = github_head(
        "4a4bae5fa0000000000000000000000000000000",
        "2026-09-28T12:00:00Z",
    );
    for (service, queues) in [
        (
            OPENXCOM_SERVICE.replace("  <service name=\"set_version\" mode=\"manual\"/>\n", ""),
            false,
        ),
        (
            OPENXCOM_SERVICE.replace(
                "<service name=\"set_version\" mode=\"manual\"/>",
                "<service name=\"set_version\" mode=\"localonly\"/>",
            ),
            false,
        ),
        (
            OPENXCOM_SERVICE.replace(
                "<service name=\"tar_scm\" mode=\"manual\">",
                "<service name=\"tar_scm\" mode=\"localonly\">",
            ),
            true,
        ),
    ] {
        let http = git_snapshot_http(&service, OPENXCOM_HEAD_URL, &head);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
        if queues {
            assert_eq!(entries.len(), 1, "notes: {:?}", coverage.notes);
            assert_eq!(entries[0].source, "git-snapshot");
        } else {
            assert!(entries.is_empty(), "{entries:?}");
            assert!(
                coverage
                    .notes
                    .iter()
                    .any(|note| note.reason.contains("set_version")),
                "{:?}",
                coverage.notes
            );
        }
    }
}

#[test]
fn git_snapshot_future_head_fails_closed_with_note() {
    // A future-dated HEAD epoch would poison version
    // ordering for every later real snapshot.
    let http = git_snapshot_http(
        OPENXCOM_SERVICE,
        OPENXCOM_HEAD_URL,
        &github_head(
            "4a4bae5fa0000000000000000000000000000000",
            "2099-01-01T00:00:00Z",
        ),
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.reason.contains("future")),
        "{:?}",
        coverage.notes
    );
}

#[test]
fn git_snapshot_older_head_notes_predates() {
    let http = git_snapshot_http(
        OPENXCOM_SERVICE,
        OPENXCOM_HEAD_URL,
        &github_head(
            "4a4bae5fa0000000000000000000000000000000",
            "2026-06-01T12:00:00Z",
        ),
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert!(
        coverage
            .notes
            .iter()
            .any(|note| note.reason.contains("predates the packaged snapshot")),
        "{:?}",
        coverage.notes
    );
}

#[test]
fn git_snapshot_newer_real_release_not_masked() {
    // Repology reports a real 2.0, newer than the next
    // 1.0.0 snapshot: the snapshot stands down with a note
    // and the real release queues instead.
    let http = source0_http(
        "openxcom",
        "2.0",
        "Name: openxcom\nVersion: 1.0.0.1780693619.630130c5c\nURL: https://github.com/OpenXcom/OpenXcom\nSource0: openxcom-1.0.0.1780693619.630130c5c.tar.xz\n",
    )
    .with(
        "https://api.opensuse.org/source/openSUSE:Factory/openxcom/_service",
        OPENXCOM_SERVICE,
    )
    .with(
        OPENXCOM_HEAD_URL,
        &github_head(
            "4a4bae5fa0000000000000000000000000000000",
            "2026-09-28T12:00:00Z",
        ),
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert_eq!(entries.len(), 1, "notes: {:?}", coverage.notes);
    assert_eq!(entries[0].upstream_version, "2.0");
    assert_eq!(
        coverage
            .notes
            .iter()
            .filter(|note| note.reason.contains("suppressed by newer candidate 2.0"))
            .count(),
        1,
        "{:?}",
        coverage.notes
    );
}

#[test]
fn git_snapshot_suppression_note_survives_confirmation_fallback() {
    let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/openxcom",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=openxcom&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/openxcom/openxcom.spec",
            "Name: openxcom\nVersion: 1.0.0.1780693619.630130c5c\nURL: https://github.com/OpenXcom/OpenXcom\nSource0: openxcom-1.0.0.1780693619.630130c5c.tar.xz\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/openxcom/_service",
            OPENXCOM_SERVICE,
        )
        .with(
            OPENXCOM_HEAD_URL,
            &github_head(
                "4a4bae5fa0000000000000000000000000000000",
                "2026-09-28T12:00:00Z",
            ),
        )
        .with(
            "https://api.github.com/repos/OpenXcom/OpenXcom/releases?per_page=100",
            "[]",
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["openxcom"], &[]);
    assert!(entries.is_empty(), "{entries:?}");
    assert_eq!(
        coverage
            .notes
            .iter()
            .filter(|note| note.reason.contains("suppressed by newer candidate 2.0"))
            .count(),
        1,
        "{:?}",
        coverage.notes
    );
}

#[test]
fn non_snapshot_local_source0_skips_service_read() {
    // Resolved forge, local Source0, shipped version not
    // snapshot-shaped: no _service read, so its failure
    // cannot fail the check and no snapshot source lists.
    let http = source0_http(
        "foo",
        "2.0",
        "Name: foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: foo-1.0.tar.gz\n",
    )
    .with_status(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_service",
        500,
        "",
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
    assert_eq!(entries.len(), 1, "notes: {:?}", coverage.notes);
    assert_eq!(entries[0].upstream_version, "2.0");
    assert!(
        !coverage.packages[0]
            .sources
            .iter()
            .any(|(name, _)| name == "git-snapshot"),
        "{:?}",
        coverage.packages[0].sources
    );
}

#[test]
fn track_forge_beats_spec_resolved_forge() {
    // Checker precedence, track arm: the spec URL: names
    // GitHub ownerB/foo, but the track names ownerA/foo —
    // only A's releases are consulted for confirm and the
    // date veto. B's releases date 2.0 older than 1.9, so
    // consulting B would veto the entry instead of queueing
    // it; and the single-source Repology candidate needs the
    // checker to confirm at all.
    let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\nURL: https://github.com/ownerB/foo\n",
        )
        .with(
            "https://api.github.com/repos/ownerA/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
        )
        .with(
            "https://api.github.com/repos/ownerB/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: ownerA/foo\n",
    );
    let (entries, _) = watcher.check_packages(&["foo"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "2.0");
    let gets = http.gets();
    assert!(
        gets.iter()
            .any(|u| u == "https://api.github.com/repos/ownerA/foo/releases?per_page=100")
    );
    assert!(
        !gets
            .iter()
            .any(|u| u == "https://api.github.com/repos/ownerB/foo/releases?per_page=100")
    );
}

#[test]
fn spec_resolved_forge_beats_injected_checker() {
    // Checker precedence, resolved arm: the spec URL: names
    // GitHub ownerB/foo and the watcher carries an injected
    // checker for ownerC/foo — only B's releases are
    // consulted. C's releases date 2.0 older than 1.9, so
    // consulting C would veto the entry instead of queueing
    // it. (Production passes no injected checker, so this arm
    // is test-only — but the precedence must still hold.)
    let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\nURL: https://github.com/ownerB/foo\n",
        )
        .with(
            "https://api.github.com/repos/ownerB/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
        )
        .with(
            "https://api.github.com/repos/ownerC/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_upstream(http, live(), "ownerC/foo");
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "2.0");
    let gets = http.gets();
    assert!(
        gets.iter()
            .any(|u| u == "https://api.github.com/repos/ownerB/foo/releases?per_page=100")
    );
    assert!(
        !gets
            .iter()
            .any(|u| u == "https://api.github.com/repos/ownerC/foo/releases?per_page=100")
    );
}

#[test]
fn gitlab_forge_wires_tags_checker() {
    // The GitLab forge from URL: wires the tags checker, and a
    // candidate newer by date is queued. Repology answers from
    // a single repo, so the candidate cannot confirm on its
    // own — confirmation must come from the tags checker.
    let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": []}"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\nURL: https://gitlab.com/group/foo\n",
        )
        .with(
            "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100",
            r#"[{"name": "v2.0", "commit": {"committed_date": "2024-01-15T10:30:00Z"}}, {"name": "v1.9", "commit": {"committed_date": "2023-05-01T00:00:00Z"}}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher.check_package("foo").unwrap().entry.unwrap();
    assert_eq!(entry.upstream_version, "2.0");
    assert!(http.gets().iter().any(
        |u| u == "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100"
    ));
}

#[test]
fn registry_decided_candidate_skips_older_by_date_veto() {
    // The veto-skip pin: PyPI 2.0 decides, but the GitHub
    // forge dates 2.0 older than 1.9 (2009 vs 2021) — if the
    // veto ran, the entry would be skipped. The registry's
    // latest stable is the consumable release by definition,
    // so the entry still queues.
    let http = source0_http("python3-requests", "3.0", "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n")
        .with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0"}}"#,
        )
        .with(
            "https://api.github.com/repos/owner/requests/releases?per_page=100",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let entry = watcher
        .check_package("python3-requests")
        .unwrap()
        .entry
        .unwrap();
    assert_eq!(entry.upstream_version, "2.0");
    assert_eq!(entry.source, "pypi");
}

#[test]
fn track_registry_partitions_deciding_candidate_away() {
    // The track-partition pin: the Source0 registry is PyPI,
    // but the track selects Repology — the PyPI candidate is
    // partitioned away, so it never decides, and the Repology
    // candidate queues on corroboration. A deciding candidate
    // is only searched in the kept candidates.
    let http = source0_http("python3-requests", "3.0", "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n")
        .with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0"}}"#,
        )
        .with(
            "https://api.github.com/repos/owner/requests/releases?per_page=100",
            r#"[{"tag_name": "v3.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides = overrides_for(
        "package_overrides:\n  python3-requests:\n    track:\n      registry: repology\n",
    );
    let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "3.0");
    assert_eq!(entries[0].source, "repology");
    assert!(coverage.notes.is_empty());
}

#[test]
fn track_registry_routes_around_lost_deciding_registry() {
    // The lost-veto pin: the Source0 registry is npm and npm
    // is down (no canned npm response), but the track selects
    // Repology — the operator routed around the deciding
    // registry, so its silence does not leave the package
    // undetermined. The Repology candidate queues on
    // corroboration; the loss still shows in coverage, without
    // forcing the package undetermined.
    let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n")
        .with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v3.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.0", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
        );
    let http: &'static FakeHttpClient = Box::leak(Box::new(http));
    let watcher = watcher_with_http(http, live());
    let overrides =
        overrides_for("package_overrides:\n  nodejs-foo:\n    track:\n      registry: repology\n");
    let (entries, coverage) = watcher.check_packages(&["nodejs-foo"], &overrides);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].upstream_version, "3.0");
    assert_eq!(entries[0].source, "repology");
    assert!(coverage.notes.is_empty());
    assert_eq!(
        coverage.verdict,
        CoverageVerdict::Partial {
            lost: vec!["npm".to_string()],
            undetermined: vec![],
        }
    );
}
