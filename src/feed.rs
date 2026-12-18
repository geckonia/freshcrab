//! The report-only feed contract: the stdout JSON of the default
//! (report-only) run, versioned so a consumer can parse it without
//! guessing.
//!
//! The default run prints one JSON value on stdout: a [`FeedReport`].
//! Its `entries` are the watcher entries — the same [`QueueEntry`]
//! objects the bare array used to print — and its `coverage` names
//! what the sweep could and could not check, so "no candidates" and
//! "could not check" are distinguishable in the output: a run with
//! no candidates reads `coverage.verdict` `complete` with empty
//! `entries`; a run where a collector failed reads `partial` with
//! the lost sources and undetermined packages named. A failed read
//! is never treated as empty — the coverage verdict is part of the
//! feed, not a log line. Its `notes` name the override applications
//! that suppressed an entry, each with its reason, so a skipped
//! package, a pinned candidate, a rejected tag stream, and a missing
//! lockstep partner are visible in the output, never silent drops.
//!
//! Versioning: `schema_version` is the envelope version. Additive
//! fields may appear within a version; consumers must ignore
//! unknown fields. A breaking change bumps `schema_version`.
//! Consumers must check `schema_version` and refuse a version
//! they do not understand. Version 1 replaces the bare array the
//! report-only run used to print (see `docs/report-only-feed.md`).

use crate::discovery::CoverageVerdict;
use crate::watcher::{QueueEntry, WatchCoverage, WatcherNote};
use serde::Serialize;

/// The schema version of the report-only feed envelope.
pub const FEED_SCHEMA_VERSION: u32 = 1;

/// The coverage verdict of one sweep, as the feed reports it:
/// `complete` when every source answered for every package,
/// `partial` when a source was lost or a package was determined
/// by no source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FeedCoverageVerdict {
    Complete,
    Partial,
}

/// The coverage of one sweep: what was checked, what failed, and
/// what the verdict is. Built from the watcher's [`WatchCoverage`];
/// the lists are the verdict's evidence, so a consumer never has
/// to re-derive them from the entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeedCoverage {
    pub verdict: FeedCoverageVerdict,
    /// Packages actually probed. A package whose check errored
    /// before probing is not counted here; it is named in `failed`.
    pub checked: usize,
    /// Packages whose check errored before probing: skipped, not
    /// covered. A failed package was determined by no source, so
    /// it also appears in `undetermined`.
    pub failed: Vec<String>,
    /// Sources lost for at least one package.
    pub lost_sources: Vec<String>,
    /// Packages no source determined: lost-source packages, plus
    /// the failed ones.
    pub undetermined: Vec<String>,
    /// The sweep's loud warnings, in run order: one per lost
    /// source (naming every affected package, up to five, then a
    /// count) and one per failed upstream confirm.
    pub warnings: Vec<String>,
}

/// The report-only feed: the whole stdout JSON of the default run.
/// `entries` are the watcher entries for this run; `coverage` is
/// the sweep's coverage verdict; `save_failed` is true when a
/// mid-run queue save failed (the in-memory queue holds a mutation
/// the file lacks); `paused` is true when the kill switch paused
/// the run before anything was checked; `notes` are the override
/// applications that suppressed an entry, each with its reason.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FeedReport {
    pub schema_version: u32,
    pub entries: Vec<QueueEntry>,
    pub coverage: FeedCoverage,
    pub save_failed: bool,
    pub paused: bool,
    /// The override notes for this sweep, in package order. Additive
    /// within schema version 1: consumers ignore unknown fields,
    /// and an empty list means no override applied.
    pub notes: Vec<WatcherNote>,
}

impl FeedReport {
    /// The feed for a completed report-only run: the watcher
    /// entries plus the sweep's coverage, so a partial sweep is
    /// visible in the output, not only on stderr.
    pub fn report_only(
        entries: Vec<QueueEntry>,
        coverage: &WatchCoverage,
        save_failed: bool,
    ) -> Self {
        FeedReport {
            schema_version: FEED_SCHEMA_VERSION,
            entries,
            coverage: FeedCoverage::from_watch(coverage),
            save_failed,
            paused: false,
            notes: coverage.notes.clone(),
        }
    }

    /// The feed for a run the kill switch paused before anything
    /// was checked: no entries, nothing failed, nothing checked —
    /// and `paused` true, so it never reads as a checked-empty
    /// feed.
    pub fn paused() -> Self {
        FeedReport {
            schema_version: FEED_SCHEMA_VERSION,
            entries: Vec::new(),
            coverage: FeedCoverage {
                verdict: FeedCoverageVerdict::Complete,
                checked: 0,
                failed: Vec::new(),
                lost_sources: Vec::new(),
                undetermined: Vec::new(),
                warnings: Vec::new(),
            },
            save_failed: false,
            paused: true,
            notes: Vec::new(),
        }
    }
}

impl FeedCoverage {
    /// Build the feed's coverage from the watcher's coverage. The
    /// verdict maps directly, except deliberate skips (which the
    /// watcher never produces): they read `complete` with the
    /// skips named in the warnings, so the information is not
    /// lost.
    pub fn from_watch(coverage: &WatchCoverage) -> Self {
        let mut warnings = coverage.warnings.clone();
        let (verdict, lost_sources, undetermined) = match &coverage.verdict {
            CoverageVerdict::Complete => (FeedCoverageVerdict::Complete, Vec::new(), Vec::new()),
            CoverageVerdict::CompleteExceptDeliberate(skips) => {
                warnings.push(format!("coverage skips deliberate: {}", skips.join(", ")));
                (FeedCoverageVerdict::Complete, Vec::new(), Vec::new())
            }
            CoverageVerdict::Partial { lost, undetermined } => (
                FeedCoverageVerdict::Partial,
                lost.clone(),
                undetermined.clone(),
            ),
        };
        FeedCoverage {
            verdict,
            checked: coverage.checked,
            failed: coverage.failed.clone(),
            lost_sources,
            undetermined,
            warnings,
        }
    }
}

/// Read a `--packages-file` file: one package per line, `#`
/// comments and blank lines skipped, duplicates dropped in
/// first-seen order. An unreadable file fails loudly with the
/// path and the error; a line that is not a bare package name
/// fails with the file and the line number, so a long file's bad
/// entry is findable. The reader only splits lines — the
/// watcher-run validation (`check_packages`) still re-checks
/// the merged scope.
pub fn read_packages_file(path: &str) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read --packages-file {path:?}: {e}"))?;
    let mut packages = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        if !geectl::obs_name::valid_obs_name(entry) {
            return Err(format!(
                "invalid --packages-file {path:?} line {}: {entry:?}: expected a valid OBS package name",
                index + 1
            ));
        }
        if !packages.iter().any(|p| p == entry) {
            packages.push(entry.to_string());
        }
    }
    Ok(packages)
}

/// The `--maintainer` scope: the packages `login` maintains,
/// and the git-maintainership reads that failed (scope partial,
/// never empty). The caller prints the failures to stderr and
/// merges them into the coverage verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaintainerScope {
    pub packages: Vec<String>,
    pub git_failures: Vec<crate::hygiene::GitScopeFailure>,
}

/// Resolve the `--maintainer` scope: the packages `login`
/// maintains, intersected with the Factory package list — the
/// OBS membership leg unioned with the git `_maintainership.json`
/// leg (see `crate::hygiene::lookup_git_maintained_packages`),
/// so a scmsync devel package whose maintainers live only in
/// git is in scope. A maintained package outside Factory would
/// 404 its spec read and land in coverage `failed`, so the
/// intersection keeps the coverage honest: the scope names only
/// packages the sweep can actually check. A failed OBS lookup
/// or a failed Factory list fails loudly: a failed scope read
/// must not scope the feed to nothing or to everything. A
/// failed git read does NOT fail the resolution: the git leg
/// records it in `git_failures` and the scope carries the OBS
/// packages plus whatever git reads succeeded — partial, never
/// empty. `gitea` None records one
/// leg-level git failure the same way; pass the client-build
/// error as `gitea_error` when the caller could not build a
/// client, so the failure names the build error instead of
/// the missing token. The login is validated
/// against the server's login shape (`valid_obs_login`): a
/// login is not a package name, and a server-valid login is
/// never refused by a narrower local shape. The value never
/// goes into the error — a static message keeps the login out
/// of every log. Returns the scope and the Factory list it was
/// intersected against, so a caller that also needs the
/// Factory list (the poll candidate build) does not fetch it
/// twice.
pub fn resolve_maintainer_scope(
    factory: &crate::factory::FactoryClient<'_>,
    obs: &geectl::obs::ObsClient<'_>,
    gitea: Option<&geectl::gitea::GiteaClient<'_>>,
    gitea_error: Option<&str>,
    login: &str,
) -> Result<(MaintainerScope, Vec<String>), String> {
    if !geectl::obs_name::valid_obs_login(login) {
        return Err("invalid --maintainer: expected a valid OBS username".to_string());
    }
    let maintained = crate::hygiene::lookup_maintained_packages(obs, login).map_err(|e| {
        // Static text keeps the login out of the log; the
        // auth kind rides as the marker phrase.
        if e.kind() == geectl::error::ErrorKind::AuthFailed {
            format!(
                "maintainer scope lookup failed: {}",
                crate::error::AUTH_REJECTED_MARKER
            )
        } else {
            "maintainer scope lookup failed".to_string()
        }
    })?;
    let all = factory
        .list_packages()
        .map_err(|e| format!("cannot list Factory packages: {e}"))?;
    let git = crate::hygiene::lookup_git_maintained_packages(obs, gitea, gitea_error, &all, login);
    let in_factory: std::collections::HashSet<&str> = all.iter().map(|s| s.as_str()).collect();
    let mut scoped: Vec<String> = maintained
        .into_iter()
        .chain(git.packages)
        .filter(|p| in_factory.contains(p.as_str()))
        .collect();
    scoped.sort();
    scoped.dedup();
    Ok((
        MaintainerScope {
            packages: scoped,
            git_failures: git.failures,
        },
        all,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::PackageCoverage;
    use crate::queue::SourceState;

    fn entry(package: &str) -> QueueEntry {
        QueueEntry::new(package, "1.9", "2.0", "repology")
    }

    fn coverage(verdict: CoverageVerdict) -> WatchCoverage {
        WatchCoverage {
            checked: 2,
            packages: vec![PackageCoverage {
                package: "foo".to_string(),
                sources: vec![("repology".to_string(), SourceState::Ok)],
                lost: Vec::new(),
            }],
            warnings: vec!["WARNING: source anitya lost for bar: 403".to_string()],
            failed: vec!["baz".to_string()],
            verdict,
            notes: Vec::new(),
        }
    }

    #[test]
    fn report_only_serializes_the_envelope() {
        let report = FeedReport::report_only(
            vec![entry("foo")],
            &coverage(CoverageVerdict::Partial {
                lost: vec!["anitya".to_string()],
                undetermined: vec!["bar".to_string(), "baz".to_string()],
            }),
            false,
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["entries"].as_array().unwrap().len(), 1);
        assert_eq!(json["entries"][0]["package"], "foo");
        assert_eq!(json["entries"][0]["source"], "repology");
        assert_eq!(json["coverage"]["verdict"], "partial");
        assert_eq!(json["coverage"]["checked"], 2);
        assert_eq!(json["coverage"]["failed"], serde_json::json!(["baz"]));
        assert_eq!(
            json["coverage"]["lost_sources"],
            serde_json::json!(["anitya"])
        );
        assert_eq!(
            json["coverage"]["undetermined"],
            serde_json::json!(["bar", "baz"])
        );
        assert_eq!(
            json["coverage"]["warnings"][0],
            "WARNING: source anitya lost for bar: 403"
        );
        assert_eq!(json["save_failed"], false);
        assert_eq!(json["paused"], false);
    }

    #[test]
    fn complete_verdict_reads_complete_with_empty_lists() {
        let report = FeedReport::report_only(
            Vec::new(),
            &WatchCoverage {
                checked: 0,
                packages: Vec::new(),
                warnings: Vec::new(),
                failed: Vec::new(),
                verdict: CoverageVerdict::Complete,
                notes: Vec::new(),
            },
            false,
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["coverage"]["verdict"], "complete");
        assert_eq!(json["coverage"]["checked"], 0);
        assert_eq!(json["entries"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn complete_except_deliberate_reads_complete_with_warning() {
        let report = FeedReport::report_only(
            Vec::new(),
            &coverage(CoverageVerdict::CompleteExceptDeliberate(vec![
                "qux".to_string()
            ])),
            false,
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["coverage"]["verdict"], "complete");
        assert!(json["coverage"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("qux")));
    }

    #[test]
    fn notes_serialize_with_package_override_and_reason() {
        let mut watch = coverage(CoverageVerdict::Complete);
        watch.notes = vec![WatcherNote {
            package: "foo".to_string(),
            override_applied: crate::watcher::OverrideKind::Skip,
            reason: "deliberately pinned upstream".to_string(),
        }];
        let report = FeedReport::report_only(Vec::new(), &watch, false);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["notes"].as_array().unwrap().len(), 1);
        assert_eq!(json["notes"][0]["package"], "foo");
        assert_eq!(json["notes"][0]["override_applied"], "skip");
        assert_eq!(json["notes"][0]["reason"], "deliberately pinned upstream");
    }

    #[test]
    fn paused_envelope_has_empty_notes() {
        let report = FeedReport::paused();
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["notes"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn paused_envelope_marks_paused_and_complete() {
        let report = FeedReport::paused();
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["paused"], true);
        assert_eq!(json["coverage"]["verdict"], "complete");
        assert_eq!(json["coverage"]["checked"], 0);
        assert_eq!(json["entries"].as_array().unwrap().len(), 0);
        assert_eq!(json["save_failed"], false);
    }

    #[test]
    fn save_failed_rides_the_envelope() {
        let report =
            FeedReport::report_only(Vec::new(), &coverage(CoverageVerdict::Complete), true);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["save_failed"], true);
    }

    fn packages_file_fixture(name: &str, contents: &str) -> std::path::PathBuf {
        let path = crate::test_support::test_tmp_root()
            .join(format!("freshcrab-feed-test-{name}-{}", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn read_packages_file_skips_comments_blanks_and_duplicates() {
        let path = packages_file_fixture(
            "comments",
            "# a comment\nfoo\n\nbar # trailing comment\nfoo\n",
        );
        let packages = read_packages_file(path.to_str().unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(packages, vec!["foo".to_string(), "bar".to_string()]);
    }

    #[test]
    fn read_packages_file_names_the_line_of_an_invalid_entry() {
        let path = packages_file_fixture("invalid", "foo\nbar baz\n");
        let err = read_packages_file(path.to_str().unwrap()).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert!(
            err.contains("line 2") && err.contains("bar baz"),
            "bad entry error names neither the line nor the entry: {err}"
        );
    }

    #[test]
    fn read_packages_file_fails_loudly_on_a_missing_file() {
        let path = crate::test_support::test_tmp_root().join(format!(
            "freshcrab-feed-test-missing-{}",
            std::process::id()
        ));
        let err = read_packages_file(path.to_str().unwrap()).unwrap_err();
        assert!(
            err.contains(path.to_str().unwrap()),
            "missing-file error names no path: {err}"
        );
    }

    #[test]
    fn resolve_maintainer_scope_intersects_with_factory() {
        use geectl::auth::Credentials;
        use geectl::obs::ObsClient;
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"2\"><package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package><package name=\"outside\" project=\"devel:outside\"><title>Outside</title></package></collection>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><person userid=\"bob\" role=\"maintainer\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:outside/outside/_meta",
                "<package name=\"outside\" project=\"devel:outside\"><person userid=\"bob\" role=\"maintainer\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"foo\"/></directory>",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        // `outside` is maintained but not in Factory: the scope
        // keeps only what the sweep can check. No Gitea client
        // here, so the git leg records its leg-level failure and
        // the OBS packages still resolve.
        let (scope, _) = resolve_maintainer_scope(&factory, &obs, None, None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["foo".to_string()]);
        assert_eq!(scope.git_failures.len(), 1);
        assert!(scope.git_failures[0].project.contains("no Gitea client"));
        assert!(
            scope.git_failures[0]
                .error
                .contains("no Gitea token configured"),
            "no-client failure names the missing token: {}",
            scope.git_failures[0].error
        );
        // `valid_obs_login` is the server's login shape, not
        // the package shape: a space is server-valid, so "bad
        // login" must not fail validation — a single character
        // and a whitespace-only login are the invalid ones.
        assert!(
            resolve_maintainer_scope(&factory, &obs, None, None, "a").is_err(),
            "a single-character login must not resolve"
        );
        assert!(
            resolve_maintainer_scope(&factory, &obs, None, None, "  ").is_err(),
            "a whitespace-only login must not resolve"
        );
    }

    /// A failed Gitea client build is not a missing token: the
    /// durable leg-level failure carries the build error the
    /// caller threaded in, not the no-token wording.
    #[test]
    fn maintainer_scope_build_error_beats_no_token_wording() {
        use geectl::auth::Credentials;
        use geectl::obs::ObsClient;
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"2\"><package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package><package name=\"outside\" project=\"devel:outside\"><title>Outside</title></package></collection>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><person userid=\"bob\" role=\"maintainer\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:outside/outside/_meta",
                "<package name=\"outside\" project=\"devel:outside\"><person userid=\"bob\" role=\"maintainer\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"foo\"/></directory>",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) = resolve_maintainer_scope(
            &factory,
            &obs,
            None,
            Some("cannot build the Gitea client: boom"),
            "bob",
        )
        .unwrap();
        assert_eq!(scope.packages, vec!["foo".to_string()]);
        assert_eq!(scope.git_failures.len(), 1);
        assert!(
            scope.git_failures[0]
                .error
                .contains("cannot build the Gitea client"),
            "build failure carries the build error: {}",
            scope.git_failures[0].error
        );
        assert!(
            !scope.git_failures[0]
                .error
                .contains("no Gitea token configured"),
            "build failure must not read as a missing token: {}",
            scope.git_failures[0].error
        );
    }
    /// A git-only maintained package is in scope: `bar` has a
    /// stub `_meta` (no persons, so the OBS membership search
    /// never names it), but the devel project's
    /// `_maintainership.json` names `bob` for it.
    #[test]
    fn maintainer_scope_includes_git_maintained_packages() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}}}"#,
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "fake-token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// A failed `_maintainership.json` read keeps the scope
    /// (OBS packages still resolve) and records the failure:
    /// partial, never empty, and never a loud error.
    #[test]
    fn maintainer_scope_records_failed_git_read() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>",
            )
            .with_status(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                500,
                "boom",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "fake-token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert!(scope.packages.is_empty());
        assert_eq!(scope.git_failures.len(), 1);
        assert_eq!(scope.git_failures[0].project, "devel:bar");
        assert_eq!(scope.git_failures[0].packages, vec!["bar".to_string()]);
    }

    /// A `@`-group in the `_maintainership.json` grants through
    /// its members: `bob` belongs to `team`, so `bar` is in
    /// scope even though no person entry names him.
    #[test]
    fn maintainer_scope_expands_git_groups() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": [], "groups": ["team"]}}}"#,
            )
            .with(
                "https://api.opensuse.org/group/team",
                "<group name=\"team\"><person userid=\"bob\"/></group>",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "fake-token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// An unparsable scmsync URL fails the project instead of
    /// silently skipping it: the doc contract says an
    /// unparsable repo URL fails the project, and a silent skip
    /// is the exact drop mode #730 fixes.
    #[test]
    fn maintainer_scope_fails_unparsable_scmsync_url() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/onlyone</scmsync></project>",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert!(scope.packages.is_empty());
        assert_eq!(scope.git_failures.len(), 1);
        assert_eq!(scope.git_failures[0].project, "devel:bar");
        assert!(
            scope.git_failures[0].error.contains("unparsable"),
            "error names the unparsable URL: {}",
            scope.git_failures[0].error
        );
    }

    /// A failed project-meta read fails the project instead of
    /// silently skipping it: no repo can be resolved, so the
    /// git scope cannot be determined.
    #[test]
    fn maintainer_scope_fails_project_meta_read_error() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with_status(
                "https://api.opensuse.org/source/devel:bar/_meta",
                500,
                "boom",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert!(scope.packages.is_empty());
        assert_eq!(scope.git_failures.len(), 1);
        assert_eq!(scope.git_failures[0].project, "devel:bar");
    }

    /// A scmsync URL on another host than the Gitea client
    /// fails the project instead of reading (and 404ing) there:
    /// a 404 would read as "no file" and silently drop the leg.
    #[test]
    fn maintainer_scope_fails_scmsync_host_mismatch() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://other.example.com",
            Credentials::Bearer {
                token: "token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert!(scope.packages.is_empty());
        assert_eq!(scope.git_failures.len(), 1);
        assert_eq!(scope.git_failures[0].project, "devel:bar");
        assert!(
            scope.git_failures[0].error.contains("does not match"),
            "error names the host mismatch: {}",
            scope.git_failures[0].error
        );
    }

    /// DNS hosts are case-insensitive: a scmsync URL on
    /// `SRC.OPENSUSE.ORG` is the same host as the Gitea client on
    /// `src.opensuse.org`, so the leg resolves instead of failing
    /// on a host mismatch.
    #[test]
    fn maintainer_scope_matches_scmsync_host_case_insensitively() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://SRC.OPENSUSE.ORG/devel:bar/bar</scmsync></project>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}}}"#,
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// A `@`-group on a package outside this project's mapped
    /// An http scmsync URL on the same host as the https Gitea
    /// client is a different endpoint: the leg reports partial
    /// coverage instead of reading the https instance's file
    /// for the repo. The fake records every bearer GET, so the
    /// test also proves no maintainership read was attempted
    /// and nothing was fetched over plain http at all.
    #[test]
    fn maintainer_scope_fails_scmsync_scheme_mismatch() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>http://src.opensuse.org:80/devel:bar/bar</scmsync></project>",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert!(scope.packages.is_empty());
        assert_eq!(scope.git_failures.len(), 1);
        assert_eq!(scope.git_failures[0].project, "devel:bar");
        assert!(
            scope.git_failures[0].error.contains("does not match"),
            "error names the endpoint mismatch: {}",
            scope.git_failures[0].error
        );
        assert!(
            !http
                .bearer_gets()
                .iter()
                .any(|url| url.contains("_maintainership")),
            "no maintainership read through the wrong endpoint: {:?}",
            http.bearer_gets()
        );
        assert!(
            !http
                .bearer_gets()
                .iter()
                .any(|url| url.starts_with("http://")),
            "nothing fetched over plain http: {:?}",
            http.bearer_gets()
        );
    }

    /// A default https port spelled out is the same endpoint as
    /// the bare host: `https://forge:443` still matches a client
    /// on `https://forge`, so the leg reads through it.
    #[test]
    fn maintainer_scope_matches_scmsync_default_https_port() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org:443/devel:bar/bar</scmsync></project>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}}}"#,
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// set is irrelevant: a failed expansion of it must not
    /// fail the project. `other` is not mapped to `devel:bar`,
    /// so its `missing` group is never expanded.
    #[test]
    fn maintainer_scope_ignores_group_on_unmapped_package() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}, "other": {"users": [], "groups": ["missing"]}}}"#,
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// A file naming a Factory package mapped to another devel
    /// project must not pull it into this project's scope:
    /// `other` has no devel mapping, so only `devel:bar`'s
    /// file could name it — and only `bar` is mapped here.
    #[test]
    fn maintainer_scope_excludes_unmapped_package_from_file() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/><entry name=\"other\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}, "other": {"users": ["bob"], "groups": []}}}"#,
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// A renamed package maps back: Factory `old` is devel
    /// `new` in `devel:bar`, and the file lists `new` for bob —
    /// the scope names `old`, the Factory name, never `new`.
    #[test]
    fn maintainer_scope_maps_renamed_package_back_to_factory() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"old\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "old devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/old/_meta",
                "<package name=\"old\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"new\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"new": {"users": ["bob"], "groups": []}}}"#,
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "x".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "t".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["old".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// Two package-level repos in one project stay separate:
    /// `devel:bar` names no project scmsync, bar1 syncs from
    /// repo one and bar2 from repo two, and each file names its
    /// own package for bob — both resolve, neither repo's file
    /// is read for the other's package.
    #[test]
    fn maintainer_scope_groups_packages_by_their_own_repo() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar1\"/><entry name=\"bar2\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar1 devel:bar\nbar2 devel:bar\n",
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
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/one\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/two\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/one/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar1": {"users": ["bob"], "groups": []}}}"#,
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/two/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar2": {"users": ["bob"], "groups": []}}}"#,
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "x".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "t".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar1".to_string(), "bar2".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// A failed group expansion keeps the direct matches and
    /// fails only the packages the group carried: `bar` names
    /// bob directly, `bar2` only through `@team`, and the group
    /// read fails — `bar` stays in scope, `bar2` is partial.
    #[test]
    fn maintainer_scope_group_failure_keeps_direct_matches() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/><entry name=\"bar2\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\nbar2 devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
                "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}, "bar2": {"users": [], "groups": ["team"]}}}"#,
            )
            .with_status(
                "https://api.opensuse.org/group/team",
                500,
                "boom",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "x".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "t".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert_eq!(scope.git_failures.len(), 1);
        assert_eq!(scope.git_failures[0].project, "devel:bar");
        assert_eq!(scope.git_failures[0].packages, vec!["bar2".to_string()]);
    }

    /// An unparsable scmsync URL carrying userinfo and a query
    /// is reported without the raw URL: neither stderr nor the
    /// JSON warning may carry the secret or the token.
    #[test]
    fn maintainer_scope_unparsable_url_names_no_credentials() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://user:secret@src.opensuse.org/onlyone?token=abc123</scmsync></project>",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "x".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "t".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert!(scope.packages.is_empty());
        assert_eq!(scope.git_failures.len(), 1);
        assert!(
            scope.git_failures[0].error.contains("unparsable"),
            "error names the unparsable URL: {}",
            scope.git_failures[0].error
        );
        assert!(
            !scope.git_failures[0].error.contains("secret")
                && !scope.git_failures[0].error.contains("token")
                && !scope.git_failures[0].error.contains("user:"),
            "error must not carry the raw URL: {}",
            scope.git_failures[0].error
        );
    }

    /// The same rule at the package level: an unparsable
    /// package scmsync URL with userinfo and a query reports
    /// the package, never the raw URL.
    #[test]
    fn maintainer_scope_unparsable_package_url_names_no_credentials() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        use geectl::obs::ObsClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar1\"/></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "bar1 devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
                "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://user:secret@src.opensuse.org/onlyone?token=abc123\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "x".to_string(),
            },
        )
        .unwrap();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "t".to_string(),
            },
        )
        .unwrap();
        let factory = crate::factory::FactoryClient::new(&obs);
        let (scope, _) =
            resolve_maintainer_scope(&factory, &obs, Some(&gitea), None, "bob").unwrap();
        assert!(scope.packages.is_empty());
        assert_eq!(scope.git_failures.len(), 1);
        assert!(
            scope.git_failures[0].error.contains("unparsable")
                && scope.git_failures[0].error.contains("bar1"),
            "error names the unparsable package URL: {}",
            scope.git_failures[0].error
        );
        assert!(
            !scope.git_failures[0].error.contains("secret")
                && !scope.git_failures[0].error.contains("token")
                && !scope.git_failures[0].error.contains("user:"),
            "error must not carry the raw URL: {}",
            scope.git_failures[0].error
        );
    }
}
