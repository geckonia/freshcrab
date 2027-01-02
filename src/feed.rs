//! The report-only feed contract: the stdout JSON of the default
//! (report-only) run, versioned so a consumer can parse it without
//! guessing.
//!
//! The default run prints one JSON value on stdout: a [`FeedReport`].
//! Its `entries` are the watcher entries ([`QueueEntry`]
//! objects) and its `coverage` names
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
//! they do not understand. Version 1 is the envelope form (see
//! `docs/report-only-feed.md`).

use crate::discovery::CoverageVerdict;
use crate::watcher::{QueueEntry, WatchCoverage, WatcherNote};
use serde::Serialize;

/// The schema version of the report-only feed envelope.
pub const FEED_SCHEMA_VERSION: u32 = 1;

/// The coverage verdict of one sweep, as the feed reports it:
/// `complete` when every source answered for every package,
/// `partial` when a source was lost, a package was determined
/// by no source, or the sweep was paused before anything was
/// checked — a paused sweep is `partial` with zero checked
/// packages and no lost or undetermined sources.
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
    /// Packages in the resolved sweep scope; `None` when no
    /// sweep ran (paused), so unknown never reads as empty.
    pub scope_packages: Option<usize>,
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
    /// The review classification's health this run, additive
    /// within schema version 1: a ruleset that failed to
    /// load at any review stage reads degraded here, not
    /// only on stderr. `None` when the run classified
    /// nothing (a paused run).
    pub review_classification: Option<crate::api_dto::ReviewClassificationHealthDto>,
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
            review_classification: None,
            paused: false,
            notes: coverage.notes.clone(),
        }
    }

    /// The feed for a run the kill switch paused before anything
    /// was checked: no entries, nothing failed, nothing checked —
    /// and `paused` true, so it never reads as a checked-empty
    /// feed. The verdict is `partial`, not `complete`: nothing
    /// was checked, so a consumer reading only the verdict must
    /// not take the empty feed as a complete sweep.
    pub fn paused() -> Self {
        FeedReport {
            schema_version: FEED_SCHEMA_VERSION,
            entries: Vec::new(),
            coverage: FeedCoverage {
                verdict: FeedCoverageVerdict::Partial,
                checked: 0,
                scope_packages: None,
                failed: Vec::new(),
                lost_sources: Vec::new(),
                undetermined: Vec::new(),
                warnings: Vec::new(),
            },
            save_failed: false,
            review_classification: None,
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
            scope_packages: Some(coverage.scope_packages),
            failed: coverage.failed.clone(),
            lost_sources,
            undetermined,
            warnings,
        }
    }
}

/// Largest `--packages-file` read, in bytes: a package list is
/// far smaller, and a body past the bound errors instead of
/// expanding without limit in memory.
const MAX_PACKAGES_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Read a `--packages-file` file: one package per line, `#`
/// comments and blank lines skipped, duplicates dropped in
/// first-seen order. The file itself must be a regular file:
/// a symlink, FIFO, directory or device at the path refuses
/// instead of being followed or blocking the open, the same
/// guarded read the state files use. An unreadable or
/// oversized file fails loudly with the path and the error;
/// a line that is not a bare package name fails with the
/// file and the line number, so a long file's bad entry is
/// findable. The reader only splits lines — the watcher-run
/// validation (`check_packages`) still re-checks the merged
/// scope.
pub fn read_packages_file(path: &str) -> Result<Vec<String>, String> {
    // Bytes first, bound before decoding: an oversized file
    // reads as oversized even when the cutoff lands inside a
    // multi-byte character or the body is not UTF-8 at all.
    let bytes = match crate::atomic::read_guarded_bytes(
        std::path::Path::new(path),
        Some(MAX_PACKAGES_FILE_BYTES),
    ) {
        Ok(Some((bytes, _mtime))) => bytes,
        Ok(None) => {
            return Err(format!(
                "cannot read --packages-file {path:?}: no such file"
            ));
        }
        Err(e) if e.contains("not a regular file") => {
            return Err(format!(
                "cannot read --packages-file {path:?}: not a regular file"
            ));
        }
        Err(e) if e.contains("over the") && e.contains("-byte cap") => {
            return Err(format!(
                "cannot read --packages-file {path:?}: exceeds the {MAX_PACKAGES_FILE_BYTES}-byte bound"
            ));
        }
        Err(e) => return Err(format!("cannot read --packages-file {path:?}: {e}")),
    };
    let text = String::from_utf8(bytes)
        .map_err(|e| format!("cannot read --packages-file {path:?}: {e}"))?;
    let mut packages = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (index, line) in text.lines().enumerate() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        if !crate::config::valid_bare_package_name(entry) {
            return Err(format!(
                "invalid --packages-file {path:?} line {}: {entry:?}: expected a valid OBS package name",
                index + 1
            ));
        }
        if seen.insert(entry.to_string()) {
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
    obs: &crate::credential_policy::SshObsClient<'_>,
    gitea: Option<&geectl::gitea::GiteaClient<'_>>,
    gitea_error: Option<&str>,
    login: &str,
) -> Result<(MaintainerScope, Vec<String>), String> {
    if !geectl::obs_name::valid_obs_login(login) {
        return Err("invalid --maintainer: expected a valid OBS username".to_string());
    }
    let maintained = crate::hygiene::lookup_maintained_packages(obs, login).map_err(|e| {
        // Static text keeps the login out of the log; the
        // auth kind rides as the marker phrase. The SSH-only
        // policy refusal is static form text naming no login,
        // so it passes through instead of reading as a lookup
        // failure.
        if e.to_string()
            .starts_with("project hygiene needs OBS credentials")
        {
            e.to_string()
        } else if e.kind() == geectl::error::ErrorKind::AuthFailed {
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
    // Bound the git leg: a sick OBS (503 maintenance) must
    // degrade scope to partial, never stall the cycle.
    let git = crate::hygiene::lookup_git_maintained_packages_with_deadline(
        obs,
        gitea,
        gitea_error,
        &all,
        login,
        Some(std::time::Instant::now() + std::time::Duration::from_secs(600)),
    );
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
            scope_packages: 2,
            packages: vec![PackageCoverage {
                target: crate::target::Target::Factory,
                package: "foo".to_string(),
                sources: vec![("repology".to_string(), SourceState::Ok)],
                lost: Vec::new(),
            }],
            warnings: vec!["WARNING: source anitya lost for bar: 403".to_string()],
            failed: vec!["baz".to_string()],
            verdict,
            notes: Vec::new(),
            csaf: Vec::new(),
            maintained_scope: Vec::new(),
            csaf_discovery: None,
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
                scope_packages: 0,
                packages: Vec::new(),
                warnings: Vec::new(),
                failed: Vec::new(),
                verdict: CoverageVerdict::Complete,
                notes: Vec::new(),
                csaf: Vec::new(),
                maintained_scope: Vec::new(),
                csaf_discovery: None,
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
                "qux".to_string(),
            ])),
            false,
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["coverage"]["verdict"], "complete");
        assert!(
            json["coverage"]["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap().contains("qux"))
        );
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
    fn paused_envelope_marks_paused_and_partial() {
        let report = FeedReport::paused();
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["paused"], true);
        assert_eq!(json["coverage"]["verdict"], "partial");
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
    fn read_packages_file_refuses_project_shaped_and_punctuation_only_entries() {
        for entry in ["devel:foo", "---", "..."] {
            let path = packages_file_fixture("invalid-bare", &format!("foo\n{entry}\n"));
            let err = read_packages_file(path.to_str().unwrap()).unwrap_err();
            std::fs::remove_file(&path).unwrap();
            assert!(err.contains("line 2"), "{entry}: {err}");
        }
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
    fn read_packages_file_is_bounded() {
        let path = packages_file_fixture(
            "oversized",
            &"foo\n".repeat((MAX_PACKAGES_FILE_BYTES / 4 + 1) as usize),
        );
        let err = read_packages_file(path.to_str().unwrap()).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert!(
            err.contains("cannot read --packages-file") && err.contains("bound"),
            "{err}"
        );
        // Oversized and not UTF-8 still reads as oversized:
        // the bound is checked on bytes, before decoding.
        let path = packages_file_fixture("oversized-bytes", "foo\n");
        std::fs::write(&path, vec![0xff; (MAX_PACKAGES_FILE_BYTES + 1) as usize]).unwrap();
        let err = read_packages_file(path.to_str().unwrap()).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert!(err.contains("bound"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn read_packages_file_refuses_symlink_fifo_and_directory() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let target = dir.path().join("pkgs.txt");
        std::fs::write(&target, "foo\n").unwrap();
        let link = dir.path().join("linked.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        for path in [&link, dir.path()] {
            let err = read_packages_file(path.to_str().unwrap()).unwrap_err();
            assert!(
                err.contains("cannot read --packages-file") && err.contains("not a regular file"),
                "{path:?}: {err}"
            );
        }
        // A FIFO refuses at once instead of blocking the open
        // until a writer appears.
        let fifo = dir.path().join("fifo.txt");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_packages_file(fifo.to_str().unwrap()));
        });
        let err = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("a FIFO packages file blocks the read")
            .unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    /// The OBS membership search for `bob`, canned by every
    /// maintainer-scope fixture.
    const BOB_SEARCH: &str = "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0";

    /// Canned OBS routes for the maintainer-scope tests: no
    /// groups, and the membership search answering `search`.
    fn maintainer_http(search: &str) -> crate::http::FakeHttpClient {
        crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group?login=bob",
                "<directory></directory>",
            )
            .with(BOB_SEARCH, search)
    }

    /// The OBS-maintained fixture: `bob` maintains `foo` (in
    /// Factory) and `outside` (not in Factory).
    fn obs_maintained_http() -> crate::http::FakeHttpClient {
        maintainer_http(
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
        )
    }

    /// The git-leg fixture: no OBS memberships, Factory holds
    /// `factory_entries`, the devel mapping is
    /// `devel_packages`, and each `(package, devel project,
    /// devel package)` in `factory_metas` gets its Factory
    /// `_meta` devel pointer. Each test adds its project-meta
    /// and maintainership routes on top: those are the
    /// variable under test and stay at the call site.
    fn git_scope_http(
        factory_entries: &str,
        devel_packages: &str,
        factory_metas: &[(&str, &str, &str)],
    ) -> crate::http::FakeHttpClient {
        let mut http = maintainer_http("<collection matches=\"0\"></collection>")
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                &format!("<directory>{factory_entries}</directory>"),
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                devel_packages,
            );
        for (package, devel_project, devel_package) in factory_metas {
            http = http.with(
                &crate::test_support::obs_file_url(
                    geectl::obs::OBS_API_BASE,
                    "openSUSE:Factory",
                    package,
                    "_meta",
                ),
                &format!(
                    "<package name=\"{package}\" project=\"openSUSE:Factory\"><devel project=\"{devel_project}\" package=\"{devel_package}\"/></package>"
                ),
            );
        }
        http
    }

    /// Add the `devel:bar` project-meta route carrying the
    /// scmsync URL: the git-leg route every maintainer-scope
    /// case spells, with the URL as the variable under test.
    trait WithScmsyncMeta {
        fn with_scmsync_meta(self, scmsync_url: &str) -> Self;
    }

    impl WithScmsyncMeta for crate::http::FakeHttpClient {
        fn with_scmsync_meta(self, scmsync_url: &str) -> Self {
            self.with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                &format!(
                    "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>{scmsync_url}</scmsync></project>"
                ),
            )
        }
    }

    /// Resolve `bob`'s scope over `http`, building the OBS,
    /// Factory and (when `gitea_base` is given) Gitea clients
    /// over it.
    fn resolve_scope(
        http: &crate::http::FakeHttpClient,
        gitea_base: Option<&str>,
        gitea_error: Option<&str>,
        login: &str,
    ) -> Result<(MaintainerScope, Vec<String>), String> {
        let obs = crate::test_support::test_obs_client_as(http, "bob");
        let factory = crate::factory::FactoryClient::new(&obs);
        let gitea = gitea_base.map(|base| {
            geectl::gitea::GiteaClient::with_base(
                http,
                base,
                geectl::auth::Credentials::Bearer {
                    token: "token".into(),
                },
            )
            .unwrap()
        });
        resolve_maintainer_scope(&factory, &obs, gitea.as_ref(), gitea_error, login)
    }

    #[test]
    fn resolve_maintainer_scope_intersects_with_factory() {
        let http = obs_maintained_http();
        // `outside` is maintained but not in Factory: the scope
        // keeps only what the sweep can check. No Gitea client
        // here, so the git leg records its leg-level failure and
        // the OBS packages still resolve.
        let (scope, _) = resolve_scope(&http, None, None, "bob").unwrap();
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
            resolve_scope(&http, None, None, "a").is_err(),
            "a single-character login must not resolve"
        );
        assert!(
            resolve_scope(&http, None, None, "  ").is_err(),
            "a whitespace-only login must not resolve"
        );
    }

    #[test]
    fn maintainer_scope_lookup_auth_failure_carries_marker() {
        for (status, marker) in [(401, true), (500, false)] {
            let http = crate::http::FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/group?login=bob",
                    "<directory></directory>",
                )
                .with_status(BOB_SEARCH, status, "nope");
            let err = resolve_scope(&http, None, None, "bob").unwrap_err();
            assert_eq!(
                err.contains(crate::error::AUTH_REJECTED_MARKER),
                marker,
                "status {status}: {err}"
            );
            assert!(!err.contains("bob"), "login leaked: {err}");
            // The 401 notes a rejection the guard then refuses
            // on; drain it so the 500 leg presents again.
            let _ = crate::error::take_auth_rejection();
        }
    }

    /// A failed Gitea client build is not a missing token: the
    /// durable leg-level failure carries the build error the
    /// caller threaded in, not the no-token wording.
    #[test]
    fn maintainer_scope_build_error_beats_no_token_wording() {
        let http = obs_maintained_http();
        let (scope, _) = resolve_scope(
            &http,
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
        let http = git_scope_http(
            "<entry name=\"bar\"/>",
            "bar devel:bar\n",
            &[("bar", "devel:bar", "bar")],
        )
            .with_scmsync_meta("https://src.opensuse.org/devel:bar/bar")
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}}}"#,
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// A failed `_maintainership.json` read keeps the scope
    /// (OBS packages still resolve) and records the failure:
    /// partial, never empty, and never a loud error.
    #[test]
    fn maintainer_scope_records_failed_git_read() {
        let http = git_scope_http("<entry name=\"bar\"/>", "bar devel:bar\n", &[])
            .with_scmsync_meta("https://src.opensuse.org/devel:bar/bar")
            .with_status(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                500,
                "boom",
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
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
        let http = git_scope_http(
            "<entry name=\"bar\"/>",
            "bar devel:bar\n",
            &[("bar", "devel:bar", "bar")],
        )
            .with_scmsync_meta("https://src.opensuse.org/devel:bar/bar")
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": [], "groups": ["team"]}}}"#,
            )
            .with(
                "https://api.opensuse.org/group/team",
                "<group name=\"team\"><person userid=\"bob\"/></group>",
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// An unparsable scmsync URL fails the project instead of
    /// silently skipping it: the doc contract says an
    /// unparsable repo URL fails the project, and a silent skip
    /// is a silent drop.
    #[test]
    fn maintainer_scope_fails_unparsable_scmsync_url() {
        let http = git_scope_http("<entry name=\"bar\"/>", "bar devel:bar\n", &[])
            .with_scmsync_meta("https://src.opensuse.org/onlyone");
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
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
        let http = git_scope_http("<entry name=\"bar\"/>", "bar devel:bar\n", &[]).with_status(
            "https://api.opensuse.org/source/devel:bar/_meta",
            500,
            "boom",
        );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
        assert!(scope.packages.is_empty());
        assert_eq!(scope.git_failures.len(), 1);
        assert_eq!(scope.git_failures[0].project, "devel:bar");
    }

    /// A scmsync URL on another host than the Gitea client
    /// fails the project instead of reading (and 404ing) there:
    /// a 404 would read as "no file" and silently drop the leg.
    #[test]
    fn maintainer_scope_fails_scmsync_host_mismatch() {
        let http = git_scope_http("<entry name=\"bar\"/>", "bar devel:bar\n", &[])
            .with_scmsync_meta("https://src.opensuse.org/devel:bar/bar");
        let (scope, _) =
            resolve_scope(&http, Some("https://other.example.com"), None, "bob").unwrap();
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
        let http = git_scope_http(
            "<entry name=\"bar\"/>",
            "bar devel:bar\n",
            &[("bar", "devel:bar", "bar")],
        )
            .with_scmsync_meta("https://SRC.OPENSUSE.ORG/devel:bar/bar")
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}}}"#,
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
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
        let http = git_scope_http("<entry name=\"bar\"/>", "bar devel:bar\n", &[])
            .with_scmsync_meta("http://src.opensuse.org:80/devel:bar/bar");
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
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
        let http = git_scope_http(
            "<entry name=\"bar\"/>",
            "bar devel:bar\n",
            &[("bar", "devel:bar", "bar")],
        )
            .with_scmsync_meta("https://src.opensuse.org:443/devel:bar/bar")
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}}}"#,
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// set is irrelevant: a failed expansion of it must not
    /// fail the project. `other` is not mapped to `devel:bar`,
    /// so its `missing` group is never expanded.
    #[test]
    fn maintainer_scope_ignores_group_on_unmapped_package() {
        let http = git_scope_http(
            "<entry name=\"bar\"/>",
            "bar devel:bar\n",
            &[("bar", "devel:bar", "bar")],
        )
            .with_scmsync_meta("https://src.opensuse.org/devel:bar/bar")
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}, "other": {"users": [], "groups": ["missing"]}}}"#,
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// A file naming a Factory package mapped to another devel
    /// project must not pull it into this project's scope:
    /// `other` has no devel mapping, so only `devel:bar`'s
    /// file could name it — and only `bar` is mapped here.
    #[test]
    fn maintainer_scope_excludes_unmapped_package_from_file() {
        let http = git_scope_http(
            "<entry name=\"bar\"/><entry name=\"other\"/>",
            "bar devel:bar\n",
            &[("bar", "devel:bar", "bar")],
        )
            .with_scmsync_meta("https://src.opensuse.org/devel:bar/bar")
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}, "other": {"users": ["bob"], "groups": []}}}"#,
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// A renamed package maps back: Factory `old` is devel
    /// `new` in `devel:bar`, and the file lists `new` for bob —
    /// the scope names `old`, the Factory name, never `new`.
    #[test]
    fn maintainer_scope_maps_renamed_package_back_to_factory() {
        let http = git_scope_http(
            "<entry name=\"old\"/>",
            "old devel:bar\n",
            &[("old", "devel:bar", "new")],
        )
            .with_scmsync_meta("https://src.opensuse.org/devel:bar/bar")
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"new": {"users": ["bob"], "groups": []}}}"#,
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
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
        let http = git_scope_http(
            "<entry name=\"bar1\"/><entry name=\"bar2\"/>",
            "bar1 devel:bar\nbar2 devel:bar\n",
            &[("bar1", "devel:bar", "bar1"), ("bar2", "devel:bar", "bar2")],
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
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
        assert_eq!(scope.packages, vec!["bar1".to_string(), "bar2".to_string()]);
        assert!(scope.git_failures.is_empty());
    }

    /// A failed group expansion keeps the direct matches and
    /// fails only the packages the group carried: `bar` names
    /// bob directly, `bar2` only through `@team`, and the group
    /// read fails — `bar` stays in scope, `bar2` is partial.
    #[test]
    fn maintainer_scope_group_failure_keeps_direct_matches() {
        let http = git_scope_http(
            "<entry name=\"bar\"/><entry name=\"bar2\"/>",
            "bar devel:bar\nbar2 devel:bar\n",
            &[("bar", "devel:bar", "bar"), ("bar2", "devel:bar", "bar2")],
        )
            .with_scmsync_meta("https://src.opensuse.org/devel:bar/bar")
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["bob"], "groups": []}, "bar2": {"users": [], "groups": ["team"]}}}"#,
            )
            .with_status(
                "https://api.opensuse.org/group/team",
                500,
                "boom",
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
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
        let http = git_scope_http("<entry name=\"bar\"/>", "bar devel:bar\n", &[])
            .with_scmsync_meta("https://user:secret@src.opensuse.org/onlyone?token=abc123");
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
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
        let http = git_scope_http(
            "<entry name=\"bar1\"/>",
            "bar1 devel:bar\n",
            &[("bar1", "devel:bar", "bar1")],
        )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://user:secret@src.opensuse.org/onlyone?token=abc123\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            );
        let (scope, _) =
            resolve_scope(&http, Some("https://src.opensuse.org"), None, "bob").unwrap();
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
