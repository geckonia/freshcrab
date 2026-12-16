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

/// Resolve the `--maintainer` scope: the packages `login`
/// maintains on OBS, intersected with the Factory package list.
/// A maintained package outside Factory would 404 its spec read
/// and land in coverage `failed`, so the intersection keeps the
/// coverage honest: the scope names only packages the sweep can
/// actually check. A failed lookup or a failed Factory list
/// fails loudly: a failed scope read must not scope the feed to
/// nothing or to everything. The login is validated against
/// the server's login shape (`valid_obs_login`): a login is not
/// a package name, and a server-valid login is never refused by
/// a narrower local shape. The value never goes into the
/// error — a static message keeps the login out of every log.
pub fn resolve_maintainer_scope(
    factory: &crate::factory::FactoryClient<'_>,
    obs: &geectl::obs::ObsClient<'_>,
    login: &str,
) -> Result<Vec<String>, String> {
    if !geectl::obs_name::valid_obs_login(login) {
        return Err("invalid --maintainer: expected a valid OBS username".to_string());
    }
    let maintained = crate::hygiene::lookup_maintained_packages(obs, login)
        .map_err(|_| "maintainer scope lookup failed".to_string())?;
    let all = factory
        .list_packages()
        .map_err(|e| format!("cannot list Factory packages: {e}"))?;
    let in_factory: std::collections::HashSet<&str> = all.iter().map(|s| s.as_str()).collect();
    let mut scoped: Vec<String> = maintained
        .into_iter()
        .filter(|p| in_factory.contains(p.as_str()))
        .collect();
    scoped.sort();
    scoped.dedup();
    Ok(scoped)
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
        // keeps only what the sweep can check.
        assert_eq!(
            resolve_maintainer_scope(&factory, &obs, "bob").unwrap(),
            vec!["foo".to_string()]
        );
        // `valid_obs_login` is the server's login shape, not
        // the package shape: a space is server-valid, so "bad
        // login" must not fail validation — a single character
        // and a whitespace-only login are the invalid ones.
        assert!(
            resolve_maintainer_scope(&factory, &obs, "a").is_err(),
            "a single-character login must not resolve"
        );
        assert!(
            resolve_maintainer_scope(&factory, &obs, "  ").is_err(),
            "a whitespace-only login must not resolve"
        );
    }
}
