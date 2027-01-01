//! Anitya / release-monitoring.org collector (second).
//!
//! Anitya tracks upstream releases (GitHub, GitLab, PyPI, ...). Endpoint:
//! `GET /api/v2/projects/?name=<name>&items_per_page=250` returns a JSON
//! object with an `items` array and a `total_items` count; each item
//! carries `stable_versions`, newest first. The candidate is the
//! first stable-shaped entry: the item's `version` field may name
//! a prerelease, so it never decides. No authentication is
//! needed for these read-only queries.

use crate::collectors::{
    Candidate, Collector, VersionOutcome, encode_query, is_prerelease_shaped_version,
    sane_candidate_version,
};
use crate::http::{HttpClient, HttpError};
use crate::version::{strip_version_prefix, versions_equal};
use serde::Deserialize;

pub const ANITYA_API: &str = "https://release-monitoring.org/api/v2";

/// The page size every Anitya query requests. The
/// full-page truncation guard judges against this bound:
/// a response declaring a larger page cannot raise it.
const ANITYA_ITEMS_PER_PAGE: usize = 250;

#[derive(Debug, Deserialize)]
struct AnityaResponse {
    /// Required: a body with no `items` field is a shape change,
    /// not an empty result — `{}` must read Lost, never a clean
    /// miss.
    items: Vec<AnityaProject>,
    /// Page size the response declares, when it carries
    /// one; the full-page truncation guard judges against
    /// it rather than assuming the requested size.
    #[serde(default)]
    items_per_page: Option<usize>,
    /// The full result count across pages, when the response
    /// carries it. More items than the page returned means the
    /// page is truncated: a matching project, or a disagreeing
    /// duplicate of one, could sit on a later page, so the read
    /// is Lost rather than a partial decision.
    #[serde(default)]
    total_items: Option<usize>,
    /// The page this response claims to be, when it
    /// carries one. Only page 1 is ever requested.
    #[serde(default)]
    page: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct AnityaProject {
    name: String,
    /// How Anitya retrieves the project's versions (`custom`,
    /// `GitHub`, `PyPI`, `crates.io`, ...). Absent or null
    /// leaves the project unclassified; see
    /// `duplicate_class`.
    #[serde(default)]
    backend: Option<String>,
    /// The project's ecosystem: a registry name (`pypi`,
    /// `crates.io`, ...) or the project homepage URL.
    #[serde(default)]
    ecosystem: Option<String>,
    /// The project homepage, when Anitya carries one.
    #[serde(default)]
    homepage: Option<String>,
    /// Stable versions, newest first. Absent, empty, or an
    /// explicit null means the project has no stable release to
    /// candidate: null is the empty list, not a shape change, so
    /// one project's null never poisons a multi-project response.
    #[serde(default)]
    stable_versions: Option<Vec<String>>,
}

impl AnityaProject {
    /// The project's candidate version: its first
    /// stable-shaped stable version. Entries up to and
    /// including the candidate are shape-validated: an empty
    /// or garbage entry (`""`, `foo`) at or before the
    /// candidate is a shape change and reads Lost, never
    /// silently skipped for a later entry and never picked
    /// as the stable candidate. Entries after the candidate
    /// are older history the decision never reads, so a
    /// garbage tail entry (a stray tag name in the history)
    /// does not poison a clean candidate. A
    /// prerelease-shaped entry (`2.0-rc1` in
    /// `stable_versions`) never outranks a stable one later
    /// in the list; with no stable-shaped entry at all the
    /// first entry is the candidate, demoted downstream in
    /// `confirmed_candidate`; with no candidate picked the
    /// whole list validates, since a garbage entry there
    /// could be the stable release the scan missed.
    fn candidate_version(&self) -> Result<Option<String>, HttpError> {
        let Some(versions) = self.stable_versions.as_deref() else {
            return Ok(None);
        };
        if versions.is_empty() {
            return Ok(None);
        }
        // Normalized like the other collectors: `v2.0`
        // and `2.0` name one release, so duplicate
        // projects spelling it differently agree instead
        // of reading as a disagreement.
        let normalized: Vec<String> = versions
            .iter()
            .map(|version| strip_version_prefix(version.trim()).to_string())
            .collect();
        // The candidate index: the first stable-shaped entry,
        // or none when every entry is prerelease-shaped.
        let candidate = normalized
            .iter()
            .position(|version| !is_prerelease_shaped_version(version));
        // Validate every entry the decision reads: up to and
        // including the candidate, or the whole list when no
        // stable-shaped entry exists (a garbage entry there
        // could be the stable release the scan missed). A
        // version entry starts with a digit (an epoch or a
        // release number) and carries only version
        // characters: `foo`, `vfoo`, and an empty entry are
        // garbage, not versions, however sane their
        // characters are on their own.
        let judged = candidate.map_or(normalized.len(), |index| index + 1);
        if normalized[..judged].iter().any(|version| {
            !version.bytes().next().is_some_and(|b| b.is_ascii_digit())
                || !sane_candidate_version(version)
        }) {
            return Err(HttpError::Other(
                "invalid Anitya response: stable version entry is not a version".to_string(),
            ));
        }
        Ok(Some(match candidate {
            Some(index) => normalized[index].clone(),
            None => normalized[0].clone(),
        }))
    }
}

/// How a duplicate Anitya project is tracked, for the
/// duplicate rule in `parse_anitya_response`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DuplicateClass {
    /// Tracked at the upstream project itself (a forge, the
    /// project site, a release folder).
    Upstream,
    /// Bound to a language registry or another ecosystem
    /// (PyPI, crates.io, CRAN, a distro archive, ...): the
    /// same name there is a different package, so it never
    /// decides the Anitya candidate when an upstream-tracked
    /// duplicate exists. PyPI, npm, and crates.io releases
    /// have their own collectors queried by registry name;
    /// the other registries are simply unread here.
    EcosystemBound,
    /// No usable backend, ecosystem, or homepage signal: the
    /// duplicate cannot be set aside.
    Unknown,
}

/// Backends that retrieve versions from a language registry
/// or ecosystem archive, spelled as Anitya reports them.
const ECOSYSTEM_BACKENDS: &[&str] = &[
    "cpan (perl)",
    "cran (r)",
    "crates.io",
    "debian project",
    "drupal6",
    "drupal7",
    "hackage",
    "maven central",
    "npmjs",
    "packagist",
    "pear",
    "pecl",
    "pypi",
    "rubygems",
    "stackage",
];

/// Backends that retrieve versions from the upstream project
/// itself, spelled as Anitya reports them.
const UPSTREAM_BACKENDS: &[&str] = &[
    "bitbucket",
    "cgit",
    "custom",
    "folder",
    "freshmeat",
    "gitea",
    "github",
    "gitlab",
    "gnome",
    "gnu project",
    "gogs",
    "launchpad",
    "pagure",
    "sourceforge",
    "sourceforge (git)",
    "sourcehut",
];

/// Ecosystem names that bind a project to a language
/// registry, beyond the backend spellings in
/// `ECOSYSTEM_BACKENDS`, which bind as ecosystem names
/// too: the two lists are one classification, never
/// mirrored by hand.
const ECOSYSTEM_NAMES: &[&str] = &["cpan", "cran", "debian", "drupal", "maven", "npm"];

/// Homepage and ecosystem hosts that bind a project to a
/// language registry, whatever backend retrieves its
/// versions.
const ECOSYSTEM_HOSTS: &[&str] = &[
    "central.maven.org",
    "cpan.org",
    "cran.r-project.org",
    "crates.io",
    "docs.rs",
    "drupal.org",
    "ftp.debian.org",
    "hackage.haskell.org",
    "maven.org",
    "metacpan.org",
    "npmjs.com",
    "npmjs.org",
    "packagist.org",
    "packages.debian.org",
    "pear.php.net",
    "pecl.php.net",
    "pypi.io",
    "pypi.org",
    "pypi.python.org",
    "repo.maven.apache.org",
    "rubygems.org",
    "search.cpan.org",
    "search.maven.org",
    "stackage.org",
];

/// The host a homepage or ecosystem URL names, lowercased,
/// without a leading `www.` or a trailing dot. Parsed with
/// the `url` crate like the other collectors: a bare
/// `host/path` and a protocol-relative `//host/path` retry
/// under `https://`, and a spelled-out non-default port is
/// a different authority that names no registry host.
/// Anything else has no host.
fn url_host(url: &str) -> Option<String> {
    let url = url.trim();
    let parsed = match url::Url::parse(url) {
        Ok(parsed) if parsed.host_str().is_some() => parsed,
        _ => {
            let candidate = match url.strip_prefix("//") {
                Some(rest) => format!("https://{rest}"),
                None => format!("https://{url}"),
            };
            url::Url::parse(&candidate).ok()?
        }
    };
    if parsed.port().is_some() {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let host = host.strip_suffix('.').unwrap_or(host);
    (!host.is_empty()).then(|| host.to_string())
}

impl AnityaProject {
    /// Classify the project for the duplicate rule. A
    /// registry backend, ecosystem name, or registry
    /// homepage/ecosystem host binds it to that ecosystem
    /// even when a forge retrieves its versions; an upstream
    /// backend with no such signal is upstream-tracked;
    /// anything else is unknown and cannot be set aside.
    fn duplicate_class(&self) -> DuplicateClass {
        let backend = self
            .backend
            .as_deref()
            .map(|backend| backend.trim().to_ascii_lowercase());
        let ecosystem = self
            .ecosystem
            .as_deref()
            .map(|ecosystem| ecosystem.trim().to_ascii_lowercase());
        let ecosystem_host = ecosystem.as_deref().and_then(url_host);
        let homepage_host = self.homepage.as_deref().and_then(url_host);
        let ecosystem_bound = backend
            .as_deref()
            .is_some_and(|backend| ECOSYSTEM_BACKENDS.contains(&backend))
            || ecosystem.as_deref().is_some_and(|ecosystem| {
                ECOSYSTEM_NAMES.contains(&ecosystem) || ECOSYSTEM_BACKENDS.contains(&ecosystem)
            })
            || [ecosystem_host.as_deref(), homepage_host.as_deref()]
                .into_iter()
                .flatten()
                .any(|host| ECOSYSTEM_HOSTS.contains(&host));
        if ecosystem_bound {
            return DuplicateClass::EcosystemBound;
        }
        if backend
            .as_deref()
            .is_some_and(|backend| UPSTREAM_BACKENDS.contains(&backend))
        {
            return DuplicateClass::Upstream;
        }
        DuplicateClass::Unknown
    }
}

/// Parse an Anitya `/api/v2/projects/?name=<name>` response. Returns
/// the first stable version of the project whose name matches
/// `package` case-insensitively, or None for a genuine miss (no
/// items, or no stable version on the deciding project). Items
/// naming only other projects are contradictory evidence and read
/// Lost, as does a truncated page (`total_items` beyond the items
/// returned). A body that fails to parse is an error, never a
/// miss: a 200-with-garbage must read Lost, not NotFound (see
/// `collect_outcomes`).
///
/// Duplicate matching projects follow one rule. A duplicate
/// bound to a language registry or another ecosystem (its
/// backend, ecosystem, or homepage names one) is a different
/// package that happens to share the name, so when an
/// upstream-tracked duplicate exists the upstream duplicates
/// decide and the ecosystem-bound ones are set aside unread.
/// In every other case — upstream duplicates disagreeing, only
/// ecosystem-bound duplicates, or a duplicate that cannot be
/// classified — the deciding duplicates must agree on the
/// candidate version, or the read is Lost. Agreement is by
/// `versions_equal`, not string equality: `2.0` and `2.0.0`
/// name one release, so a spelling difference is agreement,
/// not a disagreement.
pub fn parse_anitya_response(body: &str, package: &str) -> Result<Option<Candidate>, HttpError> {
    let response: AnityaResponse = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid Anitya response: {e}")))?;
    // Inconsistent page metadata proves nothing about the
    // requested first page: a short page 2, a page 0, or a
    // declared zero page size (which the full-page guard
    // would clamp into a clean miss) all read Lost.
    if response.page.is_some_and(|page| page != 1)
        || response.items_per_page == Some(0)
        || response
            .items_per_page
            .is_some_and(|per_page| response.items.len() > per_page)
    {
        return Err(HttpError::Other(
            "invalid Anitya response: inconsistent page metadata".to_string(),
        ));
    }
    if response.total_items.is_none()
        && response.items.len()
            >= response
                .items_per_page
                .unwrap_or(ANITYA_ITEMS_PER_PAGE)
                .clamp(1, ANITYA_ITEMS_PER_PAGE)
    {
        // A full page with no total may be truncated; the
        // truncation guard must not depend on the optional
        // field being present, and a declared page size
        // larger than the requested one cannot raise the
        // bound past a full requested page.
        return Err(HttpError::Other(
            "invalid Anitya response: full page without total_items".to_string(),
        ));
    }
    if let Some(total_items) = response.total_items
        && total_items != response.items.len()
    {
        return Err(HttpError::Other(format!(
            "invalid Anitya response: total_items {total_items} for {} items",
            response.items.len()
        )));
    }
    let matching: Vec<&AnityaProject> = response
        .items
        .iter()
        .filter(|project| project.name.eq_ignore_ascii_case(package))
        .collect();
    if matching.is_empty() {
        if response.items.is_empty() {
            return Ok(None);
        }
        return Err(HttpError::Other(format!(
            "invalid Anitya response: no project named {package}"
        )));
    }
    // The deciding duplicates: the upstream-tracked ones when
    // every duplicate is classified and at least one is
    // upstream-tracked; otherwise every duplicate, so an
    // unclassified or ecosystem-only set must agree whole.
    let classes: Vec<DuplicateClass> = matching
        .iter()
        .map(|project| project.duplicate_class())
        .collect();
    let upstream_decides =
        classes.contains(&DuplicateClass::Upstream) && !classes.contains(&DuplicateClass::Unknown);
    let mut candidate: Option<Option<String>> = None;
    for (project, class) in matching.iter().zip(&classes) {
        if upstream_decides && *class == DuplicateClass::EcosystemBound {
            continue;
        }
        let version = project.candidate_version()?;
        let agrees = match (&candidate, &version) {
            (None, _) => false,
            (Some(None), None) => true,
            (Some(Some(existing)), Some(version)) => versions_equal(existing, version),
            (Some(_), _) => false,
        };
        match &candidate {
            None => candidate = Some(version),
            Some(_) if agrees => {}
            Some(_) => {
                return Err(HttpError::Other(format!(
                    "invalid Anitya response: duplicate projects named {package} disagree"
                )));
            }
        }
    }
    // A matching project always decides: the deciding set is
    // never empty, so a missing candidate is a disagreement
    // shape, not a miss.
    let Some(version) = candidate else {
        return Err(HttpError::Other(format!(
            "invalid Anitya response: duplicate projects named {package} disagree"
        )));
    };
    Ok(version.map(|version| Candidate {
        collector: "anitya",
        version,
        multi_source: false,
    }))
}

pub struct AnityaCollector<'a> {
    http: &'a dyn HttpClient,
    /// Pause before the one transient retry (see
    /// `latest_version`).
    retry_delay: std::time::Duration,
}

impl<'a> AnityaCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        AnityaCollector {
            http,
            retry_delay: crate::http::TRANSIENT_RETRY_DELAY,
        }
    }

    /// Set the transient-retry pause (tests use zero).
    pub fn with_retry_delay(mut self, delay: std::time::Duration) -> Self {
        self.retry_delay = delay;
        self
    }
}

impl<'a> Collector for AnityaCollector<'a> {
    fn name(&self) -> &'static str {
        "anitya"
    }

    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError> {
        // The name goes into a query value (`?name=`), where `+`
        // decodes as a space — so it uses the query encoder, not the
        // path encoder (which keeps `+` raw). The page size asks
        // for 250 items, so a name with many same-named projects is
        // read whole; a result still larger than the page reads
        // Lost in the parse, never partial.
        let url = format!(
            "{ANITYA_API}/projects/?name={}&items_per_page={ANITYA_ITEMS_PER_PAGE}",
            encode_query(package)
        );
        let body = crate::http::retry_transient_once(self.retry_delay, || self.http.get(&url))?;
        // No stable version means no candidate, which reads
        // `NotFound` like an untracked project: Anitya is a
        // corroborating source, never the deciding registry, so
        // the distinction carries no veto. The parse keeps its
        // `Option` shape.
        parse_anitya_response(&body, package).map(|outcome| match outcome {
            Some(candidate) => VersionOutcome::Found(candidate),
            None => VersionOutcome::NotFound,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_projects_agree_across_v_prefix_spelling() {
        // Duplicate matching projects naming `v2.0` and `2.0`
        // agree on the release; only a real disagreement is
        // Lost.
        let body = r#"{
            "items": [
                {"name": "foo", "stable_versions": ["v2.0"]},
                {"name": "foo", "stable_versions": ["2.0"]}
            ],
            "total_items": 2
        }"#;
        let candidate = parse_anitya_response(body, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn duplicate_projects_agree_across_version_spelling() {
        // `2.0` and `2.0.0` are one release: duplicate projects
        // spelling it differently agree, not Lost forever.
        let body = r#"{
            "items": [
                {"name": "foo", "stable_versions": ["2.0"]},
                {"name": "foo", "stable_versions": ["2.0.0"]}
            ],
            "total_items": 2
        }"#;
        let candidate = parse_anitya_response(body, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn prerelease_shaped_stable_version_does_not_outrank_stable() {
        // A prerelease-shaped entry in `stable_versions` is
        // skipped for the first stable-shaped entry; with no
        // stable entry it is still the candidate, demoted
        // downstream.
        let body = r#"{"items": [{"name": "foo", "stable_versions": ["2.0-rc1", "2.0"]}], "total_items": 1}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
        let body =
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0-rc1"]}], "total_items": 1}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0-rc1"
        );
    }

    #[test]
    fn first_item_version() {
        let body = r#"{
            "items": [
                {"name": "foo", "version": "2.0", "stable_versions": ["2.0", "1.9"], "versions": ["2.0", "1.9"]}
            ],
            "items_per_page": 250, "page": 1, "total_items": 1
        }"#;
        let candidate = parse_anitya_response(body, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert_eq!(candidate.collector, "anitya");
        assert!(!candidate.multi_source);
    }

    #[test]
    fn candidate_is_first_stable_version_not_latest() {
        // `version` may name a prerelease; the candidate is the
        // first stable version.
        let body = r#"{"items": [{"name": "foo", "version": "2.1rc1", "stable_versions": ["2.0", "1.9"]}], "total_items": 1}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn no_stable_version_is_no_candidate() {
        for body in [
            r#"{"items": [{"name": "foo", "version": "2.1rc1", "stable_versions": []}]}"#,
            r#"{"items": [{"name": "foo", "version": "2.1rc1"}]}"#,
        ] {
            assert_eq!(parse_anitya_response(body, "foo").unwrap(), None, "{body}");
        }
    }

    #[test]
    fn null_stable_versions_reads_as_no_stable() {
        // An explicit null is the empty list, not a shape change:
        // it must not poison a multi-project response. A matching
        // project with null has no candidate, a null on another
        // project does not hide the matching one, and duplicates
        // treat null like [] (agreeing with it, disagreeing with a
        // version).
        let matching_null = r#"{"items": [
            {"name": "bar", "stable_versions": ["9.9"]},
            {"name": "foo", "version": "2.1rc1", "stable_versions": null}
        ], "total_items": 2}"#;
        assert_eq!(parse_anitya_response(matching_null, "foo").unwrap(), None);
        let other_null = r#"{"items": [
            {"name": "bar", "stable_versions": null},
            {"name": "foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(other_null, "foo")
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
        let agreeing_null = r#"{"items": [
            {"name": "foo", "stable_versions": null},
            {"name": "Foo", "stable_versions": []}
        ], "total_items": 2}"#;
        assert_eq!(parse_anitya_response(agreeing_null, "foo").unwrap(), None);
        let disagreeing_null = r#"{"items": [
            {"name": "foo", "stable_versions": null},
            {"name": "foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert!(parse_anitya_response(disagreeing_null, "foo").is_err());
    }

    #[test]
    fn name_match_is_case_insensitive() {
        let body = r#"{"items": [{"name": "Foo", "stable_versions": ["2.0"]}]}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn registry_duplicates_do_not_outvote_upstream_project() {
        // Duplicate projects bound to a language registry are
        // not the upstream release: the upstream-tracked
        // duplicate decides, in any order.
        let body = r#"{"items": [
            {"name": "curl", "backend": "crates.io", "ecosystem": "crates.io",
             "homepage": "https://crates.io/crates/curl",
             "stable_versions": ["0.4.51"]},
            {"name": "curl", "backend": "custom", "ecosystem": "https://curl.se",
             "homepage": "https://curl.se", "stable_versions": ["8.24.0"]},
            {"name": "curl", "backend": "CRAN (R)",
             "ecosystem": "https://github.com/jeroen/curl#readme",
             "homepage": "https://github.com/jeroen/curl",
             "stable_versions": ["8.3.0"]}
        ], "total_items": 3}"#;
        assert_eq!(
            parse_anitya_response(body, "curl")
                .unwrap()
                .unwrap()
                .version,
            "8.24.0"
        );
    }

    #[test]
    fn agreeing_upstream_duplicates_decide_over_registry() {
        let body = r#"{"items": [
            {"name": "foo", "backend": "GitHub", "ecosystem": "https://example.org/foo",
             "homepage": "https://example.org/foo", "stable_versions": ["2.0"]},
            {"name": "foo", "backend": "PyPI", "ecosystem": "pypi",
             "homepage": "https://pypi.org/project/foo",
             "stable_versions": ["9.9"]},
            {"name": "Foo", "backend": "custom", "ecosystem": "https://example.org/foo",
             "homepage": "https://example.org/foo", "stable_versions": ["2.0.0"]}
        ], "total_items": 3}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn disagreeing_upstream_duplicates_are_err() {
        // A registry duplicate agreeing with one upstream
        // duplicate does not break the tie.
        let body = r#"{"items": [
            {"name": "foo", "backend": "GitHub", "ecosystem": "https://example.org/foo",
             "homepage": "https://example.org/foo", "stable_versions": ["2.0"]},
            {"name": "foo", "backend": "GitLab", "ecosystem": "https://example.net/foo",
             "homepage": "https://example.net/foo", "stable_versions": ["1.9"]},
            {"name": "foo", "backend": "crates.io", "ecosystem": "crates.io",
             "homepage": "https://crates.io/crates/foo",
             "stable_versions": ["2.0"]}
        ], "total_items": 3}"#;
        assert!(parse_anitya_response(body, "foo").is_err());
    }

    #[test]
    fn registry_only_duplicates_must_agree() {
        let agreeing = r#"{"items": [
            {"name": "foo", "backend": "crates.io", "ecosystem": "crates.io",
             "stable_versions": ["2.0"]},
            {"name": "foo", "backend": "PyPI", "ecosystem": "pypi",
             "stable_versions": ["2.0.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(agreeing, "foo")
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
        let disagreeing = r#"{"items": [
            {"name": "foo", "backend": "crates.io", "ecosystem": "crates.io",
             "stable_versions": ["1.0"]},
            {"name": "foo", "backend": "PyPI", "ecosystem": "pypi",
             "stable_versions": ["0.9"]}
        ], "total_items": 2}"#;
        assert!(parse_anitya_response(disagreeing, "foo").is_err());
    }

    #[test]
    fn unknown_backend_duplicate_must_agree() {
        // An unclassified duplicate cannot be set aside: every
        // duplicate must agree, as without classification.
        for body in [
            r#"{"items": [
                {"name": "foo", "backend": "custom", "ecosystem": "https://example.org/foo",
                 "stable_versions": ["2.0"]},
                {"name": "foo", "backend": "SomeNewBackend",
                 "ecosystem": "https://example.net/foo",
                 "stable_versions": ["1.9"]}
            ], "total_items": 2}"#,
            r#"{"items": [
                {"name": "foo", "backend": "custom", "ecosystem": "https://example.org/foo",
                 "stable_versions": ["2.0"]},
                {"name": "foo", "ecosystem": "https://example.net/foo",
                 "homepage": "https://example.net/foo",
                 "stable_versions": ["1.9"]}
            ], "total_items": 2}"#,
        ] {
            assert!(parse_anitya_response(body, "foo").is_err(), "{body}");
        }
    }

    #[test]
    fn registry_homepage_duplicate_is_set_aside() {
        // A registry homepage or ecosystem URL binds the
        // duplicate to that registry even when its backend is
        // a forge.
        let body = r#"{"items": [
            {"name": "zlib", "backend": "GitHub",
             "ecosystem": "https://hackage.haskell.org/package/zlib",
             "homepage": "https://hackage.haskell.org/package/zlib",
             "stable_versions": ["0.7.1.1"]},
            {"name": "zlib", "backend": "GitHub", "ecosystem": "https://www.zlib.net",
             "homepage": "https://www.zlib.net", "stable_versions": ["1.4"]},
            {"name": "zlib", "backend": "Rubygems", "ecosystem": "rubygems",
             "homepage": "https://rubygems.org/gems/zlib",
             "stable_versions": ["3.3.3"]}
        ], "total_items": 3}"#;
        assert_eq!(
            parse_anitya_response(body, "zlib")
                .unwrap()
                .unwrap()
                .version,
            "1.4"
        );
    }

    #[test]
    fn ecosystem_name_binds_duplicate_without_backend() {
        let body = r#"{"items": [
            {"name": "foo", "ecosystem": "pypi",
             "homepage": "https://example.org/foo", "stable_versions": ["9.9"]},
            {"name": "foo", "backend": "GitHub", "ecosystem": "https://example.org/foo",
             "homepage": "https://example.org/foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn upstream_duplicate_without_stable_decides() {
        // The upstream-tracked duplicate having no stable
        // release is the answer; a registry duplicate's
        // version does not replace it.
        let body = r#"{"items": [
            {"name": "foo", "backend": "custom", "ecosystem": "https://example.org/foo",
             "stable_versions": []},
            {"name": "foo", "backend": "npmjs", "ecosystem": "npm",
             "homepage": "https://www.npmjs.com/package/foo",
             "stable_versions": ["9.9"]}
        ], "total_items": 2}"#;
        assert_eq!(parse_anitya_response(body, "foo").unwrap(), None);
    }

    #[test]
    fn garbage_in_set_aside_registry_duplicate_is_ignored() {
        let body = r#"{"items": [
            {"name": "foo", "backend": "crates.io", "ecosystem": "crates.io",
             "stable_versions": ["foo"]},
            {"name": "foo", "backend": "custom", "ecosystem": "https://example.org/foo",
             "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn classification_spelling_is_case_insensitive() {
        let body = r#"{"items": [
            {"name": "foo", "backend": "GITHUB",
             "ecosystem": "HTTPS://WWW.NPMJS.COM/package/foo",
             "homepage": "HTTPS://WWW.NPMJS.COM/package/foo",
             "stable_versions": ["9.9"]},
            {"name": "foo", "backend": "Custom", "ecosystem": "https://example.org/foo",
             "homepage": "https://example.org/foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn registry_binding_spellings_are_set_aside() {
        // Scheme-less, protocol-relative, and trailing-dot
        // registry homepages, the Debian ecosystem name and
        // archive host, and backend-spelled ecosystem names
        // all bind the duplicate to its registry.
        for bound in [
            r#"{"name": "foo", "backend": "GitHub",
                "homepage": "pypi.org/project/foo",
                "stable_versions": ["9.9"]}"#,
            r#"{"name": "foo", "backend": "GitHub",
                "homepage": "//pypi.org/project/foo",
                "stable_versions": ["9.9"]}"#,
            r#"{"name": "foo", "backend": "GitHub",
                "homepage": "https://pypi.org./project/foo",
                "stable_versions": ["9.9"]}"#,
            r#"{"name": "foo", "ecosystem": "debian",
                "homepage": "https://packages.debian.org/foo",
                "stable_versions": ["9.9"]}"#,
            r#"{"name": "foo", "ecosystem": "npmjs",
                "stable_versions": ["9.9"]}"#,
            r#"{"name": "foo", "backend": "GitHub",
                "homepage": "https://docs.rs/foo",
                "stable_versions": ["9.9"]}"#,
        ] {
            let body = format!(
                r#"{{"items": [{bound},
                    {{"name": "foo", "backend": "custom",
                     "ecosystem": "https://example.org/foo",
                     "stable_versions": ["2.0"]}}
                ], "total_items": 2}}"#
            );
            assert_eq!(
                parse_anitya_response(&body, "foo")
                    .unwrap()
                    .unwrap()
                    .version,
                "2.0",
                "{bound}"
            );
        }
    }

    #[test]
    fn registry_host_on_non_default_port_does_not_bind() {
        // A registry host on a spelled-out non-default port
        // is a different authority: the forge duplicate stays
        // upstream-tracked and the disagreement reads Lost.
        let body = r#"{"items": [
            {"name": "foo", "backend": "GitHub",
             "homepage": "https://pypi.org:8443/project/foo",
             "stable_versions": ["9.9"]},
            {"name": "foo", "backend": "custom",
             "ecosystem": "https://example.org/foo",
             "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert!(parse_anitya_response(body, "foo").is_err());
    }

    #[test]
    fn unclassified_duplicate_blocks_registry_set_aside() {
        // An unclassified duplicate is never set aside and
        // blocks the set-aside: agreeing with the upstream
        // duplicate still reads Lost while a registry
        // duplicate disagrees, and decides when no registry
        // duplicate is present.
        let blocked = r#"{"items": [
            {"name": "foo", "backend": "custom",
             "ecosystem": "https://example.org/foo",
             "stable_versions": ["2.0"]},
            {"name": "foo", "backend": "SomeNewBackend",
             "ecosystem": "https://example.net/foo",
             "stable_versions": ["2.0"]},
            {"name": "foo", "backend": "PyPI", "ecosystem": "pypi",
             "stable_versions": ["9.9"]}
        ], "total_items": 3}"#;
        assert!(parse_anitya_response(blocked, "foo").is_err());
        let agreeing = r#"{"items": [
            {"name": "foo", "backend": "custom",
             "ecosystem": "https://example.org/foo",
             "stable_versions": ["2.0"]},
            {"name": "foo", "backend": "SomeNewBackend",
             "ecosystem": "https://example.net/foo",
             "stable_versions": ["2.0.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(agreeing, "foo")
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
    }

    #[test]
    fn ecosystem_host_alone_binds_duplicate() {
        // The ecosystem URL naming a registry binds the
        // duplicate even when its homepage and backend do
        // not.
        let body = r#"{"items": [
            {"name": "foo", "backend": "GitHub",
             "ecosystem": "https://hackage.haskell.org/package/foo",
             "homepage": "https://example.org/foo",
             "stable_versions": ["9.9"]},
            {"name": "foo", "backend": "custom",
             "ecosystem": "https://example.org/foo",
             "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn every_backend_spelling_classifies() {
        // Each ecosystem backend is set aside for an
        // upstream duplicate, and each upstream backend
        // decides over a registry duplicate.
        for backend in [
            "CPAN (perl)",
            "CRAN (R)",
            "crates.io",
            "Debian project",
            "Drupal6",
            "Drupal7",
            "Hackage",
            "Maven Central",
            "npmjs",
            "Packagist",
            "PEAR",
            "PECL",
            "PyPI",
            "Rubygems",
            "Stackage",
        ] {
            let body = format!(
                r#"{{"items": [
                    {{"name": "foo", "backend": "{backend}",
                     "stable_versions": ["9.9"]}},
                    {{"name": "foo", "backend": "custom",
                     "ecosystem": "https://example.org/foo",
                     "stable_versions": ["2.0"]}}
                ], "total_items": 2}}"#
            );
            assert_eq!(
                parse_anitya_response(&body, "foo")
                    .unwrap()
                    .unwrap()
                    .version,
                "2.0",
                "{backend}"
            );
        }
        for backend in [
            "BitBucket",
            "Cgit",
            "custom",
            "folder",
            "Freshmeat",
            "Gitea",
            "GitHub",
            "GitLab",
            "GNOME",
            "GNU project",
            "Gogs",
            "Launchpad",
            "pagure",
            "Sourceforge",
            "Sourceforge (git)",
            "SourceHut",
        ] {
            let body = format!(
                r#"{{"items": [
                    {{"name": "foo", "backend": "{backend}",
                     "ecosystem": "https://example.org/foo",
                     "stable_versions": ["2.0"]}},
                    {{"name": "foo", "backend": "PyPI",
                     "ecosystem": "pypi",
                     "stable_versions": ["9.9"]}}
                ], "total_items": 2}}"#
            );
            assert_eq!(
                parse_anitya_response(&body, "foo")
                    .unwrap()
                    .unwrap()
                    .version,
                "2.0",
                "{backend}"
            );
        }
    }

    #[test]
    fn every_backend_spelling_binds_as_ecosystem_name() {
        // An ecosystem name spelled as the backend is bound
        // by the same classification, with no backend or
        // homepage signal.
        for ecosystem in [
            "CPAN (perl)",
            "CRAN (R)",
            "crates.io",
            "Debian project",
            "Drupal6",
            "Drupal7",
            "Hackage",
            "Maven Central",
            "npmjs",
            "Packagist",
            "PEAR",
            "PECL",
            "PyPI",
            "Rubygems",
            "Stackage",
        ] {
            let body = format!(
                r#"{{"items": [
                    {{"name": "foo", "ecosystem": "{ecosystem}",
                     "stable_versions": ["9.9"]}},
                    {{"name": "foo", "backend": "custom",
                     "ecosystem": "https://example.org/foo",
                     "stable_versions": ["2.0"]}}
                ], "total_items": 2}}"#
            );
            assert_eq!(
                parse_anitya_response(&body, "foo")
                    .unwrap()
                    .unwrap()
                    .version,
                "2.0",
                "{ecosystem}"
            );
        }
    }

    #[test]
    fn duplicate_matching_projects_must_agree() {
        let agreeing = r#"{"items": [
            {"name": "foo", "stable_versions": ["2.0"]},
            {"name": "Foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(agreeing, "foo")
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
        for body in [
            r#"{"items": [
                {"name": "foo", "stable_versions": ["2.0"]},
                {"name": "foo", "stable_versions": ["1.9"]}
            ], "total_items": 2}"#,
            r#"{"items": [
                {"name": "foo", "stable_versions": ["2.0"]},
                {"name": "Foo", "stable_versions": []}
            ], "total_items": 2}"#,
        ] {
            assert!(parse_anitya_response(body, "foo").is_err(), "{body}");
        }
    }

    #[test]
    fn later_stable_version_entries_are_shape_validated() {
        // Every entry at or before the picked candidate is
        // validated: an empty or garbage entry there is a
        // shape change, never silently skipped for a stable
        // entry after it, and a garbage entry is never picked
        // as the stable candidate. With no stable-shaped
        // entry the whole list validates.
        for body in [
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0-rc1", "", "2.0"]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["foo"]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0-rc1", "foo"]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["  ", "2.0"]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["vfoo", "2.0"]}]}"#,
        ] {
            assert!(parse_anitya_response(body, "foo").is_err(), "{body}");
        }
        // Entries after the candidate are older history the
        // decision never reads: a garbage tail entry does not
        // poison a clean candidate.
        for (body, expected) in [
            (
                r#"{"items": [{"name": "foo", "stable_versions": ["2.0", ""]}]}"#,
                "2.0",
            ),
            (
                r#"{"items": [{"name": "foo", "stable_versions": ["2.0", "foo"]}]}"#,
                "2.0",
            ),
            (
                r#"{"items": [{"name": "foo", "stable_versions": ["26.12.0", "26.11.90", "poppler-21.06.1"]}]}"#,
                "26.12.0",
            ),
        ] {
            let version = parse_anitya_response(body, "foo").unwrap().unwrap().version;
            assert_eq!(version, expected, "{body}");
        }
        // A garbage entry on another project does not poison
        // the queried one.
        let body = r#"{"items": [
            {"name": "bar", "stable_versions": ["foo"]},
            {"name": "foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn empty_first_stable_version_is_err() {
        let body = r#"{"items": [{"name": "foo", "stable_versions": ["", "2.0"]}]}"#;
        assert!(parse_anitya_response(body, "foo").is_err());
    }

    #[test]
    fn truncated_page_is_err() {
        // More items exist than the page returned: a matching or
        // disagreeing duplicate could be on a later page, so the
        // read is Lost, never a partial decision.
        let body = r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}], "items_per_page": 250, "page": 1, "total_items": 251}"#;
        assert!(parse_anitya_response(body, "foo").is_err());
    }

    #[test]
    fn full_page_without_total_items_is_err() {
        // A full page with no total_items may be truncated:
        // the guard must not depend on the optional field.
        let items: Vec<String> = (0..250)
            .map(|i| format!(r#"{{"name": "foo{i}", "stable_versions": ["2.0"]}}"#))
            .collect();
        let body = format!(r#"{{"items": [{}]}}"#, items.join(","));
        assert!(parse_anitya_response(&body, "foo0").is_err());
    }

    #[test]
    fn full_page_declaring_larger_page_without_total_items_is_err() {
        // The response cannot raise the requested page
        // size: 250 items declaring items_per_page 500
        // with no total_items is still a possibly
        // truncated full page.
        let items: Vec<String> = (0..250)
            .map(|i| format!(r#"{{"name": "foo{i}", "stable_versions": ["2.0"]}}"#))
            .collect();
        let body = format!(
            r#"{{"items": [{}], "items_per_page": 500}}"#,
            items.join(",")
        );
        assert!(parse_anitya_response(&body, "foo0").is_err());
    }

    #[test]
    fn inconsistent_page_metadata_is_err() {
        // Page 2 was never requested: a short page 2 proves
        // nothing about page 1. A declared zero page size
        // is not a clean miss either.
        for body in [
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}], "items_per_page": 250, "page": 2, "total_items": 1}"#,
            r#"{"items": [], "items_per_page": 0, "page": 1, "total_items": 0}"#,
            r#"{"items": [], "items_per_page": 250, "page": 0, "total_items": 0}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}, {"name": "bar", "stable_versions": ["2.0"]}], "items_per_page": 1, "page": 1, "total_items": 2}"#,
        ] {
            assert!(parse_anitya_response(body, "foo").is_err(), "{body}");
        }
        // A valid short first page still decides.
        let body = r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}], "items_per_page": 250, "page": 1, "total_items": 1}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn no_items_is_none() {
        let body = r#"{"items": [], "items_per_page": 250, "page": 1, "total_items": 0}"#;
        assert_eq!(parse_anitya_response(body, "foo").unwrap(), None);
    }

    #[test]
    fn missing_items_is_err() {
        // A body with no `items` field is a shape change, not an
        // empty result: `{}` or an error object must read Lost,
        // never a clean miss.
        assert!(parse_anitya_response("{}", "foo").is_err());
        assert!(parse_anitya_response(r#"{"error": "upstream changed"}"#, "foo").is_err());
    }

    #[test]
    fn missing_stable_version_is_none() {
        let body = r#"{"items": [{"name": "foo"}]}"#;
        assert_eq!(parse_anitya_response(body, "foo").unwrap(), None);
    }

    #[test]
    fn invalid_json_is_err() {
        assert!(parse_anitya_response("not json", "foo").is_err());
    }

    #[test]
    fn plus_in_name_is_query_encoded() {
        // `gcc-c++` must reach Anitya as `gcc-c%2B%2B`: a raw `+` in a
        // query value decodes as a space and the query goes wrong.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://release-monitoring.org/api/v2/projects/?name=gcc-c%2B%2B&items_per_page=250",
            r#"{"items": [{"name": "gcc-c++", "stable_versions": ["14.2"]}]}"#,
        );
        let collector = AnityaCollector::new(&http);
        let candidate = collector
            .latest_version("gcc-c++")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "14.2");
        assert_eq!(
            http.gets(),
            vec![
                "https://release-monitoring.org/api/v2/projects/?name=gcc-c%2B%2B&items_per_page=250"
                    .to_string()
            ]
        );
    }

    #[test]
    fn transient_disconnect_is_retried_once() {
        // A peer disconnect is transport noise, not an answer:
        // one bounded retry keeps a flaky read from losing the
        // source for the package (and flipping coverage run to
        // run on which packages happened to disconnect).
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Flaky {
            calls: AtomicUsize,
        }
        impl HttpClient for Flaky {
            fn get(&self, _url: &str) -> Result<String, HttpError> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(HttpError::Transient("io: Peer disconnected".to_string()));
                }
                Ok(
                    r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}], "total_items": 1}"#
                        .to_string(),
                )
            }
            fn post(
                &self,
                _url: &str,
                _body: &str,
                _auth: Option<(&str, &str)>,
            ) -> Result<String, HttpError> {
                unreachable!()
            }
        }
        let http = Flaky {
            calls: AtomicUsize::new(0),
        };
        let collector = AnityaCollector::new(&http).with_retry_delay(std::time::Duration::ZERO);
        let candidate = collector
            .latest_version("foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0");
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn wrong_project_name_is_err() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": [{"name": "bar", "stable_versions": ["9.9"]}]}"#,
        );
        assert!(AnityaCollector::new(&http).latest_version("foo").is_err());
    }

    #[test]
    fn matching_project_wins_over_first_item() {
        let body = r#"{"items": [{"name": "bar", "stable_versions": ["9.9"]}, {"name": "foo", "stable_versions": ["2.0"]}]}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }
}
