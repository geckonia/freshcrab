//! Git-snapshot origination for manual `_service` packages.
//!
//! A package whose `Source0:` is the local tarball a manual
//! or localonly `tar_scm`/`obs_scm` service generates, with a
//! `versionprefix`, ships snapshots of upstream HEAD:
//! `{versionprefix}.{committer epoch}.{abbreviated sha}`.
//! No release collector originates that version — a forge tag
//! loses the RPM comparison against the shipped snapshot —
//! so the watcher reads HEAD itself and, once HEAD has moved
//! far enough past the packaged snapshot, queues the next
//! snapshot version. Every other shape fails closed with a
//! note: a pinned revision, a `versionformat`, a generic git
//! URL, several SCM services, or a shipped version that is
//! not the snapshot shape is not judged, never guessed.
//!
//! The `_service` file is parsed by geectl's strict parser;
//! this module never parses OBS XML itself.

use crate::collectors::source0::{Forge, parse_forge_url};
use crate::collectors::upstream::CredentialSettle;
use crate::collectors::{Candidate, CollectorOutcome, CollectorRead, encode_path, encode_query};
use crate::http::{HttpClient, HttpError};
use crate::version::{compare_versions, parse_rfc3339_to_epoch};
use serde::Deserialize;
use std::cmp::Ordering;

/// The collector name a snapshot candidate carries.
pub const COLLECTOR_NAME: &str = "git-snapshot";

/// What one snapshot probe found: the candidate when HEAD
/// moved far enough, the per-source outcome (absent when the
/// package carries no SCM service at all), and the note
/// reason when the probe suppressed a candidate. A lost HEAD
/// read carries no note: the outcome's `Lost` arm names it
/// in coverage like every other lost source.
#[derive(Debug)]
pub struct GitSnapshotProbe {
    pub candidate: Option<Candidate>,
    pub outcome: Option<CollectorOutcome>,
    pub note: Option<String>,
}

impl GitSnapshotProbe {
    fn none() -> Self {
        GitSnapshotProbe {
            candidate: None,
            outcome: None,
            note: None,
        }
    }

    fn rejected(reason: String) -> Self {
        GitSnapshotProbe {
            candidate: None,
            outcome: Some(CollectorOutcome {
                name: COLLECTOR_NAME,
                read: CollectorRead::NotFound,
            }),
            note: Some(reason),
        }
    }

    fn lost(error: HttpError) -> Self {
        GitSnapshotProbe {
            candidate: None,
            outcome: Some(CollectorOutcome {
                name: COLLECTOR_NAME,
                read: CollectorRead::Lost(error),
            }),
            note: None,
        }
    }
}

/// The judged snapshot service: the forge HEAD is read from,
/// the branch revision (absent reads the default branch),
/// and the version prefix the snapshot version carries.
struct SnapshotService {
    forge: Forge,
    revision: Option<String>,
    versionprefix: String,
}

enum Parsed {
    /// No `tar_scm`/`obs_scm` service: not a snapshot package.
    NotSnapshot,
    /// An SCM service shaped so no candidate can be judged.
    Rejected(String),
    Ready(Box<SnapshotService>),
}

/// One judged parameter's value: absent, one value, or a
/// duplicate the probe refuses to pick between.
fn param<'a>(service: &'a geectl::obs::ServiceDef, name: &str) -> Result<Option<&'a str>, String> {
    let mut values = service
        .params
        .iter()
        .filter(|param| param.name == name)
        .map(|param| param.value.trim());
    let first = values.next();
    if values.next().is_some() {
        return Err(format!(
            "git-snapshot: duplicate {name} parameter; not judged"
        ));
    }
    Ok(first.filter(|value| !value.is_empty()))
}

/// True for a version prefix a snapshot version can carry:
/// the characters a version carries, no empty component.
fn sane_versionprefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= 64
        && prefix
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && prefix
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && !prefix.contains("..")
        && prefix.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'~' | b'^' | b'-')
        })
}

/// True for a revision pinned to one commit or tag: a full
/// sha, or a version-shaped tag (`v1.0`, `1.0.0`, `v2`).
/// A pinned snapshot never moves, so there is no periodic
/// update to originate.
fn revision_is_pinned(revision: &str) -> bool {
    if revision.starts_with("refs/tags/") {
        return true;
    }
    // Abbreviated commit ids are ambiguous with branch
    // names and cannot be verified as moving without a
    // branch lookup: fail closed as pinned.
    if revision.len() >= 4 && revision.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let rest = revision
        .strip_prefix(['v', 'V'])
        .filter(|rest| rest.bytes().next().is_some_and(|b| b.is_ascii_digit()))
        .unwrap_or(revision);
    if !rest.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        return false;
    }
    // Digits and dots up to an optional suffix: `1.0`,
    // `1.0.0-rc1`. A bare number is a branch name as often
    // as a tag, so it needs the `v` or a dot to read pinned.
    let core_end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(rest.len());
    let core = &rest[..core_end];
    core.contains('.') || revision.len() != rest.len()
}

/// True for a branch name HEAD can be read by: a valid git
/// ref component sequence, no range or reflog syntax.
fn revision_is_branch(revision: &str) -> bool {
    !revision.is_empty()
        && revision.len() <= 255
        && revision != "@"
        && !revision.starts_with(['-', '/', '.'])
        && !revision.ends_with(['/', '.'])
        && !revision.contains("..")
        && !revision.contains("//")
        && !revision.contains("@{")
        && revision
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
        && revision.bytes().all(|b| {
            b > b' ' && b != 0x7f && !matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
}

/// Judge the `_service` text: exactly one manual or
/// localonly `tar_scm`/`obs_scm` service, git, a
/// `versionprefix` and no `versionformat`, a branch or
/// absent revision, and a GitHub or GitLab URL.
fn parse_snapshot_service(text: &str) -> Parsed {
    let services = match geectl::obs::parse_service_defs(text) {
        Ok(services) => services,
        Err(_) => {
            return Parsed::Rejected(
                "git-snapshot: _service does not parse; not judged".to_string(),
            );
        }
    };
    let scm: Vec<_> = services
        .iter()
        .filter(|service| service.name == "tar_scm" || service.name == "obs_scm")
        .collect();
    if scm.is_empty() {
        return Parsed::NotSnapshot;
    }
    if scm.len() > 1 {
        return Parsed::Rejected(format!(
            "git-snapshot: exactly one tar_scm/obs_scm service is required, found {}; not judged",
            scm.len()
        ));
    }
    let service = scm[0];
    let mode = service.mode.as_deref().map(str::trim);
    if !matches!(mode, Some("manual") | Some("localonly")) {
        return Parsed::Rejected(format!(
            "git-snapshot: {} mode {} is not manual/localonly; not judged",
            service.name,
            mode.unwrap_or("absent")
        ));
    }
    // The worker generates the snapshot with one
    // `geectl local-build service-run` mode: `manualrun`
    // for a manual service, `precommit` for a localonly
    // one (the only mode selecting localonly; it also
    // selects manual). Without a `set_version` service
    // that same run selects, the generated tarball never
    // lands in `Version:`, so the candidate could never
    // be consumed as assigned.
    let set_version_modes: &[&str] = match mode {
        Some("manual") => &["manual"],
        _ => &["manual", "localonly"],
    };
    let set_versions: Vec<_> = services
        .iter()
        .filter(|service| service.name == "set_version")
        .collect();
    if set_versions.len() != 1
        || !set_versions[0]
            .mode
            .as_deref()
            .map(str::trim)
            .is_some_and(|mode| set_version_modes.contains(&mode))
    {
        return Parsed::Rejected(format!(
            "git-snapshot: no single set_version service runs with the {} {} service; not judged",
            mode.unwrap_or("absent"),
            service.name
        ));
    }
    let judged = (|| -> Result<SnapshotService, String> {
        if param(service, "versionformat")?.is_some() {
            return Err(
                "git-snapshot: versionformat is set; only versionprefix snapshots are judged"
                    .to_string(),
            );
        }
        if let Some(scm) = param(service, "scm")?
            && scm != "git"
        {
            return Err(format!("git-snapshot: scm {scm} is not git; not judged"));
        }
        let versionprefix = param(service, "versionprefix")?
            .ok_or_else(|| "git-snapshot: no versionprefix; not judged".to_string())?;
        if !sane_versionprefix(versionprefix) {
            return Err("git-snapshot: versionprefix is not a version prefix; not judged".into());
        }
        let url =
            param(service, "url")?.ok_or_else(|| "git-snapshot: no url; not judged".to_string())?;
        let forge = match parse_forge_url(url) {
            Some(forge @ (Forge::GitHub { .. } | Forge::GitLab { .. })) => forge,
            _ => {
                return Err(
                    "git-snapshot: _service url does not name a GitHub/GitLab forge; not judged"
                        .to_string(),
                );
            }
        };
        let revision = param(service, "revision")?.map(str::to_string);
        if let Some(revision) = &revision {
            if revision_is_pinned(revision) {
                return Err(format!(
                    "git-snapshot: revision {revision} is pinned; no periodic update"
                ));
            }
            if !revision_is_branch(revision) {
                return Err("git-snapshot: revision is not a branch name; not judged".to_string());
            }
        }
        Ok(SnapshotService {
            forge,
            revision,
            versionprefix: versionprefix.to_string(),
        })
    })();
    match judged {
        Ok(service) => Parsed::Ready(Box::new(service)),
        Err(reason) => Parsed::Rejected(reason),
    }
}

/// True for a shipped version in snapshot shape
/// (`{prefix}.{epoch}.{sha9}`), whatever the prefix: the
/// watcher only pays the `_service` read for a package
/// whose shipped version could be a snapshot at all.
pub fn shipped_is_snapshot_shaped(version: &str) -> bool {
    let mut parts = version.rsplitn(3, '.');
    let (Some(sha), Some(epoch), Some(prefix)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !prefix.is_empty()
        && epoch.len() >= 9
        && epoch.bytes().all(|b| b.is_ascii_digit())
        && sha.len() == 9
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The packaged snapshot's epoch and abbreviated sha, from
/// the shipped version's exact
/// `{versionprefix}.{epoch}.{sha9}` shape.
fn parse_packaged_snapshot(versionprefix: &str, shipped: &str) -> Option<(i64, String)> {
    let rest = shipped.strip_prefix(versionprefix)?.strip_prefix('.')?;
    let (epoch, sha) = rest.split_once('.')?;
    if epoch.is_empty()
        || !epoch.bytes().all(|b| b.is_ascii_digit())
        || (epoch.len() > 1 && epoch.starts_with('0'))
    {
        return None;
    }
    let epoch: i64 = epoch.parse().ok()?;
    if epoch <= 0
        || sha.len() != 9
        || !sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some((epoch, sha.to_string()))
}

#[derive(Debug, Deserialize)]
struct GithubCommit {
    sha: String,
    commit: GithubCommitDetail,
}

#[derive(Debug, Deserialize)]
struct GithubCommitDetail {
    committer: GithubCommitDate,
}

#[derive(Debug, Deserialize)]
struct GithubCommitDate {
    date: String,
}

#[derive(Debug, Deserialize)]
struct GitlabCommit {
    id: String,
    committed_date: String,
}

/// HEAD's full sha and committer epoch, judged from a forge
/// answer: a malformed sha or date is a lost read, never a
/// guessed snapshot.
fn judged_head(sha: &str, date: &str, forge: &str) -> Result<(String, i64), HttpError> {
    let sha = sha.to_ascii_lowercase();
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HttpError::Other(format!(
            "invalid {forge} HEAD response: sha is not a full commit id"
        )));
    }
    let epoch = parse_rfc3339_to_epoch(date).filter(|epoch| *epoch > 0);
    match epoch {
        Some(epoch) => Ok((sha, epoch)),
        None => Err(HttpError::Other(format!(
            "invalid {forge} HEAD response: committer date does not parse"
        ))),
    }
}

fn parse_github_head(body: &str) -> Result<(String, i64), HttpError> {
    let commit: GithubCommit = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid GitHub HEAD response: {e}")))?;
    judged_head(&commit.sha, &commit.commit.committer.date, "GitHub")
}

/// The GitLab commit list's first entry is HEAD; an empty
/// list is an empty repository, answered as no HEAD.
fn parse_gitlab_head(body: &str) -> Result<Option<(String, i64)>, HttpError> {
    let commits: Vec<GitlabCommit> = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid GitLab HEAD response: {e}")))?;
    match commits.first() {
        Some(commit) => judged_head(&commit.id, &commit.committed_date, "GitLab").map(Some),
        None => Ok(None),
    }
}

/// Read HEAD from the forge, presenting the operator token
/// when configured and settling a credential answer in the
/// sweep's shared handle, like the release checkers.
#[allow(clippy::too_many_arguments)]
fn read_head(
    http: &dyn HttpClient,
    service: &SnapshotService,
    github_token: Option<String>,
    gitlab_token: &dyn Fn(&str) -> Option<String>,
    settle: &CredentialSettle,
) -> Result<Option<(String, i64)>, HttpError> {
    let (forge_name, host, repository, url, token) = match &service.forge {
        Forge::GitHub { owner, repo } => {
            let revision = service.revision.as_deref().unwrap_or("HEAD");
            let revision = revision
                .split('/')
                .map(encode_path)
                .collect::<Vec<_>>()
                .join("/");
            (
                "github",
                "api.github.com".to_string(),
                format!("{owner}/{repo}"),
                format!("https://api.github.com/repos/{owner}/{repo}/commits/{revision}"),
                github_token,
            )
        }
        Forge::GitLab { host, project } => {
            let query = match &service.revision {
                Some(revision) => format!("?ref_name={}&per_page=1", encode_query(revision)),
                None => "?per_page=1".to_string(),
            };
            (
                "gitlab",
                host.clone(),
                project.clone(),
                format!(
                    "https://{host}/api/v4/projects/{}/repository/commits{query}",
                    encode_path(project)
                ),
                gitlab_token(host),
            )
        }
        _ => unreachable!("parse_snapshot_service admits only GitHub/GitLab"),
    };
    if let Some(error) = settle.get(forge_name, &host, token.as_deref(), &repository) {
        return Err(error);
    }
    let body =
        match crate::http::retry_transient_once(crate::http::TRANSIENT_RETRY_DELAY, || match &token
        {
            Some(token) => http.get_bearer(&url, token),
            None => http.get(&url),
        }) {
            Ok(body) => body,
            Err(error) => {
                settle.record(forge_name, &host, token.as_deref(), &repository, &error);
                return Err(error);
            }
        };
    match &service.forge {
        Forge::GitHub { .. } => parse_github_head(&body).map(Some),
        Forge::GitLab { .. } => parse_gitlab_head(&body),
        _ => unreachable!("parse_snapshot_service admits only GitHub/GitLab"),
    }
}

/// Probe component `_service` texts: differing
/// definitions leave which snapshot ships unjudgeable,
/// so neither HEAD is read.
pub fn probe_component_snapshots(
    texts: &[String],
    probe: impl FnOnce(&str) -> GitSnapshotProbe,
) -> GitSnapshotProbe {
    let Some(first) = texts.first() else {
        return GitSnapshotProbe::none();
    };
    if texts.iter().any(|text| text != first) {
        return GitSnapshotProbe::rejected(
            "git-snapshot: component _service definitions differ; not judged".to_string(),
        );
    }
    probe(first)
}

/// Probe one package's `_service` text for a snapshot
/// update: the candidate when HEAD's sha differs from the
/// packaged snapshot's and its committer epoch is at least
/// `min_age_days` past the packaged epoch.
pub fn probe_git_snapshot(
    http: &dyn HttpClient,
    service_text: &str,
    shipped_version: &str,
    min_age_days: u32,
    github_token: Option<String>,
    gitlab_token: &dyn Fn(&str) -> Option<String>,
    settle: &CredentialSettle,
) -> GitSnapshotProbe {
    let service = match parse_snapshot_service(service_text) {
        Parsed::NotSnapshot => return GitSnapshotProbe::none(),
        Parsed::Rejected(reason) => return GitSnapshotProbe::rejected(reason),
        Parsed::Ready(service) => service,
    };
    let Some((packaged_epoch, packaged_sha)) =
        parse_packaged_snapshot(&service.versionprefix, shipped_version)
    else {
        return GitSnapshotProbe::rejected(format!(
            "git-snapshot: shipped version {shipped_version} is not {}.<epoch>.<sha9>; not judged",
            service.versionprefix
        ));
    };
    let head = match read_head(http, &service, github_token, gitlab_token, settle) {
        Ok(Some(head)) => head,
        Ok(None) => {
            return GitSnapshotProbe::rejected(
                "git-snapshot: upstream has no HEAD commit; not queued".to_string(),
            );
        }
        Err(error) => return GitSnapshotProbe::lost(error),
    };
    let (head_sha, head_epoch) = head;
    let head_sha9 = &head_sha[..9];
    // A future-dated HEAD would poison RPM ordering for
    // every later real snapshot until that epoch: fail
    // closed past a one-day clock skew, never clamp.
    let now = crate::queue::now_unix() as i64;
    if head_epoch > now + 86_400 {
        return GitSnapshotProbe::rejected(format!(
            "git-snapshot: HEAD {head_sha9} committer epoch {head_epoch} is in the future; not queued"
        ));
    }
    if head_sha9 == packaged_sha {
        return GitSnapshotProbe::rejected(format!(
            "git-snapshot: HEAD {head_sha9} is the packaged snapshot; not queued"
        ));
    }
    let age_secs = head_epoch - packaged_epoch;
    if age_secs < 0 {
        return GitSnapshotProbe::rejected(format!(
            "git-snapshot: HEAD {head_sha9} predates the packaged snapshot; not queued"
        ));
    }
    if age_secs < i64::from(min_age_days) * 86_400 {
        return GitSnapshotProbe::rejected(format!(
            "git-snapshot: HEAD {head_sha9} is {} days past the packaged snapshot, under the {min_age_days} day minimum age; not queued",
            age_secs.div_euclid(86_400)
        ));
    }
    let version = format!("{}.{head_epoch}.{head_sha9}", service.versionprefix);
    if compare_versions(&version, shipped_version) != Ordering::Greater {
        return GitSnapshotProbe::rejected(format!(
            "git-snapshot: HEAD {head_sha9} snapshot {version} is not newer than the packaged snapshot; not queued"
        ));
    }
    GitSnapshotProbe {
        candidate: Some(Candidate {
            collector: COLLECTOR_NAME,
            version,
            multi_source: false,
        }),
        outcome: Some(CollectorOutcome {
            name: COLLECTOR_NAME,
            read: CollectorRead::Ok,
        }),
        note: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_snapshot_shape_is_exact() {
        assert_eq!(
            parse_packaged_snapshot("1.0.0", "1.0.0.1780693619.630130c5c"),
            Some((1_780_693_619, "630130c5c".to_string()))
        );
        for shipped in [
            "1.0.0",
            "1.0.0.1780693619",
            "1.0.0.1780693619.630130c5",
            "1.0.0.1780693619.630130c5cc",
            "1.0.0.01780693619.630130c5c",
            "1.0.1.1780693619.630130c5c",
            "1.0.0.1780693619.630130C5C",
            "1.0.0.-1.630130c5c",
        ] {
            assert_eq!(parse_packaged_snapshot("1.0.0", shipped), None, "{shipped}");
        }
    }

    #[test]
    fn revision_pin_and_branch_shapes() {
        for pinned in [
            "4a4bae5fa0000000000000000000000000000000",
            "v1.0",
            "1.0.0",
            "v2",
            "1.0-rc1",
        ] {
            assert!(revision_is_pinned(pinned), "{pinned}");
        }
        for pinned in [
            "refs/tags/1.0.0",
            "abc1",
            "abc123",
            "abc1234",
            "deadbeef",
            "1234567",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(revision_is_pinned(pinned), "{pinned}");
        }
        for branch in [
            "main",
            "master",
            "develop",
            "feature/snapshot",
            "release-1.0",
        ] {
            assert!(!revision_is_pinned(branch), "{branch}");
            assert!(revision_is_branch(branch), "{branch}");
        }
        for invalid in [
            "",
            "-main",
            "main..next",
            "a//b",
            "main.lock",
            "a b",
            "@{1}",
        ] {
            assert!(!revision_is_branch(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn differing_component_services_never_probe_head() {
        let texts = vec!["one".to_string(), "two".to_string()];
        let probe = probe_component_snapshots(&texts, |_| {
            panic!("HEAD must not be read for differing components")
        });
        assert!(probe.candidate.is_none());
        assert!(
            probe
                .note
                .as_deref()
                .is_some_and(|note| note.contains("definitions differ")),
            "{probe:?}"
        );
    }

    #[test]
    fn github_head_parse_reads_committer_date() {
        let body = r#"{"sha": "4A4BAE5FA0000000000000000000000000000000", "commit": {"author": {"date": "2026-01-01T00:00:00Z"}, "committer": {"date": "2026-09-28T12:00:00Z"}}}"#;
        assert_eq!(
            parse_github_head(body).unwrap(),
            (
                "4a4bae5fa0000000000000000000000000000000".to_string(),
                1_790_596_800
            )
        );
        assert!(parse_github_head("{}").is_err());
        assert!(
            parse_github_head(
                r#"{"sha": "abc", "commit": {"committer": {"date": "2026-09-28T12:00:00Z"}}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn gitlab_head_parse_reads_first_commit() {
        let body = r#"[{"id": "4a4bae5fa0000000000000000000000000000000", "committed_date": "2026-09-28T12:00:00.000+00:00"}]"#;
        assert_eq!(
            parse_gitlab_head(body).unwrap(),
            Some((
                "4a4bae5fa0000000000000000000000000000000".to_string(),
                1_790_596_800
            ))
        );
        assert_eq!(parse_gitlab_head("[]").unwrap(), None);
        assert!(parse_gitlab_head("{}").is_err());
    }
}
