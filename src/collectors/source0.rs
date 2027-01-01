//! Resolve the authoritative upstream from a spec's `URL:` / `Source0:`.
//!
//! The skill's probe (`skills/opensuse-packaging/scripts/upstream-probe.py`,
//! `_forges.py`) is the reference: a package registry that serves `Source0`
//! (pythonhosted, npm, crates.io) outranks a code forge that merely hosts
//! the sources — a git tag ahead of the registry is not a release this
//! package can consume. A pinned-snapshot package whose spec resolves to
//! nothing (homepage `URL:`, bare local `Source0:`) falls back to the
//! `_service` obs_scm URL instead of reporting "no source answered"
//! forever.
//!
//! This module is the URL/spec half of that rule: parse the spec facts,
//! classify each URL into a forge or registry, and name the authoritative
//! source. The watcher owns the probing; this module never touches the
//! network.

/// One upstream source a spec URL can name: a code forge or a package
/// registry. The `name` is the registry/forge-local name: the PyPI
/// project, the npm package (scoped names keep their `@scope/`), the
/// crate, or the `owner/repo` / `group/project` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forge {
    GitHub { owner: String, repo: String },
    GitLab { host: String, project: String },
    Pypi { name: String },
    Npm { name: String },
    Crates { name: String },
}

impl Forge {
    /// The collector / checker name for this forge (`github`, `gitlab`,
    /// `pypi`, `npm`, `crates`).
    pub fn kind_name(&self) -> &'static str {
        match self {
            Forge::GitHub { .. } => "github",
            Forge::GitLab { .. } => "gitlab",
            Forge::Pypi { .. } => "pypi",
            Forge::Npm { .. } => "npm",
            Forge::Crates { .. } => "crates",
        }
    }

    /// True for a package registry (PyPI, npm, crates.io): the kind
    /// that serves `Source0` and decides the version.
    pub fn is_registry(&self) -> bool {
        matches!(
            self,
            Forge::Pypi { .. } | Forge::Npm { .. } | Forge::Crates { .. }
        )
    }

    /// The registry name, for a registry forge — the name the
    /// registry collector queries by.
    pub fn registry_name(&self) -> Option<&str> {
        match self {
            Forge::Pypi { name } | Forge::Npm { name } | Forge::Crates { name } => Some(name),
            Forge::GitHub { .. } | Forge::GitLab { .. } => None,
        }
    }

    /// True when the forge carries an unexpanded RPM macro
    /// (`%{...}`): such a target can never answer, so it must not
    /// win over a valid URL forge in `resolve_upstream` (the
    /// registry side already rejects `%` names in `source_registry`).
    pub fn has_unresolved_macro(&self) -> bool {
        match self {
            Forge::GitHub { owner, repo } => owner.contains('%') || repo.contains('%'),
            Forge::GitLab { host, project } => host.contains('%') || project.contains('%'),
            Forge::Pypi { name } | Forge::Npm { name } | Forge::Crates { name } => {
                name.contains('%')
            }
        }
    }
}

/// The upstream resolution for one package: the registry that serves
/// `Source0` (when there is one — it decides the version) and the
/// code forge the upstream checker is wired for (from `Source0:` or
/// `URL:`, the `_service` obs_scm URL as fallback).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamResolution {
    pub registry: Option<Forge>,
    pub forge: Option<Forge>,
}

/// One parsed URL: the lowercased host (no port), the host with an
/// explicit non-default port, whether such a port is present, and
/// the path. The query and fragment are not part of the path:
/// `github.com/owner?x=1/repo` names the path `/owner` alone,
/// never a repo hiding in the query.
struct ParsedUrl {
    host: String,
    host_with_port: String,
    non_default_port: bool,
    path: String,
}

/// Parse `url` with the `url` crate. Spec URLs arrive mostly as
/// absolute `https://…`, but a bare `host/path` and a
/// protocol-relative `//host/path` also name a host, so those retry
/// under `https://`. A shape that still does not parse — an
/// scp-like `git@github.com:owner/repo`, a macro in the host —
/// names nothing. The authority is the URL's own host: a forge URL
/// embedded in another URL's query or path never matches.
fn parse_url(url: &str) -> Option<ParsedUrl> {
    let parsed = match url::Url::parse(url) {
        // A bare `host:port/path` parses as scheme `host` with
        // no host at all: it names a host, so it takes the same
        // https retry as a bare `host/path`.
        Ok(parsed) if parsed.host_str().is_some() => parsed,
        _ => {
            let candidate = match url.strip_prefix("//") {
                Some(rest) => format!("https://{rest}"),
                None => format!("https://{url}"),
            };
            url::Url::parse(&candidate).ok()?
        }
    };
    let host = parsed.host_str()?.to_ascii_lowercase();
    // `port()` is the explicit non-default port for the
    // scheme: `https://github.com:443` and
    // `http://github.com:80` carry none, every other
    // spelled-out port is a different authority.
    let non_default_port = parsed.port().is_some();
    let host_with_port = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.clone(),
    };
    Some(ParsedUrl {
        host,
        host_with_port,
        non_default_port,
        path: parsed.path().to_string(),
    })
}

/// True when `host` (already lowercased) is `target` or its
/// `www.` form: `www.github.com` names the GitHub authority,
/// while a subdomain such as `api.github.com` is a different
/// host and names nothing here, as do `notgithub.com` and
/// `github.com.evil.com`.
fn host_matches(host: &str, target: &str) -> bool {
    host == target || host.strip_prefix("www.") == Some(target)
}

/// True when `url` names the fixed authority `target`:
/// the host matches (see `host_matches`) and no
/// non-default port is spelled out. A fixed authority
/// (GitHub, a registry, a known GitLab host) serves on
/// its default port only, so `github.com:8443` is a
/// different authority than the one the checker would
/// query and names nothing; a self-hosted `gitlab.<host>`
/// keeps its explicit port (see `find_gitlab_host`).
fn fixed_host_matches(url: &ParsedUrl, target: &str) -> bool {
    !url.non_default_port && host_matches(&url.host, target)
}

/// The path after the host in `url`, or None when the URL does not
/// name that host. The host match is a whole host: a
/// `notgithub.com` host never matches `github.com`. A bare host
/// names no path and never matches.
fn find_host_path<'a>(url: &'a ParsedUrl, host: &str) -> Option<&'a str> {
    if !fixed_host_matches(url, host) {
        return None;
    }
    url.path.strip_prefix('/').filter(|path| !path.is_empty())
}

/// GitLab instances whose host does not start `gitlab.`: KDE
/// Invent and Debian Salsa. The allowlist is exact — an
/// unlisted host is not assumed to speak the GitLab API.
const KNOWN_GITLAB_HOSTS: &[&str] = &["invent.kde.org", "salsa.debian.org"];

/// The `(host, path)` of a GitLab URL, or None: a
/// `gitlab.<host>/<project>` URL or a known GitLab host. A
/// leading `www.` names the same authority as the bare host
/// (as `host_matches` treats it for the other forges), so it
/// is stripped before the checks and from the returned host,
/// explicit port included: `www.gitlab.com`,
/// `www.invent.kde.org` and `www.gitlab.example.com` name
/// `gitlab.com`, `invent.kde.org` and `gitlab.example.com`.
fn find_gitlab_host(url: &ParsedUrl) -> Option<(String, &str)> {
    let path = url.path.strip_prefix('/')?;
    if path.is_empty() {
        return None;
    }
    let host = url.host.strip_prefix("www.").unwrap_or(&url.host);
    let host_with_port = url
        .host_with_port
        .strip_prefix("www.")
        .unwrap_or(&url.host_with_port);
    if KNOWN_GITLAB_HOSTS.contains(&host) || host == "gitlab.com" {
        // A fixed GitLab authority on a non-default port
        // names nothing, like every other fixed authority.
        if url.non_default_port {
            return None;
        }
        return Some((host_with_port.to_string(), path));
    }
    let rest = host.strip_prefix("gitlab.")?;
    if rest.is_empty() {
        return None;
    }
    Some((host_with_port.to_string(), path))
}

/// Percent-decode one URL segment (scoped npm names arrive encoded
/// as `@scope%2Fname`; an encoded macro `%7Bowner%7D` decodes back
/// to `%{owner}` so the macro check still sees it). A malformed
/// sequence stays literal: the caller, not the decoder, decides
/// whether the name is usable.
fn percent_decode(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}

/// The npm package name in a `registry.npmjs.org/<name>` or
/// `npmjs.com/package/<name>` URL, or None. Scoped names keep their
/// `@scope/`; a bare `-` or `-v1` segment is a tarball path, not a
/// name.
fn parse_npm_name(url: &ParsedUrl) -> Option<String> {
    let path = url.path.as_str();
    // The npm hosts carry a path prefix after the host: the registry
    // host names the package directly, npmjs.com under `/package/`.
    let rest = if fixed_host_matches(url, "registry.npmjs.org") {
        path.strip_prefix('/')?
    } else if fixed_host_matches(url, "npmjs.com") {
        path.strip_prefix("/package/")?
    } else {
        return None;
    };
    let end = rest.find('/').unwrap_or(rest.len());
    // A scoped name spans two segments: `@scope/name` — but the
    // separator may arrive percent-encoded (`@scope%2Fname`), so
    // decode the first segment before deciding whether a second
    // component is needed. Decoding after the join glues the
    // tarball marker onto an encoded scoped name:
    // `@scope%2Fpkg/-/pkg-1.0.0.tgz` became `@scope/pkg/-`, whose
    // 404 bypassed registry priority.
    let first = percent_decode(&rest[..end]);
    let mut name = first.clone();
    // `@scope` needs a second segment; so does `@scope/` — the
    // separator encoded with the name in the next segment.
    if first.starts_with('@')
        && first
            .split_once('/')
            .is_none_or(|(_, after)| after.is_empty())
    {
        let after = &rest[end..];
        if let Some(second) = after.strip_prefix('/') {
            let second_end = second.find('/').unwrap_or(second.len());
            let second = percent_decode(&second[..second_end]);
            if !second.is_empty() {
                name = if first.ends_with('/') {
                    format!("{first}{second}")
                } else {
                    format!("{first}/{second}")
                };
            }
        }
    }
    // A scoped name is `@scope/name` with both components
    // valid; an unscoped name is one valid component. A bare
    // `-` or `-v1` segment is a tarball path, not a name.
    let valid = match name.strip_prefix('@') {
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, package)) => {
                // The tarball markers are not a package name
                // scoped either: `@scope/-` names no package.
                package != "-"
                    && package != "-v1"
                    && crate::validate::is_forge_segment(scope, true)
                    && crate::validate::is_forge_segment(package, true)
                    && !package.contains('/')
            }
            None => false,
        },
        None => name != "-" && name != "-v1" && crate::validate::is_forge_segment(&name, true),
    };
    if valid {
        return Some(name);
    }
    None
}

/// The crate name in a crates.io URL: the `static.crates.io` tarball
/// form, or the `crates.io/api/v1/crates/<name>/...` download form
/// the Rust specs use. (The skill's pattern covers only the static
/// form; the API form names the same registry, so it resolves too.)
fn parse_crates_name(url: &ParsedUrl) -> Option<String> {
    let path = url.path.as_str();
    let rest = if fixed_host_matches(url, "static.crates.io") {
        path.strip_prefix("/crates/")?
    } else if fixed_host_matches(url, "crates.io") {
        path.strip_prefix("/api/v1/crates/")
            .or_else(|| path.strip_prefix("/crates/"))?
    } else {
        return None;
    };
    let end = rest.find('/').unwrap_or(rest.len());
    let name = percent_decode(&rest[..end]);
    // Cargo names may end in `-` or `_`, unlike PyPI
    // project names: only the opening character binds.
    if name.starts_with(|ch: char| ch.is_ascii_alphanumeric())
        && crate::validate::is_forge_segment(&name, false)
    {
        return Some(name);
    }
    None
}

/// Whether one hyphen segment is a PEP 440 version: an
/// optional epoch, a numeric release, and a tail of
/// pre/post/dev markers, compound included
/// (`1.0rc1.post1`, `1.0a1.dev0`, `1.0.post1.dev0`), with
/// an optional local segment, judged by the PEP 440
/// parser so a digit-start name segment (`2bar`) is
/// not a version.
fn is_pep440_version_segment(segment: &str) -> bool {
    use std::str::FromStr;
    // A filename version segment starts with a digit
    // (an epoch included); a letter-start segment
    // (`v8` in `python-v8`) stays part of the name,
    // however the parser reads it standalone.
    segment.starts_with(|c: char| c.is_ascii_digit())
        && pep440_rs::Version::from_str(segment).is_ok()
}

/// The PyPI project name in a `files.pythonhosted.org`, `pypi.org`,
/// or legacy `pypi.python.org` URL: the directory after
/// `packages/source/<letter>/`, or the segment after
/// `pypi.org/project/`, `pypi.org/pypi/`, or `pypi.python.org/pypi/`.
fn parse_pypi_name(url: &ParsedUrl) -> Option<String> {
    let path = url.path.as_str();
    if !fixed_host_matches(url, "files.pythonhosted.org")
        && !fixed_host_matches(url, "pythonhosted.org")
        && !fixed_host_matches(url, "pypi.org")
        && !fixed_host_matches(url, "pypi.python.org")
    {
        return None;
    }
    if let Some(rest) = path.strip_prefix("/packages/source/") {
        let mut segments = rest.split('/');
        // `packages/source/<letter>/<name>/...`
        let _letter = segments.next();
        if let Some(name) = segments.next() {
            let name = percent_decode(name);
            if name.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                && name.ends_with(|ch: char| ch.is_ascii_alphanumeric())
                && crate::validate::is_forge_segment(&name, false)
            {
                return Some(name);
            }
        }
    }
    // The hashed file form
    // `packages/<2 hex>/<2 hex>/<64 hex>/<file>`: the
    // project name rides the filename stem
    // (`foo-1.0.tar.gz`, `foo_bar-1.0-py3-none-any.whl`,
    // `foo-%{version}.tar.gz`), never the hash segments.
    // Without it the registry identity is lost and a
    // forge tag ahead of PyPI can confirm a version the
    // registry does not serve.
    if let Some(rest) = path.strip_prefix("/packages/") {
        let segments: Vec<&str> = rest.split('/').collect();
        if segments.len() == 4
            && segments[..3].iter().all(|segment| {
                !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_hexdigit())
            })
            && segments[0].len() == 2
            && segments[1].len() == 2
            && segments[2].len() >= 32
        {
            let file = percent_decode(segments[3]);
            let (stem, wheel) = [
                ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tbz2", ".txz", ".zip", ".whl",
            ]
            .iter()
            .find_map(|suffix| {
                file.strip_suffix(suffix)
                    .map(|stem| (stem, *suffix == ".whl"))
            })
            .unwrap_or((&file, false));
            // The version boundary follows the archive
            // format, never the first version-shaped
            // segment: an sdist stem is
            // `<name>-<version>` with the version last
            // (`foo-2-1.0` names foo-2, not foo), and a
            // wheel stem is
            // `<name>-<version>-<tags...>` with the name
            // first (wheel names carry no hyphen). A macro
            // segment stands in for the version in either
            // position. No version at the format's boundary
            // means no registry identity can be read.
            let version_shaped =
                |segment: &str| segment.starts_with('%') || is_pep440_version_segment(segment);
            let name = if wheel {
                let mut parts = stem.splitn(3, '-');
                match (parts.next(), parts.next()) {
                    (Some(name), Some(version)) if version_shaped(version) => Some(name),
                    _ => None,
                }
            } else {
                stem.rsplit_once('-')
                    .filter(|(_, version)| version_shaped(version))
                    .map(|(name, _)| name)
            };
            // A PyPI project name starts and ends
            // alphanumeric: `foo-` (from `foo--1.0`) is no
            // project, however forge-shaped its middle is.
            if let Some(name) = name
                && name.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                && name.ends_with(|ch: char| ch.is_ascii_alphanumeric())
                && crate::validate::is_forge_segment(name, false)
            {
                return Some(name.to_string());
            }
        }
    }
    for prefix in ["/project/", "/pypi/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            let end = rest.find('/').unwrap_or(rest.len());
            let name = percent_decode(&rest[..end]);
            if name.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                && name.ends_with(|ch: char| ch.is_ascii_alphanumeric())
                && crate::validate::is_forge_segment(&name, false)
            {
                return Some(name);
            }
        }
    }
    None
}

/// True when `file` looks like an archive download: GitLab serves
/// repository archives as `.tar.gz`, `.tar.bz2`, `.tar` and `.zip`
/// (with the usual `.tgz` / `.tbz2` / `.txz` aliases). The
/// `/archive/` cut in `parse_forge_url` requires this evidence —
/// a bare `ref/file` pair after `/archive/` may be a subgroup path.
fn is_archive_file(file: &str) -> bool {
    const ARCHIVE_SUFFIXES: [&str; 8] = [
        ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar", ".zip",
    ];
    ARCHIVE_SUFFIXES.iter().any(|suffix| file.ends_with(suffix))
}

/// The first project separator in `project`: a literal `/` or
/// an encoded `%2F`, which the per-segment decode below turns
/// into the nested project it names. A marker (`/archive/`,
/// `/tree/`) only qualifies with a namespace/project pair
/// before it, and that pair exists exactly when a separator
/// sits before the marker — computed once, so trying every
/// marker occurrence stays linear in the path.
fn first_project_separator(project: &str) -> Option<usize> {
    let literal = project.find('/');
    let encoded = project
        .as_bytes()
        .windows(3)
        .position(|window| window.eq_ignore_ascii_case(b"%2f"));
    match (literal, encoded) {
        (Some(literal), Some(encoded)) => Some(literal.min(encoded)),
        (literal, encoded) => literal.or(encoded),
    }
}

/// Every occurrence of `marker` in `project`, including
/// adjacent segments that share a slash (`tree/tree`,
/// `archive/archive`): `match_indices` consumes the shared
/// slash and never tries the second segment.
fn marker_indices<'a>(project: &'a str, marker: &'a str) -> impl Iterator<Item = usize> + 'a {
    let mut start = 0;
    std::iter::from_fn(move || {
        let at = project[start..].find(marker)? + start;
        start = at + 1;
        Some(at)
    })
}

/// Classify one URL into a forge or registry, or None when it names
/// neither. Mirrors the skill's `parse_forge`: GitHub, GitLab, npm,
/// crates.io, PyPI — in that order.
pub fn parse_forge_url(url: &str) -> Option<Forge> {
    let url = parse_url(url)?;
    // GitHub: github.com/<owner>/<repo>. The codeload archive
    // host names the same pair (`codeload.github.com/<owner>/
    // <repo>/tar.gz/<ref>`): it is allowed explicitly (with
    // its `www.` form, like every other authority here),
    // without restoring arbitrary github.com subdomains as
    // the GitHub authority.
    let github_rest =
        find_host_path(&url, "github.com").or_else(|| find_host_path(&url, "codeload.github.com"));
    if let Some(rest) = github_rest {
        let mut segments = rest.split('/');
        let owner = percent_decode(segments.next().unwrap_or(""));
        let repo = percent_decode(segments.next().unwrap_or(""));
        let repo = repo.strip_suffix(".git").unwrap_or(&repo);
        // The decoded pair must satisfy the releases checker's
        // grammar: an encoded separator (`owner%2F`) must not
        // select a forge the checker then rejects, winning over
        // a valid URL forge. A github.com top-level route
        // (`orgs`, `topics`, ...) is not an owner either: that
        // check belongs to this URL classification, not to
        // explicit `owner/repo` validation.
        if !crate::validate::is_github_reserved_owner(&owner)
            && crate::validate::is_owner_repo(&format!("{owner}/{repo}"))
        {
            return Some(Forge::GitHub {
                owner,
                repo: repo.to_string(),
            });
        }
    }
    // GitLab: a GitLab host's <project>, running to `/-/`
    // or `/archive/`, or the end of the URL. A trailing `.git` is a
    // suffix, not a marker: a clone-style
    // `group/foo.git/-/archive/…` names `group/foo`, while
    // `group/my.git-project` stays intact. An archive download
    // carries a ref and an archive file after `/archive/`; a subgroup
    // named `archive` carries project segments there, which stay
    // intact (`group/archive/sub/repo` is the project, not a cut
    // to `group`).
    if let Some((host, rest)) = find_gitlab_host(&url) {
        let mut project = rest;
        // Boundary precedence: `/-/` is authoritative wherever
        // it sits — an `archive` or `tree` segment before it
        // is a subgroup name (`group/archive/-/archive/…`
        // names `group/archive`). Without it, an archive
        // download boundary (`/archive/<ref>/<archive file>`)
        // outranks the legacy `/tree/<ref>` route: a `tree`
        // segment before the download is a subgroup, never a
        // cut that overrides the established boundary
        // (`group/sub/tree/foo/archive/1.0/foo-1.0.tar.gz`
        // names `group/sub/tree/foo`).
        let cut = if let Some(at) = project.find("/-/") {
            Some(at)
        } else {
            let separator = first_project_separator(project);
            let pair_before = |at: usize| separator.is_some_and(|sep| sep < at);
            // Every `/archive/` occurrence is tried: one with
            // no namespace/project pair before it is a subgroup
            // named `archive`, and a later occurrence can still
            // be the download boundary
            // (`group/archive/foo/archive/1.0/foo-1.0.tar.gz`).
            // The earliest qualifying boundary wins. A
            // download with no qualifying boundary still cuts
            // at its first marker, so it names no project
            // instead of the whole path. `/archive/` only cuts
            // on download evidence — a ref and an archive file
            // after it; `sub/repo` after it is a project path.
            // A trailing slash is not a segment:
            // `group/archive/foo/` carries one segment after
            // `/archive/`, not a ref/file pair.
            // Download evidence, computed once: the final
            // segment of the slash-trimmed path is the file
            // every `/archive/` suffix would split out, so a
            // marker is a download boundary exactly when that
            // file is an archive file and a `/` sits at or
            // after the marker's end (the ref/file split).
            // Re-splitting the suffix per marker rescans a
            // long final segment for every marker occurrence,
            // which is quadratic in the path length. The
            // trimmed end likewise settles the `/tree/` ref
            // check below as a position comparison.
            let trimmed_end = project.trim_end_matches('/').len();
            let trimmed = &project[..trimmed_end];
            let download_file_at = trimmed
                .rfind('/')
                .filter(|&slash| is_archive_file(&trimmed[slash + 1..]));
            let is_download =
                |after_at: usize| download_file_at.is_some_and(|slash| slash >= after_at);
            let mut first_download = None;
            let mut archive_cut = None;
            // A download-shaped path at the root
            // (`archive/1.0/foo-1.0.tar.gz`) has no pair
            // before its marker either: it names no project,
            // unless a later marker qualifies
            // (`archive/foo/archive/1.0/foo-1.0.tar.gz`).
            if project.starts_with("archive/") && is_download("archive/".len()) {
                first_download = Some(0);
            }
            for at in marker_indices(project, "/archive/") {
                if !is_download(at + "/archive/".len()) {
                    continue;
                }
                first_download.get_or_insert(at);
                if pair_before(at) {
                    archive_cut = Some(at);
                    break;
                }
            }
            // The legacy route: `group/foo/tree/<ref>` names
            // the project `group/foo`. Every `/tree/`
            // occurrence is tried — `tree` needs a
            // namespace/project pair before it and a ref after
            // it, so `group/tree/foo` is a subgroup named
            // `tree` and the later marker in
            // `group/tree/foo/tree/main` still cuts.
            archive_cut.or(first_download).or_else(|| {
                marker_indices(project, "/tree/")
                    .find(|&at| pair_before(at) && trimmed_end > at + "/tree/".len())
            })
        };
        if let Some(at) = cut {
            project = &project[..at];
        }
        // Decode per segment: an encoded separator in one segment
        // (`group%2Ffoo`) names the nested project it encodes.
        let project = project
            .split('/')
            .map(percent_decode)
            .collect::<Vec<_>>()
            .join("/");
        let project = project.trim_end_matches('/');
        let project = project.strip_suffix(".git").unwrap_or(project);
        // The decoded project must satisfy the tags checker's
        // grammar — namespace/project with every component
        // non-empty and valid — so `group%2F` (decoding to
        // `group/`) names nothing instead of winning over a
        // valid URL forge and failing in the checker. The host
        // is held to the same grammar.
        if crate::validate::is_gitlab_host(&host) && crate::validate::is_gitlab_project(project) {
            return Some(Forge::GitLab {
                host,
                project: project.to_string(),
            });
        }
    }
    if let Some(name) = parse_npm_name(&url) {
        return Some(Forge::Npm { name });
    }
    if let Some(name) = parse_crates_name(&url) {
        return Some(Forge::Crates { name });
    }
    if let Some(name) = parse_pypi_name(&url) {
        return Some(Forge::Pypi { name });
    }
    None
}

/// The registry that serves `Source0`, or None. A name still carrying
/// an unexpanded RPM macro (`%{name}`, `%{version}`) is NOT a registry
/// identity: such a target can never answer, so treating it as the
/// authority would permanently suppress the package instead of
/// ranking its sources.
pub fn source_registry(source0: &str) -> Option<Forge> {
    let forge = parse_forge_url(source0)?;
    if !forge.is_registry() {
        return None;
    }
    let name = forge.registry_name().unwrap_or("");
    if name.contains('%') {
        return None;
    }
    Some(forge)
}

/// The spec facts the upstream resolution reads: the homepage `URL:`
/// and the `Source0:` (or bare `Source:`) tarball URL, macro-expanded.
/// `Version:` is read by `crate::version::parse_spec_version`, not
/// here; both readers share the macro machinery there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecSources {
    pub url: Option<String>,
    pub source0: Option<String>,
}

/// Read `URL:` / `Source0:` from a spec, macro-expanded.
/// First unguarded occurrence wins for each tag; `Source:`
/// counts as `Source0:`. Only the preamble counts: defines
/// and tags past the first section header are not preamble
/// facts, and a guarded (`%if`) tag naming a different value
/// than the unguarded one — or standing alone — makes the
/// tag unresolvable instead of picking a branch. Guarded
/// definitions are unresolvable through the shared collector,
/// so a source built from one stays macro-tainted. Both
/// values freeze where their tag stands, expanded against
/// the definitions in force there, as in RPM: a later
/// redefinition does not re-expand them. `%{version}` in
/// the source stays as written; the registry name still
/// parses from the URL.
pub fn parse_spec_sources(spec_text: &str) -> SpecSources {
    let lines = crate::version::spec_preamble_lines(spec_text);
    let (_defs, tag_values) = crate::version::collect_spec_macros_and_tags(
        &lines,
        crate::version::MacroDuplicatePolicy::Ambiguous,
    );
    SpecSources {
        url: tag_values.get("url").cloned(),
        source0: tag_values.get("SOURCE0").cloned(),
    }
}

/// Resolve the authoritative upstream from `URL:` and `Source0:`:
/// the registry serving `Source0` decides the version; the forge
/// (from either tag) is what the upstream checker is wired for.
/// A Source0 forge carrying unresolved macros (`%{...}`) names no
/// checkable target: the valid `URL:` forge wins instead.
pub fn resolve_upstream(url: Option<&str>, source0: Option<&str>) -> UpstreamResolution {
    let registry = source0.and_then(source_registry);
    let forge = source0
        .and_then(parse_forge_url)
        .filter(|forge| matches!(forge, Forge::GitHub { .. } | Forge::GitLab { .. }))
        // A macro-tainted Source0 forge is not a target: the URL
        // forge wins, or there is no forge at all.
        .filter(|forge| !forge.has_unresolved_macro())
        .or_else(|| {
            url.and_then(parse_forge_url)
                .filter(|forge| matches!(forge, Forge::GitHub { .. } | Forge::GitLab { .. }))
                // Same rule on the URL side: only a valid, macro-free
                // URL forge wins; a tainted one is no target either.
                .filter(|forge| !forge.has_unresolved_macro())
        });
    UpstreamResolution { registry, forge }
}

/// True when `source0` names a local file rather than a URL: a bare
/// filename with no `/` (a pinned snapshot's service-generated
/// tarball, e.g. `flowgrind-0.8.2.tar.gz`). The `_service` obs_scm
/// fallback is only for that shape — an ordinary package with a
/// homepage `URL:` and a remote tarball `Source0:` must not pay an
/// authenticated OBS `_service` read per sweep for a file that is
/// almost always a 404.
pub fn is_local_source0(source0: &str) -> bool {
    !source0.contains('/')
}

/// The obs_scm URL from a `_service` file, or None. The `_service`
/// obs_scm/tar_scm block carries the real upstream for pinned-snapshot
/// packages whose spec resolves to nothing.
///
/// The file is parsed by geectl's strict `_service` parser: a
/// commented-out service block is not a service, entities in the
/// URL decode, and a malformed file names no URL — a `_service`
/// file from OBS is well-formed, and a corrupt one fails closed
/// instead of borrowing a later tag's value. The URL param must
/// sit inside an obs_scm or tar_scm service block: a download_url
/// service listed first must not hand the fallback forge its URL,
/// and an obs_scm with only a revision param never borrows a
/// later service's URL. Element and attribute names match
/// exactly, as OBS reads them: a shouted file names no URL.
pub fn service_scm_url(text: &str) -> Option<String> {
    let services = geectl::obs::parse_service_defs(text).ok()?;
    services
        .iter()
        .filter(|service| service.name == "obs_scm" || service.name == "tar_scm")
        .flat_map(|service| &service.params)
        .filter(|param| param.name == "url")
        .map(|param| param.value.trim())
        .find(|value| !value.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_url_parses_owner_repo() {
        assert_eq!(
            parse_forge_url("https://github.com/owner/repo"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
        // A `.git` suffix is not part of the repo name, and a
        // tags/archive Source0 still names the same repo.
        assert_eq!(
            parse_forge_url("https://github.com/owner/repo.git"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url(
                "https://github.com/owner/flowgrind/archive/refs/tags/v%{version}.tar.gz"
            ),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "flowgrind".to_string(),
            })
        );
    }

    #[test]
    fn bare_host_urls_name_nothing() {
        // A URL ending in the host has no path to slice: it must
        // return None, never panic.
        assert_eq!(parse_forge_url("https://github.com"), None);
        assert_eq!(parse_forge_url("https://github.com/"), None);
        assert_eq!(parse_forge_url("https://gitlab.com"), None);
        assert_eq!(parse_forge_url("https://gitlab.com/"), None);
    }

    #[test]
    fn explicit_ports_parse() {
        assert_eq!(
            parse_forge_url("https://github.com:443/owner/repo"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://gitlab.example.com:8443/group/foo"),
            Some(Forge::GitLab {
                host: "gitlab.example.com:8443".to_string(),
                project: "group/foo".to_string(),
            })
        );
    }

    #[test]
    fn non_default_port_on_a_fixed_authority_names_nothing() {
        // A fixed authority serves on its default port only:
        // `github.com:8443` (and every registry / known
        // GitLab host likewise) is a different authority
        // than the one the checker would query, so it names
        // nothing instead of borrowing the fixed identity.
        for url in [
            "https://github.com:8443/owner/repo",
            "https://www.github.com:8443/owner/repo",
            "https://codeload.github.com:8443/owner/repo/tar.gz/v1.0",
            "github.com:8443/owner/repo",
            "https://gitlab.com:8443/group/foo",
            "https://www.gitlab.com:8443/group/foo",
            "https://invent.kde.org:8443/group/foo",
            "https://salsa.debian.org:8443/group/foo",
            "https://registry.npmjs.org:8443/foo",
            "https://npmjs.com:8443/package/foo",
            "https://static.crates.io:8443/crates/foo/foo-1.0.crate",
            "https://crates.io:8443/crates/foo",
            "https://files.pythonhosted.org:8443/packages/source/f/foo/foo-1.0.tar.gz",
            "https://pypi.org:8443/project/foo/",
            "https://pypi.python.org:8443/pypi/foo/",
            "https://pythonhosted.org:8443/packages/source/f/foo/foo-1.0.tar.gz",
            "https://www.pypi.org:8443/project/foo/",
            "https://www.crates.io:8443/crates/foo",
        ] {
            assert_eq!(parse_forge_url(url), None, "{url} must name nothing");
        }
        // The default port spelled out is the same authority,
        // and a self-hosted GitLab keeps its explicit port.
        assert_eq!(
            parse_forge_url("https://gitlab.com:443/group/foo"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://registry.npmjs.org:443/foo"),
            Some(Forge::Npm {
                name: "foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://www.gitlab.example.com:8443/group/foo"),
            Some(Forge::GitLab {
                host: "gitlab.example.com:8443".to_string(),
                project: "group/foo".to_string(),
            })
        );
    }

    #[test]
    fn glued_if_guard_covers_source0() {
        // The Source0 reader shares the preamble guard
        // tracking: a source under `%if0...` is guarded, so
        // standing alone it is unresolvable and beside an
        // unguarded source it conflicts instead of winning.
        let spec = "Name: foo\nVersion: 1.0\n%if0%{?fedora}\nSource0: https://github.com/owner/foo/archive/v1.0.tar.gz\n%endif\n";
        assert_eq!(parse_spec_sources(spec).source0, None);
        let spec = "%if0%{?fedora}\nSource0: https://example.com/b.tar.gz\n%elif0%{?suse}\nSource0: https://example.com/c.tar.gz\n%else\nSource0: https://example.com/a.tar.gz\n%endif\nSource0: https://example.com/a.tar.gz\n";
        assert_eq!(parse_spec_sources(spec).source0, None);
    }

    #[test]
    fn gitlab_url_parses_host_and_project() {
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/sub/repo"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/sub/repo".to_string(),
            })
        );
        // `/-/` ends the project path.
        assert_eq!(
            parse_forge_url("https://gitlab.gnome.org/GNOME/glib/-/archive/1.0/glib-1.0.tar.gz"),
            Some(Forge::GitLab {
                host: "gitlab.gnome.org".to_string(),
                project: "GNOME/glib".to_string(),
            })
        );
        // A clone-style `.git` before `/-/` is a suffix, not the
        // project end.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/foo.git/-/archive/refs/tags/v1.0.tar.gz"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/foo.git"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
        // `.git` inside a segment name stays intact.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/my.git-project"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/my.git-project".to_string(),
            })
        );
        // A subgroup named `archive` stays intact; an archive
        // download (ref and file after `/archive/`) still cuts.
        for project in ["group/archive", "group/archivefoo", "group/archive/sub"] {
            assert_eq!(
                parse_forge_url(&format!("https://gitlab.com/{project}")),
                Some(Forge::GitLab {
                    host: "gitlab.com".to_string(),
                    project: project.to_string(),
                })
            );
        }
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/foo/archive/1.0/foo-1.0.tar.gz"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
        // A trailing slash is not a second segment: a subgroup
        // named `archive` with one project segment stays intact
        // with the slash, and a bare ref with no file after
        // `/archive/` is not a download either.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/foo/"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive/foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/foo/archive/1.0/"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo/archive/1.0".to_string(),
            })
        );
        // A query or fragment after the trailing slash is not a
        // second segment either; a real download still cuts with
        // one attached.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/foo/?x=1"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive/foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/foo/archive/1.0/foo-1.0.tar.gz?x=1"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
        // An `/archive/` before `/-/` is a subgroup name, not a
        // download marker: the `/-/` boundary wins.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/-/archive/1.0/archive.tar.gz"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/sub/-/tree/main"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive/sub".to_string(),
            })
        );
        // An `archive` subgroup before the download boundary
        // stays intact: the first `/archive/` has no
        // namespace/project pair before it, so the later
        // marker is the download boundary.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/foo/archive/1.0/foo-1.0.tar.gz"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive/foo".to_string(),
            })
        );
        // Adjacent `archive` segments share a slash; the
        // second marker is the download boundary.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/archive/1.0/foo-1.0.tar.gz"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive".to_string(),
            })
        );
        // A download boundary with no namespace/project pair
        // before it names no project, never the whole path —
        // including a download-shaped path at the root.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/1.0/foo-1.0.tar.gz"),
            None
        );
        assert_eq!(
            parse_forge_url("https://gitlab.com/archive/1.0/foo-1.0.tar.gz"),
            None
        );
    }

    #[test]
    fn gitlab_archive_subgroup_path_stays_intact() {
        // `archive` here is a subgroup, not a download marker:
        // `sub/repo` after `/archive/` is a project path, not a
        // ref/archive-file pair — the whole path is the project.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/sub/repo"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive/sub/repo".to_string(),
            })
        );
        // A subgroup named `archive` with a single project segment
        // past it stays intact too.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/sub"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive/sub".to_string(),
            })
        );
    }

    #[test]
    fn gitlab_archive_subgroup_with_download_cuts_at_the_marker() {
        // A subgroup named `archive` whose project serves a
        // legacy archive download: the first `archive` has no
        // namespace/project pair before it, so it is the
        // subgroup; the second is the download marker.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/foo/archive/1.0/foo-1.0.tar.gz"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive/foo".to_string(),
            })
        );
        // A download-shaped `archive` as the second segment
        // with no marker after it names no project.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/1.0/archive-1.0.tar.gz"),
            None
        );
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/archive/archive/1.0/archive-1.0.tar.gz"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/archive".to_string(),
            })
        );
    }

    #[test]
    fn gitlab_single_component_is_not_a_project() {
        // A GitLab project is namespace/project: a bare group names
        // no project and must not become a checker target.
        assert_eq!(parse_forge_url("https://gitlab.com/group"), None);
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/-/tree/main"),
            None
        );
    }

    #[test]
    fn github_reserved_owners_name_no_repo() {
        // `orgs` and `topics` are GitHub top-level routes, not
        // owners: `github.com/orgs/foo` names an organization
        // page, never the repository `orgs/foo`.
        for url in [
            "https://github.com/orgs/foo",
            "https://github.com/topics/rust",
            "https://github.com/Orgs/foo",
            "https://github.com/explore/foo",
            "https://github.com/marketplace/foo",
            "https://github.com/settings/profile",
            "https://github.com/enterprises/foo",
            "https://github.com/codespaces/foo",
            "https://github.com/copilot/foo",
            "https://github.com/stars/foo",
            "https://github.com/watching/foo",
            "https://github.com/discussions/foo",
            "https://github.com/events/foo",
            "https://github.com/mobile/foo",
            "https://github.com/readme/foo",
            "https://github.com/repositories/foo",
            "https://github.com/terms/foo",
            "https://github.com/pages/foo",
            "https://github.com/partners/foo",
            "https://github.com/status/foo",
            "https://github.com/wiki/foo",
            "https://github.com/mirrors/foo",
            "https://github.com/guides/foo",
            // The advisories database is a top-level route:
            // `advisories/GHSA-...` names no repository.
            "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
            "https://github.com/security/advisories/GHSA-xxxx-yyyy-zzzz",
        ] {
            assert_eq!(parse_forge_url(url), None, "{url}");
        }
        // A repository's own advisories path still names the
        // repository.
        assert_eq!(
            parse_forge_url(
                "https://github.com/owner/repo/security/advisories/GHSA-xxxx-yyyy-zzzz"
            ),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
        // A repository named like a route is still a repository.
        assert_eq!(
            parse_forge_url("https://github.com/owner/topics"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "topics".to_string(),
            })
        );
    }

    #[test]
    fn gitlab_legacy_tree_paths_cut_to_the_project() {
        for (url, project) in [
            ("https://gitlab.com/group/foo/tree/main", "group/foo"),
            (
                "https://gitlab.com/group/foo/tree/main/README.md",
                "group/foo",
            ),
            (
                "https://gitlab.com/group/sub/foo/tree/v1.0",
                "group/sub/foo",
            ),
            // `tree` as the second segment is a subgroup name.
            ("https://gitlab.com/group/tree/foo", "group/tree/foo"),
            // A `/-/` boundary proves the project runs to it:
            // `tree` before it is a subgroup, not a legacy marker.
            (
                "https://gitlab.com/group/sub/tree/foo/-/archive/1.0/foo-1.0.tar.gz",
                "group/sub/tree/foo",
            ),
            // An archive download boundary proves the same: the
            // earlier `tree` is a subgroup, not the legacy marker.
            (
                "https://gitlab.com/group/sub/tree/foo/archive/1.0/foo-1.0.tar.gz",
                "group/sub/tree/foo",
            ),
            (
                "https://gitlab.com/group/tree/foo/archive/1.0/foo-1.0.tar.gz",
                "group/tree/foo",
            ),
            // The first `tree` is a subgroup (no namespace/project
            // pair before it); the later marker still cuts.
            (
                "https://gitlab.com/group/tree/foo/tree/main",
                "group/tree/foo",
            ),
            // An `archive` subgroup before a `tree` marker stays
            // intact, and a non-download `archive` after the
            // marker is part of the ref, not a boundary.
            (
                "https://gitlab.com/group/archive/foo/tree/main",
                "group/archive/foo",
            ),
            (
                "https://gitlab.com/group/foo/tree/main/archive/bar",
                "group/foo",
            ),
            // An encoded separator names the nested project, so
            // it counts as the pair before the marker.
            ("https://gitlab.com/group%2Ffoo/tree/main", "group/foo"),
            // Adjacent `tree` segments share a slash; the
            // second marker still cuts.
            ("https://gitlab.com/group/tree/tree/main", "group/tree"),
            // The archive boundary outranks a `tree` segment
            // wherever it sits: a download-shaped
            // `/archive/<ref>/<file>` after a tree-shaped
            // prefix is the boundary, not part of a tree ref.
            (
                "https://gitlab.com/group/foo/tree/main/archive/1.0/foo-1.0.tar.gz",
                "group/foo/tree/main",
            ),
            // `tree` as the namespace is a project path, not a
            // marker: no pair sits before it.
            ("https://gitlab.com/tree/main", "tree/main"),
            (
                "https://gitlab.com/group/tree/foo/tree/main/README.md",
                "group/tree/foo",
            ),
        ] {
            assert_eq!(
                parse_forge_url(url),
                Some(Forge::GitLab {
                    host: "gitlab.com".to_string(),
                    project: project.to_string(),
                }),
                "{url}"
            );
        }
    }

    #[test]
    fn gitlab_marker_scanning_work_is_bounded() {
        // Many marker occurrences in front of a long final
        // segment: re-splitting the suffix for every
        // `/archive/` marker rescans that segment per marker,
        // which is quadratic in the path length. The download
        // evidence and the trimmed end are computed once, so
        // each marker is a position comparison. A non-archive
        // tail is not a download at any marker, so the whole
        // path stays the project; an archive tail cuts at the
        // earliest qualifying marker; a slash-only tail is
        // not a ref for the final `/tree/` marker, and the
        // earliest qualifying marker still cuts.
        let tail = "x".repeat(400_000);
        let archives = "/archive".repeat(40_000);
        let project = format!("group{archives}/{tail}");
        assert_eq!(
            parse_forge_url(&format!("https://gitlab.com/{project}")),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project,
            })
        );
        assert_eq!(
            parse_forge_url(&format!(
                "https://gitlab.com/group/foo{archives}/1.0/foo-1.0.tar.gz"
            )),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
        let trees = "/tree".repeat(40_000);
        assert_eq!(
            parse_forge_url(&format!(
                "https://gitlab.com/group/foo{trees}/{}",
                "/".repeat(400_000)
            )),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
        // A bare `/tree/` with only slashes after it carries
        // no ref and does not cut.
        assert_eq!(
            parse_forge_url(&format!(
                "https://gitlab.com/group/foo/tree/{}",
                "/".repeat(400_000)
            )),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo/tree".to_string(),
            })
        );
    }

    #[test]
    fn known_gitlab_hosts_parse() {
        // GitLab instances whose host does not start `gitlab.`:
        // KDE Invent and Debian Salsa.
        assert_eq!(
            parse_forge_url("https://invent.kde.org/plasma/kwin"),
            Some(Forge::GitLab {
                host: "invent.kde.org".to_string(),
                project: "plasma/kwin".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://invent.kde.org/plasma/kwin/-/archive/1.0/kwin-1.0.tar.gz"),
            Some(Forge::GitLab {
                host: "invent.kde.org".to_string(),
                project: "plasma/kwin".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://salsa.debian.org/debian/foo/tree/master"),
            Some(Forge::GitLab {
                host: "salsa.debian.org".to_string(),
                project: "debian/foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://www.gitlab.com/group/foo"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
        // The `www.` form names the same authority for every
        // GitLab host shape, not only gitlab.com.
        for (url, host) in [
            ("https://www.invent.kde.org/plasma/kwin", "invent.kde.org"),
            (
                "https://www.salsa.debian.org/debian/foo",
                "salsa.debian.org",
            ),
            (
                "https://www.gitlab.example.com/group/foo",
                "gitlab.example.com",
            ),
            (
                "https://www.gitlab.example.com:8443/group/foo",
                "gitlab.example.com:8443",
            ),
        ] {
            assert_eq!(
                parse_forge_url(url),
                Some(Forge::GitLab {
                    host: host.to_string(),
                    project: if host.starts_with("invent") {
                        "plasma/kwin".to_string()
                    } else if host.starts_with("salsa") {
                        "debian/foo".to_string()
                    } else {
                        "group/foo".to_string()
                    },
                }),
                "{url}"
            );
        }
        // An unlisted non-`gitlab.` host is not assumed GitLab.
        assert_eq!(parse_forge_url("https://example.com/group/foo"), None);
    }

    #[test]
    fn subdomain_is_not_the_registry_or_github_authority() {
        // Only the exact host, or its `www.` form, names the
        // authority: a subdomain is a different host.
        for url in [
            "https://api.github.com/owner/repo",
            "https://evil.github.com/owner/repo",
            "https://sub.registry.npmjs.org/foo",
            "https://sub.npmjs.com/package/foo",
            "https://foo.crates.io/crates/foo",
            "https://sub.static.crates.io/crates/foo/foo-1.0.crate",
            "https://evil.pythonhosted.org/packages/source/f/foo/foo-1.0.tar.gz",
            "https://sub.pypi.org/project/foo/",
            "https://sub.pypi.python.org/pypi/foo",
        ] {
            assert_eq!(parse_forge_url(url), None, "{url}");
        }
        assert_eq!(
            parse_forge_url("https://www.github.com/owner/repo"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
        // The archive host is allowed explicitly: a codeload
        // tarball URL names the same owner/repo, without
        // restoring arbitrary github.com subdomains.
        for url in [
            "https://codeload.github.com/owner/repo/tar.gz/v1.0",
            "https://www.codeload.github.com/owner/repo/zip/v1.0",
        ] {
            assert_eq!(
                parse_forge_url(url),
                Some(Forge::GitHub {
                    owner: "owner".to_string(),
                    repo: "repo".to_string(),
                }),
                "{url}"
            );
        }
        assert_eq!(
            parse_forge_url("https://www.crates.io/crates/foo"),
            Some(Forge::Crates {
                name: "foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://www.pypi.org/project/foo/"),
            Some(Forge::Pypi {
                name: "foo".to_string(),
            })
        );
    }

    #[test]
    fn npm_urls_parse_scoped_and_unscoped() {
        assert_eq!(
            parse_forge_url("https://registry.npmjs.org/foo/-/foo-1.2.3.tgz"),
            Some(Forge::Npm {
                name: "foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz"),
            Some(Forge::Npm {
                name: "@scope/pkg".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://www.npmjs.com/package/@scope/pkg"),
            Some(Forge::Npm {
                name: "@scope/pkg".to_string(),
            })
        );
        // An encoded scope separator is the same scoped name: the
        // tarball marker after it is not a second name component.
        assert_eq!(
            parse_forge_url("https://registry.npmjs.org/@scope%2Fpkg/-/pkg-1.0.0.tgz"),
            Some(Forge::Npm {
                name: "@scope/pkg".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://registry.npmjs.org/@scope%2fpkg"),
            Some(Forge::Npm {
                name: "@scope/pkg".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://www.npmjs.com/package/@scope%2Fpkg"),
            Some(Forge::Npm {
                name: "@scope/pkg".to_string(),
            })
        );
        // Separator encoded, name in the next segment: the second
        // component still joins.
        assert_eq!(
            parse_forge_url("https://registry.npmjs.org/@scope%2F/pkg/-/pkg-1.0.0.tgz"),
            Some(Forge::Npm {
                name: "@scope/pkg".to_string(),
            })
        );
        // A bare `-` segment is a tarball path, not a name.
        assert_eq!(
            parse_forge_url("https://registry.npmjs.org/-/foo-1.0.tgz"),
            None
        );
    }

    #[test]
    fn crates_urls_parse() {
        assert_eq!(
            parse_forge_url("https://crates.io/api/v1/crates/foo/1.2.3/download"),
            Some(Forge::Crates {
                name: "foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://static.crates.io/crates/foo/foo-1.2.3.crate"),
            Some(Forge::Crates {
                name: "foo".to_string(),
            })
        );
    }

    #[test]
    fn pypi_urls_parse() {
        assert_eq!(
            parse_forge_url(
                "https://files.pythonhosted.org/packages/source/r/requests/requests-2.32.3.tar.gz"
            ),
            Some(Forge::Pypi {
                name: "requests".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://pypi.org/project/requests/"),
            Some(Forge::Pypi {
                name: "requests".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://pypi.org/pypi/requests/json"),
            Some(Forge::Pypi {
                name: "requests".to_string(),
            })
        );
        // The legacy host resolves the same way.
        assert_eq!(
            parse_forge_url(
                "https://pypi.python.org/packages/source/r/requests/requests-2.32.3.tar.gz"
            ),
            Some(Forge::Pypi {
                name: "requests".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://pypi.python.org/pypi/requests"),
            Some(Forge::Pypi {
                name: "requests".to_string(),
            })
        );
    }

    #[test]
    fn decoded_empty_components_name_nothing() {
        // An encoded separator must not manufacture an empty
        // namespace/project component: `group/` names no project
        // and must not win over a valid URL forge.
        for url in [
            "https://gitlab.com/group%2F",
            "https://gitlab.com/%2Fgroup",
            "https://gitlab.com/group%2F%2Ffoo",
            "https://gitlab.com/group//foo",
            "https://gitlab.com/group/.git",
            "https://github.com/owner%2F/repo",
            "https://github.com/owner/repo%2F",
            "https://github.com/owner%2Fsub/repo",
        ] {
            assert_eq!(parse_forge_url(url), None, "{url}");
        }
        // A valid encoded nested path still names its project.
        assert_eq!(
            parse_forge_url("https://gitlab.com/group%2Fsub%2Ffoo"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/sub/foo".to_string(),
            })
        );
        // The invalid Source0 forge falls back to the valid URL forge.
        let resolution = resolve_upstream(
            Some("https://github.com/realowner/realrepo"),
            Some("https://gitlab.com/group%2F/-/archive/1.0/group-1.0.tar.gz"),
        );
        assert_eq!(
            resolution.forge,
            Some(Forge::GitHub {
                owner: "realowner".to_string(),
                repo: "realrepo".to_string(),
            })
        );
        let resolution = resolve_upstream(
            Some("https://gitlab.com/group/foo"),
            Some("https://github.com/owner%2F/repo/archive/v1.0/repo-1.0.tar.gz"),
        );
        assert_eq!(
            resolution.forge,
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
    }

    #[test]
    fn bare_host_port_urls_parse() {
        // `github.com:443/owner/repo` parses as scheme
        // `github.com` with no host; the bare host/path retry
        // under https must still name the forge.
        assert_eq!(
            parse_forge_url("github.com:443/owner/repo"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("gitlab.example.com:8443/group/foo"),
            Some(Forge::GitLab {
                host: "gitlab.example.com:8443".to_string(),
                project: "group/foo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("github.com/owner/repo"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
    }

    #[test]
    fn registry_decoded_slash_names_nothing() {
        // The registry twin of the forge rule: a decoded slash
        // must not manufacture an empty or extra name component.
        for url in [
            "https://registry.npmjs.org/@scope%2F",
            "https://registry.npmjs.org/@%2Fpkg",
            "https://registry.npmjs.org/foo%2Fbar",
            "https://crates.io/api/v1/crates/foo%2Fbar/1.2.3/download",
            "https://pypi.org/project/foo%2Fbar/",
        ] {
            assert_eq!(parse_forge_url(url), None, "{url}");
        }
    }

    #[test]
    fn punctuation_only_components_name_nothing() {
        // A component with no alphanumeric character is not a
        // name: the npm tarball marker `-` (or `-v1`) must not
        // win as a scoped package, and the forge/registry twins
        // name nothing either.
        for url in [
            "https://registry.npmjs.org/@scope/-/pkg-1.0.tgz",
            "https://registry.npmjs.org/@scope/-v1/pkg-1.0.tgz",
            "https://registry.npmjs.org/@-/pkg",
            "https://crates.io/api/v1/crates/-/1.2.3/download",
            "https://pypi.org/project/-/",
            "https://github.com/-/repo",
            "https://github.com/owner/-",
            "https://gitlab.com/-/foo",
            "https://gitlab.com/group/-",
            "https://gitlab.-/group/foo",
            "https://gitlab.-.com/group/foo",
        ] {
            assert_eq!(parse_forge_url(url), None, "{url}");
        }
    }

    #[test]
    fn unknown_url_is_none() {
        assert_eq!(parse_forge_url("https://example.com/foo-1.0.tar.gz"), None);
        assert_eq!(parse_forge_url("foo-1.0.tar.gz"), None);
        assert_eq!(parse_forge_url(""), None);
    }

    #[test]
    fn source_registry_needs_a_registry_without_macros() {
        assert_eq!(
            source_registry(
                "https://files.pythonhosted.org/packages/source/r/requests/requests-2.32.3.tar.gz"
            ),
            Some(Forge::Pypi {
                name: "requests".to_string(),
            })
        );
        // A forge Source0 is not a registry.
        assert_eq!(
            source_registry("https://github.com/owner/repo/archive/v1.0/repo-1.0.tar.gz"),
            None
        );
        // A name still carrying a macro is not a registry identity.
        assert_eq!(
            source_registry(
                "https://files.pythonhosted.org/packages/source/f/%{name}/%{name}-%{version}.tar.gz"
            ),
            None
        );
    }

    #[test]
    fn spec_sources_expand_macros() {
        let spec = "%define npm_name foo\n%define npm_scope @scope\nName:           nodejs-foo\nVersion:        1.2.3\nURL:            https://github.com/owner/foo\nSource0:        https://registry.npmjs.org/%{npm_scope}/%{npm_name}/-/%{npm_name}-%{version}.tgz\n";
        let sources = parse_spec_sources(spec);
        assert_eq!(
            sources.url,
            Some("https://github.com/owner/foo".to_string())
        );
        assert_eq!(
            sources.source0,
            Some("https://registry.npmjs.org/@scope/foo/-/foo-%{version}.tgz".to_string())
        );
        // `%{version}` stays as written; the registry name still
        // parses from the URL.
        let resolution = resolve_upstream(sources.url.as_deref(), sources.source0.as_deref());
        assert_eq!(
            resolution.registry,
            Some(Forge::Npm {
                name: "@scope/foo".to_string(),
            })
        );
        assert_eq!(
            resolution.forge,
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "foo".to_string(),
            })
        );
    }

    #[test]
    fn spec_sources_hashed_pythonhosted_name_macro_names_registry() {
        let spec = "Name: foo\nVersion: 1.0\nSource0: https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/%{name}-%{version}.tar.gz\n";
        let sources = parse_spec_sources(spec);
        let resolution = resolve_upstream(sources.url.as_deref(), sources.source0.as_deref());
        assert_eq!(
            resolution.registry,
            Some(Forge::Pypi {
                name: "foo".to_string()
            }),
            "{sources:?}"
        );
    }

    #[test]
    fn spec_sources_accept_no_space_after_tag() {
        // Like the spec version reader, the value follows with or
        // without a space: `URL:https://...` reads the same as
        // `URL: https://...`.
        let spec = "Name: foo\nVersion: 1.0\nURL:https://github.com/owner/foo\nSource0:https://files.pythonhosted.org/packages/source/f/foo/foo-1.0.tar.gz\n";
        let sources = parse_spec_sources(spec);
        assert_eq!(
            sources.url,
            Some("https://github.com/owner/foo".to_string())
        );
        assert_eq!(
            sources.source0,
            Some("https://files.pythonhosted.org/packages/source/f/foo/foo-1.0.tar.gz".to_string())
        );
    }

    #[test]
    fn spec_sources_keep_percent_escape_literal() {
        // RPM: `%%` is the escape for a literal `%` — `%%{name}`
        // stays literal even when `name` is defined, and even when
        // another macro in the same value expands.
        let spec = "%define name foo\n%define a 1.0\nName: foo\nVersion: 1.0\nURL: https://example.com\nSource0: https://example.com/%%{name}.tar.gz\n";
        let sources = parse_spec_sources(spec);
        assert_eq!(
            sources.source0,
            Some("https://example.com/%{name}.tar.gz".to_string())
        );
        let mixed = "%define name foo\n%define a 1.0\nName: foo\nVersion: 1.0\nURL: https://example.com\nSource0: https://example.com/%{a}-%%{name}.tar.gz\n";
        let sources = parse_spec_sources(mixed);
        assert_eq!(
            sources.source0,
            Some("https://example.com/1.0-%{name}.tar.gz".to_string())
        );
    }

    #[test]
    fn spec_sources_double_escaped_percent_stays_literal() {
        // `%%%%{name}` is two `%%` escapes plus a literal
        // `{name}`: the collapsed `%%` must not re-expand, so the
        // result is `%%{name}`, not the name tag's value.
        let spec = "Name: foo\nSource0: https://example.com/%%%%{name}.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/%%{name}.tar.gz".to_string())
        );
    }

    #[test]
    fn spec_sources_global_snapshots_at_definition() {
        // RPM timing through the Source0 reader too: the
        // `%global` source snapshots `flavor` as defined
        // there, so the later redefinition (which makes the
        // define itself ambiguous for this reader) cannot
        // change the source it named.
        let spec = "%define flavor stable\n%global src https://example.com/%{flavor}/foo-1.0.tar.gz\n%define flavor beta\nName: foo\nSource0: %{src}\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/stable/foo-1.0.tar.gz".to_string())
        );
    }

    #[test]
    fn spec_sources_tag_macros_seed_in_order() {
        // The `Name:` / `Version:` tags define their macros
        // where they stand: a `%global` after them snapshots
        // the tag values, and `%{defined version}` sees the
        // tag.
        let spec = "Name: foo\n%global flavor %{?name}\nVersion: 1.0\nSource0: https://example.com/%{flavor}/%{defined version}.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/foo/1.tar.gz".to_string())
        );
    }

    #[test]
    fn spec_sources_later_define_overrides_tag_macro() {
        // A `%define name` after the `Name:` tag wins for
        // `%{name}` in the source, and the tag value itself
        // is frozen at the tag: a later flavor redefinition
        // does not re-expand it.
        let spec =
            "Name: foo\n%define name custom\nSource0: https://example.com/%{name}-1.0.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/custom-1.0.tar.gz".to_string())
        );
        let spec = "%define flavor stable\nName: %{flavor}foo\n%define flavor beta\nSource0: https://example.com/%{name}-1.0.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/stablefoo-1.0.tar.gz".to_string())
        );
        // A guarded `URL:` tag differing from the unguarded
        // one makes the URL unresolvable, whichever order
        // they stand in.
        let spec = "%if 0%{?fedora}\nURL: https://example.com/a\n%endif\nURL: https://example.com/b\nSource0: https://example.com/foo-1.0.tar.gz\n";
        assert_eq!(parse_spec_sources(spec).url, None);
    }

    #[test]
    fn spec_sources_first_tag_wins_and_source_counts() {
        let spec = "Name: foo\nURL: https://example.com\nURL: https://github.com/owner/foo\nSource: https://github.com/owner/foo/archive/v1.0.tar.gz\nSource0: https://files.pythonhosted.org/packages/source/f/foo/foo-1.0.tar.gz\n";
        let sources = parse_spec_sources(spec);
        assert_eq!(sources.url, Some("https://example.com".to_string()));
        // The first Source-shaped tag in line order wins — the bare
        // `Source:` line comes first, so it is the source0 even
        // though a `Source0:` line follows.
        assert_eq!(
            sources.source0,
            Some("https://github.com/owner/foo/archive/v1.0.tar.gz".to_string())
        );
    }

    #[test]
    fn spec_sources_stop_at_the_first_section_and_guard() {
        // Defines and tags in a section body, or guarded by
        // `%if`, are not preamble facts: a section-local define
        // must not expand the source, and a guarded tag is not
        // the package's source.
        let spec = "Name: foo\nVersion: 1.0\nSource0: https://example.com/%{flavor}/foo-1.0.tar.gz\n%build\n%define flavor stable\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/%{flavor}/foo-1.0.tar.gz".to_string())
        );
        let spec = "Name: foo\nVersion: 1.0\n%if 0%{?fedora}\nSource0: https://github.com/owner/foo/archive/v1.0.tar.gz\n%endif\n";
        assert_eq!(parse_spec_sources(spec).source0, None);
        let spec = "Name: foo\nVersion: 1.0\n%description\nSource0: https://github.com/owner/foo/archive/v1.0.tar.gz\n";
        assert_eq!(parse_spec_sources(spec).source0, None);
        // The conditional value form expands through the shared
        // machinery, defined and undefined.
        let spec =
            "%define dist 1\nName: foo\nSource0: https://example.com/foo%{?dist:.fc}-1.0.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/foo.fc-1.0.tar.gz".to_string())
        );
        let spec = "Name: foo\nSource0: https://example.com/foo%{?dist:.fc}-1.0.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/foo-1.0.tar.gz".to_string())
        );
    }

    #[test]
    fn spec_sources_tag_macros_whole_line_and_frozen() {
        // Whole-line tag macros keep the whole line.
        let spec = "License: Apache-2.0 OR MIT\nPackager: Jane Doe <jane@example.com>\nSource0: https://example.com/%{license}/%{packager}/foo.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some(
                "https://example.com/Apache-2.0 OR MIT/Jane Doe <jane@example.com>/foo.tar.gz"
                    .to_string()
            )
        );
        // Numbered source tags seed SOURCE<n> for later use.
        let spec = "Source1: extra.tar.gz\nSource0: https://example.com/%{SOURCE1}\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/extra.tar.gz".to_string())
        );
        // The Source0 slot freezes at the tag.
        let spec = "%define flavor stable\nSource0: https://example.com/%{flavor}/foo.tar.gz\n%define flavor beta\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/stable/foo.tar.gz".to_string())
        );
        // Epoch/Release/Version seeds reject values RPM
        // rejects instead of seeding a plausible macro.
        for spec in [
            "Epoch: 1:2\nSource0: https://example.com/%{epoch}/foo.tar.gz\n",
            "Release: 1-2\nSource0: https://example.com/%{release}/foo.tar.gz\n",
            "Version: 1-2\n%global v %{version}\nSource0: https://example.com/%{v}/foo.tar.gz\n",
        ] {
            // Unresolvable outright, or literal-tainted:
            // never the plausible seeded value.
            let source0 = parse_spec_sources(spec).source0;
            assert!(
                source0.as_deref().is_none_or(|value| value.contains('%')),
                "seed must stay unresolvable: {spec} -> {source0:?}"
            );
        }
        // A `#` glued to a source is part of the value.
        let spec = "Source0: https://example.com/foo.tar.gz#frag\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/foo.tar.gz#frag".to_string())
        );
    }

    #[test]
    fn spec_sources_first_tag_slot_survives_define_and_duplicate() {
        // The frozen slot is first-unguarded-wins: a define
        // of the tag macro and a later duplicate tag do not
        // overwrite it, and a guarded duplicate naming the
        // define's value still conflicts with the slot.
        let spec = "Source0: https://example.com/a.tar.gz\n%define SOURCE0 https://example.com/b.tar.gz\nSource0: https://example.com/c.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/a.tar.gz".to_string())
        );
        let spec = "URL: https://example.com/a\n%undefine url\nURL: https://example.com/b\nSource0: https://example.com/foo.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).url,
            Some("https://example.com/a".to_string())
        );
        let spec = "Source0: https://example.com/a.tar.gz\n%define SOURCE0 https://example.com/b.tar.gz\n%if 0%{?fedora}\nSource0: https://example.com/b.tar.gz\n%endif\n";
        assert_eq!(parse_spec_sources(spec).source0, None);
        // An empty tag takes the slot: a later duplicate
        // does not silently win.
        let spec = "Source0:\nSource0: https://example.com/foo.tar.gz\n";
        assert_eq!(parse_spec_sources(spec).source0, None);
        // Every guarded tag counts against the slot: an
        // earlier guarded value is not overwritten by a
        // later one, and a define does not erase it.
        let spec = "%if 0%{?fedora}\nSource0: https://example.com/b.tar.gz\n%endif\n%if 0%{?suse}\nSource0: https://example.com/a.tar.gz\n%endif\nSource0: https://example.com/a.tar.gz\n";
        assert_eq!(parse_spec_sources(spec).source0, None);
        let spec = "%if 0%{?fedora}\nSource0: https://example.com/b.tar.gz\n%endif\n%define SOURCE0 https://example.com/x.tar.gz\nSource0: https://example.com/a.tar.gz\n";
        assert_eq!(parse_spec_sources(spec).source0, None);
    }

    #[test]
    fn spec_sources_guarded_tag_ambiguity_and_seed_restatement() {
        // Every guarded tag counts against the slot: two
        // guarded URLs naming different values poison it,
        // so an unguarded tag matching only the second
        // still loses to the first.
        let spec = "%if 0%{?fedora}\nURL: https://example.com/a\n%endif\n%if 0%{?suse}\nURL: https://example.com/b\n%endif\nURL: https://example.com/b\nSource0: https://example.com/foo.tar.gz\n";
        assert_eq!(parse_spec_sources(spec).url, None);
        // A guarded define restating the tag seed exactly
        // changes nothing either way: the macro stays the
        // seeded value instead of going unresolvable.
        let spec = "Name: foo\n%if 0%{?fedora}\n%define name foo\n%endif\nSource0: https://example.com/%{name}-1.0.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/foo-1.0.tar.gz".to_string())
        );
        // The seed is in force where a later define stands:
        // a `%global` snapshot referencing it expands
        // against the seeded value, and a guarded `%global`
        // restating it exactly is no conflict either.
        let spec =
            "Name: foo\n%global name %{name}bar\nSource0: https://example.com/%{name}-1.0.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/foobar-1.0.tar.gz".to_string())
        );
        let spec = "Name: foo\n%if 0%{?fedora}\n%global name foo\n%endif\nSource0: https://example.com/%{name}-1.0.tar.gz\n";
        assert_eq!(
            parse_spec_sources(spec).source0,
            Some("https://example.com/foo-1.0.tar.gz".to_string())
        );
        // A guarded define naming a different value than
        // the seed is branch-dependent and stays
        // unresolvable.
        let spec = "Name: foo\n%if 0%{?fedora}\n%define name bar\n%endif\nSource0: https://example.com/%{name}-1.0.tar.gz\n";
        let source0 = parse_spec_sources(spec).source0;
        assert!(
            source0.as_deref().is_none_or(|value| value.contains("%")),
            "guarded redefinition must stay unresolvable: {source0:?}"
        );
    }

    #[test]
    fn resolve_upstream_forge_from_url_when_source0_is_registry() {
        // URL: names the forge, Source0: names the registry: the
        // registry decides, the forge gets the checker.
        let resolution = resolve_upstream(
            Some("https://github.com/owner/foo"),
            Some("https://files.pythonhosted.org/packages/source/f/foo/foo-1.0.tar.gz"),
        );
        assert_eq!(
            resolution.registry,
            Some(Forge::Pypi {
                name: "foo".to_string(),
            })
        );
        assert_eq!(
            resolution.forge,
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "foo".to_string(),
            })
        );
    }

    #[test]
    fn resolve_upstream_macro_tainted_url_is_no_forge() {
        // A macro-tainted URL names no checkable forge either: with
        // no usable Source0 there is no forge at all, and a clean
        // Source0 still wins over the tainted URL.
        assert_eq!(
            resolve_upstream(Some("https://github.com/%{owner}/%{repo}"), None),
            UpstreamResolution::default()
        );
        let resolution = resolve_upstream(
            Some("https://github.com/%{owner}/%{repo}"),
            Some("https://github.com/realowner/realrepo"),
        );
        assert_eq!(
            resolution.forge,
            Some(Forge::GitHub {
                owner: "realowner".to_string(),
                repo: "realrepo".to_string(),
            })
        );
    }

    #[test]
    fn resolve_upstream_url_wins_over_macro_tainted_source0() {
        // Source0 carries unresolved forge macros: it names no
        // checkable forge, so the valid URL forge wins.
        let resolution = resolve_upstream(
            Some("https://github.com/realowner/realrepo"),
            Some("https://github.com/%{owner}/%{repo}/archive/v1.0/%{repo}-v1.0.tar.gz"),
        );
        assert_eq!(resolution.registry, None);
        assert_eq!(
            resolution.forge,
            Some(Forge::GitHub {
                owner: "realowner".to_string(),
                repo: "realrepo".to_string(),
            })
        );
    }

    #[test]
    fn resolve_upstream_nothing_is_empty() {
        assert_eq!(
            resolve_upstream(Some("https://example.com"), Some("foo-1.0.tar.gz")),
            UpstreamResolution::default()
        );
        assert_eq!(resolve_upstream(None, None), UpstreamResolution::default());
    }

    #[test]
    fn is_local_source0_names_bare_filenames_only() {
        assert!(is_local_source0("flowgrind-0.8.2.tar.gz"));
        assert!(is_local_source0("%{name}-%{version}.tar.gz"));
        assert!(!is_local_source0(
            "https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz"
        ));
        assert!(!is_local_source0("subdir/foo-1.0.tar.gz"));
    }

    #[test]
    fn service_scm_url_reads_obs_scm_block() {
        let service = r#"<services>
  <service name="obs_scm">
    <param name="url">https://github.com/owner/monero.git</param>
    <param name="revision">abc123</param>
  </service>
</services>"#;
        assert_eq!(
            service_scm_url(service),
            Some("https://github.com/owner/monero.git".to_string())
        );
        assert_eq!(service_scm_url("<services/>"), None);
        assert_eq!(service_scm_url(""), None);
    }

    #[test]
    fn service_scm_url_malformed_xml_names_nothing() {
        // A `_service` file from OBS is well-formed XML. A corrupt
        // one fails closed: no tag borrowing, no revision value
        // returned as the URL.
        let no_close = r#"<services><service name="obs_scm"><param name="url" https://github.com/owner/bad<param name="url">https://github.com/owner/good.git</param></service></services>"#;
        assert_eq!(service_scm_url(no_close), None);
        let no_end = r#"<services><service name="obs_scm"><param name="url">https://github.com/owner/bad<param name="url">https://github.com/owner/good.git</param></service></services>"#;
        assert_eq!(service_scm_url(no_end), None);
        let revision_value = r#"<services><service name="obs_scm"><param name="url" https://github.com/owner/bad<param name="revision">42</param></service></services>"#;
        assert_eq!(service_scm_url(revision_value), None);
    }

    #[test]
    fn hashed_pythonhosted_url_names_pypi_project() {
        for (url, name) in [
            (
                "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo-1.0.tar.gz",
                "foo",
            ),
            (
                "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo_bar-1.0-py3-none-any.whl",
                "foo_bar",
            ),
            (
                "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo-%{version}.tar.gz",
                "foo",
            ),
            (
                "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo-2bar-1.0.tar.gz",
                "foo-2bar",
            ),
            // Compound PEP 440 suffixes are version
            // segments, not part of the project name.
            (
                "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo-1.0rc1.post1.tar.gz",
                "foo",
            ),
            (
                "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo-1.0a1.dev0.tar.gz",
                "foo",
            ),
            (
                "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo-1.0.post1.dev0.tar.gz",
                "foo",
            ),
            // A letter-start name segment is not a version
            // segment, however PEP 440 reads it standalone.
            (
                "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/python-v8-1.0.tar.gz",
                "python-v8",
            ),
            // A numeric name segment is not the version
            // boundary in an sdist stem: the version is the
            // final segment, so this names foo-2, never foo.
            (
                "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo-2-1.0.tar.gz",
                "foo-2",
            ),
        ] {
            assert_eq!(
                parse_forge_url(url),
                Some(Forge::Pypi {
                    name: name.to_string()
                }),
                "{url}"
            );
        }
    }

    #[test]
    fn hashed_pythonhosted_without_version_segment_fails_closed() {
        // No version-shaped segment means no registry
        // identity can be read from the stem: the whole
        // stem is never returned as the project name.
        for url in [
            "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo.tar.gz",
            "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo-2bar.tar.gz",
            // foo- is not a valid project name: a name must
            // end alphanumeric too.
            "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo--1.0.tar.gz",
            // Wheel boundary: no version in the second
            // segment, or an empty one, names nothing.
            "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo-bar-py3-none-any.whl",
            "https://files.pythonhosted.org/packages/ab/cd/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/foo--1.0-py3-none-any.whl",
            // A trailing-hyphen name names no project on
            // the directory or project routes either.
            "https://files.pythonhosted.org/packages/source/f/foo-/foo--1.0.tar.gz",
            "https://pypi.org/project/foo-/",
        ] {
            assert_eq!(parse_forge_url(url), None, "{url}");
        }
    }

    #[test]
    fn lookalike_hosts_do_not_parse_as_registries() {
        // A lookalike host must not grant registry
        // precedence.
        assert_eq!(
            source_registry("https://notpypi.org/packages/source/f/foo/foo.tar.gz"),
            None
        );
        assert_eq!(
            parse_forge_url("https://evilcrates.io/api/v1/crates/foo/1.0.0/download"),
            None
        );
        assert_eq!(
            parse_forge_url("https://notpypi.org/project/requests/"),
            None
        );
        assert_eq!(parse_forge_url("https://notregistry.npmjs.org/foo"), None);
        assert_eq!(
            parse_forge_url(
                "https://evilpythonhosted.org/packages/source/r/requests/requests-1.0.tar.gz"
            ),
            None
        );
        assert_eq!(
            parse_forge_url(
                "https://files.pythonhosted.org.evil.com/packages/source/r/requests/requests-1.0.tar.gz"
            ),
            None
        );
        // Registry text in a query, and a forge host in a path, name
        // nothing: the host is example.com.
        assert_eq!(
            parse_forge_url("https://example.com/?redirect=https://github.com/owner/repo"),
            None
        );
        assert_eq!(
            parse_forge_url("https://example.com/docs/gitlab.example.com/group/proj"),
            None
        );
        // Registry text in a query against a genuine PyPI URL: the
        // query form names nothing, the genuine form names PyPI.
        assert_eq!(
            parse_forge_url(
                "https://example.com/?q=https://files.pythonhosted.org/packages/source/r/requests/requests-1.0.tar.gz"
            ),
            None
        );
        assert_eq!(
            parse_forge_url(
                "https://files.pythonhosted.org/packages/source/r/requests/requests-2.32.3.tar.gz"
            ),
            Some(Forge::Pypi {
                name: "requests".to_string(),
            })
        );
        // A subdomain of the real host still parses.
        assert_eq!(
            parse_forge_url("https://www.github.com/owner/repo"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
    }

    #[test]
    fn query_and_fragment_do_not_leak_into_extracted_names() {
        // The /packages/source/ branch took the name segment raw, and
        // the GitHub branch took owner/repo from a bare '/' split, so
        // a query or fragment leaked into the extracted name. Both now
        // cut at '?' and '#', like the sibling branches and parsers.
        assert_eq!(
            parse_forge_url("https://files.pythonhosted.org/packages/source/f/foo?x=1"),
            Some(Forge::Pypi {
                name: "foo".to_string()
            })
        );
        assert_eq!(
            parse_forge_url("https://files.pythonhosted.org/packages/source/f/foo#frag"),
            Some(Forge::Pypi {
                name: "foo".to_string()
            })
        );
        assert_eq!(
            parse_forge_url(
                "https://files.pythonhosted.org/packages/source/f/foo/foo-1.0.tar.gz?x=1"
            ),
            Some(Forge::Pypi {
                name: "foo".to_string()
            })
        );
        assert_eq!(
            parse_forge_url("https://github.com/owner/repo?x=1"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://github.com/owner/repo#frag"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
        // Controls: a `.git` suffix still strips, and the GitLab
        // branch already cut at '?' and '#'.
        assert_eq!(
            parse_forge_url("https://github.com/owner/repo.git?x=1"),
            Some(Forge::GitHub {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
            })
        );
        assert_eq!(
            parse_forge_url("https://gitlab.com/group/foo?x=1"),
            Some(Forge::GitLab {
                host: "gitlab.com".to_string(),
                project: "group/foo".to_string(),
            })
        );
    }

    #[test]
    fn service_scm_url_scopes_to_obs_scm_and_tar_scm() {
        // A download_url service listed first must not win over the
        // obs_scm URL.
        let mixed = r#"<services>
  <service name="download_url">
    <param name="url">https://github.com/owner/downloaded.git</param>
  </service>
  <service name="obs_scm">
    <param name="url">https://github.com/owner/real.git</param>
  </service>
</services>"#;
        assert_eq!(
            service_scm_url(mixed),
            Some("https://github.com/owner/real.git".to_string())
        );
        // A download_url-only file names no SCM URL at all.
        let download_only = r#"<services>
  <service name="download_url">
    <param name="url">https://github.com/owner/downloaded.git</param>
  </service>
</services>"#;
        assert_eq!(service_scm_url(download_only), None);
        // tar_scm is the other SCM service the fallback names.
        let tar_only = r#"<services>
  <service name="tar_scm">
    <param name="url">https://github.com/owner/tarred.git</param>
  </service>
</services>"#;
        assert_eq!(
            service_scm_url(tar_only),
            Some("https://github.com/owner/tarred.git".to_string())
        );
        // A service with no name carries no SCM URL either.
        let unnamed = r#"<services>
  <service>
    <param name="url">https://github.com/owner/nameless.git</param>
  </service>
</services>"#;
        assert_eq!(service_scm_url(unnamed), None);
    }

    #[test]
    fn service_scm_url_revision_only_obs_scm_does_not_borrow_later_url() {
        // An obs_scm with only a revision param,
        // followed by a download_url service with a URL — the url
        // lookup must stay on the revision param's own tag, so the
        // download service's URL is never selected as the upstream.
        let revision_then_download = r#"<services>
  <service name="obs_scm">
    <param name="revision">abc123</param>
  </service>
  <service name="download_url">
    <param name="url">https://github.com/owner/downloaded.git</param>
  </service>
</services>"#;
        assert_eq!(service_scm_url(revision_then_download), None);
        // Same shape with the URL on the obs_scm side: a revision
        // param first in the same service must not hide its URL.
        let revision_then_url = r#"<services>
  <service name="obs_scm">
    <param name="revision">abc123</param>
    <param name="url">https://github.com/owner/real.git</param>
  </service>
</services>"#;
        assert_eq!(
            service_scm_url(revision_then_url),
            Some("https://github.com/owner/real.git".to_string())
        );
    }

    #[test]
    fn query_path_is_not_a_repo_path() {
        // The `/repo` here sits in the query string: the path is
        // `/owner` alone, so no repo is named.
        assert_eq!(parse_forge_url("https://github.com/owner?x=1/repo"), None);
        assert_eq!(parse_forge_url("https://github.com/owner#x/repo"), None);
    }

    #[test]
    fn service_scm_url_reads_real_xml() {
        // A commented-out service block is not a service: the real
        // obs_scm URL wins.
        let commented = r#"<services>
  <!-- <service name="obs_scm"><param name="url">https://github.com/owner/fake.git</param></service> -->
  <service name="obs_scm">
    <param name="url">https://github.com/owner/real.git</param>
  </service>
</services>"#;
        assert_eq!(
            service_scm_url(commented),
            Some("https://github.com/owner/real.git".to_string())
        );
        // Entities decode: `&amp;` is a literal `&` in the URL.
        let entity = r#"<services><service name="obs_scm"><param name="url">https://example.com/repo.git?a=1&amp;b=2</param></service></services>"#;
        assert_eq!(
            service_scm_url(entity),
            Some("https://example.com/repo.git?a=1&b=2".to_string())
        );
        // Single-quoted attributes and spaces around `=` are XML.
        let quoted = r#"<services><service name = 'obs_scm'><param name = 'url'>https://github.com/owner/real.git</param></service></services>"#;
        assert_eq!(
            service_scm_url(quoted),
            Some("https://github.com/owner/real.git".to_string())
        );
        // Names match exactly, as OBS reads them: a shouted
        // file names no URL.
        let shouted = r#"<SERVICES><SERVICE NAME="obs_scm"><PARAM NAME="url">https://github.com/owner/real.git</PARAM></SERVICE></SERVICES>"#;
        assert_eq!(service_scm_url(shouted), None);
        // Malformed XML names no URL: a `_service` file from OBS
        // is well-formed, and a corrupt one fails closed instead
        // of borrowing a later tag's value.
        let malformed = r#"<services><service name="obs_scm"><param name="url" https://github.com/owner/bad<param name="url">https://github.com/owner/good.git</param></service></services>"#;
        assert_eq!(service_scm_url(malformed), None);
    }
}
