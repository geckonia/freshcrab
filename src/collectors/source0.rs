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
/// explicit non-default port, and the path. The query and fragment
/// are not part of the path: `github.com/owner?x=1/repo` names the
/// path `/owner` alone, never a repo hiding in the query.
struct ParsedUrl {
    host: String,
    host_with_port: String,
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
    let host_with_port = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.clone(),
    };
    Some(ParsedUrl {
        host,
        host_with_port,
        path: parsed.path().to_string(),
    })
}

/// True when `host` (already lowercased) is `target` or a subdomain
/// of it: `www.github.com` matches `github.com`, while
/// `notgithub.com` and `github.com.evil.com` do not.
fn host_matches(host: &str, target: &str) -> bool {
    host == target || host.ends_with(&format!(".{target}"))
}

/// The path after the host in `url`, or None when the URL does not
/// name that host. The host match is a whole host: a
/// `notgithub.com` host never matches `github.com`. A bare host
/// names no path and never matches.
fn find_host_path<'a>(url: &'a ParsedUrl, host: &str) -> Option<&'a str> {
    if !host_matches(&url.host, host) {
        return None;
    }
    url.path.strip_prefix('/').filter(|path| !path.is_empty())
}

/// The `(host, path)` of a `gitlab.<host>/<project>` URL, or None.
/// The host is the `gitlab.<suffix>` authority, explicit port
/// included; the project is the path after it.
fn find_gitlab_host(url: &ParsedUrl) -> Option<(String, &str)> {
    let rest = url.host.strip_prefix("gitlab.")?;
    if rest.is_empty() {
        return None;
    }
    let path = url.path.strip_prefix('/')?;
    if path.is_empty() {
        return None;
    }
    Some((url.host_with_port.clone(), path))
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

/// True when one decoded registry-name component is usable:
/// it carries an alphanumeric character and only ASCII letters, digits,
/// `-`, `_` or `.` (npm also allows `~`). A decoded `/` or a
/// macro remnant (`%{name}`) fails here, so an encoded
/// separator cannot manufacture an empty or extra component
/// that then wins as the registry identity.
fn valid_registry_component(component: &str, allow_tilde: bool) -> bool {
    component.chars().any(|ch| ch.is_ascii_alphanumeric())
        && component.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || ch == '-'
                || ch == '_'
                || ch == '.'
                || (allow_tilde && ch == '~')
        })
}

/// The npm package name in a `registry.npmjs.org/<name>` or
/// `npmjs.com/package/<name>` URL, or None. Scoped names keep their
/// `@scope/`; a bare `-` or `-v1` segment is a tarball path, not a
/// name.
fn parse_npm_name(url: &ParsedUrl) -> Option<String> {
    let path = url.path.as_str();
    let host = url.host.as_str();
    // The npm hosts carry a path prefix after the host: the registry
    // host names the package directly, npmjs.com under `/package/`.
    let rest = if host_matches(host, "registry.npmjs.org") {
        path.strip_prefix('/')?
    } else if host_matches(host, "npmjs.com") {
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
                    && valid_registry_component(scope, true)
                    && valid_registry_component(package, true)
                    && !package.contains('/')
            }
            None => false,
        },
        None => name != "-" && name != "-v1" && valid_registry_component(&name, true),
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
    let host = url.host.as_str();
    let rest = if host_matches(host, "static.crates.io") {
        path.strip_prefix("/crates/")?
    } else if host_matches(host, "crates.io") {
        path.strip_prefix("/api/v1/crates/")
            .or_else(|| path.strip_prefix("/crates/"))?
    } else {
        return None;
    };
    let end = rest.find('/').unwrap_or(rest.len());
    let name = percent_decode(&rest[..end]);
    if name.starts_with(|ch: char| ch.is_ascii_alphanumeric())
        && valid_registry_component(&name, false)
    {
        return Some(name);
    }
    None
}

/// The PyPI project name in a `files.pythonhosted.org`, `pypi.org`,
/// or legacy `pypi.python.org` URL: the directory after
/// `packages/source/<letter>/`, or the segment after
/// `pypi.org/project/`, `pypi.org/pypi/`, or `pypi.python.org/pypi/`.
fn parse_pypi_name(url: &ParsedUrl) -> Option<String> {
    let path = url.path.as_str();
    let host = url.host.as_str();
    if !host_matches(host, "pythonhosted.org")
        && !host_matches(host, "pypi.org")
        && !host_matches(host, "pypi.python.org")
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
                && valid_registry_component(&name, false)
            {
                return Some(name);
            }
        }
    }
    for prefix in ["/project/", "/pypi/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            let end = rest.find('/').unwrap_or(rest.len());
            let name = percent_decode(&rest[..end]);
            if name.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                && valid_registry_component(&name, false)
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

/// Classify one URL into a forge or registry, or None when it names
/// neither. Mirrors the skill's `parse_forge`: GitHub, GitLab, npm,
/// crates.io, PyPI — in that order.
pub fn parse_forge_url(url: &str) -> Option<Forge> {
    let url = parse_url(url)?;
    // GitHub: github.com/<owner>/<repo>.
    if let Some(rest) = find_host_path(&url, "github.com") {
        let mut segments = rest.split('/');
        let owner = percent_decode(segments.next().unwrap_or(""));
        let repo = percent_decode(segments.next().unwrap_or(""));
        let repo = repo.strip_suffix(".git").unwrap_or(&repo);
        // The decoded pair must satisfy the releases checker's
        // grammar: an encoded separator (`owner%2F`) must not
        // select a forge the checker then rejects, winning over
        // a valid URL forge.
        if crate::validate::is_owner_repo(&format!("{owner}/{repo}")) {
            return Some(Forge::GitHub {
                owner,
                repo: repo.to_string(),
            });
        }
    }
    // GitLab: gitlab.<host>/<project>, the project running to `/-/`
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
        let mut cut = project.find("/-/");
        if let Some(at) = project.find("/archive/") {
            // A trailing slash is not a segment: `group/archive/foo/`
            // carries one segment after `/archive/`, not a ref/file
            // pair, so the slash is normalized away before testing.
            let after = project[at + "/archive/".len()..].trim_end_matches('/');
            // `/-/` is the authoritative project boundary: an
            // `/archive/` before it is part of the project path (a
            // subgroup named `archive`), never a download marker —
            // `group/archive/-/archive/…` names `group/archive`.
            // And `/archive/` only cuts on evidence of a download:
            // a ref and an archive file after it. `sub/repo` after
            // `/archive/` is a project path, not a download.
            let is_download = after
                .rsplit_once('/')
                .is_some_and(|(_, file)| is_archive_file(file));
            if is_download && cut.is_none_or(|earliest| at >= earliest) {
                cut = Some(cut.map_or(at, |earliest: usize| earliest.min(at)));
            }
        }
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
/// `Version:` is read by `crate::factory::parse_spec_version`, not
/// here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecSources {
    pub url: Option<String>,
    pub source0: Option<String>,
}

/// One `%define` / `%global` line: `(name, value)`, or None when the
/// line is not a definition. Mirrors the skill's `MACRO_DEF`: the
/// keyword is lowercase, the name is one word, the value is the rest
/// of the line.
fn macro_definition(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim_start();
    let after_keyword = trimmed
        .strip_prefix("%define")
        .or_else(|| trimmed.strip_prefix("%global"))?;
    if !after_keyword.is_empty() && !after_keyword.starts_with(char::is_whitespace) {
        return None;
    }
    let mut parts = after_keyword.split_whitespace();
    let name = parts.next()?;
    // The value is the rest of the line after the name, with a
    // trailing comment stripped (the skill's `(\S.*?)\s*$`).
    let rest = after_keyword.trim_start();
    let rest = rest[name.len()..].trim_start();
    let value = rest.split('#').next().unwrap_or("").trim();
    if value.is_empty() {
        return None;
    }
    Some((name.to_string(), value.to_string()))
}

/// Expand the spec's own `%define` / `%global` macros in `value`:
/// `%{name}` and `%name` from the definitions, `%{version}` left as
/// written (the tag scheme is read from it elsewhere), an unknown
/// `%{name}` left literal, `%{?name}` empty when undefined. A value
/// defined twice with different text, or one rpm evaluates (`%(...)`,
/// `%{lua`), leaves the use literal. `%%` is the escape for a literal
/// `%`: it is copied through the passes untouched and collapsed only
/// after the last one, so it is never re-expanded — not even when
/// another macro in the same value expands. Mirrors the skill's
/// `expand_macros`.
fn expand_macros(value: &str, defs: &std::collections::HashMap<String, Option<String>>) -> String {
    // Byte-wise: the output is built from slices of the (valid UTF-8)
    // input and definition values, so it stays valid UTF-8 without
    // ever decoding a character.
    let mut value = value.to_string();
    for _ in 0..5 {
        let mut out: Vec<u8> = Vec::with_capacity(value.len());
        let bytes = value.as_bytes();
        let mut i = 0;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                // `%%` is the escape for a literal `%`: copy both
                // bytes and never re-expand them — the collapsed
                // `%` is restored after the loop, so a `%{name}`
                // the collapse produces (or one another macro's
                // expansion in the same pass sits next to) stays
                // literal.
                out.extend_from_slice(b"%%");
                i += 2;
            } else if bytes[i] == b'%' && i + 1 < bytes.len() {
                // `%{?name}`, `%{name}`, or `%name`.
                let (name, conditional, end) = if bytes[i + 1] == b'{' {
                    let Some(close) = value[i + 2..].find('}') else {
                        out.push(b'%');
                        i += 1;
                        continue;
                    };
                    let inner = &value[i + 2..i + 2 + close];
                    let (conditional, name) = match inner.strip_prefix('?') {
                        Some(rest) => (true, rest),
                        None => (false, inner),
                    };
                    (name.to_string(), conditional, i + 2 + close + 1)
                } else {
                    let rest = &value[i + 1..];
                    let len = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .map(char::len_utf8)
                        .sum::<usize>();
                    if len == 0 {
                        out.push(b'%');
                        i += 1;
                        continue;
                    }
                    (rest[..len].to_string(), false, i + 1 + len)
                };
                if name == "version" {
                    out.extend_from_slice(&value.as_bytes()[i..end]);
                    i = end;
                    continue;
                }
                match defs.get(&name) {
                    Some(Some(def)) if !def.contains("%(") && !def.contains("%{lua") => {
                        out.extend_from_slice(def.as_bytes());
                        changed = true;
                    }
                    Some(None) => {
                        // Defined twice with different text: leave
                        // the use literal.
                        out.extend_from_slice(&value.as_bytes()[i..end]);
                    }
                    None if conditional => {
                        changed = true;
                    }
                    None => {
                        out.extend_from_slice(&value.as_bytes()[i..end]);
                    }
                    _ => {
                        out.extend_from_slice(&value.as_bytes()[i..end]);
                    }
                }
                i = end;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        let expanded = String::from_utf8(out)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        if !changed || expanded == value {
            value = expanded;
            break;
        }
        value = expanded;
    }
    // The `%%` escapes survive the passes untouched; collapse them
    // to literal `%` only now that no further expansion runs.
    value.replace("%%", "%")
}

/// The first whitespace token of a `Tag:` line, or None. The tag
/// matches ASCII-casefolded with leading whitespace tolerated (like
/// the spec version reader); the value follows with or without a
/// space — `URL:https://...` reads the same as `URL: https://...`.
/// A trailing `#` comment is never part of the value.
fn spec_tag_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    let rest = lower.strip_prefix(&tag.to_ascii_lowercase())?;
    if rest.is_empty() {
        return None;
    }
    // The token comes from the original line, not the lowered copy:
    // offsets match because lowercasing preserves byte length.
    let original_rest = &trimmed[tag.len()..];
    let token = original_rest
        .split('#')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("");
    if token.is_empty() { None } else { Some(token) }
}

/// Read `Name:` / `URL:` / `Source0:` from a spec, macro-expanded.
/// First occurrence wins for each tag; `Source:` counts as `Source0:`.
pub fn parse_spec_sources(spec_text: &str) -> SpecSources {
    let mut defs: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    let mut name: Option<String> = None;
    let mut url: Option<String> = None;
    let mut source0: Option<String> = None;
    for line in spec_text.lines() {
        if let Some((key, value)) = macro_definition(line) {
            match defs.get(&key) {
                Some(Some(existing)) if *existing != value => {
                    defs.insert(key, None);
                }
                Some(None) => {}
                _ => {
                    defs.insert(key, Some(value));
                }
            }
        }
        if name.is_none() {
            name = spec_tag_value(line, "Name:").map(str::to_string);
        }
        if url.is_none() {
            url = spec_tag_value(line, "URL:").map(str::to_string);
        }
        if source0.is_none() {
            source0 = spec_tag_value(line, "Source0:")
                .or_else(|| spec_tag_value(line, "Source:"))
                .map(str::to_string);
        }
    }
    if let Some(name) = name {
        let expanded = expand_macros(&name, &defs);
        defs.insert("name".to_string(), Some(expanded));
    }
    if let Some(url) = url {
        defs.insert("url".to_string(), Some(expand_macros(&url, &defs)));
    }
    let url = defs.get("url").cloned().flatten();
    let source0 = source0.map(|src| expand_macros(&src, &defs));
    SpecSources { url, source0 }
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

/// The `name` attribute of an element, matched case-insensitively:
/// `_service` files are lowercase, but the scan this replaces was
/// case-insensitive and a shouted file still names its services.
fn name_attribute<'a>(node: roxmltree::Node<'a, '_>) -> Option<&'a str> {
    node.attributes()
        .find(|attr| attr.name().eq_ignore_ascii_case("name"))
        .map(|attr| attr.value())
}

/// The obs_scm URL from a `_service` file, or None. The `_service`
/// obs_scm/tar_scm block carries the real upstream for pinned-snapshot
/// packages whose spec resolves to nothing.
///
/// The file is real XML and is parsed as XML: a commented-out
/// service block is not a service, entities in the URL decode, and
/// single-quoted attributes parse. A malformed file names no URL —
/// a `_service` file from OBS is well-formed, and a corrupt one
/// fails closed instead of borrowing a later tag's value. The URL
/// param must sit inside an obs_scm or tar_scm service block: a
/// download_url service listed first must not hand the fallback
/// forge its URL, and an obs_scm with only a revision param never
/// borrows a later service's URL.
pub fn service_scm_url(text: &str) -> Option<String> {
    let document = roxmltree::Document::parse(text).ok()?;
    for service in document.descendants().filter(|node| {
        node.is_element()
            && node.tag_name().name().eq_ignore_ascii_case("service")
            && name_attribute(*node).is_some_and(|name| {
                name.eq_ignore_ascii_case("obs_scm") || name.eq_ignore_ascii_case("tar_scm")
            })
    }) {
        for param in service.children().filter(|node| {
            node.is_element()
                && node.tag_name().name().eq_ignore_ascii_case("param")
                && name_attribute(*node).is_some_and(|name| name.eq_ignore_ascii_case("url"))
        }) {
            let value: String = param
                .descendants()
                .filter(|node| node.is_text())
                .filter_map(|node| node.text())
                .collect();
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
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
    fn expand_macros_double_escaped_percent_stays_literal() {
        // `%%%%{name}` is two `%%` escapes plus a literal
        // `{name}`: the collapsed `%%` must not re-expand, so the
        // result is `%%{name}`, not `foo`.
        let mut defs = std::collections::HashMap::new();
        defs.insert("name".to_string(), Some("foo".to_string()));
        assert_eq!(expand_macros("%%%%{name}", &defs), "%%{name}");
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
    fn lookalike_hosts_do_not_parse_as_registries() {
        // The CR's case: a lookalike host must not grant registry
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
        // Plusky's case: an obs_scm with only a revision param,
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
        // Malformed XML names no URL: a `_service` file from OBS
        // is well-formed, and a corrupt one fails closed instead
        // of borrowing a later tag's value.
        let malformed = r#"<services><service name="obs_scm"><param name="url" https://github.com/owner/bad<param name="url">https://github.com/owner/good.git</param></service></services>"#;
        assert_eq!(service_scm_url(malformed), None);
    }
}
