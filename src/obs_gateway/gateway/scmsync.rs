use super::*;

/// True when a plain listing is linked or serviced, so its
/// expanded identity floats with the link target or the
/// service result instead of being frozen by the plain
/// revision: a `<linkinfo>` or a `_link` entry, a
/// `<serviceinfo>` or a `_service` / `_service:*` entry. A
/// `_service` entry is a serviced package even when the
/// listing carries no `<serviceinfo>` yet.
pub(crate) fn listing_expansion_floats(listing: &geectl::obs::DirectoryListing) -> bool {
    listing.link_present
        || listing.linkinfo.is_some()
        || listing.serviceinfo.is_some()
        || listing.entries.iter().any(|entry| {
            entry.name == "_link" || entry.name == "_service" || entry.name.starts_with("_service:")
        })
}

/// The failure a Gitea-arm operation returns when no Gitea client
/// is wired into the gateway.
pub(crate) fn missing_gitea_arm() -> GeectlError {
    GeectlError::new(ErrorKind::ConfigError, MISSING_GITEA_ARM_MESSAGE)
}

/// The wording of the missing-Gitea-arm refusal, kept next to the
/// constructor that produces it so the matcher below cannot desync
/// from it: the kind alone does not identify the refusal
/// (`ConfigError` also covers other misconfiguration).
pub(crate) const MISSING_GITEA_ARM_MESSAGE: &str =
    "no Gitea client configured for maintenance: no Gitea instance is wired into the gateway";

/// True when `err` is the gateway missing-Gitea-arm refusal: no
/// Gitea client is wired into the gateway, so no Gitea operation
/// can run. The worker fail-closed branches match on this, never
/// on the message text directly.
pub(crate) fn is_missing_gitea_arm(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::ConfigError && err.to_string().contains(MISSING_GITEA_ARM_MESSAGE)
}

/// What a scmsync URL's endpoint is: a well-formed endpoint,
/// a bare path (no host at all), or a malformed URL. The three
/// cases must stay distinct: a bare path names no endpoint and
/// is read as-is, but a malformed URL names an endpoint that
/// cannot be spelled — collapsing it to "no endpoint" would
/// let a caller read through a client the URL never named, and
/// collapsing it to a kept-whole string would let it compare
/// equal to the same garbage spelled in config. Callers fail
/// closed on `Malformed`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScmsyncEndpoint {
    /// A well-formed endpoint, always spelled
    /// `scheme://host:port` with the effective port: a
    /// scmsync URL geectl accepts, or a client base URL.
    Named(String),
    /// A bare OBS path naming a valid owner/repo pair
    /// (`devel:foo/foo`), or the empty string: no host, no
    /// endpoint.
    BarePath,
    /// A URL that names no usable endpoint: one geectl's
    /// scmsync parse rejects (extra path segments, invalid
    /// names, an ssh/scp form, a malformed authority), a
    /// bare-shaped path that is not exactly two valid names,
    /// or a base URL carrying a path or a malformed
    /// authority.
    Malformed,
}

impl ScmsyncEndpoint {
    /// The endpoint string when the URL names a well-formed one.
    pub fn named(self) -> Option<String> {
        match self {
            ScmsyncEndpoint::Named(endpoint) => Some(endpoint),
            _ => None,
        }
    }
}

/// The verdict when a named scmsync endpoint is bound against
/// the Gitea client it would read maintainership through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScmsyncBinding {
    /// The client endpoint is proven to be the URL's endpoint.
    Bound,
    /// The client endpoint is proven but is a different endpoint:
    /// the client endpoint it proved.
    Mismatch(String),
    /// The client names no provable endpoint: no client, or its
    /// base URL is malformed or names no endpoint.
    Unproven,
}

/// Bind a named scmsync endpoint against the Gitea client it
/// would read through: only a proven match binds. A proven
/// mismatch and a missing client identity both refuse -- the
/// caller defers, never reads through an endpoint the URL did
/// not name. The two refusals stay distinct so the caller can
/// report which one deferred the leg.
pub fn bind_scmsync_endpoint(
    url_endpoint: &str,
    client_endpoint: Option<ScmsyncEndpoint>,
) -> ScmsyncBinding {
    match client_endpoint {
        Some(ScmsyncEndpoint::Named(client)) if client.as_str() == url_endpoint => {
            ScmsyncBinding::Bound
        }
        Some(ScmsyncEndpoint::Named(client)) => ScmsyncBinding::Mismatch(client),
        _ => ScmsyncBinding::Unproven,
    }
}

/// The URL without a query or fragment: the first `?` or `#`
/// ends the input, in every URL form. `?` and `#` cannot appear
/// in an OBS project or package name, so they never belong to
/// the endpoint or the coordinates — and a URL-valued suffix
/// carries its own `://`, which would otherwise read as a
/// scheme delimiter and misclassify the URL. Endpoint and
/// bare-path classification reads this suffix-free input, so a
/// URL-valued suffix never masquerades as a scheme.
pub(crate) fn strip_url_suffix(url: &str) -> &str {
    match url.find(['?', '#']) {
        Some(at) => &url[..at],
        None => url,
    }
}

/// The endpoint of a scmsync URL: the scheme, host and
/// effective port (`https://forge` and `https://forge:443`
/// are the same endpoint; `http://forge:80` is a different
/// one — the scheme is part of the identity). The URL form
/// routes through geectl's `parse_scmsync_url`: the endpoint
/// derives from its normalized authority (userinfo stripped,
/// host lowercased, default port folded), so the endpoint and
/// the coordinates can never disagree about which URL they
/// read. A URL geectl rejects — extra path segments, invalid
/// names, an ssh/scp form, a malformed authority — is
/// `Malformed`, never a kept-whole endpoint. The one local
/// reading left is the client base URL (scheme plus authority,
/// no owner/repo path for geectl to parse) and the bare OBS
/// path, which names no endpoint at all — but only a bare
/// path that names a valid owner/repo pair (see
/// [`bare_scmsync_owner_repo`]): a bare-shaped string with
/// extra segments or invalid names is `Malformed`, like the
/// URL form geectl rejects. The empty string names no
/// endpoint and stays `BarePath`.
pub fn scmsync_endpoint(url: &str) -> ScmsyncEndpoint {
    let stripped = strip_url_suffix(url);
    if is_bare_obs_path(stripped) {
        return if stripped.is_empty() || bare_scmsync_owner_repo(stripped).is_some() {
            ScmsyncEndpoint::BarePath
        } else {
            ScmsyncEndpoint::Malformed
        };
    }
    if let Ok(parsed) = geectl::gitea::parse_scmsync_url(url) {
        let scheme = normalized_scheme(stripped);
        return ScmsyncEndpoint::Named(endpoint_string(scheme, &parsed.authority));
    }
    // No owner/repo path: the client base URL form. Its
    // endpoint is the local scheme/authority reading; anything
    // carrying a path geectl rejected is malformed.
    match base_url_endpoint(stripped) {
        Some(endpoint) => ScmsyncEndpoint::Named(endpoint),
        None => ScmsyncEndpoint::Malformed,
    }
}

/// The scheme of a `scheme://` URL as geectl normalizes it:
/// lowercased, `git+` prefix stripped. Only called on a URL
/// geectl already accepted, so the delimiter is present.
pub(crate) fn normalized_scheme(url: &str) -> String {
    let scheme = url
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .unwrap_or("");
    let scheme = scheme.to_ascii_lowercase();
    scheme.strip_prefix("git+").unwrap_or(&scheme).to_string()
}

/// `scheme://authority` with the effective port spelled out:
/// geectl's authority folds a default port away, so it is
/// restored here — the endpoint identity compares effective
/// ports, and `https://forge` must equal `https://forge:443`.
pub(crate) fn endpoint_string(scheme: String, authority: &str) -> String {
    let (_, port) = split_host_port(authority);
    match port {
        Some(_) => format!("{scheme}://{authority}"),
        None => match scheme.as_str() {
            "https" => format!("{scheme}://{authority}:443"),
            "http" => format!("{scheme}://{authority}:80"),
            _ => format!("{scheme}://{authority}"),
        },
    }
}

/// The endpoint of a client base URL (`scheme://host[:port]`,
/// no path): the local reading for the one form geectl's
/// scmsync parse cannot take, because it names no owner/repo.
/// `None` when the input carries a path or a malformed
/// authority — that is a rejected scmsync URL, not a base.
pub(crate) fn base_url_endpoint(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let scheme = scheme.strip_prefix("git+").unwrap_or(&scheme);
    if scheme != "https" && scheme != "http" {
        return None;
    }
    // A base names no path: at most the trailing slash.
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains('/') {
        return None;
    }
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if hostport.is_empty() || bracket_host_malformed(hostport) {
        return None;
    }
    let (host, port) = split_host_port(hostport);
    if host.is_empty() {
        return None;
    }
    let port = match port.filter(|port| !port.is_empty()) {
        Some(port) => Some(port.parse::<u16>().ok()?),
        None => None,
    };
    let authority = match port {
        Some(port) => format!("{}:{port}", host.to_ascii_lowercase()),
        None => host.to_ascii_lowercase(),
    };
    Some(endpoint_string(scheme.to_string(), &authority))
}

/// True when a `[user@]host[:port]` authority names a bracketed
/// host that is malformed: the bracket never closes, or garbage
/// follows the closing bracket instead of an optional `:port`.
/// Such a host is not a host at all: it must never compare equal
/// to a well-formed endpoint, and must never be read as a bare
/// path either.
pub(crate) fn bracket_host_malformed(hostport: &str) -> bool {
    if let Some(rest) = hostport.strip_prefix('[') {
        return match rest.find(']') {
            Some(close) => {
                let after = &hostport[close + 2..];
                !(after.is_empty() || after.starts_with(':'))
            }
            None => true,
        };
    }
    false
}

/// The host and explicit port of a `[user@]host[:port]`
/// authority: a bracketed IPv6 host runs to its closing
/// bracket, so the colons inside `[2001:db8::1]` are address
/// data, never a port separator. The caller rejects a
/// malformed bracketed host first (see
/// [`bracket_host_malformed`]); the keep-whole branches below
/// are the second layer, so a malformed authority can never
/// compare equal to a well-formed host even if it reaches
/// this split.
pub(crate) fn split_host_port(hostport: &str) -> (&str, Option<&str>) {
    if let Some(rest) = hostport.strip_prefix('[') {
        return match rest.find(']') {
            Some(close) => {
                let after = &hostport[close + 2..];
                if after.is_empty() || after.starts_with(':') {
                    let host = &hostport[..close + 2];
                    (host, after.strip_prefix(':'))
                } else {
                    // Garbage after the closing bracket is
                    // malformed: the whole authority is kept as
                    // the host with no port, so it can never
                    // compare equal to a well-formed host.
                    (hostport, None)
                }
            }
            None => (hostport, None),
        };
    }
    match hostport.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (hostport, None),
    }
}

/// The owner/repo of a scmsync URL. The URL form routes
/// through geectl's `parse_scmsync_url` — exactly one owner
/// and repo, valid names, http/https — so a weaker local
/// reading (extra segments taken as the last two, ssh/scp
/// forms, invalid names) fails closed instead of naming a
/// repo geectl would refuse. The bare OBS path
/// (`devel:foo/foo`) stays local under the same discipline
/// (see [`bare_scmsync_owner_repo`]): geectl's parse requires
/// a scheme, and the project name — colon included — is the
/// owner there. An unparsable URL fails the gate closed: the
/// git leg cannot be resolved, so it is unknown, not absent.
pub fn scmsync_owner_repo(url: &str) -> Option<(String, String)> {
    let stripped = strip_url_suffix(url);
    if !is_bare_obs_path(stripped) {
        let parsed = geectl::gitea::parse_scmsync_url(url).ok()?;
        return Some((parsed.owner, parsed.repo));
    }
    bare_scmsync_owner_repo(stripped)
}

/// The owner/repo of a bare OBS path, under the URL form's
/// discipline: exactly two segments (empty segments filter
/// out, as geectl's parse filters them), a trailing `.git`
/// stripped from the repo, and geectl's name rules — the
/// owner may carry the project colon, the repo may not, and
/// neither is `.` or `..`. Extra segments are never dropped
/// to the last two, and an invalid name names no repo.
pub(crate) fn bare_scmsync_owner_repo(path: &str) -> Option<(String, String)> {
    let mut segments = path.split('/').filter(|segment| !segment.is_empty());
    let owner = segments.next()?;
    let repo = segments.next()?;
    if segments.next().is_some() {
        return None;
    }
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if !valid_scmsync_owner_name(owner) || !valid_scmsync_repo_name(repo) {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

/// Geectl's scmsync owner rule: alphanumerics plus `-_.:`,
/// never `.` or `..` — the colon is the OBS project name.
pub(crate) fn valid_scmsync_owner_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// Geectl's repo rule: alphanumerics plus `-_.`, never `.`
/// or `..` — a package name carries no colon.
pub(crate) fn valid_scmsync_repo_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// True when `url` is a bare OBS path, not a git URL: no scheme,
/// and its first colon — if any — names neither a user, a dotted
/// host, nor a bracketed host, so the colon is project data
/// (`devel:foo/foo`), not a `host:path` separator. A bracketed host
/// literal is never a bare path: an OBS project name cannot contain
/// `[`, so `[::1]:pool/foo` is a host coordinate, never a bare
/// path returning a host-prefixed owner.
pub(crate) fn is_bare_obs_path(url: &str) -> bool {
    if url.contains("://") || url.starts_with('[') {
        return false;
    }
    // A user or bracketed host before the first `/` attempted
    // an explicit host (`git@host/owner/repo`): never a bare
    // path, whose project name carries neither.
    if url
        .split('/')
        .next()
        .is_some_and(|head| head.contains('@') || head.contains('['))
    {
        return false;
    }
    match url.split_once(':') {
        Some((prefix, _)) => {
            !prefix.contains('@') && !prefix.contains('.') && !prefix.contains('[')
        }
        None => true,
    }
}

/// The warning-severity findings of a filing, rendered one line
/// each (`warning: rule: message`). Error-severity findings refuse
/// the filing inside geectl, so a filed change carries only
/// warnings — the operator's signal that the filed change is worth
/// a look, surfaced on the filing log rather than dropped.
pub(crate) fn validator_warnings(findings: &[geectl::validators::Finding]) -> Vec<String> {
    findings
        .iter()
        .filter(|finding| matches!(finding.severity, geectl::validators::Severity::Warning))
        .map(|finding| finding.render())
        .collect()
}

/// The filing-log lines for a filing's warning-severity findings,
/// one per warning (`validator warning filing <src>:<pkg> ->
/// <target>: warning: <rule>: <message>`). Both filing entry
/// points print these: in dry-run geectl notes the findings on
/// the plan itself, but live the filing log is the only place a
/// warning surfaces — a forward that prints nothing drops the
/// signal the submit path keeps.
pub(crate) fn filing_warning_lines(
    payload: &SrPayload,
    findings: &[geectl::validators::Finding],
) -> Vec<String> {
    validator_warnings(findings)
        .into_iter()
        .map(|warning| {
            format!(
                "validator warning filing {}:{} -> {}: {}",
                payload.source_project(),
                payload.source_package(),
                payload.target_project(),
                warning
            )
        })
        .collect()
}

/// Surface a filing's warning-severity findings on the filing
/// log: the one surfacing rule the submit and forward entry
/// points both read. The filing went through (live, or planned
/// in dry-run): surface its warning-severity findings, which
/// nothing else reads — error findings refuse the filing inside
/// geectl, so only warnings can reach here. A failed filing
/// returns its error unchanged; the refusal is the signal, and
/// no warning is surfaced from it. The lines surfaced are
/// returned (empty on Err), so the Ok/Err split is observable
/// to tests — the eprintln output itself is not.
/// The validator refusal a failed filing carries, if any: the
/// rule id of the first error-severity finding in the filing's
/// report. The report is populated on the refusal path, so a
/// refusal on an error finding names its rule; any other failure
/// carries no rule, and the streak resets (fail-closed toward
/// retry, never escalation).
pub(crate) fn filing_refusal_rule(findings: &[geectl::validators::Finding]) -> Option<Box<str>> {
    findings
        .iter()
        .find(|finding| finding.severity == geectl::validators::Severity::Error)
        .map(|finding| finding.rule.into())
}

pub(crate) fn surface_filing_warnings<E>(
    findings: &[geectl::validators::Finding],
    payload: &SrPayload,
    result: &Result<Option<FiledRequest>, E>,
) -> Vec<String> {
    let lines = if result.is_ok() {
        filing_warning_lines(payload, findings)
    } else {
        Vec::new()
    };
    for line in &lines {
        eprintln!("{line}");
    }
    lines
}

/// Whether a listed RPM is an installed binary whose
/// metadata belongs on the ABI surface. Source RPMs —
/// `.src.rpm` and `.nosrc.rpm` alike — carry source
/// metadata, never an installed ABI, and a non-RPM listing
/// entry is no binary at all.
pub(crate) fn is_installed_binary_rpm(name: &str) -> bool {
    name.ends_with(".rpm") && !name.ends_with(".src.rpm") && !name.ends_with(".nosrc.rpm")
}

/// One architecture cell's binary listing, with confirmed
/// absence distinguished from unread evidence: a
/// `NotFound` listing is the package absent from that
/// cell (`None`); any other failed read stays an error,
/// so unread evidence never reads as absence.
pub(crate) fn binary_listing<T>(listing: Result<T, GeectlError>) -> Result<Option<T>, GeectlError> {
    match listing {
        Ok(binaries) => Ok(Some(binaries)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// How the per-cell listings of one `binary_abi` read
/// landed: confirmed-absent cells, present-but-empty cells
/// (zero installed binaries), and cells read in total.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BinaryAbiCellCounts {
    pub(crate) absent: usize,
    pub(crate) empty: usize,
    pub(crate) read: usize,
}

/// The surface one `binary_abi` read proves from its
/// per-cell listings: absent from every read cell is
/// `None` (a new package on the previous side, no surface
/// on the candidate side); absent from some cells is the
/// present cells' surface on both sides. On the previous
/// side (`requested` false) the package is not carried on
/// the absent arches, and the judge compares the arches
/// both sides carry. On the candidate side every requested
/// cell was judged settled-succeeded, so a missing or
/// empty cell is partial evidence — but the readable
/// cells' rows still stand: the worker names every settled
/// arch the surface lacks as Unknown beside the judged
/// surface, so a proven soname loss on a readable arch
/// dominates instead of the whole read collapsing to
/// Unknown. A cell whose listing is present but carries
/// zero installed binaries (an empty listing, or source
/// RPMs only) counts absent on the candidate side, the
/// same partial evidence as a `NotFound` listing; on the
/// previous side it is a present package with no binaries
/// to judge against — the empty surface, never `None`'s
/// new-package Pass.
pub(crate) fn binary_abi_surface(
    requested: bool,
    counts: BinaryAbiCellCounts,
    surface: Vec<BinaryAbi>,
) -> Option<Vec<BinaryAbi>> {
    let absent_cells = if requested {
        counts.absent + counts.empty
    } else {
        counts.absent
    };
    if absent_cells == counts.read {
        return None;
    }
    Some(surface)
}

/// The architecture cells one `binary_abi` read lists: the
/// caller's named cells in repository-definition order, or
/// every architecture the repository builds when unnamed.
/// A named arch the repository does not build is missing
/// evidence, never silently dropped — the settled cell the
/// caller judged has no listing to read.
pub(crate) fn binary_abi_arches(
    project: &str,
    repository: &str,
    repo_arch: &[String],
    requested: Option<&BTreeSet<String>>,
) -> Result<Vec<String>, GeectlError> {
    let Some(requested) = requested else {
        return Ok(repo_arch.to_vec());
    };
    if requested.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InternalError,
            format!("no architecture cells named to read in {project}/{repository}"),
        ));
    }
    for arch in requested {
        if !repo_arch.contains(arch) {
            return Err(GeectlError::new(
                ErrorKind::InternalError,
                format!("repository {repository} in {project} builds no {arch} cell to read"),
            ));
        }
    }
    Ok(repo_arch
        .iter()
        .filter(|arch| requested.contains(*arch))
        .cloned()
        .collect())
}

/// The most built RPM files one daemon rpmcrab leg
/// downloads across its judged cells. A package past the
/// bound reads UNJUDGED naming it, never a partial set.
pub(crate) const MAX_CANDIDATE_RPMS: usize = 4096;
/// The most listed bytes one daemon rpmcrab leg downloads
/// across its judged cells, verified per file against the
/// listing. The bound covers a large package's judged cell
/// set (debuginfo included, per architecture) while
/// keeping a runaway listing from filling the daemon disk.
/// The bound judges the listed sizes before any download
/// and each downloaded file is verified against its
/// listing, but the geectl download itself streams
/// unbounded: a body larger than the listing claims lands
/// on disk in full before the size check refuses it. The
/// bounded download is geectl#1475; this leg passes the
/// listed size once it lands.
pub(crate) const MAX_CANDIDATE_RPM_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// The judged candidate cells whose binaries the
/// duplicated-binaries leg reads, with whether the set is
/// complete: `(repository, arch, cell package)` per succeeded,
/// non-dirty judged cell (multibuild flavors as their own
/// cells), and false when a judged cell did not succeed —
/// locked included, its binaries are unread — or no judged
/// cell succeeded at all. The cell discipline is the build
/// leg's: devel judges the scope subset and skips off and
/// no-evidence repositories; maintenance judges the specified
/// repository only (every repository when it is unknown, the
/// fail-closed shape) and skips no repository state. A judged
/// excluded/disabled package status is not built there by
/// design and neither completes nor incompletes the set.
/// Foreign-project cells earn no credit. A skipped
/// repository row (disabled, broken or excluded repository
/// state, devel context) vanishes alone, but beside a
/// retained row of the same repository/arch/package — in
/// either order — it conflicts, the build waiter's
/// duplicate discipline: the succeeded row is not trusted
/// over contradictory evidence and the set is incomplete.
pub(crate) fn candidate_cells(
    results: &BuildResults,
    project: &str,
    package: &str,
    context: crate::scope::ValidationContext,
    specified_repository: Option<&str>,
) -> (Vec<(String, String, String)>, bool) {
    use crate::scope::{
        Scope, ValidationContext, flavor_suffix, is_off, repository_carries_no_evidence,
        repository_is_settled_evidence,
    };
    let scope = Scope::default();
    let mut cells = Vec::new();
    let mut complete = true;
    let mut any_succeeded = false;
    // Conflicting duplicate statuses for one cell identity read
    // as unknown evidence, never a coin flip: the cell is not
    // read and the set is incomplete.
    let mut seen: std::collections::BTreeMap<(String, String, String), (String, bool, String)> =
        std::collections::BTreeMap::new();
    let mut conflicted: BTreeSet<(String, String, String)> = BTreeSet::new();
    // Identities a skipped repository row named with no
    // retained row yet: alone it vanishes, but a retained
    // row of the same identity arriving later conflicts
    // with it instead of standing on the surviving half.
    let mut skipped: BTreeSet<(String, String, String)> = BTreeSet::new();
    for cell in &results.results {
        if cell.project != project {
            continue;
        }
        let in_scope = match context {
            ValidationContext::Devel => scope.judged(&cell.project, &cell.repository, &cell.arch),
            ValidationContext::Maintenance => {
                specified_repository.is_none_or(|specified| cell.repository == specified)
            }
        };
        if !in_scope {
            continue;
        }
        // A disabled/broken/excluded repository row is
        // skipped evidence, reconciled against retained
        // rows of the same identity before either is
        // trusted — never filtered away before the
        // duplicate check, which hid the conflict.
        if matches!(context, ValidationContext::Devel)
            && (is_off(&cell.code) || repository_carries_no_evidence(&cell.code))
        {
            for status in &cell.statuses {
                if flavor_suffix(&status.package, package).is_none() {
                    continue;
                }
                let key = (
                    cell.repository.clone(),
                    cell.arch.clone(),
                    status.package.clone(),
                );
                if seen.contains_key(&key) {
                    conflicted.insert(key.clone());
                    complete = false;
                }
                skipped.insert(key);
            }
            continue;
        }
        let mut matched = false;
        for status in &cell.statuses {
            if flavor_suffix(&status.package, package).is_none() {
                continue;
            }
            matched = true;
            let key = (
                cell.repository.clone(),
                cell.arch.clone(),
                status.package.clone(),
            );
            // Duplicate evidence must agree on the whole cell
            // state, not the status alone: a dirty or
            // unsettled-repository duplicate of a clean settled
            // cell is conflicting evidence, never first-wins.
            let evidence = (status.code.clone(), cell.dirty, cell.code.clone());
            if skipped.contains(&key) {
                conflicted.insert(key.clone());
                complete = false;
            }
            match seen.get(&key) {
                Some(previous) if *previous != evidence => {
                    conflicted.insert(key);
                    complete = false;
                    continue;
                }
                Some(_) => continue,
                None => {
                    seen.insert(key, evidence);
                }
            }
            match status.code.as_str() {
                // Only a settled, non-dirty excluded/disabled
                // status is by-design absence; a dirty or
                // unsettled-repository one is stale evidence
                // whose binaries are unread.
                "excluded" | "disabled"
                    if !cell.dirty && repository_is_settled_evidence(&cell.code) =>
                {
                    continue;
                }
                "succeeded" if !cell.dirty && repository_is_settled_evidence(&cell.code) => {
                    any_succeeded = true;
                    cells.push((
                        cell.repository.clone(),
                        cell.arch.clone(),
                        status.package.clone(),
                    ));
                }
                _ => complete = false,
            }
        }
        // A judged cell carrying no status for the package is
        // absent evidence, not by-design absence: its candidate
        // output is unread.
        if !matched {
            complete = false;
        }
    }
    cells.retain(|cell| !conflicted.contains(cell));
    if !any_succeeded {
        complete = false;
    }
    (cells, complete)
}

/// The freshcrab cell mappings as geectl's mapped-leaf
/// mappings, field for field: candidate repository and
/// arch, target project and repository, per cell.
fn geectl_mappings(
    mappings: &[crate::installcheck::RepoCellMapping],
) -> Vec<geectl::obs::RepoCellMapping> {
    mappings
        .iter()
        .map(|mapping| geectl::obs::RepoCellMapping {
            candidate_repository: mapping.candidate_repository.clone(),
            arch: mapping.arch.clone(),
            target_project: mapping.target_project.clone(),
            target_repository: mapping.target_repository.clone(),
        })
        .collect()
}

/// One geectl merged-repo cell as the installcheck judge's
/// snapshot cell: the source identity is the package the
/// candidate cells were read for, bound independently of
/// binary names; completeness and judged scope are geectl's
/// own verdicts on the read, carried whole.
pub(crate) fn repo_cell(
    cell: geectl::obs::MergedRepoCell,
    source_package: &str,
) -> crate::installcheck::RepoCell {
    crate::installcheck::RepoCell {
        project: cell.target_project,
        source_package: source_package.to_string(),
        repository: cell.repository,
        target_repository: cell.target_repository,
        arch: cell.arch,
        complete: cell.complete,
        judged: cell.judged,
        target_identity: Some(snapshot_identity(cell.target_identity)),
        candidate: cell.candidate.into_iter().map(binary_package).collect(),
        target: cell.target.into_iter().map(binary_package).collect(),
    }
}

/// One geectl candidate-only cell as the judge's cell: the
/// candidate binaries beside the target snapshot identity,
/// with no target binaries supplied. `complete` carries the
/// candidate leaf's guarantee — the candidate side fully
/// read and the identity whole — and the judge still
/// refuses the cell unless a cached index names that
/// identity, so completeness here never passes an unread
/// target.
pub(crate) fn candidate_repo_cell(
    cell: geectl::obs::CandidateRepoCell,
    source_package: &str,
) -> crate::installcheck::RepoCell {
    crate::installcheck::RepoCell {
        project: cell.target_project,
        source_package: source_package.to_string(),
        repository: cell.repository,
        target_repository: cell.target_repository,
        arch: cell.arch,
        complete: true,
        judged: cell.judged,
        target_identity: Some(snapshot_identity(cell.target_identity)),
        candidate: cell.candidate.into_iter().map(binary_package).collect(),
        target: Vec::new(),
    }
}

/// One geectl snapshot identity as the judge's cache key:
/// project, repository, arch and every serving source
/// with its repomd revision and verified primary/filelists
/// checksums, carried whole so a changed snapshot can
/// never judge against a stale cached index.
pub(crate) fn snapshot_identity(
    identity: geectl::obs::RepoSnapshotIdentity,
) -> crate::installcheck::SnapshotIdentity {
    crate::installcheck::SnapshotIdentity {
        project: identity.project,
        repository: identity.repository,
        arch: identity.arch,
        sources: identity
            .sources
            .into_iter()
            .map(|source| crate::installcheck::SnapshotSource {
                url: source.url,
                arch: source.arch,
                archfilter: source.archfilter,
                repomd_revision: source.repomd_revision,
                primary_checksum: crate::installcheck::SnapshotChecksum {
                    algorithm: source.primary_checksum.algorithm,
                    value: source.primary_checksum.value,
                },
                filelists_checksum: crate::installcheck::SnapshotChecksum {
                    algorithm: source.filelists_checksum.algorithm,
                    value: source.filelists_checksum.value,
                },
            })
            .collect(),
    }
}

pub(crate) fn binary_package(
    binary: geectl::obs::RepoBinary,
) -> crate::installcheck::BinaryPackage {
    crate::installcheck::BinaryPackage {
        name: binary.name,
        arch: binary.arch,
        evr: binary.evr,
        source: binary
            .source
            .map(|source| crate::installcheck::SourceIdentity {
                name: source.name,
                version: Some(source.version),
                release: Some(source.release),
            }),
        provides: binary.provides,
        requires: binary.requires,
        conflicts: binary.conflicts,
        obsoletes: binary.obsoletes,
        files: binary.files.into_iter().map(package_file).collect(),
    }
}

pub(crate) fn package_file(file: geectl::obs::RepoFile) -> crate::installcheck::PackageFile {
    crate::installcheck::PackageFile {
        path: file.path,
        // Kind metadata the source does not report reads as
        // a regular owned file: an unknown kind never earns
        // the shared-directory exemption.
        is_dir: file.is_dir.unwrap_or(false),
        ghost: file.ghost.unwrap_or(false),
        digest: file.digest,
        link_target: file.link_target,
        mode: file.mode,
        owner: file.owner,
    }
}

impl ObsGateway for GeectlObsGateway<'_> {
    fn for_instance(&self, instance: &str) -> Result<&dyn ObsGateway, GeectlError> {
        // A view answers for the instance it was resolved for:
        // the worker it was resolved for selects its client from
        // this, never from the raw entry label — so a view asked
        // about its own alias answers itself, from the same
        // stamped resolution `resolve_instance` answers with.
        // Any other named alias has no client here, so it errors
        // instead of silently filing through the wrong instance.
        if let Some(resolved) = &self.resolved {
            if view_answers_label(resolved, instance) {
                return Ok(self);
            }
            return Err(no_obs_client_error(instance));
        }
        if self.by_instance.is_empty() {
            // One client only: explicitly default work routes to
            // it, as does a label naming the default alias — the
            // single client IS the default client. Any other named
            // alias has no client here, so it errors instead of
            // silently filing through the default.
            if instance.is_empty()
                || instance == "default"
                || Some(instance) == self.default_alias.as_deref()
            {
                return Ok(self);
            }
            return Err(no_obs_client_error(instance));
        }
        if instance.is_empty() {
            // Explicitly default work: the default view when one
            // exists, else the gateway's own (default) client —
            // a default with only legacy credentials has no view
            // of its own, and its routine work must not strand.
            if let Some(alias) = &self.default_alias
                && let Some(view) = self.by_instance.get(alias)
            {
                return Ok(view);
            }
            return Ok(self);
        }
        match self.by_instance.get(instance) {
            Some(view) => Ok(view),
            // A label naming the default alias is explicitly
            // default work too: it takes the default client when
            // no view exists for it.
            None if Some(instance) == self.default_alias.as_deref() => Ok(self),
            None => Err(no_obs_client_error(instance)),
        }
    }
    fn resolve_instance(&self, instance: &str) -> Result<ResolvedInstance, GeectlError> {
        // A view answers with the instance it was resolved for:
        // the worker it was resolved for selects its URL and
        // credentials from this, never from the raw entry label.
        // Only for its own alias (plus empty/`default` when it
        // is the default instance): any other label is a
        // misroute and errors, never the stamped resolution.
        if let Some(resolved) = &self.resolved {
            if view_answers_label(resolved, instance) {
                return Ok(resolved.clone());
            }
            return Err(no_obs_client_error(instance));
        }
        // The root gateway: the same routing as `for_instance`,
        // answered as data. The default alias is the filing
        // alias when one is known, else the synthesized
        // `default`; `default_resolved` preserves whether that
        // alias was actually configured. A view's stamped
        // resolution is returned as stamped, so its configured
        // flag and URL travel with the alias.
        if self.by_instance.is_empty() {
            // One client only: it IS the default client.
            if instance.is_empty()
                || instance == "default"
                || Some(instance) == self.default_alias.as_deref()
            {
                return Ok(self.default_resolved(self.root_url()));
            }
            return Err(no_obs_client_error(instance));
        }
        if instance.is_empty() {
            // Explicitly default work: the filing alias's view
            // when one exists, else the gateway's own (default)
            // client.
            if let Some(alias) = &self.default_alias
                && let Some(view) = self.by_instance.get(alias)
                && let Some(resolved) = &view.resolved
            {
                return Ok(resolved.clone());
            }
            return Ok(self.default_resolved(self.root_url()));
        }
        if let Some(view) = self.by_instance.get(instance)
            && let Some(resolved) = &view.resolved
        {
            return Ok(resolved.clone());
        }
        // A label naming the default alias is explicitly default
        // work too: it takes the default client when no view
        // exists for it.
        if Some(instance) == self.default_alias.as_deref() {
            return Ok(self.default_resolved(self.root_url()));
        }
        Err(no_obs_client_error(instance))
    }
    fn acting_login(&self) -> Option<String> {
        self.obs.credentials().username().map(str::to_string)
    }
    fn gitea_endpoint(&self) -> Option<ScmsyncEndpoint> {
        self.gitea.map(|gitea| scmsync_endpoint(gitea.base_url()))
    }
    fn branch_subproject_packages(
        &self,
        project: &str,
    ) -> Result<Option<Vec<String>>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // The credentialed route reads the subproject as its owner
            // sees it: the public listing 404s on a project that exists
            // but is not publicly visible, which would read as
            // unoccupied.
            match self.obs.list_packages(project) {
                Ok(packages) => Ok(Some(packages)),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        })
    }
    fn devel_project(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // geectl returns the record; the gateway's contract is the pair.
            self.obs
                .devel_project(project, package)
                .map(|record| record.map(|r| (r.project, r.package)))
        })
    }

    fn factory_packages_for_devel(
        &self,
        devel_project: &str,
        devel_package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // geectl searches every project; only the Factory matches
            // name this source's Factory packages (see `devel_packages`
            // in geectl for the same filter).
            let mut names: Vec<String> = self
                .obs
                .search_packages_by_devel_package(devel_project, devel_package)?
                .into_iter()
                .filter(|match_| match_.project.as_str() == crate::factory::FACTORY_PROJECT)
                .map(|match_| match_.name)
                .collect();
            names.sort();
            names.dedup();
            Ok(names)
        })
    }

    fn resolve_changelog_target_server(
        &self,
        own: &str,
        package: &str,
        devel: Option<(&str, &str)>,
    ) -> Result<Option<(String, String)>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // The gateway's contract is the borrowed pair; geectl's fn
            // takes the owned pair.
            geectl::changelog::target::resolve_changelog_target_server(
                self.obs.as_obs(),
                own,
                package,
                devel.map(|(project, package)| (project.to_string(), package.to_string())),
            )
        })
    }

    fn binary_abi(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arches: Option<&BTreeSet<String>>,
    ) -> Result<Option<Vec<BinaryAbi>>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let repositories = self.obs.list_repositories(project)?;
            // The judged repository is the caller's credited
            // cell, verified to exist: a missing repository is
            // missing evidence, never a guessed first entry.
            let repo = repositories
                .iter()
                .find(|repo| repo.name == repository)
                .ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("project {project} carries no repository {repository}"),
                    )
                })?;
            if repo.arch.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    format!("repository {repository} in {project} builds for no architecture"),
                ));
            }
            let requested = arches.is_some();
            let read_arches = binary_abi_arches(project, repository, &repo.arch, arches)?;
            let mut surface: Vec<BinaryAbi> = Vec::new();
            let mut absent_cells = 0usize;
            let mut empty_cells = 0usize;
            'cells: for arch in &read_arches {
                // Confirmed absence from this cell is
                // counted and distinguished below. An unread
                // cell on the candidate side counts absent
                // the same way: the readable cells' surface
                // stands and the worker names this arch
                // partial, so a proven loss elsewhere is
                // not discarded with it. On the previous
                // side an unread cell stays an error — a
                // partial previous surface could prove a
                // loss the unread arch never made. An auth
                // failure propagates on either side.
                let binaries = match binary_listing(self.obs.list_binaries(
                    project,
                    Some(package),
                    repository,
                    arch,
                )) {
                    Ok(Some(binaries)) => binaries,
                    Ok(None) => {
                        absent_cells += 1;
                        continue;
                    }
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    Err(_) if requested => {
                        absent_cells += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                let installed: Vec<_> = binaries
                    .iter()
                    .filter(|binary| is_installed_binary_rpm(&binary.name))
                    .collect();
                if installed.is_empty() {
                    // Present listing, zero installed
                    // binaries (empty, or source RPMs
                    // only): counted apart from confirmed
                    // absence, judged in `binary_abi_surface`.
                    empty_cells += 1;
                }
                for binary in installed {
                    // A fileinfo read that fails (or names
                    // no package) on the candidate side
                    // unreads the whole arch cell: its rows
                    // leave the surface and the cell counts
                    // absent, so the worker names the arch
                    // partial beside the readable arches
                    // instead of the read discarding them.
                    // Keeping the arch's other rows would
                    // hide the gap — no missing-arch signal
                    // would stand. Previous side and auth
                    // failures stay errors, as above.
                    let info = match self.obs.fileinfo(
                        project,
                        package,
                        repository,
                        arch,
                        &binary.name,
                        false,
                    ) {
                        Ok(info) => info,
                        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                        Err(_) if requested => {
                            surface.retain(|row| row.arch != *arch);
                            absent_cells += 1;
                            continue 'cells;
                        }
                        Err(e) => return Err(e),
                    };
                    let Some(name) = info.name else {
                        if requested {
                            surface.retain(|row| row.arch != *arch);
                            absent_cells += 1;
                            continue 'cells;
                        }
                        return Err(GeectlError::new(
                            ErrorKind::InternalError,
                            format!("fileinfo for {} carries no package name", binary.name),
                        ));
                    };
                    let evr = match (&info.version, &info.release) {
                        (Some(version), Some(release)) => Some(match info.epoch {
                            Some(epoch) if epoch > 0 => format!("{epoch}:{version}-{release}"),
                            _ => format!("{version}-{release}"),
                        }),
                        _ => None,
                    };
                    surface.push(BinaryAbi {
                        name,
                        filename: binary.name.clone(),
                        sonames: info
                            .provides
                            .iter()
                            .filter_map(|provide| judged_soname(provide))
                            .collect(),
                        obsoletes: info.obsoletes.clone(),
                        evr,
                        arch: arch.clone(),
                    });
                }
            }
            Ok(binary_abi_surface(
                requested,
                BinaryAbiCellCounts {
                    absent: absent_cells,
                    empty: empty_cells,
                    read: read_arches.len(),
                },
                surface,
            ))
        })
    }

    fn binary_symbols(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        binaries: &[BinaryAbi],
        download_budget_bytes: usize,
        extracted_budget_bytes: u64,
    ) -> Result<SymbolSurface, GeectlError> {
        let mut surface = SymbolSurface {
            binaries: binaries.len(),
            ..SymbolSurface::default()
        };
        for binary in binaries {
            if surface.arches.len() >= MAX_TOTAL_ENTRIES && !surface.arches.contains(&binary.arch) {
                surface.bound_exceeded = true;
                break;
            }
            surface.arches.insert(binary.arch.clone());
        }
        // Only binaries providing judged sonames are
        // downloaded, and never the non-ABI siblings: their
        // soname provides are not runtime surface. Judged
        // keys and canonical sets are retained bounded
        // before expansion, however much metadata is
        // claimed.
        let judged: Vec<&BinaryAbi> = binaries
            .iter()
            .filter(|binary| !binary.sonames.is_empty() && !is_non_abi_binary(&binary.name))
            .collect();
        let canonical_of =
            |binary: &BinaryAbi| canonical_sonames_bounded(&binary.sonames, MAX_TOTAL_ENTRIES);
        for binary in &judged {
            let (canonical, overflow) = canonical_of(binary);
            surface.add_judged_keys(&binary.arch, &canonical, overflow);
            if surface.bound_exceeded {
                break;
            }
        }
        if judged.len() > MAX_SYMBOL_BINARIES {
            // Nothing downloads; every judged binary is
            // unjudged, scoped per soname so the shared
            // previous surface pollutes no spelling
            // retaining none of them. Reasons are bounded
            // before expansion: past the retained bound the
            // scoped summary carries the rest.
            let reason = format!(
                "{} soname-providing binaries in {project}/{repository}, over the {MAX_SYMBOL_BINARIES}-binary symbol bound",
                judged.len()
            );
            for binary in &judged {
                let (canonical, overflow) = canonical_of(binary);
                surface.add_scoped_unjudgeable(&binary.arch, &canonical, overflow, &reason);
                if surface.bound_exceeded {
                    break;
                }
            }
            surface.bound_metadata();
            return Ok(surface);
        }
        for (index, binary) in judged.iter().enumerate() {
            let binary = *binary;
            if surface.bound_exceeded {
                // The aggregate symbol bound already
                // unjudges the comparison; further downloads
                // cannot change the outcome.
                break;
            }
            if surface.downloaded_bytes >= download_budget_bytes
                || surface.extracted_bytes >= extracted_budget_bytes
            {
                // Every remaining binary is unjudged, scoped
                // per judged soname, bounded before
                // expansion like the worker byte bound.
                for remaining in &judged[index..] {
                    let (canonical, overflow) = canonical_of(remaining);
                    surface.add_scoped_unjudgeable(
                        &remaining.arch,
                        &canonical,
                        overflow,
                        &format!(
                            "abi-symbols leg download/extracted byte bound spent before {} ({}) in {project}/{repository}",
                            remaining.name, remaining.arch
                        ),
                    );
                    if surface.bound_exceeded {
                        break;
                    }
                }
                break;
            }
            // Each download presents the credential through
            // the guarded wrapper, like every gateway read:
            // an auth failure propagates and stops the run,
            // any other failure unjudges this binary alone.
            let bytes = match crate::error::guarded_geectl(|| {
                self.obs.download_binary(
                    project,
                    package,
                    repository,
                    &binary.arch,
                    &binary.filename,
                )
            }) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                Err(e) => {
                    // Scope the failure per canonical soname
                    // the binary provides, so a comparison
                    // retaining only some of them (another
                    // credited spelling's retained set in the
                    // shared previous surface) reads it for
                    // its retained sonames alone.
                    let (canonical, overflow) = canonical_of(binary);
                    surface.add_scoped_unjudgeable(
                        &binary.arch,
                        &canonical,
                        overflow,
                        &format!("{} ({}) RPM download failed: {e}", binary.name, binary.arch),
                    );
                    continue;
                }
            };
            surface.downloaded_bytes += bytes.len();
            let (entries, reasons, extracted) =
                symbols_from_rpm(&bytes, &binary.sonames, &binary.arch, &binary.name);
            surface.absorb(SymbolSurface {
                entries,
                unjudgeable: reasons,
                extracted_bytes: extracted,
                ..SymbolSurface::default()
            });
        }
        surface.bound_metadata();
        Ok(surface)
    }

    fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError> {
        crate::error::guarded_geectl(|| {
            self.obs.results(
                project,
                &ResultsQuery {
                    package: Some(package.to_string()),
                    multibuild: true,
                    ..ResultsQuery::default()
                },
            )
        })
    }

    fn build_dependencies(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: Option<&str>,
    ) -> Result<Vec<PackageDeps>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.dependson(project, repository, arch, package))
    }

    fn candidate_binaries(
        &self,
        project: &str,
        package: &str,
        context: crate::scope::ValidationContext,
        specified_repository: Option<&str>,
    ) -> Result<CandidateBinaries, GeectlError> {
        crate::error::guarded_geectl(|| {
            let results = self.obs.results(
                project,
                &ResultsQuery {
                    package: Some(package.to_string()),
                    multibuild: true,
                    ..ResultsQuery::default()
                },
            )?;
            let (cells, mut complete) =
                candidate_cells(&results, project, package, context, specified_repository);
            let mut binaries = BTreeSet::new();
            for (repository, arch, cell_package) in cells {
                // A cell whose listing cannot be read
                // incompletes the set; it never discards
                // the readable cells beside it — a
                // duplicate proven on those still fails,
                // and only the unproven remainder reads
                // Unknown. An auth failure propagates: the
                // run stops instead of judging on partial
                // evidence under a rejected credential.
                let files =
                    match self
                        .obs
                        .list_binaries(project, Some(&cell_package), &repository, &arch)
                    {
                        Ok(files) => files,
                        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                        Err(_) => {
                            complete = false;
                            continue;
                        }
                    };
                // A succeeded cell yielding no installable RPM
                // is absent candidate evidence, not an empty
                // output to pass over.
                let mut cell_binaries = 0usize;
                for file in files {
                    if !is_installed_binary_rpm(&file.name) {
                        continue;
                    }
                    match parse_rpm_file_name(&file.name) {
                        Some(binary) => {
                            cell_binaries += 1;
                            binaries.insert(binary);
                        }
                        None => complete = false,
                    }
                }
                if cell_binaries == 0 {
                    complete = false;
                }
            }
            Ok(CandidateBinaries {
                binaries: binaries.into_iter().collect(),
                complete,
            })
        })
    }

    fn candidate_rpms(
        &self,
        project: &str,
        package: &str,
        context: crate::scope::ValidationContext,
        specified_repository: Option<&str>,
        dest_dir: &std::path::Path,
    ) -> Result<CandidateRpms, GeectlError> {
        crate::error::guarded_geectl(|| {
            let incomplete = |reason: String| CandidateRpms {
                files: Vec::new(),
                complete: false,
                incomplete_reason: Some(reason),
            };
            let results = self.obs.results(
                project,
                &ResultsQuery {
                    package: Some(package.to_string()),
                    multibuild: true,
                    ..ResultsQuery::default()
                },
            )?;
            let (cells, complete) =
                candidate_cells(&results, project, package, context, specified_repository);
            if !complete || cells.is_empty() {
                return Ok(incomplete(format!(
                    "judged build cells for {package} in {project} are not all settled succeeded, so the built RPM set is incomplete"
                )));
            }
            // List and validate every cell before downloading
            // any: an unread cell, an empty cell, an unsafe or
            // duplicate name, a missing size, or a set over
            // bound refuses the whole set, never a partial
            // download under a proven label.
            let mut planned: Vec<(String, String, String, String, u64)> = Vec::new();
            let mut total_bytes = 0u64;
            for (repository, arch, cell_package) in &cells {
                let files = match self.obs.list_binaries(
                    project,
                    Some(cell_package),
                    repository,
                    arch,
                ) {
                    Ok(files) => files,
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    Err(e) => {
                        return Ok(incomplete(format!(
                            "built RPM listing for {cell_package} in {project} {repository}/{arch} could not be read ({e})"
                        )));
                    }
                };
                let mut cell_rpms = 0usize;
                for file in files {
                    if !file.name.ends_with(".rpm") {
                        continue;
                    }
                    if !geectl::download::is_safe_download_name(&file.name) {
                        return Ok(incomplete(format!(
                            "binary name {:?} in {project} {repository}/{arch} is not a safe download name; refusing",
                            file.name
                        )));
                    }
                    if planned.iter().any(|(repo, cell_arch, cell_pkg, name, _)| {
                        repo == repository
                            && cell_arch == arch
                            && cell_pkg == cell_package
                            && name == &file.name
                    }) {
                        return Ok(incomplete(format!(
                            "binary name {:?} is listed twice in {project} {repository}/{arch}; refusing",
                            file.name
                        )));
                    }
                    let Some(size) = file.size else {
                        return Ok(incomplete(format!(
                            "binary {:?} in {project} {repository}/{arch} carries no listed size to verify the download against",
                            file.name
                        )));
                    };
                    total_bytes = total_bytes.saturating_add(size);
                    if planned.len() >= MAX_CANDIDATE_RPMS || total_bytes > MAX_CANDIDATE_RPM_BYTES
                    {
                        return Ok(incomplete(format!(
                            "built RPM set for {package} in {project} exceeds the daemon download bound ({MAX_CANDIDATE_RPMS} files, {MAX_CANDIDATE_RPM_BYTES} bytes)"
                        )));
                    }
                    cell_rpms += 1;
                    planned.push((
                        repository.clone(),
                        arch.clone(),
                        cell_package.clone(),
                        file.name,
                        size,
                    ));
                }
                if cell_rpms == 0 {
                    return Ok(incomplete(format!(
                        "judged cell {repository}/{arch} for {cell_package} in {project} lists no built RPMs"
                    )));
                }
            }
            // Download into one subdirectory per cell, in
            // cell order, verifying each file against its
            // listed size and digesting the bytes the leg
            // will judge.
            let mut downloaded: Vec<CandidateRpm> = Vec::new();
            let mut cell_index = 0usize;
            let mut current_cell: Option<(&str, &str, &str)> = None;
            for (repository, arch, cell_package, name, size) in &planned {
                let cell = (repository.as_str(), arch.as_str(), cell_package.as_str());
                if current_cell != Some(cell) {
                    if current_cell.is_some() {
                        cell_index += 1;
                    }
                    current_cell = Some(cell);
                }
                let cell_dir = dest_dir.join(format!("cell-{cell_index}"));
                if let Err(e) = std::fs::create_dir_all(&cell_dir) {
                    return Ok(CandidateRpms {
                        files: downloaded,
                        complete: false,
                        incomplete_reason: Some(format!(
                            "cannot stage built RPMs for {package} in {project}: {e}"
                        )),
                    });
                }
                let dest = cell_dir.join(name);
                match self.obs.download_binary_to_file(
                    project,
                    cell_package,
                    repository,
                    arch,
                    name,
                    &dest,
                ) {
                    Ok(bytes) if bytes == *size => {}
                    Ok(bytes) => {
                        return Ok(CandidateRpms {
                            files: downloaded,
                            complete: false,
                            incomplete_reason: Some(format!(
                                "downloaded RPM {name} from {project} {repository}/{arch} is {bytes} bytes, listing reported {size}"
                            )),
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    Err(e) => {
                        return Ok(CandidateRpms {
                            files: downloaded,
                            complete: false,
                            incomplete_reason: Some(format!(
                                "built RPM {name} from {project} {repository}/{arch} could not be downloaded ({e})"
                            )),
                        });
                    }
                }
                let (sha256, staged_size) = match crate::gates::sha256_file(&dest) {
                    Ok(digest) => digest,
                    Err(e) => {
                        return Ok(CandidateRpms {
                            files: downloaded,
                            complete: false,
                            incomplete_reason: Some(format!(
                                "cannot read downloaded RPM {name} from {project} {repository}/{arch}: {e}"
                            )),
                        });
                    }
                };
                if staged_size != *size {
                    return Ok(CandidateRpms {
                        files: downloaded,
                        complete: false,
                        incomplete_reason: Some(format!(
                            "downloaded RPM {name} from {project} {repository}/{arch} is {staged_size} bytes on disk, listing reported {size}"
                        )),
                    });
                }
                downloaded.push(CandidateRpm {
                    repository: repository.clone(),
                    arch: arch.clone(),
                    package: cell_package.clone(),
                    name: name.clone(),
                    path: dest,
                    sha256,
                    size: *size,
                });
            }
            Ok(CandidateRpms {
                files: downloaded,
                complete: true,
                incomplete_reason: None,
            })
        })
    }

    fn published_binary_sources(
        &self,
        project: &str,
        repository: &str,
        binary: &str,
    ) -> Result<(Vec<PublishedBinaryRow>, bool), GeectlError> {
        crate::error::guarded_geectl(|| {
            let search = self
                .obs
                .search_published_binaries_checked(project, repository, binary)?;
            Ok((
                search
                    .binaries
                    .into_iter()
                    .map(|row| PublishedBinaryRow {
                        name: row.name,
                        arch: row.arch,
                        source: row.package,
                    })
                    .collect(),
                !search.incomplete,
            ))
        })
    }

    fn dropped_name_rdeps(
        &self,
        projects: &[String],
        submitted: &str,
        dropped_per_project: &[Vec<String>],
    ) -> Result<CheckOutcome, GeectlError> {
        crate::rdeps::dropped_names_outcome(self.obs, projects, submitted, dropped_per_project)
    }

    fn merged_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        mappings: &[crate::installcheck::RepoCellMapping],
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError> {
        let mappings = geectl_mappings(mappings);
        crate::error::guarded_geectl(|| {
            Ok(self
                .obs
                .merged_repo_cells_mapped(candidate_project, package, &mappings)?
                .into_iter()
                .map(|cell| repo_cell(cell, package))
                .collect())
        })
    }

    fn candidate_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        mappings: &[crate::installcheck::RepoCellMapping],
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError> {
        let mappings = geectl_mappings(mappings);
        crate::error::guarded_geectl(|| {
            Ok(self
                .obs
                .candidate_repo_cells_mapped(candidate_project, package, &mappings)?
                .into_iter()
                .map(|cell| candidate_repo_cell(cell, package))
                .collect())
        })
    }

    fn devel_version(&self, package: &str) -> Result<Option<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.devel_version(package))
    }

    fn has_open_sr(&self, package: &str) -> Result<bool, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.has_open_sr(package))
    }

    fn owners(&self, project: &str, package: &str) -> Result<Vec<Owner>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.owners(project, package))
    }

    fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.group_members(group))
    }

    fn person(&self, login: &str) -> Result<Person, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.whois(login))
    }

    fn reviewer_role(&self, project: &str, package: &str) -> Result<ReviewerRole, GeectlError> {
        crate::error::guarded_geectl(|| {
            let project_meta = self.obs.project_meta(project)?;
            let package_meta = match self.obs.package_meta(project, package) {
                Ok(meta) => Some(meta),
                Err(e) if e.kind() == ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            let has_reviewer =
                |roles: &[NamedRole]| roles.iter().any(|role| role.role == "reviewer");
            if let Some(meta) = &package_meta {
                if has_reviewer(&meta.persons) {
                    return Ok(ReviewerRole::Package);
                }
                if has_reviewer(&meta.groups) {
                    return Ok(ReviewerRole::Group);
                }
            }
            if has_reviewer(&project_meta.persons) {
                return Ok(ReviewerRole::Project);
            }
            if has_reviewer(&project_meta.groups) {
                return Ok(ReviewerRole::Group);
            }
            Ok(ReviewerRole::None)
        })
    }

    fn package_scmsync(&self, project: &str, package: &str) -> Result<Option<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.package_scmsync(None, project, package))
    }

    fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
            gitea.maintainership(owner, repo)
        })
    }

    fn workflow_reviewers(&self, owner: &str, repo: &str) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
            match gitea.raw_file(owner, repo, "workflow.config", None) {
                Ok(body) => parse_workflow_reviewers(&body),
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    // A 404 names either a missing file or a missing or
                    // private repo: verify the repo exists before
                    // reading "no workflow reviewers" — the empty set
                    // falls back to the OBS role, which can bypass
                    // ScmsyncWorkflow blocking. A missing or private
                    // repo is an error, never an empty set.
                    match gitea.repo_get(owner, repo) {
                        Ok(_) => Ok(Vec::new()),
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            }
        })
    }

    fn show_request(&self, id: &str) -> Result<Request, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.show_request(id))
    }

    fn open_requests_for_package(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.open_requests_for_package(project, package))
    }

    fn search_requests(&self, search: &RequestSearch) -> Result<Vec<Request>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.search_requests(search))
    }

    fn source_revision_carries_current(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<bool, GeectlError> {
        crate::error::guarded_geectl(|| {
            self.obs
                .source_revision_carries_current(project, package, rev)
        })
    }

    fn package_log(&self, project: &str, package: &str) -> Result<Vec<HistoryEntry>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.package_log(project, package, None, None))
    }

    fn source_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<RevisionSpec>,
    ) -> Result<String, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.cat(project, package, file, rev))
    }
    fn source_file_bytes(
        &self,
        project: &str,
        package: &str,
        file: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        crate::error::guarded_geectl(|| {
            self.obs
                .cat_bytes_capped(project, package, file, None, max_bytes)
        })
    }
    fn gitea_blob_bytes(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let Some(gitea) = self.gitea else {
                return Err(missing_gitea_arm());
            };
            gitea.repo_blob_capped(owner, repo, sha, max_bytes)
        })
    }
    fn display_listing(
        &self,
        project: &str,
        package: &str,
    ) -> Option<geectl::obs::DirectoryListing> {
        // Authenticated listing: refused without presenting
        // once a rejection is noted, and a rejection here is
        // noted instead of swallowed into None. The anonymous
        // public read below is not guarded.
        if crate::error::auth_rejection_noted() {
            return None;
        }
        crate::error::guarded_geectl(|| self.obs.list_files(project, package, None, false)).ok()
    }
    fn public_display_bytes(&self, file: &PublicDisplayFile) -> Option<Vec<u8>> {
        use geectl::http::{HttpClient, Timeout, UreqClient};
        use std::time::Duration;

        self.display_client
            .get_or_init(|| {
                let timeout = Timeout::new(
                    Duration::from_secs(2),
                    Duration::from_secs(3),
                    Duration::from_secs(5),
                )
                .ok()?;
                UreqClient::new(timeout).ok()
            })
            .as_ref()?
            .get_bytes_with_headers(
                file.url(),
                &geectl::auth::Credentials::None,
                &[],
                file.limit(),
            )
            .ok()
    }

    fn source_files(
        &self,
        project: &str,
        package: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        crate::error::guarded_geectl(|| self.list_source_files(project, package, None))
    }

    fn source_files_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        crate::error::guarded_geectl(|| self.list_source_files(project, package, Some(rev)))
    }

    fn source_tree(&self, project: &str, package: &str) -> Result<SourceTree, GeectlError> {
        crate::error::guarded_geectl(|| self.list_source_tree(project, package, None))
    }

    fn source_tree_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<SourceTree, GeectlError> {
        crate::error::guarded_geectl(|| self.list_source_tree(project, package, Some(rev)))
    }

    fn maintained_instances(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.maintained_instances(package, options))
    }

    fn sle_membership_kind(
        &self,
        target_project: &str,
        package: &str,
    ) -> Result<SleMembershipKind, GeectlError> {
        Ok(crate::error::guarded_geectl(|| self.obs.sle_membership(target_project, package))?.kind)
    }

    fn project_update_project(&self, project: &str) -> Result<Option<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.project_update_project(project))
    }

    fn factory_devel_membership_allows(&self, source_project: &str) -> Result<bool, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.factory_devel_membership_allows(source_project))
    }

    fn file_submit(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, FilingError> {
        self.file_with_scoped_downgrade_waiver(payload, dry_run, |filing| filing.file(payload))
    }

    fn file_forward(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, FilingError> {
        // The forward entry point, not the plain submit: its
        // supersede is scoped to the payload's hop, and a
        // foreign open forward for the same hop is refused
        // live, naming the open request. The scoped-waiver
        // and dry-run handling are the same.
        self.file_with_scoped_downgrade_waiver(payload, dry_run, |filing| {
            filing.file_forward(payload)
        })
    }

    fn file_create_request(
        &self,
        payload: &CreateRequestPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, FilingError> {
        guarded_filing(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SrFiling::new(
                self.obs.as_obs(),
                &geectl_dry,
                geectl::validators::ValidatorRegistry::new(),
            );
            let result = filing.file_create_request(payload);
            let findings = filing.validator_report().findings;
            dry_run.merge_plan(&geectl_dry.plan());
            match result {
                Ok(outcome) => Ok(outcome.id.map(|id| FiledRequest {
                    id,
                    superseded: outcome.superseded,
                    no_recorded_devel: outcome.no_recorded_devel.into_iter().next(),
                    freshness: outcome
                        .freshness
                        .into_iter()
                        .next()
                        .unwrap_or(geectl::obs::FreshnessOutcome::SkippedNoClient),
                })),
                Err(error) => Err(FilingError::refusal(
                    error.clone(),
                    filing_refusal_rule_for(&error, &findings),
                )),
            }
        })
    }

    fn file_maintenance_update(
        &self,
        target: &MaintenanceTarget,
        dry_run: &DryRun,
    ) -> Result<Option<Submitted>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // The Gitea arm needs a Gitea client on the gateway; refuse
            // locally with the shared missing-arm wording instead of
            // letting geectl refuse with its own message, which the
            // worker fail-closed branches would not recognise as the
            // missing arm. The OBS arm files without one (the dry-run
            // test below files an incident with no client wired).
            if matches!(target, MaintenanceTarget::Gitea { .. }) {
                self.gitea.ok_or_else(missing_gitea_arm)?;
            }
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SshPullRequestClient::new(Some(self.obs), self.gitea);
            let result = filing.submit_maintenance(target, &geectl_dry);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }

    fn maintenance_pool(
        &self,
        package: &str,
        release: &str,
    ) -> Result<PoolResolution, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
            gitea.pool_resolve(package, release)
        })
    }

    fn gitea_login(&self) -> Result<String, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
            Ok(gitea.whoami()?.login)
        })
    }

    fn gitea_branch_files(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        // The one branch read: files and head validation are
        // shared with `gitea_branch_tree`, so a head that
        // reader rejects never slips through here.
        Ok(self.gitea_branch_tree(owner, repo, branch)?.files)
    }

    fn gitea_branch_tree(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<GiteaBranchTree, GeectlError> {
        crate::error::guarded_geectl(|| {
            let Some(gitea) = self.gitea else {
                return Err(missing_gitea_arm());
            };
            let head = gitea.branch_head(owner, repo, branch)?;
            if !is_commit_sha(&head) {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the fork branch {owner}/{repo}@{branch} head {head:?} is not a commit SHA to pin"
                    ),
                ));
            }
            let tree = gitea.repo_tree_complete(owner, repo, &head, true)?;
            Ok(GiteaBranchTree {
                head_sha: head,
                files: tree
                    .entries
                    .into_iter()
                    .filter(|entry| entry.entry_type == "blob")
                    .map(|entry| (entry.path, entry.sha))
                    .collect(),
            })
        })
    }

    fn gitea_file(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        path: &str,
    ) -> Result<String, GeectlError> {
        crate::error::guarded_geectl(|| {
            let Some(gitea) = self.gitea else {
                return Err(missing_gitea_arm());
            };
            gitea.raw_file(owner, repo, path, Some(branch))
        })
    }

    fn maintenance_branch(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<MaintenanceBranchResult>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let result = self.obs.maintenance_branch(package, options, &geectl_dry);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }

    fn maintenance_branch_gitea(
        &self,
        package: &str,
        release: &str,
        options: &GiteaMaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaMaintenanceBranchResult>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let result =
                gitea.maintenance_branch(self.obs.as_obs(), package, release, options, &geectl_dry);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }

    fn list_repositories(&self, project: &str) -> Result<Vec<Repository>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.list_repositories(project))
    }

    fn add_repository(
        &self,
        project: &str,
        repository: &Repository,
        dry_run: &DryRun,
    ) -> Result<AddRepositoryOutcome, GeectlError> {
        crate::error::guarded_geectl(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let outcome = self
                .obs
                .add_repository(project, repository, false, &geectl_dry);
            dry_run.merge_plan(&geectl_dry.plan());
            outcome
        })
    }

    fn file_change_devel(
        &self,
        payload: &ChangeDevelPayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SrFiling::new(
                self.obs.as_obs(),
                &geectl_dry,
                geectl::validators::ValidatorRegistry::new(),
            );
            let result = filing.file_change_devel(payload);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }

    fn file_delete_request(
        &self,
        payload: &DeletePayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        match payload.target() {
            geectl::obs::DeleteTarget::Package(package) => {
                match crate::rdeps::delete_rdeps_outcome(
                    self.obs,
                    payload.target_project(),
                    package,
                )? {
                    crate::rdeps::DeleteRdepsOutcome::Clear => {}
                    // A proven dependent is a policy refusal;
                    // unavailable evidence is not — the kinds
                    // keep them apart for the caller, and both
                    // block filing.
                    crate::rdeps::DeleteRdepsOutcome::Dependent { reason } => {
                        return Err(GeectlError::new(
                            ErrorKind::ValidationFailed,
                            format!(
                                "refusing to file delete request for {}/{package}: {reason}",
                                payload.target_project()
                            ),
                        ));
                    }
                    crate::rdeps::DeleteRdepsOutcome::Unknown { reason } => {
                        return Err(GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "refusing to file delete request for {}/{package}: {reason}",
                                payload.target_project()
                            ),
                        ));
                    }
                }
            }
            geectl::obs::DeleteTarget::Repository(repository) => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to file delete request for repository {}/{repository}: delete-rdeps judges package deletes only, so this delete is unjudged",
                        payload.target_project()
                    ),
                ));
            }
            geectl::obs::DeleteTarget::WholeProject => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to file delete request for project {}: delete-rdeps judges package deletes only, so this delete is unjudged",
                        payload.target_project()
                    ),
                ));
            }
        }
        crate::error::guarded_geectl(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SrFiling::new(
                self.obs.as_obs(),
                &geectl_dry,
                geectl::validators::ValidatorRegistry::new(),
            );
            let result = filing.file_delete_request(payload);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }
}

/// The fake OBS gateway lives in the shared test support now; this
/// re-export keeps existing `use crate::obs_gateway::FakeObsGateway`
/// imports working.
#[cfg(test)]
pub use crate::test_support::FakeObsGateway;
