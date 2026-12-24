//! Shared input-validation predicates: the trim, empty-check,
//! and whitespace-check shape every list validator repeats, plus
//! the per-list value rules. Config validators, the CLI, the
//! sources, and the future web handlers read these instead of
//! restating them; the per-list error messages stay with the
//! callers. Predicates operate on the value as given — callers
//! trim first, then check, then keep the trimmed form. The
//! listing-name classification (service-generated plain names,
//! `_link`/`_aggregate`/`_service` metadata, prebuilt binary
//! artifacts) lives here too: config load and the daemon gate
//! legs must agree on which names are metadata, which are
//! artifacts, and which allowlist entries can exempt anything.

/// The trimmed value, or `None` when the value is empty or
/// whitespace-only.
pub fn trimmed_nonempty(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// True when the value carries no whitespace at all.
pub fn no_whitespace(value: &str) -> bool {
    !value.contains(char::is_whitespace)
}

/// True when the value is an email address shape: exactly one
/// `@`, with a non-empty local part and a non-empty domain, and
/// no whitespace. (The Bugzilla assignee rule.)
pub fn is_email_like(value: &str) -> bool {
    match value.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@') && no_whitespace(value)
        }
        None => false,
    }
}

/// GitHub top-level routes that are not owners: `github.com/orgs/foo`
/// is an organization page and `github.com/topics/rust` a topic
/// page, never the repositories `orgs/foo` or `topics/rust`. The
/// list is the route names GitHub itself serves at the top level
/// (pages, redirects, and login-gated routes), audited against
/// the live site; a name that is a real owner (`github`, `git`,
/// `actions`, `community`, ...) is not listed. The routes name
/// github.com paths only: they are checked when a github.com
/// URL is classified (`is_github_reserved_owner`), never when
/// an explicit `owner/repo` is validated — an Enterprise host
/// may have a real owner named `mobile`.
const GITHUB_RESERVED_OWNERS: &[&str] = &[
    "about",
    "advisories",
    "account",
    "admin",
    "api",
    "apps",
    "blog",
    "business",
    "codespaces",
    "collections",
    "contact",
    "copilot",
    "dashboard",
    "developer",
    "discussions",
    "enterprise",
    "enterprises",
    "events",
    "explore",
    "features",
    "gist",
    "gists",
    "guides",
    "help",
    "home",
    "issues",
    "join",
    "login",
    "logout",
    "marketplace",
    "mirrors",
    "mobile",
    "new",
    "notifications",
    "organizations",
    "orgs",
    "pages",
    "partners",
    "pricing",
    "pull",
    "pulls",
    "readme",
    "repositories",
    "search",
    "security",
    "settings",
    "site",
    "sponsors",
    "stars",
    "status",
    "support",
    "terms",
    "topics",
    "trending",
    "users",
    "watching",
    "wiki",
];

/// True when `owner` names a github.com top-level route
/// rather than an owner, in any case — GitHub owners are
/// case-insensitive. This is cloud route detection for
/// classifying a github.com URL path; it is not part of
/// explicit `owner/repo` validation (`is_owner_repo`), which
/// is host-independent.
pub fn is_github_reserved_owner(owner: &str) -> bool {
    GITHUB_RESERVED_OWNERS
        .iter()
        .any(|reserved| owner.eq_ignore_ascii_case(reserved))
}

/// True when the value is a GitHub `owner/repo` pair: exactly one
/// `/`, both halves non-empty, each segment only ASCII letters,
/// digits, `-`, `_` or `.` and never all dots. This is the
/// same grammar the GitHub releases checker validates before
/// interpolating the repo into its request URL (a `?` or a
/// second `/` in a segment would rewrite the request; a
/// segment with no alphanumeric character names nothing), so
/// a value that passes here is one the checker accepts —
/// config load and the checker never disagree. The grammar
/// is host-independent: a github.com route name (`mobile`)
/// is a valid explicit owner here, because an Enterprise
/// host may really have one; only github.com URL
/// classification rejects route names
/// (`is_github_reserved_owner`). (The GitHub repos rule.)
pub fn is_owner_repo(value: &str) -> bool {
    let Some((owner, repo)) =
        crate::ident::split_repository(crate::sources::ForgeKind::GitHub, value)
    else {
        return false;
    };
    [owner, repo]
        .iter()
        .all(|segment| is_forge_segment(segment, false))
}

/// True when one forge/registry name segment is usable: it
/// carries an alphanumeric character and only ASCII letters,
/// digits, `-`, `_` or `.` (npm also allows `~`, hence
/// `allow_tilde`). The one segment grammar the GitHub
/// `owner/repo` rule, the GitLab project rule, and the Source0
/// registry-name reader share, so a segment one of them accepts
/// is never refused by another spelling of the same rule. A
/// segment with no alphanumeric character (`-`, `..`, `~`)
/// names nothing on any of them. A decoded `/` or a macro
/// remnant (`%{name}`) fails here, so an encoded separator
/// cannot manufacture an empty or extra component that then
/// wins as a registry identity.
pub fn is_forge_segment(segment: &str, allow_tilde: bool) -> bool {
    segment.chars().any(|ch| ch.is_ascii_alphanumeric())
        && segment.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || ch == '-'
                || ch == '_'
                || ch == '.'
                || (allow_tilde && ch == '~')
        })
}

/// True when the value is a GitLab project path:
/// `namespace/project`, subgroups included — at least two
/// segments, each carrying an alphanumeric character and
/// only ASCII
/// letters, digits, `-`, `_` or `.`. This is the same grammar
/// the GitLab tags checker validates before interpolating the
/// project into its request URL, so a project the Source0
/// resolver selects is one the checker accepts.
pub fn is_gitlab_project(value: &str) -> bool {
    let mut segments = value.split('/');
    let (Some(_namespace), Some(_project)) = (segments.next(), segments.next()) else {
        return false;
    };
    value
        .split('/')
        .all(|segment| is_forge_segment(segment, false))
}

/// True when the value is a GitLab host, with an optional
/// numeric `:port`: dot-separated labels starting and ending
/// alphanumeric, hyphens only inside. The tags checker's host
/// grammar, shared with the Source0 resolver.
pub fn is_gitlab_host(value: &str) -> bool {
    let (host, port) = match value.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (value, None),
    };
    let port_valid = match port {
        None => true,
        Some(port) => !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
    };
    port_valid
        && !host.is_empty()
        && host.split('.').all(|label| {
            // A label starts and ends alphanumeric, with
            // hyphens only inside: `gitlab.-` names no host.
            label.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                && label.ends_with(|ch: char| ch.is_ascii_alphanumeric())
                && label
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        })
}

/// True when the value is a Jira project key: at least two
/// characters, starting with an uppercase letter, all uppercase
/// letters and digits (`[A-Z][A-Z0-9]+`).
pub fn is_project_key(value: &str) -> bool {
    value.len() >= 2
        && value.as_bytes()[0].is_ascii_uppercase()
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Whether `name` ends with `suffix`, ASCII case-insensitively,
/// without allocating or slicing on a char boundary. The one
/// suffix predicate the gate legs and the source-policy judge
/// share, so both agree on spec and changes files.
pub(crate) fn has_suffix_ignore_case(name: &str, suffix: &str) -> bool {
    let (name, suffix) = (name.as_bytes(), suffix.as_bytes());
    name.len() >= suffix.len() && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// One service-generated listing entry split into its parts:
/// `_service:<service>:<file>` is `(service, file)`. Both
/// fields must stand: `_service::foo` names no service and
/// `_service:obs_scm:` names no output, so neither is
/// generated output. The one parser the expanded-view plain
/// name, the committed-side lookup, and the source-policy
/// judge share.
pub(crate) fn generated_entry(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix("_service:")?;
    let (service, file) = rest.split_once(':')?;
    (!service.is_empty() && !file.is_empty()).then_some((service, file))
}

/// The plain name a service-generated listing entry carries in
/// the expanded view: `_service:<service>:<file>` is `<file>`.
/// `None` for a plain committed name or a malformed service
/// entry naming no service or no generated file.
pub(crate) fn generated_plain_name(name: &str) -> Option<&str> {
    generated_entry(name).map(|(_service, file)| file)
}

/// The OBS listing metadata names, classified by the expanded
/// plain name so a committed entry and its service-generated
/// namesake (`_service:<service>:_link`) agree: `_link` names
/// linked sources the plain listing does not carry, `_aggregate`
/// is binary-aggregation metadata in the package itself, and
/// `_service` is the service definition. None of them is a
/// judged source file; only `_link` leaves contents unjudged,
/// and only the `_service` definition stays in the validator
/// view so generated-source resolution can see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListingMetadata {
    Link,
    Aggregate,
    Service,
}

pub(crate) fn listing_metadata(name: &str) -> Option<ListingMetadata> {
    match generated_plain_name(name).unwrap_or(name) {
        "_link" => Some(ListingMetadata::Link),
        "_aggregate" => Some(ListingMetadata::Aggregate),
        "_service" => Some(ListingMetadata::Service),
        _ => None,
    }
}

/// Prebuilt-binary artifact suffixes: compiled code,
/// binary packages, disk/filesystem/firmware images, and
/// debug artifacts by extension. The exhaustive test
/// iterates this table, so an addition here is covered
/// without a second list to keep in sync.
pub(crate) const PREBUILT_BINARY_SUFFIXES: &[&str] = &[
    ".rpm",
    ".deb",
    ".apk",
    ".msi",
    ".dmg",
    ".ko",
    ".o",
    ".obj",
    ".a",
    ".lib",
    ".so",
    ".dll",
    ".exe",
    ".com",
    ".sys",
    ".dylib",
    ".class",
    ".jar",
    ".war",
    ".ear",
    ".aar",
    ".dex",
    ".pyc",
    ".pyo",
    ".wasm",
    ".node",
    ".pyd",
    ".whl",
    ".egg",
    ".gem",
    ".nupkg",
    ".rlib",
    ".efi",
    ".elf",
    ".bin",
    ".appimage",
    ".pkg",
    ".aab",
    ".ipa",
    ".msix",
    ".appx",
    ".pdb",
    ".snap",
    ".flatpak",
    ".xpi",
    ".crx",
    ".vsix",
    ".phar",
    ".ipk",
    ".xbps",
    ".squashfs",
    ".iso",
    ".img",
    ".qcow2",
    ".vmdk",
    ".mo",
    ".elc",
    ".beam",
    ".luac",
    ".odex",
    ".oat",
    ".vdex",
    ".dwo",
    ".dwp",
    ".dbg",
    ".lo",
    ".bc",
    ".ocx",
    ".scr",
    ".cpl",
    ".tlb",
    ".bundle",
    ".fw",
    ".rom",
    ".cap",
    ".gmo",
    ".qm",
    ".rcc",
    ".dtb",
    ".dtbo",
    ".vdi",
    ".vhd",
    ".vhdx",
    ".ova",
    ".jmod",
    ".msixbundle",
    ".appxbundle",
    ".snupkg",
    ".conda",
    ".sfs",
    ".cramfs",
    ".erofs",
    ".pch",
    ".gch",
    ".uf2",
    ".eopkg",
    ".tcz",
    ".cab",
    ".cpio",
    ".wim",
    ".esd",
    ".swm",
    ".msp",
    ".mst",
    ".msm",
    ".winmd",
    ".drv",
    ".msixupload",
    ".appxupload",
    ".ddeb",
    ".udeb",
    ".mpkg",
    ".apex",
    ".apks",
    ".apkm",
    ".xapk",
    ".obb",
    ".cdex",
    ".hpkg",
    ".gpkg",
    ".box",
    ".nar",
    ".pyz",
    ".par",
    ".pex",
    ".asar",
    ".oxt",
    ".jpi",
    ".hpi",
    ".rmeta",
    ".cwasm",
    ".qmlc",
    ".eln",
    ".ez",
    ".jimage",
    ".cmi",
    ".cmo",
    ".cmx",
    ".cma",
    ".cmxa",
    ".hi",
    ".dfu",
    ".itb",
    ".wic",
    ".swu",
    ".raucb",
    ".jffs2",
    ".ubi",
    ".ubifs",
    ".ext4",
    ".qcow",
    ".sparseimage",
];

/// Compression/archive wrapper suffixes stripped while
/// judging an artifact name, every stage judged (a bare
/// cab/cpio archive is itself an artifact, so both also
/// appear in `PREBUILT_BINARY_SUFFIXES`). The exhaustive
/// test iterates this table like the suffix table.
pub(crate) const ARTIFACT_WRAPPER_SUFFIXES: &[&str] = &[
    ".gz",
    ".xz",
    ".bz2",
    ".bz",
    ".zst",
    ".zip",
    ".7z",
    ".tgz",
    ".tbz2",
    ".tbz",
    ".txz",
    ".tar",
    ".tar.zstd",
    ".tzst",
    ".rar",
    ".lzma",
    ".br",
    ".zstd",
    ".lz4",
    ".z",
    ".lzo",
    ".lzop",
    ".lz",
    ".sz",
    ".cpio",
    ".cab",
    ".arj",
    ".taz",
    ".tlz",
    ".lha",
    ".lzh",
    ".ace",
    ".zpaq",
];

/// Whether a listing name is a prebuilt binary artifact: a
/// compiled-code or binary-package suffix, matched
/// case-insensitively, plus versioned shared libraries
/// (`libfoo.so.1`). Bound: mainstream compiled code, binary
/// packages, disk/filesystem/firmware images, and debug
/// artifacts by extension. Deliberately excluded as ambiguous
/// or text: source archives (`.crate`), text descriptors
/// (`.flatpakref`, `.appinstaller`, `.ovf`), text-encoded
/// firmware (`.hex`), script installers (`.run`, `.shar`),
/// signatures, fonts, and media assets. Source archives,
/// patches, and text are not artifacts; their contents are
/// not listing evidence.
pub(crate) fn is_prebuilt_binary_artifact(name: &str) -> bool {
    // A compressed artifact is still an artifact: strip
    // wrapper suffixes, judging every stage.
    let lower = name.to_ascii_lowercase();
    let mut unwrapped = lower.as_str();
    loop {
        if PREBUILT_BINARY_SUFFIXES
            .iter()
            .any(|suffix| unwrapped.ends_with(suffix))
        {
            return true;
        }
        let stripped = ARTIFACT_WRAPPER_SUFFIXES
            .iter()
            .find_map(|wrapper| unwrapped.strip_suffix(wrapper));
        match stripped {
            Some(inner) => unwrapped = inner,
            None => break,
        }
    }
    // Versioned shared library: `.so.`/`.dylib.` followed by a
    // version tail starting with a digit.
    [".so.", ".dylib."].iter().any(|marker| {
        unwrapped.rsplit_once(marker).is_some_and(|(_, version)| {
            // Anchored version tail: digits and dots, optional
            // single letter (`1a`); `1.bak` is a lookalike.
            let tail = version
                .strip_suffix(|c: char| c.is_ascii_alphabetic())
                .unwrap_or(version);
            !tail.is_empty()
                && tail.bytes().next().is_some_and(|b| b.is_ascii_digit())
                && tail.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_plain_name_requires_service_and_file() {
        assert_eq!(
            generated_plain_name("_service:obs_scm:foo.spec"),
            Some("foo.spec")
        );
        assert_eq!(generated_plain_name("_service::foo.spec"), None);
        assert_eq!(generated_plain_name("_service:obs_scm:"), None);
        assert_eq!(generated_plain_name("_service:obs_scm"), None);
        assert_eq!(generated_plain_name("foo.spec"), None);
    }

    #[test]
    fn trimmed_nonempty_trims_and_rejects_blank() {
        assert_eq!(trimmed_nonempty("  foo  "), Some("foo"));
        assert_eq!(trimmed_nonempty("foo"), Some("foo"));
        assert_eq!(trimmed_nonempty(""), None);
        assert_eq!(trimmed_nonempty("   "), None);
    }

    #[test]
    fn no_whitespace_rejects_any_whitespace() {
        assert!(no_whitespace("foo"));
        assert!(!no_whitespace("foo bar"));
        assert!(!no_whitespace("foo\tbar"));
        assert!(!no_whitespace(" foo"));
    }

    #[test]
    fn is_email_like_needs_one_at_with_nonempty_halves() {
        assert!(is_email_like("a@b"));
        assert!(!is_email_like("a"));
        assert!(!is_email_like("@b"));
        assert!(!is_email_like("a@"));
        assert!(!is_email_like("a@@b"));
        assert!(!is_email_like("a@b@c"));
        assert!(!is_email_like("a@b c"));
    }

    #[test]
    fn is_owner_repo_uses_the_releases_checker_grammar() {
        assert!(is_owner_repo("owner/repo"));
        assert!(is_owner_repo("owner-name/repo.name_v2"));
        assert!(!is_owner_repo("owner"));
        assert!(!is_owner_repo("owner/repo/extra"));
        assert!(!is_owner_repo("/repo"));
        assert!(!is_owner_repo("owner/"));
        assert!(!is_owner_repo("owner /repo"));
        // Segments the releases checker rejects, the config load
        // must reject too: a `?` would rewrite the request URL,
        // a dot-only segment names no repository, and `!`, `#`
        // or `:` are not repository-name characters.
        assert!(!is_owner_repo("owner/repo?per_page=1"));
        assert!(!is_owner_repo("../repo"));
        assert!(!is_owner_repo("owner/.."));
        assert!(!is_owner_repo("owner/."));
        assert!(!is_owner_repo("owner/repo!"));
        assert!(!is_owner_repo("owner/repo#frag"));
        assert!(!is_owner_repo("owner:foo/repo"));
        assert!(!is_owner_repo("-/repo"));
        assert!(!is_owner_repo("owner/-"));
    }

    #[test]
    fn github_reserved_owners_are_route_names_not_explicit_owners() {
        // Top-level github.com routes are not owners, in any
        // case — but that is cloud route detection, not
        // explicit repository validation: `mobile/foo` is a
        // valid explicit pair (an Enterprise host may have
        // that owner), and only github.com URL classification
        // rejects it.
        for owner in [
            "orgs",
            "topics",
            "Orgs",
            "explore",
            "enterprises",
            "codespaces",
            "copilot",
            "stars",
            "watching",
            "discussions",
            "events",
            "mobile",
            "readme",
            "repositories",
            "terms",
            "pages",
            "partners",
            "status",
            "wiki",
            "mirrors",
            "guides",
            "advisories",
        ] {
            assert!(is_github_reserved_owner(owner), "{owner}");
            assert!(is_owner_repo(&format!("{owner}/foo")), "{owner}");
        }
        assert!(!is_github_reserved_owner("owner"));
        assert!(is_owner_repo("owner/topics"));
    }

    #[test]
    fn is_forge_segment_tilde_is_npm_only() {
        assert!(is_forge_segment("foo~bar", true));
        assert!(!is_forge_segment("foo~bar", false));
        assert!(is_forge_segment("repo.name_v2-1", false));
        assert!(!is_forge_segment("-", true));
        assert!(!is_forge_segment("..", true));
        assert!(!is_forge_segment("~", true));
        assert!(!is_forge_segment("", true));
        assert!(!is_forge_segment("foo/bar", true));
        // The owner/repo and GitLab rules read the same segment
        // grammar without tilde.
        assert!(!is_owner_repo("owner/repo~1"));
        assert!(!is_gitlab_project("group/project~1"));
    }

    #[test]
    fn is_gitlab_project_uses_the_tags_checker_grammar() {
        assert!(is_gitlab_project("group/project"));
        assert!(is_gitlab_project("group/sub/project"));
        assert!(is_gitlab_project("group-name/project.name_v2"));
        assert!(!is_gitlab_project("project"));
        assert!(!is_gitlab_project("group/"));
        assert!(!is_gitlab_project("/project"));
        assert!(!is_gitlab_project("group//project"));
        assert!(!is_gitlab_project("group/../project"));
        assert!(!is_gitlab_project("group/project!"));
        assert!(!is_gitlab_project("-/project"));
        assert!(!is_gitlab_project("group/-"));
        assert!(!is_gitlab_project(""));
    }

    #[test]
    fn is_gitlab_host_admits_an_optional_numeric_port() {
        assert!(is_gitlab_host("gitlab.com"));
        assert!(is_gitlab_host("gitlab.example.com:8443"));
        assert!(!is_gitlab_host("gitlab.com:abc"));
        assert!(!is_gitlab_host("gitlab.com:"));
        assert!(!is_gitlab_host("gitlab..com"));
        assert!(!is_gitlab_host("gitlab.-"));
        assert!(!is_gitlab_host("gitlab.-.com"));
        assert!(!is_gitlab_host("gitlab.--"));
        assert!(!is_gitlab_host("-gitlab.com"));
        assert!(!is_gitlab_host("gitlab-.com"));
        assert!(!is_gitlab_host("gitlab.com?x=1"));
        assert!(!is_gitlab_host(""));
    }

    #[test]
    fn is_project_key_needs_two_uppercase_alphanumerics() {
        assert!(is_project_key("AB"));
        assert!(is_project_key("ABC123"));
        assert!(!is_project_key("A"));
        assert!(!is_project_key("ab"));
        assert!(!is_project_key("Ab"));
        assert!(!is_project_key("1A"));
        assert!(!is_project_key("A-B"));
    }
}
