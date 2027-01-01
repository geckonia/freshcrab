//! Shared URL-shape helpers: the host part of a URL, the `https://`
//! base validation every instance URL goes through, the `http(s)`
//! base check and canonicalization the notification links use, and
//! the forge API-suffix strip the host normalization and the
//! web-base derivation share.
//! The per-forge `http://` policy lives with the callers —
//! `validate_https_base` rejects `http://` outright, while the
//! poll guard rejects a schemed host label — so a fix to the
//! shared mechanics lands once, not once per copy.

/// The host part of an API base or host string: the scheme and
/// any path are stripped (`https://api.opensuse.org` and
/// `api.opensuse.org` both give `api.opensuse.org`). The registry
/// labels its clients by host, so the host is what a polled
/// handle's label maps through. The `url` crate does not cover
/// this: it normalizes the authority (drops an explicit default
/// port, userinfo, and case), while this returns the literal
/// authority spelling.
pub fn url_host(url: &str) -> &str {
    let without_scheme = match url.split_once("://") {
        Some((_, rest)) => rest,
        None => url,
    };
    match without_scheme.split_once('/') {
        Some((host, _)) => host,
        None => without_scheme,
    }
}

/// Why an `https://` base URL failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpsBaseError {
    /// An `http://` URL: never upgraded to https silently.
    HttpRejected,
    /// Not an `https://` URL at all.
    NotHttps,
    /// An `https://` URL whose authority is not a bare host
    /// (a path, query, fragment, whitespace, or nothing).
    NotBareHost,
}

/// The authority of a URL as written: the text after `://` up to
/// the first `/` — the parser treats a backslash as a path
/// separator too, so a `\` in the raw authority is rejected by
/// the callers, not by this split. The `url` crate does not cover
/// this: it normalizes an empty userinfo away (`https://@host`
/// parses with an empty username), so a check on the parsed URL
/// alone cannot see the `@` the raw spelling carries — the
/// validators read the authority from the spelling, through here,
/// instead of repeating the split.
pub fn raw_authority(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    match rest.split_once('/') {
        Some((authority, _)) => authority,
        None => rest,
    }
}

/// Validate an `https://` base URL: the scheme check is
/// case-insensitive (RFC 3986); `http://` is rejected explicitly
/// — the loader never upgrades it to https. Trailing slashes are
/// stripped. An empty value reads as unnamed and validates to
/// empty. Returns the normalized `https://host` spelling.
pub fn validate_https_base(raw: &str) -> Result<String, HttpsBaseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") {
        return Err(HttpsBaseError::HttpRejected);
    }
    if !lower.starts_with("https://") {
        return Err(HttpsBaseError::NotHttps);
    }
    // The authority structure comes from the `url` crate: a
    // non-numeric or out-of-range port, an unclosed IPv6 bracket,
    // or a backslash path is not a bare host — the hand-rolled
    // split accepted all of them. The returned spelling is
    // reconstructed from the input, so the host keeps its case;
    // the checks on it catch what the parser normalizes away (a
    // `https:///evil` input parses with host `evil`, a tab/newline
    // is stripped by the parser, an empty userinfo
    // (`https://@host`) parses with an empty username, and a
    // backslash is a path separator to the parser — each still
    // fails here).
    // Trailing slashes are stripped first: the prior
    // normalization collapsed a doubled trailing slash to
    // the bare host, and the raw-host check below would
    // otherwise reject the trailing slashes as a path. A
    // slash before a real segment is not trailing, so it
    // still fails that check.
    let normalized = trimmed.trim_end_matches('/');
    // The prefix check above fixes the scheme; the parse
    // rejects an empty or invalid host, port, or bracket; the
    // raw-host check below rejects the path, query, fragment,
    // userinfo, whitespace, and backslash spellings the parser
    // normalizes away.
    url::Url::parse(normalized).map_err(|_| HttpsBaseError::NotBareHost)?;
    let host = &normalized["https://".len()..];
    if host.contains('_')
        || host.contains('@')
        || host.contains(char::is_whitespace)
        || host.chars().any(|c| matches!(c, '/' | '\\' | '?' | '#'))
    {
        return Err(HttpsBaseError::NotBareHost);
    }
    Ok(format!("https://{host}"))
}

/// Strip a forge API suffix from a base URL or host label: trim
/// trailing slashes, strip the suffix, trim trailing slashes
/// again. The suffix strip the host normalization
/// (`ForgeKind::normalize_host`) and the web-base derivation
/// (`forge_web_base`) share, so the trim/strip/trim mechanics live
/// once instead of once per derivation.
pub fn strip_api_suffix<'a>(base: &'a str, api_suffix: &str) -> &'a str {
    let base = base.trim_end_matches('/');
    let base = base.strip_suffix(api_suffix).unwrap_or(base);
    base.trim_end_matches('/')
}

/// True when `url` is a usable http(s) base for a link: a scheme
/// (case-insensitive, like geectl's `split_api_url`), a non-empty
/// authority with no userinfo, and no whitespace, query, or
/// fragment — any of those would break (or inject lines into) the
/// link line, or point it at a host the authority only pretends
/// to name.
pub fn is_http_base(url: &str) -> bool {
    // The scheme and authority structure come from the `url`
    // crate: a non-numeric or out-of-range port is not a base —
    // the hand-rolled split accepted it. The raw spelling must
    // carry `://` right after the scheme first: WHATWG accepts
    // `https:example.org/path` as HTTPS, so without that the
    // `split_once` below finds the `://` in the path instead of
    // after the scheme. WHATWG skips extra slashes after the
    // scheme, so `https:///evil` parses with host `evil`: the
    // authority must be non-empty on the raw spelling. The parser
    // normalizes an empty userinfo away, so the raw authority
    // carries the `@` check as well, and a backslash is a path
    // separator to the parser, so it is rejected outright. The
    // link-line policy (no userinfo, query, fragment, whitespace,
    // backslash, quote/angle) stays as explicit checks: a path is
    // allowed, so the policy cannot come from the parsed shape
    // alone.
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return false;
    }
    // The prefix check above fixes the scheme; the parse
    // rejects an empty or invalid host or port. Userinfo
    // always carries an at-sign in the raw authority, and a
    // query or fragment marker falls to the final
    // character check.
    if url::Url::parse(url).is_err() {
        return false;
    }
    let authority = raw_authority(url);
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    !url.chars()
        .any(|c| c.is_whitespace() || matches!(c, '\\' | '?' | '#' | '"' | '<' | '>'))
}

/// Canonicalize a URL for the dedup key: lowercased scheme and
/// host, default port dropped — a refinement of the
/// `same_api_url` equivalence — so a config respelling (`:443` vs
/// a bare host, case) of the same instance keys the same. The path
/// is kept, so distinct API roots stay distinct (unlike
/// `same_api_url`, which ignores it); a query or fragment rides
/// in the path and a non-numeric port rides in the host.
/// A leading-zero port spelling canonicalizes to its number
/// (`:0443` keys like `:443`). Spellings it cannot parse — no
/// `://`, a non-http(s) scheme, an empty authority, userinfo —
/// key in trailing-slash-trimmed form, without canonicalization. The `url` crate does
/// not cover this:
/// WHATWG inserts `/` before an empty path (`https://host?Q=1`
/// becomes `https://host/?Q=1`) and rejects non-numeric ports,
/// while the dedup key keeps both spellings as written.
pub fn canonical_url(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return trimmed.to_string();
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return trimmed.to_string();
    }
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains('@') {
        return trimmed.to_string();
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => match bracketed.split_once("]:") {
            Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
                (format!("[{host}]"), Some(port))
            }
            _ => (authority.to_string(), None),
        },
        None => match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
                (host.to_string(), Some(port))
            }
            _ => (authority.to_string(), None),
        },
    };
    let host = host.to_ascii_lowercase();
    // The port normalises to its numeric spelling: `:0443` is
    // `:443`, so a leading-zero spelling drops like the default
    // and keeps like its number otherwise. A digit string too
    // large for a port rides as written, like a non-numeric one.
    let port = port.map(|port| {
        port.parse::<u16>()
            .map(|port| port.to_string())
            .unwrap_or_else(|_| port.to_string())
    });
    let default_port = if scheme == "https" { "443" } else { "80" };
    let port = port.filter(|port| port != default_port);
    let mut out = format!("{scheme}://{host}");
    if let Some(port) = port {
        out.push(':');
        out.push_str(&port);
    }
    out.push_str(&path);
    out
}

/// Whether a forges-entry label (`github:host`,
/// `github:https://host`) carries a known forge kind: the
/// one spelling table is `ForgeKind`'s parser, so a newly
/// supported forge label keeps its diagnostics without a
/// second list here drifting behind it.
fn is_known_forge_kind(label: &str) -> bool {
    use std::str::FromStr as _;
    crate::sources::ForgeKind::from_str(label).is_ok()
}

/// A hostport safe to echo: `host`, `host:numeric-port`,
/// `[ipv6]`, or `[ipv6]:numeric-port`. Returns the host part.
/// The host must carry real hostname shape
/// ([`is_hostname_shaped`]) or be an IP literal — the same
/// bar with and without a scheme, so an underscore or
/// over-long label cannot echo just because a scheme
/// precedes it. Any other shape — a non-numeric port, a
/// second colon segment, an unbracketed or invalid IPv6
/// literal, an empty host or port — is not a hostport and
/// returns `None`, so a secret in the port or
/// trailing-segment position cannot echo as part of one.
fn validated_hostport(hostport: &str) -> Option<&str> {
    let valid_port = |port: &str| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit());
    if let Some(bracketed) = hostport.strip_prefix('[') {
        let (inside, rest) = bracketed.split_once(']')?;
        inside.parse::<std::net::Ipv6Addr>().ok()?;
        let port_ok = match rest.strip_prefix(':') {
            Some(port) => valid_port(port),
            None => rest.is_empty(),
        };
        return port_ok.then(|| &hostport[..inside.len() + 2]);
    }
    let (host, port) = match hostport.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (hostport, None),
    };
    if !is_hostname_shaped(host) && host.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    match port {
        Some(port) if !valid_port(port) => None,
        _ => Some(host),
    }
}

/// True when `host` has real hostname shape: dot-separated
/// labels of 1-63 ASCII alphanumerics/hyphens, no label
/// starting or ending with a hyphen, no underscore, an
/// optional trailing root dot, and at most 253 characters
/// in total (the DNS name limit, trailing dot excluded).
/// Shape alone does not prove a schemeless value names a
/// host — a dotted credential shares the syntax — so this
/// bar gates the host of a schemed URL (where the scheme is
/// the structural evidence), never a bare echo.
fn is_hostname_shaped(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// A forge-label host safe to echo in an identifier
/// diagnostic: a dotted hostname or `localhost`, either
/// with a numeric port, in real hostname shape. Identifier
/// fields name their value by design; URL fields never use
/// this — a schemeless value there is ambiguous between a
/// host and a dotted credential, so it redacts (see
/// [`redact_url_for_error`]).
fn validated_forge_label_host(hostport: &str) -> bool {
    validated_hostport(hostport).is_some_and(|host| {
        let bare = host.strip_suffix('.').unwrap_or(host);
        is_hostname_shaped(host) && (bare.contains('.') || bare.eq_ignore_ascii_case("localhost"))
    })
}

/// True when `hostport` is the `localhost` literal (optional
/// trailing root dot, optional numeric port): a finite known
/// spelling, so it echoes schemeless like a forge-kind label
/// does. Any other schemeless host is ambiguous with a
/// dotted credential and does not echo in a URL diagnostic.
fn is_localhost_hostport(hostport: &str) -> bool {
    let (host, port) = match hostport.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (hostport, None),
    };
    let bare = host.strip_suffix('.').unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost")
        && port.is_none_or(|port| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
}

/// The dynamic per-host GitHub config key families
/// (`github_repos_<HOST>`, `github_queue_orgs_<HOST>`,
/// `github_queue_repos_<HOST>`): the one prefix table the
/// config unknown-key filter, the list-key check, and the
/// diagnostic redaction all read, so a new family cannot
/// land in one site and miss another. It lives beside the
/// redactor because the suffix check runs inside
/// [`redact_for_error`]: every diagnostic echoing raw
/// operator text funnels through there, including parsers
/// outside the config module, so the suffix cannot echo
/// through a site that forgot the family check.
pub(crate) const GITHUB_PER_HOST_KEY_PREFIXES: &[&str] =
    &["github_repos_", "github_queue_orgs_", "github_queue_repos_"];

/// The per-host key family `key` belongs to, when it
/// carries a non-empty host suffix.
pub(crate) fn per_host_key_prefix(key: &str) -> Option<&'static str> {
    GITHUB_PER_HOST_KEY_PREFIXES.iter().copied().find(|prefix| {
        key.strip_prefix(prefix)
            .is_some_and(|suffix| !suffix.is_empty())
    })
}

/// A URL (or URL-bearing label) safe to echo in an error
/// message: scheme and host only — userinfo, path, query and
/// fragment never ride along, so a credential pasted into a
/// config URL cannot reach the logs through a validation
/// error. Only an http/https scheme, a known forge-kind
/// prefix, and a validated hostport echo. A schemeless value
/// echoes only as a known forge-kind label or the
/// `localhost` literal (either with a numeric port): without
/// a scheme there is no structural evidence the value names
/// a host, and hostname syntax does not distinguish a dotted
/// credential from a hostname, so a host-shaped spelling
/// reads `<redacted>` (a forge-kind prefix keeps its label:
/// `github:<redacted>`). Identifier fields whose diagnostic
/// names the value use [`redact_label_for_error`] instead.
pub fn redact_url_for_error(raw: &str) -> String {
    redact_for_error(raw, false)
}

/// An identifier label (package, project, model, assignee,
/// handle) safe to echo in an error message: a plain label
/// with no credential-bearing characters echoes as written —
/// naming the invalid identifier is the diagnostic — while a
/// URL-shaped or colon-bearing value redacts exactly as
/// [`redact_url_for_error`] redacts it, so a credential
/// pasted into an identifier field still cannot ride along
/// in URL or `label:secret` form.
pub fn redact_label_for_error(raw: &str) -> String {
    redact_for_error(raw, true)
}

/// Whether a bare identifier value is shaped like a
/// credential rather than a label: a known token prefix,
/// or 32+ characters spanning at least three of
/// lower/upper/digit/separator with no dot (package and
/// project labels carry dots or stay short; tokens do
/// neither).
fn token_shaped_label(value: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "sk-",
        "xoxb-",
        "xoxp-",
        "AKIA",
    ];
    let lowered = value.to_ascii_lowercase();
    if PREFIXES
        .iter()
        .any(|prefix| lowered.starts_with(&prefix.to_ascii_lowercase()))
    {
        return true;
    }
    // JWT shape: three base64url segments, the header
    // segment opening with the encoded {"alg" prefix.
    let segments: Vec<&str> = value.split('.').collect();
    if segments.len() == 3
        && segments[0].starts_with("eyJ")
        && segments.iter().all(|segment| {
            segment.len() >= 8
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return true;
    }
    if value.len() < 32 || value.contains('.') {
        return false;
    }
    // Long hex carrying both digits and a-f letters is a
    // key, not a package name.
    if value.len() >= 32
        && value.bytes().all(|b| b.is_ascii_hexdigit())
        && value.bytes().any(|b| b.is_ascii_digit())
        && value.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return true;
    }
    let classes = [
        value.chars().any(|c| c.is_ascii_lowercase()),
        value.chars().any(|c| c.is_ascii_uppercase()),
        value.chars().any(|c| c.is_ascii_digit()),
        value.chars().any(|c| matches!(c, '-' | '_' | '+')),
    ];
    classes.iter().filter(|present| **present).count() >= 3
}

fn redact_for_error(raw: &str, bare_label: bool) -> String {
    let trimmed = raw.trim();
    // The URL parser strips embedded tab/CR/LF before the
    // host is read, so text after one could join the echoed
    // hostname. Any such control redacts whole, before parsing.
    if trimmed.contains(['\t', '\r', '\n']) {
        return "<redacted>".to_string();
    }
    // A per-host key spelling in any position (config key,
    // bare entry, `label:value` entry, a value pasted into
    // the wrong field) keeps its family with the host
    // suffix redacted; the suffix is untrusted operator
    // text and never echoes, whichever parser built the
    // diagnostic.
    let label = trimmed.split(':').next().unwrap_or_default().trim();
    // Case-insensitive here, unlike key classification: an
    // uppercase spelling (`GITHUB_REPOS_<HOST>`, the shape
    // of the sibling `GITHUB_TOKEN_<HOST>` variable) is an
    // unknown key, but its suffix is the same untrusted
    // text and redacts under the canonical family name.
    let family = GITHUB_PER_HOST_KEY_PREFIXES.iter().copied().find(|prefix| {
        label
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            && label.len() > prefix.len()
    });
    if let Some(prefix) = family {
        return if trimmed.contains(':') {
            format!("{prefix}<redacted>:<redacted>")
        } else {
            format!("{prefix}<redacted>")
        };
    }
    // The parser skips extra slashes after the scheme
    // (`https:///SECRET` parses with host `secret`), so a
    // parsed host echoes only behind a literal `scheme://`
    // delimiter with a nonempty raw authority.
    let literal_delimiter = ["http://", "https://"].iter().any(|delimiter| {
        trimmed
            .get(..delimiter.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(delimiter))
            && trimmed[delimiter.len()..]
                .chars()
                .next()
                .is_some_and(|first| !matches!(first, '/' | '?' | '#' | '\\'))
    });
    if literal_delimiter
        && let Ok(parsed) = url::Url::parse(trimmed)
        && matches!(parsed.scheme(), "http" | "https")
        && let Some(host) = parsed.host_str()
        && !host.is_empty()
    {
        // The parser accepts punctuation in a domain
        // (`https://host;secret` parses with that host), so
        // the parsed hostport goes through the same
        // validation as an unparsable one.
        let hostport = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        if validated_hostport(&hostport).is_some() {
            return format!("{}://{hostport}", parsed.scheme());
        }
        return "<redacted>".to_string();
    }
    if let Some(idx) = trimmed.rfind("://") {
        // The scheme is the label segment right before `://`;
        // a `forge:` prefix before it is kept.
        let before = &trimmed[..idx];
        let scheme_start = before
            .char_indices()
            .rfind(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |(pos, c)| pos + c.len_utf8());
        let (prefix, scheme) = before.split_at(scheme_start);
        let authority = trimmed[idx + 3..]
            .split(['/', '?', '#', '\\'])
            .next()
            .unwrap_or_default();
        let hostport = authority.rsplit('@').next().unwrap_or_default();
        // Every echoed segment is validated: the prefix is
        // empty or a known forge kind, the scheme is
        // http/https, and the hostport is `host[:numeric]` or
        // `[ipv6][:numeric]`. An unvalidated segment could be
        // the secret itself (`github:SECRET://host`,
        // `https://host:SECRET`), so anything else redacts
        // whole.
        let prefix_ok =
            prefix.is_empty() || prefix.strip_suffix(':').is_some_and(is_known_forge_kind);
        let scheme_ok = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https");
        if prefix_ok && scheme_ok && validated_hostport(hostport).is_some() {
            return format!("{prefix}{scheme}://{hostport}");
        }
        return "<redacted>".to_string();
    }
    // No scheme: the charset gate below admits only plain
    // label/host characters. Anything with
    // userinfo/query/fragment/whitespace characters could
    // carry a credential and redacts whole.
    if !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '+'))
    {
        // A colon label is not a plain label: `label:secret`
        // would echo the secret whole. Only a forge-kind
        // label naming a host (the forges-entry spelling)
        // echoes whole; any other colon label echoes its
        // label alone.
        if let Some((label, rest)) = trimmed.split_once(':') {
            if !bare_label {
                // Schemeless URL-field spellings: only the
                // `localhost` literal echoes whole. A forge
                // kind keeps its label with the host redacted
                // (`github:<redacted>`); a hostport spelling
                // (`api.example:8443`, missing its scheme) is
                // ambiguous with a dotted credential and falls
                // through to the label rule below.
                if is_localhost_hostport(trimmed) {
                    return trimmed.to_string();
                }
                if is_known_forge_kind(label) {
                    if is_localhost_hostport(rest) {
                        return trimmed.to_string();
                    }
                    return format!("{label}:<redacted>");
                }
            }
            // An identifier field names its forge-label host:
            // the field is defined as a label, not a URL.
            let forge_host = is_known_forge_kind(label) && validated_forge_label_host(rest);
            if forge_host {
                return trimmed.to_string();
            }
            // The label echoes only in field-name shape
            // (lowercase snake_case, bounded): a token-shaped
            // label (uppercase, digits, long) is arbitrary
            // operator text and redacts whole.
            if !label.is_empty()
                && label.len() <= 40
                && label.starts_with(|c: char| c.is_ascii_lowercase())
                && label.chars().all(|c| c.is_ascii_lowercase() || c == '_')
            {
                return format!("{label}:<redacted>");
            }
            return "<redacted>".to_string();
        }
        if bare_label {
            // A token-shaped bare value (credential prefix,
            // or a long mixed-class string) pasted into an
            // identifier field is a credential, not a label:
            // it redacts whole instead of echoing.
            if token_shaped_label(trimmed) {
                return "<redacted>".to_string();
            }
            return trimmed.to_string();
        }
        // A bare URL-field value echoes only as a known
        // forge-kind label or the `localhost` literal; a
        // host-shaped spelling could be a dotted credential
        // pasted without a scheme.
        if is_known_forge_kind(trimmed) || is_localhost_hostport(trimmed) {
            return trimmed.to_string();
        }
        return "<redacted>".to_string();
    }
    "<redacted>".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_host_strips_scheme_and_path() {
        assert_eq!(url_host("https://api.opensuse.org"), "api.opensuse.org");
        assert_eq!(url_host("https://api.opensuse.org/"), "api.opensuse.org");
        assert_eq!(url_host("src.opensuse.org"), "src.opensuse.org");
        assert_eq!(
            url_host("https://gitea.example.com:3000/api"),
            "gitea.example.com:3000"
        );
    }

    #[test]
    fn redact_for_error_redacts_per_host_key_suffix_in_any_position() {
        // A per-host key spelling pasted into any field
        // (targets entry, egress allowlist entry, label)
        // must not echo its host suffix through either
        // helper: the family check lives in the shared
        // redactor, not at each diagnostic site.
        for prefix in ["github_repos_", "github_queue_orgs_", "github_queue_repos_"] {
            let bare = format!("{prefix}secretmarker");
            assert_eq!(
                redact_label_for_error(&bare),
                format!("{prefix}<redacted>"),
                "{bare}"
            );
            assert_eq!(
                redact_url_for_error(&bare),
                format!("{prefix}<redacted>"),
                "{bare}"
            );
            let hostport = format!("{prefix}secretmarker:8443");
            assert_eq!(
                redact_url_for_error(&hostport),
                format!("{prefix}<redacted>:<redacted>"),
                "{hostport}"
            );
            assert_eq!(
                redact_label_for_error(&hostport),
                format!("{prefix}<redacted>:<redacted>"),
                "{hostport}"
            );
            let upper = format!("{prefix}SECRET_MARKER");
            assert_eq!(
                redact_label_for_error(&upper),
                format!("{prefix}<redacted>"),
                "{upper}"
            );
        }
        // Case-variant family spellings redact under the
        // canonical family name in bare and colon position.
        for spelling in [
            "GITHUB_REPOS_secretmarker",
            "Github_Repos_secretmarker",
            "GITHUB_QUEUE_ORGS_secretmarker",
            "GitHub_Queue_Repos_secretmarker",
        ] {
            let shown = redact_label_for_error(spelling);
            assert!(
                shown.ends_with("<redacted>") && !shown.contains("secretmarker"),
                "{spelling} -> {shown}"
            );
            let hostport = format!("{spelling}:8443");
            let shown = redact_url_for_error(&hostport);
            assert!(
                shown.ends_with("<redacted>:<redacted>") && !shown.contains("secretmarker"),
                "{hostport} -> {shown}"
            );
        }
        // The bare family names without a suffix are plain
        // known keys and echo as labels.
        assert_eq!(redact_label_for_error("github_repos"), "github_repos");
    }

    #[test]
    fn redact_url_for_error_strips_credentials() {
        assert_eq!(
            redact_url_for_error("https://user:SECRET@api.example:8443/path?token=SECRET#frag"),
            "https://api.example:8443"
        );
        assert_eq!(
            redact_url_for_error("github:http://user:SECRET@api.example/x"),
            "github:http://api.example"
        );
        assert_eq!(
            redact_url_for_error("github:api.example"),
            "github:<redacted>"
        );
        assert_eq!(redact_url_for_error("obs"), "obs");
        // A bare arbitrary value in a URL field is not a known
        // label or a host: it redacts whole, so a credential
        // pasted without a scheme never echoes.
        assert_eq!(redact_url_for_error("SECRETmarker1234567890"), "<redacted>");
        // Schemeless host-shaped values are ambiguous: a
        // dotted credential and a hostname share the same
        // syntax, so neither the bare value nor a hostport
        // spelling echoes. The known literals (`localhost`,
        // a forge kind) are a finite set and still echo.
        assert_eq!(redact_url_for_error("api.example"), "<redacted>");
        assert_eq!(redact_url_for_error("localhost"), "localhost");
        assert_eq!(redact_url_for_error("localhost:8443"), "localhost:8443");
        assert_eq!(redact_url_for_error("api.example:8443"), "<redacted>");
        // The label helper names an identifier as written,
        // while URL/colon forms redact the same way.
        assert_eq!(redact_label_for_error("ffmpeg-4"), "ffmpeg-4");
        // Token-shaped bare values redact whole.
        assert_eq!(
            redact_label_for_error("ghp_0123456789abcdefghij0123456789abcd"),
            "<redacted>"
        );
        assert_eq!(
            redact_label_for_error("Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789"),
            "<redacted>"
        );
        assert_eq!(
            redact_label_for_error(
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"
            ),
            "<redacted>"
        );
        assert_eq!(
            redact_label_for_error("0123456789abcdef0123456789abcdef"),
            "<redacted>"
        );
        assert_eq!(
            redact_label_for_error("python311-base-devel"),
            "python311-base-devel"
        );
        assert_eq!(
            redact_label_for_error("https://user:SECRET@api.example/x"),
            "https://api.example"
        );
        assert_eq!(redact_label_for_error("token:SECRET"), "token:<redacted>");
        // Unparsable credential-bearing spellings redact whole.
        assert_eq!(
            redact_url_for_error("user:SECRET@api.example"),
            "<redacted>"
        );
        assert_eq!(redact_url_for_error("not a url SECRET"), "<redacted>");
        assert_eq!(
            redact_url_for_error("https://user:SECRET@exa mple"),
            "<redacted>"
        );
        assert!(!redact_url_for_error("https://user:SECRET@api.example").contains("SECRET"));
        // A colon label is not a plain label: `label:secret`
        // echoes the label only. A forge-kind label naming a
        // host keeps its host (the forges-entry spelling).
        assert_eq!(redact_url_for_error("token:SECRET"), "token:<redacted>");
        // A token-shaped label redacts whole, label included.
        assert_eq!(
            redact_url_for_error("SECRET_token_1234567890:SECRET"),
            "<redacted>"
        );
        assert_eq!(redact_url_for_error("vim:security"), "vim:<redacted>");
        assert_eq!(
            redact_url_for_error("home:user:branches:foo"),
            "home:<redacted>"
        );
        assert_eq!(
            redact_url_for_error("github:api.example:8443"),
            "github:<redacted>"
        );
        assert_eq!(redact_url_for_error("github:localhost"), "github:localhost");
        // Malformed delimiters: the parser skips extra slashes
        // after the scheme, so `https:///SECRET` would echo the
        // segment as a host. Only a literal `scheme://` with a
        // nonempty raw authority echoes a parsed host.
        for raw in [
            "https:///SECRETmarker",
            "https:////SECRETmarker",
            "http:///SECRETmarker",
            "https:/SECRETmarker",
            "https:SECRETmarker",
            "github:https:///SECRETmarker",
        ] {
            let redacted = redact_url_for_error(raw);
            assert!(
                !redacted.to_ascii_lowercase().contains("secretmarker"),
                "{raw} -> {redacted}"
            );
        }
    }

    #[test]
    fn redact_url_for_error_bare_dotted_token_redacts() {
        // A bare dotted credential (JWT-shaped: base64url
        // segments joined by dots) in a URL field is not a
        // hostname: an underscore segment, an over-long label,
        // or a hyphen-edged/empty label redacts whole, marker
        // included, in every bare host-shaped spelling (bare,
        // bare with a numeric port, forge-kind host label).
        let marker = "SECRETmarker";
        let dotted = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOi{marker}ifQ.sig_{marker}");
        // Hostname syntax alone cannot distinguish a dotted
        // credential from a host: two 16-character hex
        // segments and three short alphanumeric segments
        // without underscores are hostname-shaped and still
        // redact in every schemeless spelling.
        let dotted_hex = "0123456789abcdef.fedcba9876543210";
        let three_short = "abc123.def456.ghi789";
        for raw in [
            dotted.clone(),
            format!("{dotted}:8443"),
            format!("github:{dotted}"),
            dotted_hex.to_string(),
            format!("{dotted_hex}:8443"),
            format!("github:{dotted_hex}"),
            three_short.to_string(),
            format!("{three_short}:8443"),
            format!("github:{three_short}"),
            format!("{}.example.com", "S".repeat(64)),
            "-api.example".to_string(),
            "api-.example".to_string(),
            "api..example".to_string(),
            ".api.example".to_string(),
            "my_host.example".to_string(),
        ] {
            let shown = redact_url_for_error(&raw);
            assert!(!shown.contains(marker), "{raw} -> {shown}");
            assert!(
                shown == "<redacted>" || shown == "github:<redacted>",
                "{raw} -> {shown}"
            );
        }
        // Real hostname shape redacts bare too: interior
        // hyphens, a 63-char label, and a trailing root dot
        // do not prove the value names a host. Only the
        // `localhost` literal echoes schemeless.
        assert_eq!(redact_url_for_error("my-api.example-1"), "<redacted>");
        let label63 = format!("{}.example", "a".repeat(63));
        assert_eq!(redact_url_for_error(&label63), "<redacted>");
        assert_eq!(redact_url_for_error("api.example."), "<redacted>");
        assert_eq!(redact_url_for_error("localhost."), "localhost.");
    }

    #[test]
    fn redact_url_for_error_hostname_shape_applies_with_scheme() {
        // The hostname-shape bar is the same with and without a
        // scheme: an underscore or over-long label redacts in
        // the parsed branch, the unparsable fallback branch,
        // and bare, so a token-shaped label cannot echo just
        // because a scheme precedes it.
        let long_label = format!("{}.example", "S".repeat(64));
        for host in ["my_host.example", long_label.as_str(), "-api.example"] {
            assert_eq!(
                redact_url_for_error(&format!("https://{host}/path")),
                "<redacted>",
                "parsed {host}"
            );
            assert_eq!(
                redact_url_for_error(&format!("github:https://{host}:8443/path")),
                "<redacted>",
                "fallback {host}"
            );
            assert_eq!(redact_url_for_error(host), "<redacted>", "bare {host}");
        }
        // Total length is hostname shape too: labels within
        // 63 but a host past 253 redacts in every spelling,
        // like the egress normalizer refuses it.
        let over_long_total = format!("{}.example", vec!["a".repeat(63); 4].join("."));
        assert!(over_long_total.len() > 253);
        for raw in [
            format!("https://{over_long_total}/path"),
            format!("github:https://{over_long_total}:8443/path"),
            over_long_total.clone(),
        ] {
            assert_eq!(redact_url_for_error(&raw), "<redacted>", "{raw}");
        }
        // Valid IP literals and hostname shape still echo with
        // a scheme, port included.
        assert_eq!(
            redact_url_for_error("https://127.0.0.1:8443/path"),
            "https://127.0.0.1:8443"
        );
        assert_eq!(
            redact_url_for_error("https://[::1]:8443/path"),
            "https://[::1]:8443"
        );
        let label63 = format!("{}.example", "a".repeat(63));
        assert_eq!(
            redact_url_for_error(&format!("https://{label63}/path")),
            format!("https://{label63}")
        );
    }

    #[test]
    fn redact_url_for_error_unparsable_segments_are_validated() {
        // Every echoed segment of an unparsable spelling is
        // validated: the prefix is empty or a known forge kind,
        // the scheme is http/https, and the hostport is
        // `host[:numeric]` or `[ipv6][:numeric]`. Anything else
        // redacts whole, so a secret in any segment position
        // cannot ride along.
        for raw in [
            "https://host:SECRET",
            "https://user:pass@host:SECRET",
            "https://host:8443:SECRET",
            "https://[::1]:SECRET",
            "github:SECRET://host",
            "token:SECRET://host",
            "github:https://host:SECRET",
            "token:https://host.example",
            "SECRET:https://host.example",
            "https://[not-an-ipv6]:8443",
            "https://[::1]extra:8443",
            "github:https://host:/x",
            "ftp://user:SECRET@host.example",
            "https://host;SECRET",
            "https://host,SECRET",
            "https://host=SECRET",
            "https://host%3ASECRET.example",
            "https://host%40SECRET.example",
            "github:https://::1/x",
            "\u{e9}https://host.example",
            "github:\u{e9}https://host.example",
            "user:pass@host:SECRET",
            "[::1]:SECRET",
            // The parser strips embedded tab/CR/LF, so text
            // after one could join the echoed hostname.
            "https://host\tSECRET.example",
            "https://host\rSECRET.example",
            "https://host\nSECRET.example",
            "github:https://host\tSECRET.example",
        ] {
            assert_eq!(redact_url_for_error(raw), "<redacted>", "{raw}");
        }
        // Bare colon labels keep only the label.
        assert_eq!(redact_url_for_error("host:8443:SECRET"), "host:<redacted>");
        assert_eq!(
            redact_url_for_error("github:api.example:SECRET"),
            "github:<redacted>"
        );
        assert_eq!(
            redact_url_for_error("github:api.example:8443:SECRET"),
            "github:<redacted>"
        );
        assert_eq!(
            redact_url_for_error("github:localhost:SECRET"),
            "github:<redacted>"
        );
        // Validated segments still echo: every known forge kind
        // (the enumeration itself, so a new kind is covered
        // without a second list here), a numeric port, a
        // bracketed IPv6 host, an uppercase scheme, and the
        // bare forge-host label.
        for kind in crate::sources::ForgeKind::ALL.map(|kind| kind.as_str()) {
            assert_eq!(
                redact_url_for_error(&format!("{kind}:https://user:SECRET@api.example:8443/path")),
                format!("{kind}:https://api.example:8443"),
                "{kind}"
            );
        }
        assert_eq!(
            redact_url_for_error("github:https://[::1]:8443/x"),
            "github:https://[::1]:8443"
        );
        assert_eq!(
            redact_url_for_error("github:https://[::1]/x"),
            "github:https://[::1]"
        );
        assert_eq!(
            redact_url_for_error("github:HTTPS://api.example:8443/x"),
            "github:HTTPS://api.example:8443"
        );
        assert_eq!(
            redact_url_for_error("https://[::1]:8443/path"),
            "https://[::1]:8443"
        );
        assert_eq!(
            redact_url_for_error("github:localhost:8443"),
            "github:localhost:8443"
        );
    }

    #[test]
    fn validated_forge_label_host_requires_shaped_dotted_or_localhost() {
        // A dotted hostname in real hostname shape, or the
        // `localhost` literal, either with a numeric port and
        // an optional trailing root dot, is a forge-label host.
        for hostport in [
            "api.example",
            "api.example:8443",
            "api.example.",
            "api.example.:8443",
            "my-api.example-1",
            "127.0.0.1",
            "127.0.0.1:8443",
            "localhost",
            "localhost:8443",
            "localhost.",
            "LOCALHOST",
            "LocalHost:8443",
        ] {
            assert!(validated_forge_label_host(hostport), "{hostport}");
        }
        let label63 = format!("{}.example", "a".repeat(63));
        assert!(validated_forge_label_host(&label63));
        // Total length is bounded at the 253-character DNS
        // limit exactly, trailing root dot excluded: a host
        // of 253 validates (dot or not), 254 refuses below.
        let total253 = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(total253.len(), 253);
        assert!(validated_forge_label_host(&total253));
        assert!(validated_forge_label_host(&format!("{total253}.")));
        // A single shaped label that is not `localhost` names
        // no host: shape alone is not enough.
        for hostport in ["api", "SECRETmarker", "localhostx", "xlocalhost"] {
            assert!(!validated_forge_label_host(hostport), "{hostport}");
        }
        // Dotted but not hostname-shaped is not a host either:
        // an underscore, a hyphen-edged or empty label, an
        // over-long label or total, and a bracketed IPv6
        // literal (dotted in its IPv4-mapped spelling) all
        // fail the shape half.
        let label64 = format!("{}.example", "S".repeat(64));
        let total254 = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        ]
        .join(".");
        assert_eq!(total254.len(), 254);
        for hostport in [
            "my_host.example",
            "-api.example",
            "api-.example",
            "api..example",
            ".api.example",
            "api.example-",
            label64.as_str(),
            total254.as_str(),
            "[::1]",
            "[::1]:8443",
            "[::ffff:127.0.0.1]",
            "[::ffff:127.0.0.1]:8443",
        ] {
            assert!(!validated_forge_label_host(hostport), "{hostport}");
        }
        // The port half is numeric-only and the host nonempty:
        // a secret in the port position, an empty port or
        // host, and a second colon segment never validate.
        for hostport in [
            "api.example:SECRET",
            "api.example:",
            "api.example:8443:SECRET",
            "localhost:SECRET",
            "localhost:",
            ":8443",
            "",
        ] {
            assert!(!validated_forge_label_host(hostport), "{hostport}");
        }
    }

    #[test]
    fn redact_label_for_error_names_forge_label_host_only_when_validated() {
        // An identifier field names its forge-label host as
        // written, for every known forge kind, with a numeric
        // port or trailing root dot kept.
        for kind in crate::sources::ForgeKind::ALL.map(|kind| kind.as_str()) {
            assert_eq!(
                redact_label_for_error(&format!("{kind}:api.example")),
                format!("{kind}:api.example"),
                "{kind}"
            );
        }
        for raw in [
            "github:api.example:8443",
            "github:api.example.",
            "github:127.0.0.1:8443",
            "github:localhost",
            "github:localhost:8443",
            "github:LOCALHOST",
        ] {
            assert_eq!(redact_label_for_error(raw), raw, "{raw}");
        }
        // Anything after a forge kind that is not a validated
        // dotted hostname or `localhost` redacts: a bare
        // single label (a pasted secret has that shape), an
        // underscore or hyphen-edged dotted value, an
        // over-long label, and a secret in the port position.
        let label64 = format!("github:{}.example", "S".repeat(64));
        for raw in [
            "github:api",
            "github:SECRETmarker",
            "github:localhostx",
            "github:my_host.example",
            "github:-api.example",
            "github:api..example",
            "github:api.example:SECRET",
            "github:api.example:8443:SECRET",
            "github:localhost:SECRET",
            label64.as_str(),
        ] {
            assert_eq!(redact_label_for_error(raw), "github:<redacted>", "{raw}");
        }
        // The host echoes only behind a known forge kind: a
        // plain label keeps only itself, and a capitalised
        // kind is not the known spelling and redacts whole.
        assert_eq!(
            redact_label_for_error("token:api.example"),
            "token:<redacted>"
        );
        assert_eq!(redact_label_for_error("GitHub:api.example"), "<redacted>");
    }

    #[test]
    fn validate_https_base_normalizes_and_rejects() {
        assert_eq!(
            validate_https_base("https://example.atlassian.net"),
            Ok("https://example.atlassian.net".to_string())
        );
        assert_eq!(
            validate_https_base("https://example.atlassian.net/"),
            Ok("https://example.atlassian.net".to_string())
        );
        // The prior normalization strips trailing slashes: several
        // of them collapse to the bare host, like one does.
        assert_eq!(
            validate_https_base("https://example.atlassian.net//"),
            Ok("https://example.atlassian.net".to_string())
        );
        assert_eq!(
            validate_https_base("https://example.atlassian.net///"),
            Ok("https://example.atlassian.net".to_string())
        );
        // Slashes before a real segment are still a path, never a
        // trailing slash to normalize away.
        assert_eq!(
            validate_https_base("https://example.atlassian.net//jira"),
            Err(HttpsBaseError::NotBareHost)
        );
        assert_eq!(
            validate_https_base("HTTPS://EXAMPLE.ATLASSIAN.NET"),
            Ok("https://EXAMPLE.ATLASSIAN.NET".to_string())
        );
        assert_eq!(validate_https_base(""), Ok(String::new()));
        assert_eq!(validate_https_base("   "), Ok(String::new()));
        assert_eq!(
            validate_https_base("http://example.atlassian.net"),
            Err(HttpsBaseError::HttpRejected)
        );
        assert_eq!(
            validate_https_base("example.atlassian.net"),
            Err(HttpsBaseError::NotHttps)
        );
        assert_eq!(
            validate_https_base("https://"),
            Err(HttpsBaseError::NotBareHost)
        );
        assert_eq!(
            validate_https_base("https://example.atlassian.net/jira"),
            Err(HttpsBaseError::NotBareHost)
        );
        assert_eq!(
            validate_https_base("https://example.atlassian.net?x=1"),
            Err(HttpsBaseError::NotBareHost)
        );
        assert_eq!(
            validate_https_base("https://example.atlassian.net/a b"),
            Err(HttpsBaseError::NotBareHost)
        );
        // The `url` crate backs the check: a non-numeric or
        // out-of-range port, an unclosed bracket, and a backslash
        // path are not bare hosts; a hand split would accept
        // them.
        assert_eq!(
            validate_https_base("https://example.atlassian.net:abc"),
            Err(HttpsBaseError::NotBareHost)
        );
        assert_eq!(
            validate_https_base("https://example.atlassian.net:99999"),
            Err(HttpsBaseError::NotBareHost)
        );
        assert_eq!(
            validate_https_base("https://[::1"),
            Err(HttpsBaseError::NotBareHost)
        );
        assert_eq!(
            validate_https_base("https://example.atlassian.net\\jira"),
            Err(HttpsBaseError::NotBareHost)
        );
        // An empty userinfo is normalized away by the parser, so
        // the raw spelling must reject it: `https://@host` keeps
        // the `@` while the parsed host is bare.
        assert_eq!(
            validate_https_base("https://@example.atlassian.net"),
            Err(HttpsBaseError::NotBareHost)
        );
        // A trailing backslash is a path separator to the parser,
        // so the raw spelling must reject it too.
        assert_eq!(
            validate_https_base("https://example.atlassian.net\\"),
            Err(HttpsBaseError::NotBareHost)
        );
        // An underscore host parses, so only the raw-spelling
        // check rejects it.
        assert_eq!(
            validate_https_base("https://example_atlassian.net"),
            Err(HttpsBaseError::NotBareHost)
        );
        assert_eq!(
            validate_https_base("https://example.atlassian.net#frag"),
            Err(HttpsBaseError::NotBareHost)
        );
        // A tab is stripped by the parser, so only the raw
        // whitespace check rejects it.
        assert_eq!(
            validate_https_base("https://example	atlassian.net"),
            Err(HttpsBaseError::NotBareHost)
        );
    }

    #[test]
    fn strip_api_suffix_trims_slashes_and_strips_once() {
        assert_eq!(
            strip_api_suffix("https://host/api/v3", "/api/v3"),
            "https://host"
        );
        assert_eq!(
            strip_api_suffix("https://host/api/v3/", "/api/v3"),
            "https://host"
        );
        assert_eq!(
            strip_api_suffix("https://host/api/v3///", "/api/v3"),
            "https://host"
        );
        assert_eq!(
            strip_api_suffix("https://host/other", "/api/v3"),
            "https://host/other"
        );
        assert_eq!(strip_api_suffix("host", "/api/v3"), "host");
    }

    #[test]
    fn is_http_base_accepts_http_and_https_rejects_the_rest() {
        assert!(is_http_base("https://api.example.com"));
        assert!(is_http_base("http://api.example.com"));
        assert!(is_http_base("HTTPS://API.EXAMPLE.COM"));
        assert!(!is_http_base("https://"));
        assert!(!is_http_base("ftp://api.example.com"));
        assert!(!is_http_base("https://user@api.example.com"));
        assert!(!is_http_base("https://:pass@api.example.com"));
        assert!(!is_http_base("https://api.example.com?a=b"));
        assert!(!is_http_base("https://api.example.com#frag"));
        assert!(!is_http_base("https://api.example.com/a b"));
        assert!(!is_http_base("api.example.com"));
        assert!(!is_http_base("https:///evil"));
        // A non-numeric port is not a base: the parser rejects it.
        assert!(!is_http_base("https://api.example.com:abc"));
        // A `://` in the path is not a scheme delimiter:
        // `https:example.org/path://other` parses as HTTPS with
        // host `example.org`, but the raw spelling carries no
        // authority after the scheme.
        assert!(!is_http_base("https:example.org/path://other"));
        // An empty userinfo is normalized away by the parser, so
        // the raw authority must reject `@` itself.
        assert!(!is_http_base("https://@api.example.com"));
        // A backslash is a path separator to the parser, so a
        // backslash before `@` in the raw authority must not pass
        // as a bare host, and no backslash may appear at all.
        assert!(!is_http_base("https://api.example.com\\@evil.example"));
        assert!(!is_http_base("https://api.example.com\\evil"));
        assert!(!is_http_base("https://api.example.com\\"));
        // The `@` check is scoped to the authority only: a path
        // segment may carry `@`. A future over-broadening to a
        // whole-URL `@` check must fail here.
        assert!(is_http_base("https://api.example.com/@user"));
    }

    #[test]
    fn canonical_url_lowercases_scheme_and_host_keeps_path_case() {
        assert_eq!(
            canonical_url("HTTPS://API.Example.COM/Path/To"),
            "https://api.example.com/Path/To".to_string()
        );
        assert_eq!(
            canonical_url("http://HOST/Path"),
            "http://host/Path".to_string()
        );
    }

    #[test]
    fn canonical_url_drops_default_port_keeps_other_ports() {
        assert_eq!(
            canonical_url("https://host:443/p"),
            "https://host/p".to_string()
        );
        assert_eq!(
            canonical_url("http://host:80/p"),
            "http://host/p".to_string()
        );
        assert_eq!(
            canonical_url("https://host:8443/p"),
            "https://host:8443/p".to_string()
        );
        assert_eq!(
            canonical_url("http://host:8080/p"),
            "http://host:8080/p".to_string()
        );
    }

    /// A leading-zero port canonicalizes to its numeric spelling:
    /// `:0443` drops like `:443`, and `:08443` keeps like
    /// `:8443` -- the parsed port is what compares, never the
    /// original spelling.
    #[test]
    fn canonical_url_normalises_leading_zero_ports() {
        assert_eq!(
            canonical_url("https://host:0443/p"),
            "https://host/p".to_string()
        );
        assert_eq!(
            canonical_url("http://host:080/p"),
            "http://host/p".to_string()
        );
        assert_eq!(
            canonical_url("https://host:08443/p"),
            "https://host:8443/p".to_string()
        );
        assert_eq!(
            canonical_url("https://[::1]:0443/p"),
            "https://[::1]/p".to_string()
        );
    }

    #[test]
    fn canonical_url_keeps_query_and_fragment_case() {
        assert_eq!(
            canonical_url("https://HOST?Q=1"),
            "https://host?Q=1".to_string()
        );
        assert_eq!(
            canonical_url("https://HOST#Frag"),
            "https://host#Frag".to_string()
        );
        assert_eq!(
            canonical_url("https://HOST/p?Q=1"),
            "https://host/p?Q=1".to_string()
        );
        assert_eq!(
            canonical_url("https://HOST/p#Frag"),
            "https://host/p#Frag".to_string()
        );
    }

    #[test]
    fn canonical_url_non_numeric_port_rides_in_host() {
        assert_eq!(
            canonical_url("https://HOST:ABC"),
            "https://host:abc".to_string()
        );
        assert_eq!(
            canonical_url("https://[::1]:ABC"),
            "https://[::1]:abc".to_string()
        );
    }

    #[test]
    fn canonical_url_ipv6_numeric_port_kept_or_dropped() {
        assert_eq!(
            canonical_url("https://[::1]:8080/p"),
            "https://[::1]:8080/p".to_string()
        );
        assert_eq!(
            canonical_url("https://[::1]:443"),
            "https://[::1]".to_string()
        );
        assert_eq!(
            canonical_url("https://[::1]/p"),
            "https://[::1]/p".to_string()
        );
    }

    #[test]
    fn canonical_url_unparsable_spellings_key_trimmed() {
        assert_eq!(canonical_url("example.com/p"), "example.com/p".to_string());
        assert_eq!(canonical_url("ftp://HOST/p"), "ftp://HOST/p".to_string());
        assert_eq!(canonical_url("https:///p"), "https:///p".to_string());
        assert_eq!(
            canonical_url("https://user@HOST/p"),
            "https://user@HOST/p".to_string()
        );
    }
}
