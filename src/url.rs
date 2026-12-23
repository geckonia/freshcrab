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
/// key in trailing-slash-trimmed form, without canonicalization. The `url` crate does not cover this:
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
