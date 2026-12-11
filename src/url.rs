//! Shared URL-shape helpers: the host part of a URL and the
//! `https://` base validation every instance URL goes through.
//! The per-forge `http://` policy lives with the callers —
//! `validate_https_base` rejects `http://` outright, while the
//! poll guard rejects a schemed host label — so a fix to the
//! shared mechanics lands once, not once per copy.

/// The host part of an API base or host string: the scheme and
/// any path are stripped (`https://api.opensuse.org` and
/// `api.opensuse.org` both give `api.opensuse.org`). The registry
/// labels its clients by host, so the host is what a polled
/// handle's label maps through.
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

/// Validate an `https://` base URL: the scheme check is
/// case-insensitive (RFC 3986); `http://` is rejected explicitly
/// — the loader never upgrades it to https. A trailing slash is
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
    let host = trimmed["https://".len()..].trim_end_matches('/');
    if host.is_empty()
        || host.contains(char::is_whitespace)
        || host.chars().any(|c| matches!(c, '/' | '?' | '#'))
    {
        return Err(HttpsBaseError::NotBareHost);
    }
    Ok(format!("https://{host}"))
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
    }
}
