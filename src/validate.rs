//! Shared input-validation predicates: the trim, empty-check,
//! and whitespace-check shape every list validator repeats, plus
//! the per-list value rules. Config validators, the CLI, the
//! sources, and the future web handlers read these instead of
//! restating them; the per-list error messages stay with the
//! callers. Predicates operate on the value as given — callers
//! trim first, then check, then keep the trimmed form.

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

/// True when the value is an `owner/repo` pair: exactly one `/`,
/// both halves non-empty, no whitespace. (The GitHub repos rule.)
pub fn is_owner_repo(value: &str) -> bool {
    crate::ident::split_repository(crate::sources::ForgeKind::GitHub, value).is_some()
        && no_whitespace(value)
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn is_owner_repo_needs_exactly_one_slash() {
        assert!(is_owner_repo("owner/repo"));
        assert!(!is_owner_repo("owner"));
        assert!(!is_owner_repo("owner/repo/extra"));
        assert!(!is_owner_repo("/repo"));
        assert!(!is_owner_repo("owner/"));
        assert!(!is_owner_repo("owner /repo"));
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
