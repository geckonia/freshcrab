//! The bugwarden source: Bugzilla bugs polled into the queue, like
//! a forge.
//!
//! Bugzilla is not geectl-covered, so this source reads it directly
//! over the shared HTTP client, following the collectors' pattern
//! (`src/http.rs`): a plain GET on the public REST API
//! (`GET /rest/bug`), no forge logic beyond the one search. Public
//! reads work without authentication; when an API key is configured
//! it travels as the `Bugzilla_api_key` query parameter — the header
//! placement is not honoured on this instance (proven with the real
//! key sent directly), so the query parameter is the working route.
//! The key is never logged: it is appended to the URL at request
//! time and never appears in an error or a report.
//!
//! The search is the configured `bugzilla_search` quicksearch text
//! (a product/component query). An empty search leaves the source
//! unconfigured: it reports NotConfigured and polls nothing, instead
//! of polling an unbounded bug list.

use crate::http::{HttpClient, HttpError};
use crate::sources::{
    bugzilla_handle, ForgeDescription, ForgeKind, ForgeSource, ItemKind, PollPage, PollScope,
    SourceError, SourceHealth, SourceItem,
};
use serde::Deserialize;

/// The Bugzilla REST base. Only this host is ever read.
const BUGZILLA_BASE: &str = "https://bugzilla.opensuse.org";

/// How many bugs one poll returns at most. The poll is a discovery
/// sweep, not a full dump; it asks for one more than the limit and
/// reports truncated when the extra arrives, so a count of exactly
/// the limit is a complete list, never a silent truncation.
const POLL_LIMIT: u32 = 100;

/// The open Bugzilla statuses a poll covers. A quicksearch defaults
/// to open bugs, so the statuses are named explicitly to keep the
/// poll to what the queue can act on.
const OPEN_STATUSES: &str = "UNCONFIRMED,CONFIRMED,IN_PROGRESS,REOPENED";

/// The bug fields one poll reads: the identity, the title, the
/// state, the reporter, and the product/component routing hint.
const INCLUDE_FIELDS: &str =
    "id,summary,status,creator,assigned_to,product,component,last_change_time";

/// Percent-encode a query value (RFC 3986 unreserved set kept
/// bare). The standard library has no URL encoder; the search text
/// is user input through the config, so it is encoded rather than
/// interpolated raw.
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The search URL for `search`, without any API key. Public reads
/// use this URL as-is; a configured key is appended by
/// [`BugwardenSource::poll`] at request time. `limit` is the most
/// bugs the URL asks for — the poll asks for one more than it
/// returns, so it can tell a truncated leg from a complete one.
fn search_url(search: &str, limit: u32) -> String {
    format!(
        "{BUGZILLA_BASE}/rest/bug?quicksearch={}&include_fields={INCLUDE_FIELDS}&bug_status={OPEN_STATUSES}&limit={limit}",
        percent_encode(search)
    )
}

/// One bug from the search answer. Unknown fields are ignored; the
/// answer shape is Bugzilla's, not freshcrab's.
#[derive(Debug, Clone, Deserialize)]
struct BugzillaBug {
    id: u64,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    creator: String,
    #[serde(default)]
    product: String,
    #[serde(default)]
    component: String,
}

/// The search answer: the bugs found.
#[derive(Debug, Clone, Deserialize)]
struct BugzillaSearchResponse {
    #[serde(default)]
    bugs: Vec<BugzillaBug>,
}

/// The bugwarden source: polls Bugzilla for bugs into the queue.
pub struct BugwardenSource<'a> {
    http: &'a dyn HttpClient,
    search: String,
    /// The Bugzilla API key, when configured. Held, never logged;
    /// sent only as the `Bugzilla_api_key` query parameter.
    api_key: Option<String>,
}

impl<'a> BugwardenSource<'a> {
    /// A bugwarden source polling `search` (the configured
    /// `bugzilla_search` quicksearch text). `api_key` is the
    /// Bugzilla API key when one is configured (None for public
    /// reads); the caller reads it from the environment or a
    /// mounted secret, never from the repo.
    pub fn new(http: &'a dyn HttpClient, search: &str, api_key: Option<String>) -> Self {
        BugwardenSource {
            http,
            search: search.to_string(),
            api_key,
        }
    }

    /// True when the source is configured to poll (a non-empty search).
    pub fn is_configured(&self) -> bool {
        !self.search.trim().is_empty()
    }
}

impl ForgeSource for BugwardenSource<'_> {
    fn kind(&self) -> ForgeKind {
        ForgeKind::Bugwarden
    }

    fn describe(&self) -> ForgeDescription {
        ForgeDescription {
            kind: ForgeKind::Bugwarden,
            instance: "bugzilla.opensuse.org".to_string(),
            label: "bugwarden (bugzilla.opensuse.org)".to_string(),
        }
    }

    fn health(&self) -> SourceHealth {
        if self.is_configured() {
            SourceHealth::Up
        } else {
            SourceHealth::NotConfigured {
                reason: "no bugzilla_search configured".to_string(),
            }
        }
    }

    fn poll(&self, scope: &PollScope) -> Result<PollPage, SourceError> {
        if !self.is_configured() {
            return Err(SourceError::NotConfigured(
                "no bugzilla_search configured".to_string(),
            ));
        }
        // The poll asks for one more than the limit and reports
        // truncated when the extra arrives, so a count of exactly
        // the limit is a complete list, never a silent truncation.
        let limit = scope
            .limit
            .map(|limit| u32::try_from(limit).unwrap_or(u32::MAX))
            .unwrap_or(POLL_LIMIT);
        let mut url = search_url(&self.search, limit.saturating_add(1));
        // The key travels as a query parameter (the header route is
        // not honoured on this instance); the URL with the key is
        // built here and never logged or carried into an error.
        if let Some(key) = &self.api_key {
            url.push_str("&Bugzilla_api_key=");
            url.push_str(&percent_encode(key));
        }
        let body = self.http.get(&url).map_err(|e| match e {
            HttpError::AuthRejected(_) => {
                SourceError::Down("bugzilla rejected the API key".to_string())
            }
            HttpError::NotFound(_) => {
                SourceError::Down("bugzilla search endpoint not found".to_string())
            }
            HttpError::Other(msg) => SourceError::Down(msg),
        })?;
        let response: BugzillaSearchResponse = serde_json::from_str(&body).map_err(|e| {
            // A malformed response bails with a wrong-response error
            // carrying the trace: the first 200 chars of what the
            // forge sent, so the failure names the body, not just
            // the parse error.
            let trace: String = body.chars().take(200).collect();
            SourceError::WrongResponse(format!("{e}: {trace}"))
        })?;
        let truncated = response.bugs.len() > limit as usize;
        let items: Vec<SourceItem> = response
            .bugs
            .into_iter()
            .take(limit as usize)
            .map(|bug| {
                let target = match (bug.product.as_str(), bug.component.as_str()) {
                    ("", _) => String::new(),
                    (product, "") => product.to_string(),
                    (product, component) => format!("{product}/{component}"),
                };
                SourceItem {
                    handle: bugzilla_handle("bugzilla.opensuse.org", bug.id),
                    forge: ForgeKind::Bugwarden,
                    instance: "bugzilla.opensuse.org".to_string(),
                    title: bug.summary,
                    author: bug.creator,
                    kind: ItemKind::Bug,
                    status: bug.status,
                    target,
                }
            })
            .filter(|item| scope.admits(&item.target))
            .collect();
        Ok(PollPage { items, truncated })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    fn bugs_json() -> &'static str {
        r#"{"bugs": [
            {"id": 1285892, "summary": "package fails to build", "status": "CONFIRMED", "creator": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"},
            {"id": 914908, "summary": "outdated version", "status": "UNCONFIRMED", "creator": "bob@example.com", "product": "openSUSE Tumbleweed", "component": "bar"}
        ]}"#
    }

    #[test]
    fn poll_maps_bugs_to_items() {
        let search = "product:openSUSE Tumbleweed";
        let http = FakeHttpClient::new().with(&search_url(search, POLL_LIMIT + 1), bugs_json());
        let source = BugwardenSource::new(&http, search, None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        let items = page.items;
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].handle, "bugzilla:bugzilla.opensuse.org:1285892");
        assert_eq!(items[0].forge, ForgeKind::Bugwarden);
        assert_eq!(items[0].kind, ItemKind::Bug);
        assert_eq!(items[0].title, "package fails to build");
        assert_eq!(items[0].author, "alice@example.com");
        assert_eq!(items[0].status, "CONFIRMED");
        assert_eq!(items[0].target, "openSUSE Tumbleweed/foo");
        assert_eq!(items[1].handle, "bugzilla:bugzilla.opensuse.org:914908");
    }

    #[test]
    fn poll_with_an_api_key_sends_the_key() {
        // The key travels as the Bugzilla_api_key query parameter:
        // the fake only answers the exact URL carrying it, so a
        // poll that dropped the key would fail here.
        let search = "foo";
        let key = "secret-key-9";
        let url = format!(
            "{}&Bugzilla_api_key={}",
            search_url(search, POLL_LIMIT + 1),
            percent_encode(key)
        );
        let http = FakeHttpClient::new().with(&url, bugs_json());
        let source = BugwardenSource::new(&http, search, Some(key.to_string()));
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(!page.truncated);
    }

    #[test]
    fn empty_search_is_not_configured() {
        let http = FakeHttpClient::new();
        let source = BugwardenSource::new(&http, "   ", None);
        assert!(!source.is_configured());
        assert!(matches!(
            source.health(),
            SourceHealth::NotConfigured { .. }
        ));
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
    }

    #[test]
    fn malformed_response_is_wrong_response() {
        let search = "foo";
        let http = FakeHttpClient::new().with(&search_url(search, POLL_LIMIT + 1), "{not json");
        let source = BugwardenSource::new(&http, search, None);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        // The trace carries what the forge sent.
        assert!(err.to_string().contains("{not json"));
    }

    #[test]
    fn transport_failure_is_down_not_wrong_response() {
        let search = "foo";
        let http = FakeHttpClient::new().with_status(
            &search_url(search, POLL_LIMIT + 1),
            500,
            "internal error",
        );
        let source = BugwardenSource::new(&http, search, None);
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::Down(_))
        ));
    }

    fn many_bugs_json(count: u64) -> String {
        let bugs: Vec<String> = (0..count)
            .map(|id| {
                format!(
                    r#"{{"id": {id}, "summary": "bug {id}", "status": "CONFIRMED", "creator": "a", "product": "p", "component": "c"}}"#
                )
            })
            .collect();
        format!(r#"{{"bugs": [{}]}}"#, bugs.join(", "))
    }

    #[test]
    fn poll_reports_truncation_at_the_limit() {
        // One more bug than the limit: truncated, and only the
        // limit's worth of items come back.
        let search = "foo";
        let http = FakeHttpClient::new().with(
            &search_url(search, POLL_LIMIT + 1),
            &many_bugs_json(POLL_LIMIT as u64 + 1),
        );
        let source = BugwardenSource::new(&http, search, None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), POLL_LIMIT as usize);
        // Exactly the limit: complete, never truncated.
        let http = FakeHttpClient::new().with(
            &search_url(search, POLL_LIMIT + 1),
            &many_bugs_json(POLL_LIMIT as u64),
        );
        let source = BugwardenSource::new(&http, search, None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), POLL_LIMIT as usize);
    }

    #[test]
    fn poll_applies_the_scope_and_its_limit() {
        let search = "foo";
        let http = FakeHttpClient::new().with(&search_url(search, 2), bugs_json());
        let source = BugwardenSource::new(&http, search, None);
        let scope = PollScope {
            repositories: vec!["openSUSE Tumbleweed/foo".to_string()],
            limit: Some(1),
        };
        let page = source.poll(&scope).unwrap();
        // Two bugs matched, the limit took one: truncated.
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].target, "openSUSE Tumbleweed/foo");
    }

    #[test]
    fn empty_component_renders_no_trailing_slash() {
        let search = "foo";
        let body = r#"{"bugs": [
            {"id": 1, "summary": "no component", "status": "CONFIRMED", "creator": "a", "product": "p", "component": ""},
            {"id": 2, "summary": "no product", "status": "CONFIRMED", "creator": "a", "product": "", "component": "c"}
        ]}"#;
        let http = FakeHttpClient::new().with(&search_url(search, POLL_LIMIT + 1), body);
        let source = BugwardenSource::new(&http, search, None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items[0].target, "p");
        assert_eq!(page.items[1].target, "");
    }

    #[test]
    fn percent_encode_keeps_unreserved_bare() {
        assert_eq!(percent_encode("a b:c/d"), "a%20b%3Ac%2Fd");
        assert_eq!(
            percent_encode("openSUSE_Tumbleweed-1.0~x"),
            "openSUSE_Tumbleweed-1.0~x"
        );
    }
}
