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
//!
//! Selection: a bug becomes a queue item when it
//! matches the operator's quicksearch and one of the pinned open
//! statuses (`OPEN_STATUSES`), is assigned to one of the
//! configured assignee emails (Bugzilla `assigned_to`), and falls
//! within the broad scope the daemon core passes bugwarden — the
//! quicksearch is the bug scope, the OBS package list never
//! filters bugs. Assignee-only: unassigned bugs do not enter, and
//! every matching bug enters the queue for overview and triage.
//! No severity, priority, or keyword selection — the queue does
//! not triage by them, and keywords are empty on most bugs.

use crate::collectors::encode_query;
use crate::error::{BUGZILLA_AUTH_MARKER, map_keyed_error};
use crate::http::{HttpClient, HttpError};
use crate::sources::{
    ForgeDescription, ForgeKind, ForgeSource, ItemKind, MAX_POLL_PAGES, PartialPoll, PollLedger,
    PollPage, PollScope, RowDedup, RowVerdict, SourceError, SourceHealth, SourceItem,
    bugzilla_handle, parse_failure_description, row_admission,
};
use serde::Deserialize;

/// The Bugzilla host the source polls: the label the ingest maps
/// to the bug record's instance alias, and the instance the bug
/// handle names. One spelling, shared by the poll, the describe,
/// and the ingest.
pub(crate) const BUGZILLA_HOST: &str = "bugzilla.opensuse.org";

/// The API-key variable the daemon reads for Bugzilla. One spelling,
/// shared by the readers and the deployment checks.
pub(crate) const API_KEY_ENV: &str = "BUGZILLA_API_KEY";

/// The open Bugzilla statuses a poll covers. A quicksearch defaults
/// to open bugs, so the statuses are named explicitly to keep the
/// poll to what the queue can act on. The one shared spelling of
/// the open set: the poll, the ingest's open mapping, and the
/// status backstop all read this constant, never a second copy.
pub(crate) const OPEN_STATUSES: &str = "UNCONFIRMED,CONFIRMED,IN_PROGRESS,REOPENED";

/// The closed Bugzilla statuses: a bug in one is provably
/// outside the open set and filters silently. A status in
/// neither set is unknown — the poll cannot prove the bug
/// absent, so it reports truncated instead of sweeping.
const CLOSED_STATUSES: &str = "RESOLVED,VERIFIED,CLOSED";

/// True when `status` is one of the pinned open Bugzilla statuses:
/// the ingest's open mapping for a bug, reading the one shared
/// `OPEN_STATUSES` constant.
pub(crate) fn is_open_status(status: &str) -> bool {
    OPEN_STATUSES.split(',').any(|open| open == status)
}

/// The bug fields one poll reads: exactly the fields a queue item
/// carries — the identity, the title, the state, the reporter, the
/// assignee, and the product/component routing hint. `assigned_to`
/// is read: the poll selects bugs assigned to a configured email.
/// `last_change_time` stays unread — no queue item carries a
/// last-change time, and the queue does not triage by
/// severity, priority, or keywords, so that field stays unread.
const INCLUDE_FIELDS: &str = "id,summary,status,creator,assigned_to,product,component";

/// The search URL for `search`, without any API key. Public reads
/// use this URL as-is; a configured key is appended by
/// [`BugwardenSource::poll`] at request time. `limit` is the most
/// bugs the URL asks for — the poll asks for one more than it
/// returns, so it can tell a truncated leg from a complete one.
/// `assignees` narrows the search server-side: one `assigned_to`
/// parameter per email (Bugzilla ANDs criteria and ORs repeated
/// parameters), so pages arrive dense in matches instead of
/// filling the page cap with non-matches. The poll still filters
/// client-side — the authoritative backstop — but the server-side
/// filter is what keeps sparse matches reachable under the cap.
fn search_url(search: &str, assignees: &[String], limit: u32) -> String {
    let mut url = format!(
        "https://{BUGZILLA_HOST}/rest/bug?quicksearch={}&include_fields={INCLUDE_FIELDS}&bug_status={OPEN_STATUSES}&limit={limit}",
        encode_query(search)
    );
    for assignee in assignees {
        url.push_str(&format!("&assigned_to={}", encode_query(assignee)));
    }
    url
}

/// The by-id read URL for `id`, without any API key. One
/// spelling, shared by the re-check and its tests, so a read that
/// drifted from the tested URL would fail here instead of against
/// the server.
pub(crate) fn bug_url(id: u64) -> String {
    format!("https://{BUGZILLA_HOST}/rest/bug/{id}?include_fields={INCLUDE_FIELDS}")
}

/// One bug from the search answer. Unknown fields are ignored; the
/// answer shape is Bugzilla's, not freshcrab's. The re-check
/// reads a fetched bug's state from another module, so the struct
/// and the fields it reads are crate-visible.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct BugzillaBug {
    pub(crate) id: u64,
    #[serde(default)]
    pub(crate) summary: String,
    #[serde(default)]
    pub(crate) status: String,
    #[serde(default)]
    pub(crate) creator: String,
    #[serde(default)]
    pub(crate) assigned_to: String,
    #[serde(default)]
    pub(crate) product: String,
    #[serde(default)]
    pub(crate) component: String,
}

/// The search answer: the bugs found. `bugs` is required: a
/// response without it is malformed (fail loudly), never an empty
/// list.
#[derive(Debug, Clone, Deserialize)]
struct BugzillaSearchResponse {
    bugs: Vec<BugzillaBug>,
}

/// The bugwarden source: polls Bugzilla for bugs into the queue.
pub struct BugwardenSource<'a> {
    http: &'a dyn HttpClient,
    search: String,
    /// The assignee emails the poll selects for:
    /// only bugs assigned to one of these enter the queue.
    assignees: Vec<String>,
    /// The Bugzilla API key, when configured. Held, never logged;
    /// sent only as the `Bugzilla_api_key` query parameter.
    api_key: Option<String>,
}

impl<'a> BugwardenSource<'a> {
    /// A bugwarden source polling `search` (the configured
    /// `bugzilla_search` quicksearch text) for bugs assigned to
    /// one of `assignees` (the configured `bugzilla_assignees`
    /// emails). `api_key` is the Bugzilla API key
    /// when one is configured (None for public reads); the caller
    /// reads it from the environment or a mounted secret, never
    /// from the repo.
    pub fn new(
        http: &'a dyn HttpClient,
        search: &str,
        assignees: &[String],
        api_key: Option<String>,
    ) -> Self {
        BugwardenSource {
            http,
            search: search.to_string(),
            assignees: assignees.to_vec(),
            api_key,
        }
    }

    /// True when the source is configured to poll: a non-empty
    /// search and at least one assignee email. A search without
    /// assignees selects nobody, so it polls nothing.
    pub fn is_configured(&self) -> bool {
        !self.search.trim().is_empty() && !self.assignees.is_empty()
    }

    /// One page of the search answer: the bugs at `offset`, at most
    /// `limit` of them. The first page omits `offset`, so a
    /// single-page poll requests exactly the URL the search builds.
    /// A request failure is a down forge and a malformed page a
    /// wrong response, as in the poll. The key, when configured,
    /// travels in the request URL, so with a key the request
    /// failure is a fixed string — the error text may echo the URL,
    /// and the key with it. Without a key there is nothing to leak,
    /// so the diagnostic text is kept, and a public 403 is a
    /// local Down: no credential was presented, so it cannot
    /// be a rejected one and must not escape as Forbidden,
    /// which the registry reads as an auth rejection.
    fn fetch_page(&self, offset: u32, limit: u32) -> Result<Vec<BugzillaBug>, SourceError> {
        let mut url = search_url(&self.search, &self.assignees, limit);
        if offset > 0 {
            url.push_str(&format!("&offset={offset}"));
        }
        // The key travels as a query parameter (the header route is
        // not honoured on this instance); the URL with the key is
        // built here and never logged or carried into an error.
        if let Some(key) = &self.api_key {
            url.push_str("&Bugzilla_api_key=");
            url.push_str(&encode_query(key));
        }
        let fetched = if self.api_key.is_some() {
            self.http.get_keyed(&url)
        } else {
            self.http.get(&url)
        };
        let body = fetched.map_err(|e| match e {
            HttpError::NotFound(_) => {
                SourceError::Down("bugzilla search endpoint not found".to_string())
            }
            HttpError::Other(msg) | HttpError::BadRequest(msg) | HttpError::Forbidden(msg)
                if self.api_key.is_none() =>
            {
                SourceError::Down(msg)
            }
            error => map_keyed_error(
                error,
                // Bugzilla carries no distinct rate-limit string:
                // a rate-limit rejection reads the generic failure
                // string, as before.
                "bugzilla request failed",
                BUGZILLA_AUTH_MARKER,
                "bugzilla request forbidden",
                "bugzilla request failed",
            ),
        })?;
        let response: BugzillaSearchResponse = serde_json::from_str(&body).map_err(|e| {
            // A malformed response bails with a wrong-response error
            // carrying only a fixed description of the parse failure:
            // the error's own text is never carried, because a serde
            // data error quotes the offending value (e.g. a mistyped
            // field), which is the forge's own text and the
            // WrongResponse contract forbids it. The kind is kept
            // (syntax vs data vs truncated) so the failure stays
            // diagnosable without quoting anything the forge sent.
            SourceError::WrongResponse(parse_failure_description(&e, "bugzilla search response"))
        })?;
        Ok(response.bugs)
    }

    /// Read one bug by id, for the re-check: a record the poll no
    /// longer lists is read directly, so a closed or reassigned bug
    /// retires even when the poll truncated and the sweep never ran.
    /// `Ok(None)` is a 404: the bug left the server, or this caller
    /// cannot see it — under the poll's visibility (the same key)
    /// that is the same absence the sweep retires on. Any other
    /// failure is an error, never a silent absence: a failed read
    /// leaves the record as it is. A 200 naming no single bug is
    /// malformed, never an empty answer — and the single bug it
    /// names must carry the id that was asked for.
    /// The key, when configured, travels in the request URL, so with
    /// a key the request failure is a fixed string — the error text
    /// may echo the URL, and the key with it. Without a key there is
    /// nothing to leak, so the diagnostic text is kept.
    pub(crate) fn fetch_bug(&self, id: u64) -> Result<Option<BugzillaBug>, SourceError> {
        let mut url = bug_url(id);
        // The key travels as a query parameter (the header route is
        // not honoured on this instance); the URL with the key is
        // built here and never logged or carried into an error.
        if let Some(key) = &self.api_key {
            url.push_str("&Bugzilla_api_key=");
            url.push_str(&encode_query(key));
        }
        let fetched = if self.api_key.is_some() {
            self.http.get_keyed(&url)
        } else {
            self.http.get(&url)
        };
        let body = match fetched {
            Ok(body) => body,
            Err(HttpError::NotFound(_)) => return Ok(None),
            Err(e) => {
                return Err(match e {
                    HttpError::Other(msg)
                    | HttpError::BadRequest(msg)
                    | HttpError::Forbidden(msg)
                        if self.api_key.is_none() =>
                    {
                        SourceError::Down(msg)
                    }
                    error => map_keyed_error(
                        error,
                        "bugzilla request failed",
                        BUGZILLA_AUTH_MARKER,
                        "bugzilla request forbidden",
                        "bugzilla request failed",
                    ),
                });
            }
        };
        let response: BugzillaSearchResponse = serde_json::from_str(&body).map_err(|e| {
            SourceError::WrongResponse(parse_failure_description(&e, "bugzilla bug response"))
        })?;
        let mut bugs = response.bugs;
        if bugs.len() == 1 {
            let bug = bugs.remove(0);
            if bug.id == id {
                Ok(Some(bug))
            } else {
                Err(SourceError::WrongResponse(
                    "bugzilla bug response names a different bug".to_string(),
                ))
            }
        } else {
            Err(SourceError::WrongResponse(
                "bugzilla bug response names no single bug".to_string(),
            ))
        }
    }
}

impl ForgeSource for BugwardenSource<'_> {
    fn kind(&self) -> ForgeKind {
        ForgeKind::Bugwarden
    }

    fn describe(&self) -> ForgeDescription {
        ForgeDescription {
            kind: ForgeKind::Bugwarden,
            instance: BUGZILLA_HOST.to_string(),
            label: format!("bugwarden ({BUGZILLA_HOST})"),
        }
    }

    fn health(&self) -> SourceHealth {
        if self.search.trim().is_empty() {
            SourceHealth::NotConfigured {
                reason: "no bugzilla_search configured".to_string(),
            }
        } else if self.assignees.is_empty() {
            SourceHealth::NotConfigured {
                reason: "no bugzilla_assignees configured".to_string(),
            }
        } else {
            SourceHealth::Up
        }
    }

    fn poll(&self, scope: &PollScope) -> Result<PollPage, SourceError> {
        // The admit-nothing guard runs first, configured or
        // not: no credential presented, empty truncated page.
        if scope.admit_none {
            return Ok(PollPage::empty());
        }
        if self.search.trim().is_empty() {
            return Err(SourceError::NotConfigured(
                "no bugzilla_search configured".to_string(),
            ));
        }
        if self.assignees.is_empty() {
            return Err(SourceError::NotConfigured(
                "no bugzilla_assignees configured".to_string(),
            ));
        }
        // The poll asks for one more than the limit per page and
        // reports truncated when more in-scope items arrive than the
        // limit takes, so a count of exactly the limit is a complete
        // list, never a silent truncation. Pages are fetched until
        // the limit's worth of in-scope items is found or the server
        // is exhausted: the assignee filter runs server-side (the
        // search URL carries one `assigned_to` per configured
        // email), so pages arrive dense in matches, and the scope
        // filter runs client-side before the truncation, so in-scope
        // items past the first window are found instead of hidden
        // by it. The sweep is capped at
        // MAX_POLL_PAGES
        // pages: a narrow scope over a huge result set must not turn
        // one poll into an unbounded sweep, and hitting the cap
        // reports truncated (more may exist).
        let prepared_scope = scope.prepare(ForgeKind::Bugwarden);
        // Assignee emails prepared once, lowercased: the match
        // is case-insensitive, decided by set membership per
        // bug instead of re-scanning the configured list.
        let assignees: std::collections::HashSet<String> = self
            .assignees
            .iter()
            .map(|email| email.to_ascii_lowercase())
            .collect();
        let mut ledger = PollLedger::new(scope);
        let page_size = ledger.probe_page_size(u32::MAX);
        let mut items: Vec<SourceItem> = Vec::new();
        let mut dedup: RowDedup<u64> = RowDedup::new();
        let mut offset: u32 = 0;
        let mut pages = 0;
        // The shared partial-failure rule: a later page
        // failing keeps the pages that answered (truncated);
        // the first page failing reads as the failure.
        let mut partial = PartialPoll::new();
        loop {
            let bugs = match self.fetch_page(offset, page_size) {
                Ok(bugs) => {
                    partial.note_answered();
                    bugs
                }
                Err(error) => {
                    eprintln!("bugwarden: search page at offset {offset} failed ({error})");
                    ledger.note_truncated();
                    partial.note_failure(error)?;
                    break;
                }
            };
            pages += 1;
            let exhausted = bugs.len() < page_size as usize;
            for bug in bugs {
                let target = match (bug.product.as_str(), bug.component.as_str()) {
                    ("", _) => String::new(),
                    (product, "") => product.to_string(),
                    (product, component) => format!("{product}/{component}"),
                };
                // A bug with no product names no target: it cannot
                // be keyed or scoped, so the poll cannot enumerate
                // identities completely — it reports truncated, and
                // the row is dropped before counting toward the
                // limit, so an unkeyable row never consumes a slot
                // a keyable row needs. Before the scope filter, so
                // a named scope that cannot admit an empty target
                // still blocks the sweep. Mirrors the GitLab poll's
                // unkeyable-row handling.
                if !ledger.admit(row_admission(bug.id > 0 && !target.is_empty(), Some(true))) {
                    continue;
                }
                // A repeated row (the offset windows shifted
                // mid-poll) reports truncated: the raw count no
                // longer proves complete enumeration, and a
                // complete poll would sweep the rows never seen.
                // A copy already kept is dropped before counting,
                // so it neither duplicates the item nor consumes
                // a limit slot; a copy dropped by the filters
                // below does not poison a later valid copy.
                if dedup.observe(&bug.id, &mut ledger.truncated) == RowVerdict::DropKeptRepeat {
                    continue;
                }
                if !prepared_scope.admits(&target) {
                    continue;
                }
                // Assignee-only: only bugs assigned
                // to a configured email enter the queue.
                // Unassigned bugs carry an empty `assigned_to`
                // and never match; the match is case-insensitive
                // — Bugzilla emails are matched as addresses,
                // not as exact strings.
                if !assignees.contains(&bug.assigned_to.to_ascii_lowercase()) {
                    continue;
                }
                // Status backstop: only bugs in
                // the pinned open set enter the queue. The search
                // URL already asks the server for `bug_status` in
                // the set, but a server that ignored it must not
                // admit a resolved bug — the check reads the one
                // shared `OPEN_STATUSES` constant, mirroring the
                // assignee backstop above. A known closed status
                // filters silently; an empty or unknown status
                // cannot prove the bug absent, so it drops
                // unkeyable and reports truncated. After the
                // assignee filter, so another assignee's
                // unknown-state bug never truncates this poll.
                // Dropped before counting either way.
                if !ledger.admit(row_admission(
                    true,
                    if is_open_status(&bug.status) {
                        Some(true)
                    } else if CLOSED_STATUSES
                        .split(',')
                        .any(|closed| closed == bug.status)
                    {
                        Some(false)
                    } else {
                        None
                    },
                )) {
                    continue;
                }
                dedup.mark_kept(bug.id);
                items.push(SourceItem::new(
                    bugzilla_handle(BUGZILLA_HOST, bug.id),
                    ForgeKind::Bugwarden,
                    BUGZILLA_HOST.to_string(),
                    bug.summary,
                    bug.creator,
                    ItemKind::Bug,
                    bug.status,
                    target,
                ));
            }
            if ledger.kept_over_limit(items.len()) {
                break;
            }
            if exhausted {
                break;
            }
            if pages >= MAX_POLL_PAGES {
                ledger.note_truncated();
                break;
            }
            offset = offset.saturating_add(page_size);
        }
        partial.finish()?;
        Ok(ledger.finish_capped(items))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::sources::POLL_LIMIT;

    fn bugs_json() -> &'static str {
        r#"{"bugs": [
            {"id": 1285892, "summary": "package fails to build", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"},
            {"id": 914908, "summary": "outdated version", "status": "UNCONFIRMED", "creator": "bob@example.com", "assigned_to": "bob@example.com", "product": "openSUSE Tumbleweed", "component": "bar"}
        ]}"#
    }

    fn assignees() -> Vec<String> {
        vec![
            "alice@example.com".to_string(),
            "bob@example.com".to_string(),
        ]
    }

    #[test]
    fn poll_page_failure_keeps_pages_that_answered() {
        // A later page failing does not discard the pages that
        // answered: their rows stand and the page truncates.
        // The first page failing reads as the failure.
        let search = "foo";
        let scope = PollScope {
            limit: Some(1),
            ..PollScope::default()
        };
        let body = r#"{"bugs": [
            {"id": 7, "summary": "mine", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 8, "summary": "theirs", "status": "CONFIRMED", "creator": "mallory@example.com", "assigned_to": "mallory@example.com", "product": "p", "component": "c"}
        ]}"#;
        let http = FakeHttpClient::new()
            .with(&search_url(search, &assignees(), 2), body)
            .with_status(
                &format!("{}&offset=2", search_url(search, &assignees(), 2)),
                500,
                "boom",
            );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&scope).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.truncated);

        let http =
            FakeHttpClient::new().with_status(&search_url(search, &assignees(), 2), 500, "boom");
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        assert!(matches!(source.poll(&scope), Err(SourceError::Down(_))));
    }

    #[test]
    fn poll_admit_none_searches_nothing() {
        let http = FakeHttpClient::new();
        let source = BugwardenSource::new(&http, "foo", &assignees(), None);
        let page = source.poll(&PollScope::admit_none(None)).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated, "admit-nothing never reads complete");
        assert!(http.gets().is_empty());
        let unconfigured = BugwardenSource::new(&http, "", &[], None);
        let page = unconfigured.poll(&PollScope::admit_none(None)).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated);
        assert!(http.gets().is_empty());
    }

    #[test]
    fn poll_maps_bugs_to_items() {
        let search = "product:openSUSE Tumbleweed";
        let http = FakeHttpClient::new().with(
            &search_url(search, &assignees(), POLL_LIMIT + 1),
            bugs_json(),
        );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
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
    fn poll_admission_drops_zero_id_bug_as_unkeyable() {
        // A bug id is positive: id 0 names no bug, so the row
        // cannot be keyed and the poll reports truncated
        // instead of claiming a complete list.
        let search = "foo";
        let body = r#"{"bugs": [
            {"id": 0, "summary": "zero", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 7, "summary": "real", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "p", "component": "c"}
        ]}"#;
        let http =
            FakeHttpClient::new().with(&search_url(search, &assignees(), POLL_LIMIT + 1), body);
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.truncated);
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
            search_url(search, &assignees(), POLL_LIMIT + 1),
            encode_query(key)
        );
        let http = FakeHttpClient::new().with(&url, bugs_json());
        let source = BugwardenSource::new(&http, search, &assignees(), Some(key.to_string()));
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(!page.truncated);
    }

    #[test]
    fn fetch_bug_returns_the_bug() {
        let http = FakeHttpClient::new().with(
            &bug_url(1285892),
            r#"{"bugs": [{"id": 1285892, "summary": "package fails to build", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"}]}"#,
        );
        let source = BugwardenSource::new(&http, "foo", &assignees(), None);
        let bug = source.fetch_bug(1285892).unwrap().unwrap();
        assert_eq!(bug.id, 1285892);
        assert_eq!(bug.status, "CONFIRMED");
        assert_eq!(bug.assigned_to, "alice@example.com");
        assert_eq!(bug.product, "openSUSE Tumbleweed");
        assert_eq!(bug.component, "foo");
    }

    #[test]
    fn fetch_bug_returns_none_on_404() {
        // A 404 names a bug that left the server (deleted, or not
        // visible to this caller): the re-check reads it as gone,
        // never as a failed read.
        let http = FakeHttpClient::new().with_status(&bug_url(1285892), 404, "not found");
        let source = BugwardenSource::new(&http, "foo", &assignees(), None);
        assert!(source.fetch_bug(1285892).unwrap().is_none());
    }

    #[test]
    fn fetch_bug_with_an_api_key_sends_the_key() {
        // The key travels as the Bugzilla_api_key query parameter,
        // the same as the poll: the fake only answers the exact URL
        // carrying it, so a read that dropped the key would fail here.
        let key = "secret-key-9";
        let url = format!(
            "{}&Bugzilla_api_key={}",
            bug_url(1285892),
            encode_query(key)
        );
        let http = FakeHttpClient::new().with(
            &url,
            r#"{"bugs": [{"id": 1285892, "summary": "package fails to build", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"}]}"#,
        );
        let source = BugwardenSource::new(&http, "foo", &assignees(), Some(key.to_string()));
        assert!(source.fetch_bug(1285892).unwrap().is_some());
    }

    #[test]
    fn fetch_bug_maps_a_malformed_body_to_wrong_response() {
        let http = FakeHttpClient::new().with(&bug_url(1285892), "{not json");
        let source = BugwardenSource::new(&http, "foo", &assignees(), None);
        let err = source.fetch_bug(1285892).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        // The error carries only a fixed description of the
        // parse failure, never the body.
        assert!(!err.to_string().contains("{not json"));
    }

    #[test]
    fn fetch_bug_maps_an_empty_answer_to_wrong_response() {
        // A 200 naming no bug answers nothing: the re-check must
        // never retire a record on an answer that names no bug.
        let http = FakeHttpClient::new().with(&bug_url(1285892), r#"{"bugs": []}"#);
        let source = BugwardenSource::new(&http, "foo", &assignees(), None);
        let err = source.fetch_bug(1285892).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
    }

    #[test]
    fn fetch_bug_maps_a_wrong_id_answer_to_wrong_response() {
        // A 200 naming a single bug with another id answers the
        // wrong bug: retiring on it would mark the wrong record
        // terminal, so the re-check must never accept it.
        let http = FakeHttpClient::new().with(
            &bug_url(1285892),
            r#"{"bugs": [{"id": 9999999, "summary": "another bug", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"}]}"#,
        );
        let source = BugwardenSource::new(&http, "foo", &assignees(), None);
        let err = source.fetch_bug(1285892).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
    }

    #[test]
    fn empty_search_is_not_configured() {
        let http = FakeHttpClient::new();
        let source = BugwardenSource::new(&http, "   ", &assignees(), None);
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
        let http = FakeHttpClient::new().with(
            &search_url(search, &assignees(), POLL_LIMIT + 1),
            "{not json",
        );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        // The error carries only a fixed description of the
        // parse failure, never the body: no proxy-echoed text
        // can land in it.
        assert!(!err.to_string().contains("{not json"));
    }

    #[test]
    fn malformed_response_data_error_carries_no_forge_text() {
        // A serde data error quotes the offending value, so the
        // error carries only a fixed description of the failure:
        // neither the mistyped value nor any other field lands in
        // the diagnostic. The WrongResponse contract forbids the
        // forge's own text, whatever the parse failure kind.
        let search = "foo";
        let body = r#"{"bugs": [{"id": "not-a-number", "summary": "s", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"}]}"#;
        let http =
            FakeHttpClient::new().with(&search_url(search, &assignees(), POLL_LIMIT + 1), body);
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        assert!(!err.to_string().contains("not-a-number"));
        assert!(!err.to_string().contains("CONFIRMED"));
        assert!(err.to_string().contains("unexpected value"));
    }

    #[test]
    fn transport_failure_is_down_not_wrong_response() {
        let search = "foo";
        let http = FakeHttpClient::new().with_status(
            &search_url(search, &assignees(), POLL_LIMIT + 1),
            500,
            "internal error",
        );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::Down(_))
        ));
    }

    fn many_bugs_json(count: u64) -> String {
        let bugs: Vec<String> = (1..=count)
            .map(|id| {
                format!(
                    r#"{{"id": {id}, "summary": "bug {id}", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"}}"#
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
            &search_url(search, &assignees(), POLL_LIMIT + 1),
            &many_bugs_json(POLL_LIMIT as u64 + 1),
        );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), POLL_LIMIT as usize);
        // Exactly the limit: complete, never truncated.
        let http = FakeHttpClient::new().with(
            &search_url(search, &assignees(), POLL_LIMIT + 1),
            &many_bugs_json(POLL_LIMIT as u64),
        );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), POLL_LIMIT as usize);
    }

    #[test]
    fn poll_applies_the_scope_and_its_limit() {
        let search = "foo";
        // The first page is full (two bugs for a limit of one),
        // so the poll fetches the next page to learn whether more
        // in-scope items exist: that page is empty, so the poll is
        // complete, not truncated.
        let http = FakeHttpClient::new()
            .with(&search_url(search, &assignees(), 2), bugs_json())
            .with(
                &format!("{}&offset=2", search_url(search, &assignees(), 2)),
                r#"{"bugs": []}"#,
            );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let scope = PollScope {
            repositories: vec!["openSUSE Tumbleweed/foo".to_string()],
            limit: Some(1),
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        // Two bugs matched, one in scope: the limit took it, and
        // the empty next page proves no more in-scope items exist.
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].target, "openSUSE Tumbleweed/foo");
    }

    #[test]
    fn empty_component_renders_no_trailing_slash() {
        let search = "foo";
        let body = r#"{"bugs": [
            {"id": 1, "summary": "no component", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": ""},
            {"id": 2, "summary": "no product", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "", "component": "c"}
        ]}"#;
        let http =
            FakeHttpClient::new().with(&search_url(search, &assignees(), POLL_LIMIT + 1), body);
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items[0].target, "p");
        // A bug with no product names no target: it is dropped
        // before counting, and the poll reports truncated for it.
        assert_eq!(page.items.len(), 1);
        assert!(page.truncated);
    }

    #[test]
    fn poll_drops_empty_target_rows_before_the_limit() {
        // An unkeyable row must not consume a limit slot: with a
        // limit of one, the keyable bug still comes back, and the
        // poll reports truncated for the dropped row.
        let search = "foo";
        let body = r#"{"bugs": [
            {"id": 1, "summary": "no product", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "", "component": "c"},
            {"id": 2, "summary": "good", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"}
        ]}"#;
        let http = FakeHttpClient::new()
            .with(&search_url(search, &assignees(), 2), body)
            .with(
                &format!("{}&offset=2", search_url(search, &assignees(), 2)),
                r#"{"bugs": []}"#,
            );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(1),
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].target, "p/c");
    }

    #[test]
    fn rejected_key_never_reaches_the_error() {
        // A rejected key is an auth rejection, typed: the keyed
        // read maps 401 to AuthRejected, and the poll answers
        // with the fixed marker string, so no key or URL text
        // reaches the error (and the logs) — and the daemon's
        // breaker trips instead of re-presenting the key.
        let search = "foo";
        let key = "secret-key-9";
        let url = format!(
            "{}&Bugzilla_api_key={}",
            search_url(search, &assignees(), POLL_LIMIT + 1),
            encode_query(key)
        );
        let http = FakeHttpClient::new().with_status(&url, 401, "unauthorized");
        let source = BugwardenSource::new(&http, search, &assignees(), Some(key.to_string()));
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::AuthRejected(_)));
        let text = err.to_string();
        assert!(!text.contains(key), "error leaks the key: {text}");
        assert!(
            !text.contains("Bugzilla_api_key"),
            "error names the key parameter: {text}"
        );
        assert!(
            !text.contains("bugzilla.opensuse.org"),
            "error carries the request URL: {text}"
        );
        assert_eq!(text, "source auth rejected: bugzilla rejected the API key");
    }

    #[test]
    fn keyed_server_failure_hides_the_url() {
        // Same redaction for a non-auth failure: a 500 carries the
        // request URL in its text too.
        let search = "foo";
        let key = "secret-key-9";
        let url = format!(
            "{}&Bugzilla_api_key={}",
            search_url(search, &assignees(), POLL_LIMIT + 1),
            encode_query(key)
        );
        let http = FakeHttpClient::new().with_status(&url, 500, "internal error");
        let source = BugwardenSource::new(&http, search, &assignees(), Some(key.to_string()));
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Down(_)));
        let text = err.to_string();
        assert!(!text.contains(key), "error leaks the key: {text}");
        assert!(
            !text.contains("bugzilla.opensuse.org"),
            "error carries the request URL: {text}"
        );
        assert_eq!(text, "source down: bugzilla request failed");
    }

    #[test]
    fn public_request_failure_keeps_the_diagnostic() {
        // Without a key there is nothing to leak: the failure keeps
        // the status and URL, so a down forge stays debuggable.
        let search = "foo";
        let http = FakeHttpClient::new().with_status(
            &search_url(search, &assignees(), POLL_LIMIT + 1),
            500,
            "internal error",
        );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Down(_)));
        assert!(err.to_string().contains("http status: 500"));
        assert!(err.to_string().contains("bugzilla.opensuse.org"));
    }

    #[test]
    fn public_bad_request_keeps_the_diagnostic() {
        // Without a key there is nothing to leak: a 400 keeps the
        // status and URL like a 500 does — the shared BadRequest
        // variant must not silently turn it into a fixed string.
        let search = "foo";
        let http = FakeHttpClient::new().with_status(
            &search_url(search, &assignees(), POLL_LIMIT + 1),
            400,
            "bad request",
        );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Down(_)));
        assert!(err.to_string().contains("http status: 400"));
        assert!(err.to_string().contains("bugzilla.opensuse.org"));
    }

    #[test]
    fn public_forbidden_is_down_not_an_auth_rejection() {
        // No key is configured, so a public 403 cannot be a
        // rejected credential: it stays local to this source
        // (Down, a registry skip) instead of escaping as
        // Forbidden, which the registry reads as an auth
        // rejection and drops the whole poll for. The by-id
        // re-check read is the same public shape.
        let search = "foo";
        let http = FakeHttpClient::new()
            .with_status(
                &search_url(search, &assignees(), POLL_LIMIT + 1),
                403,
                "forbidden",
            )
            .with_status(&bug_url(1234567), 403, "forbidden");
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Down(_)), "{err}");
        assert!(err.to_string().contains("http status: 403"), "{err}");
        let err = source.fetch_bug(1234567).unwrap_err();
        assert!(matches!(err, SourceError::Down(_)), "{err}");
        // With a key configured the same 403 is a credentialed
        // refusal and stays Forbidden.
        let key = "secret-key-9";
        let url = format!(
            "{}&Bugzilla_api_key={}",
            search_url(search, &assignees(), POLL_LIMIT + 1),
            encode_query(key)
        );
        let http = FakeHttpClient::new().with_status(&url, 403, "forbidden");
        let source = BugwardenSource::new(&http, search, &assignees(), Some(key.to_string()));
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Forbidden(_)), "{err}");
        assert!(!err.to_string().contains(key), "{err}");
    }

    #[test]
    fn missing_bugs_field_is_wrong_response() {
        // A response without `bugs` is malformed, never an empty
        // list: the field is required, so a shape change fails
        // loudly instead of polling nothing.
        let search = "foo";
        let http =
            FakeHttpClient::new().with(&search_url(search, &assignees(), POLL_LIMIT + 1), "{}");
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        // A missing field is a data error, so the failure carries
        // the fixed data-error description, never the serde text.
        assert!(err.to_string().contains("unexpected value"));
        // An empty list, by contrast, is a real answer: no bugs,
        // no truncation.
        let http = FakeHttpClient::new().with(
            &search_url(search, &assignees(), POLL_LIMIT + 1),
            r#"{"bugs": []}"#,
        );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.items.is_empty());
        assert!(!page.truncated);
    }

    #[test]
    fn poll_finds_in_scope_items_past_the_first_window() {
        // Take-before-filter hid in-scope items past the first
        // window: with a limit of one, a first page of only
        // out-of-scope bugs left the in-scope bug on the next page
        // unseen, and the poll reported truncated with no items.
        // The poll pages until the limit's worth of in-scope items
        // is found or the server is exhausted.
        let search = "foo";
        let first = r#"{"bugs": [
            {"id": 1, "summary": "out of scope", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "bar"},
            {"id": 2, "summary": "also out of scope", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "bar"}
        ]}"#;
        let second = r#"{"bugs": [
            {"id": 3, "summary": "in scope", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "foo"}
        ]}"#;
        let http = FakeHttpClient::new()
            .with(&search_url(search, &assignees(), 2), first)
            .with(
                &format!("{}&offset=2", search_url(search, &assignees(), 2)),
                second,
            );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let scope = PollScope {
            repositories: vec!["p/foo".to_string()],
            limit: Some(1),
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].handle, "bugzilla:bugzilla.opensuse.org:3");
    }

    #[test]
    fn poll_reports_truncation_after_filtering() {
        // Truncation is counted after the scope filter: two
        // in-scope items across two pages with a limit of one is
        // truncated, even though no single page overflowed.
        let search = "foo";
        let first = r#"{"bugs": [
            {"id": 1, "summary": "in scope", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "foo"},
            {"id": 2, "summary": "out of scope", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "bar"}
        ]}"#;
        let second = r#"{"bugs": [
            {"id": 3, "summary": "in scope too", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "foo"}
        ]}"#;
        let http = FakeHttpClient::new()
            .with(&search_url(search, &assignees(), 2), first)
            .with(
                &format!("{}&offset=2", search_url(search, &assignees(), 2)),
                second,
            );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let scope = PollScope {
            repositories: vec!["p/foo".to_string()],
            limit: Some(1),
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].handle, "bugzilla:bugzilla.opensuse.org:1");
    }

    #[test]
    fn poll_caps_the_page_sweep() {
        // A narrow scope over a long result set stops after
        // MAX_POLL_PAGES pages and reports truncated instead of
        // sweeping the whole result set in one poll.
        let search = "foo";
        let mut http = FakeHttpClient::new();
        for page in 0..MAX_POLL_PAGES {
            let offset = page * 2;
            let url = if offset == 0 {
                search_url(search, &assignees(), 2)
            } else {
                format!("{}&offset={offset}", search_url(search, &assignees(), 2))
            };
            http = http.with(&url, &many_bugs_json(2));
        }
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let scope = PollScope {
            repositories: vec!["p/foo".to_string()],
            limit: Some(1),
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert!(page.items.is_empty());
    }

    #[test]
    fn poll_selects_only_bugs_assigned_to_configured_emails() {
        // Assignee-only: a bug assigned to someone
        // else, and an unassigned bug, never enter the queue —
        // only the configured assignees' bugs do.
        let search = "foo";
        let body = r#"{"bugs": [
            {"id": 1, "summary": "mine", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 2, "summary": "someone else's", "status": "CONFIRMED", "creator": "a", "assigned_to": "carol@example.com", "product": "p", "component": "c"},
            {"id": 3, "summary": "unassigned", "status": "CONFIRMED", "creator": "a", "assigned_to": "", "product": "p", "component": "c"},
            {"id": 4, "summary": "also mine", "status": "CONFIRMED", "creator": "a", "assigned_to": "bob@example.com", "product": "p", "component": "c"}
        ]}"#;
        let http =
            FakeHttpClient::new().with(&search_url(search, &assignees(), POLL_LIMIT + 1), body);
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "bugzilla:bugzilla.opensuse.org:1");
        assert_eq!(page.items[1].handle, "bugzilla:bugzilla.opensuse.org:4");
    }

    #[test]
    fn poll_drops_bugs_outside_the_open_set_even_when_the_server_lists_them() {
        // Status backstop: the server was asked
        // for the pinned open statuses, but it listed resolved
        // bugs anyway — the poll drops them before counting.
        let search = "foo";
        let body = r#"{"bugs": [
            {"id": 1, "summary": "open", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 2, "summary": "resolved", "status": "RESOLVED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 3, "summary": "closed", "status": "CLOSED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 4, "summary": "verified", "status": "VERIFIED", "creator": "a", "assigned_to": "bob@example.com", "product": "p", "component": "c"},
            {"id": 5, "summary": "reopened", "status": "REOPENED", "creator": "a", "assigned_to": "bob@example.com", "product": "p", "component": "c"}
        ]}"#;
        let http =
            FakeHttpClient::new().with(&search_url(search, &assignees(), POLL_LIMIT + 1), body);
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "bugzilla:bugzilla.opensuse.org:1");
        assert_eq!(page.items[1].handle, "bugzilla:bugzilla.opensuse.org:5");
    }

    #[test]
    fn poll_admission_unknown_status_truncates_known_closed_filters() {
        // A known closed status is filtered silently, but an
        // empty or unknown status cannot prove the bug absent:
        // it drops unkeyable and the poll reports truncated
        // instead of sweeping the record on a complete claim.
        let search = "foo";
        let body = r#"{"bugs": [
            {"id": 1, "summary": "open", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 2, "summary": "resolved", "status": "RESOLVED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 3, "summary": "unknown", "status": "ASSIGNED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 4, "summary": "stateless", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"}
        ]}"#;
        let http =
            FakeHttpClient::new().with(&search_url(search, &assignees(), POLL_LIMIT + 1), body);
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.truncated);
    }

    #[test]
    fn poll_drops_closed_bugs_before_the_limit() {
        // A dropped bug never consumes a limit slot: with a
        // limit of one, the open bug still comes back even when
        // the resolved bug arrives first.
        let search = "foo";
        let body = r#"{"bugs": [
            {"id": 1, "summary": "resolved", "status": "RESOLVED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"},
            {"id": 2, "summary": "open", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"}
        ]}"#;
        let http = FakeHttpClient::new()
            .with(&search_url(search, &assignees(), 2), body)
            .with(
                &format!("{}&offset=2", search_url(search, &assignees(), 2)),
                r#"{"bugs": []}"#,
            );
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(1),
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].handle, "bugzilla:bugzilla.opensuse.org:2");
    }

    #[test]
    fn poll_without_assignees_is_not_configured() {
        // A search without assignees selects nobody: the source
        // reports NotConfigured and polls nothing.
        let search = "foo";
        let http =
            FakeHttpClient::new().with(&search_url(search, &[], POLL_LIMIT + 1), bugs_json());
        let source = BugwardenSource::new(&http, search, &[], None);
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
    fn assignee_match_is_case_insensitive() {
        let search = "foo";
        let body = r#"{"bugs": [
            {"id": 1, "summary": "mine", "status": "CONFIRMED", "creator": "a", "assigned_to": "alice@example.com", "product": "p", "component": "c"}
        ]}"#;
        let http = FakeHttpClient::new().with(
            &search_url(search, &["Alice@Example.com".to_string()], POLL_LIMIT + 1),
            body,
        );
        let source = BugwardenSource::new(&http, search, &["Alice@Example.com".to_string()], None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
    }

    #[test]
    fn search_url_requests_assigned_to() {
        // The poll reads `assigned_to`: the field list pins it,
        // so a drop is caught here, not by a silent empty poll.
        // The assignees travel server-side too: one `assigned_to`
        // per email, percent-encoded, so pages arrive dense in
        // matches instead of filling the cap with non-matches.
        let url = search_url("foo", &assignees(), POLL_LIMIT + 1);
        assert!(
            url.contains("include_fields=id,summary,status,creator,assigned_to,product,component")
        );
        assert!(url.contains("&assigned_to=alice%40example.com"));
        assert!(url.contains("&assigned_to=bob%40example.com"));
        assert!(!search_url("foo", &[], POLL_LIMIT + 1).contains("&assigned_to="));
    }

    #[test]
    fn poll_duplicate_bugs_truncate_and_dedup() {
        // A repeated row (offset windows shifted mid-poll) must
        // not duplicate the item or consume a limit slot, and
        // the poll reports truncated: the raw count no longer
        // proves the list was enumerated completely.
        let search = "product:openSUSE Tumbleweed";
        let body = r#"{"bugs": [
            {"id": 1285892, "summary": "package fails to build", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"},
            {"id": 1285892, "summary": "package fails to build", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"},
            {"id": 914908, "summary": "outdated version", "status": "UNCONFIRMED", "creator": "bob@example.com", "assigned_to": "bob@example.com", "product": "openSUSE Tumbleweed", "component": "bar"}
        ]}"#;
        let http =
            FakeHttpClient::new().with(&search_url(search, &assignees(), POLL_LIMIT + 1), body);
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
    }

    #[test]
    fn poll_filtered_first_duplicate_keeps_valid_later_copy() {
        // The first copy is filtered out (assigned to nobody
        // configured); the valid later copy of the same bug is
        // kept once, and the repeat still reports truncated: a
        // dropped copy must not poison the valid one.
        let search = "product:openSUSE Tumbleweed";
        let body = r#"{"bugs": [
            {"id": 1285892, "summary": "filtered copy", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "mallory@example.com", "product": "openSUSE Tumbleweed", "component": "foo"},
            {"id": 1285892, "summary": "valid copy", "status": "CONFIRMED", "creator": "alice@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"},
            {"id": 914908, "summary": "outdated version", "status": "UNCONFIRMED", "creator": "bob@example.com", "assigned_to": "bob@example.com", "product": "openSUSE Tumbleweed", "component": "bar"}
        ]}"#;
        let http =
            FakeHttpClient::new().with(&search_url(search, &assignees(), POLL_LIMIT + 1), body);
        let source = BugwardenSource::new(&http, search, &assignees(), None);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].title, "valid copy");
    }
}
