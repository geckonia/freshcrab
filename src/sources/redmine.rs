//! The Redmine source: Redmine issues polled into the queue, like
//! a forge. The instance this serves is progress.opensuse.org —
//! the Redmine ruprogress-mcp exposes to MCP clients — and the
//! poll reads the same REST API that server wraps.
//!
//! Redmine is not geectl-covered, so this source reads it
//! directly over the shared HTTP client, following the bugwarden
//! and Jira pattern: a plain GET on the REST API
//! (`GET /issues.json`), no client crate. The API key travels in
//! the `X-Redmine-API-Key` header, never as a `key=` query
//! parameter — query strings end up in server and proxy logs —
//! and never in an error. There is no anonymous read: a source
//! without a key reports NotConfigured and polls nothing.
//!
//! Selection: an issue becomes a queue item when it is open
//! (`status_id=open`), assigned to one of the configured user ids
//! (`redmine_assignees`), and falls within the scope the daemon
//! core passes. Assignee-only, like bugwarden: unassigned issues
//! do not enter, and every matching issue enters the queue for
//! overview and triage. No project, tracker, priority, or
//! severity selection — the queue does not triage by them, and
//! the assignee list is the scope. Redmine filters on one
//! assignee per request, so the poll runs one leg per configured
//! user id and deduplicates by issue id.
//!
//! The item status is the machine spelling `open`: Redmine status
//! names are workflow-defined per instance, so the name cannot
//! say whether an issue is open — the `closed_on` backstop does:
//! absent is open, a valid timestamp is closed, and an empty or
//! unparsable value is unknown and reports truncated.
//! The author is the numeric user id, the stable identity; the
//! display name is display-only and is not carried.

use crate::error::map_keyed_error;
use crate::http::{HttpClient, HttpError};
use crate::sources::{
    ForgeDescription, ForgeKind, ForgeSource, ItemKind, MAX_POLL_PAGES, POLL_LIMIT, PageShares,
    PartialPoll, PollLedger, PollPage, PollScope, RowDedup, SourceError, SourceHealth, SourceItem,
    env_token, parse_failure_description, redmine_handle, row_admission,
};
use crate::version::parse_rfc3339_to_epoch;
use serde::Deserialize;

/// The header the API key travels in. One spelling, shared by
/// the poll and its tests.
pub(crate) const API_KEY_HEADER: &str = "X-Redmine-API-Key";

/// The API-key variable the daemon reads for Redmine. One spelling,
/// shared by the reader and the deployment checks.
pub(crate) const API_KEY_ENV: &str = "REDMINE_API_KEY";

/// The Redmine API key (`REDMINE_API_KEY`, the variable
/// ruprogress-mcp reads), from the environment. Shared by the
/// daemon's poll wiring and the status view's health read.
pub(crate) fn redmine_api_key() -> Option<String> {
    env_token(API_KEY_ENV)
}

/// The issue-list URL for one assignee leg, without credentials:
/// the key travels in the header, so this URL is safe to record
/// in tests. `limit` is the page size (Redmine caps it at 100);
/// `offset` is the first row of the page.
fn search_url(base_url: &str, assignee: u64, limit: u32, offset: u32) -> String {
    format!(
        "{base_url}/issues.json?status_id=open&assigned_to_id={assignee}&limit={limit}&offset={offset}"
    )
}

/// An id/name pair as Redmine sends associations (`project`,
/// `status`, `author`, `assigned_to`). Only the fields the poll
/// reads are named per use; unknown fields are ignored.
#[derive(Debug, Clone, Default, Deserialize)]
struct IdName {
    #[serde(default)]
    id: u64,
    #[serde(default)]
    name: String,
}

/// One issue from the list answer. Unknown fields are ignored;
/// the answer shape is Redmine's, not freshcrab's. Every field
/// defaults: a row that carries none of them is dropped by the
/// backstops, never read as an item with invented values.
#[derive(Debug, Clone, Default, Deserialize)]
struct RedmineIssue {
    #[serde(default)]
    id: u64,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    project: IdName,
    #[serde(default)]
    author: IdName,
    #[serde(default)]
    assigned_to: Option<IdName>,
    /// When the issue was closed, when it is closed. The open
    /// backstop reads this, never the status name.
    #[serde(default)]
    closed_on: Option<String>,
}

/// The list answer: the issues found and the leg's total.
/// `issues` and `total_count` are required: a response without
/// either is malformed (fail loudly), never an empty list — the
/// total is the completeness signal the truncation rule reads.
#[derive(Debug, Clone, Deserialize)]
struct RedmineListResponse {
    issues: Vec<RedmineIssue>,
    total_count: u64,
}

/// The Redmine source: polls Redmine for issues into the queue.
pub struct RedmineSource<'a> {
    http: &'a dyn HttpClient,
    /// The configured instance label, as the registry passes it.
    instance: String,
    /// The Redmine instance base URL (`redmine_base_url`), e.g.
    /// `https://progress.opensuse.org`.
    base_url: String,
    /// The user ids the poll selects for (`redmine_assignees`).
    assignees: Vec<u64>,
    /// The API key (`REDMINE_API_KEY`), when configured. Held,
    /// never logged; sent only as the `X-Redmine-API-Key`
    /// header.
    api_key: Option<String>,
}

impl<'a> RedmineSource<'a> {
    /// A Redmine source polling `base_url` for open issues
    /// assigned to one of `assignees` (the configured
    /// `redmine_assignees` user ids). `api_key` is the
    /// `REDMINE_API_KEY` value when one is configured (None
    /// otherwise); the caller reads it from the environment or a
    /// mounted secret, never from the repo. `instance` is the
    /// configured instance label, as the registry passes it —
    /// the label the queue key names.
    pub fn new(
        http: &'a dyn HttpClient,
        instance: &str,
        base_url: &str,
        assignees: &[u64],
        api_key: Option<String>,
    ) -> Self {
        RedmineSource {
            http,
            instance: instance.to_string(),
            base_url: base_url.to_string(),
            assignees: assignees.to_vec(),
            api_key,
        }
    }

    /// True when the source is configured to poll: at least one
    /// assignee user id, a non-empty base URL, and an API key.
    /// A selection without any one of these polls nothing.
    pub fn is_configured(&self) -> bool {
        self.missing_reason().is_none()
    }

    /// The first missing piece, as the reason `health()` and
    /// `poll()` report — or None when the source is configured.
    /// Checked in config order (assignees, base URL) with the
    /// credential last: the selection is config, the key is
    /// environment.
    fn missing_reason(&self) -> Option<String> {
        Self::missing_reason_for(&self.assignees, &self.base_url, &self.api_key)
    }

    /// The first missing piece of a Redmine selection, from the
    /// pieces directly: the same order as `missing_reason`.
    /// Shared by `missing_reason` and `health_for`, so the status
    /// view's health read and the source's own health cannot
    /// disagree about what counts as configured.
    fn missing_reason_for(
        assignees: &[u64],
        base_url: &str,
        api_key: &Option<String>,
    ) -> Option<String> {
        if assignees.is_empty() {
            Some("no redmine_assignees configured".to_string())
        } else if base_url.trim().is_empty() {
            Some("no redmine_base_url configured".to_string())
        } else if api_key.is_none() {
            Some("no Redmine API key configured (REDMINE_API_KEY)".to_string())
        } else {
            None
        }
    }

    /// The health of a Redmine source with this selection and
    /// key, without a client: health is a pure config check, so
    /// the status view reads it without polling.
    pub(crate) fn health_for(
        assignees: &[u64],
        base_url: &str,
        api_key: &Option<String>,
    ) -> SourceHealth {
        match Self::missing_reason_for(assignees, base_url, api_key) {
            Some(reason) => SourceHealth::NotConfigured { reason },
            None => SourceHealth::Up,
        }
    }

    /// One page of one assignee leg: the issues at `offset`, at
    /// most `limit` of them. A request failure is a down forge
    /// and a malformed page a wrong response, as in the poll —
    /// except a 400, which is the server rejecting the query: a
    /// wrong response, loud, so a broken selection is a config
    /// error, not a per-cycle skip. Every error carries a fixed
    /// string, never the forge's text and never the key.
    fn fetch_page(
        &self,
        assignee: u64,
        limit: u32,
        offset: u32,
        api_key: &str,
    ) -> Result<RedmineListResponse, SourceError> {
        let url = search_url(&self.base_url, assignee, limit, offset);
        let body = self
            .http
            .get_header(&url, API_KEY_HEADER, api_key)
            .map_err(|error| match error {
                HttpError::NotFound(_) => {
                    SourceError::Down("redmine issue list endpoint not found".to_string())
                }
                HttpError::BadRequest(_) => {
                    SourceError::WrongResponse("redmine rejected the issue query".to_string())
                }
                error => map_keyed_error(
                    error,
                    "redmine rate limit reached",
                    "redmine rejected the API key",
                    "redmine request forbidden",
                    "redmine request failed",
                ),
            })?;
        serde_json::from_str(&body).map_err(|e| {
            // A malformed response bails with a wrong-response
            // error carrying only a fixed description of the
            // parse failure: the error's own text is never
            // carried, because a serde data error quotes the
            // offending value, which is the forge's own text and
            // the WrongResponse contract forbids it.
            SourceError::WrongResponse(parse_failure_description(&e, "redmine issue response"))
        })
    }
}

impl ForgeSource for RedmineSource<'_> {
    fn kind(&self) -> ForgeKind {
        ForgeKind::Redmine
    }

    fn describe(&self) -> ForgeDescription {
        let label = if self.base_url.is_empty() {
            "redmine (not configured)".to_string()
        } else {
            format!("redmine ({})", self.base_url)
        };
        ForgeDescription {
            kind: ForgeKind::Redmine,
            instance: self.instance.clone(),
            label,
        }
    }

    fn health(&self) -> SourceHealth {
        match self.missing_reason() {
            Some(reason) => SourceHealth::NotConfigured { reason },
            None => SourceHealth::Up,
        }
    }

    fn poll(&self, scope: &PollScope) -> Result<PollPage, SourceError> {
        // The admit-nothing guard runs first, configured or
        // not: no credential presented, empty truncated page.
        if scope.admit_none {
            return Ok(PollPage::empty());
        }
        if let Some(reason) = self.missing_reason() {
            return Err(SourceError::NotConfigured(reason));
        }
        // The gate above guarantees a key is present.
        let api_key = self.api_key.as_ref().expect("configured Redmine API key");
        // The poll takes at most the limit's worth of in-scope
        // items across all assignee legs and reports truncated
        // when more arrive, so a count of exactly the limit is a
        // complete list, never a silent truncation. Each leg
        // pages by offset until its total is read or the limit
        // is reached; the page size is the slots still open plus
        // one (the probe item tells a full window from a
        // truncated one), capped at Redmine's 100-row page max.
        // The sweep is capped at a page budget across all legs:
        // MAX_POLL_PAGES, or one page per assignee when the
        // configured list is wider — every leg gets at least
        // one page, so a wide list never starves its tail
        // assignees permanently. Each leg's cap is its fair
        // share of the budget plus the unused share of the legs
        // before it, never the share reserved for the legs
        // after it, so a busy first leg cannot spend the tail
        // legs' pages. Hitting a leg cap reports truncated
        // (more may exist) and the next leg still polls.
        let prepared_scope = scope.prepare(ForgeKind::Redmine);
        let mut ledger = PollLedger::new(scope);
        let leg_count = u32::try_from(self.assignees.len()).unwrap_or(u32::MAX);
        let shares = PageShares::new(MAX_POLL_PAGES.max(leg_count), leg_count);
        let mut items: Vec<SourceItem> = Vec::new();
        // The kept set is poll-wide (the legs overlap on an
        // issue assigned to two configured users); the raw set
        // is per leg, below.
        let mut dedup: RowDedup<u64> = RowDedup::new();
        let mut pages: u32 = 0;
        // The shared partial-failure rule: one leg failing
        // keeps the legs that answered (truncated), a
        // credential refusal stops the sequence, and no leg
        // answering reads as the failure.
        let mut partial = PartialPoll::new();
        'legs: for (leg_index, assignee) in self.assignees.iter().enumerate() {
            let leg_index = u32::try_from(leg_index).unwrap_or(u32::MAX);
            let per_leg_pages = shares.allowance(leg_index, pages);
            let mut leg_pages: u32 = 0;
            let mut leg_max_total: u64 = 0;
            let mut offset: u32 = 0;
            let mut fetched: u64 = 0;
            // Raw ids this leg has served: a repeat within one
            // leg means the offset windows shifted mid-poll, so
            // the raw row count no longer proves the leg was
            // enumerated — the poll reports truncated instead of
            // sweeping issues it never saw.
            let mut leg_dedup: RowDedup<u64> = RowDedup::new();
            loop {
                if ledger.kept_over_limit(items.len()) {
                    break 'legs;
                }
                if leg_pages >= per_leg_pages {
                    ledger.note_truncated();
                    break;
                }
                let page_size = ledger.remaining_page_size(items.len(), POLL_LIMIT);
                let page = match self.fetch_page(*assignee, page_size, offset, api_key) {
                    Ok(page) => {
                        partial.note_answered();
                        page
                    }
                    Err(error) => {
                        eprintln!("redmine: leg for assignee {assignee} failed ({error})");
                        ledger.note_truncated();
                        if partial.note_failure(error)? {
                            break;
                        }
                        break 'legs;
                    }
                };
                pages += 1;
                leg_pages += 1;
                leg_max_total = leg_max_total.max(page.total_count);
                let raw = page.issues.len() as u64;
                fetched = fetched.saturating_add(raw);
                for issue in page.issues {
                    // An issue with no id or no project name names
                    // no target: it cannot be keyed or scoped, so
                    // the poll cannot enumerate identities
                    // completely — it reports truncated, and the
                    // row is dropped before counting toward the
                    // limit, so an unkeyable row never consumes a
                    // slot a keyable row needs. Before the scope
                    // filter, so a named scope that cannot admit
                    // an empty target still blocks the sweep.
                    // Mirrors the Bugzilla poll's unkeyable-row
                    // handling.
                    if !ledger.admit(row_admission(
                        issue.id > 0 && !issue.project.name.trim().is_empty(),
                        Some(true),
                    )) {
                        continue;
                    }
                    // A repeat within the leg reports truncated,
                    // but only a copy already kept is dropped: a
                    // copy the filters below dropped must not
                    // poison a valid later copy in the same leg.
                    leg_dedup.observe_raw(issue.id, &mut ledger.truncated);
                    if dedup.is_kept(&issue.id) {
                        continue;
                    }
                    if !prepared_scope.admits(&issue.project.name) {
                        continue;
                    }
                    // Assignee-only: only issues assigned to a
                    // configured user id enter the queue.
                    // Unassigned issues carry no `assigned_to`
                    // and never match; the match is on the
                    // numeric id, never the display name.
                    let assigned = match &issue.assigned_to {
                        Some(user) => self.assignees.contains(&user.id),
                        None => false,
                    };
                    if !assigned {
                        continue;
                    }
                    // Open backstop: only issues with no
                    // `closed_on` enter the queue. The query
                    // already asks the server for
                    // `status_id=open`, but a server that ignored
                    // it must not admit a closed issue — the
                    // check reads `closed_on`, never the status
                    // name, which is workflow-defined per
                    // instance. A valid timestamp filters
                    // silently; an empty or unparsable value
                    // cannot prove the issue open or closed, so
                    // it drops unkeyable and reports truncated
                    // instead of admitting it as open. After the
                    // assignee filter, so another assignee's
                    // unknown-state issue never truncates this
                    // poll. Dropped before counting either way.
                    if !ledger.admit(row_admission(
                        true,
                        match issue.closed_on.as_deref() {
                            None => Some(true),
                            Some(closed) if parse_rfc3339_to_epoch(closed).is_some() => Some(false),
                            Some(_) => None,
                        },
                    )) {
                        continue;
                    }
                    // Dedup marks only rows that pass every
                    // filter: a row dropped here (scope,
                    // assignee, closed) must not poison a valid
                    // copy a later leg serves after a
                    // reassignment or reopen between legs.
                    dedup.mark_kept(issue.id);
                    items.push(
                        SourceItem::new(
                            redmine_handle(&self.instance, issue.id),
                            ForgeKind::Redmine,
                            self.instance.clone(),
                            issue.subject,
                            // The author user id is the author
                            // identity: a display name is
                            // display-only, never an identity, and the
                            // record has no display field for it.
                            if issue.author.id == 0 {
                                String::new()
                            } else {
                                issue.author.id.to_string()
                            },
                            ItemKind::Bug,
                            "open".to_string(),
                            issue.project.name,
                        )
                        .with_instance_url(self.base_url.clone()),
                    );
                }
                if ledger.kept_over_limit(items.len()) {
                    break 'legs;
                }
                // The totals must agree with the rows served: a
                // total that shrank below the largest seen means
                // the offset windows shifted (an issue closed
                // between pages) and a row between windows was
                // never seen; more rows than the total claims
                // means the total cannot prove enumeration
                // either. Both report truncated, never complete.
                if fetched > page.total_count {
                    ledger.note_truncated();
                    break;
                }
                if fetched >= page.total_count {
                    if fetched < leg_max_total {
                        ledger.note_truncated();
                    }
                    break;
                }
                if raw == 0 {
                    // The total claims more rows than the server
                    // serves: the leg cannot be enumerated
                    // completely. Truncated, never re-fetched —
                    // the same request would answer the same
                    // empty page.
                    ledger.note_truncated();
                    break;
                }
                if ledger.kept_at_limit(items.len()) {
                    // The limit is reached and the leg has more:
                    // the list is truncated, and fetching another
                    // page cannot add a slot.
                    ledger.note_truncated();
                    break 'legs;
                }
                // Advance by the rows served, not the rows
                // asked for: a server capping pages below the
                // request must not skip the rows between.
                offset = offset.saturating_add(u32::try_from(raw).unwrap_or(u32::MAX));
            }
        }
        partial.finish()?;
        Ok(ledger.finish_capped(items))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    fn base_url() -> &'static str {
        "https://progress.example.org"
    }

    fn assignees() -> Vec<u64> {
        vec![7, 9]
    }

    fn api_key() -> Option<String> {
        Some("redmine-key-9".to_string())
    }

    fn configured_source(http: &FakeHttpClient) -> RedmineSource<'_> {
        RedmineSource::new(http, "redmine", base_url(), &assignees(), api_key())
    }

    /// One issue in the list answer, in the shape Redmine sends.
    fn issue(
        id: u64,
        project: &str,
        assignee: Option<u64>,
        closed_on: Option<&str>,
    ) -> serde_json::Value {
        let mut value = serde_json::json!({
            "id": id,
            "project": {"id": 3, "name": project},
            "tracker": {"id": 1, "name": "Bug"},
            "status": {"id": 1, "name": "New"},
            "priority": {"id": 2, "name": "Normal"},
            "author": {"id": 5, "name": "Ann Author"},
            "subject": format!("subject of {id}"),
            "created_on": "2026-01-01T10:00:00Z",
            "updated_on": "2026-01-02T11:30:00Z",
        });
        if let Some(user) = assignee {
            value["assigned_to"] = serde_json::json!({"id": user, "name": "Bob Assignee"});
        }
        if let Some(closed) = closed_on {
            value["closed_on"] = serde_json::Value::String(closed.to_string());
        }
        value
    }

    /// One list page: the issues and the leg total.
    fn page(issues: Vec<serde_json::Value>, total_count: u64) -> String {
        serde_json::json!({
            "issues": issues,
            "total_count": total_count,
            "offset": 0,
            "limit": 100,
        })
        .to_string()
    }

    #[test]
    fn poll_leg_failure_keeps_legs_that_answered() {
        // One assignee leg failing does not discard the legs
        // that answered, in either order: their rows stand and
        // the page truncates. No leg answering reads as the
        // failure, and an auth rejection stops the sequence.
        let leg_ok = |http: FakeHttpClient, assignee: u64, id: u64| {
            http.with_header(
                &search_url(base_url(), assignee, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![issue(id, "Factory", Some(assignee), None)], 1),
            )
        };
        let leg_down = |http: FakeHttpClient, assignee: u64| {
            http.with_status(
                &search_url(base_url(), assignee, POLL_LIMIT, 0),
                500,
                "boom",
            )
        };
        for http in [
            leg_down(leg_ok(FakeHttpClient::new(), 7, 101), 9),
            leg_ok(leg_down(FakeHttpClient::new(), 7), 9, 103),
        ] {
            let source = configured_source(&http);
            let poll = source.poll(&PollScope::default()).unwrap();
            assert_eq!(poll.items.len(), 1);
            assert!(poll.truncated);
        }
        let http = leg_down(leg_down(FakeHttpClient::new(), 7), 9);
        let source = configured_source(&http);
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::Down(_))
        ));
    }

    #[test]
    fn poll_admit_none_searches_nothing() {
        let http = FakeHttpClient::new();
        let source = configured_source(&http);
        let page = source.poll(&PollScope::admit_none(None)).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated, "admit-nothing never reads complete");
        assert!(http.header_gets().is_empty());
        let unconfigured = RedmineSource::new(&http, "redmine", "", &[], None);
        let page = unconfigured.poll(&PollScope::admit_none(None)).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated);
        assert!(http.header_gets().is_empty());
    }

    #[test]
    fn poll_maps_issues_to_items() {
        let http = FakeHttpClient::new()
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(
                    vec![
                        issue(101, "openSUSE Factory", Some(7), None),
                        issue(102, "openSUSE Factory", Some(7), None),
                    ],
                    2,
                ),
            )
            .with_header(
                &search_url(base_url(), 9, POLL_LIMIT - 1, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![issue(103, "Leap", Some(9), None)], 1),
            );
        let source = configured_source(&http);
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(!poll.truncated);
        let items = poll.items;
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].handle, "redmine:redmine:101");
        assert_eq!(items[0].forge, ForgeKind::Redmine);
        assert_eq!(items[0].instance, "redmine");
        assert_eq!(items[0].instance_url, base_url());
        assert_eq!(items[0].kind, ItemKind::Bug);
        assert_eq!(items[0].title, "subject of 101");
        assert_eq!(items[0].author, "5");
        assert_eq!(items[0].status, "open");
        assert_eq!(items[0].target, "openSUSE Factory");
        assert_eq!(items[2].handle, "redmine:redmine:103");
        assert_eq!(items[2].target, "Leap");
        // The poll reads through the credential header, never a
        // plain GET, and the key never travels in a URL.
        assert!(http.gets().is_empty());
        assert_eq!(http.header_gets().len(), 2);
        assert!(
            http.header_gets()
                .iter()
                .all(|(url, name)| name == API_KEY_HEADER && !url.contains("redmine-key-9"))
        );
    }

    #[test]
    fn poll_duplicate_rows_within_a_leg_truncate() {
        // The offset windows shifted mid-poll: page two repeats
        // page one, so the raw count reaches the total without
        // enumerating it. Truncated, never complete — a complete
        // poll would sweep the two issues never seen.
        let http = FakeHttpClient::new()
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(
                    vec![
                        issue(101, "Factory", Some(7), None),
                        issue(102, "Factory", Some(7), None),
                    ],
                    4,
                ),
            )
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT - 1, 2),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(
                    vec![
                        issue(101, "Factory", Some(7), None),
                        issue(102, "Factory", Some(7), None),
                    ],
                    4,
                ),
            )
            .with_header(
                &search_url(base_url(), 9, POLL_LIMIT - 1, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![], 0),
            );
        let source = configured_source(&http);
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(poll.truncated);
        assert_eq!(poll.items.len(), 2);
    }

    #[test]
    fn poll_dropped_row_does_not_poison_a_later_valid_copy() {
        // Leg 7 serves issue 101 assigned elsewhere (dropped);
        // leg 9 serves it assigned to 9 after a reassignment
        // between legs. The dropped copy must not dedup the
        // valid one away.
        let http = FakeHttpClient::new()
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![issue(101, "Factory", Some(42), None)], 1),
            )
            .with_header(
                &search_url(base_url(), 9, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![issue(101, "Factory", Some(9), None)], 1),
            );
        let source = configured_source(&http);
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(!poll.truncated);
        assert_eq!(poll.items.len(), 1);
        assert_eq!(poll.items[0].handle, "redmine:redmine:101");
    }

    #[test]
    fn poll_filtered_first_duplicate_within_a_leg_keeps_valid_copy() {
        // Within one leg, the first copy is filtered out
        // (assigned elsewhere); the valid later copy of the
        // same issue is kept once, and the repeat still
        // reports truncated: a dropped copy must not poison
        // the valid one.
        let http = FakeHttpClient::new().with_header(
            &search_url(base_url(), 7, POLL_LIMIT, 0),
            API_KEY_HEADER,
            "redmine-key-9",
            &page(
                vec![
                    issue(101, "Factory", Some(42), None),
                    issue(101, "Factory", Some(7), None),
                    issue(102, "Factory", Some(7), None),
                ],
                3,
            ),
        );
        let source = RedmineSource::new(&http, "redmine", base_url(), &[7], api_key());
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(poll.truncated);
        assert_eq!(poll.items.len(), 2);
        assert_eq!(poll.items[0].handle, "redmine:redmine:101");
    }

    #[test]
    fn poll_shrinking_total_truncates() {
        // An issue closes between pages: the total drops from
        // 4 to 3 and the offset window skips a row. The rows
        // served reach the new total, but the leg was never
        // enumerated — truncated, so the unseen issue's record
        // is not swept.
        let http = FakeHttpClient::new()
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(
                    vec![
                        issue(101, "Factory", Some(7), None),
                        issue(102, "Factory", Some(7), None),
                    ],
                    4,
                ),
            )
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT - 1, 2),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![issue(104, "Factory", Some(7), None)], 3),
            )
            .with_header(
                &search_url(base_url(), 9, POLL_LIMIT - 2, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![], 0),
            );
        let source = configured_source(&http);
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(poll.truncated);
        assert_eq!(poll.items.len(), 3);
    }

    #[test]
    fn poll_more_rows_than_total_truncates() {
        let http = FakeHttpClient::new()
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(
                    vec![
                        issue(101, "Factory", Some(7), None),
                        issue(102, "Factory", Some(7), None),
                    ],
                    1,
                ),
            )
            .with_header(
                &search_url(base_url(), 9, POLL_LIMIT - 1, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![], 0),
            );
        let source = configured_source(&http);
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(poll.truncated);
    }

    #[test]
    fn poll_wide_assignee_list_gets_a_page_per_leg() {
        // More assignees than MAX_POLL_PAGES: every leg still
        // polls its first page, so the tail assignee is never
        // permanently invisible and a small result completes.
        let assignees: Vec<u64> = (1..=11).collect();
        let mut http = FakeHttpClient::new();
        for (index, assignee) in assignees.iter().enumerate() {
            let page_size = (POLL_LIMIT + 1 - u32::try_from(index).unwrap()).min(POLL_LIMIT);
            http = http.with_header(
                &search_url(base_url(), *assignee, page_size, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(
                    vec![issue(100 + assignee, "Factory", Some(*assignee), None)],
                    1,
                ),
            );
        }
        let source = RedmineSource::new(&http, "redmine", base_url(), &assignees, api_key());
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(!poll.truncated);
        assert_eq!(poll.items.len(), 11);
    }

    #[test]
    fn poll_without_the_key_is_not_configured() {
        let http = FakeHttpClient::new();
        let source = RedmineSource::new(&http, "redmine", base_url(), &assignees(), None);
        assert!(!source.is_configured());
        assert!(matches!(
            source.health(),
            SourceHealth::NotConfigured { reason }
                if reason == "no Redmine API key configured (REDMINE_API_KEY)"
        ));
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
        assert!(http.header_gets().is_empty());
    }

    #[test]
    fn poll_rejects_a_wrong_key_as_auth_rejected() {
        let http = FakeHttpClient::new().with_header(
            &search_url(base_url(), 7, POLL_LIMIT, 0),
            API_KEY_HEADER,
            "the-real-key",
            &page(vec![], 0),
        );
        let source = configured_source(&http);
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::AuthRejected(_))
        ));
    }

    #[test]
    fn poll_drops_unassigned_other_assignee_and_closed() {
        let http = FakeHttpClient::new()
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(
                    vec![
                        issue(101, "Factory", Some(7), None),
                        issue(102, "Factory", None, None),
                        issue(103, "Factory", Some(42), None),
                        issue(104, "Factory", Some(7), Some("2026-01-03T00:00:00Z")),
                    ],
                    4,
                ),
            )
            .with_header(
                &search_url(base_url(), 9, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![], 0),
            );
        let source = configured_source(&http);
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(!poll.truncated);
        assert_eq!(poll.items.len(), 1);
        assert_eq!(poll.items[0].handle, "redmine:redmine:101");
    }

    #[test]
    fn poll_admission_unknown_closed_on_truncates_valid_closed_filters() {
        // A valid closed_on timestamp is filtered silently, but
        // an empty or unparsable closed_on cannot prove the
        // issue open or closed: it drops unkeyable and the poll
        // reports truncated instead of admitting it as open or
        // sweeping it as closed.
        let http = FakeHttpClient::new().with_header(
            &search_url(base_url(), 7, POLL_LIMIT, 0),
            API_KEY_HEADER,
            "redmine-key-9",
            &page(
                vec![
                    issue(101, "Factory", Some(7), None),
                    issue(102, "Factory", Some(7), Some("2026-01-03T00:00:00Z")),
                    issue(103, "Factory", Some(7), Some("")),
                    issue(104, "Factory", Some(7), Some("not-a-date")),
                ],
                4,
            ),
        );
        let source = RedmineSource::new(&http, "redmine", base_url(), &[7], api_key());
        let poll = source.poll(&PollScope::default()).unwrap();
        assert_eq!(poll.items.len(), 1);
        assert_eq!(poll.items[0].handle, "redmine:redmine:101");
        assert!(poll.truncated);
    }

    #[test]
    fn poll_deduplicates_across_legs() {
        let body = page(vec![issue(101, "Factory", Some(7), None)], 1);
        let http = FakeHttpClient::new()
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &body,
            )
            .with_header(
                &search_url(base_url(), 9, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &body,
            );
        let source = configured_source(&http);
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(!poll.truncated);
        assert_eq!(poll.items.len(), 1);
    }

    #[test]
    fn poll_reports_truncation_at_the_limit() {
        let many: Vec<serde_json::Value> = (1..=POLL_LIMIT as u64 + 1)
            .map(|id| issue(id, "Factory", Some(7), None))
            .collect();
        let http = FakeHttpClient::new().with_header(
            &search_url(base_url(), 7, POLL_LIMIT, 0),
            API_KEY_HEADER,
            "redmine-key-9",
            &page(many, POLL_LIMIT as u64 + 1),
        );
        let source = RedmineSource::new(&http, "redmine", base_url(), &[7], api_key());
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(poll.truncated);
        assert_eq!(poll.items.len(), POLL_LIMIT as usize);
    }

    #[test]
    fn poll_pages_until_the_leg_total_is_read() {
        let scope = PollScope {
            repositories: Vec::new(),
            admit_none: false,
            limit: Some(2),
        };
        let http = FakeHttpClient::new()
            .with_header(
                &search_url(base_url(), 7, 3, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(
                    vec![
                        issue(101, "Factory", None, None),
                        issue(102, "Factory", None, None),
                        issue(103, "Factory", None, None),
                    ],
                    4,
                ),
            )
            .with_header(
                &search_url(base_url(), 7, 3, 3),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![issue(104, "Factory", Some(7), None)], 4),
            );
        let source = RedmineSource::new(&http, "redmine", base_url(), &[7], api_key());
        let poll = source.poll(&scope).unwrap();
        assert!(!poll.truncated);
        assert_eq!(poll.items.len(), 1);
        assert_eq!(poll.items[0].handle, "redmine:redmine:104");
    }

    #[test]
    fn poll_unkeyable_row_truncates() {
        let http = FakeHttpClient::new()
            .with_header(
                &search_url(base_url(), 7, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![issue(0, "Factory", Some(7), None)], 1),
            )
            .with_header(
                &search_url(base_url(), 9, POLL_LIMIT, 0),
                API_KEY_HEADER,
                "redmine-key-9",
                &page(vec![], 0),
            );
        let source = configured_source(&http);
        let poll = source.poll(&PollScope::default()).unwrap();
        assert!(poll.truncated);
        assert!(poll.items.is_empty());
    }

    #[test]
    fn malformed_response_is_wrong_response() {
        let http = FakeHttpClient::new().with_header(
            &search_url(base_url(), 7, POLL_LIMIT, 0),
            API_KEY_HEADER,
            "redmine-key-9",
            "{not json",
        );
        let source = configured_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        assert!(!err.to_string().contains("{not json"));
        assert!(!err.to_string().contains("redmine-key-9"));
    }

    #[test]
    fn missing_total_count_is_wrong_response() {
        let http = FakeHttpClient::new().with_header(
            &search_url(base_url(), 7, POLL_LIMIT, 0),
            API_KEY_HEADER,
            "redmine-key-9",
            r#"{"issues": []}"#,
        );
        let source = configured_source(&http);
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::WrongResponse(_))
        ));
    }

    #[test]
    fn transport_failure_is_down_not_wrong_response() {
        let http = FakeHttpClient::new().with_status(
            &search_url(base_url(), 7, POLL_LIMIT, 0),
            500,
            "internal error",
        );
        let source = configured_source(&http);
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::Down(_))
        ));
    }

    #[test]
    fn health_names_the_first_missing_piece() {
        assert!(matches!(
            RedmineSource::health_for(&[], "", &None),
            SourceHealth::NotConfigured { reason }
                if reason == "no redmine_assignees configured"
        ));
        assert!(matches!(
            RedmineSource::health_for(&[7], "", &None),
            SourceHealth::NotConfigured { reason }
                if reason == "no redmine_base_url configured"
        ));
        assert!(matches!(
            RedmineSource::health_for(&[7], base_url(), &api_key()),
            SourceHealth::Up
        ));
    }
}
