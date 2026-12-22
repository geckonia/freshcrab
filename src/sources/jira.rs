//! The Jira source: Jira Cloud issues polled into the queue, like
//! a forge.
//!
//! Jira Cloud is not geectl-covered, so this source reads it
//! directly over the shared HTTP client, following the collectors'
//! pattern (`src/http.rs`): a GET on the live search endpoint
//! (`GET /rest/api/3/search/jql`), Basic auth with the
//! service-account email plus API token. The legacy search
//! endpoint (`GET /rest/api/3/search`) returns 410 Gone on Cloud,
//! so the poll never calls it.
//!
//! Selection: an issue becomes a queue item when it
//! matches the operator's base JQL fragment (`jira_search`) and
//! the three invariant clauses the source appends — `project IN`
//! the configured projects, `statusCategory != Done`, `assignee IN`
//! the configured accountIds — and falls within the scope the
//! daemon core passes. The JQL shape is defined once in
//! [`crate::config::build_jira_jql`]; this source only executes
//! it. Assignee-only: unassigned issues do not enter, and every
//! matching issue enters the queue for overview and triage. No
//! severity, priority, or keyword selection — the queue does not
//! triage by them.
//!
//! The poll requests exactly the fields a queue item carries
//! (`key,summary,status,assignee,reporter,project,issuetype`):
//! the endpoint defaults to `fields=id`, so a poll that forgot
//! the field list would read nothing but ids. Pagination is
//! token-based (`nextPageToken`, `isLast`); there is no `total`
//! and no `startAt`.
//!
//! The credential travels in the `Authorization` header, never in
//! the URL and never in an error. Error mapping: 401/403 is a
//! rejected credential, 429 a rate limit, 404 a missing search
//! endpoint (wrong deployment or wrong base URL), 400 a rejected
//! JQL — all as fixed strings, never the forge's text.

use crate::collectors::encode_query;
use crate::config::build_jira_jql;
use crate::error::map_keyed_error;
use crate::http::{HttpClient, HttpError};
use crate::sources::{
    ForgeDescription, ForgeKind, ForgeSource, ItemKind, MAX_POLL_PAGES, POLL_LIMIT, PartialPoll,
    PollLedger, PollPage, PollScope, RowDedup, RowVerdict, SourceError, SourceHealth, SourceItem,
    env_token, jira_handle, parse_failure_description, row_admission,
};
use serde::Deserialize;

/// The credential variables the daemon reads for Jira. One spelling
/// each, shared by the reader and the deployment checks.
pub(crate) const USER_ENV: &str = "JIRA_USER";
pub(crate) const TOKEN_ENV: &str = "JIRA_TOKEN";

/// The Jira Basic-auth credential (`JIRA_USER` + `JIRA_TOKEN`),
/// read from the environment; the pairing rule lives in
/// `jira_credentials_from`. Shared by the daemon's poll wiring
/// and the status view's health read.
pub(crate) fn jira_credentials() -> Option<(String, String)> {
    jira_credentials_from(env_token(USER_ENV), env_token(TOKEN_ENV))
}

/// The Jira Basic-auth credential from the (`JIRA_USER`,
/// `JIRA_TOKEN`) values: `Some` only when both are configured; a
/// half-configured pair reads as no credential, so the Jira
/// source reports NotConfigured instead of polling with a
/// missing half.
pub(crate) fn jira_credentials_from(
    user: Option<String>,
    token: Option<String>,
) -> Option<(String, String)> {
    match (user, token) {
        (Some(user), Some(token)) => Some((user, token)),
        _ => None,
    }
}

/// The Jira Cloud search path: the only live search on Cloud.
/// The legacy `/rest/api/3/search` returns 410 Gone.
const SEARCH_JQL_PATH: &str = "/rest/api/3/search/jql";

/// The Jira fields one poll requests: the fields a queue item
/// carries — the identity, the title, the state, the reporter, the
/// assignee, and the project routing hint — plus `issuetype`, whose
/// value the poll does not carry (the kind is always
/// `ItemKind::Bug`; the operator's base JQL is what narrows on
/// issuetype). `priority`, `labels`, and custom fields stay unread
/// — the queue does not triage by them.
const INCLUDE_FIELDS: &str = "key,summary,status,assignee,reporter,project,issuetype";

/// The open status category keys: `new` and `indeterminate` name
/// open issues. The keys are the workflow-independent spelling:
/// status names are per-project, so the open rule reads the key,
/// never the name.
const NEW_CATEGORY_KEY: &str = "new";
const INDETERMINATE_CATEGORY_KEY: &str = "indeterminate";
/// The done status category key: provably closed, filtered
/// silently. A key in neither set is unknown — the poll
/// cannot prove the issue absent, so it reports truncated
/// instead of sweeping.
const DONE_CATEGORY_KEY: &str = "done";

/// True when a Jira status category key names an open issue.
/// Shared with the daemon's `item_is_open` and the poll's
/// admission backstop, never re-spelled in either: the
/// predicate answers for any row it is handed, fail-closed —
/// `done`, and anything else, is not open. The admission
/// backstop reads this predicate and keeps `done` (filtered)
/// apart from an unknown key (unkeyable).
/// The JQL spells the category by name
/// (`statusCategory != Done`); the response carries the key.
pub(crate) fn is_open_category_key(key: &str) -> bool {
    key == NEW_CATEGORY_KEY || key == INDETERMINATE_CATEGORY_KEY
}

/// The search URL for `jql`, without credentials: the credentials
/// travel in the `Authorization` header, so this URL is safe to
/// record in tests. The first page omits `nextPageToken`, so a
/// single-page poll requests exactly the URL the search builds.
/// `max_results` is the page size the poll asks for: the endpoint
/// caps at 100 per page, which bounds the default limit to one
/// page in the common case.
fn search_url(
    base_url: &str,
    jql: &str,
    next_page_token: Option<&str>,
    max_results: u32,
) -> String {
    let mut url = format!(
        "{base_url}{SEARCH_JQL_PATH}?jql={}&fields={INCLUDE_FIELDS}&maxResults={max_results}",
        encode_query(jql)
    );
    if let Some(token) = next_page_token {
        url.push_str(&format!("&nextPageToken={}", encode_query(token)));
    }
    url
}

/// One issue from the search answer. Unknown fields are ignored;
/// the answer shape is Jira's, not freshcrab's.
#[derive(Debug, Clone, Deserialize)]
struct JiraIssue {
    #[serde(default)]
    key: String,
    #[serde(default)]
    fields: JiraIssueFields,
}

/// The fields one search page reads for an issue. Every field
/// defaults: the endpoint returns only the requested fields, and
/// a row that carries none of them is dropped by the backstops,
/// never read as an item with invented values.
#[derive(Debug, Clone, Default, Deserialize)]
struct JiraIssueFields {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    status: JiraStatus,
    #[serde(default)]
    assignee: Option<JiraUser>,
    #[serde(default)]
    reporter: Option<JiraUser>,
    #[serde(default)]
    project: JiraProject,
}

/// A Jira status: only the category key is read. It is the
/// forge-native spelling the queue item carries, and the open rule
/// reads it. The display name is workflow-defined per project and
/// the queue never reads it, so it is not parsed.
#[derive(Debug, Clone, Default, Deserialize)]
struct JiraStatus {
    #[serde(default, rename = "statusCategory")]
    status_category: JiraStatusCategory,
}

/// A Jira status category: only the key is read. The key spells
/// the category lowercase (`done`); the JQL spells it by name
/// (`Done`).
#[derive(Debug, Clone, Default, Deserialize)]
struct JiraStatusCategory {
    #[serde(default)]
    key: String,
}

/// A Jira user: only the accountId is read — the stable identity
/// the poll selects on. The display name is not carried: it is
/// display-only, never an identity, and the record has no display
/// field for it.
#[derive(Debug, Clone, Deserialize)]
struct JiraUser {
    #[serde(default, rename = "accountId")]
    account_id: String,
}

/// A Jira project: only the key is read — it is the item's target
/// and the scope admission key.
#[derive(Debug, Clone, Default, Deserialize)]
struct JiraProject {
    #[serde(default)]
    key: String,
}

/// The search answer: the issues found, and whether more pages
/// follow. `issues` is required: a response without it is
/// malformed (fail loudly), never an empty list. `isLast` defaults
/// to false, so a response that omits it is read as "more may
/// exist" — and a page with no token to follow is truncated, never
/// re-fetched.
#[derive(Debug, Clone, Deserialize)]
struct JiraSearchResponse {
    issues: Vec<JiraIssue>,
    #[serde(default, rename = "isLast")]
    is_last: bool,
    #[serde(default, rename = "nextPageToken")]
    next_page_token: Option<String>,
}

/// The Jira source: polls Jira Cloud for issues into the queue.
pub struct JiraSource<'a> {
    http: &'a dyn HttpClient,
    /// The configured instance label, as the registry passes it.
    instance: String,
    /// The Jira Cloud instance base URL (`jira_base_url`), e.g.
    /// `https://<site>.atlassian.net`.
    base_url: String,
    /// The base JQL fragment (`jira_search`).
    search: String,
    /// The project keys the poll selects for (`jira_projects`).
    projects: Vec<String>,
    /// The accountIds the poll selects for (`jira_assignees`).
    assignees: Vec<String>,
    /// The Basic-auth credential (`JIRA_USER` + `JIRA_TOKEN`),
    /// when configured. Held, never logged; sent only as the
    /// `Authorization` header.
    credentials: Option<(String, String)>,
}

impl<'a> JiraSource<'a> {
    /// A Jira source polling `base_url` with `search` (the
    /// configured `jira_search` base fragment) for issues in one
    /// of `projects` (the configured `jira_projects` keys)
    /// assigned to one of `assignees` (the configured
    /// `jira_assignees` accountIds). `credentials` is the
    /// (`JIRA_USER`, `JIRA_TOKEN`) pair when both are configured
    /// (None otherwise); the caller reads them from the
    /// environment or a mounted secret, never from the repo.
    /// `instance` is the configured instance label, as the
    /// registry passes it — the label the queue key names.
    pub fn new(
        http: &'a dyn HttpClient,
        instance: &str,
        base_url: &str,
        search: &str,
        projects: &[String],
        assignees: &[String],
        credentials: Option<(String, String)>,
    ) -> Self {
        JiraSource {
            http,
            instance: instance.to_string(),
            base_url: base_url.to_string(),
            search: search.to_string(),
            projects: projects.to_vec(),
            assignees: assignees.to_vec(),
            credentials,
        }
    }

    /// The Jira source for `instance`, with nothing configured:
    /// it reports NotConfigured until the selection and the
    /// credential land. The registry builds the live source with
    /// `new`; this is the unconfigured shape the tests pin the
    /// NotConfigured behaviour on.
    pub fn with_instance(http: &'a dyn HttpClient, instance: &str) -> Self {
        JiraSource {
            http,
            instance: instance.to_string(),
            base_url: String::new(),
            search: String::new(),
            projects: Vec::new(),
            assignees: Vec::new(),
            credentials: None,
        }
    }

    /// True when the source is configured to poll: a non-empty
    /// base fragment, at least one project, at least one assignee
    /// accountId, a non-empty base URL, and a credential. A
    /// selection without any one of these polls nothing.
    pub fn is_configured(&self) -> bool {
        self.missing_reason().is_none()
    }

    /// The first missing piece, as the reason `health()` and
    /// `poll()` report — or None when the source is configured.
    /// Checked in config order (search, projects, assignees,
    /// base URL) with the credential last: the instance is config,
    /// the credential is environment.
    fn missing_reason(&self) -> Option<String> {
        Self::missing_reason_for(
            &self.search,
            &self.projects,
            &self.assignees,
            &self.base_url,
            &self.credentials,
        )
    }

    /// The first missing piece of a Jira selection, from the
    /// pieces directly: the same order as `missing_reason`.
    /// Shared by `missing_reason` and `health_for`, so the status
    /// view's health read and the source's own health cannot
    /// disagree about what counts as configured.
    fn missing_reason_for(
        search: &str,
        projects: &[String],
        assignees: &[String],
        base_url: &str,
        credentials: &Option<(String, String)>,
    ) -> Option<String> {
        if search.trim().is_empty() {
            Some("no jira_search configured".to_string())
        } else if projects.is_empty() {
            Some("no jira_projects configured".to_string())
        } else if assignees.is_empty() {
            Some("no jira_assignees configured".to_string())
        } else if base_url.trim().is_empty() {
            Some("no jira_base_url configured".to_string())
        } else if credentials.is_none() {
            Some("no Jira credentials configured (JIRA_USER + JIRA_TOKEN)".to_string())
        } else {
            None
        }
    }

    /// The health of a Jira source with this selection and
    /// credential, without a client: `health()` needs a
    /// `JiraSource`, which needs an HTTP client, but health is a
    /// pure config check — the status view reads it without
    /// polling, so it takes the pieces directly.
    pub(crate) fn health_for(
        search: &str,
        projects: &[String],
        assignees: &[String],
        base_url: &str,
        credentials: &Option<(String, String)>,
    ) -> SourceHealth {
        match Self::missing_reason_for(search, projects, assignees, base_url, credentials) {
            Some(reason) => SourceHealth::NotConfigured { reason },
            None => SourceHealth::Up,
        }
    }

    /// One page of the search answer: the issues after
    /// `next_page_token` (None for the first page), at most
    /// `max_results` of them. A request failure is a down forge
    /// and a malformed page a wrong response, as in the poll —
    /// except a 400, which is the server rejecting the JQL: a
    /// wrong response, loud, so a broken base fragment is a
    /// config error, not a per-cycle skip.
    fn fetch_page(
        &self,
        jql: &str,
        next_page_token: Option<&str>,
        username: &str,
        token: &str,
        max_results: u32,
    ) -> Result<JiraSearchResponse, SourceError> {
        let url = search_url(&self.base_url, jql, next_page_token, max_results);
        let body = self
            .http
            .get_auth(&url, username, token)
            .map_err(|error| match error {
                HttpError::NotFound(_) => {
                    SourceError::Down("jira search endpoint not found".to_string())
                }
                HttpError::BadRequest(_) => {
                    SourceError::WrongResponse("jira rejected the JQL".to_string())
                }
                error => map_keyed_error(
                    error,
                    "jira rate limit reached",
                    "jira rejected the credentials",
                    "jira request forbidden",
                    "jira request failed",
                ),
            })?;
        serde_json::from_str(&body).map_err(|e| {
            // A malformed response bails with a wrong-response error
            // carrying only a fixed description of the parse failure:
            // the error's own text is never carried, because a serde
            // data error quotes the offending value, which is the
            // forge's own text and the WrongResponse contract
            // forbids it. The kind is kept (syntax vs data vs
            // truncated) so the failure stays diagnosable without
            // quoting anything the forge sent.
            SourceError::WrongResponse(parse_failure_description(&e, "jira search response"))
        })
    }
}

impl ForgeSource for JiraSource<'_> {
    fn kind(&self) -> ForgeKind {
        ForgeKind::Jira
    }

    fn describe(&self) -> ForgeDescription {
        let label = if self.base_url.is_empty() {
            "jira (not configured)".to_string()
        } else {
            format!("jira ({})", self.base_url)
        };
        ForgeDescription {
            kind: ForgeKind::Jira,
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
        // not: no credential presented, empty truncated page
        // (never a complete poll the sweep could retire on).
        if scope.admit_none {
            return Ok(PollPage::empty());
        }
        if let Some(reason) = self.missing_reason() {
            return Err(SourceError::NotConfigured(reason));
        }
        // The gate above guarantees a credential is present.
        let (username, token) = self
            .credentials
            .as_ref()
            .expect("configured Jira credentials");
        let jql = build_jira_jql(&self.search, &self.projects, &self.assignees);
        // The poll takes at most the limit's worth of in-scope
        // items and reports truncated when more arrive, so a count
        // of exactly the limit is a complete list, never a silent
        // truncation. Pages are fetched until the limit's worth of
        // in-scope items is found or the server is exhausted: the
        // assignee filter runs server-side (the JQL carries
        // `assignee IN`), so pages arrive dense in matches, and
        // the scope filter runs client-side before the truncation
        // count, so in-scope items past the first window are found
        // instead of hidden by it. The sweep is capped at
        // MAX_POLL_PAGES pages: a narrow scope over a huge result
        // set must not turn one poll into an unbounded sweep, and
        // hitting the cap reports truncated (more may exist).
        // `isLast` is the completeness signal, so a full page with
        // `isLast` true is complete — but the page size is still
        // the limit+1 probe: each page asks for only the slots
        // still open plus one, so a page past the limit stops the
        // sweep instead of fetching a full page the poll cannot
        // use. Mirrors the Bugzilla poll's `limit + 1` page size.
        let prepared_scope = scope.prepare(ForgeKind::Jira);
        // Project keys and assignee accountIds prepared once:
        // both backstops ask per issue, decided by set
        // membership instead of re-scanning the configured
        // lists.
        let projects: std::collections::HashSet<&str> =
            self.projects.iter().map(String::as_str).collect();
        let assignees: std::collections::HashSet<&str> =
            self.assignees.iter().map(String::as_str).collect();
        let mut ledger = PollLedger::new(scope);
        let mut items: Vec<SourceItem> = Vec::new();
        let mut dedup: RowDedup<String> = RowDedup::new();
        let mut next_page_token: Option<String> = None;
        let mut pages = 0;
        // The shared partial-failure rule: a later page
        // failing keeps the pages that answered (truncated);
        // the first page failing reads as the failure.
        let mut partial = PartialPoll::new();
        loop {
            // One past the slots still open, capped at the page
            // cap: the probe item is what tells a full window
            // from a truncated one.
            let page_size = ledger.remaining_page_size(items.len(), POLL_LIMIT);
            let page =
                match self.fetch_page(&jql, next_page_token.as_deref(), username, token, page_size)
                {
                    Ok(page) => {
                        partial.note_answered();
                        page
                    }
                    Err(error) => {
                        eprintln!("jira: search page failed ({error})");
                        ledger.note_truncated();
                        partial.note_failure(error)?;
                        break;
                    }
                };
            pages += 1;
            for issue in page.issues {
                let JiraIssue { key, fields } = issue;
                // An issue with no key or no project names no
                // target: it cannot be keyed or scoped, so the poll
                // cannot enumerate identities completely — it
                // reports truncated, and the row is dropped before
                // counting toward the limit, so an unkeyable row
                // never consumes a slot a keyable row needs.
                // Before the scope filter, so a named scope that
                // cannot admit an empty target still blocks the
                // sweep. Mirrors the Bugzilla poll's unkeyable-row
                // handling.
                if ledger.drop_unkeyable(key.is_empty() || fields.project.key.is_empty()) {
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
                if dedup.observe(&key, &mut ledger.truncated) == RowVerdict::DropKeptRepeat {
                    continue;
                }
                if !prepared_scope.admits(&fields.project.key) {
                    continue;
                }
                // Project backstop: the JQL asks for the
                // configured projects, but the answer is not
                // trusted — an issue from another project is
                // filtered even under the broad poll scope,
                // like the assignee and status backstops below.
                // The match is exact: configured keys are
                // validated uppercase project keys.
                if !ledger.admit(row_admission(
                    true,
                    Some(projects.contains(fields.project.key.as_str())),
                )) {
                    continue;
                }
                // Assignee-only: only issues assigned to
                // a configured accountId enter the queue.
                // Unassigned issues carry a null `assignee` and
                // never match; the match is exact — a Jira
                // accountId is an opaque identifier, not a login
                // to fold.
                let assigned = match &fields.assignee {
                    Some(user) => assignees.contains(user.account_id.as_str()),
                    None => false,
                };
                if !assigned {
                    continue;
                }
                // Status backstop: only issues whose
                // status category key names an open issue enter
                // the queue. The JQL already asks the server for
                // `statusCategory != Done`, but a server that
                // ignored it must not admit a done issue — the
                // check reads the category *key*, never the
                // status name, which is workflow-defined per
                // project. The done key filters silently; an
                // empty or unknown key cannot prove the issue
                // absent, so it drops unkeyable and reports
                // truncated. After the assignee filter, so
                // another assignee's unknown-state issue never
                // truncates this poll. Dropped before counting
                // either way.
                if !ledger.admit(row_admission(
                    true,
                    if is_open_category_key(&fields.status.status_category.key) {
                        Some(true)
                    } else if fields.status.status_category.key == DONE_CATEGORY_KEY {
                        Some(false)
                    } else {
                        None
                    },
                )) {
                    continue;
                }
                let handle = jira_handle(&self.instance, &key);
                dedup.mark_kept(key);
                items.push(
                    SourceItem::new(
                        handle,
                        ForgeKind::Jira,
                        self.instance.clone(),
                        fields.summary,
                        // The reporter accountId is the author
                        // identity: a display name is display-only,
                        // never an identity, and the record carries
                        // no display field, so it is dropped here.
                        fields
                            .reporter
                            .as_ref()
                            .map(|user| user.account_id.clone())
                            .unwrap_or_default(),
                        ItemKind::Bug,
                        fields.status.status_category.key.clone(),
                        fields.project.key,
                    )
                    .with_instance_url(self.base_url.clone()),
                );
            }
            if ledger.kept_over_limit(items.len()) {
                break;
            }
            if page.is_last {
                break;
            }
            // The server says more exist.
            if ledger.kept_at_limit(items.len()) {
                // The limit is reached and the server has more:
                // the list is truncated, and fetching another page
                // cannot add a slot.
                ledger.note_truncated();
                break;
            }
            if pages >= MAX_POLL_PAGES {
                ledger.note_truncated();
                break;
            }
            match page.next_page_token {
                Some(token) => next_page_token = Some(token),
                None => {
                    // `isLast` is false but no token follows: the
                    // server claims more results it gives no way
                    // to reach. Truncated, never re-fetched: the
                    // same request would answer the same page.
                    ledger.note_truncated();
                    break;
                }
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

    /// The accountId the fixtures assign issues to.
    fn account() -> &'static str {
        "557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0"
    }

    fn base_url() -> &'static str {
        "https://example.atlassian.net"
    }

    fn search() -> &'static str {
        "issuetype = Bug"
    }

    fn projects() -> Vec<String> {
        vec!["FACTORY".to_string()]
    }

    fn assignees() -> Vec<String> {
        vec![account().to_string()]
    }

    fn credentials() -> Option<(String, String)> {
        Some(("jira@example.com".to_string(), "api-token".to_string()))
    }

    fn configured_source(http: &FakeHttpClient) -> JiraSource<'_> {
        JiraSource::new(
            http,
            "jira",
            base_url(),
            search(),
            &projects(),
            &assignees(),
            credentials(),
        )
    }

    /// The URL the configured source requests, from the one shared
    /// JQL definition: a poll that rebuilt the shape would request
    /// a different URL and fail here.
    fn expected_url(next_page_token: Option<&str>, max_results: u32) -> String {
        search_url(
            base_url(),
            &build_jira_jql(search(), &projects(), &assignees()),
            next_page_token,
            max_results,
        )
    }

    /// One issue in the search answer: `assignee` None is the
    /// unassigned shape (null in the response).
    fn issue(
        key: &str,
        status_name: &str,
        category_key: &str,
        assignee: Option<&str>,
        project: &str,
    ) -> serde_json::Value {
        let mut fields = serde_json::json!({
            "summary": format!("summary of {key}"),
            "status": {"name": status_name, "statusCategory": {"key": category_key}},
            "reporter": {"accountId": "reporter-id", "displayName": "Rex Porter"},
            "project": {"key": project},
            "issuetype": {"name": "Bug"},
        });
        fields["assignee"] = match assignee {
            Some(account) => {
                serde_json::json!({"accountId": account, "displayName": "Ann Assignee"})
            }
            None => serde_json::Value::Null,
        };
        serde_json::json!({"key": key, "fields": fields})
    }

    /// One search page: the issues, whether it is the last page,
    /// and the token the next page follows.
    fn page(
        issues: Vec<serde_json::Value>,
        is_last: bool,
        next_page_token: Option<&str>,
    ) -> String {
        let mut body = serde_json::json!({"issues": issues, "isLast": is_last});
        if let Some(token) = next_page_token {
            body["nextPageToken"] = serde_json::Value::String(token.to_string());
        }
        body.to_string()
    }

    #[test]
    fn poll_admission_drops_issue_outside_configured_projects() {
        // The JQL asks for the configured projects, but the
        // answer is not trusted: an issue from another project
        // is filtered even under the broad poll scope, like the
        // assignee and status backstops.
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("OTHER-2", "Open", "new", Some(account()), "OTHER"),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].target, "FACTORY");
        assert!(!page.truncated);
    }

    #[test]
    fn poll_admission_unknown_category_truncates_done_filters() {
        // The done category is filtered silently, but an empty
        // or unknown category key cannot prove the issue
        // absent: it drops unkeyable and the poll reports
        // truncated instead of sweeping on a complete claim.
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("FACTORY-2", "Done", "done", Some(account()), "FACTORY"),
                issue("FACTORY-3", "Odd", "archived", Some(account()), "FACTORY"),
                issue("FACTORY-4", "Stateless", "", Some(account()), "FACTORY"),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.truncated);
    }

    #[test]
    fn poll_page_failure_keeps_pages_that_answered() {
        // A later page failing does not discard the pages that
        // answered: their rows stand and the page truncates.
        // The first page failing reads as the failure.
        let first = page(
            vec![issue(
                "FACTORY-1",
                "Open",
                "new",
                Some(account()),
                "FACTORY",
            )],
            false,
            Some("next-token"),
        );
        let http = FakeHttpClient::new()
            .with(&expected_url(None, POLL_LIMIT), &first)
            .with_status(&expected_url(Some("next-token"), POLL_LIMIT), 500, "boom");
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.truncated);

        let http = FakeHttpClient::new().with_status(&expected_url(None, POLL_LIMIT), 500, "boom");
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
        assert!(http.gets().is_empty());
        // Unconfigured (no projects: the Listed scope that
        // derives admit-nothing) reads the same page, never a
        // complete empty poll the sweep could retire on.
        let unconfigured = JiraSource::with_instance(&http, "jira");
        let page = unconfigured.poll(&PollScope::admit_none(None)).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated);
        assert!(http.gets().is_empty());
    }

    #[test]
    fn poll_maps_issues_to_items() {
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue(
                    "FACTORY-2",
                    "In Progress",
                    "indeterminate",
                    Some(account()),
                    "FACTORY",
                ),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        let items = page.items;
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].handle, "jira:jira:FACTORY-1");
        assert_eq!(items[0].forge, ForgeKind::Jira);
        assert_eq!(items[0].instance, "jira");
        assert_eq!(items[0].kind, ItemKind::Bug);
        assert_eq!(items[0].title, "summary of FACTORY-1");
        assert_eq!(items[0].author, "reporter-id");
        assert_eq!(items[0].status, "new");
        assert_eq!(items[0].target, "FACTORY");
        assert!(items[0].assignees.is_empty());
        assert!(items[0].asked_reviewers.is_empty());
        assert!(items[0].asked_teams.is_empty());
        assert_eq!(items[1].handle, "jira:jira:FACTORY-2");
        assert_eq!(items[1].status, "indeterminate");
        // The poll reads through Basic auth, never a plain GET.
        assert!(http.gets().is_empty());
        assert_eq!(http.authed_gets(), vec![expected_url(None, POLL_LIMIT)]);
    }

    #[test]
    fn poll_reads_from_the_live_search_endpoint() {
        // The legacy search path returns 410 Gone on Cloud: had
        // the poll called it, the poll would fail instead of
        // returning items. The 410 is canned on the legacy URL
        // and the 200 on the live one, so the path is pinned by
        // which canned response the poll reads.
        let jql = build_jira_jql(search(), &projects(), &assignees());
        let legacy_url = format!(
            "{}{}?jql={}&fields={INCLUDE_FIELDS}&maxResults={POLL_LIMIT}",
            base_url(),
            "/rest/api/3/search",
            encode_query(&jql)
        );
        let body = page(
            vec![issue(
                "FACTORY-1",
                "Open",
                "new",
                Some(account()),
                "FACTORY",
            )],
            true,
            None,
        );
        let http = FakeHttpClient::new()
            .with_status(&legacy_url, 410, "The requested API has been removed.")
            .with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(http.authed_gets(), vec![expected_url(None, POLL_LIMIT)]);
    }

    #[test]
    fn poll_treats_a_gone_search_endpoint_as_down() {
        // A 410 on the live path — a server that removed the
        // endpoint — is a down forge, never items and never a
        // wrong response: the next cycle re-polls instead of
        // reading a removal as an empty list.
        let http = FakeHttpClient::new().with_status(&expected_url(None, POLL_LIMIT), 410, "gone");
        let source = configured_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(err, SourceError::Down("jira request failed".to_string()));
    }

    #[test]
    fn poll_without_the_field_list_reads_nothing() {
        // The endpoint defaults to `fields=id`: a response
        // carrying only ids and keys names no project, so no row
        // can be keyed or scoped — the poll reads no items, and
        // reports truncated instead of a complete empty list.
        let body = r#"{"issues": [{"id": "10001", "key": "FACTORY-1"}, {"id": "10002", "key": "FACTORY-2"}], "isLast": true}"#;
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated);
    }

    #[test]
    fn poll_drops_done_issues_by_status_category_key() {
        // The backstop reads the category *key*, never the status
        // name: a status named "Done" in a non-done category still
        // enters, and a status named anything else in the done
        // category still drops.
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("FACTORY-2", "Closed", "done", Some(account()), "FACTORY"),
                issue("FACTORY-3", "Done", "new", Some(account()), "FACTORY"),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "jira:jira:FACTORY-1");
        assert_eq!(page.items[1].handle, "jira:jira:FACTORY-3");
        assert!(!page.truncated);
    }

    #[test]
    fn poll_drops_issues_with_an_unknown_status_category_key() {
        // The open predicate is fail-closed: a category key that
        // is neither `new` nor `indeterminate` drops, even when
        // it is not `done` — and because an unknown key cannot
        // prove the issue absent, the drop reports truncated
        // instead of sweeping on a complete claim.
        let body = page(
            vec![issue(
                "FACTORY-1",
                "Open",
                "archived",
                Some(account()),
                "FACTORY",
            )],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated);
    }

    #[test]
    fn poll_pages_on_next_page_token_until_is_last() {
        let first = page(
            vec![issue(
                "FACTORY-1",
                "Open",
                "new",
                Some(account()),
                "FACTORY",
            )],
            false,
            Some("page-2"),
        );
        let second = page(
            vec![issue(
                "FACTORY-2",
                "Open",
                "new",
                Some(account()),
                "FACTORY",
            )],
            true,
            None,
        );
        let http = FakeHttpClient::new()
            .with(&expected_url(None, POLL_LIMIT), &first)
            .with(&expected_url(Some("page-2"), POLL_LIMIT), &second);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "jira:jira:FACTORY-1");
        assert_eq!(page.items[1].handle, "jira:jira:FACTORY-2");
        assert!(!page.truncated);
        assert_eq!(
            http.authed_gets(),
            vec![
                expected_url(None, POLL_LIMIT),
                expected_url(Some("page-2"), POLL_LIMIT)
            ]
        );
    }

    #[test]
    fn poll_requests_only_remaining_plus_one_on_later_pages() {
        // The limit+1 probe: the second page asks for only the
        // slots still open plus one, not a full page — a page past
        // the limit stops the sweep instead of fetching a full
        // page the poll cannot use.
        let first = page(
            vec![issue(
                "FACTORY-1",
                "Open",
                "new",
                Some(account()),
                "FACTORY",
            )],
            false,
            Some("page-2"),
        );
        let second = page(
            vec![issue(
                "FACTORY-2",
                "Open",
                "new",
                Some(account()),
                "FACTORY",
            )],
            true,
            None,
        );
        let http = FakeHttpClient::new()
            .with(&expected_url(None, 3), &first)
            .with(&expected_url(Some("page-2"), 2), &second);
        let source = configured_source(&http);
        let scope = PollScope {
            limit: Some(2),
            ..PollScope::default()
        };
        let page = source.poll(&scope).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(!page.truncated);
        assert_eq!(
            http.authed_gets(),
            vec![expected_url(None, 3), expected_url(Some("page-2"), 2)]
        );
    }

    #[test]
    fn poll_reports_truncated_at_the_page_cap() {
        let mut http = FakeHttpClient::new();
        for index in 0..MAX_POLL_PAGES {
            let token = if index == 0 {
                None
            } else {
                Some(format!("t{}", index - 1))
            };
            let next_token = format!("t{index}");
            let body = page(
                vec![issue(
                    &format!("FACTORY-{}", index + 1),
                    "Open",
                    "new",
                    Some(account()),
                    "FACTORY",
                )],
                false,
                Some(next_token.as_str()),
            );
            // Each page contributes one item, so the probe asks
            // for one fewer on every page after the second.
            let page_size = (POLL_LIMIT + 1).saturating_sub(index).min(POLL_LIMIT);
            http = http.with(&expected_url(token.as_deref(), page_size), &body);
        }
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), MAX_POLL_PAGES as usize);
        assert!(page.truncated);
        assert_eq!(http.authed_gets().len(), MAX_POLL_PAGES as usize);
    }

    #[test]
    fn poll_stops_truncated_when_no_token_follows_a_non_last_page() {
        // `isLast` false with no token to follow: the server
        // claims more results it gives no way to reach. The poll
        // reports truncated and never re-fetches the same page.
        let body = page(
            vec![issue(
                "FACTORY-1",
                "Open",
                "new",
                Some(account()),
                "FACTORY",
            )],
            false,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.truncated);
        assert_eq!(http.authed_gets().len(), 1);
    }

    #[test]
    fn poll_applies_scope_and_backstops() {
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("OTHER-1", "Open", "new", Some(account()), "OTHER"),
                issue("FACTORY-2", "Open", "new", None, "FACTORY"),
                issue(
                    "FACTORY-3",
                    "Open",
                    "new",
                    Some("5b10ac8d82e05b22cc7d4ef5"),
                    "FACTORY",
                ),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let scope = PollScope {
            repositories: vec!["FACTORY".to_string()],
            ..PollScope::default()
        };
        let page = source.poll(&scope).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].handle, "jira:jira:FACTORY-1");
        // The item carries the source's base URL for ingest to
        // stamp on the record.
        assert_eq!(page.items[0].instance_url, "https://example.atlassian.net");
    }

    #[test]
    fn poll_admits_only_the_projects_the_scope_names() {
        // Two client-side project checks: the poll scope the
        // daemon passes, and the configured-project admission
        // backstop on the source. An issue from an unlisted
        // project drops at either — the broad default scope
        // does not admit it, because the JQL selection is not
        // trusted.
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("OTHER-1", "Open", "new", Some(account()), "OTHER"),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let scope = PollScope {
            repositories: vec!["FACTORY".to_string()],
            ..PollScope::default()
        };
        let page = source.poll(&scope).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].handle, "jira:jira:FACTORY-1");
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].handle, "jira:jira:FACTORY-1");
    }

    #[test]
    fn poll_rejects_a_bad_jql_as_a_wrong_response() {
        let http =
            FakeHttpClient::new().with_status(&expected_url(None, POLL_LIMIT), 400, "bad JQL");
        let source = configured_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(
            err,
            SourceError::WrongResponse("jira rejected the JQL".to_string())
        );
    }

    #[test]
    fn poll_maps_auth_rejection_and_forbidden() {
        // A 401 is a credential rejection, a 403 a forbidden:
        // the credentials are fine, the project is not
        // accessible.
        for (status, expected) in [
            (
                401,
                SourceError::AuthRejected("jira rejected the credentials".to_string()),
            ),
            (
                403,
                SourceError::Forbidden("jira request forbidden".to_string()),
            ),
        ] {
            let http = FakeHttpClient::new().with_status(
                &expected_url(None, POLL_LIMIT),
                status,
                "denied",
            );
            let source = configured_source(&http);
            let err = source.poll(&PollScope::default()).unwrap_err();
            assert_eq!(err, expected);
        }
    }

    #[test]
    fn poll_maps_rate_limit_to_rate_limited() {
        let http =
            FakeHttpClient::new().with_status(&expected_url(None, POLL_LIMIT), 429, "slow down");
        let source = configured_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(
            err,
            SourceError::RateLimited("jira rate limit reached".to_string())
        );
    }

    #[test]
    fn poll_maps_a_missing_search_endpoint_to_down() {
        let http =
            FakeHttpClient::new().with_status(&expected_url(None, POLL_LIMIT), 404, "not found");
        let source = configured_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(
            err,
            SourceError::Down("jira search endpoint not found".to_string())
        );
    }

    #[test]
    fn poll_rejects_a_malformed_response() {
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), "not json");
        let source = configured_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(
            err,
            SourceError::WrongResponse("invalid JSON syntax in jira search response".to_string())
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), "{}");
        let source = configured_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(
            err,
            SourceError::WrongResponse("unexpected value in jira search response".to_string())
        );
    }

    #[test]
    fn poll_respects_the_scope_limit() {
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("FACTORY-2", "Open", "new", Some(account()), "FACTORY"),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, 2), &body);
        let source = configured_source(&http);
        let scope = PollScope {
            limit: Some(1),
            ..PollScope::default()
        };
        let page = source.poll(&scope).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].handle, "jira:jira:FACTORY-1");
        assert!(page.truncated);
    }

    #[test]
    fn poll_limit_boundary_is_complete_only_when_the_server_says_so() {
        // A count of exactly the limit is a complete list when the
        // server says so — and truncated when it says more exist:
        // the `>`/`>=` boundary is what tells them apart.
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("FACTORY-2", "Open", "new", Some(account()), "FACTORY"),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, 3), &body);
        let source = configured_source(&http);
        let scope = PollScope {
            limit: Some(2),
            ..PollScope::default()
        };
        let first = source.poll(&scope).unwrap();
        assert_eq!(first.items.len(), 2);
        assert!(!first.truncated);
        // Same count, but the server says more exist: truncated,
        // and no second page is fetched — the limit is already met.
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("FACTORY-2", "Open", "new", Some(account()), "FACTORY"),
            ],
            false,
            Some("page-2"),
        );
        let http = FakeHttpClient::new().with(&expected_url(None, 3), &body);
        let source = configured_source(&http);
        let second = source.poll(&scope).unwrap();
        assert_eq!(second.items.len(), 2);
        assert!(second.truncated);
        assert_eq!(http.authed_gets().len(), 1);
    }

    #[test]
    fn health_names_each_missing_piece() {
        let http = FakeHttpClient::new();
        let cases: Vec<(JiraSource<'_>, &str)> = vec![
            (
                JiraSource::new(
                    &http,
                    "jira",
                    base_url(),
                    "",
                    &projects(),
                    &assignees(),
                    credentials(),
                ),
                "no jira_search configured",
            ),
            (
                JiraSource::new(
                    &http,
                    "jira",
                    base_url(),
                    search(),
                    &[],
                    &assignees(),
                    credentials(),
                ),
                "no jira_projects configured",
            ),
            (
                JiraSource::new(
                    &http,
                    "jira",
                    base_url(),
                    search(),
                    &projects(),
                    &[],
                    credentials(),
                ),
                "no jira_assignees configured",
            ),
            (
                JiraSource::new(
                    &http,
                    "jira",
                    "",
                    search(),
                    &projects(),
                    &assignees(),
                    credentials(),
                ),
                "no jira_base_url configured",
            ),
            (
                JiraSource::new(
                    &http,
                    "jira",
                    base_url(),
                    search(),
                    &projects(),
                    &assignees(),
                    None,
                ),
                "no Jira credentials configured (JIRA_USER + JIRA_TOKEN)",
            ),
        ];
        for (source, reason) in cases {
            assert!(!source.is_configured());
            assert_eq!(
                source.health(),
                SourceHealth::NotConfigured {
                    reason: reason.to_string()
                }
            );
            let err = source.poll(&PollScope::default()).unwrap_err();
            assert_eq!(err, SourceError::NotConfigured(reason.to_string()));
        }
        let source = configured_source(&http);
        assert!(source.is_configured());
        assert_eq!(source.health(), SourceHealth::Up);
    }

    #[test]
    fn jira_unconfigured_by_default() {
        // The source with nothing configured reports NotConfigured
        // with the first missing piece, and polls nothing — it is
        // not inert for want of a client, but for want of a
        // selection, an instance, and a credential.
        let http = FakeHttpClient::new();
        let source = JiraSource::with_instance(&http, "jira");
        assert_eq!(source.kind(), ForgeKind::Jira);
        assert_eq!(source.describe().instance, "jira");
        assert_eq!(source.describe().label, "jira (not configured)");
        assert!(!source.is_configured());
        assert!(matches!(
            source.health(),
            SourceHealth::NotConfigured { .. }
        ));
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::NotConfigured(_)));
        assert!(err.to_string().contains("jira_search"));
    }

    #[test]
    fn jira_describe_carries_the_configured_instance() {
        // The configured instance flows through, like GitHub and
        // GitLab with `InertSource::with_instance` — it is not
        // hardcoded to "jira".
        let http = FakeHttpClient::new();
        let source = JiraSource::with_instance(&http, "jira.example.com");
        assert_eq!(source.describe().instance, "jira.example.com");
        let source = configured_source(&http);
        assert_eq!(
            source.describe().label,
            "jira (https://example.atlassian.net)"
        );
    }

    #[test]
    fn poll_duplicate_issues_truncate_and_dedup() {
        // A repeated row must not duplicate the item or consume
        // a limit slot, and the poll reports truncated: the raw
        // count no longer proves complete enumeration.
        let body = page(
            vec![
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("FACTORY-2", "Open", "new", Some(account()), "FACTORY"),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
    }

    #[test]
    fn poll_filtered_first_duplicate_keeps_valid_later_copy() {
        // The first copy is filtered out (done status category);
        // the valid later copy of the same issue is kept once,
        // and the repeat still reports truncated: a dropped
        // copy must not poison the valid one.
        let body = page(
            vec![
                issue("FACTORY-1", "Done", "done", Some(account()), "FACTORY"),
                issue("FACTORY-1", "Open", "new", Some(account()), "FACTORY"),
                issue("FACTORY-2", "Open", "new", Some(account()), "FACTORY"),
            ],
            true,
            None,
        );
        let http = FakeHttpClient::new().with(&expected_url(None, POLL_LIMIT), &body);
        let source = configured_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "jira:jira:FACTORY-1");
        assert_eq!(page.items[0].status, "new");
    }
}
