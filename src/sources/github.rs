//! The GitHub source: open pull requests in the configured
//! repos, polled into the queue, read directly over the
//! shared HTTP client (GitHub is not geectl-covered).
//!
//! The repo poll lists (`GET /repos/{owner}/{repo}/pulls`),
//! never search: the index can lag live state. The one
//! search reader is the incoming-queue poll
//! (`queue_items`), whose cross-repo identity queue has no
//! list endpoint and only escalates to the human. The act
//! surface (`comment` / `request_changes`) writes only
//! against a re-read open pull request whose head still
//! matches the caller's binding.
//!
//! Identity (`GET /user`) reads once per cycle; a transient
//! failure lists without one (discovery reads UNKNOWN), a
//! rejected token fails the poll and is never presented
//! again. Team asks re-verify through the membership read,
//! cached per team per cycle.

use crate::collectors::{encode_path, encode_query};
use crate::error::map_keyed_error;
use crate::http::{HttpClient, HttpError};
use crate::ident::{identity_name, split_repository};
use crate::sources::{
    DirectDetail, ForgeDescription, ForgeKind, ForgeSource, ItemKind, MAX_POLL_PAGES, PageShares,
    PartialPoll, PollLedger, PollPage, PollScope, RowDedup, RowVerdict, SourceCheck, SourceError,
    SourceHealth, SourceItem, SourceReview, best_effort_identity, github_handle, is_own_item,
    parse_failure_description, parse_list_rows, reject_non_bare_host, row_admission,
};
use crate::validate::no_whitespace;
use geectl::pull_request::OpinionState;
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

/// The GitHub REST base for github.com. An Enterprise host reads
/// `https://<host>/api/v3` instead.
const GITHUB_CLOUD_BASE: &str = "https://api.github.com";

/// The default host: the cloud host, served by the plain `GITHUB_TOKEN`.
pub(crate) const DEFAULT_HOST: &str = "github.com";

/// The plain token variable serving the default host; a non-default
/// host reads the host-suffixed form (`token_var_for_host`). One
/// spelling, shared by every reader and the deployment checks.
pub(crate) const TOKEN_ENV: &str = "GITHUB_TOKEN";

/// The most review pages one detail read fetches. Reviews
/// arrive oldest first, so the collapse needs the tail: pages run
/// until a short page, capped here — past it the read reports
/// truncated and the item's review state stays unread, instead of
/// collapsing a prefix as the latest state.
const GITHUB_MAX_REVIEW_PAGES: u32 = 3;

/// The most check-runs pages one detail read fetches. Past the
/// cap the collected set stands or falls on the advertised
/// total: a complete set is the whole history, while a short
/// set reports truncated — a prefix never collapses as the
/// latest state.
const GITHUB_MAX_CHECK_RUN_PAGES: u32 = 3;

/// The most consecutive failed detail reads (reviews or
/// check-runs) one poll tolerates before it stops enriching:
/// a burst of failures means the forge is down or the quota is
/// spent, so further detail reads would only burn quota and
/// delay the poll — the remaining items keep their last-known
/// state and the next cycle retries. A successful detail read
/// resets the count. This is the fast stop for a dead forge
/// only: it never bounds total work, because successes reset
/// it — the page budget below does that.
const GITHUB_MAX_ENRICHMENT_FAILURES: u32 = 3;

/// The most detail pages one poll spends on enrichment (reviews
/// and check-runs reads together): every page charges against
/// it, successful or failed, and a successful read never resets
/// it — so alternating failures and successes, and a poll full
/// of successful reads, still stop at the same bound instead of
/// consuming the whole poll. Twenty pages covers ten items at
/// the typical one page per read (two reads per item); a poll
/// with more items leaves the tail unread this cycle, and the
/// enrichment start rotates (see `enrichment_start`) so the next
/// cycle continues where this one left off instead of retrying
/// the same first items.
const GITHUB_MAX_ENRICHMENT_PAGES: u32 = 20;

/// The fixed string a spent enrichment page budget reads as:
/// the detail fetches produce it when no pages remain, and the
/// enrichment loop matches it to stop on a spent budget instead
/// of burning the failure budget. One spelling, so a rename
/// cannot silently split the producer from the matcher.
const GITHUB_ENRICHMENT_BUDGET_MESSAGE: &str = "github enrichment page budget exhausted";

/// The fixed string a GitHub rate limit reads as, carried by the
/// typed `SourceError::RateLimited` `map_keyed_error` produces
/// for a 429: sequences stop on the kind, never on this string.
const GITHUB_RATE_LIMIT_MESSAGE: &str = "github rate limit reached";

/// The most pull requests one list page asks for. GitHub caps
/// `per_page` at 100 and silently serves 100 for a larger value,
/// so asking for more would read a full page as the last one: the
/// page size stays at the cap, and the probe continues onto the
/// next page whenever a page arrives full.
const GITHUB_MAX_PER_PAGE: u32 = 100;

/// A GitHub user from an answer: the `login` identifies the
/// user wherever one is needed. A user object without one —
/// `"user": {}` — parses with an empty login instead of failing
/// the row that carries it: the row is kept and the empty login
/// reads as no author, like a null user. The one place a login
/// is required is `GET /user` (`fetch_identity` refuses an
/// empty login), where there is no row to keep.
#[derive(Debug, Clone, Deserialize)]
struct GitHubUser {
    #[serde(default)]
    login: String,
}

/// One team from a pull request's `requested_teams`: the list
/// carries the slug, which is what the membership read takes.
/// A team object without one parses with an empty slug instead
/// of failing the row, and the empty slug is dropped from the
/// ask list — the same leniency as a loginless user.
#[derive(Debug, Clone, Deserialize)]
struct GitHubTeam {
    #[serde(default)]
    slug: String,
}

/// The head of a pull request from the list answer: only the
/// SHA is read. A row without a head carries no head SHA — the
/// poll leaves the item's head empty instead of failing the row.
#[derive(Debug, Clone, Deserialize)]
struct GitHubHead {
    #[serde(default)]
    sha: String,
}

/// One review from the reviews answer (`GET
/// /repos/{owner}/{repo}/pulls/{number}/reviews`). Unknown fields
/// are ignored. `state` is the GitHub wire spelling
/// (`APPROVED` | `CHANGES_REQUESTED` | `COMMENTED` |
/// `DISMISSED` | `PENDING`); `submitted_at` is the server
/// timestamp, `id` the review-event id, `commit_id` the head the
/// review was submitted against. A review without a user — a
/// review by a deleted user carries `"user": null` — parses with
/// no author: it carries no verdict to attribute, so the
/// collapse skips it instead of discarding the page, and a
/// present-but-loginless user (`"user": {}`) parses the same
/// way: an empty login carries no verdict to attribute, so the
/// collapse skips it too. A review
/// without a `commit_id` parses, but its verdict cannot be
/// attributed to any head — the collapse reads it as stale,
/// never current.
#[derive(Debug, Clone, Deserialize)]
struct GitHubReview {
    #[serde(default)]
    user: Option<GitHubUser>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    submitted_at: Option<String>,
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    commit_id: Option<String>,
    #[serde(default)]
    body: Option<String>,
}

/// One check run from the check-runs answer (`GET
/// /repos/{owner}/{repo}/commits/{ref}/check-runs`). Unknown
/// fields are ignored. `status` is the GitHub wire spelling
/// (`queued` | `in_progress` | `completed` | `waiting` |
/// `requested`); `conclusion` is the wire spelling (`success` |
/// `failure` | `neutral` | `cancelled` | `timed_out` |
/// `action_required` | `stale` | `skipped` |
/// `startup_failure`) or null while the run has not finished.
/// `app` is the GitHub App that published the run, when the
/// response carries one: the publisher identity. `id` and `name`
/// are required: a run without either parses as no row at all —
/// the poll skips it and reports truncated, like any malformed
/// row.
#[derive(Debug, Clone, Deserialize)]
struct GitHubCheckRun {
    id: i64,
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    completed_at: Option<String>,
    /// The GitHub App that published the run, when the response
    /// carries it. The app carries the publisher identity the
    /// collapse keys on: the stable id when present, else the
    /// slug. A run without an app parses with none.
    #[serde(default)]
    app: Option<GitHubApp>,
    /// The check suite the run belongs to, when the response
    /// carries it. The suite carries the workflow-run identity
    /// the collapse keys on: reruns of one workflow share a
    /// suite, so same-name runs in one suite are one check, while
    /// runs in different suites are different checks. A run
    /// without a suite parses with none and never collapses with
    /// another run.
    #[serde(default)]
    check_suite: Option<GitHubCheckSuite>,
}

/// The check suite a check run belongs to, from the check-runs
/// answer. The `id` is the workflow-run identity: two runs in one
/// suite are reruns of one workflow, two runs in different suites
/// are different workflow runs. A suite without an id carries no
/// identity, so the run reads as suite-less.
#[derive(Debug, Clone, Deserialize)]
struct GitHubCheckSuite {
    #[serde(default)]
    id: Option<i64>,
}

/// The GitHub App that published a check run, from the
/// check-runs answer. Unknown fields are ignored. The `id` is
/// the stable publisher identity: the collapse keys on it when
/// present, so a slug rename never splits one publisher into
/// two checks. The `slug` is the display name and the fallback
/// key when the answer carries no id.
#[derive(Debug, Clone, Deserialize)]
struct GitHubApp {
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    slug: String,
}

/// One pull request from the list answer. Unknown fields are
/// ignored; the answer shape is GitHub's, not freshcrab's. The
/// list carries `requested_reviewers` and `requested_teams` too,
/// so the discovery classifier reads the asks off the row
/// instead of a per-row detail read. The ask fields are required:
/// a row without one of them parses as no row at all — the poll
/// skips it and reports truncated, so the incomplete list never
/// reads as complete — never as an item with an empty ask.
#[derive(Debug, Clone, Deserialize)]
struct GitHubPullRequest {
    number: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    head: Option<GitHubHead>,
    /// The pull request's author; null for a pull request by a
    /// deleted user. A null author is not malformed: the row is
    /// discovered with an empty author instead of being dropped.
    #[serde(default)]
    user: Option<GitHubUser>,
    assignees: Vec<GitHubUser>,
    requested_reviewers: Vec<GitHubUser>,
    requested_teams: Vec<GitHubTeam>,
}

/// A listed pull request awaiting its detail reads. The poll
/// finishes listing and filtering first and enriches only the
/// items that survive (see `poll`): the detail reads never run
/// for a row the limit drops, and a page of slow or failing
/// detail reads cannot delay the list.
struct PendingPull {
    owner: String,
    name: String,
    number: u64,
    target: String,
    title: String,
    author: String,
    state: String,
    assignees: Vec<String>,
    asked_reviewers: Vec<String>,
    asked_teams: Vec<String>,
    head: String,
}

/// A team membership answer: `state` is `active` for a member,
/// `pending` for an invited non-member.
#[derive(Debug, Clone, Deserialize)]
struct GitHubTeamMembership {
    state: String,
}

/// Split a `github_repos` entry the way config validation does
/// (`validate_github_repos` in `src/config.rs`): trimmed, exactly
/// one `/`, non-empty owner and name, no whitespace anywhere. The
/// poll guard is the backstop for a directly-constructed source;
/// config load already rejects the same spellings, so a bad entry
/// reaching the poll is a construction error, never a silent
/// empty selection.
fn split_repo_entry(repo: &str) -> Option<(&str, &str)> {
    let trimmed = repo.trim();
    if !no_whitespace(trimmed) {
        return None;
    }
    split_repository(ForgeKind::GitHub, trimmed)
}

/// Charge one skipped in-scope repo against the shared page
/// budget: a 404 or a list failure is a request made against
/// that repo's share. Returns true when the budget is spent
/// and the repo loop must stop. A malformed entry is never
/// charged here: it makes no request and cannot be
/// scope-checked, so charging it would let malformed entries
/// starve the in-scope repos of their allowance.
fn count_skip(pages: &mut u32, budget: u32, ledger: &mut PollLedger) -> bool {
    ledger.note_truncated();
    *pages = pages.saturating_add(1);
    *pages >= budget
}

/// Why one GitHub queue item escalates: the relation that
/// put it in the acting login's queue, or the configured
/// owner/tracking repo whose unassigned queue escalates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHubQueueKind {
    /// An own pull request with changes requested.
    ChangesRequested,
    /// A pull request asking the acting login for review.
    ReviewRequested,
    /// An open item assigned to the acting login.
    Assigned,
    /// An open item the acting login is involved in
    /// without being asked directly: mentioned in it,
    /// commented on it, or reviewed it.
    Involved,
    /// An open unassigned item under a configured queue
    /// owner, whoever filed it.
    OrgQueue,
    /// An open unassigned item in a configured tracking
    /// repo, whoever filed it: the repo's incoming queue
    /// for triage.
    Tracking,
}

impl GitHubQueueKind {
    /// How strongly the relation asks for the acting
    /// login: a verdict on an own pull request outranks a
    /// review ask, which outranks an assignment, which
    /// outranks plain involvement; an org-queue or
    /// tracking row is the weak "it is open and
    /// unassigned" notice. One item escalates under its
    /// strongest relation, within a poll and across polls.
    pub fn strength(self) -> u8 {
        match self {
            GitHubQueueKind::ChangesRequested => 4,
            GitHubQueueKind::ReviewRequested => 3,
            GitHubQueueKind::Assigned => 2,
            GitHubQueueKind::Involved => 1,
            GitHubQueueKind::OrgQueue => 0,
            GitHubQueueKind::Tracking => 0,
        }
    }

    /// The escalation kind spelling the UI and the store
    /// carry.
    pub fn as_str(self) -> &'static str {
        match self {
            GitHubQueueKind::ChangesRequested => "github-changes-requested",
            GitHubQueueKind::ReviewRequested => "github-review-requested",
            GitHubQueueKind::Assigned => "github-assigned",
            GitHubQueueKind::Involved => "github-involved",
            GitHubQueueKind::OrgQueue => "github-org-queue",
            GitHubQueueKind::Tracking => "github-tracking",
        }
    }
}

/// How the acting login is involved in one item: the
/// named reasons an involved finding carries, never a
/// generic "involves you".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHubInvolvement {
    Mentioned,
    Commented,
    Reviewed,
}

impl GitHubInvolvement {
    pub fn as_str(self) -> &'static str {
        match self {
            GitHubInvolvement::Mentioned => "mentioned",
            GitHubInvolvement::Commented => "commented",
            GitHubInvolvement::Reviewed => "reviewed",
        }
    }
}

/// One open GitHub pull request or issue in the acting
/// login's queue, as the search read spells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubQueueItem {
    pub kind: GitHubQueueKind,
    /// `owner/repo`.
    pub repo: String,
    pub number: u64,
    pub title: String,
    pub author: String,
    /// The item's assignee logins, as the search row
    /// spells them: empty is unassigned. An item assigned
    /// to someone else never queues.
    pub assignees: Vec<String>,
    pub is_pull_request: bool,
    pub draft: bool,
    /// The search row's `updated_at` activity stamp.
    pub updated_at: String,
    pub html_url: Option<String>,
    /// The involvement reasons, for an involved row:
    /// every reason a query named, merged across the
    /// mentioned/commented/reviewed searches. Empty
    /// under every stronger relation.
    pub involvement: Vec<GitHubInvolvement>,
    /// The evidence the activity check judged: the
    /// reasons, the last activity stamp, and the
    /// login's own last comment/review stamp (or its
    /// absence). Empty until that check runs.
    pub involvement_evidence: Vec<String>,
}

/// Why one queue query left unseen items unread. Only
/// the unseen cap drains over later polls; the search
/// window bounds what search can name at all, and an
/// incomplete index promises nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHubQueueTruncation {
    /// The per-query unseen cap: seen items page past on
    /// later polls and the tail drains.
    UnseenCap,
    /// More items than the search window serves: unseen
    /// items past it do not escalate while the queue
    /// stays over the window.
    SearchWindow,
    /// The index reported itself incomplete, or a row
    /// could not be named: unseen items may be missing.
    Incomplete,
    /// The shared involvement-activity budget ran out:
    /// unchecked involved items do not escalate this
    /// poll and stored rows survive cleanup.
    ActivityBudget,
}

/// One incoming-queue read: unseen items, strongest
/// relation first, one row per item. `present` names
/// every item the read presented as needs-action, seen
/// or unseen, at each relation it presented under: the
/// stale purge judges stored rows against it, so a row
/// the read filtered out (self-authored, assigned
/// elsewhere, stale or answered involvement) never
/// presents. `truncated` names each query that left
/// unseen items unread, with why; `failures` names each
/// query or activity check that failed, with its error
/// — the items other queries read stand either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubQueueRead {
    pub login: String,
    pub items: Vec<GitHubQueueItem>,
    pub present: Vec<(String, u64, GitHubQueueKind)>,
    pub truncated: Vec<(String, GitHubQueueTruncation)>,
    pub failures: Vec<(String, SourceError)>,
}

/// Involvement queues only while recent: activity in
/// the last thirty days, in the search qualifier and
/// again on the row's own stamp.
const INVOLVEMENT_RECENCY_SECS: u64 = 30 * 86_400;

/// Search pages one queue query reads at most: ten pages
/// of 100 is the whole window the search API serves, so
/// paging past already-seen items reaches every item
/// search can name. Past the window the query reports
/// truncated.
const MAX_QUEUE_SEARCH_PAGES: usize = 10;

/// Unseen items one queue query collects per poll. Seen
/// items page past without counting, so a queue over the
/// cap drains over later polls instead of re-reading the
/// same newest page forever.
const MAX_QUEUE_UNSEEN_PER_QUERY: usize = 200;

/// Involvement-activity checks one poll runs at most,
/// shared across every query: each pull request costs
/// at least three REST reads, so per-query caps alone
/// do not bound the poll. Exhaustion truncates the
/// read incomplete; unchecked records survive.
const MAX_ACTIVITY_CHECKS_PER_POLL: usize = 50;

#[derive(Deserialize)]
struct GitHubSearchResponse {
    #[serde(default)]
    total_count: u64,
    #[serde(default)]
    incomplete_results: bool,
    #[serde(default)]
    items: Vec<GitHubSearchItem>,
}

#[derive(Deserialize)]
struct GitHubSearchItem {
    number: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    user: Option<GitHubUser>,
    #[serde(default)]
    assignee: Option<GitHubUser>,
    #[serde(default)]
    assignees: Vec<GitHubUser>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    updated_at: String,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    repository_url: String,
    /// Present only on pull-request rows.
    #[serde(default)]
    pull_request: Option<serde_json::Value>,
}

pub struct GitHubSource<'a> {
    http: &'a dyn HttpClient,
    host: String,
    repos: Vec<String>,
    token: Option<String>,
    /// The acting login from `GET /user`, read once per cycle and
    /// kept for the discovery legs.
    identity: RefCell<Option<String>>,
    /// Team membership reads, cached per team per cycle: the
    /// classifier re-verifies a team ask per pull request, and the
    /// membership of one team does not change mid-cycle.
    memberships: RefCell<HashMap<(String, String, String), bool>>,
    /// The enrichment start offset for the next poll: the poll
    /// starts the detail reads at this offset modulo the retained
    /// count, and advances it by the number of items fully
    /// enriched, so a source polled repeatedly continues where
    /// the last poll left off instead of always starting at the
    /// first retained PR. The offset is not the index itself: with a
    /// shorter retained list the start wraps. The daemon rebuilds
    /// the source each cycle and re-seeds the offset from the
    /// wall clock (see `set_enrichment_start`), so the advance
    /// carries only across repeated polls of one source; tests
    /// leave it at 0, so a first poll is deterministic.
    enrichment_start: RefCell<usize>,
}

impl<'a> GitHubSource<'a> {
    /// A GitHub source polling `repos` (the validated
    /// `github_repos` list, `owner/repo` spellings) on `host`
    /// (`github.com` by default; an Enterprise host via the
    /// forges-entry instance label). `token` is the `GITHUB_TOKEN`
    /// the caller read from the environment; empty or unset reads
    /// NotConfigured. A token with surrounding whitespace is stored
    /// trimmed: a pasted token is the token, not a rejection.
    pub fn new(
        http: &'a dyn HttpClient,
        host: &str,
        repos: &[String],
        token: Option<String>,
    ) -> Self {
        GitHubSource {
            http,
            host: ForgeKind::GitHub.normalize_host(host),
            repos: repos.to_vec(),
            token: token
                .map(|token| token.trim().to_string())
                .filter(|token| !token.is_empty()),
            identity: RefCell::new(None),
            memberships: RefCell::new(HashMap::new()),
            enrichment_start: RefCell::new(0),
        }
    }

    /// Seed the enrichment start for this cycle: the daemon
    /// rebuilds the source each cycle, so a rotation offset held
    /// on the source would not survive to the next cycle — a
    /// fresh source would start at the first retained PR every
    /// poll and the tail would never refresh. The caller passes
    /// `rotation_seed(now_unix())`; tests leave the start at 0,
    /// so a first poll is deterministic.
    pub(crate) fn set_enrichment_start(&self, start: usize) {
        *self.enrichment_start.borrow_mut() = start;
    }

    /// A rotation seed from the wall clock: a multiplicative hash
    /// that spreads consecutive timestamps across residues, so
    /// successive polls usually start at different offsets
    /// instead of always starting at the first retained PR (a
    /// 120s interval over 12 PRs would otherwise seed the same
    /// offset every cycle). The spread is probabilistic, not a
    /// guarantee: two timestamps can still hash to the same
    /// residue, so a repeat is unlikely, never impossible.
    pub(crate) fn rotation_seed(now: u64) -> usize {
        (now.wrapping_mul(0x9E3779B97F4A7C15) >> 32) as usize
    }

    /// The REST base for this host: the cloud base for github.com,
    /// the Enterprise base otherwise.
    fn api_base(&self) -> String {
        if self.host == "github.com" {
            GITHUB_CLOUD_BASE.to_string()
        } else {
            format!("https://{}/api/v3", self.host)
        }
    }

    /// The reason a token-less source is unconfigured: the
    /// variable that would serve this host — the plain variable on
    /// the default host, the host-suffixed variable otherwise — so
    /// the report names the variable to set, never a variable that
    /// is set but serves another host.
    fn no_token_reason(&self) -> String {
        format!(
            "no {} configured",
            crate::sources::token_var_for_host(TOKEN_ENV, DEFAULT_HOST, &self.host)
        )
    }

    /// True when the source is configured to poll: a token and at
    /// least one repo. A GitHub entry with no repos polls nothing.
    pub fn is_configured(&self) -> bool {
        self.token.is_some() && !self.repos.is_empty()
    }

    /// The normalized host this source polls.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// The configured repos: the discovery pipeline hoists the
    /// packages scope to the poll by naming the in-scope repos,
    /// so an out-of-scope repo is never read.
    pub(crate) fn repos(&self) -> &[String] {
        &self.repos
    }

    /// The acting login from `GET /user`, once read.
    pub fn identity_login(&self) -> Option<String> {
        self.identity.borrow().clone()
    }

    /// The token an act presents, or the refusal: no token is
    /// NotConfigured (never an anonymous write), and a non-bare
    /// host label is rejected before the token can leave, the
    /// same guard the poll applies.
    fn act_token(&self) -> Result<&str, SourceError> {
        let Some(token) = self.token.as_deref() else {
            return Err(SourceError::NotConfigured(self.no_token_reason()));
        };
        reject_non_bare_host(&self.host, ForgeKind::GitHub)?;
        Ok(token)
    }

    /// Re-read one pull request and prove it is still open at
    /// `expected_head`: the binding check every act runs first.
    /// An empty binding, a closed or merged request, a moved
    /// head, or an unreadable answer refuses — the act never
    /// posts against state nobody judged.
    fn prove_open_at_head(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        number: u64,
        expected_head: &str,
    ) -> Result<(), SourceError> {
        if expected_head.trim().is_empty() || number == 0 {
            return Err(SourceError::WrongResponse(
                "github act refused: no head binding recorded".to_string(),
            ));
        }
        let url = format!(
            "{}/repos/{}/{}/pulls/{number}",
            self.api_base(),
            encode_path(owner),
            encode_path(repo)
        );
        let body = self.http.get_bearer(&url, token).map_err(|error| {
            map_keyed_error(
                error,
                "github rate limit reached",
                "github token rejected",
                "github request forbidden",
                "github request failed",
            )
        })?;
        #[derive(Deserialize)]
        struct PullState {
            #[serde(default)]
            number: Option<u64>,
            #[serde(default)]
            state: String,
            head: Option<GitHubHead>,
        }
        let pull: PullState = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(
                &error,
                "github pull request response",
            ))
        })?;
        let head = pull.head.map(|head| head.sha).unwrap_or_default();
        if pull.number.is_some_and(|got| got != number) {
            return Err(SourceError::WrongResponse(
                "github pull request response names another pull request".to_string(),
            ));
        }
        if pull.state != "open" || head != expected_head {
            return Err(SourceError::WrongResponse(format!(
                "github act refused: {owner}/{repo}#{number} is {} at {}, not open at the recorded head",
                if pull.state.is_empty() {
                    "unread"
                } else {
                    &pull.state
                },
                if head.is_empty() { "no head" } else { &head },
            )));
        }
        Ok(())
    }

    /// Post one act body and read the created id back: an answer
    /// without an id is malformed, never a recorded success.
    fn post_act(
        &self,
        token: &str,
        url: &str,
        payload: serde_json::Value,
    ) -> Result<u64, SourceError> {
        let body = self
            .http
            .post_json_bearer(url, &payload.to_string(), token)
            .map_err(|error| {
                map_keyed_error(
                    error,
                    "github rate limit reached",
                    "github token rejected",
                    "github request forbidden",
                    "github request failed",
                )
            })?;
        #[derive(Deserialize)]
        struct Created {
            id: Option<u64>,
        }
        let created: Created = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(&error, "github act response"))
        })?;
        created.id.filter(|id| *id != 0).ok_or_else(|| {
            SourceError::WrongResponse("github act response carries no created id".to_string())
        })
    }

    /// Comment on a pull request still open at `expected_head`
    /// (the head recorded at classification). Returns the
    /// created comment id. Accept, decline, and merge stay
    /// human-only, like the OBS/Gitea matrix.
    pub fn comment(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        expected_head: &str,
        body: &str,
    ) -> Result<u64, SourceError> {
        if body.trim().is_empty() {
            return Err(SourceError::WrongResponse(
                "github act refused: empty comment body".to_string(),
            ));
        }
        let token = self.act_token()?;
        self.prove_open_at_head(token, owner, repo, number, expected_head)?;
        let url = format!(
            "{}/repos/{}/{}/issues/{number}/comments",
            self.api_base(),
            encode_path(owner),
            encode_path(repo)
        );
        self.post_act(token, &url, serde_json::json!({ "body": body }))
    }

    /// Request changes on a pull request still open at
    /// `expected_head`, pinned to that head as the review's
    /// commit. Returns the created review id.
    pub fn request_changes(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        expected_head: &str,
        body: &str,
    ) -> Result<u64, SourceError> {
        if body.trim().is_empty() {
            return Err(SourceError::WrongResponse(
                "github act refused: empty request-changes body".to_string(),
            ));
        }
        let token = self.act_token()?;
        self.prove_open_at_head(token, owner, repo, number, expected_head)?;
        let url = format!(
            "{}/repos/{}/{}/pulls/{number}/reviews",
            self.api_base(),
            encode_path(owner),
            encode_path(repo)
        );
        self.post_act(
            token,
            &url,
            serde_json::json!({
                "body": body,
                "event": "REQUEST_CHANGES",
                "commit_id": expected_head,
            }),
        )
    }

    /// The acting identity, read (and cached) on demand: the
    /// shared core's authority and adoption checks need it even
    /// when no poll ran this cycle. No token is NotConfigured,
    /// never an anonymous identity.
    pub fn acting_identity(&self) -> Result<String, SourceError> {
        let token = self.act_token()?;
        self.fetch_identity(token)
    }

    /// True when a token is configured, whatever the repo
    /// list: the incoming queue reads by identity and
    /// needs no configured repo, so its configured check
    /// is the token alone (`is_configured` also demands
    /// repos for the review poll).
    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// The acting login's open needs-action queue here,
    /// escalate-only. By default that is involvement:
    /// changes-requested own pull requests,
    /// review-requested, assigned, and items the login is
    /// mentioned in, commented on, or reviewed. Involved
    /// items queue only while recent (active in the last
    /// thirty days) and only when activity followed the
    /// login's own last comment or review on the item;
    /// the row names the involvement reasons and that
    /// evidence. A configured owner adds its open
    /// unassigned queue, and a configured tracking repo
    /// (`repos`) adds all its open unassigned issues and
    /// pull requests for triage. Self-authored items are
    /// not needs-action, except a changes-requested own
    /// pull request, and an item assigned to someone
    /// else never queues, whatever the relation. `seen`
    /// names items the caller already escalated; they
    /// page past uncollected. `stored` names items with
    /// a stored escalation: a stored involved row the
    /// read presents is activity-checked like an unseen
    /// one, so an answered item stops presenting and
    /// its stored row purges instead of standing while
    /// open. One query's failure never discards the
    /// others: it lands in `failures` naming the query,
    /// and only an auth rejection, rate limit, or
    /// refusal stops the remaining reads. Nothing here
    /// writes.
    pub fn queue_items(
        &self,
        orgs: &[String],
        repos: &[String],
        seen: &dyn Fn(&GitHubQueueItem) -> bool,
        stored: &dyn Fn(&GitHubQueueItem) -> bool,
    ) -> Result<GitHubQueueRead, SourceError> {
        self.queue_items_at(orgs, repos, seen, stored, crate::queue::now_unix())
    }

    fn queue_items_at(
        &self,
        orgs: &[String],
        repos: &[String],
        seen: &dyn Fn(&GitHubQueueItem) -> bool,
        stored: &dyn Fn(&GitHubQueueItem) -> bool,
        now: u64,
    ) -> Result<GitHubQueueRead, SourceError> {
        let token = self.act_token()?;
        let login = self.fetch_identity(token)?;
        // The login rides search qualifiers verbatim: a
        // login outside the owner-name grammar would
        // rewrite the query, so it fails closed.
        if login.is_empty() || !login.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(SourceError::WrongResponse(
                "github user response login is not an owner name".to_string(),
            ));
        }
        // The recency bound rides the involvement
        // searches themselves, so a first poll never
        // pages the login's whole commented history.
        let recent = crate::queue::day_key(now.saturating_sub(INVOLVEMENT_RECENCY_SECS));
        let mut queries: Vec<(GitHubQueueKind, Option<GitHubInvolvement>, String)> = vec![
            (
                GitHubQueueKind::ChangesRequested,
                None,
                format!("is:pr is:open author:{login} review:changes_requested"),
            ),
            (
                GitHubQueueKind::ReviewRequested,
                None,
                format!("is:pr is:open review-requested:{login} -author:{login}"),
            ),
            (
                GitHubQueueKind::Assigned,
                None,
                format!("is:open assignee:{login} -author:{login}"),
            ),
            (
                GitHubQueueKind::Involved,
                Some(GitHubInvolvement::Mentioned),
                format!("is:open mentions:{login} -author:{login} updated:>={recent}"),
            ),
            (
                GitHubQueueKind::Involved,
                Some(GitHubInvolvement::Commented),
                format!("is:open commenter:{login} -author:{login} updated:>={recent}"),
            ),
            (
                GitHubQueueKind::Involved,
                Some(GitHubInvolvement::Reviewed),
                format!("is:pr is:open reviewed-by:{login} -author:{login} updated:>={recent}"),
            ),
        ];
        for org in orgs {
            // An owner may be an organization or a user
            // login; each qualifier matches only its kind.
            queries.push((
                GitHubQueueKind::OrgQueue,
                None,
                format!("is:open org:{org} no:assignee -author:{login}"),
            ));
            queries.push((
                GitHubQueueKind::OrgQueue,
                None,
                format!("is:open user:{org} no:assignee -author:{login}"),
            ));
        }
        for repo in repos {
            // A tracking repo queues its whole incoming
            // queue: every open unassigned issue and pull
            // request, for triage.
            queries.push((
                GitHubQueueKind::Tracking,
                None,
                format!("is:open repo:{repo} no:assignee -author:{login}"),
            ));
        }
        // One row per item under its strongest relation:
        // queries run in coverage order (a refusal stops
        // the rest, so the identity queue reads before the
        // org queues), and a later query naming an item
        // under a stronger relation upgrades its row
        // instead of the weaker relation standing and the
        // stronger one duplicating it next poll. Involved
        // rows merge their reasons instead: mentioned
        // and commented is one row naming both.
        fn merge_row(
            items: &mut Vec<GitHubQueueItem>,
            index: &mut std::collections::HashMap<(String, u64), usize>,
            row: GitHubQueueItem,
        ) {
            match index.get(&(row.repo.clone(), row.number)) {
                Some(&at) if row.kind.strength() > items[at].kind.strength() => {
                    items[at] = row;
                }
                Some(&at)
                    if row.kind == GitHubQueueKind::Involved
                        && items[at].kind == GitHubQueueKind::Involved =>
                {
                    for reason in row.involvement {
                        if !items[at].involvement.contains(&reason) {
                            items[at].involvement.push(reason);
                        }
                    }
                }
                Some(_) => {}
                None => {
                    index.insert((row.repo.clone(), row.number), items.len());
                    items.push(row);
                }
            }
        }
        let mut items: Vec<GitHubQueueItem> = Vec::new();
        let mut all_rows: Vec<GitHubQueueItem> = Vec::new();
        let mut items_index: std::collections::HashMap<(String, u64), usize> =
            std::collections::HashMap::new();
        let mut presented_index: std::collections::HashMap<(String, u64), usize> =
            std::collections::HashMap::new();
        // Every presented row, unmerged: an answered
        // involved relation must not hide a weaker
        // org/tracking relation the same item presented
        // under. The merged view beside it judges which
        // stored rows the activity check owes.
        let mut presented: Vec<GitHubQueueItem> = Vec::new();
        let mut presented_merged: Vec<GitHubQueueItem> = Vec::new();
        let mut truncated: Vec<(String, GitHubQueueTruncation)> = Vec::new();
        let mut failures: Vec<(String, SourceError)> = Vec::new();
        for (kind, involvement, query) in &queries {
            let (rows, present_rows, cut, failure) =
                self.search_queue(token, *kind, *involvement, query, &login, now, seen);
            for reason in cut {
                truncated.push((query.clone(), reason));
            }
            for row in present_rows {
                merge_row(&mut presented_merged, &mut presented_index, row.clone());
                presented.push(row);
            }
            for row in rows {
                all_rows.push(row.clone());
                merge_row(&mut items, &mut items_index, row);
            }
            if let Some(error) = failure {
                let stop = matches!(
                    error,
                    SourceError::AuthRejected(_)
                        | SourceError::RateLimited(_)
                        | SourceError::Forbidden(_)
                );
                failures.push((query.clone(), error));
                if stop {
                    break;
                }
            }
        }
        // The activity check: an involved row queues
        // only when activity followed the login's own
        // last comment or review. Unseen involved rows
        // check before they escalate; a stored involved
        // row checks before it presents, so answering
        // the item retires its stored row this poll. An
        // unreadable check escalates nothing and lands
        // in `failures`, which retains the stored row:
        // absence of proof is never proof of absence.
        let mut to_check: Vec<GitHubQueueItem> = items
            .iter()
            .filter(|item| item.kind == GitHubQueueKind::Involved)
            .cloned()
            .collect();
        for item in &presented_merged {
            if item.kind == GitHubQueueKind::Involved
                && stored(item)
                && !to_check
                    .iter()
                    .any(|known| known.repo == item.repo && known.number == item.number)
            {
                to_check.push(item.clone());
            }
        }
        let mut answered: Vec<(String, u64)> = Vec::new();
        let mut unverified: Vec<(String, u64)> = Vec::new();
        let mut stopped = false;
        let mut activity_budget = MAX_ACTIVITY_CHECKS_PER_POLL;
        for item in &to_check {
            if stopped {
                unverified.push((item.repo.clone(), item.number));
                continue;
            }
            if activity_budget == 0 {
                unverified.push((item.repo.clone(), item.number));
                if !truncated
                    .iter()
                    .any(|(_, reason)| *reason == GitHubQueueTruncation::ActivityBudget)
                {
                    truncated.push((
                        "involvement activity".to_string(),
                        GitHubQueueTruncation::ActivityBudget,
                    ));
                }
                continue;
            }
            activity_budget -= 1;
            match self.involvement_activity(token, &login, item) {
                Ok(Some(evidence)) => {
                    if let Some(known) = items
                        .iter_mut()
                        .find(|known| known.repo == item.repo && known.number == item.number)
                    {
                        known.involvement_evidence = evidence;
                    }
                }
                Ok(None) => answered.push((item.repo.clone(), item.number)),
                Err(error) => {
                    stopped = matches!(
                        error,
                        SourceError::AuthRejected(_)
                            | SourceError::RateLimited(_)
                            | SourceError::Forbidden(_)
                    );
                    failures.push((
                        format!("involvement activity {}#{}", item.repo, item.number),
                        error,
                    ));
                    unverified.push((item.repo.clone(), item.number));
                }
            }
        }
        items.retain(|item| {
            item.kind != GitHubQueueKind::Involved
                || (!answered.contains(&(item.repo.clone(), item.number))
                    && !unverified.contains(&(item.repo.clone(), item.number)))
        });
        // A weaker eligible relation (tracking/org queue)
        // survives an answered involved row: merge_row
        // kept only the stronger row, so restore the
        // weaker one. Unverified stays unrestored: the
        // stored involved row still stands, and queueing
        // the weaker row would seen-mark then prune it.
        for row in all_rows {
            if row.kind == GitHubQueueKind::Involved
                || !answered.contains(&(row.repo.clone(), row.number))
                || items
                    .iter()
                    .any(|known| known.repo == row.repo && known.number == row.number)
            {
                continue;
            }
            items.push(row);
        }
        // Present names every relation the read
        // presented, minus an involved relation the
        // activity check answered: that item may still
        // present under a weaker org/tracking relation
        // another query named.
        let mut present: Vec<(String, u64, GitHubQueueKind)> = Vec::new();
        for item in &presented {
            if item.kind == GitHubQueueKind::Involved
                && answered.contains(&(item.repo.clone(), item.number))
            {
                continue;
            }
            let entry = (item.repo.clone(), item.number, item.kind);
            if !present.contains(&entry) {
                present.push(entry);
            }
        }
        items.sort_by_key(|item| std::cmp::Reverse(item.kind.strength()));
        Ok(GitHubQueueRead {
            login,
            items,
            present,
            truncated,
            failures,
        })
    }

    /// The activity evidence for one involved item, or
    /// `None` when no activity followed the login's own
    /// last comment or review: the item is answered, not
    /// needs-action. Issue comments and review comments
    /// read newest first, so one page names the login's
    /// latest comment when it is among the hundred
    /// newest, and a full page without it proves a
    /// hundred newer comments followed it (or it never
    /// commented). Reviews read oldest first to the
    /// tail, capped: past the cap the login's latest
    /// review is unread, so the check fails closed.
    fn involvement_activity(
        &self,
        token: &str,
        login: &str,
        item: &GitHubQueueItem,
    ) -> Result<Option<Vec<String>>, SourceError> {
        #[derive(Deserialize)]
        struct ActivityRow {
            #[serde(default)]
            user: Option<GitHubUser>,
            #[serde(default)]
            created_at: String,
            #[serde(default)]
            updated_at: String,
            #[serde(default)]
            submitted_at: Option<String>,
            #[serde(default)]
            state: Option<String>,
        }
        let (owner, repo) = item
            .repo
            .split_once('/')
            .ok_or_else(|| SourceError::WrongResponse("github queue repo unread".into()))?;
        let base = format!(
            "{}/repos/{}/{}",
            self.api_base(),
            encode_path(owner),
            encode_path(repo)
        );
        let read = |url: &str| -> Result<Vec<ActivityRow>, SourceError> {
            let body = self.http.get_bearer(url, token).map_err(|error| {
                map_keyed_error(
                    error,
                    GITHUB_RATE_LIMIT_MESSAGE,
                    "github token rejected",
                    "github request forbidden",
                    "github involvement activity read failed",
                )
            })?;
            serde_json::from_str(&body).map_err(|error| {
                SourceError::WrongResponse(parse_failure_description(
                    &error,
                    "github involvement activity response",
                ))
            })
        };
        // (epoch, stamp, own) per comment or review.
        let mut activity: Vec<(i64, String, bool)> = Vec::new();
        let mut note_rows = |rows: Vec<ActivityRow>, review: bool| -> Result<(), SourceError> {
            for row in rows {
                if review && row.state.as_deref() == Some("PENDING") {
                    continue;
                }
                let stamp = if review {
                    row.submitted_at.ok_or_else(|| {
                        SourceError::WrongResponse(
                            "github involvement review stamp unread".to_string(),
                        )
                    })?
                } else if row.updated_at > row.created_at {
                    row.updated_at
                } else {
                    row.created_at
                };
                let epoch = crate::version::parse_rfc3339_to_epoch(&stamp).ok_or_else(|| {
                    SourceError::WrongResponse(
                        "github involvement activity stamp unread".to_string(),
                    )
                })?;
                let own = row
                    .user
                    .is_some_and(|user| user.login.eq_ignore_ascii_case(login));
                activity.push((epoch, stamp, own));
            }
            Ok(())
        };
        note_rows(
            read(&format!(
                "{base}/issues/{}/comments?per_page=100&sort=created&direction=desc",
                item.number
            ))?,
            false,
        )?;
        if item.is_pull_request {
            note_rows(
                read(&format!(
                    "{base}/pulls/{}/comments?per_page=100&sort=created&direction=desc",
                    item.number
                ))?,
                false,
            )?;
            let mut page = 1u32;
            loop {
                let rows = read(&format!(
                    "{base}/pulls/{}/reviews?per_page=100&page={page}",
                    item.number
                ))?;
                let full = rows.len() == 100;
                note_rows(rows, true)?;
                if !full {
                    break;
                }
                page += 1;
                if page > 10 {
                    return Err(SourceError::WrongResponse(
                        "github involvement reviews past the read cap".to_string(),
                    ));
                }
            }
        }
        let own_last = activity
            .iter()
            .filter(|(_, _, own)| *own)
            .max_by_key(|(epoch, _, _)| *epoch);
        let other_last = activity
            .iter()
            .filter(|(_, _, own)| !*own)
            .map(|(epoch, _, _)| *epoch)
            .max();
        let updated =
            crate::version::parse_rfc3339_to_epoch(&item.updated_at).ok_or_else(|| {
                SourceError::WrongResponse("github queue activity stamp unread".to_string())
            })?;
        let followed = match own_last {
            None => true,
            Some((own_epoch, _, _)) => {
                updated > *own_epoch || other_last.is_some_and(|other| other > *own_epoch)
            }
        };
        if !followed {
            return Ok(None);
        }
        let reasons = item
            .involvement
            .iter()
            .map(|reason| reason.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Some(vec![
            format!("involvement: {reasons}"),
            format!("last activity: {}", item.updated_at),
            match own_last {
                Some((_, stamp, _)) => format!("your last comment/review: {stamp}"),
                None => "your last comment/review: none".to_string(),
            },
        ]))
    }

    /// One queue search query: pages past seen items
    /// within the page budget, collecting unseen items to
    /// the per-query cap, and naming every presented row
    /// (seen or unseen) beside them. The reasons say why
    /// unseen items were left unread (cap, search
    /// window, incomplete index, or an unnamed row); a
    /// failure keeps the rows already read.
    #[allow(clippy::too_many_arguments)]
    fn search_queue(
        &self,
        token: &str,
        kind: GitHubQueueKind,
        involvement: Option<GitHubInvolvement>,
        query: &str,
        login: &str,
        now: u64,
        skip: &dyn Fn(&GitHubQueueItem) -> bool,
    ) -> (
        Vec<GitHubQueueItem>,
        Vec<GitHubQueueItem>,
        Vec<GitHubQueueTruncation>,
        Option<SourceError>,
    ) {
        let mut rows: Vec<GitHubQueueItem> = Vec::new();
        let mut presented: Vec<GitHubQueueItem> = Vec::new();
        let mut truncated: Vec<GitHubQueueTruncation> = Vec::new();
        let note = |truncated: &mut Vec<GitHubQueueTruncation>, reason: GitHubQueueTruncation| {
            if !truncated.contains(&reason) {
                truncated.push(reason);
            }
        };
        let mut scanned: u64 = 0;
        for page in 1..=MAX_QUEUE_SEARCH_PAGES {
            // Newest activity first: the unseen cap
            // collects the freshest items, and seen items
            // page past toward the older tail.
            let url = format!(
                "{}/search/issues?q={}&per_page=100&page={page}&sort=updated&order=desc",
                self.api_base(),
                encode_query(query)
            );
            let body = match self.http.get_bearer(&url, token) {
                Ok(body) => body,
                Err(error) => {
                    return (
                        rows,
                        presented,
                        truncated,
                        Some(map_keyed_error(
                            error,
                            GITHUB_RATE_LIMIT_MESSAGE,
                            "github token rejected",
                            "github request forbidden",
                            "github queue search failed",
                        )),
                    );
                }
            };
            let response: GitHubSearchResponse = match serde_json::from_str(&body) {
                Ok(response) => response,
                Err(error) => {
                    return (
                        rows,
                        presented,
                        truncated,
                        Some(SourceError::WrongResponse(parse_failure_description(
                            &error,
                            "github queue search response",
                        ))),
                    );
                }
            };
            if response.incomplete_results {
                note(&mut truncated, GitHubQueueTruncation::Incomplete);
            }
            let raw = response.items.len() as u64;
            scanned += raw;
            for item in response.items {
                // The first `/repos/` separates the API
                // prefix from owner/repo: an owner literally
                // named `repos` keeps its name, where the
                // last separator would drop it.
                let repo = item
                    .repository_url
                    .split_once("/repos/")
                    .map(|(_, repo)| repo)
                    .unwrap_or_default()
                    .to_string();
                if !crate::validate::is_owner_repo(&repo) {
                    note(&mut truncated, GitHubQueueTruncation::Incomplete);
                    continue;
                }
                let mut assignees: Vec<String> = item
                    .assignees
                    .into_iter()
                    .map(|user| user.login)
                    .filter(|login| !login.is_empty())
                    .collect();
                if let Some(assignee) = item.assignee
                    && !assignee.login.is_empty()
                    && !assignees
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(&assignee.login))
                {
                    assignees.push(assignee.login);
                }
                let row = GitHubQueueItem {
                    kind,
                    repo,
                    number: item.number,
                    title: item.title,
                    author: item.user.map(|user| user.login).unwrap_or_default(),
                    assignees,
                    is_pull_request: item.pull_request.is_some(),
                    draft: item.draft,
                    updated_at: item.updated_at,
                    html_url: item.html_url,
                    involvement: involvement.into_iter().collect(),
                    involvement_evidence: Vec::new(),
                };
                // Self-authored rows are not needs-action,
                // whatever query returned them; a
                // changes-requested own pull request is.
                if kind != GitHubQueueKind::ChangesRequested
                    && row.author.eq_ignore_ascii_case(login)
                {
                    continue;
                }
                // Assigned to someone else never queues,
                // whatever query returned the row: that is
                // the assignee's work, not the acting
                // login's. Org-queue and tracking rows are
                // the unassigned queue only, so any
                // assignee drops them (an item assigned to
                // the login queues under Assigned instead).
                let assigned_to_login = row
                    .assignees
                    .iter()
                    .any(|assignee| assignee.eq_ignore_ascii_case(login));
                match kind {
                    GitHubQueueKind::OrgQueue | GitHubQueueKind::Tracking => {
                        if !row.assignees.is_empty() {
                            continue;
                        }
                    }
                    _ => {
                        if !row.assignees.is_empty() && !assigned_to_login {
                            continue;
                        }
                    }
                }
                // Involvement is recent or it is not
                // needs-action: the row's own stamp
                // judges again past the search qualifier,
                // and an unreadable stamp proves no
                // recency. A stale row never presents, so
                // its stored row purges with the terminal.
                if kind == GitHubQueueKind::Involved {
                    let recent = crate::version::parse_rfc3339_to_epoch(&row.updated_at)
                        .is_some_and(|epoch| {
                            epoch >= 0
                                && (epoch as u64) >= now.saturating_sub(INVOLVEMENT_RECENCY_SECS)
                        });
                    if !recent {
                        continue;
                    }
                }
                presented.push(row.clone());
                if skip(&row) {
                    continue;
                }
                if rows.len() >= MAX_QUEUE_UNSEEN_PER_QUERY {
                    // Unseen items remain past the cap:
                    // they wait for a later poll, which
                    // pages past these once seen.
                    note(&mut truncated, GitHubQueueTruncation::UnseenCap);
                    return (rows, presented, truncated, None);
                }
                rows.push(row);
            }
            if raw < 100 || scanned >= response.total_count {
                return (rows, presented, truncated, None);
            }
            if page == MAX_QUEUE_SEARCH_PAGES {
                note(&mut truncated, GitHubQueueTruncation::SearchWindow);
            }
        }
        (rows, presented, truncated, None)
    }

    /// One pull request's fresh detail for the shared core:
    /// state, head, draft, mergeable, asks, assignees, the
    /// collapsed review state at that head, and the collapsed
    /// check state at that head. Any failed leg fails the whole
    /// read — a partial detail never classifies as fresh.
    pub fn detail(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
    ) -> Result<DirectDetail, SourceError> {
        let token = self.act_token()?;
        if number == 0 {
            return Err(SourceError::WrongResponse(
                "github detail refused: no pull request number".to_string(),
            ));
        }
        let url = format!(
            "{}/repos/{}/{}/pulls/{number}",
            self.api_base(),
            encode_path(owner),
            encode_path(repo)
        );
        let body = self.http.get_bearer(&url, token).map_err(|error| {
            map_keyed_error(
                error,
                GITHUB_RATE_LIMIT_MESSAGE,
                "github token rejected",
                "github request forbidden",
                "github request failed",
            )
        })?;
        #[derive(Deserialize)]
        struct PullDetail {
            #[serde(default)]
            number: Option<u64>,
            #[serde(default)]
            state: String,
            #[serde(default)]
            title: String,
            #[serde(default)]
            draft: Option<bool>,
            #[serde(default)]
            mergeable: Option<bool>,
            #[serde(default)]
            merged: Option<bool>,
            #[serde(default)]
            head: Option<GitHubHead>,
            #[serde(default)]
            user: Option<GitHubUser>,
            #[serde(default)]
            assignees: Vec<GitHubUser>,
            #[serde(default)]
            requested_reviewers: Vec<GitHubUser>,
            #[serde(default)]
            requested_teams: Vec<GitHubTeam>,
        }
        let pull: PullDetail = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(
                &error,
                "github pull request response",
            ))
        })?;
        if pull.number.is_some_and(|got| got != number) {
            return Err(SourceError::WrongResponse(
                "github pull request response names another pull request".to_string(),
            ));
        }
        let head = pull.head.map(|head| head.sha).unwrap_or_default();
        let asked_reviewers: Vec<String> = pull
            .requested_reviewers
            .iter()
            .map(|user| user.login.clone())
            .filter(|login| !login.is_empty())
            .collect();
        let asked_teams: Vec<String> = pull
            .requested_teams
            .iter()
            .map(|team| team.slug.clone())
            .filter(|slug| !slug.is_empty())
            .collect();
        let mut pages = 0u32;
        let reviews = self.fetch_reviews(token, owner, repo, number, &mut pages)?;
        let (review_state, reviews) =
            Self::collapse_reviews(&reviews, &asked_reviewers, &asked_teams, &head);
        let (check_state, checks) = if head.is_empty() {
            (String::new(), Vec::new())
        } else {
            let runs = self.fetch_check_runs(token, owner, repo, &head, &mut pages)?;
            Self::collapse_check_runs(&runs)
        };
        Ok(DirectDetail {
            state: if pull.merged == Some(true) {
                "merged".to_string()
            } else {
                pull.state
            },
            head,
            draft: pull.draft,
            mergeable: pull.mergeable,
            author: pull.user.map(|user| user.login).unwrap_or_default(),
            title: pull.title,
            asked_reviewers,
            asked_teams,
            assignees: pull
                .assignees
                .iter()
                .map(|user| user.login.clone())
                .filter(|login| !login.is_empty())
                .collect(),
            review_state,
            reviews,
            check_state,
            checks,
        })
    }

    /// The id of our own already-landed act with this exact
    /// body, for adoption after a lost local record: a comment
    /// by the acting identity, or a changes-requested review by
    /// it pinned to `head`. `None` when the server shows no
    /// such act; a failed read is an error, never `None`.
    #[allow(clippy::too_many_arguments)]
    pub fn find_own_act(
        &self,
        request_changes: bool,
        owner: &str,
        repo: &str,
        number: u64,
        head: &str,
        body: &str,
        acting: &str,
    ) -> Result<Option<u64>, SourceError> {
        let token = self.act_token()?;
        let prepared = ForgeKind::GitHub.normalize_login(acting);
        if request_changes {
            let mut pages = 0u32;
            let reviews = self.fetch_reviews(token, owner, repo, number, &mut pages)?;
            return Ok(reviews.iter().find_map(|review| {
                let user = review.user.as_ref()?;
                (review.state == "CHANGES_REQUESTED"
                    && ForgeKind::GitHub.login_matches_prepared(&user.login, &prepared)
                    && review.commit_id.as_deref() == Some(head)
                    && review.body.as_deref() == Some(body))
                .then_some(review.id)
                .flatten()
                .filter(|id| *id > 0)
                .map(|id| id as u64)
            }));
        }
        let url = format!(
            "{}/repos/{}/{}/issues/{number}/comments?per_page=100",
            self.api_base(),
            encode_path(owner),
            encode_path(repo)
        );
        let answer = self.http.get_bearer(&url, token).map_err(|error| {
            map_keyed_error(
                error,
                GITHUB_RATE_LIMIT_MESSAGE,
                "github token rejected",
                "github request forbidden",
                "github request failed",
            )
        })?;
        #[derive(Deserialize)]
        struct CommentRow {
            #[serde(default)]
            id: Option<u64>,
            #[serde(default)]
            body: String,
            #[serde(default)]
            user: Option<GitHubUser>,
        }
        let (rows, skipped, _raw): (Vec<CommentRow>, bool, usize) =
            parse_list_rows(&answer, "github", "github comments response")?;
        if skipped {
            return Err(SourceError::WrongResponse(
                "github comments response truncated".to_string(),
            ));
        }
        Ok(rows.iter().find_map(|row| {
            let user = row.user.as_ref()?;
            (row.body == body && ForgeKind::GitHub.login_matches_prepared(&user.login, &prepared))
                .then_some(row.id)
                .flatten()
                .filter(|id| *id != 0)
        }))
    }

    /// True when the recorded act still exists on the server
    /// as ours: the canary proof. A 404 is a definite absence;
    /// any other failed read is an error (fail-closed).
    #[allow(clippy::too_many_arguments)]
    pub fn act_exists(
        &self,
        request_changes: bool,
        owner: &str,
        repo: &str,
        number: u64,
        head: &str,
        id: u64,
        acting: &str,
    ) -> Result<bool, SourceError> {
        let token = self.act_token()?;
        let url = if request_changes {
            format!(
                "{}/repos/{}/{}/pulls/{number}/reviews/{id}",
                self.api_base(),
                encode_path(owner),
                encode_path(repo)
            )
        } else {
            format!(
                "{}/repos/{}/{}/issues/comments/{id}",
                self.api_base(),
                encode_path(owner),
                encode_path(repo)
            )
        };
        let answer = match self.http.get_bearer(&url, token) {
            Ok(answer) => answer,
            Err(HttpError::NotFound(_)) => return Ok(false),
            Err(error) => {
                return Err(map_keyed_error(
                    error,
                    GITHUB_RATE_LIMIT_MESSAGE,
                    "github token rejected",
                    "github request forbidden",
                    "github request failed",
                ));
            }
        };
        #[derive(Deserialize)]
        struct ActRow {
            #[serde(default)]
            state: String,
            #[serde(default)]
            commit_id: Option<String>,
            #[serde(default)]
            user: Option<GitHubUser>,
        }
        let row: ActRow = serde_json::from_str(&answer).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(&error, "github act response"))
        })?;
        let prepared = ForgeKind::GitHub.normalize_login(acting);
        let ours = row
            .user
            .as_ref()
            .is_some_and(|user| ForgeKind::GitHub.login_matches_prepared(&user.login, &prepared));
        if !request_changes {
            return Ok(ours);
        }
        Ok(ours
            && row.state == "CHANGES_REQUESTED"
            && (head.is_empty() || row.commit_id.as_deref() == Some(head)))
    }

    /// The acting identity: `GET /user` once, cached. A 404 here
    /// reads Down as an endpoint failure, never as a rejected
    /// token: a missing identity endpoint cannot be an auth
    /// failure. It is not a per-repo skip. The poll calls this
    /// best-effort: a failure leaves the identity unset instead
    /// of failing the poll.
    fn fetch_identity(&self, token: &str) -> Result<String, SourceError> {
        if let Some(login) = self.identity.borrow().clone() {
            return Ok(login);
        }
        let url = format!("{}/user", self.api_base());
        let body = self
            .http
            .get_bearer(&url, token)
            .map_err(|error| match error {
                HttpError::NotFound(_) => {
                    SourceError::Down("github user endpoint not found".to_string())
                }
                error => map_keyed_error(
                    error,
                    GITHUB_RATE_LIMIT_MESSAGE,
                    "github token rejected",
                    "github request forbidden",
                    "github request failed",
                ),
            })?;
        let user: GitHubUser = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(&error, "github user response"))
        })?;
        // `GET /user` is the one read where a login is required:
        // a user object without one is malformed, not an empty
        // identity.
        if user.login.is_empty() {
            return Err(SourceError::WrongResponse(
                "github user response has no login".to_string(),
            ));
        }
        self.identity.borrow_mut().replace(user.login.clone());
        Ok(user.login)
    }

    /// One page of a repo's open pull requests. Page 1 omits the
    /// `page` parameter, so a single-page poll requests exactly the
    /// URL the list builds. `Ok(None)` is a 404: the repo is
    /// skipped with a named warning, not a poll failure. The
    /// second element of `Ok(Some(..))` says whether a row was
    /// skipped, and the third is the raw row count before any row
    /// is dropped: one malformed row never fails the page — the poll
    /// reports truncated for it instead — and exhaustion keys on
    /// the raw count, so a full page with one skipped row still
    /// pages on. Path segments are
    /// percent-encoded: a name carrying `/`, `?` or a space would
    /// otherwise rewrite the request URL.
    fn fetch_pulls(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        page: u32,
        page_size: u32,
    ) -> Result<Option<(Vec<GitHubPullRequest>, bool, usize)>, SourceError> {
        let mut url = format!(
            "{}/repos/{}/{}/pulls?state=open&per_page={page_size}",
            self.api_base(),
            encode_path(owner),
            encode_path(repo),
        );
        if page > 1 {
            url.push_str(&format!("&page={page}"));
        }
        let body = match self.http.get_bearer(&url, token) {
            Ok(body) => body,
            Err(HttpError::NotFound(_)) => return Ok(None),
            Err(error) => {
                return Err(map_keyed_error(
                    error,
                    GITHUB_RATE_LIMIT_MESSAGE,
                    "github token rejected",
                    "github request forbidden",
                    "github request failed",
                ));
            }
        };
        let (pulls, skipped, raw_rows) = parse_list_rows(&body, "github", "github pulls response")?;
        Ok(Some((pulls, skipped, raw_rows)))
    }

    /// The cached team-membership answer for (`org`, `team`,
    /// `username`), when the cycle already read it: `Some` means
    /// the membership is known without a read, so the classifier
    /// checks this before spending from the detail budget — a
    /// cached team read is free. `None` means no read yet.
    pub(crate) fn cached_team_membership(
        &self,
        org: &str,
        team: &str,
        username: &str,
    ) -> Option<bool> {
        let key = (org.to_string(), team.to_string(), username.to_string());
        self.memberships.borrow().get(&key).copied()
    }

    /// Whether `username` is an active member of the `org` team
    /// `team` (the team slug): the re-verification read for a team
    /// review ask, cached per team per cycle. A 404 is not a
    /// member, never a failure; a pending invitation is not a
    /// membership. Path segments are percent-encoded: a slug or
    /// login carrying `/`, `?` or a space would otherwise rewrite
    /// the request URL.
    pub fn is_team_member(
        &self,
        org: &str,
        team: &str,
        username: &str,
    ) -> Result<bool, SourceError> {
        let Some(token) = self.token.as_deref() else {
            return Err(SourceError::NotConfigured(self.no_token_reason()));
        };
        let key = (org.to_string(), team.to_string(), username.to_string());
        if let Some(member) = self.memberships.borrow().get(&key) {
            return Ok(*member);
        }
        // The host label must be a bare host, never a scheme,
        // userinfo, path, or backslash — the same guard the poll
        // runs: a directly constructed source can ask for a team
        // membership without polling, and the read below sends a
        // bearer <redacted> to the host the label names, so a malformed
        // label must fail here, before any request is made.
        reject_non_bare_host(&self.host, ForgeKind::GitHub)?;
        let url = format!(
            "{}/orgs/{}/teams/{}/memberships/{}",
            self.api_base(),
            encode_path(org),
            encode_path(team),
            encode_path(username),
        );
        let member = match self.http.get_bearer(&url, token) {
            Ok(body) => {
                let membership: GitHubTeamMembership =
                    serde_json::from_str(&body).map_err(|error| {
                        SourceError::WrongResponse(parse_failure_description(
                            &error,
                            "github team membership response",
                        ))
                    })?;
                membership.state == "active"
            }
            Err(HttpError::NotFound(_)) => false,
            Err(error) => {
                return Err(map_keyed_error(
                    error,
                    GITHUB_RATE_LIMIT_MESSAGE,
                    "github token rejected",
                    "github request forbidden",
                    "github request failed",
                ));
            }
        };
        self.memberships.borrow_mut().insert(key, member);
        Ok(member)
    }

    /// The reviews of one pull request, oldest first, across
    /// pages until a short page. Page 1 omits the `page`
    /// parameter, like the list fetch. A full page at the cap
    /// reports truncated: the tail may hold a newer verdict, so
    /// a prefix never collapses as the latest state. A review
    /// id may appear only once across pages: a repeated id
    /// means the pages overlap, so the read fails instead of
    /// collapsing a history missing the review the repeat
    /// replaced; a row without an id cannot be checked for a
    /// repeat and reports truncated, like a skipped row. Path
    /// segments are percent-encoded, like the list fetch. Every
    /// page charges against the shared enrichment budget
    /// (`pages`): a page attempted is a page spent, failed or
    /// not — so a poll that pages deep on one item cannot starve
    /// the rest. Past the budget the read reports spent instead
    /// of fetching.
    fn fetch_reviews(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        number: u64,
        pages: &mut u32,
    ) -> Result<Vec<GitHubReview>, SourceError> {
        let mut reviews = Vec::new();
        // Review ids seen on earlier pages: a repeated id means
        // the pages overlap, so the history is missing the
        // review the repeat replaced.
        let mut seen_ids: HashSet<i64> = HashSet::new();
        let mut page: u32 = 1;
        loop {
            let mut url = format!(
                "{}/repos/{}/{}/pulls/{}/reviews?per_page={}",
                self.api_base(),
                encode_path(owner),
                encode_path(repo),
                number,
                GITHUB_MAX_PER_PAGE,
            );
            if page > 1 {
                url.push_str(&format!("&page={page}"));
            }
            check_enrichment_page_budget(pages)?;
            let result = self.http.get_bearer(&url, token);
            *pages = pages.saturating_add(1);
            let body = result.map_err(|error| {
                map_keyed_error(
                    error,
                    GITHUB_RATE_LIMIT_MESSAGE,
                    "github token rejected",
                    "github request forbidden",
                    "github request failed",
                )
            })?;
            let (rows, skipped, raw_rows): (Vec<GitHubReview>, bool, usize) =
                parse_list_rows(&body, "github", "github reviews response")?;
            if skipped {
                // A skipped row is a malformed review: the history
                // is a prefix, so the collapse below would read a
                // partial history as the latest state — report
                // truncated instead.
                return Err(SourceError::WrongResponse(
                    "github reviews response truncated".to_string(),
                ));
            }
            let full = raw_rows >= GITHUB_MAX_PER_PAGE as usize;
            for row in rows {
                // A review id the server already returned is a
                // repeated row, not a second review: keeping it
                // would let the repeat stand in for the review
                // the shifted window dropped. A row without an
                // id cannot be checked, so it reports truncated
                // like a skipped row.
                match row.id {
                    Some(id) if seen_ids.insert(id) => {}
                    Some(_) => {
                        return Err(SourceError::WrongResponse(
                            "github reviews response repeated a review".to_string(),
                        ));
                    }
                    None => {
                        return Err(SourceError::WrongResponse(
                            "github reviews response truncated".to_string(),
                        ));
                    }
                }
                reviews.push(row);
            }
            if !full {
                break;
            }
            if page >= GITHUB_MAX_REVIEW_PAGES {
                return Err(SourceError::WrongResponse(
                    "github reviews response truncated".to_string(),
                ));
            }
            page = page.saturating_add(1);
        }
        Ok(reviews)
    }

    /// The collapsed review state of one pull request: the latest
    /// submitted verdict per reviewer and the dominance state over
    /// them, in the `ReviewSignal` vocabulary. Reviews arrive
    /// oldest first, so the last verdict-bearing review per
    /// reviewer wins: an approval supersedes an earlier changes
    /// request and vice versa. A dismissal clears the reviewer's
    /// standing verdict; a comment or a pending review carries no
    /// verdict and leaves it. A verdict counts for `head` only
    /// when it was submitted against it — the review's `commit_id`
    /// is the attribution, and a verdict for an older head, or one
    /// without a commit id, never reads as the state of this head:
    /// verdicts exist but none for `head` reads `stale`, with the
    /// entries kept (they carry their reviewed SHAs). An
    /// outstanding ask dominates an approval, including a
    /// re-request: a reviewer still listed as asked after
    /// approving — or a team still listed as asked — owes a
    /// review, so the state reads `asked_pending` rather than
    /// `approved`. The same dominance `review_state` applies to
    /// the geectl pull requests.
    fn collapse_reviews(
        reviews: &[GitHubReview],
        asked: &[String],
        asked_teams: &[String],
        head: &str,
    ) -> (String, Vec<SourceReview>) {
        let mut entries: Vec<SourceReview> = Vec::new();
        for review in reviews {
            // A review without a user — or with a user object
            // that carries no login — has no reviewer to
            // attribute a verdict to: it contributes nothing —
            // no approval is retained for anyone — and it must
            // not discard the page, including a later dismissal.
            let Some(user) = &review.user else {
                continue;
            };
            if user.login.is_empty() {
                continue;
            }
            let user_identity = ForgeKind::GitHub.normalize_login(&user.login);
            let state = match review.state.as_str() {
                "APPROVED" => OpinionState::Approved,
                "CHANGES_REQUESTED" => OpinionState::ChangesRequested,
                "DISMISSED" => {
                    entries.retain(|entry| {
                        !ForgeKind::GitHub.login_matches_prepared(&entry.reviewer, &user_identity)
                    });
                    continue;
                }
                _ => continue,
            };
            let entry = SourceReview {
                reviewer: user.login.clone(),
                state: state.as_str().to_string(),
                when: review.submitted_at.clone(),
                event_id: review.id,
                commit_id: review.commit_id.clone(),
            };
            match entries.iter_mut().find(|entry| {
                ForgeKind::GitHub.login_matches_prepared(&entry.reviewer, &user_identity)
            }) {
                Some(existing) => *existing = entry,
                None => entries.push(entry),
            }
        }
        // A verdict counts for this head only when it was
        // submitted against it: the reviewed SHA is the
        // attribution, and a verdict for an older head — or one
        // without a commit id — never reads as the state of this
        // head. A missing head attributes nothing.
        let current =
            |entry: &SourceReview| !head.is_empty() && entry.commit_id.as_deref() == Some(head);
        let state = if entries
            .iter()
            .any(|entry| current(entry) && entry.state == OpinionState::ChangesRequested.as_str())
        {
            "changes_requested"
        } else if !asked.is_empty() || !asked_teams.is_empty() {
            "asked_pending"
        } else if entries
            .iter()
            .any(|entry| current(entry) && entry.state == OpinionState::Approved.as_str())
        {
            "approved"
        } else if !entries.is_empty() {
            // Verdicts exist, but none for this head: the approval
            // (or other verdict) belongs to an older head. It stays
            // visible in the entries, with its reviewed SHA — the
            // state only says it is not this head's.
            "stale"
        } else {
            "none"
        };
        (state.to_string(), entries)
    }

    /// The check runs of one head commit, across pages until a
    /// short page. Page 1 omits the `page` parameter, like the
    /// reviews fetch. A full page at the cap ends the read, and
    /// the collected set stands or falls on the advertised
    /// total below: a complete set is the whole history, so it
    /// is accepted, while a short set reports truncated — a
    /// prefix never collapses as the latest state. The answer is
    /// an object, not a bare list: the runs live under
    /// `check_runs`, so a missing or mistyped key is a wrong
    /// response, and a malformed run fails the read — the history
    /// is a prefix, so the collapse below would read a partial
    /// history as the latest state. The advertised `total_count`
    /// is the completeness check: the runs collected across all
    /// pages must equal it, so a response advertising two checks
    /// but returning only one success never reads as complete.
    /// Every page must advertise that same total, and a run id
    /// may appear only once across pages: a repeated id or a
    /// changed total means the pages overlap or the query moved,
    /// so the read fails instead of counting a repeated success
    /// as the missing check.
    /// Every page charges against the shared enrichment budget
    /// (`pages`), like the reviews fetch: a page attempted is a
    /// page spent.
    fn fetch_check_runs(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        head: &str,
        pages: &mut u32,
    ) -> Result<Vec<GitHubCheckRun>, SourceError> {
        let mut runs = Vec::new();
        let mut advertised: u64 = 0;
        // Run ids seen on earlier pages: a repeated id means the
        // pages overlap, so the count below would vouch for a run
        // the server returned twice instead of the missing one.
        let mut seen_ids: HashSet<i64> = HashSet::new();
        let mut page: u32 = 1;
        loop {
            let mut url = format!(
                "{}/repos/{}/{}/commits/{}/check-runs?per_page={}",
                self.api_base(),
                encode_path(owner),
                encode_path(repo),
                encode_path(head),
                GITHUB_MAX_PER_PAGE,
            );
            if page > 1 {
                url.push_str(&format!("&page={page}"));
            }
            check_enrichment_page_budget(pages)?;
            let result = self.http.get_bearer(&url, token);
            *pages = pages.saturating_add(1);
            let body = result.map_err(|error| {
                map_keyed_error(
                    error,
                    GITHUB_RATE_LIMIT_MESSAGE,
                    "github token rejected",
                    "github request forbidden",
                    "github request failed",
                )
            })?;
            let (total, values): (u64, Vec<serde_json::Value>) =
                match serde_json::from_str::<serde_json::Value>(&body) {
                    Ok(value) => {
                        let Some(total) = value.get("total_count").and_then(|v| v.as_u64()) else {
                            return Err(SourceError::WrongResponse(
                                "unexpected value in github check-runs response".to_string(),
                            ));
                        };
                        match value.get("check_runs") {
                            Some(serde_json::Value::Array(values)) => (total, values.clone()),
                            _ => {
                                return Err(SourceError::WrongResponse(
                                    "unexpected value in github check-runs response".to_string(),
                                ));
                            }
                        }
                    }
                    Err(error) => {
                        return Err(SourceError::WrongResponse(parse_failure_description(
                            &error,
                            "github check-runs response",
                        )));
                    }
                };
            // The advertised total is the query total, identical
            // on every page: the first page's number is the count
            // the pagination was planned against, and a later page
            // advertising another total means the query moved while
            // paging — the collected rows no longer match any one
            // advertised count, so the read fails.
            if page == 1 {
                advertised = total;
            } else if total != advertised {
                return Err(SourceError::WrongResponse(
                    "github check-runs response total changed during collection".to_string(),
                ));
            }
            let raw_rows = values.len();
            let mut skipped = false;
            for value in values {
                match serde_json::from_value::<GitHubCheckRun>(value) {
                    Ok(run) => {
                        // A run id the server already returned on an
                        // earlier page is a repeated row, not a second
                        // run: counting it would let a page that
                        // repeats the boundary success stand in for
                        // the failed check it replaced.
                        if !seen_ids.insert(run.id) {
                            return Err(SourceError::WrongResponse(
                                "github check-runs response repeated a run".to_string(),
                            ));
                        }
                        runs.push(run);
                    }
                    Err(_) => {
                        eprintln!(
                            "github: skipping a malformed row in the github check-runs response"
                        );
                        skipped = true;
                    }
                }
            }
            if skipped {
                return Err(SourceError::WrongResponse(
                    "github check-runs response truncated".to_string(),
                ));
            }
            let full = raw_rows >= GITHUB_MAX_PER_PAGE as usize;
            if !full {
                break;
            }
            if page >= GITHUB_MAX_CHECK_RUN_PAGES {
                // No fourth page to ask: the collected set stands
                // or falls on the advertised total below — a
                // complete set at the cap is the whole history,
                // not a prefix, so it is accepted there.
                break;
            }
            page = page.saturating_add(1);
        }
        // Completeness: fewer runs than advertised means the
        // server cut the history short — the collapse must never
        // read a partial history as the latest state. More runs
        // than advertised means runs were created while paging;
        // nothing was cut short, so that direction says so.
        if runs.len() as u64 != advertised {
            let message = if runs.len() as u64 > advertised {
                "github check-runs response grew during collection"
            } else {
                "github check-runs response truncated"
            };
            return Err(SourceError::WrongResponse(message.to_string()));
        }
        Ok(runs)
    }

    /// The collapsed check state of one pull request: the latest
    /// run per (check name, publisher, suite) and the dominance
    /// state over them. The publisher is the stable app id when the run
    /// carries one, the slug when it carries only that, and the
    /// run itself when it carries neither — two unknown publishers
    /// share no identity, so each run is its own entry. The latest
    /// run per name and publisher wins by run id — ids grow with
    /// creation, so the greatest id is the newest run whatever
    /// order the pages arrived in. A newer same-name run from
    /// another publisher never hides an older run: the two are
    /// different checks, so both stay in the entries and a failure
    /// from either fails the aggregate. A failure dominates: any failed run fails the
    /// aggregate, including a run that failed to start
    /// (`startup_failure`). A run still in flight dominates a
    /// pass: any pending run reads `pending`. A neutral or
    /// skipped conclusion is neither a pass nor a fail: it never
    /// masks a failure and never counts as a pass, so a PR whose
    /// checks all came back neutral or skipped reads `none` —
    /// no check verdict, not a pass. A stale conclusion reads
    /// neutral the same way: the run was superseded, so it is
    /// neither a pass nor a fail. A completed run with no
    /// conclusion — or with a conclusion the code does not know —
    /// reads pending: the server gave no usable verdict, so
    /// none is invented and no green is claimed for it.
    fn collapse_check_runs(runs: &[GitHubCheckRun]) -> (String, Vec<SourceCheck>) {
        let mut entries: Vec<SourceCheck> = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        for run in runs {
            let state = if run.status != "completed" {
                "pending"
            } else {
                match run.conclusion.as_deref() {
                    Some("success") => "success",
                    Some(
                        "failure" | "cancelled" | "timed_out" | "action_required"
                        | "startup_failure",
                    ) => "failure",
                    Some("skipped") => "skipped",
                    Some("neutral" | "stale") => "neutral",
                    // An unknown conclusion is a verdict the code
                    // cannot interpret, so none is invented: it
                    // reads pending like a run with no conclusion,
                    // never green, never a failure.
                    Some(_) | None => "pending",
                }
            };
            // The publisher identity the collapse keys on: the
            // stable app id when the run carries one (a slug rename
            // must not split one publisher into two checks), the
            // slug when it carries only that, and the run itself
            // when it carries neither — two unknown publishers
            // share no identity, so each run is its own entry and
            // a newer success can never hide an older failure.
            // The entry keeps the slug for display; the key rides
            // beside it because the entry carries no id.
            let (app, key) = match run.app.as_ref() {
                Some(app) => match app.id {
                    Some(id) => (app.slug.clone(), format!("id:{id}")),
                    None if !app.slug.is_empty() => {
                        (app.slug.clone(), format!("slug:{}", app.slug))
                    }
                    None => (String::new(), format!("run:{}", run.id)),
                },
                None => (String::new(), format!("run:{}", run.id)),
            };
            // The suite the run belongs to: reruns of one workflow
            // share a suite, so same-name runs in one suite are one
            // check and the newest wins; runs in different suites
            // are different checks even under the same name and
            // publisher, so both stay and a failure in either fails
            // the aggregate. A run without a suite carries no
            // identity to collapse on — it is its own entry, so a
            // failure it carries can never be hidden by a newer
            // success the code cannot prove is the same check.
            let key = match run.check_suite.as_ref().and_then(|suite| suite.id) {
                Some(id) => format!("{key}|suite:{id}"),
                None => format!("{key}|run:{}", run.id),
            };
            let entry = SourceCheck {
                name: run.name.clone(),
                app,
                state: state.to_string(),
                when: run.completed_at.clone(),
                event_id: Some(run.id),
            };
            match entries
                .iter_mut()
                .enumerate()
                .find(|(i, entry)| entry.name == run.name && keys[*i] == key)
            {
                Some((_, existing)) => {
                    if run.id > existing.event_id.unwrap_or(0) {
                        *existing = entry;
                    }
                }
                None => {
                    keys.push(key);
                    entries.push(entry);
                }
            }
        }
        let state = if entries.iter().any(|entry| entry.state == "failure") {
            "failed"
        } else if entries.iter().any(|entry| entry.state == "pending") {
            "pending"
        } else if entries.iter().any(|entry| entry.state == "success") {
            "success"
        } else {
            "none"
        };
        (state.to_string(), entries)
    }
    /// Poll with or without the detail reads: `enrich` reads
    /// the reviews and check runs for the kept items; a
    /// listing-only poll (`enrich` false) reads none of them,
    /// so every kept item carries the listing's head and asks
    /// with empty states, and the start does not advance.
    fn poll_with(&self, scope: &PollScope, enrich: bool) -> Result<PollPage, SourceError> {
        // The admit-nothing guard runs first, configured or
        // not: no credential presented, empty truncated page.
        if scope.admit_none {
            return Ok(PollPage::empty());
        }
        let Some(token) = self.token.as_deref() else {
            return Err(SourceError::NotConfigured(self.no_token_reason()));
        };
        if self.repos.is_empty() {
            return Err(SourceError::NotConfigured(
                "no github_repos configured".to_string(),
            ));
        }
        // The host label must be a bare host, never a scheme,
        // userinfo, path, or backslash: an `http://` label is rejected,
        // never silently upgraded to https — the normalizer
        // strips `https://` only, so a schemed host reaching
        // here is an http label, and a bearer token must never
        // go out over plain http — and a `user@` label would
        // send the token to the host after the `@`.
        reject_non_bare_host(&self.host, ForgeKind::GitHub)?;
        // The identity read is best-effort for a transient
        // failure, never a precondition of the poll: the poll
        // lists without an identity (every item counts foreign,
        // and the discovery leg reads UNKNOWN from the missing
        // identity) instead. A rejected token fails the poll
        // here: listing would present the same rejected token
        // again, and a list that happened to accept it would
        // read as credentials fine while the identity read keeps
        // rejecting every cycle. The identity is kept when
        // read: the poll counts only foreign items against the
        // limit, so the acting user's own items never starve the
        // discovery leg of foreign rows.
        let identity = best_effort_identity("github", self.fetch_identity(token))?;
        // Folded once per poll: every row's own check reads
        // the prepared identity, never re-folds the user.
        let prepared_identity = identity
            .as_deref()
            .map(|id| ForgeKind::GitHub.normalize_login(id));
        // The poll asks for one more than the limit per page, so exactly
        // the limit is complete, never silent truncation. Pages fetch per
        // in-scope repo until the limit of foreign in-scope items or
        // exhaustion; out-of-scope repos are never read. The shared page
        // budget is MAX_POLL_PAGES, or one page per repo when repos exceed
        // it; each repo's cap is its fair share plus unused earlier
        // shares, never later repos' reserve, shares summing exactly to
        // the budget. Hitting the cap, an unreadable repo, or a malformed
        // entry reports truncated; a skipped repo consumes one page, a
        // malformed entry none.
        let prepared_scope = scope.prepare(ForgeKind::GitHub);
        let mut ledger = PollLedger::new(scope);
        let page_size = ledger.probe_page_size(GITHUB_MAX_PER_PAGE);
        // The shares are computed over the in-scope repos only: an
        // out-of-scope repo is never read, so it must not reserve a
        // share of the page budget — with trailing out-of-scope
        // repos the first repo would otherwise be capped at its
        // share of the full list while the reserved pages sit
        // idle. A malformed entry cannot be scope-checked, so it
        // reserves no share and spends no page. A 404 repo does
        // count: it was admitted, it just cannot be read.
        let repo_count = self
            .repos
            .iter()
            .filter(|repo| {
                let Some((owner, name)) = split_repo_entry(repo) else {
                    return false;
                };
                prepared_scope.admits(&format!("{owner}/{name}"))
            })
            .count() as u32;
        // The division runs even with zero in-scope repos, so
        // the divisor is clamped to one rather than dividing by
        // zero; the loop's continues only keep `allocated_through`
        // uncomputed on that path.
        let budget = MAX_POLL_PAGES.max(repo_count);
        let shares = PageShares::new(budget, repo_count);
        let mut pending: Vec<PendingPull> = Vec::new();
        // The shared partial-failure rule: one repo's list
        // failure keeps the repos that answered (truncated),
        // a credential refusal stops the sequence, and no repo
        // answering reads as the failure.
        let mut partial = PartialPoll::new();
        // A repeat truncates even when the repeat is the
        // closed copy admission filters: the dedup observe
        // runs before admission, and only an admitted row is
        // marked kept, so a filtered first copy never poisons
        // a valid later one.
        let mut dedup: RowDedup<(String, String, u64)> = RowDedup::new();
        let mut pages: u32 = 0;
        let mut scoped_index: u32 = 0;
        'repos: for repo in self.repos.iter() {
            let Some((owner, name)) = split_repo_entry(repo) else {
                eprintln!(
                    "github: skipping malformed github_repos entry {repo:?}: expected owner/repo"
                );
                // Truncated (never read), but no page charged:
                // malformed entries must not eat the in-scope
                // repos' allowance, however many precede them.
                ledger.note_truncated();
                continue;
            };
            let target = format!("{owner}/{name}");
            // The scope filter runs before the page loop: a repo
            // outside the scope is never read, so it spends no
            // page of the shared budget and reports nothing —
            // its items are outside the poll's claim, not a
            // truncation of it.
            if !prepared_scope.admits(&target) {
                continue;
            }
            // The dedup key folds case, normalized once per repo
            // rather than per row: a repo listed twice under
            // different casing repeats every pull.
            let seen_owner = identity_name(ForgeKind::GitHub, owner);
            let seen_name = identity_name(ForgeKind::GitHub, name);
            // The first `extra_pages` in-scope repos get one page
            // over the floor; the rest get the floor. The cap is
            // the allocation through this repo less the pages spent
            // so far: a repo may spend the unused share of the
            // in-scope repos before it, but never the share
            // reserved for the in-scope repos after it.
            let per_repo_pages = shares.allowance(scoped_index, pages);
            scoped_index += 1;
            let mut page: u32 = 1;
            let mut repo_pages: u32 = 0;
            loop {
                if pages >= budget {
                    ledger.note_truncated();
                    break 'repos;
                }
                if repo_pages >= per_repo_pages {
                    // The repo's share is spent while its list
                    // may continue: later repos still get their
                    // pages this poll, and this repo resumes next
                    // cycle. The list is a prefix, so it reports
                    // truncated.
                    ledger.note_truncated();
                    break;
                }
                let (pulls, skipped_row, raw_rows) =
                    match self.fetch_pulls(token, owner, name, page, page_size) {
                        Ok(Some(pulls)) => {
                            partial.note_answered();
                            pulls
                        }
                        Ok(None) => {
                            // The server answered: the repo is
                            // gone, a per-repo skip, never a
                            // poll failure.
                            partial.note_answered();
                            eprintln!("github: skipping repo {target}: not found");
                            if count_skip(&mut pages, budget, &mut ledger) {
                                break 'repos;
                            }
                            break;
                        }
                        Err(error) => {
                            eprintln!("github: list failed for {target} ({error})");
                            ledger.note_truncated();
                            let cont = partial.note_failure(error)?;
                            if count_skip(&mut pages, budget, &mut ledger) || !cont {
                                break 'repos;
                            }
                            break;
                        }
                    };
                pages += 1;
                repo_pages += 1;
                ledger.note_skipped_row(skipped_row);
                let exhausted = raw_rows < page_size as usize;
                for pull in pulls {
                    // A zero number names no pull: unkeyable,
                    // dropped before the dedup so it never
                    // consumes a foreign-limit slot.
                    if ledger.drop_unkeyable(pull.number == 0) {
                        continue;
                    }
                    // A repeated row (the offset windows shifted
                    // mid-poll, or a repo listed twice) reports
                    // truncated: the raw count no longer proves
                    // complete enumeration, and a complete poll
                    // would sweep the rows never seen. Observed
                    // before admission, so a closed duplicate of
                    // a kept pull still truncates instead of
                    // escaping through the filtered drop; a copy
                    // already kept is dropped before counting,
                    // and a filtered first copy never poisons a
                    // valid later one.
                    let seen_key = (seen_owner.clone(), seen_name.clone(), pull.number);
                    if dedup.observe(&seen_key, &mut ledger.truncated) == RowVerdict::DropKeptRepeat
                    {
                        continue;
                    }
                    // Admission backstop: the list asks for open
                    // pulls, but the answer is not trusted. A
                    // closed row is filtered; an empty or unknown
                    // state is never rewritten to open — it is
                    // unkeyable and reports truncated. Before
                    // counting or marking kept.
                    if !ledger.admit(row_admission(
                        true,
                        match pull.state.as_str() {
                            "open" => Some(true),
                            "closed" => Some(false),
                            _ => None,
                        },
                    )) {
                        continue;
                    }
                    dedup.mark_kept(seen_key);
                    ledger.count_row(pull.user.as_ref().is_some_and(|user| {
                        is_own_item(
                            ForgeKind::GitHub,
                            prepared_identity.as_deref(),
                            user.login.as_str(),
                        )
                    }));
                    // The listing carries the head and the asks;
                    // the detail reads wait until listing and
                    // filtering finish (see below): a row the
                    // foreign limit drops is never read, and a
                    // page of slow detail reads cannot delay the
                    // list.
                    pending.push(PendingPull {
                        owner: owner.to_string(),
                        name: name.to_string(),
                        number: pull.number,
                        target: target.clone(),
                        title: pull.title,
                        author: pull
                            .user
                            .as_ref()
                            .map(|user| user.login.clone())
                            .unwrap_or_default(),
                        state: pull.state,
                        assignees: pull
                            .assignees
                            .into_iter()
                            .map(|assignee| assignee.login)
                            .filter(|login| !login.is_empty())
                            .collect(),
                        asked_reviewers: pull
                            .requested_reviewers
                            .into_iter()
                            .map(|reviewer| reviewer.login)
                            .filter(|login| !login.is_empty())
                            .collect(),
                        // An empty slug stays in the ask list: discovery
                        // reads it as UNKNOWN ("team review carries
                        // no team slug: membership cannot be
                        // verified"). Dropping it here would
                        // silently erase an unverifiable ask.
                        asked_teams: pull
                            .requested_teams
                            .into_iter()
                            .map(|team| team.slug)
                            .collect(),
                        head: pull
                            .head
                            .as_ref()
                            .map(|head| head.sha.clone())
                            .unwrap_or_default(),
                    });
                }
                if ledger.foreign_over_limit() {
                    break 'repos;
                }
                if exhausted {
                    break;
                }
                page = page.saturating_add(1);
            }
        }
        // No repo answered: the first list failure stands as
        // the poll's error, never an empty page.
        let list_rate_limited = partial.rate_limit_stopped();
        partial.finish()?;
        // The limit bounds foreign items only: the acting user's
        // own items ride along past it (they are dropped by the
        // discovery leg before its cap, and the queue keys them
        // like any item).
        ledger.retain_foreign(&mut pending, |item| {
            is_own_item(
                ForgeKind::GitHub,
                prepared_identity.as_deref(),
                item.author.as_str(),
            )
        });
        // Listing-only polls read no detail. Enrichment runs after
        // listing and filtering, on kept items only, best-effort: a
        // failed read leaves state unread, never invented, and a row
        // without a head stays unread. Detail reads share a
        // consecutive-failure budget and a page budget charged on every
        // page; rate-limit or spent budget stops enrichment at once, a
        // forbidden denies only its endpoint, and an auth rejection
        // stops it entirely.
        let mut enrichment_failures: u32 = 0;
        let mut enrichment_pages: u32 = 0;
        // A list rate limit already exhausted the quota: the
        // detail reads never present the token again.
        let mut enrichment_stopped = list_rate_limited;
        // An endpoint denied on a repository this poll reads no
        // further on that endpoint for that repository — but the
        // other endpoint's reads continue, and the same endpoint
        // on other repositories continues too (see
        // `note_enrichment_error`): a denied check read on one
        // repo must not stop every later review, nor the checks
        // of another repo, and vice versa. Each set is keyed by
        // `owner/repo`.
        let mut reviews_denied: HashSet<String> = HashSet::new();
        let mut checks_denied: HashSet<String> = HashSet::new();
        // Rotate the enrichment start fairly: the page budget
        // covers only the first ten of twelve PRs, so a poll that
        // always starts at the first retained PR leaves the tail
        // unread forever. The start advances by the number of
        // items fully enriched this poll (see the tail of the loop),
        // so successive polls continue where the last left off; the
        // daemon seeds the start per cycle (see
        // `set_enrichment_start`), and a source polled repeatedly
        // rotates on its own. Output order stays the list order:
        // the items are slotted by their original position.
        let count = pending.len();
        let start = if count == 0 {
            0
        } else {
            *self.enrichment_start.borrow() % count
        };
        let mut ordered: Vec<(usize, PendingPull)> = pending.into_iter().enumerate().collect();
        ordered.rotate_left(start);
        let mut slots: Vec<Option<SourceItem>> = vec![None; count];
        let mut enriched_items: u32 = 0;
        for (index, pending) in ordered {
            // Whether this item had at least one detail read
            // attempted this poll: the start advances only over
            // fully enriched items, so a skipped item (empty head,
            // a stopped or denied endpoint, a spent budget) does
            // not consume a rotation step.
            let mut processed = false;
            // Whether this item's detail reads were cut short by
            // the spent page budget: its reviews read used the
            // last page, or a read failed on the spent budget, so
            // its checks were never read. Such an item does not
            // move the start (see the tail of the loop): advancing
            // past it would leave its skipped check unread, and
            // the same item would land last — and skip the same
            // check — on every poll. A failed read that is not a
            // spent budget still counts: failures are transient
            // per poll, so the next poll retries the item in
            // rotation order.
            let mut budget_cut_short = false;
            // The denial key for this item's repository: an
            // endpoint denial scopes to the repository that
            // failed it, never to the whole poll.
            let repo_key = format!("{}/{}", pending.owner, pending.name);
            // The state was read at this poll's head — whether
            // current or stale, the determination happened against
            // it — so the item carries that head as the SHA the
            // state belongs to. A failed read carries no SHA: the
            // record keeps its last-known state at ingest. The
            // two detail reads share one shape (`enrich_detail`):
            // a skip on a spent budget cuts the item's detail
            // short (see `budget_cut_short`).
            let reviews = enrich_detail(
                !enrich
                    || pending.head.is_empty()
                    || enrichment_stopped
                    || reviews_denied.contains(&repo_key),
                enrichment_pages >= GITHUB_MAX_ENRICHMENT_PAGES,
                &pending.head,
                "reviews",
                "review",
                &pending,
                &repo_key,
                &mut enrichment_failures,
                &mut enrichment_stopped,
                &mut reviews_denied,
                || {
                    self.fetch_reviews(
                        token,
                        &pending.owner,
                        &pending.name,
                        pending.number,
                        &mut enrichment_pages,
                    )
                    .map(|reviews| {
                        Self::collapse_reviews(
                            &reviews,
                            &pending.asked_reviewers,
                            &pending.asked_teams,
                            &pending.head,
                        )
                    })
                },
            );
            processed |= reviews.processed;
            budget_cut_short |= reviews.budget_cut_short;
            let (review_state, reviews, review_sha) = (reviews.state, reviews.entries, reviews.sha);
            let checks = enrich_detail(
                !enrich
                    || pending.head.is_empty()
                    || enrichment_stopped
                    || checks_denied.contains(&repo_key),
                enrichment_pages >= GITHUB_MAX_ENRICHMENT_PAGES,
                &pending.head,
                "check-runs",
                "check",
                &pending,
                &repo_key,
                &mut enrichment_failures,
                &mut enrichment_stopped,
                &mut checks_denied,
                || {
                    self.fetch_check_runs(
                        token,
                        &pending.owner,
                        &pending.name,
                        &pending.head,
                        &mut enrichment_pages,
                    )
                    .map(|runs| Self::collapse_check_runs(&runs))
                },
            );
            processed |= checks.processed;
            budget_cut_short |= checks.budget_cut_short;
            let (check_state, checks, check_sha) = (checks.state, checks.entries, checks.sha);
            slots[index] = Some(
                SourceItem::new(
                    github_handle(&self.host, &pending.owner, &pending.name, pending.number),
                    ForgeKind::GitHub,
                    self.host.clone(),
                    pending.title,
                    pending.author,
                    ItemKind::Submission,
                    pending.state,
                    pending.target,
                )
                .with_assignees(pending.assignees)
                .with_asked_reviewers(pending.asked_reviewers)
                .with_asked_teams(pending.asked_teams)
                .with_head(pending.head)
                .with_reviews(review_state, reviews, review_sha)
                .with_checks(check_state, checks, check_sha),
            );
            if processed && !budget_cut_short {
                enriched_items += 1;
            }
        }
        let items: Vec<SourceItem> = slots.into_iter().flatten().collect();
        // The next poll continues where this one left off: the
        // start moves past the items fully enriched this poll,
        // wrapping around the list, so every item refreshes over
        // successive polls while the page cap stays fixed. An item
        // whose detail reads the spent budget cut short does not
        // move the start: the next poll retries it first, with a
        // fresh budget, instead of advancing past it and skipping
        // the same check again on every poll.
        if count > 0 {
            *self.enrichment_start.borrow_mut() = (start + enriched_items as usize) % count;
        }
        Ok(ledger.finish(items))
    }
}

/// True when the source error is a spent enrichment page budget:
/// the fixed string the detail fetches produce when no pages
/// remain. The enrichment loop stops on it — the budget is
/// spent, so further attempts only run past the bound.
fn is_github_enrichment_budget_exhausted(error: &SourceError) -> bool {
    matches!(error, SourceError::Down(message) if message == GITHUB_ENRICHMENT_BUDGET_MESSAGE)
}

/// One detail read's outcome: the collapsed state and entries
/// read at `sha`, or all-empty when the read was skipped or
/// failed — the state stays unread, never invented.
struct DetailRead<T> {
    state: String,
    entries: Vec<T>,
    sha: String,
    /// A read was attempted: the rotation start advances only
    /// over items a read was attempted for.
    processed: bool,
    /// The spent page budget cut this read short: the item
    /// does not move the rotation start.
    budget_cut_short: bool,
}

/// Run one enrichment detail read (reviews or check-runs —
/// the two reads restated this shape): skipped when the poll
/// does not enrich, the head is empty, enrichment stopped, or
/// the endpoint is denied on this repo, and when the page
/// budget is spent — a skip on a spent budget cuts the item
/// short even when another skip reason also holds. A failed
/// read leaves the state unread and notes the failure against
/// the shared budgets; a success resets the consecutive
/// failure count and carries the head as the state's SHA.
#[allow(clippy::too_many_arguments)]
fn enrich_detail<T>(
    skip: bool,
    budget_spent: bool,
    head: &str,
    read_label: &str,
    state_label: &str,
    pending: &PendingPull,
    repo_key: &str,
    failures: &mut u32,
    stopped: &mut bool,
    endpoint_denied: &mut HashSet<String>,
    fetch: impl FnOnce() -> Result<(String, Vec<T>), SourceError>,
) -> DetailRead<T> {
    if skip || budget_spent {
        return DetailRead {
            state: String::new(),
            entries: Vec::new(),
            sha: String::new(),
            processed: false,
            budget_cut_short: budget_spent,
        };
    }
    match fetch() {
        Ok((state, entries)) => {
            *failures = 0;
            DetailRead {
                state,
                entries,
                sha: head.to_string(),
                processed: true,
                budget_cut_short: false,
            }
        }
        Err(error) => {
            eprintln!(
                "github: {read_label} read failed for {}/{}#{} ({error}): leaving the {state_label} state unread",
                pending.owner, pending.name, pending.number
            );
            let budget_cut_short = is_github_enrichment_budget_exhausted(&error);
            note_enrichment_error(&error, failures, stopped, repo_key, endpoint_denied);
            DetailRead {
                state: String::new(),
                entries: Vec::new(),
                sha: String::new(),
                processed: true,
                budget_cut_short,
            }
        }
    }
}

/// Refuse a detail page past the shared enrichment page
/// budget: the read reports spent instead of fetching, so a
/// poll that pages deep on one item cannot starve the rest.
/// The caller charges the page it attempts, failed or not.
fn check_enrichment_page_budget(pages: &u32) -> Result<(), SourceError> {
    if *pages >= GITHUB_MAX_ENRICHMENT_PAGES {
        return Err(SourceError::Down(
            GITHUB_ENRICHMENT_BUDGET_MESSAGE.to_string(),
        ));
    }
    Ok(())
}

/// Note a failed detail read against the enrichment budgets: a
/// rate limit or a spent page budget stops enrichment at once — the
/// quota is gone or the budget is spent, so no later detail read
/// this poll can succeed. A credential rejection (401) stops
/// enrichment at once too: the token is dead, so no later detail
/// read this poll can succeed either — it is global, never a
/// per-repository denial. A forbidden (403) denies only the
/// endpoint that failed, on the repository that failed it: a
/// token that cannot read check runs on one repository (a 403
/// for the check-runs endpoint) can still read reviews, and can
/// still read check runs on another repository, so the other
/// endpoint's reads — and the same endpoint on other repos —
/// continue. A confirmed throttle is a rate limit, not a
/// forbidden (`map_keyed_error` maps a rate-limited 403 to the
/// rate-limit message), so a throttle here is a quota, not a
/// permission; a rotated token fails the identity/list phase
/// first, so a credential rejection on a detail read means the
/// token died mid-poll. It is noted for the daemon's breaker,
/// so the poll's Ok answer never clears it. Any other
/// failure spends one consecutive failure: a burst trips the fast
/// stop, while a success resets it. The page budget is charged by
/// the fetches themselves, so this never sees a page count — it
/// only decides whether to stop. `endpoint_denied` is the denied
/// set for the endpoint that failed, keyed by `owner/repo`; the
/// caller passes its own set, so a denial silences only that
/// endpoint on that repository for the rest of the poll.
fn note_enrichment_error(
    error: &SourceError,
    failures: &mut u32,
    stopped: &mut bool,
    repo_key: &str,
    endpoint_denied: &mut HashSet<String>,
) {
    if error.refusal() == Some(crate::sources::Refusal::RateLimited) {
        // The quota is gone: no later detail read this poll can
        // succeed, so stop now instead of burning the budget.
        *stopped = true;
        eprintln!(
            "github: rate limit reached: leaving the remaining review/check states unread this poll"
        );
    } else if is_github_enrichment_budget_exhausted(error) {
        *stopped = true;
        eprintln!(
            "github: enrichment page budget reached ({GITHUB_MAX_ENRICHMENT_PAGES} pages): leaving the remaining review/check states unread this poll"
        );
    } else if matches!(
        error.refusal(),
        Some(crate::sources::Refusal::Auth | crate::sources::Refusal::NotConfigured)
    ) {
        // A credential rejection is global: the token is dead, so
        // no later detail read this poll can succeed. Stop
        // enrichment at once, like a rate limit — never record it
        // as a per-repository denial, which would keep polling
        // other repositories with a dead token. Note it for the
        // daemon's breaker: the poll itself answers Ok with the
        // states unread, and that Ok must not read as the
        // credentials working. A not-configured read stops the
        // same way without noting the breaker.
        if error.refusal() == Some(crate::sources::Refusal::Auth) {
            crate::error::note_auth_rejection(error.to_string());
        }
        *stopped = true;
        eprintln!(
            "github: credential refused on a detail read: leaving the remaining review/check states unread this poll"
        );
    } else if error.refusal() == Some(crate::sources::Refusal::Forbidden) {
        // An endpoint-specific denial, scoped to this
        // repository: this endpoint is denied on this repo for
        // the rest of the poll, but the other endpoint's reads
        // — and this endpoint on other repos — continue. The
        // denial is recorded once and then skipped, so it spends
        // no consecutive-failure budget.
        endpoint_denied.insert(repo_key.to_string());
        eprintln!(
            "github: forbidden on a detail read for {repo_key}: leaving the remaining reads on this endpoint for this repository unread this poll"
        );
    } else {
        *failures = failures.saturating_add(1);
        if *failures >= GITHUB_MAX_ENRICHMENT_FAILURES {
            *stopped = true;
            eprintln!(
                "github: enrichment failure budget reached ({GITHUB_MAX_ENRICHMENT_FAILURES} consecutive failed detail reads): leaving the remaining review/check states unread this poll"
            );
        }
    }
}

impl ForgeSource for GitHubSource<'_> {
    fn poll(&self, scope: &PollScope) -> Result<PollPage, SourceError> {
        self.poll_with(scope, true)
    }

    /// Poll for the listing only, without the detail reads: the
    /// items carry the listing's fields (head, asks, assignees)
    /// with empty review/check states. Reviewer discovery
    /// classifies rows off the list alone (see
    /// `crate::pipeline::poll_forge_rows`), so it polls this way
    /// instead of spending the enrichment page budget on detail
    /// it never reads. A source with no detail reads polls the
    /// same either way (see the trait default).
    fn poll_listing(&self, scope: &PollScope) -> Result<PollPage, SourceError> {
        self.poll_with(scope, false)
    }

    fn kind(&self) -> ForgeKind {
        ForgeKind::GitHub
    }

    fn describe(&self) -> ForgeDescription {
        ForgeDescription {
            kind: ForgeKind::GitHub,
            instance: self.host.clone(),
            label: format!("github ({})", self.host),
        }
    }

    fn health(&self) -> SourceHealth {
        if self.token.is_none() {
            SourceHealth::NotConfigured {
                reason: self.no_token_reason(),
            }
        } else if self.repos.is_empty() {
            SourceHealth::NotConfigured {
                reason: "no github_repos configured".to_string(),
            }
        } else {
            SourceHealth::Up
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::sources::POLL_LIMIT;

    const TOKEN: &str = "tok-secret";

    fn user_json() -> &'static str {
        r#"{"login": "octocat"}"#
    }

    fn user_url() -> String {
        "https://api.github.com/user".to_string()
    }

    fn pulls_url(owner: &str, repo: &str, page_size: u32) -> String {
        format!("https://api.github.com/repos/{owner}/{repo}/pulls?state=open&per_page={page_size}")
    }

    fn pulls_url_page(owner: &str, repo: &str, page_size: u32, page: u32) -> String {
        format!("{}&page={page}", pulls_url(owner, repo, page_size))
    }

    fn repos() -> Vec<String> {
        vec![
            "geckonia/freshcrab".to_string(),
            "geckonia/geectl".to_string(),
        ]
    }

    fn pulls_json() -> &'static str {
        r#"[
            {"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "aaa1111"}, "user": {"login": "alice"}, "assignees": [{"login": "octocat"}, {"login": "bob"}], "requested_reviewers": [{"login": "carol"}], "requested_teams": [{"slug": "reviewers"}]},
            {"number": 13, "title": "another", "state": "open", "head": {"sha": "bbb2222"}, "user": {"login": "dave"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}
        ]"#
    }

    fn reviews_url(owner: &str, repo: &str, number: u64) -> String {
        format!("https://api.github.com/repos/{owner}/{repo}/pulls/{number}/reviews?per_page=100")
    }

    fn reviews_url_page(owner: &str, repo: &str, number: u64, page: u32) -> String {
        format!("{}&page={page}", reviews_url(owner, repo, number))
    }

    fn reviews_json() -> &'static str {
        r#"[
            {"user": {"login": "carol"}, "state": "APPROVED", "submitted_at": "2026-12-16T09:00:00Z", "id": 11, "commit_id": "aaa1111"},
            {"user": {"login": "dave"}, "state": "CHANGES_REQUESTED", "submitted_at": "2026-12-16T10:00:00Z", "id": 12, "commit_id": "aaa1111"},
            {"user": {"login": "carol"}, "state": "COMMENTED", "submitted_at": "2026-12-16T11:00:00Z", "id": 13, "commit_id": "aaa1111"}
        ]"#
    }

    fn stale_reviews_json() -> &'static str {
        // Erin's approval was submitted against the older head
        // `aaa1111`, while the listed head is `bbb2222`.
        r#"[{"user": {"login": "erin"}, "state": "APPROVED", "submitted_at": "2026-12-16T09:30:00Z", "id": 21, "commit_id": "aaa1111"}]"#
    }

    fn pulls_without_head_json() -> &'static str {
        r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#
    }

    fn approved_reviews_json() -> &'static str {
        r#"[{"user": {"login": "erin"}, "state": "APPROVED", "submitted_at": "2026-12-16T09:30:00Z", "id": 21, "commit_id": "bbb2222"}]"#
    }

    fn check_runs_url(owner: &str, repo: &str, head: &str) -> String {
        format!(
            "https://api.github.com/repos/{owner}/{repo}/commits/{head}/check-runs?per_page=100"
        )
    }

    fn check_runs_url_page(owner: &str, repo: &str, head: &str, page: u32) -> String {
        format!("{}&page={page}", check_runs_url(owner, repo, head))
    }

    fn check_runs_json() -> &'static str {
        r#"{"total_count": 6, "check_runs": [
            {"id": 1, "name": "ci", "status": "completed", "conclusion": "success", "completed_at": "2026-12-16T09:00:00Z", "app": {"slug": "github-actions"}, "check_suite": {"id": 900}},
            {"id": 2, "name": "clippy", "status": "completed", "conclusion": "failure", "completed_at": "2026-12-16T09:05:00Z", "app": {"slug": "github-actions"}, "check_suite": {"id": 900}},
            {"id": 3, "name": "fmt", "status": "in_progress", "conclusion": null, "app": {"slug": "github-actions"}, "check_suite": {"id": 900}},
            {"id": 4, "name": "docs", "status": "completed", "conclusion": "neutral", "completed_at": "2026-12-16T09:15:00Z", "app": {"slug": "github-actions"}, "check_suite": {"id": 900}},
            {"id": 5, "name": "skip-me", "status": "completed", "conclusion": "skipped", "completed_at": "2026-12-16T09:20:00Z", "app": {"slug": "github-actions"}, "check_suite": {"id": 900}},
            {"id": 6, "name": "ci", "status": "completed", "conclusion": "failure", "completed_at": "2026-12-16T09:30:00Z", "app": {"slug": "github-actions"}, "check_suite": {"id": 900}}
        ]}"#
    }

    fn check_runs_two_apps_json() -> &'static str {
        // The same check name from two publishers: the older
        // failure from one app must survive the newer success
        // from the other.
        r#"{"total_count": 2, "check_runs": [
            {"id": 1, "name": "ci", "status": "completed", "conclusion": "failure", "completed_at": "2026-12-16T09:00:00Z", "app": {"slug": "github-actions"}},
            {"id": 6, "name": "ci", "status": "completed", "conclusion": "success", "completed_at": "2026-12-16T09:30:00Z", "app": {"slug": "other-ci"}}
        ]}"#
    }

    fn success_check_runs_json() -> &'static str {
        r#"{"total_count": 1, "check_runs": [{"id": 7, "name": "ci", "status": "completed", "conclusion": "success", "completed_at": "2026-12-16T09:00:00Z", "app": {"slug": "github-actions"}}]}"#
    }

    fn check_run(id: i64, name: &str, status: &str, conclusion: Option<&str>) -> GitHubCheckRun {
        check_run_app(id, name, None, status, conclusion)
    }

    fn check_run_app(
        id: i64,
        name: &str,
        app: Option<&str>,
        status: &str,
        conclusion: Option<&str>,
    ) -> GitHubCheckRun {
        GitHubCheckRun {
            id,
            name: name.to_string(),
            status: status.to_string(),
            conclusion: conclusion.map(str::to_string),
            completed_at: None,
            app: app.map(|slug| GitHubApp {
                id: None,
                slug: slug.to_string(),
            }),
            check_suite: None,
        }
    }

    /// A check run in a named suite: same-name runs in one suite
    /// are reruns of one workflow, so the collapse keeps the
    /// newest; runs in different suites are different checks.
    fn check_run_app_suite(
        id: i64,
        name: &str,
        app: &str,
        suite: i64,
        status: &str,
        conclusion: Option<&str>,
    ) -> GitHubCheckRun {
        GitHubCheckRun {
            id,
            name: name.to_string(),
            status: status.to_string(),
            conclusion: conclusion.map(str::to_string),
            completed_at: None,
            app: Some(GitHubApp {
                id: None,
                slug: app.to_string(),
            }),
            check_suite: Some(GitHubCheckSuite { id: Some(suite) }),
        }
    }

    /// A check run from a renamed app in a named suite.
    fn check_run_app_id_suite(
        id: i64,
        name: &str,
        app_id: i64,
        slug: &str,
        suite: i64,
        status: &str,
        conclusion: Option<&str>,
    ) -> GitHubCheckRun {
        GitHubCheckRun {
            id,
            name: name.to_string(),
            status: status.to_string(),
            conclusion: conclusion.map(str::to_string),
            completed_at: None,
            app: Some(GitHubApp {
                id: Some(app_id),
                slug: slug.to_string(),
            }),
            check_suite: Some(GitHubCheckSuite { id: Some(suite) }),
        }
    }

    /// `count` runs on one page advertising `total` overall: the
    /// real API advertises the query total on every page, so a
    /// paged read advertises the same total on each page.
    fn many_check_runs_json_total(count: u64, total: u64) -> String {
        many_check_runs_json_total_from(1, count, total)
    }

    /// `count` runs starting at `first_id` on one page advertising
    /// `total` overall: successive pages carry disjoint id ranges,
    /// as a real paged read does.
    fn many_check_runs_json_total_from(first_id: u64, count: u64, total: u64) -> String {
        let rows: Vec<String> = (first_id..first_id + count)
            .map(|n| {
                format!(
                    r#"{{"id": {n}, "name": "run{n}", "status": "completed", "conclusion": "success", "completed_at": "2026-12-16T09:00:00Z"}}"#
                )
            })
            .collect();
        format!(
            r#"{{"total_count": {total}, "check_runs": [{}]}}"#,
            rows.join(",")
        )
    }

    fn paged_check_runs() -> (String, String) {
        // 101 runs: a hundred passing runs on the first page, then
        // a failing run for a new check name on the tail page —
        // the collapse must read the tail page to see the failure.
        // Both pages advertise the query total (101), as the real
        // API does.
        let first = many_check_runs_json_total(100, 101);
        let second = r#"{"total_count": 101, "check_runs": [{"id": 101, "name": "ci", "status": "completed", "conclusion": "failure", "completed_at": "2026-12-16T10:00:00Z"}]}"#.to_string();
        (first, second)
    }

    fn review(login: &str, state: &str) -> GitHubReview {
        GitHubReview {
            user: Some(GitHubUser {
                login: login.to_string(),
            }),
            state: state.to_string(),
            submitted_at: None,
            id: None,
            commit_id: None,
            body: None,
        }
    }

    fn review_at(login: &str, state: &str, sha: &str) -> GitHubReview {
        GitHubReview {
            user: Some(GitHubUser {
                login: login.to_string(),
            }),
            state: state.to_string(),
            submitted_at: None,
            id: None,
            commit_id: Some(sha.to_string()),
            body: None,
        }
    }

    fn many_reviews_json(count: u64) -> String {
        many_reviews_json_from(1, count)
    }

    fn many_reviews_json_from(start: u64, count: u64) -> String {
        let rows: Vec<String> = (start..start + count)
            .map(|n| {
                format!(
                    r#"{{"user": {{"login": "reviewer{n}"}}, "state": "COMMENTED", "submitted_at": "2026-12-16T09:00:00Z", "id": {n}}}"#
                )
            })
            .collect();
        format!("[{}]", rows.join(","))
    }

    /// Approvals bound to one head, for the partial-read
    /// rotation test: every row approves `head`, so the
    /// collapse reads `approved` for the item.
    fn many_reviews_for_head_json(count: u64, head: &str) -> String {
        many_reviews_for_head_json_from(1, count, head)
    }

    fn many_reviews_for_head_json_from(start: u64, count: u64, head: &str) -> String {
        let rows: Vec<String> = (start..start + count)
            .map(|n| {
                format!(
                    r#"{{"user": {{"login": "reviewer{n}"}}, "state": "APPROVED", "submitted_at": "2026-12-16T09:00:00Z", "id": {n}, "commit_id": "{head}"}}"#
                )
            })
            .collect();
        format!("[{}]", rows.join(","))
    }

    fn paged_reviews() -> (String, String) {
        // 101 reviews: alice approves first, ninety-nine comments
        // follow, then alice requests changes on review 101 — the
        // collapse must read the tail page to see her latest verdict.
        let mut first = vec![
            r#"{"user": {"login": "alice"}, "state": "APPROVED", "submitted_at": "2026-12-16T09:00:00Z", "id": 1, "commit_id": "aaa1111"}"#.to_string(),
        ];
        for n in 2..=100 {
            first.push(format!(
                r#"{{"user": {{"login": "reviewer{n}"}}, "state": "COMMENTED", "submitted_at": "2026-12-16T09:00:00Z", "id": {n}}}"#
            ));
        }
        let second = r#"[{"user": {"login": "alice"}, "state": "CHANGES_REQUESTED", "submitted_at": "2026-12-16T10:00:00Z", "id": 101, "commit_id": "aaa1111"}]"#.to_string();
        (format!("[{}]", first.join(",")), second)
    }

    fn new_source<'a>(http: &'a FakeHttpClient, repos: &[String]) -> GitHubSource<'a> {
        GitHubSource::new(http, "github.com", repos, Some(TOKEN.to_string()))
    }

    fn many_pulls_json(count: u64) -> String {
        many_pulls_json_from(1, count)
    }

    fn many_pulls_json_from(start: u64, count: u64) -> String {
        let pulls: Vec<String> = (start..start + count)
            .map(|number| {
                format!(
                    r#"{{"number": {number}, "title": "pr {number}", "state": "open", "user": {{"login": "author{number}"}}, "assignees": [], "requested_reviewers": [], "requested_teams": []}}"#
                )
            })
            .collect();
        format!("[{}]", pulls.join(","))
    }

    #[test]
    fn act_comment_and_request_changes_reprove_head() {
        let pull_url = "https://api.github.com/repos/geckonia/freshcrab/pulls/12";
        let http = FakeHttpClient::new()
            .with(pull_url, r#"{"state": "open", "head": {"sha": "aaa1111"}}"#)
            .with_post(
                "https://api.github.com/repos/geckonia/freshcrab/issues/12/comments",
                r#"{"id": 99}"#,
            )
            .with_post(
                "https://api.github.com/repos/geckonia/freshcrab/pulls/12/reviews",
                r#"{"id": 100}"#,
            );
        let source = GitHubSource::new(&http, "github.com", &repos(), Some(TOKEN.to_string()));
        assert_eq!(
            source
                .comment("geckonia", "freshcrab", 12, "aaa1111", "please fix")
                .unwrap(),
            99
        );
        assert_eq!(
            source
                .request_changes("geckonia", "freshcrab", 12, "aaa1111", "please fix")
                .unwrap(),
            100
        );
        let posted = http.posted_json();
        assert_eq!(posted.len(), 2);
        assert!(posted[1].1.contains("REQUEST_CHANGES"), "{}", posted[1].1);
        assert!(posted[1].1.contains("aaa1111"), "{}", posted[1].1);
        assert!(http.posted_auth().iter().all(|auth| *auth));
    }

    #[test]
    fn act_refuses_moved_head_closed_and_unbound_without_posting() {
        let pull_url = "https://api.github.com/repos/geckonia/freshcrab/pulls/12";
        for (state, head) in [("open", "bbb2222"), ("closed", "aaa1111")] {
            let http = FakeHttpClient::new().with(
                pull_url,
                &format!(r#"{{"state": "{state}", "head": {{"sha": "{head}"}}}}"#),
            );
            let source = GitHubSource::new(&http, "github.com", &repos(), Some(TOKEN.to_string()));
            assert!(
                source
                    .comment("geckonia", "freshcrab", 12, "aaa1111", "please fix")
                    .is_err()
            );
            assert!(http.posted().is_empty());
        }
        let http = FakeHttpClient::new();
        let source = GitHubSource::new(&http, "github.com", &repos(), Some(TOKEN.to_string()));
        assert!(
            source
                .comment("geckonia", "freshcrab", 12, "", "please fix")
                .is_err()
        );
        assert!(http.posted().is_empty());
        let source = GitHubSource::new(&http, "github.com", &repos(), None);
        assert!(matches!(
            source.comment("geckonia", "freshcrab", 12, "aaa1111", "please fix"),
            Err(SourceError::NotConfigured(_))
        ));
    }

    #[test]
    fn queue_items_reads_identity_and_org_queues_once_each() {
        // The search read is the queue enumeration: identity
        // kinds first, strongest relation wins per item, org
        // queue last. Fixture URLs are the exact encoded
        // queries the source builds.
        let search = |query: &str| {
            format!(
                "https://api.github.com/search/issues?q={}&per_page=100&page=1&sort=updated&order=desc",
                crate::collectors::encode_query(query)
            )
        };
        let item = |repo: &str, number: u64, pr: bool, author: &str| {
            format!(
                r#"{{"number": {number}, "title": "t{number}", "user": {{"login": "{author}"}}, "draft": false, "updated_at": "2026-12-30T10:00:00Z", "html_url": "https://github.com/{repo}/pull/{number}", "repository_url": "https://api.github.com/repos/{repo}"{}}}"#,
                if pr {
                    r#", "pull_request": {"url": "x"}"#
                } else {
                    ""
                }
            )
        };
        let page = |items: Vec<String>| {
            format!(
                r#"{{"total_count": {}, "incomplete_results": false, "items": [{}]}}"#,
                items.len(),
                items.join(",")
            )
        };
        let assigned_item = |repo: &str,
                             number: u64,
                             pr: bool,
                             author: &str,
                             assignees: &[&str]| {
            let list = assignees
                .iter()
                .map(|login| format!(r#"{{"login": "{login}"}}"#))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                r#"{{"number": {number}, "title": "t{number}", "user": {{"login": "{author}"}}, "assignees": [{list}], "draft": false, "updated_at": "2026-12-30T10:00:00Z", "html_url": "https://github.com/{repo}/pull/{number}", "repository_url": "https://api.github.com/repos/{repo}"{}}}"#,
                if pr {
                    r#", "pull_request": {"url": "x"}"#
                } else {
                    ""
                }
            )
        };
        // Self-authored rows a query returns anyway never
        // collect, except changes-requested on an own
        // pull request, and a row assigned to someone
        // else never collects whatever the relation; the
        // involvement, org and tracking queries also
        // exclude the login (and, for org/tracking, any
        // assignee) in the query itself.
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "alice"}"#)
            .with(
                &search("is:pr is:open author:alice review:changes_requested"),
                &page(vec![
                    item("geckonia/freshcrab", 42, true, "alice"),
                    // Assigned to someone else: never queues,
                    // even changes-requested on an own PR.
                    assigned_item("geckonia/freshcrab", 43, true, "alice", &["plusky"]),
                ]),
            )
            .with(
                &search("is:pr is:open review-requested:alice -author:alice"),
                &page(vec![
                    item("geckonia/geectl", 9, true, "bob"),
                    item("alice/widgets", 97, true, "alice"),
                    assigned_item("geckonia/geectl", 10, true, "bob", &["plusky"]),
                ]),
            )
            .with(
                &search("is:open assignee:alice -author:alice"),
                &page(vec![
                    // Co-assigned with someone else still
                    // queues: the login is an assignee.
                    assigned_item("owner/spec-cleaner", 3, false, "bob", &["alice", "plusky"]),
                    item("alice/widgets", 99, false, "Alice"),
                ]),
            )
            .with(
                &search("is:open mentions:alice -author:alice updated:>=2026-12-01"),
                &page(vec![
                    item("geckonia/geectl", 21, false, "bob"),
                    item("alice/widgets", 22, false, "alice"),
                    assigned_item("geckonia/geectl", 23, false, "bob", &["carol"]),
                ]),
            )
            .with(
                &search("is:open commenter:alice -author:alice updated:>=2026-12-01"),
                &page(vec![
                    item("geckonia/geectl", 24, false, "bob"),
                    // Already collected as mentioned: one row.
                    item("geckonia/geectl", 21, false, "bob"),
                ]),
            )
            .with(
                &search("is:pr is:open reviewed-by:alice -author:alice updated:>=2026-12-01"),
                &page(vec![
                    item("geckonia/freshcrab", 25, true, "bob"),
                    item("alice/widgets", 26, true, "alice"),
                ]),
            )
            .with(
                &search("is:open org:geckonia no:assignee -author:alice"),
                &page(vec![
                    item("geckonia/freshcrab", 42, true, "alice"),
                    item("geckonia/self", 98, false, "alice"),
                    item("repos/buildcrab", 7, false, "bob"),
                    assigned_item("repos/buildcrab", 8, false, "bob", &["plusky"]),
                ]),
            )
            .with(
                &search("is:open user:geckonia no:assignee -author:alice"),
                &page(vec![]),
            )
            .with(
                &search("is:open org:scarabeusiv no:assignee -author:alice"),
                &page(vec![]),
            )
            .with(
                &search("is:open user:scarabeusiv no:assignee -author:alice"),
                &page(vec![item("scarabeusiv/widgets", 11, false, "bob")]),
            )
            .with(
                &search("is:open repo:geckonia/geectl no:assignee -author:alice"),
                &page(vec![
                    // Tracking: unassigned queues for triage;
                    // assigned (to anyone) and self-authored
                    // rows a query returns anyway drop.
                    item("geckonia/geectl", 31, false, "bob"),
                    assigned_item("geckonia/geectl", 32, false, "bob", &["alice"]),
                    item("geckonia/geectl", 33, false, "alice"),
                    assigned_item("geckonia/geectl", 34, true, "bob", &["plusky"]),
                ]),
            )
            // Involvement activity: someone acted after
            // alice's own last comment/review on each
            // involved item, so all three queue.
            .with(
                "https://api.github.com/repos/geckonia/geectl/issues/21/comments?per_page=100&sort=created&direction=desc",
                r#"[{"user": {"login": "bob"}, "created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z"}, {"user": {"login": "alice"}, "created_at": "2026-12-29T09:00:00Z", "updated_at": "2026-12-29T09:00:00Z"}]"#,
            )
            .with(
                "https://api.github.com/repos/geckonia/geectl/issues/24/comments?per_page=100&sort=created&direction=desc",
                r#"[{"user": {"login": "bob"}, "created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z"}, {"user": {"login": "alice"}, "created_at": "2026-12-28T09:00:00Z", "updated_at": "2026-12-28T09:00:00Z"}]"#,
            )
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/issues/25/comments?per_page=100&sort=created&direction=desc",
                "[]",
            )
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls/25/comments?per_page=100&sort=created&direction=desc",
                "[]",
            )
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls/25/reviews?per_page=100&page=1",
                r#"[{"user": {"login": "alice"}, "submitted_at": "2026-12-29T09:00:00Z"}, {"user": {"login": "bob"}, "submitted_at": "2026-12-30T10:00:00Z"}]"#,
            );
        let source = new_source(&http, &repos());
        // A configured owner may be an organization or a user
        // login: both spellings search, so a user-owned queue
        // is not silently empty.
        let read = source
            .queue_items_at(
                &["geckonia".to_string(), "scarabeusiv".to_string()],
                &["geckonia/geectl".to_string()],
                &|_| false,
                &|_| false,
                1_798_718_400,
            )
            .expect("queue read");
        assert_eq!(read.login, "alice");
        assert!(read.truncated.is_empty(), "{read:?}");
        let kinds: Vec<(&str, u64)> = read
            .items
            .iter()
            .map(|item| (item.kind.as_str(), item.number))
            .collect();
        assert_eq!(
            kinds,
            [
                ("github-changes-requested", 42),
                ("github-review-requested", 9),
                ("github-assigned", 3),
                ("github-involved", 21),
                ("github-involved", 24),
                ("github-involved", 25),
                ("github-org-queue", 7),
                ("github-org-queue", 11),
                ("github-tracking", 31),
            ]
        );
        // The involved rows name their reasons, merged
        // across searches, with the activity evidence.
        assert_eq!(
            read.items[3].involvement,
            [GitHubInvolvement::Mentioned, GitHubInvolvement::Commented]
        );
        assert_eq!(
            read.items[3].involvement_evidence,
            [
                "involvement: mentioned, commented",
                "last activity: 2026-12-30T10:00:00Z",
                "your last comment/review: 2026-12-29T09:00:00Z",
            ]
        );
        assert_eq!(read.items[5].involvement, [GitHubInvolvement::Reviewed]);
        assert!(
            read.present
                .contains(&("geckonia/geectl".to_string(), 21, GitHubQueueKind::Involved)),
            "{:?}",
            read.present
        );
        assert!(!read.items[2].is_pull_request);
        assert_eq!(read.items[2].assignees, ["alice", "plusky"]);
        assert_eq!(read.items[6].repo, "repos/buildcrab");

        // A rejected token fails the read as AuthRejected:
        // the caller latches and never presents it again.
        let http = FakeHttpClient::new().with_status(
            "https://api.github.com/user",
            401,
            r#"{"message": "Bad credentials"}"#,
        );
        let source = new_source(&http, &repos());
        assert!(matches!(
            source.queue_items_at(&[], &[], &|_| false, &|_| false, 1_798_718_400),
            Err(SourceError::AuthRejected(_))
        ));
        // No token is NotConfigured, never an empty queue.
        let http = FakeHttpClient::new();
        let source = GitHubSource::new(&http, "github.com", &repos(), None);
        assert!(matches!(
            source.queue_items_at(&[], &[], &|_| false, &|_| false, 1_798_718_400),
            Err(SourceError::NotConfigured(_))
        ));
        assert!(!source.has_token());
    }

    #[test]
    fn queue_items_keeps_read_items_when_a_query_fails() {
        // One failing query never discards the queues that
        // answered: a 422 on a configured org (renamed or
        // inaccessible) keeps the identity queue and the repo
        // queue, and the failure names its query. A rate
        // limit, a refusal, or an auth rejection mid-list
        // stops presenting to this host but keeps what was
        // already read.
        let search = |query: &str| {
            format!(
                "https://api.github.com/search/issues?q={}&per_page=100&page=1&sort=updated&order=desc",
                crate::collectors::encode_query(query)
            )
        };
        let item = |repo: &str, number: u64, author: &str| {
            format!(
                r#"{{"number": {number}, "title": "t{number}", "user": {{"login": "{author}"}}, "draft": false, "updated_at": "2026-12-30T10:00:00Z", "html_url": "https://github.com/{repo}/issues/{number}", "repository_url": "https://api.github.com/repos/{repo}"}}"#
            )
        };
        let page = |items: Vec<String>| {
            format!(
                r#"{{"total_count": {}, "incomplete_results": false, "items": [{}]}}"#,
                items.len(),
                items.join(",")
            )
        };
        let identity = |http: FakeHttpClient| {
            http.with("https://api.github.com/user", r#"{"login": "alice"}"#)
                .with(
                    &search("is:pr is:open author:alice review:changes_requested"),
                    &page(vec![item("alice/widgets", 3, "alice")]),
                )
        };
        // 422 on the org spelling: the user spelling and the
        // repo queue still read.
        let http = identity(FakeHttpClient::new())
            .with(
                &search("is:pr is:open review-requested:alice -author:alice"),
                &page(vec![]),
            )
            .with(
                &search("is:open assignee:alice -author:alice"),
                &page(vec![]),
            )
            .with(
                &search("is:open mentions:alice -author:alice updated:>=2026-12-01"),
                &page(vec![]),
            )
            .with(
                &search("is:open commenter:alice -author:alice updated:>=2026-12-01"),
                &page(vec![]),
            )
            .with(
                &search("is:pr is:open reviewed-by:alice -author:alice updated:>=2026-12-01"),
                &page(vec![]),
            )
            .with_status(
                &search("is:open org:gone-org no:assignee -author:alice"),
                422,
                r#"{"message": "Validation Failed"}"#,
            )
            .with(
                &search("is:open user:gone-org no:assignee -author:alice"),
                &page(vec![]),
            )
            .with(
                &search("is:open repo:owner/spec-cleaner no:assignee -author:alice"),
                &page(vec![
                    item("owner/spec-cleaner", 5, "bob"),
                    item("owner/spec-cleaner", 6, "alice"),
                ]),
            );
        let source = new_source(&http, &repos());
        let read = source
            .queue_items_at(
                &["gone-org".to_string()],
                &["owner/spec-cleaner".to_string()],
                &|_| false,
                &|_| false,
                1_798_718_400,
            )
            .expect("one failed query keeps the read queues");
        let numbers: Vec<u64> = read.items.iter().map(|item| item.number).collect();
        assert_eq!(numbers, [3, 5], "{read:?}");
        assert_eq!(read.failures.len(), 1, "{read:?}");
        assert_eq!(
            read.failures[0].0,
            "is:open org:gone-org no:assignee -author:alice"
        );
        // Rate limit, refusal, and auth rejection mid-list:
        // items already read stand, later queries are not
        // presented, and the failure is recorded for the
        // caller to pause or latch on.
        for (status, kind) in [(429, "rate"), (403, "forbidden"), (401, "auth")] {
            let http = identity(FakeHttpClient::new())
                .with_status(
                    &search("is:pr is:open review-requested:alice -author:alice"),
                    status,
                    "refused",
                )
                .with(
                    &search("is:open assignee:alice -author:alice"),
                    &page(vec![item("bob/gadgets", 4, "bob")]),
                );
            let source = new_source(&http, &repos());
            let read = source
                .queue_items_at(&[], &[], &|_| false, &|_| false, 1_798_718_400)
                .expect("read items stand past a mid-list refusal");
            let numbers: Vec<u64> = read.items.iter().map(|item| item.number).collect();
            assert_eq!(numbers, [3], "{kind}: {read:?}");
            assert_eq!(read.failures.len(), 1, "{kind}: {read:?}");
            assert!(
                !http
                    .bearer_gets()
                    .contains(&search("is:open assignee:alice -author:alice")),
                "{kind}: presented again after the refusal"
            );
        }
    }

    #[test]
    fn queue_items_keeps_first_page_when_second_page_fails() {
        // A failure mid-query keeps the rows already read
        // from that query, and later queries still read.
        let search = |query: &str, page: usize| {
            format!(
                "https://api.github.com/search/issues?q={}&per_page=100&page={page}&sort=updated&order=desc",
                crate::collectors::encode_query(query)
            )
        };
        let items: Vec<String> = (1..=100u64)
            .map(|number| {
                format!(
                    r#"{{"number": {number}, "title": "t{number}", "user": {{"login": "bob"}}, "draft": false, "updated_at": "2026-12-30T10:00:00Z", "html_url": "https://github.com/bob/widgets/issues/{number}", "repository_url": "https://api.github.com/repos/bob/widgets"}}"#
                )
            })
            .collect();
        let first = format!(
            r#"{{"total_count": 150, "incomplete_results": false, "items": [{}]}}"#,
            items.join(",")
        );
        let empty = r#"{"total_count": 0, "incomplete_results": false, "items": []}"#;
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "alice"}"#)
            .with(
                &search("is:pr is:open author:alice review:changes_requested", 1),
                empty,
            )
            .with(
                &search("is:pr is:open review-requested:alice -author:alice", 1),
                empty,
            )
            .with(&search("is:open assignee:alice -author:alice", 1), &first)
            .with_status(
                &search("is:open assignee:alice -author:alice", 2),
                500,
                "boom",
            )
            .with(
                &search(
                    "is:open mentions:alice -author:alice updated:>=2026-12-01",
                    1,
                ),
                empty,
            )
            .with(
                &search(
                    "is:open commenter:alice -author:alice updated:>=2026-12-01",
                    1,
                ),
                empty,
            )
            .with(
                &search(
                    "is:pr is:open reviewed-by:alice -author:alice updated:>=2026-12-01",
                    1,
                ),
                empty,
            );
        let source = new_source(&http, &repos());
        let read = source
            .queue_items_at(&[], &[], &|_| false, &|_| false, 1_798_718_400)
            .expect("first page stands");
        assert_eq!(read.items.len(), 100, "{read:?}");
        assert_eq!(read.failures.len(), 1, "{read:?}");
        assert_eq!(read.failures[0].0, "is:open assignee:alice -author:alice");
    }

    #[test]
    fn queue_items_pages_past_seen_items_to_the_tail() {
        // A queue over one poll's cap drains instead of
        // starving: seen items page past uncollected, so
        // the older tail escalates on a later poll. The
        // page budget is the search window; past it the
        // query reports truncated instead of claiming the
        // whole queue.
        let search = |query: &str, page: usize| {
            format!(
                "https://api.github.com/search/issues?q={}&per_page=100&page={page}&sort=updated&order=desc",
                crate::collectors::encode_query(query)
            )
        };
        let page_of = |total: u64, numbers: std::ops::RangeInclusive<u64>| {
            let items: Vec<String> = numbers
                .map(|number| {
                    format!(
                        r#"{{"number": {number}, "title": "t{number}", "user": {{"login": "bob"}}, "draft": false, "updated_at": "2026-12-30T10:00:00Z", "html_url": "https://github.com/bob/widgets/issues/{number}", "repository_url": "https://api.github.com/repos/bob/widgets"}}"#
                    )
                })
                .collect();
            format!(
                r#"{{"total_count": {total}, "incomplete_results": false, "items": [{}]}}"#,
                items.join(",")
            )
        };
        let empty = r#"{"total_count": 0, "incomplete_results": false, "items": []}"#.to_string();
        let base = |http: FakeHttpClient| {
            http.with("https://api.github.com/user", r#"{"login": "alice"}"#)
                .with(
                    &search("is:pr is:open author:alice review:changes_requested", 1),
                    &empty,
                )
                .with(
                    &search("is:pr is:open review-requested:alice -author:alice", 1),
                    &empty,
                )
                .with(
                    &search(
                        "is:open mentions:alice -author:alice updated:>=2026-12-01",
                        1,
                    ),
                    &empty,
                )
                .with(
                    &search(
                        "is:open commenter:alice -author:alice updated:>=2026-12-01",
                        1,
                    ),
                    &empty,
                )
                .with(
                    &search(
                        "is:pr is:open reviewed-by:alice -author:alice updated:>=2026-12-01",
                        1,
                    ),
                    &empty,
                )
        };
        let assigned = "is:open assignee:alice -author:alice";
        // 250 open, newest 200 already seen: the tail 50
        // collect, nothing truncates.
        let http = base(FakeHttpClient::new())
            .with(&search(assigned, 1), &page_of(250, 1..=100))
            .with(&search(assigned, 2), &page_of(250, 101..=200))
            .with(&search(assigned, 3), &page_of(250, 201..=250));
        let source = new_source(&http, &repos());
        let read = source
            .queue_items_at(
                &[],
                &[],
                &|item| item.number <= 200,
                &|_| false,
                1_798_718_400,
            )
            .expect("queue read");
        let numbers: Vec<u64> = read.items.iter().map(|item| item.number).collect();
        assert_eq!(numbers, (201..=250).collect::<Vec<_>>(), "{read:?}");
        assert!(read.truncated.is_empty(), "{read:?}");
        // Nothing seen: one poll collects the cap and names
        // the query truncated; the rest wait.
        let http = base(FakeHttpClient::new())
            .with(&search(assigned, 1), &page_of(250, 1..=100))
            .with(&search(assigned, 2), &page_of(250, 101..=200))
            .with(&search(assigned, 3), &page_of(250, 201..=250));
        let source = new_source(&http, &repos());
        let read = source
            .queue_items_at(&[], &[], &|_| false, &|_| false, 1_798_718_400)
            .expect("queue read");
        assert_eq!(read.items.len(), 200, "{read:?}");
        assert_eq!(
            read.truncated,
            [(assigned.to_string(), GitHubQueueTruncation::UnseenCap)]
        );
        // Past the search window: ten full pages of seen
        // items, more behind them — truncated, never a
        // silent whole queue.
        let mut http = base(FakeHttpClient::new());
        for page in 1..=10u64 {
            http = http.with(
                &search(assigned, page as usize),
                &page_of(1500, (page - 1) * 100 + 1..=page * 100),
            );
        }
        let source = new_source(&http, &repos());
        let read = source
            .queue_items_at(&[], &[], &|_| true, &|_| false, 1_798_718_400)
            .expect("queue read");
        assert!(read.items.is_empty(), "{read:?}");
        assert_eq!(
            read.truncated,
            [(assigned.to_string(), GitHubQueueTruncation::SearchWindow)]
        );
        // An incomplete index names its own reason: the
        // rows read stand, unseen items may be missing,
        // and nothing promises a later drain.
        let incomplete = r#"{"total_count": 1, "incomplete_results": true, "items": [{"number": 7, "title": "t7", "user": {"login": "bob"}, "draft": false, "updated_at": "2026-12-30T10:00:00Z", "html_url": "https://github.com/bob/widgets/issues/7", "repository_url": "https://api.github.com/repos/bob/widgets"}]}"#;
        let http = base(FakeHttpClient::new()).with(&search(assigned, 1), incomplete);
        let source = new_source(&http, &repos());
        let read = source
            .queue_items_at(&[], &[], &|_| false, &|_| false, 1_798_718_400)
            .expect("queue read");
        assert_eq!(read.items.len(), 1, "{read:?}");
        assert_eq!(
            read.truncated,
            [(assigned.to_string(), GitHubQueueTruncation::Incomplete)]
        );
    }

    #[test]
    fn queue_items_involvement_needs_recency_and_later_activity() {
        // Involvement is bounded twice: a row active
        // over thirty days ago never queues or presents
        // however the search answered, and a recent row
        // whose latest activity is the login's own last
        // comment is answered, not needs-action. A
        // mention with no own comment queues, a stored
        // answered row stops presenting so it purges,
        // and an unreadable activity check escalates
        // nothing while retaining presentation.
        let search = |query: &str| {
            format!(
                "https://api.github.com/search/issues?q={}&per_page=100&page=1&sort=updated&order=desc",
                crate::collectors::encode_query(query)
            )
        };
        let item = |number: u64, updated: &str| {
            format!(
                r#"{{"number": {number}, "title": "t{number}", "user": {{"login": "bob"}}, "draft": false, "updated_at": "{updated}", "html_url": "https://github.com/bob/widgets/issues/{number}", "repository_url": "https://api.github.com/repos/bob/widgets"}}"#
            )
        };
        let page = |items: Vec<String>| {
            format!(
                r#"{{"total_count": {}, "incomplete_results": false, "items": [{}]}}"#,
                items.len(),
                items.join(",")
            )
        };
        let empty = page(vec![]);
        let comments = |number: u64| {
            format!(
                "https://api.github.com/repos/bob/widgets/issues/{number}/comments?per_page=100&sort=created&direction=desc"
            )
        };
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "alice"}"#)
            .with(
                &search("is:pr is:open author:alice review:changes_requested"),
                &empty,
            )
            .with(
                &search("is:pr is:open review-requested:alice -author:alice"),
                &empty,
            )
            .with(&search("is:open assignee:alice -author:alice"), &empty)
            .with(
                &search("is:open mentions:alice -author:alice updated:>=2026-12-01"),
                &page(vec![
                    // Mentioned, never commented: queues.
                    item(1, "2026-12-30T10:00:00Z"),
                    // Stale past thirty days: never queues.
                    item(2, "2026-11-01T10:00:00Z"),
                ]),
            )
            .with(
                &search("is:open commenter:alice -author:alice updated:>=2026-12-01"),
                &page(vec![
                    // Alice commented last: answered.
                    item(3, "2026-12-30T10:00:00Z"),
                    // Stored and answered since: stops
                    // presenting, so the stored row purges.
                    item(4, "2026-12-30T10:00:00Z"),
                    // Activity unreadable: no escalation,
                    // presentation retained with a failure.
                    item(5, "2026-12-30T10:00:00Z"),
                ]),
            )
            .with(
                &search("is:pr is:open reviewed-by:alice -author:alice updated:>=2026-12-01"),
                &empty,
            )
            .with(
                &comments(1),
                r#"[{"user": {"login": "bob"}, "created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z"}]"#,
            )
            .with(
                &comments(3),
                r#"[{"user": {"login": "alice"}, "created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z"}, {"user": {"login": "bob"}, "created_at": "2026-12-29T10:00:00Z", "updated_at": "2026-12-29T10:00:00Z"}]"#,
            )
            .with(
                &comments(4),
                r#"[{"user": {"login": "alice"}, "created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z"}]"#,
            )
            .with_status(&comments(5), 500, "boom");
        let source = new_source(&http, &repos());
        let read = source
            .queue_items_at(
                &[],
                &[],
                &|item| item.number == 4,
                &|item| item.number == 4,
                1_798_718_400,
            )
            .expect("queue read");
        let numbers: Vec<u64> = read.items.iter().map(|item| item.number).collect();
        assert_eq!(numbers, [1], "{read:?}");
        assert_eq!(
            read.items[0].involvement_evidence[2],
            "your last comment/review: none"
        );
        let presented: Vec<u64> = read.present.iter().map(|(_, number, _)| *number).collect();
        assert_eq!(presented, [1, 5], "{read:?}");
        assert_eq!(read.failures.len(), 1, "{read:?}");
        assert_eq!(read.failures[0].0, "involvement activity bob/widgets#5");
    }

    #[test]
    fn queue_items_weaker_relation_pending_review_and_activity_budget() {
        let search = |query: &str| {
            format!(
                "https://api.github.com/search/issues?q={}&per_page=100&page=1&sort=updated&order=desc",
                crate::collectors::encode_query(query)
            )
        };
        let item = |number: u64, pr: bool| {
            format!(
                r#"{{"number": {number}, "title": "t{number}", "user": {{"login": "bob"}}, "draft": false, "updated_at": "2026-12-30T10:00:00Z", "html_url": "https://github.com/bob/widgets/issues/{number}", "repository_url": "https://api.github.com/repos/bob/widgets"{}}}"#,
                if pr {
                    r#", "pull_request": {"url": "x"}"#
                } else {
                    ""
                }
            )
        };
        let page = |items: Vec<String>| {
            format!(
                r#"{{"total_count": {}, "incomplete_results": false, "items": [{}]}}"#,
                items.len(),
                items.join(",")
            )
        };
        let empty = page(vec![]);
        let comments = |number: u64| {
            format!(
                "https://api.github.com/repos/bob/widgets/issues/{number}/comments?per_page=100&sort=created&direction=desc"
            )
        };
        // Answered involved rows keep weaker tracking/org
        // rows; a PENDING review is skipped, a submitted
        // review without a stamp fails that check.
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "alice"}"#)
            .with(&search("is:pr is:open author:alice review:changes_requested"), &empty)
            .with(&search("is:pr is:open review-requested:alice -author:alice"), &empty)
            .with(&search("is:open assignee:alice -author:alice"), &empty)
            .with(&search("is:open mentions:alice -author:alice updated:>=2026-12-01"), &empty)
            .with(
                &search("is:open commenter:alice -author:alice updated:>=2026-12-01"),
                &page(vec![item(1, false), item(2, false), item(5, false)]),
            )
            .with(
                &search("is:pr is:open reviewed-by:alice -author:alice updated:>=2026-12-01"),
                &page(vec![item(3, true), item(4, true)]),
            )
            .with(&search("is:open org:bob no:assignee -author:alice"), &page(vec![item(2, false)]))
            .with(&search("is:open user:bob no:assignee -author:alice"), &empty)
            .with(
                &search("is:open repo:bob/widgets no:assignee -author:alice"),
                &page(vec![item(1, false), item(5, false)]),
            )
            .with(&comments(1), r#"[{"user": {"login": "alice"}, "created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z"}]"#)
            .with(&comments(2), r#"[{"user": {"login": "alice"}, "created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z"}]"#)
            .with(&comments(3), "[]")
            .with("https://api.github.com/repos/bob/widgets/pulls/3/comments?per_page=100&sort=created&direction=desc", "[]")
            .with(
                "https://api.github.com/repos/bob/widgets/pulls/3/reviews?per_page=100&page=1",
                r#"[{"user": {"login": "alice"}, "state": "PENDING", "submitted_at": null}, {"user": {"login": "bob"}, "state": "COMMENTED", "submitted_at": "2026-12-30T10:00:00Z"}]"#,
            )
            .with(&comments(4), "[]")
            .with("https://api.github.com/repos/bob/widgets/pulls/4/comments?per_page=100&sort=created&direction=desc", "[]")
            .with(
                "https://api.github.com/repos/bob/widgets/pulls/4/reviews?per_page=100&page=1",
                r#"[{"user": {"login": "alice"}, "state": "COMMENTED", "submitted_at": null}]"#,
            );
        let source = new_source(&http, &repos());
        let read = source
            .queue_items_at(
                &["bob".to_string()],
                &["bob/widgets".to_string()],
                &|_| false,
                &|_| false,
                1_798_718_400,
            )
            .expect("queue read");
        let kinds: Vec<(&str, u64)> = read
            .items
            .iter()
            .map(|item| (item.kind.as_str(), item.number))
            .collect();
        assert!(kinds.contains(&("github-tracking", 1)), "{read:?}");
        assert!(kinds.contains(&("github-org-queue", 2)), "{read:?}");
        assert!(kinds.contains(&("github-involved", 3)), "{read:?}");
        assert!(!kinds.iter().any(|(_, number)| *number == 4), "{read:?}");
        assert!(!kinds.iter().any(|(_, number)| *number == 5), "{read:?}");
        assert_eq!(read.failures.len(), 2, "{read:?}");

        // Shared activity budget: 51 involved, 50 checks.
        let mut http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "alice"}"#)
            .with(
                &search("is:pr is:open author:alice review:changes_requested"),
                &empty,
            )
            .with(
                &search("is:pr is:open review-requested:alice -author:alice"),
                &empty,
            )
            .with(&search("is:open assignee:alice -author:alice"), &empty)
            .with(
                &search("is:open mentions:alice -author:alice updated:>=2026-12-01"),
                &page((1..=51).map(|number| item(number, false)).collect()),
            )
            .with(
                &search("is:open commenter:alice -author:alice updated:>=2026-12-01"),
                &empty,
            )
            .with(
                &search("is:pr is:open reviewed-by:alice -author:alice updated:>=2026-12-01"),
                &empty,
            );
        for number in 1..=50 {
            http = http.with(&comments(number), r#"[{"user": {"login": "bob"}, "created_at": "2026-12-30T10:00:00Z", "updated_at": "2026-12-30T10:00:00Z"}]"#);
        }
        let source = new_source(&http, &repos());
        let read = source
            .queue_items_at(&[], &[], &|_| false, &|_| false, 1_798_718_400)
            .expect("queue read");
        assert_eq!(read.items.len(), 50, "{read:?}");
        assert_eq!(
            read.truncated,
            [(
                "involvement activity".to_string(),
                GitHubQueueTruncation::ActivityBudget
            )]
        );
        assert!(
            read.present
                .contains(&("bob/widgets".to_string(), 51, GitHubQueueKind::Involved))
        );
    }

    #[test]
    fn poll_repo_failure_keeps_repos_that_answered() {
        // One repo's list failure does not discard the repos
        // that answered, in either order: their rows stand and
        // the page truncates. No repo answering reads as the
        // failure, and an auth rejection stops the sequence —
        // the rejected token is never presented to the next
        // repo.
        let three = vec![
            "geckonia/freshcrab".to_string(),
            "geckonia/geectl".to_string(),
            "geckonia/rpmcrab".to_string(),
        ];
        let ok = |http: FakeHttpClient, repo: &str| {
            http.with(
                &pulls_url("geckonia", repo, GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
        };
        let down = |http: FakeHttpClient, repo: &str| {
            http.with_status(
                &pulls_url("geckonia", repo, GITHUB_MAX_PER_PAGE),
                500,
                "boom",
            )
        };
        for http in [
            down(
                ok(
                    ok(
                        FakeHttpClient::new().with(&user_url(), user_json()),
                        "freshcrab",
                    ),
                    "rpmcrab",
                ),
                "geectl",
            ),
            ok(
                ok(
                    down(
                        FakeHttpClient::new().with(&user_url(), user_json()),
                        "freshcrab",
                    ),
                    "geectl",
                ),
                "rpmcrab",
            ),
        ] {
            let source = new_source(&http, &three);
            let page = source.poll_listing(&PollScope::default()).unwrap();
            assert_eq!(page.items.len(), 4);
            assert!(page.truncated);
        }
        let http = down(
            down(
                down(
                    FakeHttpClient::new().with(&user_url(), user_json()),
                    "freshcrab",
                ),
                "geectl",
            ),
            "rpmcrab",
        );
        let source = new_source(&http, &three);
        assert!(matches!(
            source.poll_listing(&PollScope::default()),
            Err(SourceError::Down(_))
        ));
        let http = ok(
            FakeHttpClient::new()
                .with(&user_url(), user_json())
                .with_status(
                    &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                    401,
                    "bad",
                ),
            "freshcrab",
        );
        let http = ok(http, "rpmcrab");
        let source = new_source(&http, &three);
        assert!(matches!(
            source.poll_listing(&PollScope::default()),
            Err(SourceError::AuthRejected(_))
        ));
        assert!(
            !http
                .bearer_gets()
                .contains(&pulls_url("geckonia", "rpmcrab", GITHUB_MAX_PER_PAGE)),
            "rejected token presented to the next repo"
        );
    }

    #[test]
    fn poll_admit_none_searches_nothing() {
        // An admit-nothing scope searches nothing: no identity
        // read, no list fetch, the credential never presented.
        let http = FakeHttpClient::new();
        let source = new_source(&http, &repos());
        let page = source.poll_listing(&PollScope::admit_none(None)).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated, "admit-nothing never reads complete");
        assert!(http.bearer_gets().is_empty());
        // Unconfigured reads the same page: the guard runs
        // before the token/repos checks, presenting nothing.
        let unconfigured = GitHubSource::new(&http, "github.com", &[], None);
        let page = unconfigured
            .poll_listing(&PollScope::admit_none(None))
            .unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated);
        assert!(http.bearer_gets().is_empty());
    }

    #[test]
    fn poll_maps_pull_requests_to_items() {
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 4);
        let item = &page.items[0];
        assert_eq!(item.handle, "github:github.com:geckonia/freshcrab#12");
        assert_eq!(item.forge, ForgeKind::GitHub);
        assert_eq!(item.instance, "github.com");
        assert_eq!(item.kind, ItemKind::Submission);
        assert_eq!(item.title, "fix the thing");
        assert_eq!(item.author, "alice");
        assert_eq!(item.status, "open");
        assert_eq!(item.target, "geckonia/freshcrab");
        assert_eq!(item.assignees, vec!["octocat", "bob"]);
        assert_eq!(item.asked_reviewers, vec!["carol"]);
        assert_eq!(item.asked_teams, vec!["reviewers"]);
        assert!(page.items[1].assignees.is_empty());
        assert!(page.items[1].asked_reviewers.is_empty());
        assert!(page.items[1].asked_teams.is_empty());
        assert_eq!(page.items[2].handle, "github:github.com:geckonia/geectl#12");
        // The identity read ran, and the reads went over the bearer
        // path: no plain GET was made.
        assert_eq!(source.identity_login().as_deref(), Some("octocat"));
        assert!(http.gets().is_empty());
        assert!(http.bearer_gets().contains(&user_url()));
    }

    #[test]
    fn poll_admission_drops_closed_empty_state_and_zero_number_rows() {
        // The list query asks for open pulls, but the answer is
        // not trusted: a closed row is filtered, while an empty
        // state (never rewritten to open) and a zero number are
        // unkeyable, so the poll reports truncated instead of
        // claiming a complete list it cannot enumerate.
        let body = r#"[
            {"number": 12, "title": "open", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []},
            {"number": 13, "title": "closed", "state": "closed", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []},
            {"number": 14, "title": "stateless", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []},
            {"number": 0, "title": "zero", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}
        ]"#;
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            body,
        );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll_listing(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].status, "open");
        assert!(page.truncated);
    }

    #[test]
    fn poll_closed_duplicate_of_kept_pull_truncates() {
        // A repeated row reports truncated even when the repeat
        // is the closed copy: admission must not let a duplicate
        // escape the dedup observe, or the raw count would
        // claim a complete enumeration it never proved.
        let body = r#"[
            {"number": 12, "title": "open", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []},
            {"number": 12, "title": "closed copy", "state": "closed", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}
        ]"#;
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            body,
        );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll_listing(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.truncated);
    }

    #[test]
    fn collapse_reviews_latest_per_reviewer() {
        // The last verdict-bearing review per reviewer wins; a
        // dismissal clears the standing verdict; a comment or a
        // pending review carries no verdict.
        let (state, entries) = GitHubSource::collapse_reviews(
            &[
                review_at("alice", "APPROVED", "aaa1111"),
                review_at("bob", "CHANGES_REQUESTED", "aaa1111"),
                review_at("alice", "CHANGES_REQUESTED", "aaa1111"),
            ],
            &[],
            &[],
            "aaa1111",
        );
        assert_eq!(state, "changes_requested");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].reviewer, "alice");
        assert_eq!(entries[0].state, "changes_requested");
        assert_eq!(entries[1].reviewer, "bob");

        let (state, entries) = GitHubSource::collapse_reviews(
            &[
                review_at("alice", "APPROVED", "aaa1111"),
                review("alice", "DISMISSED"),
            ],
            &[],
            &[],
            "aaa1111",
        );
        assert_eq!(state, "none");
        assert!(entries.is_empty());

        // A comment leaves the standing verdict; a pending review
        // carries none.
        let (state, entries) = GitHubSource::collapse_reviews(
            &[
                review_at("alice", "APPROVED", "aaa1111"),
                review("alice", "COMMENTED"),
                review("bob", "PENDING"),
            ],
            &[],
            &[],
            "aaa1111",
        );
        assert_eq!(state, "approved");
        assert_eq!(entries.len(), 1);

        // An outstanding ask dominates an approval; a changes
        // request dominates an ask.
        let (state, _) = GitHubSource::collapse_reviews(
            &[review_at("bob", "APPROVED", "aaa1111")],
            &["carol".to_string()],
            &[],
            "aaa1111",
        );
        assert_eq!(state, "asked_pending");
        let (state, _) = GitHubSource::collapse_reviews(
            &[review_at("bob", "CHANGES_REQUESTED", "aaa1111")],
            &["carol".to_string()],
            &[],
            "aaa1111",
        );
        assert_eq!(state, "changes_requested");

        // No reviews and no asks reads `none`, never unknown.
        let (state, entries) = GitHubSource::collapse_reviews(&[], &[], &[], "aaa1111");
        assert_eq!(state, "none");
        assert!(entries.is_empty());
    }

    #[test]
    fn collapse_reviews_stale_when_verdicts_for_older_head() {
        // An approval submitted against an older head reads
        // `stale` for the current head, never `approved`: the
        // verdict stays visible in the entries, with the head it
        // was given for.
        let (state, entries) = GitHubSource::collapse_reviews(
            &[review_at("alice", "APPROVED", "aaa1111")],
            &[],
            &[],
            "bbb2222",
        );
        assert_eq!(state, "stale");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].reviewer, "alice");
        assert_eq!(entries[0].commit_id.as_deref(), Some("aaa1111"));
    }

    #[test]
    fn collapse_reviews_missing_commit_id_is_stale() {
        // A verdict row without a commit id cannot be attributed
        // to any head, so it reads stale, never current.
        let (state, entries) =
            GitHubSource::collapse_reviews(&[review("alice", "APPROVED")], &[], &[], "aaa1111");
        assert_eq!(state, "stale");
        assert_eq!(entries.len(), 1);
        assert!(entries[0].commit_id.is_none());
    }

    #[test]
    fn collapse_reviews_rerequested_approver_keeps_pending() {
        // An earlier approver asked again — or a team still
        // asked — owes a review: the state stays pending rather
        // than approved.
        let (state, _) = GitHubSource::collapse_reviews(
            &[review_at("alice", "APPROVED", "aaa1111")],
            &["alice".to_string()],
            &[],
            "aaa1111",
        );
        assert_eq!(state, "asked_pending");
        let (state, _) = GitHubSource::collapse_reviews(
            &[review_at("alice", "APPROVED", "aaa1111")],
            &[],
            &["reviewers".to_string()],
            "aaa1111",
        );
        assert_eq!(state, "asked_pending");
    }

    #[test]
    fn collapse_reviews_current_changes_requested_dominates_stale_approval() {
        // A changes request for this head dominates an approval
        // for an older head.
        let (state, entries) = GitHubSource::collapse_reviews(
            &[
                review_at("alice", "APPROVED", "aaa1111"),
                review_at("bob", "CHANGES_REQUESTED", "bbb2222"),
            ],
            &[],
            &[],
            "bbb2222",
        );
        assert_eq!(state, "changes_requested");
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn collapse_reviews_dismissal_clears_stale_verdict() {
        // A dismissal clears the standing verdict whatever head
        // it was given for, so a dismissed stale approval reads
        // `none`, not `stale`.
        let (state, entries) = GitHubSource::collapse_reviews(
            &[
                review_at("alice", "APPROVED", "aaa1111"),
                review("alice", "DISMISSED"),
            ],
            &[],
            &[],
            "bbb2222",
        );
        assert_eq!(state, "none");
        assert!(entries.is_empty());
    }

    #[test]
    fn poll_carries_head_and_review_state() {
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(&reviews_url("geckonia", "freshcrab", 12), reviews_json())
            .with(
                &reviews_url("geckonia", "freshcrab", 13),
                approved_reviews_json(),
            )
            .with(&reviews_url("geckonia", "geectl", 12), reviews_json())
            .with(
                &reviews_url("geckonia", "geectl", 13),
                approved_reviews_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 4);
        let item = &page.items[0];
        assert_eq!(item.head, "aaa1111");
        assert_eq!(item.review_state, "changes_requested");
        assert_eq!(item.review_sha, "aaa1111");
        assert_eq!(item.reviews.len(), 2);
        assert_eq!(item.reviews[0].reviewer, "carol");
        assert_eq!(item.reviews[0].state, "approved");
        assert_eq!(item.reviews[0].event_id, Some(11));
        assert_eq!(item.reviews[0].commit_id.as_deref(), Some("aaa1111"));
        assert_eq!(item.reviews[1].reviewer, "dave");
        assert_eq!(item.reviews[1].state, "changes_requested");
        let item = &page.items[1];
        assert_eq!(item.head, "bbb2222");
        assert_eq!(item.review_state, "approved");
        assert_eq!(item.review_sha, "bbb2222");
        assert_eq!(item.reviews.len(), 1);
        assert_eq!(item.reviews[0].reviewer, "erin");
        // The reads went over the bearer path.
        assert!(
            http.bearer_gets()
                .contains(&reviews_url("geckonia", "freshcrab", 12))
        );
    }

    #[test]
    fn poll_discovers_pull_with_loginless_user() {
        // A pull request whose user object carries no login —
        // and whose assignee and requested reviewer are loginless
        // too — is still a pull request: it is discovered with an
        // empty author and empty asks instead of being dropped as
        // a malformed row. The loginless team keeps its empty slug
        // in the ask list: discovery reads it as UNKNOWN ("team
        // review carries no team slug"), so the unverifiable ask
        // is listed, never silently dropped.
        let pulls = r#"[
            {"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "aaa1111"}, "user": {}, "assignees": [{}], "requested_reviewers": [{}], "requested_teams": [{}]},
            {"number": 13, "title": "another", "state": "open", "head": {"sha": "bbb2222"}, "user": {"login": "dave"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}
        ]"#;
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls,
        );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(!page.truncated);
        let loginless = page
            .items
            .iter()
            .find(|item| item.title == "fix the thing")
            .unwrap();
        assert_eq!(loginless.author, "");
        assert!(loginless.assignees.is_empty());
        assert!(loginless.asked_reviewers.is_empty());
        assert_eq!(loginless.asked_teams, vec!["".to_string()]);
        let named = page
            .items
            .iter()
            .find(|item| item.title == "another")
            .unwrap();
        assert_eq!(named.author, "dave");
    }

    #[test]
    fn poll_leaves_review_state_empty_when_reviews_unread() {
        // No canned reviews response: the detail read fails, the
        // poll still succeeds, and the items carry the head from
        // the list row with an unread (empty) review state — the
        // record keeps its last-known state at ingest.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].head, "aaa1111");
        assert_eq!(page.items[0].review_state, "");
        assert!(page.items[0].reviews.is_empty());
    }

    #[test]
    fn poll_carries_check_state() {
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(&reviews_url("geckonia", "freshcrab", 12), reviews_json())
            .with(
                &reviews_url("geckonia", "freshcrab", 13),
                approved_reviews_json(),
            )
            .with(&reviews_url("geckonia", "geectl", 12), reviews_json())
            .with(
                &reviews_url("geckonia", "geectl", 13),
                approved_reviews_json(),
            )
            .with(
                &check_runs_url("geckonia", "freshcrab", "aaa1111"),
                check_runs_json(),
            )
            .with(
                &check_runs_url("geckonia", "freshcrab", "bbb2222"),
                success_check_runs_json(),
            )
            .with(
                &check_runs_url("geckonia", "geectl", "aaa1111"),
                check_runs_json(),
            )
            .with(
                &check_runs_url("geckonia", "geectl", "bbb2222"),
                success_check_runs_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 4);
        let item = &page.items[0];
        assert_eq!(item.head, "aaa1111");
        assert_eq!(item.check_state, "failed");
        assert_eq!(item.check_sha, "aaa1111");
        assert_eq!(item.checks.len(), 5);
        assert_eq!(item.checks[0].name, "ci");
        assert_eq!(item.checks[0].state, "failure");
        assert_eq!(item.checks[0].event_id, Some(6));
        assert_eq!(item.checks[1].name, "clippy");
        assert_eq!(item.checks[1].state, "failure");
        assert_eq!(item.checks[2].name, "fmt");
        assert_eq!(item.checks[2].state, "pending");
        assert_eq!(item.checks[3].name, "docs");
        assert_eq!(item.checks[3].state, "neutral");
        assert_eq!(item.checks[4].name, "skip-me");
        assert_eq!(item.checks[4].state, "skipped");
        let item = &page.items[1];
        assert_eq!(item.head, "bbb2222");
        assert_eq!(item.check_state, "success");
        assert_eq!(item.check_sha, "bbb2222");
        assert_eq!(item.checks.len(), 1);
        assert_eq!(item.checks[0].name, "ci");
        assert_eq!(item.checks[0].state, "success");
        // The reads went over the bearer token, keyed off the head.
        assert!(
            http.bearer_gets()
                .contains(&check_runs_url("geckonia", "freshcrab", "aaa1111"))
        );
    }

    #[test]
    fn poll_leaves_check_state_empty_when_check_runs_unread() {
        // No canned check-runs response: the detail read fails, the
        // poll still succeeds, and the items carry the head from
        // the list row with an unread (empty) check state — the
        // record keeps its last-known state at ingest.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].head, "aaa1111");
        assert_eq!(page.items[0].check_state, "");
        assert!(page.items[0].checks.is_empty());
    }

    #[test]
    fn poll_marks_review_state_stale_when_verdicts_for_older_head() {
        // A successful reviews read whose verdicts were submitted
        // against an older head reads `stale` for the listed head:
        // the approval is not attributed to a head it never
        // reviewed. The reviewed SHA rides on the entry, and the
        // item carries the listed head as the SHA the state was
        // determined at.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &reviews_url("geckonia", "freshcrab", 13),
                stale_reviews_json(),
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        let item = &page.items[1];
        assert_eq!(item.head, "bbb2222");
        assert_eq!(item.review_state, "stale");
        assert_eq!(item.review_sha, "bbb2222");
        assert_eq!(item.reviews.len(), 1);
        assert_eq!(item.reviews[0].reviewer, "erin");
        assert_eq!(item.reviews[0].commit_id.as_deref(), Some("aaa1111"));
    }

    #[test]
    fn poll_leaves_review_state_empty_when_head_missing() {
        // A list row without a head has no commit to attribute a
        // verdict to: the reviews read is skipped, not attempted,
        // and the state stays unread instead of carrying a verdict
        // for an unknown head.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_without_head_json(),
            )
            .with(&reviews_url("geckonia", "freshcrab", 12), reviews_json());
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 1);
        let item = &page.items[0];
        assert_eq!(item.head, "");
        assert_eq!(item.review_state, "");
        assert!(item.reviews.is_empty());
        assert_eq!(item.review_sha, "");
        assert!(
            !http
                .bearer_gets()
                .contains(&reviews_url("geckonia", "freshcrab", 12))
        );
    }

    #[test]
    fn poll_enriches_only_kept_items_after_listing() {
        // Listing and filtering finish before any detail read:
        // with a limit of one, the second listed pull is dropped
        // by the retain, and its reviews and check runs are never
        // read — while the list itself still fetched first.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&pulls_url("geckonia", "freshcrab", 2), pulls_json())
            .with(&reviews_url("geckonia", "freshcrab", 12), reviews_json())
            .with(
                &check_runs_url("geckonia", "freshcrab", "aaa1111"),
                check_runs_json(),
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let scope = PollScope {
            limit: Some(1),
            ..PollScope::default()
        };
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
        let item = &page.items[0];
        assert_eq!(item.head, "aaa1111");
        assert_eq!(item.review_state, "changes_requested");
        assert_eq!(item.check_state, "failed");
        let gets = http.bearer_gets();
        assert!(!gets.contains(&reviews_url("geckonia", "freshcrab", 13)));
        assert!(!gets.contains(&check_runs_url("geckonia", "freshcrab", "bbb2222")));
        let list_at = gets
            .iter()
            .position(|url| url == &pulls_url("geckonia", "freshcrab", 2))
            .unwrap();
        let detail_at = gets
            .iter()
            .position(|url| url == &reviews_url("geckonia", "freshcrab", 12))
            .unwrap();
        assert!(list_at < detail_at);
    }

    #[test]
    fn poll_listing_reads_no_detail() {
        // Reviewer discovery classifies rows off the list
        // alone: the listing poll must fetch no review or
        // check-run URL, and the items carry the listing's
        // asks with empty states.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll_listing(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        let first = page
            .items
            .iter()
            .find(|item| item.handle.ends_with("#12"))
            .unwrap();
        assert_eq!(first.head, "aaa1111");
        assert_eq!(first.asked_reviewers, vec!["carol".to_string()]);
        assert_eq!(first.asked_teams, vec!["reviewers".to_string()]);
        assert!(first.review_state.is_empty());
        assert!(first.check_state.is_empty());
        assert!(
            http.bearer_gets()
                .iter()
                .all(|url| !url.contains("/reviews") && !url.contains("/check-runs")),
            "listing poll spent detail budget: {:?}",
            http.bearer_gets()
        );
    }

    #[test]
    fn poll_bounds_enrichment_on_failures() {
        // With no canned detail responses every detail read fails:
        // the listing still finishes for both repos, and the
        // enrichment stops after the consecutive-failure budget —
        // three detail reads attempted, the rest left unread.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 4);
        assert!(page.items.iter().all(|item| item.review_state.is_empty()));
        assert!(page.items.iter().all(|item| item.check_state.is_empty()));
        let gets = http.bearer_gets();
        assert!(gets.contains(&pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE)));
        assert!(gets.contains(&pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE)));
        let first = reviews_url("geckonia", "freshcrab", 12);
        let second = check_runs_url("geckonia", "freshcrab", "aaa1111");
        let third = reviews_url("geckonia", "freshcrab", 13);
        let detail: Vec<&str> = gets
            .iter()
            .map(String::as_str)
            .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
            .collect();
        assert_eq!(
            detail,
            vec![first.as_str(), second.as_str(), third.as_str()]
        );
    }

    #[test]
    fn poll_stops_enrichment_on_rate_limit() {
        let _ = crate::error::take_auth_rejection();
        // A rate-limited detail read stops enrichment at once:
        // the quota is gone, so the check-runs read for the same
        // item and every read for the next item never run — the
        // failure budget is not spent waiting for them to fail.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with_status(
                &reviews_url("geckonia", "freshcrab", 12),
                429,
                "rate limited",
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.items.iter().all(|item| item.review_state.is_empty()));
        assert!(page.items.iter().all(|item| item.check_state.is_empty()));
        let gets = http.bearer_gets();
        let detail: Vec<&str> = gets
            .iter()
            .map(String::as_str)
            .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
            .collect();
        assert_eq!(
            detail,
            vec![reviews_url("geckonia", "freshcrab", 12).as_str()]
        );
        // A rate limit is not an auth rejection: nothing is
        // noted for the breaker.
        assert!(crate::error::take_auth_rejection().is_none());
    }

    #[test]
    fn poll_identity_auth_rejection_stops_before_list() {
        // A 401 on the identity read is a rejected token, not a
        // transient failure: the poll fails there and never
        // presents the same token to the list fetch.
        let _ = crate::error::take_auth_rejection();
        let http = FakeHttpClient::new()
            .with_status(&user_url(), 401, "unauthorized")
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos()[..1]);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::AuthRejected(_)), "{err}");
        assert_eq!(
            http.bearer_gets(),
            vec![user_url()],
            "the rejected token is presented once, not again to the list"
        );
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn poll_list_rate_limit_skips_enrichment() {
        // One repo answers, the next repo's list is rate-limited:
        // the answered rows stand truncated and enrichment never
        // presents the token again for detail reads.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with_status(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                429,
                "rate limited",
            )
            .with(&reviews_url("geckonia", "freshcrab", 12), reviews_json());
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.truncated);
        assert!(
            http.bearer_gets()
                .iter()
                .all(|url| !url.contains("/reviews") && !url.contains("/check-runs")),
            "detail read presented after list rate limit: {:?}",
            http.bearer_gets()
        );
    }

    #[test]
    fn poll_identity_rate_limit_stops_before_list() {
        let http = FakeHttpClient::new()
            .with_status(&user_url(), 429, "rate limited")
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos()[..1]);
        assert!(source.poll(&PollScope::default()).is_err());
        assert_eq!(http.bearer_gets(), vec![user_url()]);
    }

    /// Twelve pulls with heads, for the enrichment-budget tests:
    /// each pull carries a head so both detail reads run for it.
    fn many_pulls_with_heads_json(count: u64) -> String {
        let pulls: Vec<String> = (1..=count)
            .map(|number| {
                format!(
                    r#"{{"number": {number}, "title": "pr {number}", "state": "open", "head": {{"sha": "head{number}"}}, "user": {{"login": "author{number}"}}, "assignees": [], "requested_reviewers": [], "requested_teams": []}}"#
                )
            })
            .collect();
        format!("[{}]", pulls.join(","))
    }

    #[test]
    fn poll_bounds_enrichment_on_total_pages() {
        // Twelve items, every detail read succeeding: the
        // enrichment still stops after the shared page budget —
        // twenty pages — so the tail items stay unread this poll
        // instead of consuming the whole poll. A successful read
        // charges its pages like a failed one; there is no reset.
        let count = 12u64;
        let mut http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            &many_pulls_with_heads_json(count),
        );
        for n in 1..=count {
            http = http
                .with(&reviews_url("geckonia", "freshcrab", n), reviews_json())
                .with(
                    &check_runs_url("geckonia", "freshcrab", &format!("head{n}")),
                    success_check_runs_json(),
                );
        }
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 12);
        // Twenty pages: two reads per item for the first ten
        // items, one page each; the last two items stay unread.
        let gets = http.bearer_gets();
        let detail: Vec<&str> = gets
            .iter()
            .map(String::as_str)
            .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
            .collect();
        assert_eq!(detail.len(), 20);
        for item in page.items.iter().take(10) {
            assert!(!item.review_state.is_empty());
            assert!(!item.check_state.is_empty());
        }
        for item in page.items.iter().skip(10) {
            assert!(item.review_state.is_empty());
            assert!(item.check_state.is_empty());
        }
    }

    #[test]
    fn poll_keeps_reading_reviews_when_check_runs_are_denied() {
        // Review-only permissions: the token reads reviews but
        // not check runs. A denied check read must not stop every
        // later review — the denial silences only the check
        // endpoint, so all twelve reviews still read this poll
        // while every check state stays empty. The denied check
        // is attempted once, then skipped: the remaining check
        // reads spend no pages and no failure budget.
        let count = 12u64;
        let mut http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            &many_pulls_with_heads_json(count),
        );
        for n in 1..=count {
            http = http
                .with(&reviews_url("geckonia", "freshcrab", n), reviews_json())
                .with_status(
                    &check_runs_url("geckonia", "freshcrab", &format!("head{n}")),
                    403,
                    "{\"message\": \"Resource not accessible by integration\"}",
                );
        }
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 12);
        for item in page.items.iter() {
            assert!(
                !item.review_state.is_empty(),
                "review unread: {}",
                item.handle
            );
            assert!(item.check_state.is_empty(), "check read: {}", item.handle);
        }
        let gets = http.bearer_gets();
        let detail: Vec<&str> = gets
            .iter()
            .map(String::as_str)
            .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
            .collect();
        // Twelve review reads plus the one denied check read; the
        // remaining eleven check reads are skipped, not attempted.
        assert_eq!(detail.len(), 13);
        assert_eq!(
            detail
                .iter()
                .filter(|url| url.contains("/check-runs"))
                .count(),
            1
        );
    }

    #[test]
    fn poll_scopes_check_denial_to_the_denied_repo() {
        // Mixed-permission repositories: the token reads check
        // runs on geectl but not on freshcrab. A 403 on
        // freshcrab's check-runs must deny only freshcrab's
        // checks — geectl's check runs still read this poll.
        let mut http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                &many_pulls_with_heads_json(1),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                &many_pulls_with_heads_json(1),
            );
        http = http
            .with(&reviews_url("geckonia", "freshcrab", 1), reviews_json())
            .with_status(
                &check_runs_url("geckonia", "freshcrab", "head1"),
                403,
                "{\"message\": \"Resource not accessible by integration\"}",
            )
            .with(&reviews_url("geckonia", "geectl", 1), reviews_json())
            .with(
                &check_runs_url("geckonia", "geectl", "head1"),
                success_check_runs_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        let freshcrab = page
            .items
            .iter()
            .find(|item| item.handle.contains("freshcrab"))
            .unwrap();
        assert!(!freshcrab.review_state.is_empty());
        assert!(freshcrab.check_state.is_empty());
        let geectl = page
            .items
            .iter()
            .find(|item| item.handle.contains("geectl"))
            .unwrap();
        assert!(!geectl.review_state.is_empty());
        assert_eq!(geectl.check_state, "success");
        assert!(
            http.bearer_gets()
                .contains(&check_runs_url("geckonia", "geectl", "head1")),
            "geectl check runs were never attempted: {:?}",
            http.bearer_gets()
        );
    }

    #[test]
    fn poll_scopes_review_denial_to_the_denied_repo() {
        // The mirror case for reviews: a 403 on freshcrab's
        // reviews must deny only freshcrab's reviews — geectl's
        // reviews still read this poll, and both repos' check
        // runs still read.
        let mut http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                &many_pulls_with_heads_json(1),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                &many_pulls_with_heads_json(1),
            );
        http = http
            .with_status(
                &reviews_url("geckonia", "freshcrab", 1),
                403,
                "{\"message\": \"Resource not accessible by integration\"}",
            )
            .with(
                &check_runs_url("geckonia", "freshcrab", "head1"),
                success_check_runs_json(),
            )
            .with(&reviews_url("geckonia", "geectl", 1), reviews_json())
            .with(
                &check_runs_url("geckonia", "geectl", "head1"),
                success_check_runs_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        let freshcrab = page
            .items
            .iter()
            .find(|item| item.handle.contains("freshcrab"))
            .unwrap();
        assert!(freshcrab.review_state.is_empty());
        assert_eq!(freshcrab.check_state, "success");
        let geectl = page
            .items
            .iter()
            .find(|item| item.handle.contains("geectl"))
            .unwrap();
        assert!(!geectl.review_state.is_empty());
        assert_eq!(geectl.check_state, "success");
        assert!(
            http.bearer_gets()
                .contains(&reviews_url("geckonia", "geectl", 1)),
            "geectl reviews were never attempted: {:?}",
            http.bearer_gets()
        );
    }

    #[test]
    fn poll_keeps_review_state_when_check_read_fails_on_moved_head() {
        // The head moved to `bbb2222` and only the reviews read
        // succeeds: the review state is read at the new head while
        // the check state stays unread — a failed check read never
        // invents a check state, and the review read never waits
        // for it. Each state carries its own SHA, so the two
        // directions never share one.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "bbb2222"}, "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            .with(
                &reviews_url("geckonia", "freshcrab", 12),
                approved_reviews_json(),
            )
            .with_status(
                &check_runs_url("geckonia", "freshcrab", "bbb2222"),
                500,
                "internal error",
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        let item = &page.items[0];
        assert_eq!(item.head, "bbb2222");
        assert_eq!(item.review_state, "approved");
        assert_eq!(item.review_sha, "bbb2222");
        assert_eq!(item.reviews.len(), 1);
        assert_eq!(item.reviews[0].reviewer, "erin");
        assert!(item.check_state.is_empty());
        assert!(item.check_sha.is_empty());
        assert!(item.checks.is_empty());
    }

    #[test]
    fn poll_keeps_check_state_when_review_read_fails_on_moved_head() {
        // The mirror direction: the head moved to `bbb2222` and
        // only the check read succeeds — the check state is read
        // at the new head while the review state stays unread.
        // The failed review read spends one consecutive failure
        // only, so the check read still runs.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "bbb2222"}, "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            .with_status(
                &reviews_url("geckonia", "freshcrab", 12),
                500,
                "internal error",
            )
            .with(
                &check_runs_url("geckonia", "freshcrab", "bbb2222"),
                success_check_runs_json(),
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        let item = &page.items[0];
        assert_eq!(item.head, "bbb2222");
        assert!(item.review_state.is_empty());
        assert!(item.review_sha.is_empty());
        assert!(item.reviews.is_empty());
        assert_eq!(item.check_state, "success");
        assert_eq!(item.check_sha, "bbb2222");
        assert_eq!(item.checks.len(), 1);
        assert_eq!(item.checks[0].name, "ci");
    }

    #[test]
    fn poll_keeps_fresh_reviewer_request_when_review_read_fails() {
        // A reviewer freshly asked — erin has not reviewed yet —
        // and the reviews read fails: the item carries no review
        // state (nothing was read, so nothing may read as a
        // verdict), but the listing's ask survives the failed
        // read, so the queue can reconcile it into
        // `asked_pending`. The check read is unaffected by the
        // review failure.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "bbb2222"}, "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "erin"}], "requested_teams": []}]"#,
            )
            .with_status(
                &reviews_url("geckonia", "freshcrab", 12),
                500,
                "internal error",
            )
            .with(
                &check_runs_url("geckonia", "freshcrab", "bbb2222"),
                success_check_runs_json(),
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        let item = &page.items[0];
        assert_eq!(item.head, "bbb2222");
        assert!(item.review_state.is_empty());
        assert!(item.review_sha.is_empty());
        assert!(item.reviews.is_empty());
        assert_eq!(item.asked_reviewers, vec!["erin".to_string()]);
        assert_eq!(item.check_state, "success");
        assert_eq!(item.check_sha, "bbb2222");
    }

    #[test]
    fn poll_discovers_pull_with_null_user() {
        // A pull request by a deleted user (`"user": null`) is
        // still a pull request: it is discovered with an empty
        // author instead of being dropped as a malformed row.
        let pulls = r#"[
            {"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "aaa1111"}, "user": null, "assignees": [], "requested_reviewers": [], "requested_teams": []},
            {"number": 13, "title": "another", "state": "open", "head": {"sha": "bbb2222"}, "user": {"login": "dave"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}
        ]"#;
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls,
        );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(!page.truncated);
        let null_user = page
            .items
            .iter()
            .find(|item| item.title == "fix the thing")
            .unwrap();
        assert_eq!(null_user.author, "");
        let named = page
            .items
            .iter()
            .find(|item| item.title == "another")
            .unwrap();
        assert_eq!(named.author, "dave");
    }

    #[test]
    fn poll_rotates_enrichment_across_repeated_identical_polls() {
        // Repeated identical polls: the 20-page budget covers
        // only ten of twelve PRs, so the first poll leaves the
        // tail unread — but the second poll must refresh it. The
        // start advances by the items enriched, so the tail is
        // covered on the next poll while each poll still spends
        // exactly twenty detail pages (the cap is preserved).
        let count = 12u64;
        let mut http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            &many_pulls_with_heads_json(count),
        );
        for n in 1..=count {
            http = http
                .with(&reviews_url("geckonia", "freshcrab", n), reviews_json())
                .with(
                    &check_runs_url("geckonia", "freshcrab", &format!("head{n}")),
                    success_check_runs_json(),
                );
        }
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let first = source.poll(&PollScope::default()).unwrap();
        assert_eq!(first.items.len(), 12);
        for item in first.items.iter().take(10) {
            assert!(
                !item.review_state.is_empty(),
                "first poll unread: {}",
                item.handle
            );
            assert!(
                !item.check_state.is_empty(),
                "first poll unchecked: {}",
                item.handle
            );
        }
        for item in first.items.iter().skip(10) {
            assert!(
                item.review_state.is_empty(),
                "first poll read the tail: {}",
                item.handle
            );
            assert!(
                item.check_state.is_empty(),
                "first poll checked the tail: {}",
                item.handle
            );
        }
        let detail_after_first = http
            .bearer_gets()
            .iter()
            .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
            .count();
        assert_eq!(detail_after_first, 20);

        let second = source.poll(&PollScope::default()).unwrap();
        assert_eq!(second.items.len(), 12);
        for item in second.items.iter().skip(10) {
            assert!(
                !item.review_state.is_empty(),
                "second poll left the tail unread: {}",
                item.handle
            );
            assert!(
                !item.check_state.is_empty(),
                "second poll left the tail unchecked: {}",
                item.handle
            );
        }
        let detail_total = http
            .bearer_gets()
            .iter()
            .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
            .count();
        assert_eq!(detail_total - detail_after_first, 20);
    }

    #[test]
    fn poll_rotates_past_partial_detail_read_on_spent_budget() {
        // Ten items. Items 1..9 cost two pages each (reviews +
        // checks) and item 10's reviews cost the last two pages
        // of the 20-page budget, so its checks are skipped on the
        // first poll. The start must NOT advance past item 10:
        // advancing by the full item count wraps the start back
        // to 0, item 10 lands last on every poll, and its checks
        // are skipped forever. The next poll retries item 10
        // first, with a fresh budget, and reads its checks.
        let mut http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            &many_pulls_with_heads_json(10),
        );
        for number in 1..=9u64 {
            http = http
                .with(
                    &reviews_url("geckonia", "freshcrab", number),
                    &many_reviews_for_head_json(1, &format!("head{number}")),
                )
                .with(
                    &check_runs_url("geckonia", "freshcrab", &format!("head{number}")),
                    success_check_runs_json(),
                );
        }
        // Item 10's reviews span two pages: the first is full,
        // so the second is read and lands on page 20 — the
        // checks then have no budget left.
        http = http
            .with(
                &reviews_url("geckonia", "freshcrab", 10),
                &many_reviews_for_head_json(100, "head10"),
            )
            .with(
                &reviews_url_page("geckonia", "freshcrab", 10, 2),
                &many_reviews_for_head_json_from(101, 1, "head10"),
            )
            .with(
                &check_runs_url("geckonia", "freshcrab", "head10"),
                success_check_runs_json(),
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let first = source.poll(&PollScope::default()).unwrap();
        assert_eq!(first.items.len(), 10);
        let tenth = first
            .items
            .iter()
            .find(|item| item.handle.ends_with("#10"))
            .unwrap();
        assert_eq!(tenth.review_state, "approved");
        assert!(tenth.check_state.is_empty());
        let detail = |gets: &[String]| {
            gets.iter()
                .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
                .count()
        };
        assert_eq!(detail(&http.bearer_gets()), 20);
        // The next poll retries item 10 first and reads its
        // checks; item 9 is now the one whose checks run out
        // of budget.
        // Output order stays the list order: the rotation
        // shows in which items were read, not in the order the
        // items are returned.
        let second = source.poll(&PollScope::default()).unwrap();
        let tenth = second
            .items
            .iter()
            .find(|item| item.handle.ends_with("#10"))
            .unwrap();
        assert_eq!(tenth.review_state, "approved");
        assert!(!tenth.check_state.is_empty());
        let ninth = second
            .items
            .iter()
            .find(|item| item.handle.ends_with("#9"))
            .unwrap();
        assert!(!ninth.review_state.is_empty());
        assert!(ninth.check_state.is_empty());
        assert_eq!(detail(&http.bearer_gets()), 40);
    }

    #[test]
    fn poll_bounds_enrichment_on_alternating_failures() {
        // Alternating failures never trip the consecutive-failure
        // budget — every success resets it — so only the shared
        // page budget stops the enrichment: the reviews read fails
        // and the check-runs read succeeds for every item, yet the
        // poll still stops after twenty pages with the tail unread.
        let count = 12u64;
        let mut http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            &many_pulls_with_heads_json(count),
        );
        for n in 1..=count {
            http = http.with(
                &check_runs_url("geckonia", "freshcrab", &format!("head{n}")),
                success_check_runs_json(),
            );
        }
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 12);
        let gets = http.bearer_gets();
        let detail: Vec<&str> = gets
            .iter()
            .map(String::as_str)
            .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
            .collect();
        assert_eq!(detail.len(), 20);
        for item in page.items.iter().take(10) {
            assert!(item.review_state.is_empty());
            assert!(!item.check_state.is_empty());
        }
        for item in page.items.iter().skip(10) {
            assert!(item.review_state.is_empty());
            assert!(item.check_state.is_empty());
        }
    }

    #[test]
    fn poll_denies_only_the_forbidden_endpoint() {
        // A 403 on a detail read denies only that endpoint: a
        // token that cannot read reviews can still read check
        // runs, so the check reads continue even after the review
        // read is forbidden. A confirmed throttle is a rate limit,
        // not a forbidden — it still stops all enrichment (see
        // `poll_stops_enrichment_on_rate_limit`) — and a credential
        // rejection stops all enrichment too (see
        // `poll_stops_enrichment_on_credential_rejection`): only
        // a forbidden is endpoint-specific by construction.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with_status(&reviews_url("geckonia", "freshcrab", 12), 403, "forbidden")
            .with(
                &check_runs_url("geckonia", "freshcrab", "aaa1111"),
                success_check_runs_json(),
            )
            .with(
                &check_runs_url("geckonia", "freshcrab", "bbb2222"),
                success_check_runs_json(),
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.items.iter().all(|item| item.review_state.is_empty()));
        assert!(page.items.iter().all(|item| !item.check_state.is_empty()));
        let gets = http.bearer_gets();
        let detail: Vec<&str> = gets
            .iter()
            .map(String::as_str)
            .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
            .collect();
        assert_eq!(
            detail,
            vec![
                reviews_url("geckonia", "freshcrab", 12).as_str(),
                check_runs_url("geckonia", "freshcrab", "aaa1111").as_str(),
                check_runs_url("geckonia", "freshcrab", "bbb2222").as_str(),
            ]
        );
    }

    #[test]
    fn poll_carries_check_app_identity() {
        // Same-name runs from two publishers ride as two entries
        // with their apps, and the older failure still fails the
        // aggregate.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &check_runs_url("geckonia", "freshcrab", "aaa1111"),
                check_runs_two_apps_json(),
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        let item = &page.items[0];
        assert_eq!(item.head, "aaa1111");
        assert_eq!(item.check_state, "failed");
        assert_eq!(item.check_sha, "aaa1111");
        assert_eq!(item.checks.len(), 2);
        assert_eq!(item.checks[0].name, "ci");
        assert_eq!(item.checks[0].app, "github-actions");
        assert_eq!(item.checks[0].state, "failure");
        assert_eq!(item.checks[1].app, "other-ci");
        assert_eq!(item.checks[1].state, "success");
    }

    #[test]
    fn fetch_reviews_pages_through_full_pages() {
        let (first, second) = paged_reviews();
        let http = FakeHttpClient::new()
            .with(&reviews_url("geckonia", "freshcrab", 12), &first)
            .with(&reviews_url_page("geckonia", "freshcrab", 12, 2), &second);
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let reviews = source
            .fetch_reviews(TOKEN, "geckonia", "freshcrab", 12, &mut pages)
            .unwrap();
        assert_eq!(reviews.len(), 101);
        assert_eq!(pages, 2);
        assert!(
            http.bearer_gets()
                .contains(&reviews_url_page("geckonia", "freshcrab", 12, 2))
        );
        let (state, entries) = GitHubSource::collapse_reviews(&reviews, &[], &[], "aaa1111");
        assert_eq!(state, "changes_requested");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].reviewer, "alice");
        assert_eq!(entries[0].state, "changes_requested");
        assert_eq!(entries[0].commit_id.as_deref(), Some("aaa1111"));
    }

    #[test]
    fn fetch_reviews_reports_repeated_review_id() {
        // Page two repeats the boundary review instead of
        // returning the next one: the repeated id proves the
        // pages overlap, so the read fails instead of collapsing
        // a history that is missing a review as the latest state.
        let first = many_reviews_json(100);
        let second = r#"[{"user": {"login": "alice"}, "state": "CHANGES_REQUESTED", "submitted_at": "2026-12-16T10:00:00Z", "id": 100, "commit_id": "aaa1111"}]"#;
        let http = FakeHttpClient::new()
            .with(&reviews_url("geckonia", "freshcrab", 12), &first)
            .with(&reviews_url_page("geckonia", "freshcrab", 12, 2), second);
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_reviews(TOKEN, "geckonia", "freshcrab", 12, &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert!(error.to_string().contains("repeated a review"));
        assert_eq!(pages, 2);
    }

    #[test]
    fn fetch_reviews_reports_idless_review_row() {
        // A row without an id cannot be checked for a repeat, so
        // the read reports truncated instead of collapsing a
        // history it cannot prove complete.
        let body = r#"[{"user": {"login": "alice"}, "state": "APPROVED", "submitted_at": "2026-12-16T09:00:00Z", "commit_id": "aaa1111"}]"#;
        let http = FakeHttpClient::new().with(&reviews_url("geckonia", "freshcrab", 12), body);
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_reviews(TOKEN, "geckonia", "freshcrab", 12, &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert!(error.to_string().contains("truncated"));
        assert_eq!(pages, 1);
    }

    #[test]
    fn fetch_reviews_parses_null_user_rows() {
        // A review by a deleted user (`"user": null`) is not a
        // malformed row: the fetch must parse the page instead
        // of reporting it truncated.
        let body = r#"[
            {"user": null, "state": "COMMENTED", "submitted_at": "2026-12-16T09:00:00Z", "id": 1, "commit_id": "aaa1111"},
            {"user": {"login": "alice"}, "state": "APPROVED", "submitted_at": "2026-12-16T09:00:00Z", "id": 2, "commit_id": "aaa1111"}
        ]"#;
        let http = FakeHttpClient::new().with(&reviews_url("geckonia", "freshcrab", 12), body);
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let reviews = source
            .fetch_reviews(TOKEN, "geckonia", "freshcrab", 12, &mut pages)
            .unwrap();
        assert_eq!(reviews.len(), 2);
        assert!(reviews[0].user.is_none());
        assert_eq!(reviews[1].user.as_ref().unwrap().login, "alice");
    }

    #[test]
    fn fetch_reviews_parses_loginless_user_rows() {
        // A review whose user object carries no login
        // (`"user": {}`) is not a malformed row either: the
        // fetch must parse the page instead of reporting it
        // truncated, and the collapse skips it like a null user.
        let body = r#"[
            {"user": {}, "state": "CHANGES_REQUESTED", "submitted_at": "2026-12-16T09:00:00Z", "id": 1, "commit_id": "aaa1111"},
            {"user": {"login": "alice"}, "state": "APPROVED", "submitted_at": "2026-12-16T09:00:00Z", "id": 2, "commit_id": "aaa1111"}
        ]"#;
        let http = FakeHttpClient::new().with(&reviews_url("geckonia", "freshcrab", 12), body);
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let reviews = source
            .fetch_reviews(TOKEN, "geckonia", "freshcrab", 12, &mut pages)
            .unwrap();
        assert_eq!(reviews.len(), 2);
        assert!(reviews[0].user.as_ref().unwrap().login.is_empty());
        assert_eq!(reviews[1].user.as_ref().unwrap().login, "alice");
    }

    #[test]
    fn collapse_reviews_skips_null_user_rows_without_discarding_the_page() {
        // A review by a deleted user carries `"user": null`: it
        // has no reviewer to attribute a verdict to, so the
        // collapse skips it — but the page still collapses,
        // including a later dismissal by a named reviewer. A
        // null-user approval must not be retained as anyone's
        // approval.
        let reviews = vec![
            review_at("alice", "APPROVED", "aaa1111"),
            GitHubReview {
                user: None,
                state: "COMMENTED".to_string(),
                submitted_at: Some("2026-12-16T09:00:00Z".to_string()),
                id: Some(2),
                commit_id: Some("aaa1111".to_string()),
                body: None,
            },
            GitHubReview {
                user: None,
                state: "APPROVED".to_string(),
                submitted_at: Some("2026-12-16T09:30:00Z".to_string()),
                id: Some(3),
                commit_id: Some("aaa1111".to_string()),
                body: None,
            },
            review_at("alice", "DISMISSED", "aaa1111"),
        ];
        let (state, entries) = GitHubSource::collapse_reviews(&reviews, &[], &[], "aaa1111");
        assert_eq!(state, "none");
        assert!(entries.is_empty());
    }

    #[test]
    fn collapse_reviews_keeps_named_verdicts_beside_null_user_rows() {
        // The same skip, with a standing verdict: a null-user
        // row beside a named changes request leaves the named
        // verdict — and only the named verdict — in place.
        let reviews = vec![
            GitHubReview {
                user: None,
                state: "APPROVED".to_string(),
                submitted_at: Some("2026-12-16T09:00:00Z".to_string()),
                id: Some(1),
                commit_id: Some("aaa1111".to_string()),
                body: None,
            },
            review_at("alice", "CHANGES_REQUESTED", "aaa1111"),
        ];
        let (state, entries) = GitHubSource::collapse_reviews(&reviews, &[], &[], "aaa1111");
        assert_eq!(state, "changes_requested");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].reviewer, "alice");
        assert_eq!(entries[0].state, "changes_requested");
    }

    #[test]
    fn collapse_reviews_skips_loginless_user_rows() {
        // The same skip for a present-but-loginless user: a
        // `"user": {}` changes request beside a named approval
        // contributes no verdict of its own, so the approval
        // stands — and a loginless dismissal must not clear
        // the named reviewer's verdict.
        let reviews = vec![
            GitHubReview {
                user: Some(GitHubUser {
                    login: String::new(),
                }),
                state: "CHANGES_REQUESTED".to_string(),
                submitted_at: Some("2026-12-16T09:00:00Z".to_string()),
                id: Some(1),
                commit_id: Some("aaa1111".to_string()),
                body: None,
            },
            review_at("alice", "APPROVED", "aaa1111"),
        ];
        let (state, entries) = GitHubSource::collapse_reviews(&reviews, &[], &[], "aaa1111");
        assert_eq!(state, "approved");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].reviewer, "alice");
        assert_eq!(entries[0].state, "approved");
        let reviews = vec![
            review_at("alice", "APPROVED", "aaa1111"),
            GitHubReview {
                user: Some(GitHubUser {
                    login: String::new(),
                }),
                state: "DISMISSED".to_string(),
                submitted_at: Some("2026-12-16T09:30:00Z".to_string()),
                id: Some(3),
                commit_id: Some("aaa1111".to_string()),
                body: None,
            },
        ];
        let (state, entries) = GitHubSource::collapse_reviews(&reviews, &[], &[], "aaa1111");
        assert_eq!(state, "approved");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].reviewer, "alice");
    }

    #[test]
    fn fetch_reviews_reports_truncated_after_page_cap() {
        // Three full pages and still no short page: the tail may
        // hold a newer verdict, so the read fails instead of
        // collapsing a prefix as the latest state.
        let http = FakeHttpClient::new()
            .with(
                &reviews_url("geckonia", "freshcrab", 12),
                &many_reviews_json(100),
            )
            .with(
                &reviews_url_page("geckonia", "freshcrab", 12, 2),
                &many_reviews_json_from(101, 100),
            )
            .with(
                &reviews_url_page("geckonia", "freshcrab", 12, 3),
                &many_reviews_json_from(201, 100),
            );
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_reviews(TOKEN, "geckonia", "freshcrab", 12, &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert_eq!(pages, 3);
    }

    #[test]
    fn collapse_check_runs_failure_dominates() {
        let runs = vec![
            check_run(1, "ci", "completed", Some("success")),
            check_run(2, "clippy", "completed", Some("failure")),
            check_run(3, "fmt", "in_progress", None),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "failed");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].state, "failure");
        assert_eq!(entries[2].state, "pending");
    }

    #[test]
    fn collapse_check_runs_pending_beats_success() {
        let runs = vec![
            check_run(1, "ci", "completed", Some("success")),
            check_run(2, "fmt", "queued", None),
        ];
        let (state, _) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "pending");
    }

    #[test]
    fn collapse_check_runs_neutral_and_skipped_do_not_mask_failure() {
        // Neutral and skipped runs neither fail the aggregate nor
        // hide a failure from it.
        let runs = vec![
            check_run(1, "clippy", "completed", Some("failure")),
            check_run(2, "docs", "completed", Some("neutral")),
            check_run(3, "skip-me", "completed", Some("skipped")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "failed");
        assert_eq!(entries.len(), 3);
        // All neutral or skipped: no check verdict, not a pass.
        let runs = vec![
            check_run(1, "docs", "completed", Some("neutral")),
            check_run(2, "skip-me", "completed", Some("skipped")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "none");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].state, "neutral");
        assert_eq!(entries[1].state, "skipped");
    }

    #[test]
    fn collapse_check_runs_latest_run_per_name_wins() {
        // The greatest run id is the newest run whatever order the
        // pages arrived in: both orders collapse the same way.
        // The runs share one publisher and one suite: two runs
        // with no app are two unknown publishers and never
        // collapse (see `collapse_check_runs_unknown_publishers_both_kept`).
        let newer_first = vec![
            check_run_app_suite(6, "ci", "github-actions", 900, "completed", Some("success")),
            check_run_app_suite(1, "ci", "github-actions", 900, "completed", Some("failure")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&newer_first);
        assert_eq!(state, "success");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].state, "success");
        assert_eq!(entries[0].event_id, Some(6));
        let older_first = vec![
            check_run_app_suite(1, "ci", "github-actions", 900, "completed", Some("failure")),
            check_run_app_suite(6, "ci", "github-actions", 900, "completed", Some("success")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&older_first);
        assert_eq!(state, "success");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event_id, Some(6));
    }

    #[test]
    fn collapse_check_runs_empty_is_none() {
        let (state, entries) = GitHubSource::collapse_check_runs(&[]);
        assert_eq!(state, "none");
        assert!(entries.is_empty());
    }

    #[test]
    fn collapse_check_runs_stale_and_missing_conclusion() {
        // A stale conclusion is neither a pass nor a fail, like a
        // neutral one; a completed run with no conclusion at all
        // reads pending — the server gave no verdict, so none is
        // invented.
        let runs = vec![
            check_run(1, "ci", "completed", Some("stale")),
            check_run(2, "other", "completed", None),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "pending");
        assert_eq!(entries[0].state, "neutral");
        assert_eq!(entries[1].state, "pending");
    }

    #[test]
    fn collapse_check_runs_same_name_different_app_both_kept() {
        // A newer same-name run from another app never hides an
        // older failure: the two are different checks, so both
        // stay and the failure fails the aggregate.
        let runs = vec![
            check_run_app_suite(1, "ci", "github-actions", 900, "completed", Some("failure")),
            check_run_app(6, "ci", Some("other-ci"), "completed", Some("success")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "failed");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "ci");
        assert_eq!(entries[0].app, "github-actions");
        assert_eq!(entries[0].state, "failure");
        assert_eq!(entries[1].app, "other-ci");
        assert_eq!(entries[1].state, "success");
    }

    #[test]
    fn collapse_check_runs_unknown_publishers_both_kept() {
        // Two runs with no publishing app are two unknown
        // publishers, not one: the newer success must not hide
        // the older failure by collapsing on the empty slug.
        let runs = vec![
            check_run(1, "ci", "completed", Some("failure")),
            check_run(6, "ci", "completed", Some("success")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "failed");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].state, "failure");
        assert_eq!(entries[1].state, "success");
    }

    #[test]
    fn collapse_check_runs_same_app_latest_run_wins() {
        // The same name from the same app is one check: the
        // newest run replaces the older one.
        let runs = vec![
            check_run_app_suite(1, "ci", "github-actions", 900, "completed", Some("failure")),
            check_run_app_suite(6, "ci", "github-actions", 900, "completed", Some("success")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "success");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].app, "github-actions");
        assert_eq!(entries[0].state, "success");
        assert_eq!(entries[0].event_id, Some(6));
    }

    #[test]
    fn collapse_check_runs_app_id_keys_publisher_across_slug_rename() {
        // The stable app id keys the publisher, not the slug: an
        // app that renamed its slug is still one publisher, so the
        // newest run replaces the older one instead of leaving a
        // stale failure beside the new success.
        let runs = vec![
            check_run_app_id_suite(1, "ci", 5, "old-slug", 900, "completed", Some("failure")),
            check_run_app_id_suite(6, "ci", 5, "new-slug", 900, "completed", Some("success")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "success");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].app, "new-slug");
        assert_eq!(entries[0].state, "success");
        assert_eq!(entries[0].event_id, Some(6));
    }

    #[test]
    fn collapse_check_runs_startup_failure_is_failure() {
        // A run that failed to start failed: it never reads
        // neutral, and it fails the aggregate beside a pass.
        let runs = vec![
            check_run(1, "ci", "completed", Some("startup_failure")),
            check_run(2, "fmt", "completed", Some("success")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "failed");
        assert_eq!(entries[0].state, "failure");
    }

    #[test]
    fn collapse_check_runs_unknown_conclusion_is_pending() {
        // A conclusion the code does not know is a verdict it
        // cannot interpret: it reads pending, never green, and
        // it holds a pass back from green.
        let runs = vec![check_run(1, "ci", "completed", Some("mystery"))];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "pending");
        assert_eq!(entries[0].state, "pending");
        let runs = vec![
            check_run(1, "ci", "completed", Some("mystery")),
            check_run(2, "fmt", "completed", Some("success")),
        ];
        let (state, _) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "pending");
    }

    #[test]
    fn fetch_check_runs_pages_through_full_pages() {
        let (first, second) = paged_check_runs();
        let http = FakeHttpClient::new()
            .with(&check_runs_url("geckonia", "freshcrab", "aaa1111"), &first)
            .with(
                &check_runs_url_page("geckonia", "freshcrab", "aaa1111", 2),
                &second,
            );
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let runs = source
            .fetch_check_runs(TOKEN, "geckonia", "freshcrab", "aaa1111", &mut pages)
            .unwrap();
        assert_eq!(runs.len(), 101);
        assert_eq!(pages, 2);
        assert!(http.bearer_gets().contains(&check_runs_url_page(
            "geckonia",
            "freshcrab",
            "aaa1111",
            2
        )));
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "failed");
        assert_eq!(entries.len(), 101);
        assert_eq!(entries[100].name, "ci");
        assert_eq!(entries[100].state, "failure");
    }

    #[test]
    fn fetch_check_runs_reports_repeated_run_id() {
        // Total 101 with 100 successes on page one, then page two
        // repeating the boundary success instead of returning the
        // failed check: the count still reaches 101, but the
        // repeated id proves the pages overlap — the read fails
        // instead of collapsing the repeated success as complete.
        let first = many_check_runs_json_total(100, 101);
        let second = r#"{"total_count": 101, "check_runs": [{"id": 100, "name": "run100", "status": "completed", "conclusion": "success", "completed_at": "2026-12-16T09:00:00Z"}]}"#;
        let http = FakeHttpClient::new()
            .with(&check_runs_url("geckonia", "freshcrab", "aaa1111"), &first)
            .with(
                &check_runs_url_page("geckonia", "freshcrab", "aaa1111", 2),
                second,
            );
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_check_runs(TOKEN, "geckonia", "freshcrab", "aaa1111", &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert!(error.to_string().contains("repeated a run"));
        assert_eq!(pages, 2);
    }

    #[test]
    fn fetch_check_runs_reports_changed_total() {
        // Total 101 with 100 successes on page one, then page two
        // advertising 102 while returning one row: the count still
        // reaches 101, but the query moved while paging — the read
        // fails instead of trusting rows against a stale total.
        let first = many_check_runs_json_total(100, 101);
        let second = r#"{"total_count": 102, "check_runs": [{"id": 101, "name": "ci", "status": "completed", "conclusion": "failure", "completed_at": "2026-12-16T10:00:00Z"}]}"#;
        let http = FakeHttpClient::new()
            .with(&check_runs_url("geckonia", "freshcrab", "aaa1111"), &first)
            .with(
                &check_runs_url_page("geckonia", "freshcrab", "aaa1111", 2),
                second,
            );
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_check_runs(TOKEN, "geckonia", "freshcrab", "aaa1111", &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert!(error.to_string().contains("total changed"));
        assert_eq!(pages, 2);
    }

    #[test]
    fn fetch_check_runs_reports_grown_when_set_exceeds_total_at_page_cap() {
        // Three full pages advertising a total of 100 while
        // delivering 300 distinct runs: the collected set
        // exceeds the advertised total, so the read reports the
        // response as grown, not truncated. Each page carries
        // its own id range, so the read reaches the cap instead
        // of failing on a repeated run.
        let http = FakeHttpClient::new()
            .with(
                &check_runs_url("geckonia", "freshcrab", "aaa1111"),
                &many_check_runs_json_total_from(1, 100, 100),
            )
            .with(
                &check_runs_url_page("geckonia", "freshcrab", "aaa1111", 2),
                &many_check_runs_json_total_from(101, 100, 100),
            )
            .with(
                &check_runs_url_page("geckonia", "freshcrab", "aaa1111", 3),
                &many_check_runs_json_total_from(201, 100, 100),
            );
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_check_runs(TOKEN, "geckonia", "freshcrab", "aaa1111", &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert!(error.to_string().contains("grew during collection"));
        assert_eq!(pages, 3);
    }

    #[test]
    fn fetch_check_runs_accepts_complete_set_at_page_cap() {
        // Exactly 300 distinct runs with a stable total of 300:
        // three full pages is the whole advertised set, not a
        // prefix — the read succeeds instead of reporting the
        // last full page as truncated.
        let http = FakeHttpClient::new()
            .with(
                &check_runs_url("geckonia", "freshcrab", "aaa1111"),
                &many_check_runs_json_total_from(1, 100, 300),
            )
            .with(
                &check_runs_url_page("geckonia", "freshcrab", "aaa1111", 2),
                &many_check_runs_json_total_from(101, 100, 300),
            )
            .with(
                &check_runs_url_page("geckonia", "freshcrab", "aaa1111", 3),
                &many_check_runs_json_total_from(201, 100, 300),
            );
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let runs = source
            .fetch_check_runs(TOKEN, "geckonia", "freshcrab", "aaa1111", &mut pages)
            .unwrap();
        assert_eq!(runs.len(), 300);
        assert_eq!(pages, 3);
    }

    #[test]
    fn fetch_check_runs_reports_truncated_when_set_incomplete_at_page_cap() {
        // Three full pages but a total of 301: the advertised set
        // is one run short, so the read still fails instead of
        // collapsing a prefix as the latest state.
        let http = FakeHttpClient::new()
            .with(
                &check_runs_url("geckonia", "freshcrab", "aaa1111"),
                &many_check_runs_json_total_from(1, 100, 301),
            )
            .with(
                &check_runs_url_page("geckonia", "freshcrab", "aaa1111", 2),
                &many_check_runs_json_total_from(101, 100, 301),
            )
            .with(
                &check_runs_url_page("geckonia", "freshcrab", "aaa1111", 3),
                &many_check_runs_json_total_from(201, 100, 301),
            );
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_check_runs(TOKEN, "geckonia", "freshcrab", "aaa1111", &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert!(error.to_string().contains("truncated"));
        assert_eq!(pages, 3);
    }

    #[test]
    fn fetch_check_runs_reports_truncated_on_malformed_row() {
        // A run without a name is a malformed row: the history is
        // a prefix, so the read fails instead of collapsing a
        // partial history as the latest state.
        let body = r#"{"total_count": 2, "check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}, {"id": 2, "status": "completed", "conclusion": "success"}]}"#;
        let http =
            FakeHttpClient::new().with(&check_runs_url("geckonia", "freshcrab", "aaa1111"), body);
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_check_runs(TOKEN, "geckonia", "freshcrab", "aaa1111", &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert_eq!(pages, 1);
    }

    #[test]
    fn poll_stops_enrichment_on_credential_rejection() {
        let _ = crate::error::take_auth_rejection();
        // A 401 on a detail read is a dead token, so enrichment
        // stops at once like a rate limit: the check-runs read for
        // the same item and every read for the next item never run
        // — and no per-repo denial is recorded for it.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with_status(
                &reviews_url("geckonia", "freshcrab", 12),
                401,
                "unauthorized",
            );
        let source = new_source(&http, &["geckonia/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.items.iter().all(|item| item.review_state.is_empty()));
        assert!(page.items.iter().all(|item| item.check_state.is_empty()));
        let gets = http.bearer_gets();
        let detail: Vec<&str> = gets
            .iter()
            .map(String::as_str)
            .filter(|url| url.contains("/reviews") || url.contains("/check-runs"))
            .collect();
        assert_eq!(
            detail,
            vec![reviews_url("geckonia", "freshcrab", 12).as_str()]
        );
        // The swallowed rejection is noted for the daemon's
        // breaker: a poll Ok must not read as credentials fine.
        assert!(
            crate::error::take_auth_rejection().is_some(),
            "enrichment auth rejection must be noted"
        );
    }

    #[test]
    fn poll_list_forbidden_is_loud() {
        // A 403 on the list fetch escapes the poll as Forbidden:
        // the registry reads it loud, like an auth rejection, and
        // the error carries neither the token nor the request URL.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                403,
                "forbidden",
            );
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Forbidden(_)));
        let text = err.to_string();
        assert_eq!(text, "source forbidden: github request forbidden");
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("api.github.com"));
    }

    #[test]
    fn fetch_check_runs_short_total_is_truncated() {
        // A response advertising two checks but returning only one
        // success is not complete: the collapse must never read a
        // partial history as the latest state.
        let body = r#"{"total_count": 2, "check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}"#;
        let http =
            FakeHttpClient::new().with(&check_runs_url("geckonia", "freshcrab", "aaa1111"), body);
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_check_runs(TOKEN, "geckonia", "freshcrab", "aaa1111", &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert_eq!(pages, 1);
    }

    #[test]
    fn fetch_check_runs_missing_total_is_wrong_response() {
        // No advertised total means the response shape is wrong:
        // completeness cannot be verified, so the read fails
        // instead of trusting the partial list.
        let body = r#"{"check_runs": [{"id": 1, "name": "ci", "status": "completed", "conclusion": "success"}]}"#;
        let http =
            FakeHttpClient::new().with(&check_runs_url("geckonia", "freshcrab", "aaa1111"), body);
        let source = new_source(&http, &repos());
        let mut pages = 0;
        let error = source
            .fetch_check_runs(TOKEN, "geckonia", "freshcrab", "aaa1111", &mut pages)
            .unwrap_err();
        assert!(matches!(error, SourceError::WrongResponse(_)));
        assert_eq!(pages, 1);
    }

    #[test]
    fn collapse_check_runs_same_name_different_suites_both_kept() {
        // Two workflows on one SHA using the same job name and the
        // same app are different checks: the failure in one suite
        // must survive the success in the other, whatever the ids.
        let runs = vec![
            check_run_app_suite(1, "ci", "github-actions", 900, "completed", Some("failure")),
            check_run_app_suite(6, "ci", "github-actions", 901, "completed", Some("success")),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "failed");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].state, "failure");
        assert_eq!(entries[1].state, "success");
    }

    #[test]
    fn collapse_check_runs_suite_less_runs_never_collapse() {
        // Runs without a suite carry no identity to collapse on:
        // same name, same app, no suite — both stay, so the older
        // failure still fails the aggregate instead of being
        // hidden by a newer success the code cannot prove is the
        // same check.
        let runs = vec![
            check_run_app(
                1,
                "ci",
                Some("github-actions"),
                "completed",
                Some("failure"),
            ),
            check_run_app(
                6,
                "ci",
                Some("github-actions"),
                "completed",
                Some("success"),
            ),
        ];
        let (state, entries) = GitHubSource::collapse_check_runs(&runs);
        assert_eq!(state, "failed");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].state, "failure");
        assert_eq!(entries[1].state, "success");
    }

    #[test]
    fn poll_reports_truncated_when_a_repo_entry_is_malformed() {
        // A malformed entry is never read, so the list omits its
        // items and reports truncated the same way a 404 does.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(
            &http,
            &["geckonia/freshcrab".to_string(), "not-a-repo".to_string()],
        );
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
    }

    #[test]
    fn malformed_entries_do_not_eat_the_in_scope_page_budget() {
        // Malformed entries make no request and cannot be
        // scope-checked, so they reserve no share and spend no
        // page: more malformed entries than the whole budget,
        // ahead of the in-scope repos, must not starve them.
        // The poll still reports truncated (the malformed
        // entries were never read).
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let mut repos: Vec<String> = (0..MAX_POLL_PAGES + 5)
            .map(|index| format!("not-a-repo-{index}"))
            .collect();
        repos.push("geckonia/freshcrab".to_string());
        let source = new_source(&http, &repos);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
    }

    #[test]
    fn normalize_host_trims_and_strips_scheme_and_slash() {
        assert_eq!(ForgeKind::GitHub.normalize_host(""), "github.com");
        assert_eq!(ForgeKind::GitHub.normalize_host("github"), "github.com");
        assert_eq!(ForgeKind::GitHub.normalize_host("github.com"), "github.com");
        assert_eq!(
            ForgeKind::GitHub.normalize_host("github.com/"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("github.com/api/v3"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("github.com//api/v3"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("github.com//api/v3//"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("https://github.com"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("https://github.com/"),
            "github.com"
        );
        // A case-variant scheme strips the same way: the label
        // reaches the cloud host instead of surviving with its
        // scheme and being rejected as an `http://` label.
        assert_eq!(
            ForgeKind::GitHub.normalize_host("Https://github.com"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("HTTPS://GITHUB.COM"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("Https://API.GITHUB.COM/"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("Http://github.com"),
            "http://github.com"
        );
        // An `http://` label is never silently upgraded: it keeps
        // its scheme, and the poll guard rejects it explicitly.
        assert_eq!(
            ForgeKind::GitHub.normalize_host("http://github.com"),
            "http://github.com"
        );
        // Host names are case-insensitive: a differently-cased
        // cloud label is the cloud host, not an Enterprise host.
        assert_eq!(ForgeKind::GitHub.normalize_host("GitHub.COM"), "github.com");
        assert_eq!(
            ForgeKind::GitHub.normalize_host("GHE.EXAMPLE.COM"),
            "ghe.example.com"
        );
        // The cloud API host is the cloud host.
        assert_eq!(
            ForgeKind::GitHub.normalize_host("api.github.com"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("API.GITHUB.COM"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("https://API.GITHUB.COM/"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("GITHUB.COM/API/V3"),
            "github.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("ghe.example.com/"),
            "ghe.example.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("https://ghe.example.com/api/v3"),
            "ghe.example.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("https://ghe.example.com/api/v3/"),
            "ghe.example.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("https://ghe.example.com//api/v3"),
            "ghe.example.com"
        );
        assert_eq!(
            ForgeKind::GitHub.normalize_host("  ghe.example.com  "),
            "ghe.example.com"
        );
        // A host that is not the default never silently resolves
        // to it: it stays verbatim and fails loudly downstream.
        assert_eq!(ForgeKind::GitHub.normalize_host("not-a-host"), "not-a-host");
    }

    #[test]
    fn respelled_host_builds_the_same_base_url() {
        // `github:github.com/` is the same host as `github`, and
        // builds the cloud base, never a doubled-slash URL.
        let http = FakeHttpClient::new();
        let source = GitHubSource::new(&http, "github.com/", &repos(), Some(TOKEN.to_string()));
        assert_eq!(source.api_base(), "https://api.github.com");
        assert_eq!(source.describe().instance, "github.com");
        let enterprise = GitHubSource::new(
            &http,
            "https://ghe.example.com/api/v3/",
            &repos(),
            Some(TOKEN.to_string()),
        );
        assert_eq!(enterprise.api_base(), "https://ghe.example.com/api/v3");
        // A doubled slash before the API suffix reduces to the same
        // host and the same base, never a doubled-slash URL.
        let doubled = GitHubSource::new(
            &http,
            "https://ghe.example.com//api/v3",
            &repos(),
            Some(TOKEN.to_string()),
        );
        assert_eq!(doubled.api_base(), "https://ghe.example.com/api/v3");
        assert_eq!(doubled.describe().instance, "ghe.example.com");
        let cloud = GitHubSource::new(
            &http,
            "github.com//api/v3",
            &repos(),
            Some(TOKEN.to_string()),
        );
        assert_eq!(cloud.api_base(), "https://api.github.com");
        assert_eq!(cloud.describe().instance, "github.com");
        // The cloud API host is the cloud host: it builds the
        // cloud base and keys the cloud instance.
        let api = GitHubSource::new(&http, "API.GITHUB.COM", &repos(), Some(TOKEN.to_string()));
        assert_eq!(api.api_base(), "https://api.github.com");
        assert_eq!(api.describe().instance, "github.com");
    }
    #[test]
    fn http_host_label_is_rejected_not_upgraded() {
        // An `http://` label is rejected explicitly: the poll fails
        // before any request, so no bearer token goes out over
        // plain http — and no request is made at all.
        let http = FakeHttpClient::new();
        let source = GitHubSource::new(
            &http,
            "http://ghe.example.com",
            &repos(),
            Some(TOKEN.to_string()),
        );
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "source down: github host label carries an http:// scheme; use the bare host (https only)"
        );
        assert!(http.bearer_gets().is_empty());
    }

    #[test]
    fn userinfo_host_label_is_rejected_without_a_request() {
        // A `user@` label would send the bearer token to the host
        // after the `@`: the poll fails before any request, so no
        // bearer token goes out to a host the label only pretends
        // to name — and no request is made at all. A path in the
        // label is the same misrouting (wrong path, token stays on
        // the right host) and fails the same way.
        let http = FakeHttpClient::new();
        for host in [
            "api.github.com@evil.example",
            "ghe.example.com/evil",
            "ghe.example.com\\evil",
        ] {
            let source = GitHubSource::new(&http, host, &repos(), Some(TOKEN.to_string()));
            let err = source.poll(&PollScope::default()).unwrap_err();
            assert_eq!(
                err.to_string(),
                "source down: github host label must be a bare host (no userinfo, path, or backslash)"
            );
            assert!(http.bearer_gets().is_empty());
        }
    }

    #[test]
    fn team_membership_rejects_malformed_host_without_a_request() {
        // The poll guard is not the only authenticated entry: a
        // directly constructed source can ask for a team membership
        // without polling, so the same bare-host validation runs
        // before the membership read — no bearer <redacted> goes out
        // to a host the label only pretends to name, and no request
        // is made at all.
        let http = FakeHttpClient::new();
        for host in [
            "http://ghe.example.com",
            "api.github.com@evil.example",
            "ghe.example.com/evil",
            "ghe.example.com\\evil",
        ] {
            let source = GitHubSource::new(&http, host, &repos(), Some(TOKEN.to_string()));
            let err = source
                .is_team_member("geckonia", "reviewers", "octocat")
                .unwrap_err();
            assert!(
                err.to_string()
                    .starts_with("source down: github host label"),
                "malformed host {host:?} must fail the bare-host guard, got {err}"
            );
            assert!(http.bearer_gets().is_empty());
        }
    }

    #[test]
    fn identity_read_once_per_cycle() {
        // The identity is cached on the source: a second poll on
        // the same source re-reads the repos, not the identity.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(&http, &repos()[..1]);
        source.poll(&PollScope::default()).unwrap();
        source.poll(&PollScope::default()).unwrap();
        assert_eq!(
            http.bearer_gets()
                .iter()
                .filter(|url| url.as_str() == user_url())
                .count(),
            1
        );
    }

    #[test]
    fn no_token_is_not_configured() {
        let http = FakeHttpClient::new();
        let no_token = GitHubSource::new(&http, "github.com", &repos(), None);
        assert!(!no_token.is_configured());
        assert!(matches!(
            no_token.health(),
            SourceHealth::NotConfigured { .. }
        ));
        assert!(matches!(
            no_token.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
        let empty_token = GitHubSource::new(&http, "github.com", &repos(), Some("   ".to_string()));
        assert!(!empty_token.is_configured());
        assert!(matches!(
            empty_token.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
    }

    #[test]
    fn padded_token_is_stored_trimmed() {
        // A pasted token with surrounding whitespace is the token,
        // not a rejection: it configures the source, while a
        // blank-only token still reads unconfigured. The stored
        // value is trimmed (the fake never records tokens, by
        // design, so the trim itself is by construction).
        let http = FakeHttpClient::new();
        let padded = GitHubSource::new(
            &http,
            "github.com",
            &repos(),
            Some("  tok-secret  ".to_string()),
        );
        assert!(padded.is_configured());
        let blank = GitHubSource::new(&http, "github.com", &repos(), Some("   ".to_string()));
        assert!(!blank.is_configured());
    }

    #[test]
    fn no_repos_is_not_configured() {
        // A GitHub entry with no repos polls nothing.
        let http = FakeHttpClient::new().with(&user_url(), user_json());
        let source = new_source(&http, &[]);
        assert!(!source.is_configured());
        assert!(matches!(
            source.health(),
            SourceHealth::NotConfigured { .. }
        ));
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
        // The identity was never read: an unconfigured source
        // makes no request at all.
        assert!(http.bearer_gets().is_empty());
    }

    #[test]
    fn repo_404_skipped_with_named_warning() {
        // One bad repo must not blind the others: the 404 repo is
        // skipped and the poll still returns the other repo's
        // items. The skipped repo makes the list incomplete, so
        // the poll reports truncated and the sweep never treats
        // it as a complete list.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                404,
                "not found",
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "github:github.com:geckonia/geectl#12");
        assert!(
            page.items
                .iter()
                .all(|item| item.target == "geckonia/geectl")
        );
    }

    #[test]
    fn auth_rejection_and_forbidden_with_fixed_string() {
        // A rejected token fails the poll with a fixed string: the
        // error carries neither the token nor the request URL. The
        // rejection surfaces at the list fetch: the identity read
        // is best-effort, so a 401 there alone never fails the poll.
        let http = FakeHttpClient::new()
            .with_status(&user_url(), 401, "unauthorized")
            .with_status(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                401,
                "unauthorized",
            );
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::AuthRejected(_)));
        let text = err.to_string();
        assert_eq!(text, "source auth rejected: github token rejected");
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("api.github.com"));
        // A 403 on the list is a forbidden, not a rejection:
        // the credentials are fine, the repo is not accessible.
        // The fixed string still carries neither the token nor
        // the request URL.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                403,
                "forbidden",
            );
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Forbidden(_)));
        assert_eq!(
            err.to_string(),
            "source forbidden: github request forbidden"
        );
        assert!(!err.to_string().contains(TOKEN));
    }

    #[test]
    fn identity_404_does_not_fail_the_poll() {
        // A 404 on the identity read is an endpoint failure, not
        // a rejected token — and it never fails the poll: the poll
        // lists without an identity, and the discovery leg reads
        // UNKNOWN from the missing identity.
        let http = FakeHttpClient::new()
            .with_status(&user_url(), 404, "not found")
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(source.identity_login(), None);
    }

    #[test]
    fn identity_404_reads_down() {
        // A 404 on the identity read is an endpoint failure, not
        // a rejected token: a missing identity endpoint cannot be
        // an auth failure. The mapping is pinned here, on the read
        // itself — the poll tolerates the failure and lists
        // without an identity.
        let http = FakeHttpClient::new().with_status(&user_url(), 404, "not found");
        let source = new_source(&http, &repos());
        let err = source.fetch_identity(TOKEN).unwrap_err();
        assert_eq!(
            err.to_string(),
            "source down: github user endpoint not found"
        );
    }

    #[test]
    fn rate_limit_reads_typed_with_fixed_string() {
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                429,
                "too many requests",
            );
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::RateLimited(_)));
        let text = err.to_string();
        assert_eq!(text, "source down: github rate limit reached");
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("api.github.com"));
    }

    #[test]
    fn malformed_response_is_wrong_response() {
        // The list answer is an array: a body opening with `[`
        // then failing is a syntax error, not a mistyped value.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            "[not json",
        );
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        // The error carries only a fixed description of the parse
        // failure, never the body.
        assert!(err.to_string().contains("invalid JSON syntax"));
        assert!(!err.to_string().contains("[not json"));
    }

    #[test]
    fn malformed_row_is_skipped_and_truncates() {
        // One malformed row never fails the page: the row is
        // skipped, the poll reports truncated, and the good rows
        // still come back. A serde data error quotes the
        // offending value, so no forge text lands in the
        // diagnostic — the skip is silent apart from the
        // truncation flag.
        let body = r#"[{"number": "not-a-number", "title": "t", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}, {"number": 12, "title": "good", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#;
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            body,
        );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].title, "good");
    }

    #[test]
    fn malformed_identity_is_wrong_response() {
        // The mapping is pinned here, on the read itself: the poll
        // tolerates a malformed identity read and lists without an
        // identity.
        let http = FakeHttpClient::new().with(&user_url(), "{not json");
        let source = new_source(&http, &repos());
        let err = source.fetch_identity(TOKEN).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        assert!(err.to_string().contains("invalid JSON syntax"));
    }

    #[test]
    fn poll_succeeds_without_identity_when_the_user_read_fails() {
        // A transient user-read failure cannot fail an
        // ingest-only poll: the poll lists the items, the identity
        // stays unset, and the discovery leg reads UNKNOWN from
        // it. Without an identity every item counts foreign, so
        // the limit still bounds the poll.
        let http = FakeHttpClient::new()
            .with_status(&user_url(), 500, "server error")
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 4);
        assert_eq!(source.identity_login(), None);
    }

    #[test]
    fn missing_pull_request_field_skips_the_row_and_truncates() {
        // A list row without its number or one of its ask fields
        // is malformed, never an item with a default — but it
        // skips only itself: the poll still succeeds and reports
        // truncated, so a shape change never fails the page nor
        // drops the row silently. Each body omits exactly one
        // required field.
        for body in [
            r#"[{"title": "t", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            r#"[{"number": 12, "title": "t", "state": "open", "user": {"login": "alice"}, "requested_reviewers": [], "requested_teams": []}]"#,
            r#"[{"number": 12, "title": "t", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_teams": []}]"#,
            r#"[{"number": 12, "title": "t", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": []}]"#,
        ] {
            let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                body,
            );
            let source = new_source(&http, &repos()[..1]);
            let page = source.poll(&PollScope::default()).unwrap();
            assert!(page.truncated);
            assert!(page.items.is_empty());
        }
    }

    #[test]
    fn poll_does_not_count_own_items_against_the_limit() {
        // The acting user's own pull requests ride along past the
        // limit: only foreign items count toward it, so the
        // discovery leg still sees the foreign rows past a page
        // of own items.
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(1),
            admit_none: false,
        };
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", 2),
                r#"[{"number": 12, "title": "mine", "state": "open", "user": {"login": "octocat"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}, {"number": 13, "title": "theirs", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            // The page arrives full, so the poll reads page 2 to
            // prove the repo exhausted: an empty second page.
            .with(&pulls_url_page("geckonia", "freshcrab", 2, 2), "[]");
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].author, "octocat");
        assert_eq!(page.items[1].author, "alice");
        // A full first page of own items does not stop the poll:
        // the next page's foreign row is still found.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", 2),
                r#"[{"number": 12, "title": "mine", "state": "open", "user": {"login": "octocat"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}, {"number": 13, "title": "mine too", "state": "open", "user": {"login": "octocat"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            .with(
                &pulls_url_page("geckonia", "freshcrab", 2, 2),
                r#"[{"number": 14, "title": "theirs", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 3);
        assert_eq!(page.items[2].author, "alice");
    }

    #[test]
    fn poll_counts_case_variant_own_items_as_own() {
        // The acting user's own pull requests ride along past the
        // limit even when the server spells the login with
        // different case: GitHub logins fold case, so "OctoCat"
        // is the acting user "octocat", not a foreign item.
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(1),
            admit_none: false,
        };
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", 2),
                r#"[{"number": 12, "title": "mine", "state": "open", "user": {"login": "OctoCat"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}, {"number": 13, "title": "theirs", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            .with(&pulls_url_page("geckonia", "freshcrab", 2, 2), "[]");
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].author, "OctoCat");
        assert_eq!(page.items[1].author, "alice");
    }

    #[test]
    fn poll_skips_out_of_scope_repos_without_paging() {
        // The scope admits only the second repo: the first repo
        // is never read — no request, no page of the shared
        // budget, no truncation — and the second repo's items
        // still come back.
        let scope = PollScope {
            repositories: vec!["geckonia/geectl".to_string()],
            limit: None,
            admit_none: false,
        };
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(&http, &repos());
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "github:github.com:geckonia/geectl#12");
        assert!(
            !http
                .bearer_gets()
                .iter()
                .any(|url| url.contains("repos/geckonia/freshcrab/pulls"))
        );
    }

    #[test]
    fn poll_gives_each_repo_its_fair_share_of_pages() {
        // Two repos share the page budget: a busy first repo
        // cannot eat every page and starve the second. Both
        // repos are in scope, and the first repo answers full
        // pages — without the per-repo cap the poll would spend
        // all ten pages on the first repo and never read the
        // second. The limit is raised so the item cap does not
        // trip before the page budget does.
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(10_000),
            admit_none: false,
        };
        let mut http = FakeHttpClient::new().with(&user_url(), user_json());
        for page in 1..=MAX_POLL_PAGES {
            let url = if page == 1 {
                pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE)
            } else {
                pulls_url_page("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE, page)
            };
            http = http.with(
                &url,
                &many_pulls_json_from(
                    1000 + u64::from(page - 1) * GITHUB_MAX_PER_PAGE as u64,
                    GITHUB_MAX_PER_PAGE as u64,
                ),
            );
        }
        http = http.with(
            &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(&http, &repos());
        let page = source.poll(&scope).unwrap();
        assert_eq!(page.items.len(), 5 * GITHUB_MAX_PER_PAGE as usize + 2);
        assert_eq!(
            page.items[0].handle,
            "github:github.com:geckonia/freshcrab#1000"
        );
        assert_eq!(
            page.items[5 * GITHUB_MAX_PER_PAGE as usize].handle,
            "github:github.com:geckonia/geectl#12"
        );
        // The first repo's list may continue past its share, so
        // the poll reports truncated.
        assert!(page.truncated);
        // The first repo was read for its fair share only (five
        // of the ten pages), never the whole budget. List reads
        // only: the per-PR reviews reads share the `/pulls`
        // prefix but are detail reads, not list pages.
        assert_eq!(
            http.bearer_gets()
                .iter()
                .filter(|url| url.contains("repos/geckonia/freshcrab/pulls?state=open"))
                .count(),
            (MAX_POLL_PAGES / 2) as usize
        );
    }

    #[test]
    fn poll_exact_page_shares_reach_the_tail_repo() {
        // Six repos share the ten-page budget: the exact split
        // (the first four get two pages, the last two get one)
        // sums to the cap, so every repo is read at least once.
        // With a ceil share (two pages each) the first five
        // repos would spend all ten pages and the sixth would
        // never be read. All six repos are in scope and answer
        // full pages; the limit is raised so the item cap does
        // not trip before the page budget does.
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(10_000),
            admit_none: false,
        };
        let mut http = FakeHttpClient::new().with(&user_url(), user_json());
        let mut repos = Vec::new();
        for index in 0..5 {
            let repo = format!("repo{index}");
            for page in 1..=2 {
                let url = if page == 1 {
                    pulls_url("geckonia", &repo, GITHUB_MAX_PER_PAGE)
                } else {
                    pulls_url_page("geckonia", &repo, GITHUB_MAX_PER_PAGE, page)
                };
                http = http.with(
                    &url,
                    &many_pulls_json_from(
                        1000 + u64::from(page - 1) * GITHUB_MAX_PER_PAGE as u64,
                        GITHUB_MAX_PER_PAGE as u64,
                    ),
                );
            }
            repos.push(format!("geckonia/{repo}"));
        }
        repos.push("geckonia/geectl".to_string());
        http = http.with(
            &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(&http, &repos);
        let page = source.poll(&scope).unwrap();
        assert_eq!(page.items.len(), 9 * GITHUB_MAX_PER_PAGE as usize + 2);
        assert_eq!(
            page.items[9 * GITHUB_MAX_PER_PAGE as usize].handle,
            "github:github.com:geckonia/geectl#12"
        );
        // The first repos' lists may continue past their shares,
        // so the poll reports truncated.
        assert!(page.truncated);
        // The exact split: the first four repos get two pages,
        // the last two get one — ten pages in total, and every
        // repo is read at least once.
        let gets = http.bearer_gets();
        for index in 0..4 {
            assert_eq!(
                gets.iter()
                    .filter(
                        |url| url.contains(&format!("repos/geckonia/repo{index}/pulls?state=open"))
                    )
                    .count(),
                2
            );
        }
        for repo in ["repo4", "geectl"] {
            assert_eq!(
                gets.iter()
                    .filter(|url| url.contains(&format!("repos/geckonia/{repo}/pulls?state=open")))
                    .count(),
                1
            );
        }
        assert_eq!(
            gets.iter()
                .filter(|url| url.contains("/pulls?state=open"))
                .count(),
            MAX_POLL_PAGES as usize
        );
    }
    #[test]
    fn poll_reads_past_trailing_out_of_scope_repos() {
        // Trailing out-of-scope repos must not reserve shares: a
        // single in-scope repo gets the whole ten-page budget.
        // The in-scope repo needs five pages — more than a
        // three-repo share of four — and exhausts on the fifth,
        // so the poll is complete, not truncated. Reserving
        // shares for the trailing repos would stop it after
        // four full pages and report truncated while the
        // trailing repos' pages sat
        // idle. The limit is raised so the item cap does not trip
        // before the page budget does.
        let scope = PollScope {
            repositories: vec!["geckonia/freshcrab".to_string()],
            limit: Some(10_000),
            admit_none: false,
        };
        let mut http = FakeHttpClient::new().with(&user_url(), user_json());
        for page in 1..=4 {
            let url = if page == 1 {
                pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE)
            } else {
                pulls_url_page("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE, page)
            };
            http = http.with(
                &url,
                &many_pulls_json_from(
                    1000 + u64::from(page - 1) * GITHUB_MAX_PER_PAGE as u64,
                    GITHUB_MAX_PER_PAGE as u64,
                ),
            );
        }
        http = http.with(
            &pulls_url_page("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE, 5),
            pulls_json(),
        );
        let source = new_source(
            &http,
            &[
                "geckonia/freshcrab".to_string(),
                "geckonia/geectl".to_string(),
                "geckonia/other".to_string(),
            ],
        );
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 4 * GITHUB_MAX_PER_PAGE as usize + 2);
        // The in-scope repo was read for five pages; the
        // out-of-scope repos were never read.
        let gets = http.bearer_gets();
        assert_eq!(
            gets.iter()
                .filter(|url| url.contains("repos/geckonia/freshcrab/pulls?state=open"))
                .count(),
            5
        );
        assert_eq!(
            gets.iter()
                .filter(|url| url.contains("repos/geckonia/geectl/pulls?state=open"))
                .count(),
            0
        );
        assert_eq!(
            gets.iter()
                .filter(|url| url.contains("repos/geckonia/other/pulls?state=open"))
                .count(),
            0
        );
    }

    #[test]
    fn poll_splits_the_budget_over_in_scope_repos_only() {
        // Two in-scope repos with a trailing out-of-scope repo
        // split the ten-page budget evenly: five pages each. The
        // out-of-scope repo reserves no share, so the split is
        // over two, not three. Both repos answer full pages, so
        // the poll reports truncated. The limit is raised so the
        // item cap does not trip before the page budget does.
        let scope = PollScope {
            repositories: vec![
                "geckonia/freshcrab".to_string(),
                "geckonia/geectl".to_string(),
            ],
            limit: Some(10_000),
            admit_none: false,
        };
        let mut http = FakeHttpClient::new().with(&user_url(), user_json());
        for page in 1..=MAX_POLL_PAGES {
            for repo in ["freshcrab", "geectl"] {
                let url = if page == 1 {
                    pulls_url("geckonia", repo, GITHUB_MAX_PER_PAGE)
                } else {
                    pulls_url_page("geckonia", repo, GITHUB_MAX_PER_PAGE, page)
                };
                http = http.with(
                    &url,
                    &many_pulls_json_from(
                        1000 + u64::from(page - 1) * GITHUB_MAX_PER_PAGE as u64,
                        GITHUB_MAX_PER_PAGE as u64,
                    ),
                );
            }
        }
        let source = new_source(
            &http,
            &[
                "geckonia/freshcrab".to_string(),
                "geckonia/geectl".to_string(),
                "geckonia/other".to_string(),
            ],
        );
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 10 * GITHUB_MAX_PER_PAGE as usize);
        // Five pages each; the out-of-scope repo was never read.
        let gets = http.bearer_gets();
        for repo in ["freshcrab", "geectl"] {
            assert_eq!(
                gets.iter()
                    .filter(|url| url.contains(&format!("repos/geckonia/{repo}/pulls?state=open")))
                    .count(),
                5
            );
        }
        assert_eq!(
            gets.iter()
                .filter(|url| url.contains("repos/geckonia/other/pulls?state=open"))
                .count(),
            0
        );
    }

    #[test]
    fn poll_lets_a_repo_use_the_remaining_page_budget() {
        // Two repos, uneven needs: the first exhausts after one
        // page, the second needs nine. The second repo's cap is
        // its own share plus the first repo's unused share, so
        // it reads all nine pages instead of stopping at its
        // fixed five — and the poll is complete, not truncated.
        // The limit is raised so the item cap does not trip
        // before the page budget does.
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(10_000),
            admit_none: false,
        };
        let mut http = FakeHttpClient::new().with(&user_url(), user_json());
        http = http.with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        for page in 1..=8 {
            let url = if page == 1 {
                pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE)
            } else {
                pulls_url_page("geckonia", "geectl", GITHUB_MAX_PER_PAGE, page)
            };
            http = http.with(
                &url,
                &many_pulls_json_from(
                    1000 + u64::from(page - 1) * GITHUB_MAX_PER_PAGE as u64,
                    GITHUB_MAX_PER_PAGE as u64,
                ),
            );
        }
        http = http.with(
            &pulls_url_page("geckonia", "geectl", GITHUB_MAX_PER_PAGE, 9),
            r#"[{"number": 900, "title": "last", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
        );
        let source = new_source(&http, &repos());
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2 + 8 * GITHUB_MAX_PER_PAGE as usize + 1);
        assert_eq!(
            http.bearer_gets()
                .iter()
                .filter(|url| url.contains("repos/geckonia/geectl/pulls?state=open"))
                .count(),
            9
        );
    }

    #[test]
    fn poll_skipped_repos_consume_the_page_budget() {
        // Ten 404 repos each spend a page of the shared budget
        // (a skip is a request made) and report truncated, but
        // the budget scales to one page per repo, so the
        // eleventh repo — good — is still read this poll instead
        // of starving behind the skips every cycle.
        let mut http = FakeHttpClient::new().with(&user_url(), user_json());
        let mut many_repos = Vec::new();
        for index in 0..MAX_POLL_PAGES {
            let repo = format!("repo{index}");
            many_repos.push(format!("geckonia/{repo}"));
            http = http.with_status(
                &pulls_url("geckonia", &repo, GITHUB_MAX_PER_PAGE),
                404,
                "not found",
            );
        }
        many_repos.push("geckonia/freshcrab".to_string());
        http = http.with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(&http, &many_repos);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
        assert!(
            http.bearer_gets()
                .iter()
                .any(|url| url.contains("repos/geckonia/freshcrab/pulls"))
        );
    }

    #[test]
    fn poll_guard_matches_config_validation() {
        // The poll guard rejects what config validation rejects:
        // a name with a second slash, or whitespace anywhere —
        // and trims what config validation trims, so a padded
        // entry still polls.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(
            &http,
            &[
                "geckonia/fresh crab".to_string(),
                "geckonia/freshcrab/extra".to_string(),
                " geckonia/freshcrab ".to_string(),
            ],
        );
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].target, "geckonia/freshcrab");
    }

    #[test]
    fn team_membership_url_percent_encodes_segments() {
        // A team slug carrying a space reaches the membership read
        // encoded, never raw in the URL.
        let url = "https://api.github.com/orgs/geckonia/teams/a%20team/memberships/octocat";
        let http = FakeHttpClient::new().with(url, r#"{"state": "active", "role": "member"}"#);
        let source = new_source(&http, &repos());
        assert!(
            source
                .is_team_member("geckonia", "a team", "octocat")
                .unwrap()
        );
        assert_eq!(http.bearer_gets(), vec![url.to_string()]);
    }

    #[test]
    fn pulls_url_percent_encodes_segments() {
        // An owner carrying a character the guard admits but the
        // URL must not carry raw reaches the list read encoded.
        let url =
            "https://api.github.com/repos/geckonia%21/freshcrab/pulls?state=open&per_page=100";
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(url, pulls_json());
        let source = new_source(&http, &["geckonia!/freshcrab".to_string()]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        // The list read is among the bearer reads; the per-PR
        // reviews reads follow it and do not disturb the encoding.
        assert!(http.bearer_gets().iter().any(|i| i == url));
    }

    #[test]
    fn poll_reports_truncation_at_the_limit() {
        // One more pull request than the limit: truncated, and only
        // the limit's worth of items come back.
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(1),
            admit_none: false,
        };
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&pulls_url("geckonia", "freshcrab", 2), pulls_json());
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
        // Exactly the limit: complete, never truncated.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", 2),
            r#"[{"number": 12, "title": "only", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
        );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 1);
    }

    #[test]
    fn poll_continues_past_a_full_page() {
        // The page size stays at GitHub's 100 cap, so a full page
        // is not the last one: the poll fetches the next page, and
        // only an empty page proves the repo exhausted.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                &many_pulls_json(GITHUB_MAX_PER_PAGE as u64),
            )
            .with(
                &pulls_url_page("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE, 2),
                &many_pulls_json(1),
            );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), POLL_LIMIT as usize);
        // A full first page and an empty second page is complete:
        // exactly the limit's worth, no more.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                &many_pulls_json(GITHUB_MAX_PER_PAGE as u64),
            )
            .with(
                &pulls_url_page("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE, 2),
                "[]",
            );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), POLL_LIMIT as usize);
    }
    #[test]
    fn poll_continues_past_a_full_page_with_a_skipped_row() {
        // A full raw page with one skipped row still pages on:
        // exhaustion keys on the raw count, so the short parsed
        // length does not stop the sweep early — the next page's
        // rows still come back, and the skipped row reports
        // truncated.
        let mut body = many_pulls_json(GITHUB_MAX_PER_PAGE as u64 - 1);
        body.pop();
        body.push_str(r#", {"number": "not-a-number", "title": "t", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#);
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE), &body)
            .with(
                &pulls_url_page("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE, 2),
                r#"[{"number": 100, "title": "page two", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), GITHUB_MAX_PER_PAGE as usize);
        assert_eq!(page.items[99].title, "page two");
    }

    #[test]
    fn poll_wide_repo_list_gets_a_page_per_repo() {
        // More repos than MAX_POLL_PAGES: every repo still polls
        // its first page, so the tail repo is never permanently
        // invisible and a small result completes (the Redmine
        // rule). A fixed budget gave the tail a zero share every
        // cycle.
        let mut http = FakeHttpClient::new().with(&user_url(), user_json());
        let mut many_repos = Vec::new();
        for index in 0..MAX_POLL_PAGES + 1 {
            let repo = format!("repo{index}");
            many_repos.push(format!("geckonia/{repo}"));
            http = http.with(
                &pulls_url("geckonia", &repo, GITHUB_MAX_PER_PAGE),
                r#"[{"number": 1, "title": "one", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        }
        let source = new_source(&http, &many_repos);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), (MAX_POLL_PAGES + 1) as usize);
    }

    #[test]
    fn poll_applies_the_scope_as_backstop() {
        // The scope filter runs client-side: only the admitted
        // repo's pull requests enter the queue.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos());
        let scope = PollScope {
            repositories: vec!["geckonia/geectl".to_string()],
            limit: None,
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "github:github.com:geckonia/geectl#12");
    }

    #[test]
    fn enterprise_host_uses_the_enterprise_base() {
        let http = FakeHttpClient::new()
            .with("https://ghe.example.com/api/v3/user", user_json())
            .with(
                "https://ghe.example.com/api/v3/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                pulls_json(),
            );
        let source = GitHubSource::new(
            &http,
            "ghe.example.com",
            &repos()[..1],
            Some(TOKEN.to_string()),
        );
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(
            page.items[0].handle,
            "github:ghe.example.com:geckonia/freshcrab#12"
        );
        assert_eq!(source.describe().instance, "ghe.example.com");
        assert_eq!(source.describe().label, "github (ghe.example.com)");
    }

    #[test]
    fn team_membership_active_and_cached() {
        let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
        let http = FakeHttpClient::new().with(url, r#"{"state": "active", "role": "member"}"#);
        let source = new_source(&http, &repos());
        assert!(
            source
                .is_team_member("geckonia", "reviewers", "octocat")
                .unwrap()
        );
        // The second read is served from the cache: no second
        // request was made.
        assert!(
            source
                .is_team_member("geckonia", "reviewers", "octocat")
                .unwrap()
        );
        assert_eq!(
            http.bearer_gets()
                .iter()
                .filter(|got| got.as_str() == url)
                .count(),
            1
        );
    }

    #[test]
    fn team_membership_not_found_and_pending() {
        // A 404 is not a member, never a failure; a pending
        // invitation is not a membership either.
        let missing = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/ghost";
        let pending = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/waiting";
        let http = FakeHttpClient::new()
            .with_status(missing, 404, "not found")
            .with(pending, r#"{"state": "pending"}"#);
        let source = new_source(&http, &repos());
        assert!(
            !source
                .is_team_member("geckonia", "reviewers", "ghost")
                .unwrap()
        );
        assert!(
            !source
                .is_team_member("geckonia", "reviewers", "waiting")
                .unwrap()
        );
    }

    #[test]
    fn team_membership_rejection_is_auth_rejected() {
        let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
        let http = FakeHttpClient::new().with_status(url, 401, "unauthorized");
        let source = new_source(&http, &repos());
        let err = source
            .is_team_member("geckonia", "reviewers", "octocat")
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "source auth rejected: github token rejected"
        );
        assert!(!err.to_string().contains(TOKEN));
    }

    #[test]
    fn poll_duplicate_pulls_truncate_and_dedup() {
        // A repeated row must not duplicate the item or inflate
        // the foreign count, and the poll reports truncated.
        let body = r#"[
            {"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "aaa1111"}, "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []},
            {"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "aaa1111"}, "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []},
            {"number": 13, "title": "another", "state": "open", "head": {"sha": "bbb2222"}, "user": {"login": "dave"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}
        ]"#;
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            body,
        );
        let repos = vec!["geckonia/freshcrab".to_string()];
        let source = new_source(&http, &repos);
        let page = source.poll_listing(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
    }

    #[test]
    fn poll_repo_listed_twice_truncates_and_dedupes() {
        // The same repo listed twice under different casing:
        // every pull repeats, so the poll reports truncated and
        // keeps each pull once.
        let body = pulls_json();
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                body,
            )
            .with(
                &pulls_url("Geckonia", "Freshcrab", GITHUB_MAX_PER_PAGE),
                body,
            );
        let repos = vec![
            "geckonia/freshcrab".to_string(),
            "Geckonia/Freshcrab".to_string(),
        ];
        let source = new_source(&http, &repos);
        let page = source.poll_listing(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(
            page.items[0].handle,
            "github:github.com:geckonia/freshcrab#12"
        );
    }
}
