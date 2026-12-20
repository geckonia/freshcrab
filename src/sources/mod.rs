//! Forge sources: the daemon's pollable inputs.
//!
//! One coherent queue across forges, in one store: every forge feeds
//! the same queue, and an item's forge is where it was discovered —
//! an OBS submit request is OBS, a bug is bugwarden, and so on. An
//! item never moves forges; work that moves to another forge is a new
//! item. A down forge is skipped until it returns, and the daemon
//! keeps working on the other forges. A newly configured forge is
//! picked up on the next poll cycle, no restart: the registry is
//! rebuilt from the configured forge list each cycle
//! (`src/sources/registry.rs`).
//!
//! The trait here is the plug point: a lab adds a forge without
//! changing the planner or the observer. Forge reads for the forges
//! geectl covers (OBS, Gitea) go through geectl's library —
//! freshcrab implements no forge logic of its own for those —
//! through the unified pull-request surface
//! (`geectl::pull_request::PullRequestClient`). Bugzilla is not
//! geectl-covered, so the bugwarden source reads it directly over
//! the shared HTTP client, following the collectors' pattern
//! (`src/http.rs`). GitHub and GitLab are not geectl-covered
//! either, so their sources read them directly over the shared
//! HTTP client the same way. Jira is not geectl-covered either,
//! so its source reads it directly over the shared HTTP client
//! against `GET/POST /rest/api/3/search/jql`, Basic auth via
//! `get_auth` — no client crate (see `jira.rs`). Redmine
//! (progress.opensuse.org, the instance ruprogress-mcp serves) is
//! not geectl-covered either, so its source reads it directly over
//! the shared HTTP client the same way, API key in the
//! `X-Redmine-API-Key` header (see `redmine.rs`). An unconfigured
//! Jira or Redmine instance reports NotConfigured and polls
//! nothing.
//!
//! These modules compute and describe; they do not persist. The
//! daemon core wires polled items into the single queue store
//! (`src/queue.rs`, which owns all record fields) later.

pub mod bugwarden;
pub mod github;
pub mod gitlab;
pub mod jira;
pub mod redmine;
pub mod registry;

use geectl::pull_request::{PullRequestRef, PullRequestStatus, PullRequestSummary};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::str::FromStr;

/// Define `ForgeKind` and `ForgeKind::ALL` from one variant list,
/// so a new variant cannot be added to the enum without also
/// appearing in `ALL`.
macro_rules! forge_kinds {
    ($($(#[$doc:meta])* $variant:ident),+ $(,)?) => {
        /// The forges the daemon polls.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ForgeKind {
            $($(#[$doc])* $variant,)+
        }

        impl ForgeKind {
            /// Every variant, in one place: the enumeration other
            /// code iterates. Generated from the variant list
            /// above, so it cannot omit a variant.
            pub const ALL: [ForgeKind; forge_kinds!(@count $($variant),+)] =
                [$(ForgeKind::$variant),+];
        }
    };
    (@count $($variant:ident),+) => {
        <[()]>::len(&[$(forge_kinds!(@unit $variant)),+])
    };
    (@unit $variant:ident) => { () };
}

forge_kinds! {
    /// openSUSE Build Service, via geectl's library.
    Obs,
    /// Gitea (src.opensuse.org), via geectl's library.
    Gitea,
    /// Bugwarden bugs, polled from Bugzilla directly (Bugzilla is
    /// not geectl-covered).
    Bugwarden,
    /// GitHub: polled directly over the shared HTTP client
    /// (GitHub is not geectl-covered).
    GitHub,
    /// GitLab: polled directly over the shared HTTP client
    /// (GitLab is not geectl-covered).
    GitLab,
    /// Jira: polled directly over the shared HTTP client
    /// (Jira is not geectl-covered). Direct REST, no client
    /// crate — see `jira.rs`.
    Jira,
    /// Redmine: polled directly over the shared HTTP client
    /// (Redmine is not geectl-covered). Direct REST, no client
    /// crate — see `redmine.rs`.
    Redmine,
}

impl ForgeKind {
    /// The config spelling (`forges:` in `config.yaml`).
    pub fn as_str(&self) -> &'static str {
        match self {
            ForgeKind::Obs => "obs",
            ForgeKind::Gitea => "gitea",
            ForgeKind::Bugwarden => "bugwarden",
            ForgeKind::GitHub => "github",
            ForgeKind::GitLab => "gitlab",
            ForgeKind::Jira => "jira",
            ForgeKind::Redmine => "redmine",
        }
    }

    /// The queue-handle prefix for this forge, including the
    /// trailing colon (`"obs:"`, `"gitea:"`, ...). NOT derived
    /// from `as_str()`: Bugwarden handles carry `bugzilla:`,
    /// not `bugwarden:`. The one prefix table: the handle
    /// builders and `ingest_key` both read it, so a prefix
    /// rename lands once.
    pub fn handle_prefix(&self) -> &'static str {
        match self {
            ForgeKind::Obs => "obs:",
            ForgeKind::Gitea => "gitea:",
            ForgeKind::GitHub => "github:",
            ForgeKind::GitLab => "gitlab:",
            ForgeKind::Bugwarden => "bugzilla:",
            ForgeKind::Jira => "jira:",
            ForgeKind::Redmine => "redmine:",
        }
    }

    /// True when `text` starts with a known queue-handle prefix
    /// (`"obs:"`, `"gitea:"`, ...): every queue handle carries
    /// one, so the legacy string form of a stored unknown item
    /// only splits a handle off when the part before the first
    /// `": "` carries one — any other part is the first word of
    /// an instance-level reason, never a handle. Reads the one
    /// prefix table, so a prefix rename lands once.
    pub fn has_handle_prefix(text: &str) -> bool {
        Self::ALL
            .iter()
            .any(|forge| text.starts_with(forge.handle_prefix()))
    }

    /// True for the forges geectl covers: their reads go through
    /// geectl's library, never through freshcrab's own forge logic.
    pub fn is_geectl_covered(&self) -> bool {
        matches!(self, ForgeKind::Obs | ForgeKind::Gitea)
    }

    /// True for the forges whose records the terminal sweep retires
    /// when a complete poll did not list them: GitHub, GitLab,
    /// Bugwarden, Jira, and Redmine. OBS and Gitea re-check their records
    /// through `discover()` instead, so absence from a poll never
    /// retires one. Both the complete-poll filter and the sweep
    /// itself read this one predicate, so the covered set cannot
    /// drift apart again.
    pub fn is_swept_on_absence(&self) -> bool {
        matches!(
            self,
            ForgeKind::GitHub
                | ForgeKind::GitLab
                | ForgeKind::Bugwarden
                | ForgeKind::Jira
                | ForgeKind::Redmine
        )
    }

    /// Normalize a login for comparison on this forge: the case
    /// rule is the forge's identity rule, not a caller choice.
    /// GitHub, Gitea and GitLab logins are case-insensitive —
    /// GitHub resolves every casing to the same account, Gitea
    /// keys accounts on a unique lowercased column, GitLab
    /// usernames are case-insensitively unique — so both sides
    /// fold to lowercase before comparing. OBS logins are
    /// case-sensitive (uniqueness is case-sensitive and the login
    /// column is byte-exact), so the login is returned unchanged.
    /// Every other forge compares exactly — the fail-closed
    /// default, like any unknown one. A false refusal is safe
    /// noise; a false acceptance is not.
    pub fn normalize_login(&self, login: &str) -> String {
        match self {
            ForgeKind::GitHub | ForgeKind::Gitea | ForgeKind::GitLab => login.to_lowercase(),
            _ => login.to_string(),
        }
    }

    /// True when two logins name the same account on this forge:
    /// the forge's case rule, so a case-variant login on GitHub,
    /// Gitea, or GitLab still matches. OBS and the other exact
    /// forges compare exactly.
    pub fn logins_equal(&self, left: &str, right: &str) -> bool {
        self.normalize_login(left) == self.normalize_login(right)
    }

    /// Normalize a configured instance label to its host: trim,
    /// lowercase, strip `https://`, strip trailing slashes and the
    /// forge's API suffix; bare and cloud spellings map to the
    /// forge's default host. Only `https://` is stripped: an
    /// `http://` label keeps its scheme, so the poll guard can
    /// reject it explicitly instead of silently upgrading it to
    /// https. Forges without a cloud host or API suffix normalize
    /// to the trimmed, lowercased label.
    pub fn normalize_host(&self, host: &str) -> String {
        match self {
            ForgeKind::GitHub => normalize_host(
                host,
                "/api/v3",
                "github.com",
                &["github", "github.com", "api.github.com"],
            ),
            ForgeKind::GitLab => {
                normalize_host(host, "/api/v4", "gitlab.com", &["gitlab", "gitlab.com"])
            }
            _ => host.trim().to_lowercase(),
        }
    }
}

impl fmt::Display for ForgeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ForgeKind {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "obs" => Ok(ForgeKind::Obs),
            "gitea" => Ok(ForgeKind::Gitea),
            "bugwarden" => Ok(ForgeKind::Bugwarden),
            "github" => Ok(ForgeKind::GitHub),
            "gitlab" => Ok(ForgeKind::GitLab),
            "jira" => Ok(ForgeKind::Jira),
            "redmine" => Ok(ForgeKind::Redmine),
            _ => Err(format!(
                "unknown forge {input:?}: expected one of obs, gitea, bugwarden, github, gitlab, jira, redmine"
            )),
        }
    }
}

/// What a source is: its forge and the instance it polls. The
/// instance is the config alias or base URL the daemon core owns
/// (the core builds the clients); the handle keys on it, so an item
/// never migrates between instances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeDescription {
    pub kind: ForgeKind,
    /// The instance label, e.g. `api.opensuse.org` or
    /// `src.opensuse.org`.
    pub instance: String,
    /// A human-readable label, e.g. `obs (api.opensuse.org)`.
    pub label: String,
}

/// The health of a forge source, as the source reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceHealth {
    /// The forge answers.
    Up,
    /// The forge does not answer: the daemon skips its items until
    /// it returns.
    Down { reason: String },
    /// The forge is not configured: no client, no credentials, or
    /// (bugwarden) no search configured.
    NotConfigured { reason: String },
}

impl SourceHealth {
    /// True only when the forge answers.
    pub fn is_up(&self) -> bool {
        matches!(self, SourceHealth::Up)
    }
}

/// What kind of queue item a poll produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    /// A submission: an OBS submit request or a Gitea pull request.
    Submission,
    /// A bug, polled from Bugzilla, Jira, or Redmine.
    Bug,
}

/// One reviewer's latest submitted verdict on a polled item, in
/// the `ReviewSignal` vocabulary (`approved` |
/// `changes_requested`): the carrier from the poll to the ingest,
/// which maps it onto `ReviewEntry` on the record. A reviewer
/// whose latest review carries no verdict (a comment, a pending
/// review, a dismissed verdict) holds no entry here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReview {
    /// The reviewer's login.
    pub reviewer: String,
    /// The latest submitted verdict's state spelling.
    pub state: String,
    /// When the verdict was given (the server timestamp).
    pub when: Option<String>,
    /// The server-side review-event id.
    pub event_id: Option<i64>,
    /// The head the verdict was submitted against (the review's
    /// `commit_id`). None when the server sent none: such a verdict
    /// cannot be attributed to any head, so it reads stale, never
    /// current (see `collapse_reviews`).
    pub commit_id: Option<String>,
}

/// One check's latest run on a polled item, in the check-state
/// vocabulary (`success` | `failure` | `pending` | `neutral` |
/// `skipped`): the carrier from the poll to the ingest, which maps
/// it onto `CheckEntry` on the record. A check whose latest run
/// carries no verdict (a neutral or skipped conclusion) holds an
/// entry here — unlike a review, a neutral check is still a run
/// that happened, and the entry is what proves the aggregate was
/// read, not assumed. The check is keyed by (name, app): the same
/// name from two publishers is two checks, never one hiding the
/// other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceCheck {
    /// The check's name.
    pub name: String,
    /// The publishing app's slug (`github-actions`); empty when
    /// the run carried no app.
    pub app: String,
    /// The latest run's state spelling.
    pub state: String,
    /// When the run finished (the server timestamp). None for a
    /// run that has not finished, or when the server carries none.
    pub when: Option<String>,
    /// The server-side check-run id.
    pub event_id: Option<i64>,
}

/// One item a forge source polled. The `handle` is the queue key:
/// `obs:<instance>:<id>`, `gitea:<instance>:<owner>/<repo>#<number>`,
/// `bugzilla:<instance>:<id>`, `jira:<instance>:<key>`,
/// `redmine:<instance>:<id>` — one record
/// per ref, keyed by instance, so re-discovery updates the record
/// in place and never duplicates it. No cross-forge dedup: the same
/// logical change on two forges is two items, one per forge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceItem {
    /// The queue key for this item.
    pub handle: String,
    /// The forge the item was discovered on. The item stays on
    /// this forge; work that moves forges is a new item.
    pub forge: ForgeKind,
    /// The instance the item was discovered on.
    pub instance: String,
    /// The forge instance base URL the item was polled from, when
    /// the source carries one (Jira and Redmine: their
    /// `base_url`); empty when
    /// the poll carries none. Ingest stamps the record's instance
    /// URL from it, forge-agnostically, instead of re-reading the
    /// config per forge.
    pub instance_url: String,
    /// The title (request title, bug summary).
    pub title: String,
    /// The creator (OBS) / author login (Gitea) / reporter
    /// (Bugzilla) / reporter accountId (Jira) / author user id
    /// (Redmine), when known.
    pub author: String,
    /// What the item is.
    pub kind: ItemKind,
    /// The forge-native state spelling (`open`, `opened` on
    /// GitLab, `merged`, …), the Bugzilla status (`CONFIRMED`,
    /// …), the Jira status category key (`new`,
    /// `indeterminate`, `done`), or `open` on Redmine.
    pub status: String,
    /// Where the change goes to: `project/package` on OBS,
    /// `owner/repo` on Gitea, `product/component` on Bugzilla,
    /// the project name on Redmine.
    pub target: String,
    /// The logins assigned to the item, when the poll carries them
    /// (GitHub `assignees`); empty when the poll does not carry
    /// assignees. The assignee bucket selects on these logins.
    pub assignees: Vec<String>,
    /// The logins asked to review the item, when the poll carries
    /// them (GitLab `reviewers`); empty when the poll does not
    /// carry review asks. The discovery leg selects on these
    /// logins.
    pub asked_reviewers: Vec<String>,
    /// The teams asked to review the item, when the poll carries
    /// them; empty when the poll does not carry team asks. GitLab
    /// has no team review-request, so its poll leaves this empty.
    pub asked_teams: Vec<String>,
    /// The head commit SHA of the pull request, when the poll
    /// carries it (GitHub list `head.sha`); empty when the poll
    /// does not carry a head. Only GitHub carries it today.
    pub head: String,
    /// The collapsed review state of the pull request:
    /// `approved` | `changes_requested` | `asked_pending` |
    /// `stale` | `none`; empty when the reviews were not read.
    /// `stale` means verdicts exist but none for the listed
    /// head — no verdict was submitted against `head` (an older
    /// head's verdict, or one with no commit id, never reads as
    /// this head's). The state is the state of the listed head,
    /// as read at `review_sha`. Only GitHub carries it today.
    pub review_state: String,
    /// One entry per reviewer holding a submitted verdict, latest
    /// verdict each, in first-seen order; empty when the reviews
    /// were not read or no reviewer holds a verdict. Each entry
    /// carries the SHA it was reviewed at, so a stale verdict
    /// stays visible with its SHA instead of being dropped.
    /// Only GitHub carries it today.
    pub reviews: Vec<SourceReview>,
    /// The head SHA from the pull list — the head the listing
    /// reported when the poll captured the row — that the
    /// `review_state` was read against; empty when the reviews
    /// were not read. It is the pull-list SHA, not an atomic
    /// snapshot: the head may move between the list and the
    /// review read, so the state is the state of the listed
    /// head. The upsert carries this SHA onto the record, where
    /// staleness is judged against a re-polled head. Only GitHub
    /// carries it today.
    pub review_sha: String,
    /// The collapsed check state of the pull request: `failed` |
    /// `pending` | `success` | `none`; empty when the check runs
    /// were not read. The state is the state of the listed head,
    /// as read at `check_sha`. (`stale` exists only at the record
    /// layer, where the upsert judges a stored state against a
    /// re-polled head — the collapse itself never emits it.)
    /// Only GitHub carries it today.
    pub check_state: String,
    /// One entry per check identity — the check name and the
    /// publishing app — latest run each, in first-seen order;
    /// empty when the check runs were not read or no check ran.
    /// The same name from two publishers is two checks, never
    /// one hiding the other. Only GitHub carries it today.
    pub checks: Vec<SourceCheck>,
    /// The head SHA from the pull list that the `check_state`
    /// was read against; empty when the check runs were not
    /// read. Same pull-list SHA (not an atomic snapshot) and
    /// staleness rule as `review_sha`. Only GitHub carries it
    /// today.
    pub check_sha: String,
}

impl SourceItem {
    /// An item with the fields every poll carries; the rest
    /// (instance URL, assignees, asks, head, review/check state)
    /// start empty — unread, not absent — and the poll that read
    /// them sets them through the `with_*` builders. One
    /// construction shape for every source, so a new field's
    /// default lands here instead of in five restated literals.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        handle: String,
        forge: ForgeKind,
        instance: String,
        title: String,
        author: String,
        kind: ItemKind,
        status: String,
        target: String,
    ) -> Self {
        SourceItem {
            handle,
            forge,
            instance,
            instance_url: String::new(),
            title,
            author,
            kind,
            status,
            target,
            assignees: Vec::new(),
            asked_reviewers: Vec::new(),
            asked_teams: Vec::new(),
            head: String::new(),
            review_state: String::new(),
            reviews: Vec::new(),
            review_sha: String::new(),
            check_state: String::new(),
            checks: Vec::new(),
            check_sha: String::new(),
        }
    }

    /// The forge instance base URL the item was polled from
    /// (Jira and Redmine carry one; the rest leave it empty).
    pub(crate) fn with_instance_url(mut self, instance_url: String) -> Self {
        self.instance_url = instance_url;
        self
    }

    /// The logins assigned to the item, when the poll carries them.
    pub(crate) fn with_assignees(mut self, assignees: Vec<String>) -> Self {
        self.assignees = assignees;
        self
    }

    /// The logins asked to review the item, when the poll
    /// carries them.
    pub(crate) fn with_asked_reviewers(mut self, asked_reviewers: Vec<String>) -> Self {
        self.asked_reviewers = asked_reviewers;
        self
    }

    /// The teams asked to review the item, when the poll
    /// carries them.
    pub(crate) fn with_asked_teams(mut self, asked_teams: Vec<String>) -> Self {
        self.asked_teams = asked_teams;
        self
    }

    /// The head commit SHA the listing reported.
    pub(crate) fn with_head(mut self, head: String) -> Self {
        self.head = head;
        self
    }

    /// The collapsed review state read against `review_sha`:
    /// the three fields move together, so a state never lands
    /// without the head it was read at.
    pub(crate) fn with_reviews(
        mut self,
        review_state: String,
        reviews: Vec<SourceReview>,
        review_sha: String,
    ) -> Self {
        self.review_state = review_state;
        self.reviews = reviews;
        self.review_sha = review_sha;
        self
    }

    /// The collapsed check state read against `check_sha`:
    /// the three fields move together, like the review state.
    pub(crate) fn with_checks(
        mut self,
        check_state: String,
        checks: Vec<SourceCheck>,
        check_sha: String,
    ) -> Self {
        self.check_state = check_state;
        self.checks = checks;
        self.check_sha = check_sha;
        self
    }
}

/// A poll failure. A down forge is a skip (the registry records it
/// and keeps polling the other forges); a malformed forge response
/// is a wrong response carrying only a fixed description — the
/// registry records it as a per-forge outcome and keeps polling
/// the other forges, instead of reading it as an empty list or
/// failing the cycle. An auth rejection is neither: the registry
/// records it as an auth rejection and the poll stops the cycle
/// loudly, the way the worker path aborts the run on
/// `WorkerOutcome::AuthRejected` — a rotated token must never
/// degrade to per-cycle skips with a green exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// The source is not configured (no client, no search). The
    /// registry records the skip; the forge polls nothing.
    NotConfigured(String),
    /// The forge does not answer. The registry records the skip and
    /// keeps working on the other forges until it returns.
    Down(String),
    /// The forge rejected the credentials (401: bad or expired
    /// token). Never a skip: the poll stops the cycle loudly
    /// instead of polling on with the other forges; the forge's
    /// items wait until the token is fixed.
    AuthRejected(String),
    /// The forge refused the request (403: the credentials are
    /// valid but the token may not do this here). Unlike an auth
    /// rejection this is not automatically loud: the caller
    /// decides — the GitHub enrichment loop reads it as a
    /// per-repository endpoint denial, while the registry reads
    /// it as loud as an auth rejection when it escapes the poll.
    Forbidden(String),
    /// The forge answered with something unusable (a malformed
    /// response). Carries only a fixed description of the failure,
    /// never the forge's own text, so no proxy-echoed body can land
    /// in the outcome or the daemon's stderr report. The registry
    /// records it as a per-forge outcome; it never fails the cycle.
    WrongResponse(String),
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceError::NotConfigured(reason) => {
                write!(f, "source not configured: {reason}")
            }
            SourceError::Down(reason) => write!(f, "source down: {reason}"),
            SourceError::AuthRejected(reason) => {
                write!(f, "source auth rejected: {reason}")
            }
            SourceError::Forbidden(reason) => {
                write!(f, "source forbidden: {reason}")
            }
            SourceError::WrongResponse(trace) => {
                write!(f, "malformed forge response: {trace}")
            }
        }
    }
}

impl std::error::Error for SourceError {}

/// How many foreign items one poll returns at most: the acting
/// user's own items ride along past it (see [`PollPage`]). The poll
/// is a discovery sweep, not a full dump; it asks for one more than
/// the limit and reports truncated when the extra arrives, so a
/// count of exactly the limit is a complete list, never a silent
/// truncation.
pub(crate) const POLL_LIMIT: u32 = 100;

/// The most pages one poll fetches. A narrow scope over a huge
/// result set must not turn one poll into an unbounded sweep:
/// hitting the cap reports truncated, so the next cycle re-polls
/// instead of the poll claiming a complete list it never saw.
pub(crate) const MAX_POLL_PAGES: u32 = 10;

/// Parse a list answer row by row: the body must be a JSON array,
/// but one bad row skips only itself instead of failing the page.
/// Returns the parsed rows, whether any row was skipped, and the
/// raw row count before any row is dropped; a skipped row is
/// reported by the caller through `truncated`, so the incomplete
/// list never reads as complete. Exhaustion keys on the raw
/// count, so a full page with one skipped row still pages on
/// instead of reading short and stopping early. The skip warning
/// names only the forge and the response: a serde error quotes
/// the offending value, so its text never lands in the diagnostic.
pub(crate) fn parse_list_rows<T>(
    body: &str,
    forge: &str,
    response: &str,
) -> Result<(Vec<T>, bool, usize), SourceError>
where
    T: for<'de> serde::Deserialize<'de>,
{
    let values: Vec<serde_json::Value> = serde_json::from_str(body)
        .map_err(|error| SourceError::WrongResponse(parse_failure_description(&error, response)))?;
    let raw_rows = values.len();
    let mut rows = Vec::with_capacity(values.len());
    let mut skipped = false;
    for value in values {
        match serde_json::from_value(value) {
            Ok(row) => rows.push(row),
            Err(_) => {
                eprintln!("{forge}: skipping a malformed row in the {response}");
                skipped = true;
            }
        }
    }
    Ok((rows, skipped, raw_rows))
}

/// A fixed description of a JSON parse failure in `response`,
/// classified by kind: syntax, data (a mistyped or missing value),
/// or a truncated response. The serde error's own text is never
/// used: a data error quotes the offending value, which is the
/// forge's own text and must not land in the outcome or the
/// daemon's report.
pub(crate) fn parse_failure_description(e: &serde_json::Error, response: &str) -> String {
    if e.is_syntax() {
        format!("invalid JSON syntax in {response}")
    } else if e.is_data() {
        format!("unexpected value in {response}")
    } else if e.is_eof() {
        format!("truncated {response}")
    } else {
        format!("unreadable {response}")
    }
}

/// Reject a normalized host that still carries a scheme:
/// The shared host-label normalization: trim, lowercase, strip
/// `https://`, strip trailing slashes and `api_suffix`, then map
/// a bare or cloud spelling to `default_host`. Lowercase before
/// the scheme strip and the suffix strip, so a case-variant
/// `Https://` label strips the same way as `https://`: it reaches
/// the cloud host instead of surviving with its scheme and being
/// rejected as an `http://` label by the poll guard. The `url`
/// crate does not cover this: it normalizes the authority (drops
/// an explicit default port and userinfo), while a label keeps its
/// literal spelling, and the cloud-name mapping and the deliberate
/// `http://` passthrough are label policy, not URL parsing.
fn normalize_host(
    host: &str,
    api_suffix: &str,
    default_host: &str,
    cloud_names: &[&str],
) -> String {
    let host = host.trim();
    let host = host.to_lowercase();
    let host = host.strip_prefix("https://").unwrap_or(host.as_str());
    let host = crate::url::strip_api_suffix(host, api_suffix);
    if host.is_empty() || cloud_names.contains(&host) {
        default_host.to_string()
    } else {
        host.to_string()
    }
}

/// `normalize_host` strips `https://` only, so an `http://` label
/// survives normalization with its scheme — and must never be
/// silently upgraded to https (a bearer token over plain http) nor
/// baked into a broken base URL. A label is a bare host: userinfo
/// or a path in it would build a base that polls the wrong host —
/// a `user@` label sends the bearer token to the host after the
/// `@`. The poll fails loudly instead; config load rejects the
/// same spellings first, so a directly-constructed source is the
/// only way here.
pub(crate) fn reject_non_bare_host(host: &str, forge: ForgeKind) -> Result<(), SourceError> {
    if host.contains("://") {
        return Err(SourceError::Down(format!(
            "{forge} host label carries an http:// scheme; use the bare host (https only)"
        )));
    }
    if host.contains('@') || host.contains('/') || host.contains('\\') {
        return Err(SourceError::Down(format!(
            "{forge} host label must be a bare host (no userinfo, path, or backslash)"
        )));
    }
    Ok(())
}

/// The token for `var` from the environment: empty, blank, or
/// unset reads as no token. The value is trimmed on read: a pasted
/// token with surrounding whitespace is the token, not a rejection.
/// The sources re-trim on store, so a directly-constructed source
/// trims the same way.
pub(crate) fn env_token(var: &str) -> Option<String> {
    std::env::var(var)
        .ok()
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
}

/// Whether `var` supplies a token from the environment: non-blank
/// after trimming. The presence half of `env_token`, for call
/// sites that only need to know a credential value exists.
pub(crate) fn env_token_set(var: &str) -> bool {
    env_token(var).is_some()
}

/// Per-host tokens for one forge, keyed by normalized host: the
/// token for a host, or `None` when the host carries no token. The
/// plain token serves the default host only; a host without its own
/// token is unconfigured, never served by another host's token.
pub(crate) type HostTokens = HashMap<String, Option<String>>;

/// The host suffix shared by the per-host names: the host uppercased,
/// with every character that is not a letter, digit, or underscore
/// mapped to an underscore — the same rule geectl uses for its
/// per-alias credential variables, so operators learn one rule.
/// `ghe.example.com` reads `GHE_EXAMPLE_COM`. A `:` maps to `_` too,
/// so a raw label carrying one cannot silently compute an un-settable
/// name (validated config rejects `:` in labels, so the mapping is
/// unreachable from a loaded config). The per-host token variables
/// (`GITHUB_TOKEN_<HOST>`) and the per-host `github_repos_<HOST>`
/// config keys spell the host this way.
pub(crate) fn host_suffix(host: &str) -> String {
    host.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// The environment variable naming the token for `host` on a forge
/// whose plain token variable is `base` (`GITHUB_TOKEN` /
/// `GITLAB_TOKEN`): the host suffixed onto the plain variable.
/// `GITHUB_TOKEN` + `ghe.example.com` reads
/// `GITHUB_TOKEN_GHE_EXAMPLE_COM`.
pub(crate) fn host_token_var(base: &str, host: &str) -> String {
    format!("{base}_{}", host_suffix(host))
}

/// The token variable for `host` on a forge with plain variable
/// `base` and default host `default_host`: the plain variable on
/// the default host, the host-suffixed variable otherwise. The plain
/// token never serves a second host: a host without its own variable
/// reads unconfigured, never falls back.
pub(crate) fn token_var_for_host(base: &str, default_host: &str, host: &str) -> String {
    if host == default_host {
        base.to_string()
    } else {
        host_token_var(base, host)
    }
}

/// The per-host tokens for `hosts`, read through `read` — production
/// passes the process environment, tests pass a canned map — so the
/// covered path never depends on ambient environment. One entry per
/// host, first-seen wins on a repeated host: the token for the host,
/// or `None` when the host carries no token.
pub(crate) fn tokens_for_hosts(
    base: &str,
    default_host: &str,
    hosts: &[String],
    read: &dyn Fn(&str) -> Option<String>,
) -> HostTokens {
    let mut tokens = HostTokens::new();
    for host in hosts {
        let var = token_var_for_host(base, default_host, host);
        tokens.entry(host.clone()).or_insert_with(|| read(&var));
    }
    tokens
}

/// The scope one poll covers, as the daemon core passes it. The
/// core decides the scope (from the config's watch list) and the
/// limit; the sources only apply them — a source never decides
/// scope itself. The core must pass a scope on every poll: an
/// unscoped poll is the broad default, never a filter the source
/// chose.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PollScope {
    /// The repositories in scope (`project/package` on OBS,
    /// `owner/repo` on Gitea, `product/component` on Bugzilla), or
    /// empty for the broad default (every repository).
    pub repositories: Vec<String>,
    /// True when the scope admits nothing: a Listed scope with an
    /// empty list. Distinct from the broad default — an empty
    /// `repositories` admits everything, while an empty Listed list
    /// names no target, so it admits none. Set only by
    /// `PollScope::listed`; every other scope leaves it false.
    pub admit_none: bool,
    /// The most items one poll takes from one source, or None for
    /// the source's default (Bugzilla: its `POLL_LIMIT`; the geectl
    /// arms: no cap — the search itself is unbounded, so the cap
    /// applies to the polled items).
    pub limit: Option<usize>,
}

impl PollScope {
    /// A Listed scope for `projects`: exactly these targets — and
    /// none when the list is empty, unlike the broad default whose
    /// empty list admits everything. The one place the Listed
    /// empty-means-none rule lives on the poll side; the ingest
    /// side reads the same rule through `listed_admits` (see
    /// `Config::admits_target`).
    pub fn listed(projects: &[String]) -> Self {
        Self {
            repositories: projects.to_vec(),
            limit: None,
            admit_none: projects.is_empty(),
        }
    }

    /// True when `target` is in scope: every repository is in
    /// scope when the scope names none — unless the scope admits
    /// nothing (see `listed`).
    pub fn admits(&self, target: &str) -> bool {
        if self.admit_none {
            return false;
        }
        self.repositories.is_empty() || self.repositories.iter().any(|r| r == target)
    }

    /// The concrete per-page cap for a poll: the configured limit,
    /// saturated to `u32::MAX`, or `POLL_LIMIT` when the scope
    /// names none. The one place the resolution lives; all five
    /// REST polls read it, so a saturation or default change
    /// lands once.
    pub fn effective_limit(&self) -> u32 {
        self.limit
            .map(|limit| u32::try_from(limit).unwrap_or(u32::MAX))
            .unwrap_or(POLL_LIMIT)
    }
}

/// What one poll returns: the items found, and whether the poll
/// truncated — the list may omit open items: more items matched
/// than the limit asked for, a listed item cannot be keyed, a repo
/// cannot be read, or the page cap was hit. A truncated poll is
/// not a complete poll: the registry reports it, and the next
/// cycle re-polls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollPage {
    /// The items found. The limit bounds the foreign items: the
    /// acting user's own items ride along past it, because the
    /// discovery leg drops them before its cap — counting them
    /// against the limit would starve the leg of foreign rows.
    /// The queue keys them like any item.
    pub items: Vec<SourceItem>,
    /// True when the list is not complete: more items matched
    /// than the limit asked for, or a listed item cannot be
    /// keyed, so the poll cannot enumerate identities completely.
    pub truncated: bool,
}

/// The limit/truncation accounting one poll carries: the
/// effective limit, the foreign count against it, and whether
/// the list is known incomplete. Every REST poll restated this
/// trio; the rules are one rule — dedup before counting, a
/// duplicate or an unkeyable row truncates, exactly the limit
/// is complete and one past it truncates — so they live here
/// and each source keeps only its fetch shape and its
/// scope/assignee/status backstops.
pub(crate) struct PollLedger {
    limit: u32,
    foreign: usize,
    /// True once the list is known incomplete: more items than
    /// the limit, a duplicate or unkeyable row, a skipped row,
    /// or the page cap. A truncated poll never reads complete.
    pub(crate) truncated: bool,
}

impl PollLedger {
    /// A ledger for `scope`: the limit is the scope's
    /// effective limit, resolved once.
    pub(crate) fn new(scope: &PollScope) -> Self {
        PollLedger {
            limit: scope.effective_limit(),
            foreign: 0,
            truncated: false,
        }
    }

    /// The fixed page size for a limit-plus-one probe, capped
    /// at the forge's per-page maximum (`u32::MAX` for a forge
    /// with no cap): asking for one more than the limit is
    /// what tells a full window from a truncated one.
    pub(crate) fn probe_page_size(&self, cap: u32) -> u32 {
        self.limit.saturating_add(1).min(cap)
    }

    /// The page size for a poll that asks only for the slots
    /// still open plus the probe item, capped at the forge's
    /// per-page maximum: a page past the limit stops the sweep
    /// instead of fetching rows the poll cannot use.
    pub(crate) fn remaining_page_size(&self, kept: usize, cap: u32) -> u32 {
        self.limit
            .saturating_sub(u32::try_from(kept).unwrap_or(u32::MAX))
            .saturating_add(1)
            .min(cap)
    }

    /// Note an unkeyable row: it cannot be keyed or scoped, so
    /// the poll cannot enumerate identities completely — it
    /// reports truncated, and the row is dropped before
    /// counting, so it never consumes a limit slot a keyable
    /// row needs. Returns true when the caller must drop the
    /// row. Checked before the scope filter, so a named scope
    /// that cannot admit the row still blocks the sweep.
    pub(crate) fn drop_unkeyable(&mut self, unkeyable: bool) -> bool {
        if unkeyable {
            self.truncated = true;
        }
        unkeyable
    }

    /// Apply the shared row-admission verdict (see
    /// [`row_admission`]): true keeps the row; a filtered row
    /// drops silently, an unkeyable row drops and reports
    /// truncated. Dropped before counting either way, so a
    /// dropped row never consumes a limit slot.
    pub(crate) fn admit(&mut self, admission: RowAdmission) -> bool {
        match admission {
            RowAdmission::Admit => true,
            RowAdmission::DropFiltered => false,
            RowAdmission::DropUnkeyable => {
                self.truncated = true;
                false
            }
        }
    }

    /// Note a row the list parser skipped as malformed: the
    /// incomplete list reports truncated, never complete.
    pub(crate) fn note_skipped_row(&mut self, skipped: bool) {
        if skipped {
            self.truncated = true;
        }
    }

    /// Note truncation from a source-specific completeness
    /// signal (the page cap, a total that moved, a repo that
    /// cannot be read): the list is a prefix, never complete.
    pub(crate) fn note_truncated(&mut self) {
        self.truncated = true;
    }

    /// Count one kept row against the limit: only foreign rows
    /// count — the acting user's own items ride along past
    /// the limit, because the discovery leg drops them before
    /// its cap. Without an identity every row is foreign
    /// (see [`is_own_item`]).
    pub(crate) fn count_row(&mut self, own: bool) {
        if !own {
            self.foreign += 1;
        }
    }

    /// True when more foreign rows arrived than the limit
    /// takes: the poll truncates. Exactly the limit is a
    /// complete list, never a silent truncation.
    pub(crate) fn foreign_over_limit(&mut self) -> bool {
        if self.foreign > self.limit as usize {
            self.truncated = true;
            true
        } else {
            false
        }
    }

    /// True when more kept rows arrived than the limit takes
    /// (the assignee-only polls, where every kept row counts):
    /// the poll truncates, like the foreign count above.
    pub(crate) fn kept_over_limit(&mut self, kept: usize) -> bool {
        if kept > self.limit as usize {
            self.truncated = true;
            true
        } else {
            false
        }
    }

    /// True when the kept rows fill the limit exactly: with
    /// more known to exist, the caller truncates instead of
    /// fetching a page that cannot add a slot.
    pub(crate) fn kept_at_limit(&self, kept: usize) -> bool {
        kept >= self.limit as usize
    }

    /// Keep the acting user's own rows and the first `limit`
    /// foreign rows, in list order: the limit bounds foreign
    /// items only.
    pub(crate) fn retain_foreign<T>(&self, items: &mut Vec<T>, own: impl Fn(&T) -> bool) {
        let mut foreign_kept = 0usize;
        items.retain(|item| {
            if own(item) {
                true
            } else {
                foreign_kept += 1;
                foreign_kept <= self.limit as usize
            }
        });
    }

    /// Finish an assignee-only poll: keep the first `limit`
    /// items (the probe row past it only proved truncation).
    pub(crate) fn finish_capped(self, mut items: Vec<SourceItem>) -> PollPage {
        items.truncate(self.limit as usize);
        PollPage {
            items,
            truncated: self.truncated,
        }
    }

    /// Finish a foreign-limit poll after [`retain_foreign`]
    /// (Self::retain_foreign): own items ride along past the
    /// limit, so nothing truncates here.
    pub(crate) fn finish(self, items: Vec<SourceItem>) -> PollPage {
        PollPage {
            items,
            truncated: self.truncated,
        }
    }
}

/// The admission verdict for one listed row: the shared
/// backstop every REST poll applies to an answer it asked the
/// server to filter. The query is never trusted — a row the
/// server returned outside the asked-for set is judged here,
/// the same way on every forge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowAdmission {
    /// The row is keyable and inside the asked-for set: keep it.
    Admit,
    /// The row is keyable but provably outside the asked-for
    /// set (a closed pull, another project's issue): drop it
    /// silently. The list stays complete — the row's absence
    /// is the correct answer, so a sweep may retire it.
    DropFiltered,
    /// The row cannot be keyed (a zero id, no target) or its
    /// state cannot be read (empty or unknown spelling, never
    /// rewritten to the open spelling): drop it and report
    /// truncated, because the poll cannot enumerate identities
    /// completely and a complete poll would sweep rows it
    /// never proved absent.
    DropUnkeyable,
}

/// True when a pull-request summary is an open row on
/// `forge`'s own arm: the arm search asked for open rows on
/// its own backend, so a summary from the other arm or
/// carrying a non-open status is malformed for the poll, leg,
/// or scan that listed it and never ingests under this forge.
/// The one admission predicate for a summary — the registry
/// poll, the discovery leg, and the review-queue scan all
/// read it, never a re-spelling.
pub(crate) fn summary_is_open_on_arm(summary: &PullRequestSummary, forge: ForgeKind) -> bool {
    summary.status == PullRequestStatus::Open
        && matches!(
            (forge, &summary.reference),
            (ForgeKind::Obs, PullRequestRef::Obs(_))
                | (ForgeKind::Gitea, PullRequestRef::Gitea { .. })
        )
}

/// Judge one listed row: `keyable` says the row carries a
/// positive id and a target; `admitted` says whether it is
/// inside the asked-for set — `Some(true)` inside,
/// `Some(false)` provably outside, `None` when the row does
/// not say (an empty or unknown state spelling). One rule for
/// every forge, so the filtered/unkeyable split cannot drift
/// per source.
pub(crate) fn row_admission(keyable: bool, admitted: Option<bool>) -> RowAdmission {
    if !keyable {
        return RowAdmission::DropUnkeyable;
    }
    match admitted {
        Some(true) => RowAdmission::Admit,
        Some(false) => RowAdmission::DropFiltered,
        None => RowAdmission::DropUnkeyable,
    }
}

/// What a repeated row means for the poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowVerdict {
    /// Keep processing the row: it is fresh.
    Proceed,
    /// Keep processing the row: it repeats an identity whose
    /// earlier copies the filters all dropped — a dropped
    /// copy never poisons a valid later copy. The repeat
    /// still truncates, and diagnostics must not claim this
    /// row was skipped: no copy is retained yet.
    ProceedRepeat,
    /// Drop the row before counting: a copy is already kept,
    /// so it neither duplicates the item nor consumes a
    /// limit slot.
    DropKeptRepeat,
}

/// The duplicate-row rule one poll carries, keyed by the
/// forge's row identity: a repeated row (the list shifted
/// mid-poll) reports truncated — the raw count no longer
/// proves complete enumeration, and a complete poll would
/// sweep the rows never seen — and a copy already kept is
/// dropped before counting. The raw and kept sets are
/// separate because a copy the scope/assignee/status filters
/// drop must not poison a valid later copy.
pub(crate) struct RowDedup<K> {
    raw: HashSet<K>,
    kept: HashSet<K>,
}

impl<K: Eq + Hash> RowDedup<K> {
    pub(crate) fn new() -> Self {
        RowDedup {
            raw: HashSet::new(),
            kept: HashSet::new(),
        }
    }

    /// Observe one raw row before the filters: a repeat
    /// truncates, and drops only when a copy is already kept.
    pub(crate) fn observe(&mut self, key: &K, truncated: &mut bool) -> RowVerdict
    where
        K: Clone,
    {
        // Membership first: a repeat clones nothing.
        if self.raw.contains(key) {
            *truncated = true;
            if self.kept.contains(key) {
                return RowVerdict::DropKeptRepeat;
            }
            return RowVerdict::ProceedRepeat;
        }
        self.raw.insert(key.clone());
        RowVerdict::Proceed
    }

    /// Observe one raw row within one leg of a multi-leg poll
    /// (Redmine's assignee legs): a repeat within the leg
    /// truncates, but never drops by itself — the kept set is
    /// poll-wide, and a repeat across legs is the legs
    /// overlapping, not a shifted window.
    pub(crate) fn observe_raw(&mut self, key: K, truncated: &mut bool) {
        if !self.raw.insert(key) {
            *truncated = true;
        }
    }

    /// True when a copy of `key` is already kept.
    pub(crate) fn is_kept(&self, key: &K) -> bool {
        self.kept.contains(key)
    }

    /// Mark `key` kept: only rows that pass every filter are
    /// marked, so a dropped row never poisons a later copy.
    pub(crate) fn mark_kept(&mut self, key: K) {
        self.kept.insert(key);
    }
}

/// The fair share of a shared page budget across the legs of
/// one poll (GitHub's repos, Redmine's assignee legs): the
/// first `budget % legs` legs get one page over the floor,
/// the rest get the floor, and a leg may spend the unused
/// share of the legs before it but never the share reserved
/// for the legs after it — a busy first leg cannot starve
/// the tail. The shares sum exactly to the budget.
pub(crate) struct PageShares {
    base: u32,
    extra: u32,
}

impl PageShares {
    /// Shares of `budget` over `legs` legs. The division runs
    /// even with zero legs, so the divisor clamps to one.
    pub(crate) fn new(budget: u32, legs: u32) -> Self {
        let legs = legs.max(1);
        PageShares {
            base: budget / legs,
            extra: budget % legs,
        }
    }

    /// The pages leg `index` (0-based) may still spend: its
    /// allocation through itself less the pages spent so far.
    pub(crate) fn allowance(&self, index: u32, spent: u32) -> u32 {
        let through = index.saturating_add(1);
        through
            .saturating_mul(self.base)
            .saturating_add(through.min(self.extra))
            .saturating_sub(spent)
    }
}

/// The acting identity, read best-effort: a transient failure
/// polls without an identity (every item counts foreign, and
/// the discovery leg reads UNKNOWN from the missing identity)
/// instead of failing the poll. A rejected token fails the
/// poll here: listing would present the same rejected token
/// again, and a list that happened to accept it would read as
/// credentials fine while the identity read keeps rejecting
/// every cycle.
pub(crate) fn best_effort_identity(
    forge: &str,
    result: Result<String, SourceError>,
) -> Result<Option<String>, SourceError> {
    match result {
        Ok(login) => Ok(Some(login)),
        Err(error) if matches!(error, SourceError::AuthRejected(_)) => {
            crate::error::note_auth_rejection(error.to_string());
            Err(error)
        }
        Err(error) => {
            eprintln!(
                "{forge}: acting identity read failed ({error}): polling without an identity; own items count against the limit and the discovery leg reads UNKNOWN"
            );
            Ok(None)
        }
    }
}

/// True when `author` is the acting user on `forge`, by the
/// forge's login case rule. Without an identity nothing is
/// own: every item counts foreign, the limit may truncate,
/// and the next cycle re-polls — never a silent loss.
pub(crate) fn is_own_item(forge: ForgeKind, identity: Option<&str>, author: &str) -> bool {
    identity.is_some_and(|id| forge.logins_equal(id, author))
}

/// A pollable forge source: poll for new items, describe the forge,
/// report health.
///
/// The trait is object-safe on purpose: the registry holds one
/// boxed source per configured forge.
pub trait ForgeSource {
    /// The forge this source polls.
    fn kind(&self) -> ForgeKind;

    /// The forge and instance this source polls.
    fn describe(&self) -> ForgeDescription;

    /// The health as the source reports it: Up when it is
    /// configured, NotConfigured when it is not. No implementation
    /// tracks poll outcomes — a failed poll does not turn health
    /// Down; poll failures surface as [`SourceError`] from
    /// [`poll`](ForgeSource::poll) and as per-forge outcomes in
    /// the registry instead. `Down` is the variant a poll-tracking
    /// implementation would return; none returns it yet.
    fn health(&self) -> SourceHealth;

    /// Poll for new items in `scope`. A down forge returns
    /// [`SourceError::Down`]; an unconfigured one
    /// [`SourceError::NotConfigured`]; a malformed response
    /// [`SourceError::WrongResponse`]. A successful poll returns
    /// the items found (possibly none) — never an error for an
    /// empty forge — in a [`PollPage`] that says whether the poll
    /// truncated (the list may omit open items).
    fn poll(&self, scope: &PollScope) -> Result<PollPage, SourceError>;

    /// Poll for the listing only, without the detail reads: the
    /// items carry the listing's fields (head, asks, assignees)
    /// with empty review/check states. Reviewer discovery
    /// classifies rows off the list alone, so it polls this way
    /// instead of spending the detail budget on enrichment it
    /// never reads. The default polls fully: a source whose poll
    /// reads no detail polls the same either way, and only a
    /// source that enriches overrides this.
    fn poll_listing(&self, scope: &PollScope) -> Result<PollPage, SourceError> {
        self.poll(scope)
    }
}

/// An inert source: registered so the poll report names the forge,
/// but polling nothing. Used when a forge's source is missing or
/// NotConfigured — for any kind. The registry registers the inert
/// stand-in with the reason and builds the live source when the
/// forge is configured.
pub struct InertSource {
    kind: ForgeKind,
    instance: String,
    reason: String,
}

impl InertSource {
    /// An inert source for `kind` with the reason it polls nothing.
    /// The instance is the forge name (nothing was configured).
    pub fn new(kind: ForgeKind, reason: impl Into<String>) -> Self {
        let instance = kind.as_str().to_string();
        InertSource {
            kind,
            instance,
            reason: reason.into(),
        }
    }

    /// An inert source for `kind` on the configured `instance`,
    /// with the reason it polls nothing: the poll report names the
    /// instance the config listed, not just the forge.
    pub fn with_instance(kind: ForgeKind, instance: &str, reason: impl Into<String>) -> Self {
        InertSource {
            kind,
            instance: instance.to_string(),
            reason: reason.into(),
        }
    }
}

impl ForgeSource for InertSource {
    fn kind(&self) -> ForgeKind {
        self.kind
    }

    fn describe(&self) -> ForgeDescription {
        ForgeDescription {
            kind: self.kind,
            instance: self.instance.clone(),
            label: format!("{} (not configured)", self.kind.as_str()),
        }
    }

    fn health(&self) -> SourceHealth {
        SourceHealth::NotConfigured {
            reason: self.reason.clone(),
        }
    }

    fn poll(&self, _scope: &PollScope) -> Result<PollPage, SourceError> {
        Err(SourceError::NotConfigured(self.reason.clone()))
    }
}

/// The queue handle for an OBS submit request on `instance`.
pub fn obs_handle(instance: &str, id: u64) -> String {
    format!("{}{instance}:{id}", ForgeKind::Obs.handle_prefix())
}

/// The queue handle for a Gitea pull request on `instance`.
pub fn gitea_handle(instance: &str, owner: &str, repo: &str, number: u64) -> String {
    format!(
        "{}{instance}:{owner}/{repo}#{number}",
        ForgeKind::Gitea.handle_prefix()
    )
}

/// The queue handle for a GitHub pull request on `instance`.
pub fn github_handle(instance: &str, owner: &str, repo: &str, number: u64) -> String {
    format!(
        "{}{instance}:{owner}/{repo}#{number}",
        ForgeKind::GitHub.handle_prefix()
    )
}

/// The queue handle for a GitLab merge request on `instance`.
/// Identity keys on the numeric project id, stable across a
/// rename.
pub fn gitlab_handle(instance: &str, project_id: u64, iid: u64) -> String {
    format!(
        "{}{instance}:{project_id}!{iid}",
        ForgeKind::GitLab.handle_prefix()
    )
}

/// The queue handle for a Bugzilla bug on `instance`.
pub fn bugzilla_handle(instance: &str, id: u64) -> String {
    format!("{}{instance}:{id}", ForgeKind::Bugwarden.handle_prefix())
}

/// The queue handle for a Jira issue on `instance`.
pub fn jira_handle(instance: &str, key: &str) -> String {
    format!("{}{instance}:{key}", ForgeKind::Jira.handle_prefix())
}

/// The queue handle for a Redmine issue on `instance`.
pub fn redmine_handle(instance: &str, id: u64) -> String {
    format!("{}{instance}:{id}", ForgeKind::Redmine.handle_prefix())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_scope_effective_limit() {
        // No limit names the default; a configured limit
        // passes through; a limit past u32 saturates.
        let scope = PollScope::listed(&[]);
        assert_eq!(scope.effective_limit(), POLL_LIMIT);
        let scope = PollScope {
            repositories: vec![],
            limit: Some(5),
            admit_none: false,
        };
        assert_eq!(scope.effective_limit(), 5);
        let scope = PollScope {
            repositories: vec![],
            limit: Some(usize::MAX),
            admit_none: false,
        };
        assert_eq!(scope.effective_limit(), u32::MAX);
    }

    #[test]
    fn forge_kind_round_trips() {
        for (name, kind) in [
            ("obs", ForgeKind::Obs),
            ("gitea", ForgeKind::Gitea),
            ("bugwarden", ForgeKind::Bugwarden),
            ("github", ForgeKind::GitHub),
            ("gitlab", ForgeKind::GitLab),
            ("jira", ForgeKind::Jira),
            ("redmine", ForgeKind::Redmine),
        ] {
            assert_eq!(kind.as_str(), name);
            assert_eq!(name.parse::<ForgeKind>().unwrap(), kind);
        }
        assert!("bitbucket".parse::<ForgeKind>().is_err());
    }

    #[test]
    fn has_handle_prefix_matches_only_forge_handles() {
        // Every builder handle starts with a forge prefix;
        // anything else — a bare word, a word that merely
        // starts with a forge name, a handle-shaped string
        // without the prefix — is not a handle.
        assert!(ForgeKind::has_handle_prefix("obs:1"));
        assert!(ForgeKind::has_handle_prefix(
            "gitea:production:owner/repo#12"
        ));
        assert!(ForgeKind::has_handle_prefix(
            "github:github.com:geckonia/freshcrab#12"
        ));
        assert!(ForgeKind::has_handle_prefix(
            "gitlab:gitlab.example.com:42!7"
        ));
        assert!(ForgeKind::has_handle_prefix("bugzilla:production:123"));
        assert!(ForgeKind::has_handle_prefix("jira:production:KEY-1"));
        assert!(ForgeKind::has_handle_prefix("redmine:production:123"));
        assert!(!ForgeKind::has_handle_prefix("unscannable"));
        assert!(!ForgeKind::has_handle_prefix("obsolete:1"));
        assert!(!ForgeKind::has_handle_prefix("production:obs:1"));
        assert!(!ForgeKind::has_handle_prefix("obs"));
        assert!(!ForgeKind::has_handle_prefix(""));
    }

    #[test]
    fn forge_kind_handle_prefix_is_not_as_str() {
        // The handle prefix is its own table, not derived
        // from the config spelling — Bugwarden handles carry
        // `bugzilla:`, not `bugwarden:`.
        assert_eq!(ForgeKind::Obs.handle_prefix(), "obs:");
        assert_eq!(ForgeKind::Gitea.handle_prefix(), "gitea:");
        assert_eq!(ForgeKind::Bugwarden.handle_prefix(), "bugzilla:");
        assert_eq!(ForgeKind::GitHub.handle_prefix(), "github:");
        assert_eq!(ForgeKind::GitLab.handle_prefix(), "gitlab:");
        assert_eq!(ForgeKind::Jira.handle_prefix(), "jira:");
        assert_eq!(ForgeKind::Redmine.handle_prefix(), "redmine:");
    }

    #[test]
    fn geectl_covered_forges() {
        assert!(ForgeKind::Obs.is_geectl_covered());
        assert!(ForgeKind::Gitea.is_geectl_covered());
        assert!(!ForgeKind::Bugwarden.is_geectl_covered());
        assert!(!ForgeKind::GitHub.is_geectl_covered());
    }

    #[test]
    fn swept_on_absence_covers_github_gitlab_bugwarden_jira_and_redmine() {
        assert!(ForgeKind::GitHub.is_swept_on_absence());
        assert!(ForgeKind::GitLab.is_swept_on_absence());
        assert!(ForgeKind::Bugwarden.is_swept_on_absence());
        assert!(ForgeKind::Jira.is_swept_on_absence());
        assert!(ForgeKind::Redmine.is_swept_on_absence());
        assert!(!ForgeKind::Obs.is_swept_on_absence());
        assert!(!ForgeKind::Gitea.is_swept_on_absence());
    }

    #[test]
    fn normalize_login_folds_case_insensitive_forges_only() {
        assert_eq!(ForgeKind::GitHub.normalize_login("SomeOne"), "someone");
        assert_eq!(ForgeKind::Gitea.normalize_login("SomeOne"), "someone");
        assert_eq!(ForgeKind::Obs.normalize_login("SomeOne"), "SomeOne");
        assert_eq!(ForgeKind::GitLab.normalize_login("SomeOne"), "someone");
        assert_eq!(ForgeKind::Bugwarden.normalize_login("SomeOne"), "SomeOne");
        assert_eq!(ForgeKind::Jira.normalize_login("SomeOne"), "SomeOne");
        assert_eq!(ForgeKind::Redmine.normalize_login("SomeOne"), "SomeOne");
        assert_eq!(ForgeKind::GitHub.normalize_login("someone"), "someone");
        assert_eq!(ForgeKind::Obs.normalize_login("someone"), "someone");
        assert!(ForgeKind::GitHub.logins_equal("SomeOne", "someone"));
        assert!(ForgeKind::Gitea.logins_equal("SomeOne", "SOMEONE"));
        assert!(ForgeKind::GitLab.logins_equal("SomeOne", "someone"));
        assert!(!ForgeKind::Obs.logins_equal("SomeOne", "someone"));
        assert!(ForgeKind::Obs.logins_equal("someone", "someone"));
        assert!(!ForgeKind::GitHub.logins_equal("alice", "bob"));
    }

    #[test]
    fn inert_source_reports_not_configured() {
        let source = InertSource::new(ForgeKind::GitHub, "no GitHub client yet");
        assert_eq!(source.kind(), ForgeKind::GitHub);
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
    fn parse_list_rows_reports_the_raw_row_count() {
        #[derive(Debug, PartialEq, serde::Deserialize)]
        struct Row {
            n: u64,
        }
        // A full page with one bad row still counts as full: the
        // raw count is the row count before any row is dropped,
        // so the caller's exhaustion check keys on it instead of
        // the parsed length.
        let body = r#"[{"n": 1}, {"n": "bad"}, {"n": 3}]"#;
        let (rows, skipped, raw): (Vec<Row>, bool, usize) =
            parse_list_rows(body, "github", "github pulls response").unwrap();
        assert_eq!(raw, 3);
        assert!(skipped);
        assert_eq!(rows, vec![Row { n: 1 }, Row { n: 3 }]);
    }

    #[test]
    fn handles_match_the_design_key_shapes() {
        assert_eq!(
            obs_handle("api.opensuse.org", 140328),
            "obs:api.opensuse.org:140328"
        );
        assert_eq!(
            gitea_handle("src.opensuse.org", "openSUSE", "geectl", 42),
            "gitea:src.opensuse.org:openSUSE/geectl#42"
        );
        assert_eq!(
            github_handle("github.com", "geckonia", "freshcrab", 12),
            "github:github.com:geckonia/freshcrab#12"
        );
        assert_eq!(
            gitlab_handle("gitlab.example.com", 42, 7),
            "gitlab:gitlab.example.com:42!7"
        );
        assert_eq!(
            bugzilla_handle("bugzilla.opensuse.org", 1285892),
            "bugzilla:bugzilla.opensuse.org:1285892"
        );
        assert_eq!(
            jira_handle("jira.opensuse.org", "OBS-123"),
            "jira:jira.opensuse.org:OBS-123"
        );
        assert_eq!(
            redmine_handle("progress.opensuse.org", 12345),
            "redmine:progress.opensuse.org:12345"
        );
    }

    #[test]
    fn host_token_var_uppercases_and_underscores() {
        assert_eq!(
            host_token_var("GITHUB_TOKEN", "ghe.example.com"),
            "GITHUB_TOKEN_GHE_EXAMPLE_COM"
        );
        assert_eq!(
            host_token_var("GITLAB_TOKEN", "gitlab-example.org"),
            "GITLAB_TOKEN_GITLAB_EXAMPLE_ORG"
        );
        // A colon maps to an underscore too, so no character in a
        // raw label can produce an un-settable variable name.
        assert_eq!(
            host_token_var("GITHUB_TOKEN", "ghe.example.com:8443"),
            "GITHUB_TOKEN_GHE_EXAMPLE_COM_8443"
        );
    }

    #[test]
    fn token_var_for_host_is_plain_on_the_default_host_only() {
        assert_eq!(
            token_var_for_host("GITHUB_TOKEN", "github.com", "github.com"),
            "GITHUB_TOKEN"
        );
        assert_eq!(
            token_var_for_host("GITHUB_TOKEN", "github.com", "ghe.example.com"),
            "GITHUB_TOKEN_GHE_EXAMPLE_COM"
        );
        assert_eq!(
            token_var_for_host("GITLAB_TOKEN", "gitlab.com", "gitlab.example.com"),
            "GITLAB_TOKEN_GITLAB_EXAMPLE_COM"
        );
    }

    #[test]
    fn tokens_for_hosts_reads_plain_for_default_and_suffixed_for_second_host() {
        // The reader is canned, so the covered path never depends
        // on ambient environment: the plain token serves the
        // default host, the suffixed token the second host, and a
        // host with neither reads None — never the plain token.
        let read = |var: &str| match var {
            "GITHUB_TOKEN" => Some("tok-default".to_string()),
            "GITHUB_TOKEN_GHE_EXAMPLE_COM" => Some("tok-ghe".to_string()),
            _ => None,
        };
        let hosts = [
            "github.com".to_string(),
            "ghe.example.com".to_string(),
            "other.example.com".to_string(),
        ];
        let tokens = tokens_for_hosts("GITHUB_TOKEN", "github.com", &hosts, &read);
        assert_eq!(
            tokens.get("github.com"),
            Some(&Some("tok-default".to_string()))
        );
        assert_eq!(
            tokens.get("ghe.example.com"),
            Some(&Some("tok-ghe".to_string()))
        );
        assert_eq!(tokens.get("other.example.com"), Some(&None));
    }
    #[test]
    fn source_item_new_defaults_the_unread_fields_empty() {
        let item = SourceItem::new(
            "jira:example:KEY-1".to_string(),
            ForgeKind::Jira,
            "example".to_string(),
            "title".to_string(),
            "reporter".to_string(),
            ItemKind::Bug,
            "new".to_string(),
            "KEY".to_string(),
        )
        .with_instance_url("https://jira.example".to_string());
        assert_eq!(item.instance_url, "https://jira.example");
        assert!(item.assignees.is_empty());
        assert!(item.asked_reviewers.is_empty());
        assert!(item.asked_teams.is_empty());
        assert_eq!(item.head, "");
        assert_eq!(item.review_state, "");
        assert!(item.reviews.is_empty());
        assert_eq!(item.review_sha, "");
        assert_eq!(item.check_state, "");
        assert!(item.checks.is_empty());
        assert_eq!(item.check_sha, "");
    }

    #[test]
    fn row_dedup_repeat_truncates_and_drops_only_a_kept_copy() {
        let mut dedup: RowDedup<u64> = RowDedup::new();
        let mut truncated = false;
        // Fresh row, dropped by a filter (never marked kept):
        // the repeat truncates but still proceeds, so a valid
        // later copy is not poisoned.
        assert_eq!(dedup.observe(&7, &mut truncated), RowVerdict::Proceed);
        assert!(!truncated);
        assert_eq!(dedup.observe(&7, &mut truncated), RowVerdict::ProceedRepeat);
        assert!(truncated);
        // Once kept, a repeat drops before counting.
        dedup.mark_kept(7);
        assert_eq!(
            dedup.observe(&7, &mut truncated),
            RowVerdict::DropKeptRepeat
        );
        assert!(dedup.is_kept(&7));
        assert!(!dedup.is_kept(&8));
    }

    #[test]
    fn poll_ledger_counts_foreign_only_and_truncates_past_the_limit() {
        let scope = PollScope {
            repositories: vec![],
            limit: Some(2),
            admit_none: false,
        };
        let mut ledger = PollLedger::new(&scope);
        assert_eq!(ledger.probe_page_size(u32::MAX), 3);
        assert_eq!(ledger.probe_page_size(2), 2);
        assert_eq!(ledger.remaining_page_size(1, POLL_LIMIT), 2);
        assert_eq!(ledger.remaining_page_size(5, POLL_LIMIT), 1);
        // Own rows never count; exactly the limit is complete.
        ledger.count_row(true);
        ledger.count_row(false);
        ledger.count_row(false);
        assert!(!ledger.foreign_over_limit());
        assert!(!ledger.truncated);
        // One past the limit truncates.
        ledger.count_row(false);
        assert!(ledger.foreign_over_limit());
        assert!(ledger.truncated);
        // Retain keeps own rows plus the first limit foreign.
        let mut rows = vec!["own", "f1", "f2", "f3"];
        ledger.retain_foreign(&mut rows, |row| *row == "own");
        assert_eq!(rows, vec!["own", "f1", "f2"]);
    }

    #[test]
    fn poll_ledger_unkeyable_and_kept_over_limit_truncate() {
        let scope = PollScope {
            repositories: vec![],
            limit: Some(1),
            admit_none: false,
        };
        let mut ledger = PollLedger::new(&scope);
        assert!(!ledger.drop_unkeyable(false));
        assert!(!ledger.truncated);
        assert!(ledger.drop_unkeyable(true));
        assert!(ledger.truncated);
        assert!(!ledger.kept_at_limit(0));
        assert!(ledger.kept_at_limit(1));
        assert!(!ledger.kept_over_limit(1));
        assert!(ledger.kept_over_limit(2));
    }

    #[test]
    fn page_shares_are_fair_and_never_spend_the_tail_share() {
        // Budget 10 over 3 legs: shares 4, 3, 3.
        let shares = PageShares::new(MAX_POLL_PAGES, 3);
        assert_eq!(shares.allowance(0, 0), 4);
        // Leg 0 spent 1: leg 1 may spend its share plus the
        // unused share before it (7 allocated through leg 1).
        assert_eq!(shares.allowance(1, 1), 6);
        assert_eq!(shares.allowance(2, 7), 3);
        // Zero legs clamps the divisor instead of dividing by 0.
        assert_eq!(PageShares::new(MAX_POLL_PAGES, 0).allowance(0, 0), 10);
        // More legs than the budget: floor 0, first legs get 1.
        let shares = PageShares::new(MAX_POLL_PAGES, 12);
        assert_eq!(shares.allowance(0, 0), 1);
        assert_eq!(shares.allowance(11, 10), 0);
    }

    #[test]
    fn best_effort_identity_polls_without_identity_but_not_on_rejection() {
        assert_eq!(
            best_effort_identity("github", Ok("someone".to_string())).unwrap(),
            Some("someone".to_string())
        );
        assert_eq!(
            best_effort_identity("github", Err(SourceError::Down("unreachable".to_string())))
                .unwrap(),
            None
        );
        assert!(matches!(
            best_effort_identity(
                "github",
                Err(SourceError::AuthRejected("rejected".to_string()))
            ),
            Err(SourceError::AuthRejected(_))
        ));
        assert!(is_own_item(ForgeKind::GitHub, Some("SomeOne"), "someone"));
        assert!(!is_own_item(ForgeKind::GitHub, None, "someone"));
        assert!(!is_own_item(ForgeKind::Obs, Some("SomeOne"), "someone"));
    }
}

#[cfg(test)]
mod forge_kind_tests {
    use super::*;
    use std::collections::HashSet;
    use std::str::FromStr;

    #[test]
    fn all_forge_kinds_round_trip_without_duplicates() {
        let names: HashSet<&str> = ForgeKind::ALL.iter().map(|forge| forge.as_str()).collect();
        assert_eq!(names.len(), ForgeKind::ALL.len());
        for forge in ForgeKind::ALL {
            assert_eq!(ForgeKind::from_str(forge.as_str()).unwrap(), forge);
        }
    }

    #[test]
    fn all_forge_kind_handle_prefixes_are_unique() {
        // Independent of the forge-name round trip above: the
        // prefix table is its own table (Bugwarden handles carry
        // `bugzilla:`, not `bugwarden:`), so distinct names do
        // not imply distinct prefixes. Checking
        // `has_handle_prefix(forge.handle_prefix())` cannot pin
        // this — each prefix is checked against all prefixes,
        // including itself, so it passes even on a duplicate.
        let prefixes: HashSet<&str> = ForgeKind::ALL
            .iter()
            .map(|forge| forge.handle_prefix())
            .collect();
        assert_eq!(prefixes.len(), ForgeKind::ALL.len());
        for forge in ForgeKind::ALL {
            // Exactly one forge's prefix matches: a duplicate, or
            // one prefix that is a prefix of another, would match
            // two and make handles ambiguous.
            let matches = ForgeKind::ALL
                .iter()
                .filter(|other| forge.handle_prefix().starts_with(other.handle_prefix()))
                .count();
            assert_eq!(matches, 1, "handle prefix {:?}", forge.handle_prefix());
        }
        // Negative cases: the config name is not a handle prefix
        // where the two tables differ, and an unknown forge is
        // not a handle at all.
        assert!(!ForgeKind::has_handle_prefix("bugwarden:production:123"));
        assert!(!ForgeKind::has_handle_prefix("unknown:production:123"));
    }
}
