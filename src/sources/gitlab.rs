//! The GitLab source: open merge requests on the instance,
//! polled into the queue.
//!
//! GitLab is not geectl-covered, so this source reads it directly
//! over the shared HTTP client, following the bugwarden pattern
//! (`src/sources/bugwarden.rs`): a plain GET on the REST API, the
//! limit-plus-one probe, a shared page budget, and a client-side
//! scope filter as the authoritative backstop. No client crate.
//! The poll reads only; it files nothing. The act surface
//! (`comment` / `request_changes`) writes only against a
//! re-read opened merge request whose head still matches the
//! caller's binding, and refuses on any unread or moved state.
//!
//! The poll reads the acting identity once per cycle (`GET /user`)
//! and the global open merge request list
//! (`GET /merge_requests?state=opened&scope=all`), with the list
//! carrying author, assignees, and reviewers, so the discovery
//! classifier needs no per-row detail read. The identity read is
//! best-effort for a transient failure: the poll lists
//! without an identity (every item counts foreign) and the discovery
//! legs read UNKNOWN from the missing identity, so a transient
//! user-read failure cannot fail an ingest-only poll. A rejected
//! token is not transient: the poll fails on it there and never
//! presents the token again. GitLab merge request
//! reviewers are users; there is no team review-request on this
//! forge. The identity keys on the numeric project id, stable
//! across a rename; the target is the project full path, empty
//! when underivable.

use crate::error::map_keyed_error;
use crate::http::{HttpClient, HttpError};
use crate::sources::{
    DirectDetail, ForgeDescription, ForgeKind, ForgeSource, ItemKind, MAX_POLL_PAGES, PartialPoll,
    PollLedger, PollPage, PollScope, RowDedup, RowVerdict, SourceCheck, SourceError, SourceHealth,
    SourceItem, SourceReview, best_effort_identity, gitlab_handle, is_own_item,
    parse_failure_description, parse_list_rows, reject_non_bare_host, row_admission,
};
use serde::Deserialize;
use std::cell::RefCell;

/// The most merge requests one list page asks for. GitLab caps
/// `per_page` at 100 and silently serves 100 for a larger value,
/// so asking for more would read a full page as the last one: the
/// page size stays at the cap, and the probe continues onto the
/// next page whenever a page arrives full.
const GITLAB_MAX_PER_PAGE: u32 = 100;

/// The acting user: the `username` from `GET /user`. Required: a
/// response without it is malformed.
#[derive(Debug, Clone, Deserialize)]
struct GitLabUser {
    username: String,
}

/// The `references` block on a merge request row: `full` carries
/// the project full path with the `!iid` suffix
/// (`group/project!7`).
#[derive(Debug, Clone, Deserialize)]
struct GitLabReferences {
    #[serde(default)]
    full: String,
}

/// One merge request from the global list answer. Unknown fields
/// are ignored; the answer shape is GitLab's, not freshcrab's.
/// `author`, `project_id`, `iid`, `assignees`, and `reviewers`
/// are required: a row without one of them parses as no row at
/// all — the poll skips it and reports truncated, so the
/// incomplete list never reads as complete — never as an item
/// with a default. The `references` block is not required: a row
/// without it carries an empty target.
#[derive(Debug, Clone, Deserialize)]
struct GitLabMergeRequest {
    iid: u64,
    project_id: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    state: String,
    author: GitLabUser,
    assignees: Vec<GitLabUser>,
    reviewers: Vec<GitLabUser>,
    #[serde(default)]
    references: Option<GitLabReferences>,
    /// The head SHA the list carries; empty when the row omits
    /// it, so the item carries no head binding rather than a
    /// guessed one.
    #[serde(default)]
    sha: String,
    #[serde(default)]
    draft: Option<bool>,
    #[serde(default)]
    has_conflicts: Option<bool>,
    #[serde(default)]
    head_pipeline: Option<GitLabPipeline>,
}

/// The head pipeline on a merge request row/detail.
#[derive(Debug, Clone, Deserialize)]
struct GitLabPipeline {
    #[serde(default)]
    status: String,
    #[serde(default)]
    sha: String,
}

/// Map a head pipeline onto the shared check vocabulary at
/// `head`: a pipeline for another SHA reads stale, never this
/// head's verdict; no pipeline reads `none` (read, not
/// assumed green).
fn pipeline_checks(pipeline: Option<&GitLabPipeline>, head: &str) -> (String, Vec<SourceCheck>) {
    let Some(pipeline) = pipeline else {
        return ("none".to_string(), Vec::new());
    };
    // An empty pipeline sha binds to no head: stale, never
    // this head's verdict by fall-through.
    if pipeline.sha.is_empty() || pipeline.sha != head {
        return ("stale".to_string(), Vec::new());
    }
    let state = match pipeline.status.as_str() {
        "success" => "success",
        "failed" => "failed",
        "canceled" | "skipped" => "skipped",
        _ => "pending",
    };
    let aggregate = match state {
        "success" => "success",
        "failed" => "failed",
        "skipped" => "none",
        _ => "pending",
    };
    (
        aggregate.to_string(),
        vec![SourceCheck {
            name: "pipeline".to_string(),
            app: "gitlab".to_string(),
            state: state.to_string(),
            when: None,
            event_id: None,
        }],
    )
}

/// The project full path for a merge request row: the
/// `references.full` value without its trailing `!iid` suffix.
/// Empty when the row carries no references, no full value, or a
/// full value without the suffix.
fn project_path(mr: &GitLabMergeRequest) -> String {
    let Some(references) = &mr.references else {
        return String::new();
    };
    let suffix = format!("!{}", mr.iid);
    references
        .full
        .strip_suffix(&suffix)
        .unwrap_or("")
        .to_string()
}

/// The default host: the cloud host, served by the plain `GITLAB_TOKEN`.
pub(crate) const DEFAULT_HOST: &str = "gitlab.com";

/// The plain token variable serving the default host; a non-default
/// host reads the host-suffixed form (`token_var_for_host`). One
/// spelling, shared by every reader and the deployment checks.
pub(crate) const TOKEN_ENV: &str = "GITLAB_TOKEN";

/// The GitLab source: polls GitLab for open merge requests into
/// the queue.
pub struct GitLabSource<'a> {
    http: &'a dyn HttpClient,
    host: String,
    token: Option<String>,
    /// The acting username from `GET /user`, read once per cycle
    /// and kept for the discovery legs.
    identity: RefCell<Option<String>>,
}

impl<'a> GitLabSource<'a> {
    /// A GitLab source polling `host` (a bare host, or a full base
    /// URL; `gitlab.com` by default). `token` is the
    /// `GITLAB_TOKEN` the caller read from the environment; empty
    /// or unset reads NotConfigured. A token with surrounding
    /// whitespace is stored trimmed: a pasted token is the token,
    /// not a rejection.
    pub fn new(http: &'a dyn HttpClient, host: &str, token: Option<String>) -> Self {
        GitLabSource {
            http,
            host: ForgeKind::GitLab.normalize_host(host),
            token: token
                .map(|token| token.trim().to_string())
                .filter(|token| !token.is_empty()),
            identity: RefCell::new(None),
        }
    }

    /// The REST base for this host: `https://<host>/api/v4`.
    fn api_base(&self) -> String {
        format!("https://{}/api/v4", self.host)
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

    /// True when the source is configured to poll: a token. A
    /// GitLab entry polls the instance-wide list, so no repo list
    /// gates it.
    pub fn is_configured(&self) -> bool {
        self.token.is_some()
    }

    /// The normalized host this source polls.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// The acting username from `GET /user`, once read.
    pub fn identity_username(&self) -> Option<String> {
        self.identity.borrow().clone()
    }

    /// The acting identity: `GET /user` once, cached. A 404 here
    /// reads Down as an endpoint failure, never as a rejected
    /// token: a missing identity endpoint cannot be an auth
    /// failure. The poll calls this best-effort: a failure leaves
    /// the identity unset instead of failing the poll.
    fn fetch_identity(&self, token: &str) -> Result<String, SourceError> {
        if let Some(username) = self.identity.borrow().clone() {
            return Ok(username);
        }
        let url = format!("{}/user", self.api_base());
        let body = self
            .http
            .get_bearer(&url, token)
            .map_err(|error| match error {
                HttpError::NotFound(_) => {
                    SourceError::Down("gitlab user endpoint not found".to_string())
                }
                error => map_keyed_error(
                    error,
                    "gitlab rate limit reached",
                    "gitlab token rejected",
                    "gitlab request forbidden",
                    "gitlab request failed",
                ),
            })?;
        let user: GitLabUser = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(&error, "gitlab user response"))
        })?;
        self.identity.borrow_mut().replace(user.username.clone());
        Ok(user.username)
    }

    /// The token an act presents, or the refusal: no token is
    /// NotConfigured (never an anonymous write), and a non-bare
    /// host label is rejected before the token can leave, the
    /// same guard the poll applies.
    fn act_token(&self) -> Result<&str, SourceError> {
        let Some(token) = self.token.as_deref() else {
            return Err(SourceError::NotConfigured(self.no_token_reason()));
        };
        reject_non_bare_host(&self.host, ForgeKind::GitLab)?;
        Ok(token)
    }

    /// Re-read one merge request and prove it is still opened
    /// at `expected_head`: the binding check every act runs
    /// first. An empty binding, a closed or merged request, a
    /// moved head, or an unreadable answer refuses — the act
    /// never posts against state nobody judged.
    fn prove_open_at_head(
        &self,
        token: &str,
        project_id: u64,
        iid: u64,
        expected_head: &str,
    ) -> Result<(), SourceError> {
        if expected_head.trim().is_empty() || project_id == 0 || iid == 0 {
            return Err(SourceError::WrongResponse(
                "gitlab act refused: no head binding recorded".to_string(),
            ));
        }
        let url = format!(
            "{}/projects/{project_id}/merge_requests/{iid}",
            self.api_base()
        );
        let body = self.http.get_bearer(&url, token).map_err(|error| {
            map_keyed_error(
                error,
                "gitlab rate limit reached",
                "gitlab token rejected",
                "gitlab request forbidden",
                "gitlab request failed",
            )
        })?;
        #[derive(Deserialize)]
        struct MrState {
            #[serde(default)]
            iid: Option<u64>,
            #[serde(default)]
            project_id: Option<u64>,
            #[serde(default)]
            state: String,
            #[serde(default)]
            sha: String,
        }
        let mr: MrState = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(
                &error,
                "gitlab merge request response",
            ))
        })?;
        if mr.iid.is_some_and(|got| got != iid)
            || mr.project_id.is_some_and(|got| got != project_id)
        {
            return Err(SourceError::WrongResponse(
                "gitlab merge request response names another merge request".to_string(),
            ));
        }
        if mr.state != "opened" || mr.sha != expected_head {
            return Err(SourceError::WrongResponse(format!(
                "gitlab act refused: {project_id}!{iid} is {} at {}, not opened at the recorded head",
                if mr.state.is_empty() {
                    "unread"
                } else {
                    &mr.state
                },
                if mr.sha.is_empty() {
                    "no head"
                } else {
                    &mr.sha
                },
            )));
        }
        Ok(())
    }

    /// Post one note and read the created id back: an answer
    /// without an id is malformed, never a recorded success.
    fn post_note(
        &self,
        token: &str,
        project_id: u64,
        iid: u64,
        body: &str,
    ) -> Result<u64, SourceError> {
        let url = format!(
            "{}/projects/{project_id}/merge_requests/{iid}/notes",
            self.api_base()
        );
        let payload = serde_json::json!({ "body": body }).to_string();
        let answer = self
            .http
            .post_json_bearer(&url, &payload, token)
            .map_err(|error| {
                map_keyed_error(
                    error,
                    "gitlab rate limit reached",
                    "gitlab token rejected",
                    "gitlab request forbidden",
                    "gitlab request failed",
                )
            })?;
        #[derive(Deserialize)]
        struct Created {
            id: Option<u64>,
        }
        let created: Created = serde_json::from_str(&answer).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(&error, "gitlab act response"))
        })?;
        created.id.filter(|id| *id != 0).ok_or_else(|| {
            SourceError::WrongResponse("gitlab act response carries no created id".to_string())
        })
    }

    /// The acting identity, read (and cached) on demand.
    pub fn acting_identity(&self) -> Result<String, SourceError> {
        let token = self.act_token()?;
        self.fetch_identity(token)
    }

    /// Resolve a project full path to its numeric id, the act
    /// transport's key. An unreadable or id-less answer
    /// refuses — never a guessed id.
    pub fn resolve_project(&self, project_path: &str) -> Result<u64, SourceError> {
        let token = self.act_token()?;
        if project_path.trim().is_empty() {
            return Err(SourceError::WrongResponse(
                "gitlab act refused: no project path recorded".to_string(),
            ));
        }
        let encoded = project_path.replace('/', "%2F");
        let url = format!("{}/projects/{encoded}", self.api_base());
        let body = self.http.get_bearer(&url, token).map_err(|error| {
            map_keyed_error(
                error,
                "gitlab rate limit reached",
                "gitlab token rejected",
                "gitlab request forbidden",
                "gitlab request failed",
            )
        })?;
        #[derive(Deserialize)]
        struct Project {
            #[serde(default)]
            id: Option<u64>,
        }
        let project: Project = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(&error, "gitlab project response"))
        })?;
        project.id.filter(|id| *id != 0).ok_or_else(|| {
            SourceError::WrongResponse("gitlab project response carries no id".to_string())
        })
    }

    /// One merge request's fresh detail for the shared core.
    /// Any failed leg (detail, approvals) fails the whole
    /// read — a partial detail never classifies as fresh.
    pub fn detail(&self, project_path: &str, iid: u64) -> Result<DirectDetail, SourceError> {
        let token = self.act_token()?;
        let project_id = self.resolve_project(project_path)?;
        if iid == 0 {
            return Err(SourceError::WrongResponse(
                "gitlab detail refused: no merge request iid".to_string(),
            ));
        }
        let url = format!(
            "{}/projects/{project_id}/merge_requests/{iid}",
            self.api_base()
        );
        let body = self.http.get_bearer(&url, token).map_err(|error| {
            map_keyed_error(
                error,
                "gitlab rate limit reached",
                "gitlab token rejected",
                "gitlab request forbidden",
                "gitlab request failed",
            )
        })?;
        let mr: GitLabMergeRequest = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(
                &error,
                "gitlab merge request response",
            ))
        })?;
        if mr.iid != iid || mr.project_id != project_id {
            return Err(SourceError::WrongResponse(
                "gitlab merge request response names another merge request".to_string(),
            ));
        }
        let approvals_url = format!(
            "{}/projects/{project_id}/merge_requests/{iid}/approvals",
            self.api_base()
        );
        let approvals_body = self
            .http
            .get_bearer(&approvals_url, token)
            .map_err(|error| {
                map_keyed_error(
                    error,
                    "gitlab rate limit reached",
                    "gitlab token rejected",
                    "gitlab request forbidden",
                    "gitlab request failed",
                )
            })?;
        #[derive(Deserialize)]
        struct Approval {
            #[serde(default)]
            approved: Option<bool>,
            #[serde(default)]
            approved_by: Vec<ApprovedBy>,
        }
        #[derive(Deserialize)]
        struct ApprovedBy {
            #[serde(default)]
            user: Option<GitLabUser>,
        }
        let approvals: Approval = serde_json::from_str(&approvals_body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(
                &error,
                "gitlab approvals response",
            ))
        })?;
        let reviews: Vec<SourceReview> = approvals
            .approved_by
            .iter()
            .filter_map(|entry| entry.user.as_ref())
            .map(|user| SourceReview {
                reviewer: user.username.clone(),
                state: "APPROVED".to_string(),
                when: None,
                event_id: None,
                commit_id: None,
            })
            .collect();
        let asked_reviewers: Vec<String> = mr
            .reviewers
            .iter()
            .map(|user| user.username.clone())
            .filter(|name| !name.is_empty())
            .collect();
        let review_state = if approvals.approved == Some(true) {
            "approved"
        } else if !asked_reviewers.is_empty() || !reviews.is_empty() {
            "asked_pending"
        } else {
            "none"
        }
        .to_string();
        let (check_state, checks) = pipeline_checks(mr.head_pipeline.as_ref(), &mr.sha);
        Ok(DirectDetail {
            state: match mr.state.as_str() {
                "opened" => "open".to_string(),
                other => other.to_string(),
            },
            head: mr.sha.clone(),
            draft: mr.draft,
            mergeable: mr.has_conflicts.map(|conflicts| !conflicts),
            author: mr.author.username.clone(),
            title: mr.title.clone(),
            asked_reviewers,
            asked_teams: Vec::new(),
            assignees: mr
                .assignees
                .iter()
                .map(|user| user.username.clone())
                .filter(|name| !name.is_empty())
                .collect(),
            review_state,
            reviews,
            check_state,
            checks,
        })
    }

    /// The id of our own already-landed note with this exact
    /// body (comment and request-changes are both notes on
    /// GitLab), for adoption. A failed read is an error.
    pub fn find_own_act(
        &self,
        project_path: &str,
        iid: u64,
        body: &str,
        acting: &str,
    ) -> Result<Option<u64>, SourceError> {
        let token = self.act_token()?;
        let project_id = self.resolve_project(project_path)?;
        let url = format!(
            "{}/projects/{project_id}/merge_requests/{iid}/notes?per_page=100&sort=desc",
            self.api_base()
        );
        let answer = self.http.get_bearer(&url, token).map_err(|error| {
            map_keyed_error(
                error,
                "gitlab rate limit reached",
                "gitlab token rejected",
                "gitlab request forbidden",
                "gitlab request failed",
            )
        })?;
        #[derive(Deserialize)]
        struct NoteRow {
            #[serde(default)]
            id: Option<u64>,
            #[serde(default)]
            body: String,
            #[serde(default)]
            author: Option<GitLabUser>,
        }
        let (rows, skipped, _raw): (Vec<NoteRow>, bool, usize) =
            parse_list_rows(&answer, "gitlab", "gitlab notes response")?;
        if skipped {
            return Err(SourceError::WrongResponse(
                "gitlab notes response truncated".to_string(),
            ));
        }
        let prepared = ForgeKind::GitLab.normalize_login(acting);
        Ok(rows.iter().find_map(|row| {
            let author = row.author.as_ref()?;
            (row.body == body
                && ForgeKind::GitLab.login_matches_prepared(&author.username, &prepared))
            .then_some(row.id)
            .flatten()
            .filter(|id| *id != 0)
        }))
    }

    /// True when the recorded note still exists as ours: the
    /// canary proof. A 404 is definite absence.
    pub fn act_exists(
        &self,
        project_path: &str,
        iid: u64,
        id: u64,
        acting: &str,
    ) -> Result<bool, SourceError> {
        let token = self.act_token()?;
        let project_id = self.resolve_project(project_path)?;
        let url = format!(
            "{}/projects/{project_id}/merge_requests/{iid}/notes/{id}",
            self.api_base()
        );
        let answer = match self.http.get_bearer(&url, token) {
            Ok(answer) => answer,
            Err(HttpError::NotFound(_)) => return Ok(false),
            Err(error) => {
                return Err(map_keyed_error(
                    error,
                    "gitlab rate limit reached",
                    "gitlab token rejected",
                    "gitlab request forbidden",
                    "gitlab request failed",
                ));
            }
        };
        #[derive(Deserialize)]
        struct NoteRow {
            #[serde(default)]
            author: Option<GitLabUser>,
        }
        let row: NoteRow = serde_json::from_str(&answer).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(&error, "gitlab note response"))
        })?;
        let prepared = ForgeKind::GitLab.normalize_login(acting);
        Ok(row.author.as_ref().is_some_and(|author| {
            ForgeKind::GitLab.login_matches_prepared(&author.username, &prepared)
        }))
    }

    /// Comment on a merge request still opened at
    /// `expected_head` (the head recorded at classification).
    /// Returns the created note id. Accept, decline, and merge
    /// stay human-only, like the OBS/Gitea matrix.
    pub fn comment(
        &self,
        project_id: u64,
        iid: u64,
        expected_head: &str,
        body: &str,
    ) -> Result<u64, SourceError> {
        if body.trim().is_empty() {
            return Err(SourceError::WrongResponse(
                "gitlab act refused: empty comment body".to_string(),
            ));
        }
        let token = self.act_token()?;
        self.prove_open_at_head(token, project_id, iid, expected_head)?;
        self.post_note(token, project_id, iid, body)
    }

    /// Request changes on a merge request still opened at
    /// `expected_head`: GitLab has no request-changes review
    /// event on this surface, so the act reads the approvals,
    /// withdraws the acting user's approval when one stands,
    /// and only then posts the note — an unread approvals
    /// state or a failed withdrawal posts nothing. A
    /// never-approved request (the normal shape: accept stays
    /// human-only, so freshcrab never approves) posts the note
    /// without an unapprove call, whose 404 there would
    /// otherwise refuse every request-changes. Returns the
    /// note id.
    pub fn request_changes(
        &self,
        project_id: u64,
        iid: u64,
        expected_head: &str,
        body: &str,
    ) -> Result<u64, SourceError> {
        if body.trim().is_empty() {
            return Err(SourceError::WrongResponse(
                "gitlab act refused: empty request-changes body".to_string(),
            ));
        }
        let token = self.act_token()?;
        self.prove_open_at_head(token, project_id, iid, expected_head)?;
        let approvals_url = format!(
            "{}/projects/{project_id}/merge_requests/{iid}/approvals",
            self.api_base()
        );
        let answer = self
            .http
            .get_bearer(&approvals_url, token)
            .map_err(|error| {
                map_keyed_error(
                    error,
                    "gitlab rate limit reached",
                    "gitlab token rejected",
                    "gitlab request forbidden",
                    "gitlab request failed",
                )
            })?;
        #[derive(Deserialize)]
        struct Approvals {
            user_has_approved: Option<bool>,
        }
        let approvals: Approvals = serde_json::from_str(&answer).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(
                &error,
                "gitlab approvals response",
            ))
        })?;
        let Some(user_has_approved) = approvals.user_has_approved else {
            return Err(SourceError::WrongResponse(
                "gitlab act refused: approvals state unread".to_string(),
            ));
        };
        if user_has_approved {
            let url = format!(
                "{}/projects/{project_id}/merge_requests/{iid}/unapprove",
                self.api_base()
            );
            self.http
                .post_json_bearer(&url, "{}", token)
                .map_err(|error| {
                    map_keyed_error(
                        error,
                        "gitlab rate limit reached",
                        "gitlab token rejected",
                        "gitlab request forbidden",
                        "gitlab request failed",
                    )
                })?;
        }
        self.post_note(token, project_id, iid, body)
    }

    /// One page of the global open merge request list. Page 1
    /// omits the `page` parameter, so a single-page poll requests
    /// exactly the URL the list builds. The default scope is the
    /// acting user's own merge requests, so `scope=all` is
    /// required. The second element says whether a row was
    /// skipped, and the third is the raw row count before any row
    /// is dropped: one malformed row never fails the page — the poll
    /// reports truncated for it instead — and exhaustion keys on
    /// the raw count, so a full page with one skipped row still
    /// pages on.
    fn fetch_mrs(
        &self,
        token: &str,
        page: u32,
        page_size: u32,
    ) -> Result<(Vec<GitLabMergeRequest>, bool, usize), SourceError> {
        let mut url = format!(
            "{}/merge_requests?state=opened&scope=all&per_page={page_size}",
            self.api_base()
        );
        if page > 1 {
            url.push_str(&format!("&page={page}"));
        }
        let body = self.http.get_bearer(&url, token).map_err(|error| {
            map_keyed_error(
                error,
                "gitlab rate limit reached",
                "gitlab token rejected",
                "gitlab request forbidden",
                "gitlab request failed",
            )
        })?;
        parse_list_rows(&body, "gitlab", "gitlab merge requests response")
    }
}

impl ForgeSource for GitLabSource<'_> {
    fn kind(&self) -> ForgeKind {
        ForgeKind::GitLab
    }

    fn describe(&self) -> ForgeDescription {
        ForgeDescription {
            kind: ForgeKind::GitLab,
            instance: self.host.clone(),
            label: format!("gitlab ({})", self.host),
        }
    }

    fn health(&self) -> SourceHealth {
        if self.token.is_none() {
            SourceHealth::NotConfigured {
                reason: self.no_token_reason(),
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
        let Some(token) = self.token.as_deref() else {
            return Err(SourceError::NotConfigured(self.no_token_reason()));
        };
        // The host label must be a bare host, never a scheme,
        // userinfo, path, or backslash: an `http://` label is rejected,
        // never silently upgraded to https — the normalizer
        // strips `https://` only, so a schemed host reaching
        // here is an http label, and a bearer token must never
        // go out over plain http — and a `user@` label would
        // send the token to the host after the `@`.
        reject_non_bare_host(&self.host, ForgeKind::GitLab)?;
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
        let identity = best_effort_identity("gitlab", self.fetch_identity(token))?;
        // Folded once per poll: every row's own check reads
        // the prepared identity, never re-folds the user.
        let prepared_identity = identity
            .as_deref()
            .map(|id| ForgeKind::GitLab.normalize_login(id));
        // The poll asks for one more than the limit per page and
        // reports truncated when more foreign in-scope items
        // arrive than the limit takes, so a count of exactly the
        // limit is a complete list, never a silent truncation. A
        // row with no derivable project path reports truncated
        // too: the row cannot be keyed, so the poll cannot
        // enumerate identities completely — and the row is
        // dropped before counting toward the limit, so an
        // unkeyable row never consumes a slot a keyable row
        // needs. Pages are fetched until the limit's worth of
        // foreign in-scope items is found or the list is
        // exhausted: the scope filter runs client-side on the
        // project path before the truncation, so in-scope items
        // past the first window are found instead of hidden by
        // it. The sweep is capped at MAX_POLL_PAGES pages: a busy
        // instance must not turn one poll into an unbounded sweep,
        // and hitting the cap reports truncated (more may exist).
        let prepared_scope = scope.prepare(ForgeKind::GitLab);
        let mut ledger = PollLedger::new(scope);
        let page_size = ledger.probe_page_size(GITLAB_MAX_PER_PAGE);
        let mut items: Vec<SourceItem> = Vec::new();
        let mut dedup: RowDedup<(u64, u64)> = RowDedup::new();
        let mut pages: u32 = 0;
        let mut page: u32 = 1;
        // The shared partial-failure rule: a later page
        // failing keeps the pages that answered (truncated);
        // the first page failing reads as the failure.
        let mut partial = PartialPoll::new();
        loop {
            if pages >= MAX_POLL_PAGES {
                ledger.note_truncated();
                break;
            }
            let (mrs, skipped_row, raw_rows) = match self.fetch_mrs(token, page, page_size) {
                Ok(fetched) => {
                    partial.note_answered();
                    fetched
                }
                Err(error) => {
                    eprintln!("gitlab: list page {page} failed ({error})");
                    ledger.note_truncated();
                    partial.note_failure(error)?;
                    break;
                }
            };
            pages += 1;
            ledger.note_skipped_row(skipped_row);
            let exhausted = raw_rows < page_size as usize;
            for mr in mrs {
                let target = project_path(&mr);
                // A row with no derivable project path cannot be
                // keyed, so the poll cannot enumerate identities
                // completely: it reports truncated — before the
                // scope filter, so a named scope that cannot admit
                // an empty target still blocks the sweep — and
                // the row is dropped before counting toward the
                // limit, so an unkeyable row never consumes a slot
                // a keyable row needs.
                if ledger.drop_unkeyable(target.is_empty() || mr.iid == 0 || mr.project_id == 0) {
                    continue;
                }
                // A repeated row (the offset windows shifted
                // mid-poll) reports truncated: the raw count no
                // longer proves complete enumeration, and a
                // complete poll would sweep the rows never seen.
                // A copy already kept is dropped before counting,
                // so it neither duplicates the item nor consumes
                // a foreign-limit slot; a copy dropped by the filters
                // below does not poison a later valid copy.
                if dedup.observe(&(mr.project_id, mr.iid), &mut ledger.truncated)
                    == RowVerdict::DropKeptRepeat
                {
                    continue;
                }
                if !prepared_scope.admits(&target) {
                    continue;
                }
                // Admission backstop: the list asks for opened
                // merge requests, but the answer is not trusted.
                // A closed or merged row is filtered; an empty,
                // locked, or unknown state is never rewritten to
                // opened — it is unkeyable and reports truncated,
                // so a transient lock cannot sweep the record.
                // After the dedup observe, like the scope filter,
                // and before counting or marking kept.
                if !ledger.admit(row_admission(
                    true,
                    match mr.state.as_str() {
                        "opened" => Some(true),
                        "closed" | "merged" => Some(false),
                        _ => None,
                    },
                )) {
                    continue;
                }
                ledger.count_row(is_own_item(
                    ForgeKind::GitLab,
                    prepared_identity.as_deref(),
                    mr.author.username.as_str(),
                ));
                dedup.mark_kept((mr.project_id, mr.iid));
                let asked = mr.reviewers.len();
                let (check_state, checks) = pipeline_checks(mr.head_pipeline.as_ref(), &mr.sha);
                let check_sha = mr.sha.clone();
                items.push(
                    SourceItem::new(
                        gitlab_handle(&self.host, mr.project_id, mr.iid),
                        ForgeKind::GitLab,
                        self.host.clone(),
                        mr.title,
                        mr.author.username,
                        ItemKind::Submission,
                        mr.state,
                        target,
                    )
                    .with_assignees(
                        mr.assignees
                            .into_iter()
                            .map(|assignee| assignee.username)
                            .collect(),
                    )
                    .with_asked_reviewers(
                        mr.reviewers
                            .into_iter()
                            .map(|reviewer| reviewer.username)
                            .collect(),
                    )
                    .with_head(mr.sha)
                    .with_reviews(
                        if asked > 0 {
                            "asked_pending".to_string()
                        } else {
                            "none".to_string()
                        },
                        Vec::new(),
                        check_sha.clone(),
                    )
                    .with_checks(check_state, checks, check_sha),
                );
            }
            if ledger.foreign_over_limit() {
                break;
            }
            if exhausted {
                break;
            }
            page = page.saturating_add(1);
        }
        partial.finish()?;
        // The limit bounds foreign items only: the acting user's
        // own items ride along past it (they are dropped by the
        // discovery leg before its cap, and the queue keys them
        // like any item).
        ledger.retain_foreign(&mut items, |item| {
            is_own_item(
                ForgeKind::GitLab,
                prepared_identity.as_deref(),
                item.author.as_str(),
            )
        });
        Ok(ledger.finish(items))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::sources::POLL_LIMIT;

    const TOKEN: &str = "tok-secret";
    const HOST: &str = "gitlab.example.com";

    fn user_json() -> &'static str {
        r#"{"username": "octocat"}"#
    }

    fn api_base() -> String {
        format!("https://{HOST}/api/v4")
    }

    fn user_url() -> String {
        format!("{}/user", api_base())
    }

    fn mrs_url(page_size: u32) -> String {
        format!(
            "{}/merge_requests?state=opened&scope=all&per_page={page_size}",
            api_base()
        )
    }

    fn mrs_url_page(page_size: u32, page: u32) -> String {
        format!("{}&page={page}", mrs_url(page_size))
    }

    fn mrs_json() -> &'static str {
        r#"[
            {"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [{"username": "octocat"}, {"username": "bob"}], "reviewers": [{"username": "carol"}], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}},
            {"iid": 8, "project_id": 42, "title": "another", "state": "opened", "author": {"username": "dave"}, "assignees": [], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}}
        ]"#
    }

    fn new_source<'a>(http: &'a FakeHttpClient) -> GitLabSource<'a> {
        GitLabSource::new(http, HOST, Some(TOKEN.to_string()))
    }

    fn many_mrs_json(count: u64, project_path: &str) -> String {
        let mrs: Vec<String> = (1..=count)
            .map(|iid| {
                format!(
                    r#"{{"iid": {iid}, "project_id": 42, "title": "mr {iid}", "state": "opened", "author": {{"username": "author{iid}"}}, "assignees": [], "reviewers": [], "references": {{"short": "!{iid}", "relative": "!{iid}", "full": "{project_path}!{iid}"}}}}"#
                )
            })
            .collect();
        format!("[{}]", mrs.join(","))
    }

    #[test]
    fn act_comment_and_request_changes_reprove_head() {
        let mr_url = format!("{}/projects/42/merge_requests/7", api_base());
        let http = FakeHttpClient::new()
            .with(&mr_url, r#"{"state": "opened", "sha": "aaa1111"}"#)
            .with_post(&format!("{mr_url}/notes"), r#"{"id": 99}"#)
            .with(
                &format!("{mr_url}/approvals"),
                r#"{"user_has_approved": true}"#,
            )
            .with_post(&format!("{mr_url}/unapprove"), r#"{"id": 7}"#);
        let source = new_source(&http);
        assert_eq!(source.comment(42, 7, "aaa1111", "please fix").unwrap(), 99);
        assert_eq!(
            source
                .request_changes(42, 7, "aaa1111", "please fix")
                .unwrap(),
            99
        );
        let posted = http.posted_json();
        assert_eq!(posted.len(), 3);
        assert!(posted[1].0.ends_with("/unapprove"), "{}", posted[1].0);
        assert!(posted[2].0.ends_with("/notes"), "{}", posted[2].0);
        assert!(http.posted_auth().iter().all(|auth| *auth));
    }

    #[test]
    fn request_changes_never_approved_posts_note_without_unapprove() {
        let mr_url = format!("{}/projects/42/merge_requests/7", api_base());
        let http = FakeHttpClient::new()
            .with(&mr_url, r#"{"state": "opened", "sha": "aaa1111"}"#)
            .with(
                &format!("{mr_url}/approvals"),
                r#"{"user_has_approved": false}"#,
            )
            .with_post(&format!("{mr_url}/notes"), r#"{"id": 99}"#);
        let source = new_source(&http);
        assert_eq!(
            source
                .request_changes(42, 7, "aaa1111", "please fix")
                .unwrap(),
            99
        );
        let posted = http.posted_json();
        assert_eq!(posted.len(), 1);
        assert!(posted[0].0.ends_with("/notes"), "{}", posted[0].0);
    }

    #[test]
    fn request_changes_unread_approvals_posts_nothing() {
        let mr_url = format!("{}/projects/42/merge_requests/7", api_base());
        let http = FakeHttpClient::new()
            .with(&mr_url, r#"{"state": "opened", "sha": "aaa1111"}"#)
            .with(&format!("{mr_url}/approvals"), r#"{}"#);
        let source = new_source(&http);
        assert!(
            source
                .request_changes(42, 7, "aaa1111", "please fix")
                .is_err()
        );
        assert!(http.posted().is_empty());
    }

    #[test]
    fn act_refuses_moved_head_closed_and_unbound_without_posting() {
        let mr_url = format!("{}/projects/42/merge_requests/7", api_base());
        for (state, sha) in [("opened", "bbb2222"), ("merged", "aaa1111")] {
            let http = FakeHttpClient::new().with(
                &mr_url,
                &format!(r#"{{"state": "{state}", "sha": "{sha}"}}"#),
            );
            let source = new_source(&http);
            assert!(source.comment(42, 7, "aaa1111", "please fix").is_err());
            assert!(http.posted().is_empty());
        }
        let http = FakeHttpClient::new();
        let source = new_source(&http);
        assert!(source.comment(42, 7, "", "please fix").is_err());
        assert!(http.posted().is_empty());
        let source = GitLabSource::new(&http, HOST, None);
        assert!(matches!(
            source.comment(42, 7, "aaa1111", "please fix"),
            Err(SourceError::NotConfigured(_))
        ));
    }

    #[test]
    fn poll_carries_head_sha() {
        let body = r#"[{"iid": 7, "project_id": 42, "title": "fix", "state": "opened", "sha": "aaa1111", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!7"}}]"#;
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(100), body);
        let source = new_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].head, "aaa1111");
    }

    #[test]
    fn poll_page_failure_keeps_pages_that_answered() {
        // A later page failing does not discard the pages that
        // answered: their rows stand and the page truncates.
        // The first page failing reads as the failure.
        let scope = PollScope {
            limit: Some(1),
            ..PollScope::default()
        };
        let body = r#"[
            {"iid": 7, "project_id": 42, "title": "foreign", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!7"}},
            {"iid": 8, "project_id": 42, "title": "own", "state": "opened", "author": {"username": "octocat"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!8"}}
        ]"#;
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(2), body)
            .with_status(&mrs_url_page(2, 2), 500, "boom");
        let source = new_source(&http);
        let page = source.poll(&scope).unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.truncated);

        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(&mrs_url(2), 500, "boom");
        let source = new_source(&http);
        assert!(matches!(source.poll(&scope), Err(SourceError::Down(_))));
    }

    #[test]
    fn poll_admit_none_searches_nothing() {
        let http = FakeHttpClient::new();
        let source = new_source(&http);
        let page = source.poll(&PollScope::admit_none(None)).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated, "admit-nothing never reads complete");
        assert!(http.bearer_gets().is_empty());
        let unconfigured = GitLabSource::new(&http, HOST, None);
        let page = unconfigured.poll(&PollScope::admit_none(None)).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated);
        assert!(http.bearer_gets().is_empty());
    }

    #[test]
    fn poll_maps_merge_requests_to_items() {
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), mrs_json());
        let source = new_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        let item = &page.items[0];
        assert_eq!(item.handle, "gitlab:gitlab.example.com:42!7");
        assert_eq!(item.forge, ForgeKind::GitLab);
        assert_eq!(item.instance, "gitlab.example.com");
        assert_eq!(item.kind, ItemKind::Submission);
        assert_eq!(item.title, "fix the thing");
        assert_eq!(item.author, "alice");
        assert_eq!(item.status, "opened");
        assert_eq!(item.target, "group/project");
        assert_eq!(item.assignees, vec!["octocat", "bob"]);
        assert_eq!(item.asked_reviewers, vec!["carol"]);
        assert!(item.asked_teams.is_empty());
        assert!(page.items[1].assignees.is_empty());
        assert!(page.items[1].asked_reviewers.is_empty());
        assert_eq!(page.items[1].handle, "gitlab:gitlab.example.com:42!8");
        // The identity read ran, and the reads went over the bearer
        // path: no plain GET was made.
        assert_eq!(source.identity_username().as_deref(), Some("octocat"));
        assert!(http.gets().is_empty());
        assert!(http.bearer_gets().contains(&user_url()));
    }

    #[test]
    fn poll_admission_drops_non_opened_empty_state_and_zero_id_rows() {
        // The list query asks for opened merge requests, but the
        // answer is not trusted: closed/merged rows are filtered,
        // while an empty or locked state (never rewritten to
        // opened) and a zero iid/project_id are unkeyable, so the
        // poll reports truncated.
        let body = r#"[
            {"iid": 7, "project_id": 42, "title": "open", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!7"}},
            {"iid": 8, "project_id": 42, "title": "closed", "state": "closed", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!8"}},
            {"iid": 9, "project_id": 42, "title": "merged", "state": "merged", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!9"}},
            {"iid": 10, "project_id": 42, "title": "stateless", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!10"}},
            {"iid": 11, "project_id": 42, "title": "locked", "state": "locked", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!11"}},
            {"iid": 0, "project_id": 42, "title": "zero iid", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!0"}},
            {"iid": 12, "project_id": 0, "title": "zero project", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!12"}}
        ]"#;
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), body);
        let source = new_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].status, "opened");
        assert!(page.truncated);
    }

    #[test]
    fn http_host_label_is_rejected_not_upgraded() {
        // An `http://` label is rejected explicitly: the poll fails
        // before any request, so no bearer token goes out over
        // plain http — and no request is made at all.
        let http = FakeHttpClient::new();
        let source = GitLabSource::new(&http, "http://gitlab.example.com", Some(TOKEN.to_string()));
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "source down: gitlab host label carries an http:// scheme; use the bare host (https only)"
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
            "gitlab.example.com@evil.example",
            "gitlab.example.com/evil",
            "gitlab.example.com\\evil",
        ] {
            let source = GitLabSource::new(&http, host, Some(TOKEN.to_string()));
            let err = source.poll(&PollScope::default()).unwrap_err();
            assert_eq!(
                err.to_string(),
                "source down: gitlab host label must be a bare host (no userinfo, path, or backslash)"
            );
            assert!(http.bearer_gets().is_empty());
        }
    }

    #[test]
    fn identity_read_once_per_cycle() {
        // The identity is cached on the source: a second poll on
        // the same source re-reads the list, not the identity.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), mrs_json());
        let source = new_source(&http);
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
        let no_token = GitLabSource::new(&http, HOST, None);
        assert!(!no_token.is_configured());
        assert!(matches!(
            no_token.health(),
            SourceHealth::NotConfigured { .. }
        ));
        assert!(matches!(
            no_token.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
        let empty_token = GitLabSource::new(&http, HOST, Some("   ".to_string()));
        assert!(!empty_token.is_configured());
        assert!(matches!(
            empty_token.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
        // An unconfigured source makes no request at all.
        assert!(http.bearer_gets().is_empty());
    }

    #[test]
    fn padded_token_is_stored_trimmed() {
        // A pasted token with surrounding whitespace is the token,
        // not a rejection: it configures the source, while a
        // blank-only token still reads unconfigured. The stored
        // value is trimmed (the fake never records tokens, by
        // design, so the trim itself is by construction).
        let http = FakeHttpClient::new();
        let padded = GitLabSource::new(&http, HOST, Some("  tok-secret  ".to_string()));
        assert!(padded.is_configured());
        let blank = GitLabSource::new(&http, HOST, Some("   ".to_string()));
        assert!(!blank.is_configured());
    }

    #[test]
    fn auth_rejection_and_forbidden_with_fixed_string() {
        // A rejected token fails the poll with a fixed string: the
        // error carries neither the token nor the request URL. The
        // rejection surfaces at the list fetch: the identity read
        // is best-effort, so a 401 there alone never fails the poll.
        let http = FakeHttpClient::new()
            .with_status(&user_url(), 401, "unauthorized")
            .with_status(&mrs_url(GITLAB_MAX_PER_PAGE), 401, "unauthorized");
        let source = new_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::AuthRejected(_)));
        let text = err.to_string();
        assert_eq!(text, "source auth rejected: gitlab token rejected");
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("gitlab.example.com"));
        // A 403 on the list is a forbidden, not a rejection:
        // the credentials are fine, the project is not accessible.
        // The fixed string still carries neither the token nor
        // the request URL.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(&mrs_url(GITLAB_MAX_PER_PAGE), 403, "forbidden");
        let source = new_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Forbidden(_)));
        assert_eq!(
            err.to_string(),
            "source forbidden: gitlab request forbidden"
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
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), mrs_json());
        let source = new_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(source.identity_username(), None);
    }

    #[test]
    fn identity_404_reads_down() {
        // A 404 on the identity read is an endpoint failure, not
        // a rejected token: a missing identity endpoint cannot be
        // an auth failure. The mapping is pinned here, on the read
        // itself — the poll tolerates the failure and lists
        // without an identity.
        let http = FakeHttpClient::new().with_status(&user_url(), 404, "not found");
        let source = new_source(&http);
        let err = source.fetch_identity(TOKEN).unwrap_err();
        assert_eq!(
            err.to_string(),
            "source down: gitlab user endpoint not found"
        );
    }

    #[test]
    fn rate_limit_reads_typed_with_fixed_string() {
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(&mrs_url(GITLAB_MAX_PER_PAGE), 429, "too many requests");
        let source = new_source(&http);
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::RateLimited(_)));
        let text = err.to_string();
        assert_eq!(text, "source down: gitlab rate limit reached");
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("gitlab.example.com"));
    }

    #[test]
    fn malformed_response_is_wrong_response() {
        // The list answer is an array: a body opening with `[`
        // then failing is a syntax error, not a mistyped value.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), "[not json");
        let source = new_source(&http);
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
        let body = r#"[{"iid": "not-a-number", "project_id": 42, "title": "t", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": []}, {"iid": 7, "project_id": 42, "title": "good", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}}]"#;
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), body);
        let source = new_source(&http);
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
        let source = new_source(&http);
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
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), mrs_json());
        let source = new_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(source.identity_username(), None);
    }

    #[test]
    fn poll_identity_auth_rejection_stops_before_list() {
        let _ = crate::error::take_auth_rejection();
        let http = FakeHttpClient::new()
            .with_status(&user_url(), 401, "unauthorized")
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), mrs_json());
        let source = new_source(&http);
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
    fn missing_merge_request_field_skips_the_row_and_truncates() {
        // A list row without its author, project id, iid, or one
        // of its ask fields is malformed, never an item with a
        // default — but it skips only itself: the poll still
        // succeeds and reports truncated, so a shape change never
        // fails the page nor drops the row silently. Each body
        // omits exactly one required field.
        for body in [
            r#"[{"iid": 7, "project_id": 42, "title": "t", "state": "opened", "assignees": [], "reviewers": []}]"#,
            r#"[{"iid": 7, "title": "t", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": []}]"#,
            r#"[{"project_id": 42, "title": "t", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": []}]"#,
            r#"[{"iid": 7, "project_id": 42, "title": "t", "state": "opened", "author": {"username": "alice"}, "reviewers": []}]"#,
            r#"[{"iid": 7, "project_id": 42, "title": "t", "state": "opened", "author": {"username": "alice"}, "assignees": []}]"#,
        ] {
            let http = FakeHttpClient::new()
                .with(&user_url(), user_json())
                .with(&mrs_url(GITLAB_MAX_PER_PAGE), body);
            let source = new_source(&http);
            let page = source.poll(&PollScope::default()).unwrap();
            assert!(page.truncated);
            assert!(page.items.is_empty());
        }
    }

    #[test]
    fn poll_does_not_count_own_items_against_the_limit() {
        // The acting user's own merge requests ride along past the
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
                &mrs_url(2),
                r#"[{"iid": 7, "project_id": 42, "title": "mine", "state": "opened", "author": {"username": "octocat"}, "assignees": [], "reviewers": [], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}}, {"iid": 8, "project_id": 42, "title": "theirs", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}}]"#,
            )
            // The page arrives full, so the poll reads page 2 to
            // prove the list exhausted: an empty second page.
            .with(&mrs_url_page(2, 2), "[]");
        let source = new_source(&http);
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
                &mrs_url(2),
                r#"[{"iid": 7, "project_id": 42, "title": "mine", "state": "opened", "author": {"username": "octocat"}, "assignees": [], "reviewers": [], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}}, {"iid": 8, "project_id": 42, "title": "mine too", "state": "opened", "author": {"username": "octocat"}, "assignees": [], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}}]"#,
            )
            .with(
                &mrs_url_page(2, 2),
                r#"[{"iid": 9, "project_id": 42, "title": "theirs", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!9", "relative": "!9", "full": "group/project!9"}}]"#,
            );
        let source = new_source(&http);
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 3);
        assert_eq!(page.items[2].author, "alice");
    }

    #[test]
    fn poll_counts_case_variant_own_items_as_own() {
        // The acting user's own merge requests ride along past
        // the limit even when the server spells the login with
        // different case: GitLab logins fold case, so "OctoCat"
        // is the acting user "octocat", not a foreign item.
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(1),
            admit_none: false,
        };
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &mrs_url(2),
                r#"[{"iid": 7, "project_id": 42, "title": "mine", "state": "opened", "author": {"username": "OctoCat"}, "assignees": [], "reviewers": [], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}}, {"iid": 8, "project_id": 42, "title": "theirs", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}}]"#,
            )
            .with(&mrs_url_page(2, 2), "[]");
        let source = new_source(&http);
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].author, "OctoCat");
        assert_eq!(page.items[1].author, "alice");
    }

    #[test]
    fn poll_reports_truncation_at_the_limit() {
        // One more merge request than the limit: truncated, and
        // only the limit's worth of items come back.
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(1),
            admit_none: false,
        };
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(2), mrs_json());
        let source = new_source(&http);
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
        // Exactly the limit: complete, never truncated.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &mrs_url(2),
            r#"[{"iid": 7, "project_id": 42, "title": "only", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}}]"#,
        );
        let source = new_source(&http);
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 1);
    }

    #[test]
    fn poll_continues_past_a_full_page() {
        // The page size stays at GitLab's 100 cap, so a full page
        // is not the last one: the poll fetches the next page, and
        // only a short page proves the list exhausted.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &mrs_url(GITLAB_MAX_PER_PAGE),
                &many_mrs_json(GITLAB_MAX_PER_PAGE as u64, "group/project"),
            )
            .with(
                &mrs_url_page(GITLAB_MAX_PER_PAGE, 2),
                &many_mrs_json(1, "group/project"),
            );
        let source = new_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), POLL_LIMIT as usize);
        // A full first page and an empty second page is complete:
        // exactly the limit's worth, no more.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &mrs_url(GITLAB_MAX_PER_PAGE),
                &many_mrs_json(GITLAB_MAX_PER_PAGE as u64, "group/project"),
            )
            .with(&mrs_url_page(GITLAB_MAX_PER_PAGE, 2), "[]");
        let source = new_source(&http);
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
        let mut body = many_mrs_json(GITLAB_MAX_PER_PAGE as u64 - 1, "group/project");
        body.pop();
        body.push_str(r#", {"iid": "not-a-number", "project_id": 42, "title": "t", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": []}]"#);
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), &body)
            .with(
                &mrs_url_page(GITLAB_MAX_PER_PAGE, 2),
                r#"[{"iid": 100, "project_id": 42, "title": "page two", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!100", "relative": "!100", "full": "group/project!100"}}]"#,
            );
        let source = new_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), GITLAB_MAX_PER_PAGE as usize);
        assert_eq!(page.items[99].title, "page two");
    }

    #[test]
    fn poll_caps_the_page_sweep() {
        // A narrow scope over a busy instance stops after
        // MAX_POLL_PAGES pages and reports truncated instead of
        // sweeping the whole list in one poll: every page arrives
        // full, every row falls outside the scope, and no item is
        // collected.
        let scope = PollScope {
            repositories: vec!["group/project".to_string()],
            limit: None,
            admit_none: false,
        };
        let mut http = FakeHttpClient::new().with(&user_url(), user_json());
        for page in 1..=MAX_POLL_PAGES {
            let url = if page == 1 {
                mrs_url(GITLAB_MAX_PER_PAGE)
            } else {
                mrs_url_page(GITLAB_MAX_PER_PAGE, page)
            };
            http = http.with(
                &url,
                &many_mrs_json(GITLAB_MAX_PER_PAGE as u64, "other/project"),
            );
        }
        let source = new_source(&http);
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert!(page.items.is_empty());
        assert_eq!(
            http.bearer_gets()
                .iter()
                .filter(|url| url.contains("merge_requests"))
                .count(),
            MAX_POLL_PAGES as usize
        );
    }

    #[test]
    fn poll_applies_the_scope_as_backstop() {
        // The scope filter runs client-side on the project path:
        // only the admitted project's merge requests enter the
        // queue.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), mrs_json());
        let source = new_source(&http);
        let scope = PollScope {
            repositories: vec!["group/other".to_string()],
            limit: None,
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert!(page.items.is_empty());
        // A scope naming the listed project admits its rows.
        let scope = PollScope {
            repositories: vec!["group/project".to_string()],
            limit: None,
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "gitlab:gitlab.example.com:42!7");
    }

    #[test]
    fn empty_target_dropped_but_truncates() {
        // A row without a derivable project path is dropped before
        // counting toward the limit — an unkeyable row never
        // consumes a slot a keyable row needs — under the broad
        // scope as well as a named one. Either way the poll reports
        // truncated: the row cannot be keyed, so the poll cannot
        // enumerate identities completely, and the sweep never runs
        // on it. A keyable row on the same page still comes back.
        let body = r#"[
            {"iid": 7, "project_id": 42, "title": "no references", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": []},
            {"iid": 8, "project_id": 42, "title": "mismatched references", "state": "opened", "author": {"username": "dave"}, "assignees": [], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!99"}},
            {"iid": 9, "project_id": 42, "title": "keyable", "state": "opened", "author": {"username": "carol"}, "assignees": [], "reviewers": [], "references": {"short": "!9", "relative": "!9", "full": "group/project!9"}}
        ]"#;
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), body);
        let source = new_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].handle, "gitlab:gitlab.example.com:42!9");
        assert_eq!(page.items[0].target, "group/project");
        let scope = PollScope {
            repositories: vec!["group/project".to_string()],
            limit: None,
            admit_none: false,
        };
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
    }

    #[test]
    fn host_forms_resolve_to_one_instance() {
        // A full base URL and a bare host name the same instance:
        // the handle and the request base match the bare host.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), mrs_json());
        let source = GitLabSource::new(
            &http,
            "https://gitlab.example.com/api/v4",
            Some(TOKEN.to_string()),
        );
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "gitlab:gitlab.example.com:42!7");
        assert_eq!(source.describe().instance, "gitlab.example.com");
        assert_eq!(source.describe().label, "gitlab (gitlab.example.com)");
        // An empty host reads the cloud default.
        let source = GitLabSource::new(&http, "", Some(TOKEN.to_string()));
        assert_eq!(source.describe().instance, "gitlab.com");
        assert_eq!(source.describe().label, "gitlab (gitlab.com)");
    }

    #[test]
    fn normalize_host_trims_and_strips_scheme_and_slash() {
        assert_eq!(ForgeKind::GitLab.normalize_host(""), "gitlab.com");
        assert_eq!(ForgeKind::GitLab.normalize_host("gitlab"), "gitlab.com");
        assert_eq!(ForgeKind::GitLab.normalize_host("gitlab.com"), "gitlab.com");
        assert_eq!(
            ForgeKind::GitLab.normalize_host("gitlab.com/"),
            "gitlab.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("gitlab.com/api/v4"),
            "gitlab.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("gitlab.com//api/v4"),
            "gitlab.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("https://gitlab.example.com"),
            "gitlab.example.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("https://gitlab.example.com/api/v4"),
            "gitlab.example.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("https://gitlab.example.com/api/v4/"),
            "gitlab.example.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("https://gitlab.example.com//api/v4"),
            "gitlab.example.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("gitlab.example.com//api/v4//"),
            "gitlab.example.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("  gitlab.example.com  "),
            "gitlab.example.com"
        );
        // Host names are case-insensitive: a differently-cased
        // cloud label is the cloud host, not a second instance.
        assert_eq!(ForgeKind::GitLab.normalize_host("GitLab.COM"), "gitlab.com");
        assert_eq!(
            ForgeKind::GitLab.normalize_host("GITLAB.EXAMPLE.COM"),
            "gitlab.example.com"
        );
        // A case-variant scheme strips the same way: the label
        // reaches the cloud host instead of surviving with its
        // scheme and being rejected as an `http://` label.
        assert_eq!(
            ForgeKind::GitLab.normalize_host("Https://gitlab.com"),
            "gitlab.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("HTTPS://GITLAB.COM"),
            "gitlab.com"
        );
        assert_eq!(
            ForgeKind::GitLab.normalize_host("Http://gitlab.com"),
            "http://gitlab.com"
        );
        // An `http://` label is never silently upgraded: it keeps
        // its scheme, and the poll guard rejects it explicitly.
        assert_eq!(
            ForgeKind::GitLab.normalize_host("http://gitlab.example.com"),
            "http://gitlab.example.com"
        );
        // A host that is not the default never silently resolves
        // to it: it stays verbatim and fails loudly downstream.
        assert_eq!(ForgeKind::GitLab.normalize_host("not-a-host"), "not-a-host");
    }

    #[test]
    fn respelled_host_builds_the_same_base_url() {
        // `gitlab.example.com//api/v4` is the same host as the bare
        // name, and builds the plain base, never a doubled-slash URL.
        let http = FakeHttpClient::new();
        let source =
            GitLabSource::new(&http, "gitlab.example.com//api/v4", Some(TOKEN.to_string()));
        assert_eq!(source.api_base(), "https://gitlab.example.com/api/v4");
        assert_eq!(source.describe().instance, "gitlab.example.com");
    }

    #[test]
    fn poll_duplicate_merge_requests_truncate_and_dedup() {
        // A repeated row must not duplicate the item or inflate
        // the foreign count, and the poll reports truncated.
        let body = r#"[
            {"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}},
            {"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}},
            {"iid": 8, "project_id": 42, "title": "another", "state": "opened", "author": {"username": "dave"}, "assignees": [], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}}
        ]"#;
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), body);
        let source = new_source(&http);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
    }

    #[test]
    fn poll_filtered_first_duplicate_keeps_valid_later_copy() {
        // The first copy names a project outside the scope; the
        // valid later copy of the same merge request is kept
        // once, and the repeat still reports truncated: a
        // dropped copy must not poison the valid one.
        let body = r#"[
            {"iid": 7, "project_id": 42, "title": "filtered copy", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!7", "relative": "!7", "full": "other/project!7"}},
            {"iid": 7, "project_id": 42, "title": "valid copy", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}},
            {"iid": 8, "project_id": 42, "title": "another", "state": "opened", "author": {"username": "dave"}, "assignees": [], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}}
        ]"#;
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&mrs_url(GITLAB_MAX_PER_PAGE), body);
        let source = new_source(&http);
        let scope = PollScope::listed(&["group/project".to_string()]);
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].title, "valid copy");
        assert_eq!(page.items[0].target, "group/project");
    }
}
