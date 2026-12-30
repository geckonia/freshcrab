//! The incoming poll: escalate-only triage of everything
//! the acting login owns, on OBS and on GitHub.
//!
//! Review discovery is watch-scope search: it finds submissions
//! against watched packages, and nothing else. A reviewer
//! comment on an own submit request, a request targeting a
//! maintained project outside the watch scope, and a review
//! asked of the acting login all sit outside that search, so
//! they waited for a human to open the OBS task list. This
//! poll reads the queue the task list reads — geectl's typed
//! `incoming_requests` (own declined, new requests targeting
//! maintained projects/packages, review-requested), the
//! login's unread comment/request/review notifications, and
//! the comments on newly seen bucket requests. The GitHub
//! leg reads the acting login's whole open queue the same
//! way (authored, changes-requested, review-requested,
//! assigned, plus each configured org/repo queue). Queue
//! scope is ownership, never the update watch list: a
//! finding outside the watch scope escalates exactly like
//! one inside it. Every new finding escalates to the human
//! in the UI queue and escalated surface, with a summary
//! and a proposed action; the notification is the copy.
//!
//! Escalate-only is the whole contract: the poll accepts,
//! declines, comments on, marks read, merges, and reviews
//! nothing, on either forge. The reads
//! run through the guarded `SshObsClient` wrappers, so a
//! rejected credential is presented once and the poll stops
//! (the cycle's auth latch refuses every later presentation);
//! a failed read escalates nothing and advances no watermark,
//! so the next poll retries the same ground. Findings dedupe
//! on a persisted watermark in the queue store
//! (`IncomingPollState`): a repeat poll over unchanged server
//! state records and notifies nothing. Escalations surface
//! through the run report and the blocked/escalated
//! notification, like every other escalation; the persisted
//! record is the triage state, so a missed log line loses
//! nothing.
//!
//! Bounds: notifications read unread only, so a comment the
//! human already read on the web UI does not escalate from
//! the notification leg — the comment leg covers comments on
//! a bucket request when the request first appears, whatever
//! the notification's read state. Per-poll caps bound a first
//! poll over a long-standing queue: excess findings stay
//! unseen and escalate on later polls instead of flooding
//! one run.

use super::*;
use crate::sources::github::GitHubSource;
use geectl::obs::{IncomingRequests, Notification, NotificationQuery, RequestComment};

/// The notification kinds the poll reads, in read order:
/// comments first (the finding most easily missed), then the
/// request and review queues. Each kind is one bounded
/// geectl read; a notification appearing under several kinds
/// dedupes on its id.
const NOTIFICATION_KINDS: &[&str] = &["comments", "requests", "reviews", "incoming_requests"];

/// The most new escalations one poll records, across every
/// arm: a first poll over a long-standing queue escalates in
/// bounded batches, the rest staying unseen for later polls.
const MAX_NEW_ESCALATIONS_PER_POLL: usize = 200;

/// The most comment lists one arm reads per poll. A bucket
/// request whose comment check does not fit stays pending
/// and is read on a later poll.
const MAX_COMMENT_CHECKS_PER_ARM: usize = 50;

/// The most escalation notifications one poll records for
/// sending: a backlog accumulated while no webhook was
/// configured drains in bounded batches.
const MAX_NOTIFY_PER_POLL: usize = 50;

/// The escalations retained in the store. Past the cap the
/// oldest drop, with their dedupe keys: a finding still
/// present on the server then re-escalates once, which is
/// the bounded price of a bounded store.
const MAX_RETAINED_ESCALATIONS: usize = 1000;

/// The dedupe keys retained, oldest first out. The cap sits
/// well past the escalation cap: skipped findings (own
/// comments, accepted requests) mark seen without an
/// escalation record, and their keys must outlive the
/// unread list they arrived on.
const MAX_SEEN_KEYS: usize = 5000;

/// The comment checks retained as pending. A pending check
/// whose instance leaves the configuration never runs; the
/// cap drops the oldest such residue.
const MAX_PENDING_COMMENT_CHECKS: usize = 200;

/// One escalated incoming finding: what the poll found, the
/// summary the human reads, and the action proposed for the
/// human to take. Persisted in the queue store; `key` is
/// the dedupe watermark entry the finding arrived under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingEscalation {
    /// The dedupe key: instance URL plus the finding's
    /// identity (bucket and request state, comment id, or
    /// notification id). A changed server state keys
    /// differently and escalates again; an unchanged repeat
    /// keys the same and escalates nothing.
    pub key: String,
    /// The instance alias the finding came from.
    pub instance: String,
    /// The instance API base the finding came from.
    pub instance_url: String,
    /// The finding kind: `own-declined`, `incoming`,
    /// `review-requested`, `comment`, or `notification`.
    pub kind: String,
    /// The submit request the finding is about, when it is
    /// about one.
    pub request_id: Option<u64>,
    /// The notification handle: `obs:<id>` for a request
    /// finding, `obs-notification:<id>` otherwise.
    pub reference: String,
    /// The request title or notification title, bounded.
    pub title: String,
    /// Who caused the finding: the request creator, the
    /// commenter, or the notification's actor.
    pub author: String,
    /// The one-line summary the human triages from.
    pub summary: String,
    /// The action proposed for the human. The poll itself
    /// takes no action on the finding.
    pub proposed_action: String,
    /// When the poll first recorded the finding, unix
    /// seconds.
    pub first_seen_unix: u64,
    /// True once the escalation notification is confirmed
    /// delivered (or noted in dry-run). An unnotified
    /// escalation re-records its notification on every poll
    /// until delivery confirms, so a disabled webhook or a
    /// restart defers the telling instead of dropping it.
    pub notified: bool,
}

/// A bucket request whose comment list still needs reading:
/// the check failed, or did not fit the per-poll cap. The
/// request's own escalation already landed; the pending
/// check is what keeps its comments from being skipped
/// because the request itself is no longer new.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCommentCheck {
    pub instance: String,
    pub instance_url: String,
    pub request_id: u64,
}

/// The incoming poll's persisted state, in the queue store
/// beside the review records: the escalations, the dedupe
/// watermark, and the pending comment checks. One store,
/// one generation — a poll never reads its watermark from a
/// different save than the escalations it dedupes against.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingPollState {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub escalations: Vec<IncomingEscalation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_comment_checks: Vec<PendingCommentCheck>,
    /// Why part or all of the queue is not being watched,
    /// from the latest poll: a missing identity or
    /// credential, a skipped instance, a failed read, a
    /// truncated search. Replaced every poll; the UI
    /// banners each line, so watching nothing is loud,
    /// never a silent empty queue.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// When the latest poll ran, unix seconds; 0 when no
    /// poll has run. The UI distinguishes "polled, queue
    /// empty" from "never polled".
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub last_poll_unix: u64,
    /// The arms (OBS instances plus GitHub hosts) the
    /// latest poll scanned.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub arms_scanned: usize,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

impl IncomingPollState {
    /// True when nothing has ever been recorded: the store
    /// file omits the field entirely in that state.
    pub fn is_empty(&self) -> bool {
        self.escalations.is_empty()
            && self.seen_keys.is_empty()
            && self.pending_comment_checks.is_empty()
            && self.warnings.is_empty()
            && self.last_poll_unix == 0
    }

    fn seen(&self, key: &str) -> bool {
        self.seen_keys.iter().any(|seen| seen == key)
    }

    fn mark_seen(&mut self, key: String) {
        if !self.seen(&key) {
            self.seen_keys.push(key);
        }
        if self.seen_keys.len() > MAX_SEEN_KEYS {
            let excess = self.seen_keys.len() - MAX_SEEN_KEYS;
            self.seen_keys.drain(..excess);
        }
    }

    fn record(&mut self, escalation: IncomingEscalation) {
        self.mark_seen(escalation.key.clone());
        self.escalations.push(escalation);
        if self.escalations.len() > MAX_RETAINED_ESCALATIONS {
            let excess = self.escalations.len() - MAX_RETAINED_ESCALATIONS;
            let dropped: Vec<String> = self
                .escalations
                .drain(..excess)
                .map(|escalation| escalation.key)
                .collect();
            self.seen_keys.retain(|key| !dropped.contains(key));
        }
    }

    fn queue_comment_check(&mut self, check: PendingCommentCheck) {
        if !self.pending_comment_checks.contains(&check) {
            self.pending_comment_checks.push(check);
        }
        if self.pending_comment_checks.len() > MAX_PENDING_COMMENT_CHECKS {
            let excess = self.pending_comment_checks.len() - MAX_PENDING_COMMENT_CHECKS;
            self.pending_comment_checks.drain(..excess);
        }
    }
}

/// The reads the incoming poll runs, as a seam: production
/// is the guarded `SshObsClient`, tests are a fake serving
/// typed fixtures. Read-only by construction — the trait
/// names no write, so no implementation can accept,
/// decline, comment, or mark read through it.
pub trait IncomingSource {
    fn incoming_requests(&self, login: &str) -> Result<IncomingRequests, GeectlError>;
    fn notifications(&self, kind: &str) -> Result<Vec<Notification>, GeectlError>;
    fn list_comments(&self, request_id: u64) -> Result<Vec<RequestComment>, GeectlError>;
}

impl IncomingSource for SshObsClient<'_> {
    fn incoming_requests(&self, login: &str) -> Result<IncomingRequests, GeectlError> {
        SshObsClient::incoming_requests(self, login)
    }

    fn notifications(&self, kind: &str) -> Result<Vec<Notification>, GeectlError> {
        SshObsClient::notifications(
            self,
            &NotificationQuery {
                kind: Some(kind.to_string()),
                ..NotificationQuery::default()
            },
        )
    }

    fn list_comments(&self, request_id: u64) -> Result<Vec<RequestComment>, GeectlError> {
        SshObsClient::list_comments(self, &request_id.to_string())
    }
}

/// One OBS arm the poll reads: the instance identity, the
/// acting login the queue belongs to, and the read seam.
pub struct IncomingArm<'a> {
    pub alias: String,
    pub url: String,
    pub login: String,
    pub source: &'a dyn IncomingSource,
}

/// The GitHub queue reads the poll needs, and nothing
/// else: one identity-scoped queue read. No merge, review,
/// or comment method exists on this seam, so the poll
/// cannot act on a GitHub item even by mistake.
pub trait GitHubQueueSource {
    fn queue_items(
        &self,
        orgs: &[String],
        repos: &[String],
    ) -> Result<crate::sources::github::GitHubQueueRead, crate::sources::SourceError>;
}

impl GitHubQueueSource for GitHubSource<'_> {
    fn queue_items(
        &self,
        orgs: &[String],
        repos: &[String],
    ) -> Result<crate::sources::github::GitHubQueueRead, crate::sources::SourceError> {
        GitHubSource::queue_items(self, orgs, repos)
    }
}

/// One GitHub arm the poll reads: the host identity and
/// the read seam. `has_token` false is a watching-nothing
/// arm: the poll warns instead of reading.
pub struct GitHubIncomingArm<'a> {
    pub host: String,
    pub has_token: bool,
    pub source: &'a dyn GitHubQueueSource,
}

/// What one poll did: the arms read, the arms skipped with
/// their reasons, the new escalations, the per-arm read
/// errors, and whether an auth rejection stopped the poll.
/// The caller logs it; the store holds the durable record.
#[derive(Debug, Default)]
pub struct IncomingPollReport {
    pub arms_scanned: usize,
    pub arms_skipped: Vec<(String, String)>,
    pub new_escalations: Vec<IncomingEscalation>,
    pub errors: Vec<(String, String)>,
    /// Findings left unseen because the per-poll escalation
    /// cap filled: they escalate on a later poll.
    pub deferred: usize,
    pub auth_failed: bool,
    /// The watching-nothing and partial-coverage lines
    /// the poll persisted for the UI banner, in the order
    /// they arose.
    pub warnings: Vec<String>,
}

/// Poll every configured OBS instance's incoming queue and
/// escalate the new findings. Instances with no OBS
/// credentials are not arms and are passed over; an instance
/// whose OBS credential is misconfigured, names no login, or
/// builds no client is skipped and named in the report,
/// never silently dropped. A failed enumeration is the one
/// hard error: without the instance list the poll knows
/// nothing, and the caller logs it like a discovery failure.
pub fn poll_incoming(
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    dry_run: &DryRun,
    config: &Config,
    github_sources: &[GitHubSource],
) -> Result<IncomingPollReport, ReviewQueueError> {
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError(format!("cannot enumerate geectl instances: {e}")))?;
    let mut clients: Vec<SshObsClient> = Vec::new();
    let mut arm_identities: Vec<(String, String, String)> = Vec::new();
    let mut report = IncomingPollReport::default();
    for instance in &scan.instances {
        if instance.obs_credentials.is_none() {
            if let Some(error) = &instance.obs_error {
                report
                    .arms_skipped
                    .push((instance.alias.clone(), error.clone()));
            }
            continue;
        }
        let login = instance
            .obs_credentials
            .as_ref()
            .and_then(|credentials| credentials.username())
            .map(str::trim)
            .filter(|login| !login.is_empty());
        let Some(login) = login else {
            report.arms_skipped.push((
                instance.alias.clone(),
                "the OBS credentials name no username".to_string(),
            ));
            continue;
        };
        let clients_for_instance = instance_clients(http, instance);
        match clients_for_instance.obs {
            Some(client) => {
                clients.push(client);
                arm_identities.push((
                    instance.alias.clone(),
                    instance.url.clone(),
                    login.to_string(),
                ));
            }
            None => {
                report.arms_skipped.push((
                    instance.alias.clone(),
                    clients_for_instance
                        .obs_error
                        .unwrap_or_else(|| "no OBS client could be built".to_string()),
                ));
            }
        }
    }
    let arms: Vec<IncomingArm> = arm_identities
        .iter()
        .zip(clients.iter())
        .map(|((alias, url, login), client)| IncomingArm {
            alias: alias.clone(),
            url: url.clone(),
            login: login.clone(),
            source: client,
        })
        .collect();
    let github_arms: Vec<GitHubIncomingArm> = github_sources
        .iter()
        .map(|source| GitHubIncomingArm {
            host: source.host().to_string(),
            has_token: source.has_token(),
            source,
        })
        .collect();
    let mut polled = poll_incoming_on(
        queue,
        dry_run,
        &arms,
        &github_arms,
        &config.github_queue_orgs,
        &config.github_queue_repos,
        crate::queue::now_unix(),
    )?;
    // Skipped OBS arms are watching-nothing lines too:
    // they lead the persisted warnings, in scan order.
    let mut warnings: Vec<String> = report
        .arms_skipped
        .iter()
        .map(|(alias, reason)| format!("OBS incoming queue ({alias}) is not watched: {reason}"))
        .collect();
    warnings.extend(polled.warnings.iter().cloned());
    polled.warnings = warnings;
    polled.arms_skipped.splice(0..0, report.arms_skipped);
    // The skipped-arm lines persist with the poll health:
    // the store write the core just made carried the core
    // warnings only, so fold these in and save once more
    // when they change the persisted set.
    if queue.incoming_poll_state().warnings != polled.warnings {
        let prior = queue.incoming_poll_state().warnings.clone();
        queue.incoming_poll_state_mut().warnings = polled.warnings.clone();
        if let Err(e) = queue.save(dry_run) {
            queue.incoming_poll_state_mut().warnings = prior;
            return Err(ReviewQueueError::from(e));
        }
    }
    Ok(polled)
}

/// The poll over explicit arms: the testable core, and the
/// whole behaviour — reads, dedupe, escalation, notify,
/// save. The state change and its notifications land under
/// the stage contract: events record, the store saves, the
/// notifier flushes; a failed save restores the prior state
/// and discards the recorded events, so no notification
/// goes out for escalations that did not persist and the
/// next poll re-finds them.
#[allow(clippy::too_many_arguments)]
pub fn poll_incoming_on(
    queue: &mut Queue,
    dry_run: &DryRun,
    arms: &[IncomingArm],
    github_arms: &[GitHubIncomingArm],
    github_orgs: &[String],
    github_repos: &[String],
    now_unix: u64,
) -> Result<IncomingPollReport, ReviewQueueError> {
    let mut report = IncomingPollReport::default();
    // Watching nothing is loud, per forge: no OBS arm
    // means no OBS identity is configured, and no GitHub
    // arm (or an arm with no token) means the GitHub queue
    // has no identity to read as. The lines persist for
    // the UI banner; a configured poll that finds an empty
    // queue warns about nothing.
    if arms.is_empty() {
        report.warnings.push(
            "OBS incoming queue is not watched: no OBS instance with credentials is configured"
                .to_string(),
        );
    }
    if github_arms.is_empty() {
        report
            .warnings
            .push("GitHub queue is not watched: no GitHub forge is configured".to_string());
    }
    // A rejection noted earlier this cycle stops the poll
    // before it presents anything: one probe per cycle is
    // the auth contract, and an earlier stage already spent
    // it. The health stamp still lands, so the UI shows
    // the paused poll instead of a stale clean one.
    if crate::error::auth_rejection_noted() {
        report.auth_failed = true;
        report.warnings.push(
            "incoming queue poll paused: a credential was rejected earlier this cycle".to_string(),
        );
        stamp_poll_health(queue, dry_run, &report, now_unix)?;
        return Ok(report);
    }
    let prior_state = queue.incoming_poll_state().clone();
    let mut budget = MAX_NEW_ESCALATIONS_PER_POLL;
    for arm in arms {
        if report.auth_failed {
            break;
        }
        report.arms_scanned += 1;
        poll_arm(queue, arm, now_unix, &mut budget, &mut report);
    }
    for arm in github_arms {
        if report.auth_failed {
            break;
        }
        if !arm.has_token {
            report.warnings.push(format!(
                "GitHub queue ({}) is not watched: no token is configured",
                arm.host
            ));
            continue;
        }
        report.arms_scanned += 1;
        poll_github_arm(
            queue,
            arm,
            github_orgs,
            github_repos,
            now_unix,
            &mut budget,
            &mut report,
        );
    }
    // Read failures are partial-coverage warnings, not
    // just log lines: the banner names what was not read.
    for (arm, error) in &report.errors {
        report
            .warnings
            .push(format!("incoming queue read failed ({arm}): {error}"));
    }
    if report.auth_failed {
        report.warnings.push(
            "incoming queue poll stopped: a credential was rejected; fix it and the next poll retries"
                .to_string(),
        );
    }
    {
        let state = queue.incoming_poll_state_mut();
        state.warnings = report.warnings.clone();
        state.last_poll_unix = now_unix;
        state.arms_scanned = report.arms_scanned;
    }
    notify_unnotified(queue, dry_run);
    if queue.incoming_poll_state() != &prior_state {
        if let Err(e) = queue.save(dry_run) {
            queue.notifier().discard_pending();
            *queue.incoming_poll_state_mut() = prior_state;
            return Err(ReviewQueueError::from(e));
        }
        queue.notifier().flush(dry_run);
    } else {
        // Nothing changed, but a retry from an earlier
        // failed send may still be queued: flush it instead
        // of leaving it a full poll interval.
        queue.notifier().flush(dry_run);
    }
    Ok(report)
}

/// Persist the poll health (warnings, stamp, arms) when
/// the poll itself presented nothing: the auth-paused
/// early return still owes the UI a current health line.
fn stamp_poll_health(
    queue: &mut Queue,
    dry_run: &DryRun,
    report: &IncomingPollReport,
    now_unix: u64,
) -> Result<(), ReviewQueueError> {
    let prior = queue.incoming_poll_state().clone();
    {
        let state = queue.incoming_poll_state_mut();
        state.warnings = report.warnings.clone();
        state.last_poll_unix = now_unix;
        state.arms_scanned = report.arms_scanned;
    }
    if queue.incoming_poll_state() != &prior
        && let Err(e) = queue.save(dry_run)
    {
        *queue.incoming_poll_state_mut() = prior;
        return Err(ReviewQueueError::from(e));
    }
    Ok(())
}

/// Record one new escalation under the dedupe watermark
/// and the per-poll budget: seen keys record nothing, an
/// exhausted budget defers the finding unseen for a later
/// poll.
fn record_escalation(
    queue: &mut Queue,
    escalation: IncomingEscalation,
    budget: &mut usize,
    report: &mut IncomingPollReport,
) {
    let state = queue.incoming_poll_state_mut();
    if state.seen(&escalation.key) {
        return;
    }
    if *budget == 0 {
        report.deferred += 1;
        return;
    }
    *budget -= 1;
    report.new_escalations.push(escalation.clone());
    state.record(escalation);
}

/// One GitHub arm's poll: the identity queue read, then
/// one escalation per new item. An auth rejection latches
/// the cycle and stops the poll — the token is presented
/// once. A rate limit or refusal stops the GitHub leg
/// with a named error; the OBS findings already recorded
/// stand.
#[allow(clippy::too_many_arguments)]
fn poll_github_arm(
    queue: &mut Queue,
    arm: &GitHubIncomingArm,
    orgs: &[String],
    repos: &[String],
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
) {
    use crate::sources::SourceError;
    use crate::sources::github::GitHubQueueKind;
    let read = match arm.source.queue_items(orgs, repos) {
        Ok(read) => read,
        Err(error) => {
            match &error {
                SourceError::AuthRejected(_) => {
                    crate::error::note_auth_rejection(error.to_string());
                    report.auth_failed = true;
                }
                SourceError::RateLimited(_) | SourceError::Forbidden(_) => {
                    // The quota or the token's scope is the
                    // bound: presenting again this poll
                    // only spends against it.
                    report.auth_failed = true;
                }
                _ => {}
            }
            report
                .errors
                .push((format!("github:{}", arm.host), error.to_string()));
            return;
        }
    };
    for query in &read.truncated {
        report.warnings.push(format!(
            "GitHub queue search truncated ({query}): more items wait than one poll reads"
        ));
    }
    for item in &read.items {
        // Identity-scoped kinds key on activity: a new
        // comment or review on an own item re-escalates.
        // Org-queue items key on identity alone, so an
        // org's whole queue does not re-escalate on every
        // comment by anyone.
        let key = match item.kind {
            GitHubQueueKind::OrgQueue => format!(
                "{}|github:{}:{}#{}",
                arm.host,
                item.kind.as_str(),
                item.repo,
                item.number
            ),
            _ => format!(
                "{}|github:{}:{}#{}:{}",
                arm.host,
                item.kind.as_str(),
                item.repo,
                item.number,
                item.updated_at
            ),
        };
        let noun = if item.is_pull_request {
            "pull request"
        } else {
            "issue"
        };
        let relation = match item.kind {
            GitHubQueueKind::ChangesRequested => "has changes requested",
            GitHubQueueKind::Authored => "is open and yours",
            GitHubQueueKind::ReviewRequested => "asks for your review",
            GitHubQueueKind::Assigned => "is assigned to you",
            GitHubQueueKind::OrgQueue => "is open in a watched org/repo queue",
        };
        let proposed_action = match item.kind {
            GitHubQueueKind::ChangesRequested => {
                "address the requested changes or reply on the pull request"
            }
            GitHubQueueKind::Authored => "triage it: update, close, or leave it waiting",
            GitHubQueueKind::ReviewRequested => "review it or decline the review request",
            GitHubQueueKind::Assigned => "triage it or unassign yourself",
            GitHubQueueKind::OrgQueue => "triage it or leave it to its author",
        };
        let draft = if item.draft { " (draft)" } else { "" };
        record_escalation(
            queue,
            IncomingEscalation {
                key,
                instance: arm.host.clone(),
                instance_url: format!("https://{}", arm.host),
                kind: item.kind.as_str().to_string(),
                request_id: None,
                reference: format!("github:{}#{}", item.repo, item.number),
                title: excerpt(&item.title),
                author: item.author.clone(),
                summary: excerpt(&format!(
                    "{noun} {}#{} {relation}{draft}: {}",
                    item.repo, item.number, item.title
                )),
                proposed_action: proposed_action.to_string(),
                first_seen_unix: now_unix,
                notified: false,
            },
            budget,
            report,
        );
    }
}

/// Record the notification for every escalation not yet
/// confirmed delivered, and confirm the ones the notifier
/// already delivered. Bounded per poll; the rest record on
/// later polls. Runs before the save, so the confirmation
/// marks persist with the state they describe.
fn notify_unnotified(queue: &mut Queue, dry_run: &DryRun) {
    let notifier = queue.notifier().clone();
    let mut recorded = 0;
    for escalation in queue.incoming_poll_state_mut().escalations.iter_mut() {
        if escalation.notified {
            continue;
        }
        let event = NotifyEvent::incoming_escalation(
            &escalation.instance,
            &escalation.instance_url,
            &escalation.reference,
            &escalation.title,
            &escalation.author,
            &escalation.summary,
            &escalation.proposed_action,
            &escalation.key,
        );
        if notifier.was_told(&event, dry_run.enabled()) {
            escalation.notified = true;
        } else if recorded < MAX_NOTIFY_PER_POLL && notifier.notify(&event) {
            recorded += 1;
        }
    }
}

/// One arm's poll: bucket requests, their comments, then
/// notifications. A read error is recorded and the arm's
/// remaining independent reads still run, except an auth
/// rejection, which stops the whole poll: the credential
/// is presented once, never per read.
fn poll_arm(
    queue: &mut Queue,
    arm: &IncomingArm,
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
) {
    // Comments fetched this arm, for the notification
    // cross-dedupe: a comment escalated from the comment
    // list must not escalate again from its unread
    // notification in the same poll.
    let mut fetched_comments: Vec<(u64, String, String)> = Vec::new();
    match arm.source.incoming_requests(&arm.login) {
        Ok(queue_read) => {
            for (kind, requests) in [
                ("own-declined", &queue_read.declined),
                ("incoming", &queue_read.incoming),
                ("review-requested", &queue_read.reviews),
            ] {
                for request in requests {
                    escalate_bucket_request(queue, arm, kind, request, now_unix, budget, report);
                }
            }
        }
        Err(e) => note_read_error(arm, "incoming requests", &e, report),
    }
    if !report.auth_failed {
        run_comment_checks(queue, arm, now_unix, budget, report, &mut fetched_comments);
    }
    if report.auth_failed {
        return;
    }
    for kind in NOTIFICATION_KINDS {
        if report.auth_failed {
            break;
        }
        match arm.source.notifications(kind) {
            Ok(notifications) => {
                for notification in &notifications {
                    escalate_notification(
                        queue,
                        arm,
                        notification,
                        &fetched_comments,
                        now_unix,
                        budget,
                        report,
                    );
                }
            }
            Err(e) => note_read_error(arm, &format!("{kind} notifications"), &e, report),
        }
    }
}

/// Record a read error on the report, latching an auth
/// rejection so no later read presents the credential
/// again. The production seam already latches through
/// `guarded_geectl`; latching here keeps the contract for
/// every seam implementation.
fn note_read_error(
    arm: &IncomingArm,
    read: &str,
    error: &GeectlError,
    report: &mut IncomingPollReport,
) {
    crate::error::note_geectl_auth_rejection(error);
    if error.kind() == ErrorKind::AuthFailed || crate::error::auth_rejection_noted() {
        report.auth_failed = true;
    }
    report
        .errors
        .push((arm.alias.clone(), format!("{read}: {error}")));
}

/// Escalate one bucket request when its key is unseen. The
/// key carries the request state and its change time, so a
/// state change re-escalates and an unchanged repeat does
/// not. A newly seen request also queues its comment check:
/// the comments already on it are findings of their own.
fn escalate_bucket_request(
    queue: &mut Queue,
    arm: &IncomingArm,
    kind: &str,
    request: &Request,
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
) {
    let key = format!(
        "{}|bucket:{kind}:{}:{}:{}",
        arm.url,
        request.id,
        request.state.name.as_str(),
        request.state.when
    );
    let state = queue.incoming_poll_state_mut();
    if state.seen(&key) {
        return;
    }
    if *budget == 0 {
        report.deferred += 1;
        return;
    }
    *budget -= 1;
    let target = request_target(request);
    let (summary, proposed_action) = match kind {
        "own-declined" => {
            let reason = excerpt(&request.state.comment);
            let summary = if reason.is_empty() {
                format!(
                    "Your SR {}{target} was declined by {}.",
                    request.id, request.state.who
                )
            } else {
                format!(
                    "Your SR {}{target} was declined by {}: {reason}",
                    request.id, request.state.who
                )
            };
            (
                summary,
                format!(
                    "Read the decline on SR {} and decide whether to fix and resubmit, supersede, or drop it.",
                    request.id
                ),
            )
        }
        "review-requested" => (
            format!(
                "SR {} from {}{target} asks for your review.",
                request.id, request.creator
            ),
            format!(
                "Review SR {} and record your review opinion on OBS.",
                request.id
            ),
        ),
        _ => (
            format!(
                "SR {} from {}{target} is new and awaiting a maintainer decision.",
                request.id, request.creator
            ),
            format!(
                "Review SR {} and accept, decline, or comment on OBS.",
                request.id
            ),
        ),
    };
    let escalation = IncomingEscalation {
        key,
        instance: arm.alias.clone(),
        instance_url: arm.url.clone(),
        kind: kind.to_string(),
        request_id: Some(request.id),
        reference: format!("obs:{}", request.id),
        title: request_title(request),
        author: request.creator.clone(),
        summary,
        proposed_action,
        first_seen_unix: now_unix,
        notified: false,
    };
    report.new_escalations.push(escalation.clone());
    state.record(escalation);
    state.queue_comment_check(PendingCommentCheck {
        instance: arm.alias.clone(),
        instance_url: arm.url.clone(),
        request_id: request.id,
    });
}

/// Read the comment lists this arm owes: checks queued by
/// newly seen bucket requests and checks a failed or
/// over-cap earlier poll left pending. A successful read
/// clears its check and escalates every unseen comment by
/// someone other than the acting login; a failed read
/// leaves the check pending for the next poll.
fn run_comment_checks(
    queue: &mut Queue,
    arm: &IncomingArm,
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
    fetched_comments: &mut Vec<(u64, String, String)>,
) {
    let owed: Vec<u64> = queue
        .incoming_poll_state()
        .pending_comment_checks
        .iter()
        .filter(|check| check.instance_url == arm.url)
        .map(|check| check.request_id)
        .collect();
    for request_id in owed.into_iter().take(MAX_COMMENT_CHECKS_PER_ARM) {
        if report.auth_failed {
            break;
        }
        match arm.source.list_comments(request_id) {
            Ok(comments) => {
                let state = queue.incoming_poll_state_mut();
                state.pending_comment_checks.retain(|check| {
                    !(check.instance_url == arm.url && check.request_id == request_id)
                });
                for comment in &comments {
                    fetched_comments.push((
                        request_id,
                        comment.who.clone(),
                        comment.body.trim().to_string(),
                    ));
                    escalate_comment(queue, arm, request_id, comment, now_unix, budget, report);
                }
            }
            Err(e) => note_read_error(arm, &format!("comments on SR {request_id}"), &e, report),
        }
    }
}

/// Escalate one comment by someone other than the acting
/// login. Own comments mark seen without escalating: the
/// human wrote them, and a later poll must not re-read
/// them as findings.
fn escalate_comment(
    queue: &mut Queue,
    arm: &IncomingArm,
    request_id: u64,
    comment: &RequestComment,
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
) {
    let key = format!("{}|comment:{request_id}:{}", arm.url, comment.id);
    let state = queue.incoming_poll_state_mut();
    if state.seen(&key) {
        return;
    }
    if comment.who == arm.login {
        state.mark_seen(key);
        return;
    }
    if *budget == 0 {
        report.deferred += 1;
        return;
    }
    *budget -= 1;
    let escalation = IncomingEscalation {
        key,
        instance: arm.alias.clone(),
        instance_url: arm.url.clone(),
        kind: "comment".to_string(),
        request_id: Some(request_id),
        reference: format!("obs:{request_id}"),
        title: String::new(),
        author: comment.who.clone(),
        summary: format!(
            "{} commented on SR {request_id}: {}",
            comment.who,
            excerpt(&comment.body)
        ),
        proposed_action: format!(
            "Read {}'s comment on SR {request_id} and reply or act on it on OBS.",
            comment.who
        ),
        first_seen_unix: now_unix,
        notified: false,
    };
    report.new_escalations.push(escalation.clone());
    state.record(escalation);
}

/// Escalate one unread notification when its id is unseen.
/// Own actions and terminal-good state changes (accepted,
/// superseded, revoked) mark seen without escalating: they
/// need no human decision, and the declined case escalates
/// from the bucket with its reason. A comment notification
/// whose comment the comment leg just escalated marks seen
/// without a second escalation for the same words.
fn escalate_notification(
    queue: &mut Queue,
    arm: &IncomingArm,
    notification: &Notification,
    fetched_comments: &[(u64, String, String)],
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
) {
    let key = format!("{}|notification:{}", arm.url, notification.id);
    let state = queue.incoming_poll_state_mut();
    if state.seen(&key) {
        return;
    }
    let own = notification.who.as_deref() == Some(arm.login.as_str());
    let terminal_good = notification.event_type == "request_statechange"
        && matches!(
            notification.state.as_deref(),
            Some("accepted" | "superseded" | "revoked")
        );
    let already_escalated_comment = notification.event_type == "comment_for_request"
        && notification.request_number.is_some_and(|request_id| {
            fetched_comments.iter().any(|(fetched_request, who, body)| {
                *fetched_request == request_id
                    && notification.who.as_deref() == Some(who.as_str())
                    && notification
                        .comment
                        .as_deref()
                        .is_some_and(|text| text.trim() == body)
            })
        });
    if own || terminal_good || already_escalated_comment {
        state.mark_seen(key);
        return;
    }
    if *budget == 0 {
        report.deferred += 1;
        return;
    }
    *budget -= 1;
    let (reference, proposed_action) = match notification.request_number {
        Some(request_id) => (
            format!("obs:{request_id}"),
            format!(
                "Open SR {request_id} on OBS and decide the next step; freshcrab takes no action on it."
            ),
        ),
        None => (
            format!("obs-notification:{}", notification.id),
            "Open the notification on OBS and decide the next step; freshcrab takes no action on it."
                .to_string(),
        ),
    };
    let comment = notification
        .comment
        .as_deref()
        .map(excerpt)
        .filter(|text| !text.is_empty());
    let summary = match comment {
        Some(text) => format!("{}: {text}", strip_newlines(&notification.title)),
        None => strip_newlines(&notification.title),
    };
    let escalation = IncomingEscalation {
        key,
        instance: arm.alias.clone(),
        instance_url: arm.url.clone(),
        kind: "notification".to_string(),
        request_id: notification.request_number,
        reference,
        title: excerpt(&notification.title),
        author: notification.who.clone().unwrap_or_default(),
        summary,
        proposed_action,
        first_seen_unix: now_unix,
        notified: false,
    };
    report.new_escalations.push(escalation.clone());
    state.record(escalation);
}

/// The target a bucket summary names: ` targeting
/// project/package` from the first action that carries
/// one, empty when no action names a target.
fn request_target(request: &Request) -> String {
    for action in &request.actions {
        let target = match action {
            RequestAction::Submit {
                target_project,
                target_package,
                ..
            } => match (target_project, target_package) {
                (Some(project), Some(package)) => Some(format!("{project}/{package}")),
                (Some(project), None) => Some(project.clone()),
                _ => None,
            },
            RequestAction::Delete {
                target_project,
                target_package,
                ..
            } => match target_package {
                Some(package) => Some(format!("{target_project}/{package}")),
                None => Some(target_project.clone()),
            },
            RequestAction::AddRole { target_project, .. } => Some(target_project.clone()),
            _ => None,
        };
        if let Some(target) = target {
            return format!(" targeting {}", strip_newlines(&target));
        }
    }
    String::new()
}

/// The title a bucket escalation carries: the request
/// title, else the description's first line, bounded.
fn request_title(request: &Request) -> String {
    let title = request
        .title
        .as_deref()
        .filter(|title| !title.trim().is_empty())
        .unwrap_or(&request.description);
    excerpt(title.lines().next().unwrap_or_default())
}

/// Bounded one-line text for a summary: newlines stripped,
/// whitespace collapsed by the strip, capped with an
/// ellipsis so one long comment cannot flood the report
/// or the notification.
fn excerpt(text: &str) -> String {
    const MAX_EXCERPT_CHARS: usize = 280;
    let flat = strip_newlines(text);
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > MAX_EXCERPT_CHARS {
        let cut: String = flat.chars().take(MAX_EXCERPT_CHARS - 3).collect();
        format!("{cut}...")
    } else {
        flat
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::notify::Notifier;
    use crate::test_support::{live, tmp_path};
    use std::cell::RefCell;
    use std::sync::Arc;

    /// The fake seam: typed fixtures per read, a call log,
    /// and an optional auth failure on the first read.
    struct FakeSource {
        incoming: IncomingRequests,
        notifications: Vec<Notification>,
        comments: Vec<(u64, Vec<RequestComment>)>,
        auth_fails: bool,
        calls: RefCell<Vec<String>>,
    }

    impl FakeSource {
        fn new(incoming: IncomingRequests) -> Self {
            FakeSource {
                incoming,
                notifications: Vec::new(),
                comments: Vec::new(),
                auth_fails: false,
                calls: RefCell::new(Vec::new()),
            }
        }

        fn gate(&self, call: String) -> Result<(), GeectlError> {
            self.calls.borrow_mut().push(call);
            if self.auth_fails {
                Err(GeectlError::new(
                    ErrorKind::AuthFailed,
                    "http status: 401 from the forge",
                ))
            } else {
                Ok(())
            }
        }
    }

    impl IncomingSource for FakeSource {
        fn incoming_requests(&self, login: &str) -> Result<IncomingRequests, GeectlError> {
            self.gate(format!("incoming:{login}"))?;
            Ok(self.incoming.clone())
        }

        fn notifications(&self, kind: &str) -> Result<Vec<Notification>, GeectlError> {
            self.gate(format!("notifications:{kind}"))?;
            Ok(self.notifications.clone())
        }

        fn list_comments(&self, request_id: u64) -> Result<Vec<RequestComment>, GeectlError> {
            self.gate(format!("comments:{request_id}"))?;
            Ok(self
                .comments
                .iter()
                .find(|(id, _)| *id == request_id)
                .map(|(_, comments)| comments.clone())
                .unwrap_or_default())
        }
    }

    fn request(id: u64, creator: &str, state: &str, who: &str) -> Request {
        let xml = format!(
            r#"<request creator="{creator}" id="{id}">
  <action type="submit">
    <source package="foo" project="home:{creator}" rev="5" />
    <target package="foo" project="devel:foo" />
  </action>
  <state name="{state}" when="2026-12-30T09:00:00" who="{who}"><comment>state note</comment></state>
  <description>Update foo</description>
</request>"#
        );
        geectl::obs::parse_request(&xml).expect("fixture request parses")
    }

    fn buckets(
        declined: Vec<Request>,
        incoming: Vec<Request>,
        reviews: Vec<Request>,
    ) -> IncomingRequests {
        IncomingRequests {
            login: "alice".to_string(),
            groups: Vec::new(),
            maintained_projects: vec!["devel:foo".to_string()],
            maintained_packages: Vec::new(),
            declined,
            incoming,
            reviews,
        }
    }

    fn comment(id: u64, who: &str, body: &str) -> RequestComment {
        RequestComment {
            id,
            who: who.to_string(),
            when: "2026-12-30T10:00:00".to_string(),
            parent_id: None,
            body: body.to_string(),
            diff: None,
        }
    }

    fn notification(
        id: u64,
        event_type: &str,
        who: &str,
        request_number: Option<u64>,
    ) -> Notification {
        Notification {
            id,
            title: format!("Notification {id}"),
            event_type: event_type.to_string(),
            comment: None,
            description: None,
            state: None,
            when: Some("2026-12-30T10:00:00".to_string()),
            who: Some(who.to_string()),
            request_number,
        }
    }

    /// Poll with OBS arms only; the GitHub leg reads no
    /// arm, so its watching-nothing warning rides along.
    fn poll_obs(
        queue: &mut Queue,
        arms: &[IncomingArm],
        now_unix: u64,
    ) -> Result<IncomingPollReport, ReviewQueueError> {
        poll_incoming_on(queue, &live(), arms, &[], &[], &[], now_unix)
    }

    fn arm<'a>(source: &'a FakeSource) -> IncomingArm<'a> {
        IncomingArm {
            alias: "default".to_string(),
            url: "https://api.opensuse.org".to_string(),
            login: "alice".to_string(),
            source,
        }
    }

    fn open_queue() -> (String, Queue, Arc<FakeHttpClient>) {
        let path = tmp_path("incoming-poll");
        let mut queue = Queue::open(&path).expect("queue opens");
        let http = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
        queue.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            None,
            http.clone(),
        ));
        (path, queue, http)
    }

    #[test]
    fn incoming_sr_with_reviewer_comment_escalates_once_then_dedupes() {
        let _ = crate::error::take_auth_rejection();
        let (path, mut queue, http) = open_queue();
        let mut source = FakeSource::new(buckets(
            Vec::new(),
            vec![request(1407906, "bob", "new", "bob")],
            Vec::new(),
        ));
        source.comments = vec![(
            1407906,
            vec![
                comment(2346588, "carol", "please fix the changelog"),
                comment(2346589, "alice", "looking at it"),
            ],
        )];
        // The same comment arrives as an unread notification:
        // one escalation for the words, not two.
        let mut note = notification(99, "comment_for_request", "carol", Some(1407906));
        note.comment = Some("please fix the changelog".to_string());
        source.notifications = vec![note];

        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        let kinds: Vec<&str> = report
            .new_escalations
            .iter()
            .map(|escalation| escalation.kind.as_str())
            .collect();
        assert_eq!(kinds, vec!["incoming", "comment"], "{report:?}");
        let comment_escalation = &report.new_escalations[1];
        assert!(
            comment_escalation
                .summary
                .contains("carol commented on SR 1407906")
        );
        assert!(
            comment_escalation
                .summary
                .contains("please fix the changelog")
        );
        assert!(comment_escalation.proposed_action.contains("reply or act"));
        assert_eq!(queue.incoming_poll_state().escalations.len(), 2);
        // Both escalations notified once.
        assert_eq!(http.posted().len(), 2);

        // Second poll over unchanged state: silent.
        let report =
            poll_obs(&mut queue, &[arm(&source)], 1_700_000_600).expect("second poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert_eq!(http.posted().len(), 2);
        // Delivery confirmed and marked on the second poll.
        assert!(
            queue
                .incoming_poll_state()
                .escalations
                .iter()
                .all(|escalation| escalation.notified)
        );

        // The watermark persists: a reopened store dedupes.
        drop(queue);
        let mut queue = Queue::open(&path).expect("queue reopens");
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_001_200).expect("third poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert_eq!(queue.incoming_poll_state().escalations.len(), 2);
    }

    #[test]
    fn declined_review_requested_and_own_sr_comment_all_escalate() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let mut source = FakeSource::new(buckets(
            vec![request(11, "alice", "declined", "carol")],
            Vec::new(),
            vec![request(12, "bob", "review", "bob")],
        ));
        // A comment on an own SR outside every bucket arrives
        // by notification alone.
        let mut note = notification(7, "comment_for_request", "dave", Some(13));
        note.comment = Some("this breaks the build".to_string());
        // Own actions and accepted requests need no decision.
        let own = notification(8, "comment_for_request", "alice", Some(13));
        let mut accepted = notification(9, "request_statechange", "carol", Some(14));
        accepted.state = Some("accepted".to_string());
        source.notifications = vec![note, own, accepted];

        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        let kinds: Vec<&str> = report
            .new_escalations
            .iter()
            .map(|escalation| escalation.kind.as_str())
            .collect();
        assert_eq!(
            kinds,
            vec!["own-declined", "review-requested", "notification"],
            "{report:?}"
        );
        assert!(
            report.new_escalations[0]
                .summary
                .contains("declined by carol")
        );
        assert!(
            report.new_escalations[0]
                .proposed_action
                .contains("fix and resubmit")
        );
        assert!(
            report.new_escalations[2]
                .summary
                .contains("this breaks the build")
        );

        let report =
            poll_obs(&mut queue, &[arm(&source)], 1_700_000_600).expect("second poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
    }

    #[test]
    fn auth_failure_presents_once_and_pauses_the_poll() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let mut failing = FakeSource::new(buckets(Vec::new(), Vec::new(), Vec::new()));
        failing.auth_fails = true;
        let healthy = FakeSource::new(buckets(
            Vec::new(),
            vec![request(21, "bob", "new", "bob")],
            Vec::new(),
        ));
        let arms = [arm(&failing), arm(&healthy)];
        let report =
            poll_obs(&mut queue, &arms, 1_700_000_000).expect("poll reports the auth failure");
        assert!(report.auth_failed, "{report:?}");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        // One presentation, then nothing: no notification or
        // comment reads, and the second arm never polls.
        assert_eq!(failing.calls.borrow().len(), 1);
        assert!(healthy.calls.borrow().is_empty());
        // No finding and no watermark advanced; the health
        // stamp records the stopped poll for the UI.
        let state = queue.incoming_poll_state();
        assert!(state.escalations.is_empty(), "{state:?}");
        assert!(state.seen_keys.is_empty(), "{state:?}");
        assert!(
            state.warnings.iter().any(|w| w.contains("rejected")),
            "{state:?}"
        );
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn failed_comment_check_stays_pending_and_retries() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        struct CommentFailSource(FakeSource);
        impl IncomingSource for CommentFailSource {
            fn incoming_requests(&self, login: &str) -> Result<IncomingRequests, GeectlError> {
                self.0.incoming_requests(login)
            }
            fn notifications(&self, kind: &str) -> Result<Vec<Notification>, GeectlError> {
                self.0.notifications(kind)
            }
            fn list_comments(&self, _request_id: u64) -> Result<Vec<RequestComment>, GeectlError> {
                Err(GeectlError::new(ErrorKind::ServerError, "boom"))
            }
        }
        let failing = CommentFailSource(FakeSource::new(buckets(
            Vec::new(),
            vec![request(31, "bob", "new", "bob")],
            Vec::new(),
        )));
        let failing_arm = IncomingArm {
            alias: "default".to_string(),
            url: "https://api.opensuse.org".to_string(),
            login: "alice".to_string(),
            source: &failing,
        };
        let report = poll_obs(&mut queue, &[failing_arm], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(queue.incoming_poll_state().pending_comment_checks.len(), 1);

        // The next poll retries the pending check even though
        // the request itself is no longer new.
        let mut healthy = FakeSource::new(buckets(
            Vec::new(),
            vec![request(31, "bob", "new", "bob")],
            Vec::new(),
        ));
        healthy.comments = vec![(31, vec![comment(5, "carol", "late comment")])];
        let report =
            poll_obs(&mut queue, &[arm(&healthy)], 1_700_000_600).expect("retry poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(report.new_escalations[0].kind, "comment");
        assert!(
            queue
                .incoming_poll_state()
                .pending_comment_checks
                .is_empty()
        );
    }
    /// The fake GitHub seam: one canned queue read, a call
    /// count, and an optional auth rejection.
    struct FakeGitHub {
        read: crate::sources::github::GitHubQueueRead,
        auth_fails: bool,
        calls: RefCell<usize>,
    }

    impl GitHubQueueSource for FakeGitHub {
        fn queue_items(
            &self,
            _orgs: &[String],
            _repos: &[String],
        ) -> Result<crate::sources::github::GitHubQueueRead, crate::sources::SourceError> {
            *self.calls.borrow_mut() += 1;
            if self.auth_fails {
                Err(crate::sources::SourceError::AuthRejected(
                    "github token rejected".to_string(),
                ))
            } else {
                Ok(self.read.clone())
            }
        }
    }

    fn github_item(
        kind: crate::sources::github::GitHubQueueKind,
        repo: &str,
        number: u64,
    ) -> crate::sources::github::GitHubQueueItem {
        crate::sources::github::GitHubQueueItem {
            kind,
            repo: repo.to_string(),
            number,
            title: format!("item {number}"),
            author: "alice".to_string(),
            is_pull_request: true,
            draft: false,
            updated_at: "2026-12-30T10:00:00Z".to_string(),
            html_url: None,
        }
    }

    #[test]
    fn github_queue_escalates_to_ui_state_and_dedupes() {
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // A changes-requested own PR and an org-queue issue
        // in a repo no watch list names: queue scope is
        // ownership, so both escalate.
        let mut issue = github_item(GitHubQueueKind::OrgQueue, "geckonia/buildcrab", 7);
        issue.is_pull_request = false;
        issue.author = "bob".to_string();
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![
                    github_item(GitHubQueueKind::ChangesRequested, "geckonia/freshcrab", 42),
                    issue,
                ],
                truncated: Vec::new(),
            },
            auth_fails: false,
            calls: RefCell::new(0),
        };
        let obs = FakeSource::new(buckets(
            Vec::new(),
            vec![request(1407906, "bob", "new", "bob")],
            Vec::new(),
        ));
        let github_arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            source: &github,
        };
        let report = poll_incoming_on(
            &mut queue,
            &live(),
            &[arm(&obs)],
            &[github_arm],
            &["geckonia".to_string()],
            &[],
            1_700_000_000,
        )
        .expect("poll runs");
        assert_eq!(report.new_escalations.len(), 3, "{report:?}");
        assert!(report.warnings.is_empty(), "{report:?}");

        // The UI state carries every item escalated to the
        // human: snapshot rows in the incoming queue, state
        // escalated, forge link attached.
        let snapshot = crate::api::QueueSnapshot::from_queue_at(&queue, 1_700_000_000);
        assert_eq!(snapshot.incoming_total, 3);
        let config = Config::default();
        let query = crate::api::ListQuery::default();
        let rows = crate::api::dashboard_rows(&snapshot, &config, &query, 1_700_000_000);
        let incoming: Vec<_> = rows.iter().filter(|row| row.queue == "incoming").collect();
        assert_eq!(incoming.len(), 3, "{rows:?}");
        assert!(incoming.iter().all(|row| row.state == "escalated"));
        let cr = incoming
            .iter()
            .find(|row| row.handle == "github:geckonia/freshcrab#42")
            .expect("changes-requested row");
        assert_eq!(cr.kind, "github-changes-requested");
        assert_eq!(
            cr.external_url.as_deref(),
            Some("https://github.com/geckonia/freshcrab/pull/42")
        );
        assert!(cr.ask.as_deref().unwrap_or_default().contains("Proposed:"));
        assert!(
            incoming
                .iter()
                .any(|row| row.handle == "github:geckonia/buildcrab#7")
        );
        assert!(incoming.iter().any(|row| row.handle == "obs:1407906"));

        // Second poll over unchanged state: silent.
        let github_arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            source: &github,
        };
        let report = poll_incoming_on(
            &mut queue,
            &live(),
            &[arm(&obs)],
            &[github_arm],
            &["geckonia".to_string()],
            &[],
            1_700_000_600,
        )
        .expect("second poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert_eq!(queue.incoming_poll_state().escalations.len(), 3);
    }

    #[test]
    fn github_auth_rejection_presents_once_and_warns() {
        use crate::sources::github::GitHubQueueRead;
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: Vec::new(),
                truncated: Vec::new(),
            },
            auth_fails: true,
            calls: RefCell::new(0),
        };
        let github_arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            source: &github,
        };
        // No OBS arm either: both watching-nothing lines
        // persist for the banner.
        let report = poll_incoming_on(
            &mut queue,
            &live(),
            &[],
            &[github_arm],
            &[],
            &[],
            1_700_000_000,
        )
        .expect("poll reports the rejection");
        assert!(report.auth_failed, "{report:?}");
        assert_eq!(*github.calls.borrow(), 1);
        let warnings = &queue.incoming_poll_state().warnings;
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("OBS incoming queue is not watched")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("rejected")),
            "{warnings:?}"
        );
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn unwatched_forges_warn_instead_of_empty_queue() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let report = poll_incoming_on(&mut queue, &live(), &[], &[], &[], &[], 1_700_000_000)
            .expect("poll runs");
        assert_eq!(report.arms_scanned, 0);
        assert_eq!(report.warnings.len(), 2, "{report:?}");
        assert_eq!(queue.incoming_poll_state().warnings, report.warnings);
        assert_eq!(queue.incoming_poll_state().last_poll_unix, 1_700_000_000);
    }
}
