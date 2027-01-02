//! The incoming poll: escalate-only triage of everything
//! the acting login owns, on OBS and on GitHub.
//!
//! Queue scope is ownership, never the update watch list:
//! OBS incoming-request buckets, bucket comments, and
//! unread notifications per credentialled instance, plus
//! the GitHub involvement queue (changes-requested,
//! review-requested, assigned, mentioned, commented,
//! reviewed — involved only while recent and active
//! past the login's own last comment or review, with
//! the reasons named), configured owners' unassigned
//! queues, and configured tracking repos' unassigned
//! queues per host. Self-authored items and items
//! assigned to someone else never queue, on either
//! forge; stored escalations the current poll no
//! longer sees purge as terminal. Every new finding
//! escalates to the
//! human in the UI with a summary and proposed action;
//! the poll accepts, declines, comments, marks read,
//! merges, and reviews nothing. A rejected credential is
//! presented once and stops the poll. Findings dedupe on
//! a persisted watermark; per-poll caps defer excess
//! findings unseen (or pending) for later polls —
//! deferred work is never dropped or marked seen, and
//! watching nothing banners instead of reading empty.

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

/// The comment checks retained as pending. The cap is
/// backpressure, never a drop: a bucket finding whose check
/// cannot queue defers unseen and the bucket list re-reads
/// it on a later poll, so no live pending check is ever
/// drained to make room.
const MAX_PENDING_COMMENT_CHECKS: usize = 200;

/// Failed comment reads one check survives before it
/// gives up visibly: retries rotate to the back of the
/// pending list, so a persistently failing list never
/// starves later checks, and past this bound the check
/// escalates its failure instead of retrying forever
/// and holding a pending slot against new findings.
const MAX_COMMENT_CHECK_ATTEMPTS: u32 = 5;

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
    /// The exact forge page the read carried (a GitHub
    /// search row's `html_url`: an issue links its issue
    /// page, not a derived `/pull/` link relying on a
    /// redirect). `None` when the read carried none; the
    /// link then derives from the reference, or renders no
    /// link when no page can be named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_url: Option<String>,
    /// True once the escalation notification is confirmed
    /// delivered (or noted in dry-run). An unnotified
    /// escalation re-records its notification on every poll
    /// until delivery confirms, so a disabled webhook or a
    /// restart defers the telling instead of dropping it.
    pub notified: bool,
    /// Finding evidence: an involved GitHub row's
    /// reasons and activity stamps, plus, under
    /// `trust.incoming: audit`, kind, instance, author,
    /// proposed action, and the escalate-only authority
    /// basis.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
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
    /// Failed reads so far; bounded by
    /// `MAX_COMMENT_CHECK_ATTEMPTS`. Defaults for state
    /// stored before the bound existed.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub attempts: u32,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

impl PendingCommentCheck {
    /// Same check, whatever its attempt count: identity
    /// is instance plus request, never the retry state.
    fn same_check(&self, other: &PendingCommentCheck) -> bool {
        self.instance == other.instance
            && self.instance_url == other.instance_url
            && self.request_id == other.request_id
    }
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
            // The cap drains the oldest keys, never a key a
            // retained escalation still holds: dropping that
            // key would re-escalate (and re-notify) a finding
            // still listed.
            let mut protected: std::collections::HashSet<String> = self
                .escalations
                .iter()
                .map(|escalation| escalation.key.clone())
                .collect();
            // A decline identity tied to a retained row is
            // likewise load-bearing: draining it re-opens
            // the duplicate the other leg would create.
            for key in &self.seen_keys {
                if let Some(rest) = key.split('|').nth(1)
                    && let Some(id) = rest
                        .strip_prefix("decline:")
                        .and_then(|rest| rest.split(':').next())
                        .and_then(|id| id.parse::<u64>().ok())
                    && self
                        .escalations
                        .iter()
                        .any(|escalation| escalation.request_id == Some(id))
                {
                    protected.insert(key.clone());
                }
            }
            let mut excess = self.seen_keys.len() - MAX_SEEN_KEYS;
            self.seen_keys.retain(|key| {
                if excess > 0 && !protected.contains(key.as_str()) {
                    excess -= 1;
                    false
                } else {
                    true
                }
            });
        }
    }

    fn record(&mut self, escalation: IncomingEscalation) {
        let key = escalation.key.clone();
        self.escalations.push(escalation);
        self.mark_seen(key);
        if self.escalations.len() > MAX_RETAINED_ESCALATIONS {
            let excess = self.escalations.len() - MAX_RETAINED_ESCALATIONS;
            let dropped: Vec<String> = self
                .escalations
                .drain(..excess)
                .map(|escalation| escalation.key)
                .collect();
            // A dropped copy sharing its key with a retained
            // escalation keeps the shared seen key: the
            // retained finding must not re-escalate.
            self.seen_keys.retain(|key| {
                !dropped.contains(key)
                    || self
                        .escalations
                        .iter()
                        .any(|escalation| &escalation.key == key)
            });
        }
    }

    /// True when `check` can queue: already pending, or a
    /// slot is free under the cap.
    fn comment_check_fits(&self, check: &PendingCommentCheck) -> bool {
        self.pending_comment_checks
            .iter()
            .any(|pending| pending.same_check(check))
            || self.pending_comment_checks.len() < MAX_PENDING_COMMENT_CHECKS
    }

    fn queue_comment_check(&mut self, check: PendingCommentCheck) {
        if !self
            .pending_comment_checks
            .iter()
            .any(|pending| pending.same_check(&check))
        {
            debug_assert!(self.comment_check_fits(&check));
            self.pending_comment_checks.push(check);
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
        seen: &dyn Fn(&crate::sources::github::GitHubQueueItem) -> bool,
        stored: &dyn Fn(&crate::sources::github::GitHubQueueItem) -> bool,
    ) -> Result<crate::sources::github::GitHubQueueRead, crate::sources::SourceError>;
}

impl GitHubQueueSource for GitHubSource<'_> {
    fn queue_items(
        &self,
        orgs: &[String],
        repos: &[String],
        seen: &dyn Fn(&crate::sources::github::GitHubQueueItem) -> bool,
        stored: &dyn Fn(&crate::sources::github::GitHubQueueItem) -> bool,
    ) -> Result<crate::sources::github::GitHubQueueRead, crate::sources::SourceError> {
        GitHubSource::queue_items(self, orgs, repos, seen, stored)
    }
}

/// One GitHub arm the poll reads: the host, its own
/// configured queue owners/repos (never another host's),
/// and the read seam. `has_token` false warns instead of
/// reading.
pub struct GitHubIncomingArm<'a> {
    pub host: String,
    pub has_token: bool,
    pub orgs: Vec<String>,
    pub repos: Vec<String>,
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
    deferred_identities: std::collections::HashSet<String>,
    pub auth_failed: bool,
    /// The watching-nothing and partial-coverage lines
    /// the poll persisted for the UI banner, in the order
    /// they arose.
    pub warnings: Vec<String>,
}

impl IncomingPollReport {
    fn note_deferred(&mut self, identity: String) {
        if self.deferred_identities.insert(identity) {
            self.deferred = self.deferred_identities.len();
        }
    }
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
    poll_incoming_scanned(
        http,
        queue,
        dry_run,
        config,
        github_sources,
        enumerate_instances(),
        crate::queue::now_unix(),
    )
}

/// The poll over one enumeration outcome. A failed
/// enumeration is a hard error for the caller, but it still
/// stamps its warning and poll time first: a persistently
/// failing enumeration must banner, never leave stale (or
/// empty) warnings reading as a polled-empty queue.
#[allow(clippy::too_many_arguments)]
fn poll_incoming_scanned(
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    dry_run: &DryRun,
    config: &Config,
    github_sources: &[GitHubSource],
    scan: Result<InstanceScan, GeectlError>,
    now_unix: u64,
) -> Result<IncomingPollReport, ReviewQueueError> {
    let scan = match scan {
        Ok(scan) => scan,
        Err(e) => {
            let failure = format!("cannot enumerate geectl instances: {e}");
            let mut report = IncomingPollReport::default();
            report.warnings.push(format!(
                "incoming queue poll failed: {failure}; the queue is not being watched"
            ));
            return match stamp_poll_health(queue, dry_run, &report, now_unix) {
                Ok(()) => Err(ReviewQueueError::new(failure)),
                Err(stamp) => Err(ReviewQueueError::new(format!(
                    "{failure}; recording the failure also failed: {stamp}"
                ))),
            };
        }
    };
    let mut clients: Vec<SshObsClient> = Vec::new();
    let mut arm_identities: Vec<(String, String, String)> = Vec::new();
    let mut report = IncomingPollReport::default();
    // A configured instance that cannot scan at all is
    // silently unwatched unless it banners here, beside the
    // skipped arms below. The synthesized defaults are
    // skipped: a single-forge install must not banner the
    // forge nobody configured.
    for entry in &scan.unscannable {
        if !entry.is_synthesized_default() {
            report
                .arms_skipped
                .push((entry.alias.clone(), entry.reason.clone()));
        }
    }
    // Pending checks for an instance no longer in the
    // configuration can never run; left in place they fill
    // the pending cap and backpressure every live bucket
    // finding behind residue. A check whose alias or URL
    // still names a scanned or unscannable instance is
    // live work and stays pending.
    queue
        .incoming_poll_state_mut()
        .pending_comment_checks
        .retain(|check| {
            scan.instances.iter().any(|instance| {
                instance.alias == check.instance
                    || same_api_url(&instance.url, &check.instance_url).unwrap_or(false)
            }) || scan
                .unscannable
                .iter()
                .any(|entry| entry.alias == check.instance)
        });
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
            orgs: config.github_queue_orgs_for_host(source.host()).to_vec(),
            repos: config.github_queue_repos_for_host(source.host()).to_vec(),
            source,
        })
        .collect();
    let mut polled = poll_incoming_on(queue, dry_run, &arms, &github_arms, now_unix)?;
    // Skipped OBS arms are watching-nothing lines too:
    // they lead the persisted warnings, in scan order.
    let mut warnings: Vec<String> = report
        .arms_skipped
        .iter()
        .map(|(alias, reason)| format!("OBS incoming queue ({alias}) is not watched: {reason}"))
        .collect();
    // Base queue scope serves the default host only: with
    // no default-host arm it watches nothing, loudly.
    if (!config.github_queue_orgs.is_empty() || !config.github_queue_repos.is_empty())
        && !github_arms
            .iter()
            .any(|arm| arm.host == crate::sources::github::DEFAULT_HOST)
    {
        warnings.push(
            "GitHub queue scope (github_queue_orgs/github_queue_repos) names the default host (github.com), which is not configured: that queue is not watched; use github_queue_orgs_<HOST> for another host"
                .to_string(),
        );
    }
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
    now_unix: u64,
) -> Result<IncomingPollReport, ReviewQueueError> {
    let prior_state = queue.incoming_poll_state().clone();
    canonicalize_stored_state(queue.incoming_poll_state_mut());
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
    let mut budget = MAX_NEW_ESCALATIONS_PER_POLL;
    for arm in arms {
        if report.auth_failed {
            break;
        }
        report.arms_scanned += 1;
        poll_arm(queue, arm, now_unix, &mut budget, &mut report);
    }
    // A rate limit or refusal pauses that host for the
    // rest of the poll; other hosts carry their own token
    // and quota and still poll. Only an auth rejection
    // stops the whole poll.
    let mut stopped_github_hosts: Vec<&str> = Vec::new();
    for arm in github_arms {
        if report.auth_failed {
            break;
        }
        if stopped_github_hosts.contains(&arm.host.as_str()) {
            continue;
        }
        if !arm.has_token {
            report.warnings.push(format!(
                "GitHub queue ({}) is not watched: no token is configured",
                arm.host
            ));
            continue;
        }
        report.arms_scanned += 1;
        let sole_arm_for_host = github_arms
            .iter()
            .filter(|other| other.host == arm.host)
            .count()
            == 1;
        if poll_github_arm(
            queue,
            arm,
            now_unix,
            &mut budget,
            &mut report,
            sole_arm_for_host,
        ) {
            stopped_github_hosts.push(arm.host.as_str());
        }
    }
    // Read failures are partial-coverage warnings, not
    // just log lines: the banner names what was not read.
    // Identical errors collapse to one line naming the
    // arms, never one line per arm.
    {
        let mut by_error: Vec<(&str, Vec<String>)> = Vec::new();
        for (arm, error) in &report.errors {
            match by_error.iter_mut().find(|(known, _)| *known == error) {
                Some((_, arms)) => {
                    if !arms.contains(arm) {
                        arms.push(arm.clone());
                    }
                }
                None => by_error.push((error.as_str(), vec![arm.clone()])),
            }
        }
        for (error, arms) in by_error {
            if arms.len() == 1 {
                report
                    .warnings
                    .push(format!("incoming queue read failed ({}): {error}", arms[0]));
            } else {
                report.warnings.push(format!(
                    "incoming queue read failed ({} arms: {}): {error}",
                    arms.len(),
                    crate::discovery::warning_examples(&arms, 3)
                ));
            }
        }
    }
    if report.auth_failed {
        report.warnings.push(
            "incoming queue poll stopped: a credential was rejected; fix it and the next poll retries"
                .to_string(),
        );
    }
    // Partial coverage banners like a truncated search: a
    // finding the per-poll cap deferred, and a comment
    // check still pending, are work the queue has not
    // shown yet — never a silent shorter queue.
    if report.deferred > 0 {
        report.warnings.push(format!(
            "incoming queue poll deferred {} finding(s) past the per-poll cap; they escalate on later polls",
            report.deferred
        ));
    }
    let pending_checks = queue.incoming_poll_state().pending_comment_checks.len();
    if pending_checks > 0 {
        report.warnings.push(format!(
            "incoming queue comment checks pending: {pending_checks} request(s) still owe a comment read; their comments escalate on later polls"
        ));
    }
    // Exact repeats carry no second fact: the banner
    // shows each distinct warning once.
    {
        let mut seen: Vec<String> = Vec::new();
        report.warnings.retain(|warning| {
            if seen.contains(warning) {
                false
            } else {
                seen.push(warning.clone());
                true
            }
        });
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

/// Attach the audit evidence (`trust.incoming: audit`) to
/// one escalation: every constructor — bucket, comment,
/// notification, and the GitHub record path — goes through
/// here, so no kind escalates without the evidence the
/// trust table promises.
fn attach_audit_evidence(audit: bool, escalation: &mut IncomingEscalation) {
    // Appends past any evidence the finding already
    // carries (an involved row's reasons and activity
    // stamps), never replacing it; the authority line
    // guards a second attach.
    if audit
        && !escalation
            .evidence
            .iter()
            .any(|line| line.starts_with("authority: incoming poll"))
    {
        escalation.evidence.extend([
            format!("kind: {}", escalation.kind),
            format!(
                "instance: {} ({})",
                escalation.instance, escalation.instance_url
            ),
            format!("author: {}", escalation.author),
            format!("proposed action: {}", escalation.proposed_action),
            "authority: incoming poll is escalate-only; no forge act taken".to_string(),
        ]);
    }
}

/// Record one new escalation under the dedupe watermark
/// and the per-poll budget: seen keys record nothing, an
/// exhausted budget defers the finding unseen for a later
/// poll.
fn record_escalation(
    queue: &mut Queue,
    mut escalation: IncomingEscalation,
    budget: &mut usize,
    report: &mut IncomingPollReport,
) -> bool {
    let audit = queue.trust().incoming == crate::config::TrustMode::Audit;
    {
        let state = queue.incoming_poll_state_mut();
        if state.seen(&escalation.key) {
            return false;
        }
        if *budget == 0 {
            report.note_deferred(escalation.key.clone());
            return false;
        }
    }
    // Evidence only for an escalation that records: a seen
    // or budget-deferred repeat builds nothing discarded.
    attach_audit_evidence(audit, &mut escalation);
    *budget -= 1;
    let state = queue.incoming_poll_state_mut();
    report.new_escalations.push(escalation.clone());
    state.record(escalation);
    true
}

/// The dedupe key one GitHub queue item escalates under:
/// kind, identity, and the activity stamp it escalated
/// at. Watermark matching ignores the stamp: new
/// activity alone never re-escalates an item.
fn github_item_key(host: &str, item: &crate::sources::github::GitHubQueueItem) -> String {
    format!(
        "{host}|github:{}:{}#{}:{}",
        item.kind.as_str(),
        item.repo,
        item.number,
        item.updated_at
    )
}

fn github_kind_strength_of(kind: &str) -> Option<u8> {
    use crate::sources::github::GitHubQueueKind;
    // Stored keys from the removed authored kind parse at
    // the weakest strength, so a stronger relation on the
    // same item still escalates and a weaker one does not.
    if kind == "github-authored" {
        return Some(0);
    }
    [
        GitHubQueueKind::ChangesRequested,
        GitHubQueueKind::ReviewRequested,
        GitHubQueueKind::Assigned,
        GitHubQueueKind::Involved,
        GitHubQueueKind::OrgQueue,
        GitHubQueueKind::Tracking,
    ]
    .into_iter()
    .find(|candidate| candidate.as_str() == kind)
    .map(|candidate| candidate.strength())
}

/// True when the watermark already holds this item at a
/// relation no weaker than this row's, whatever activity
/// stamp either carries: the same item escalates once
/// per relation strength, and only a genuinely stronger
/// relation is a new finding.
fn github_item_seen(
    seen_keys: &std::collections::HashSet<String>,
    host: &str,
    item: &crate::sources::github::GitHubQueueItem,
) -> bool {
    if seen_keys.contains(&github_item_key(host, item)) {
        return true;
    }
    let prefix = format!("{host}|github:");
    let strength = item.kind.strength();
    seen_keys.iter().any(|key| {
        let Some(rest) = key.strip_prefix(&prefix) else {
            return false;
        };
        let Some((kind, tail)) = rest.split_once(':') else {
            return false;
        };
        let Some(seen_strength) = github_kind_strength_of(kind) else {
            return false;
        };
        let Some((repo, number_activity)) = tail.rsplit_once('#') else {
            return false;
        };
        if repo != item.repo {
            return false;
        }
        let number = number_activity.split(':').next().unwrap_or_default();
        number.parse::<u64>().ok() == Some(item.number) && seen_strength >= strength
    })
}

/// Drop stored GitHub escalations that are not
/// needs-action, and collapse duplicates of one item to
/// its strongest relation (newest on a tie). Seen keys
/// stay: the watermark keeps pruned items from
/// escalating again.
fn prune_github_escalations(state: &mut IncomingPollState, host: &str, login: &str) {
    state.escalations.retain(|escalation| {
        // The legacy authored kind prunes only on the
        // host whose poll is running: another host's
        // stored rows are that host's poll to retire,
        // never this one's.
        if escalation.kind == "github-authored" && escalation.instance == host {
            return false;
        }
        !(escalation.instance == host
            && escalation.reference.starts_with("github:")
            && escalation.kind != "github-changes-requested"
            && escalation.author.eq_ignore_ascii_case(login))
    });
    let mut winners: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    for (index, escalation) in state.escalations.iter().enumerate() {
        if !escalation.reference.starts_with("github:") {
            continue;
        }
        let key = (escalation.instance.clone(), escalation.reference.clone());
        let replace = match winners.get(&key) {
            None => true,
            Some(&kept) => {
                let kept = &state.escalations[kept];
                let strength = github_kind_strength_of(&escalation.kind).unwrap_or(0);
                let kept_strength = github_kind_strength_of(&kept.kind).unwrap_or(0);
                strength > kept_strength
                    || (strength == kept_strength
                        && escalation.first_seen_unix > kept.first_seen_unix)
            }
        };
        if replace {
            winners.insert(key, index);
        }
    }
    let keep: std::collections::HashSet<usize> = winners.values().copied().collect();
    let mut index = 0;
    state.escalations.retain(|escalation| {
        let current = index;
        index += 1;
        !escalation.reference.starts_with("github:") || keep.contains(&current)
    });
}

/// One GitHub arm's poll. A failed query keeps the items
/// other queries read and names itself in the warnings
/// (failures sharing an error collapse to one line);
/// an auth rejection latches and stops the poll, a rate
/// limit or refusal pauses this host (the return value).
/// Already-seen items page past inside the read, so the
/// queue tail drains over later polls.
fn poll_github_arm(
    queue: &mut Queue,
    arm: &GitHubIncomingArm,
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
    sole_arm_for_host: bool,
) -> bool {
    use crate::sources::SourceError;
    use crate::sources::github::GitHubQueueKind;
    let mut seen_keys: std::collections::HashSet<String> = queue
        .incoming_poll_state()
        .seen_keys
        .iter()
        .cloned()
        .collect();
    let host = arm.host.clone();
    let seen =
        |item: &crate::sources::github::GitHubQueueItem| github_item_seen(&seen_keys, &host, item);
    // Items with a stored escalation on this host: the
    // read activity-checks a stored involved row before
    // it presents, so an answered item's row purges
    // this poll instead of standing while open.
    let stored_refs: std::collections::HashSet<String> = queue
        .incoming_poll_state()
        .escalations
        .iter()
        .filter(|escalation| {
            escalation.instance == arm.host && escalation.kind.starts_with("github-")
        })
        .map(|escalation| escalation.reference.clone())
        .collect();
    let stored = |item: &crate::sources::github::GitHubQueueItem| {
        stored_refs.contains(&format!("github:{}#{}", item.repo, item.number))
    };
    let read = match arm
        .source
        .queue_items(&arm.orgs, &arm.repos, &seen, &stored)
    {
        Ok(read) => read,
        Err(error) => {
            // The identity read itself failed: nothing was
            // read to keep.
            let mut stop_host = false;
            match &error {
                SourceError::AuthRejected(_) => {
                    crate::error::note_auth_rejection(error.to_string());
                    report.auth_failed = true;
                }
                SourceError::RateLimited(_) => {
                    stop_host = true;
                    report.warnings.push(format!(
                        "GitHub queue ({}) paused this poll: rate limit reached; other hosts still poll and the next poll retries",
                        arm.host
                    ));
                }
                SourceError::Forbidden(_) => {
                    stop_host = true;
                    report.warnings.push(format!(
                        "GitHub queue ({}) paused this poll: the forge forbade the read (token scope); other hosts still poll and the next poll retries",
                        arm.host
                    ));
                }
                _ => {}
            }
            report
                .errors
                .push((format!("github:{}", arm.host), error.to_string()));
            return stop_host;
        }
    };
    prune_github_escalations(queue.incoming_poll_state_mut(), &arm.host, &read.login);
    let mut stop_host = false;
    // Failed searches collapse by underlying error, like
    // truncated searches by reason: many configured
    // owners failing the same way is one banner line with
    // a query count and examples, not one line per query.
    // A single failure keeps naming its query.
    let mut failures_by_error: Vec<(String, Vec<String>)> = Vec::new();
    for (query, error) in &read.failures {
        match error {
            SourceError::AuthRejected(_) => {
                crate::error::note_auth_rejection(error.to_string());
                report.auth_failed = true;
            }
            SourceError::RateLimited(_) => {
                stop_host = true;
                report.warnings.push(format!(
                    "GitHub queue ({}) paused this poll: rate limit reached; other hosts still poll and the next poll retries",
                    arm.host
                ));
            }
            SourceError::Forbidden(_) => {
                stop_host = true;
                report.warnings.push(format!(
                    "GitHub queue ({}) paused this poll: the forge forbade the read (token scope); other hosts still poll and the next poll retries",
                    arm.host
                ));
            }
            _ => {}
        }
        let error = error.to_string();
        match failures_by_error
            .iter_mut()
            .find(|(known, _)| *known == error)
        {
            Some((_, queries)) => {
                if !queries.contains(query) {
                    queries.push(query.clone());
                }
            }
            None => failures_by_error.push((error, vec![query.clone()])),
        }
    }
    for (error, queries) in failures_by_error {
        let named = if queries.len() == 1 {
            format!("queue search {}: {error}", queries[0])
        } else {
            format!(
                "queue search ({} queries: {}): {error}",
                queries.len(),
                crate::discovery::warning_examples(&queries, 2)
            )
        };
        report.errors.push((format!("github:{}", arm.host), named));
    }
    {
        // Truncated searches collapse by reason: many
        // configured owners truncating the same way is one
        // banner line with a query count and examples, not
        // one line per query. The unseen cap is routine
        // draining, so it must never fill the banner.
        use crate::sources::github::GitHubQueueTruncation;
        let mut by_reason: Vec<(GitHubQueueTruncation, Vec<String>)> = Vec::new();
        for (query, truncation) in &read.truncated {
            match by_reason.iter_mut().find(|(known, _)| known == truncation) {
                Some((_, queries)) => queries.push(query.clone()),
                None => by_reason.push((*truncation, vec![query.clone()])),
            }
        }
        for (truncation, queries) in by_reason {
            // Only the unseen cap drains: seen items page
            // past it on later polls. Past the search
            // window nothing drains while the queue stays
            // over the window, and an incomplete index
            // promises nothing either.
            let reason = match truncation {
                GitHubQueueTruncation::UnseenCap => {
                    "unseen items past this poll's cap escalate on later polls as seen items page past"
                }
                GitHubQueueTruncation::SearchWindow => {
                    "unseen items past the search window do not escalate while the queue stays over the window"
                }
                GitHubQueueTruncation::Incomplete => {
                    "the search index was incomplete or a row could not be named, so unseen items may be missing from this poll"
                }
                GitHubQueueTruncation::ActivityBudget => {
                    "the involvement activity budget ran out, so unchecked involved items wait for a later poll"
                }
            };
            if queries.len() == 1 {
                report.warnings.push(format!(
                    "GitHub queue search truncated ({}): {reason}",
                    queries[0]
                ));
            } else {
                report.warnings.push(format!(
                    "GitHub queue search truncated ({} queries: {}): {reason}",
                    queries.len(),
                    crate::discovery::warning_examples(&queries, 2)
                ));
            }
        }
    }
    for item in &read.items {
        // Self-authored items are not needs-action,
        // whatever the read returned; changes-requested
        // on an own pull request is.
        if item.kind != GitHubQueueKind::ChangesRequested
            && item.author.eq_ignore_ascii_case(&read.login)
        {
            continue;
        }
        // Assigned to someone else never queues, whatever
        // the read returned; org/tracking rows are the
        // unassigned queue only.
        let assigned_to_login = item
            .assignees
            .iter()
            .any(|assignee| assignee.eq_ignore_ascii_case(&read.login));
        match item.kind {
            GitHubQueueKind::OrgQueue | GitHubQueueKind::Tracking => {
                if !item.assignees.is_empty() {
                    continue;
                }
            }
            _ => {
                if !item.assignees.is_empty() && !assigned_to_login {
                    continue;
                }
            }
        }
        // The read pages past seen items, but the record
        // path judges again against the live watermark: a
        // weaker relation the read still returned (a second
        // arm, a relation recorded earlier in this read)
        // never escalates twice.
        if github_item_seen(&seen_keys, &arm.host, item) {
            continue;
        }
        let key = github_item_key(&arm.host, item);
        let noun = if item.is_pull_request {
            "pull request"
        } else {
            "issue"
        };
        // An involved finding names its reasons and
        // the activity evidence, never a generic
        // "involves you".
        let involved_relation;
        let relation = match item.kind {
            GitHubQueueKind::ChangesRequested => "has changes requested",
            GitHubQueueKind::ReviewRequested => "asks for your review",
            GitHubQueueKind::Assigned => "is assigned to you",
            GitHubQueueKind::Involved => {
                involved_relation = if item.involvement.is_empty() {
                    "involves you".to_string()
                } else {
                    let reasons = item
                        .involvement
                        .iter()
                        .map(|reason| reason.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    let evidence = item.involvement_evidence.join("; ");
                    if evidence.is_empty() {
                        format!("involves you ({reasons})")
                    } else {
                        format!("involves you ({reasons}; {evidence})")
                    }
                };
                &involved_relation
            }
            GitHubQueueKind::OrgQueue => "is open and unassigned in a watched owner queue",
            GitHubQueueKind::Tracking => "is open and unassigned in a tracking repo",
        };
        let proposed_action = match item.kind {
            GitHubQueueKind::ChangesRequested => {
                "address the requested changes or reply on the pull request"
            }
            GitHubQueueKind::ReviewRequested => "review it or decline the review request",
            GitHubQueueKind::Assigned => "triage it or unassign yourself",
            GitHubQueueKind::Involved => "read it and reply or act on it",
            GitHubQueueKind::OrgQueue => "triage it or leave it to its author",
            GitHubQueueKind::Tracking => "triage it: assign it, label it, or close it",
        };
        let draft = if item.draft { " (draft)" } else { "" };
        let recorded = record_escalation(
            queue,
            IncomingEscalation {
                key: key.clone(),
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
                external_url: item.html_url.clone(),
                notified: false,
                evidence: item.involvement_evidence.clone(),
            },
            budget,
            report,
        );
        if recorded {
            seen_keys.insert(key);
        }
    }
    // A relation that strengthened this poll replaces its
    // weaker stored row now, not at the next poll's
    // prune: one item lists once, at its strongest
    // relation.
    prune_github_escalations(queue.incoming_poll_state_mut(), &arm.host, &read.login);
    // Terminal purge: a stored GitHub escalation this
    // poll's complete read no longer presents — or
    // presents only under a weaker relation than the
    // stored row's — is merged, closed, approved past
    // its ask, assigned to someone else, answered, or
    // otherwise no longer needs-action at that strength:
    // it leaves the queue now, not at retention. A
    // failed or truncated query proves no absence, and
    // a second arm for the host may present what this
    // one did not, so either retains. Seen keys stay: a
    // purged item that reopens under the same relation
    // does not re-escalate; a stronger relation still
    // does.
    if sole_arm_for_host && read.failures.is_empty() && read.truncated.is_empty() {
        // Every relation the read presented, seen or
        // unseen, at its strongest: rows the read
        // filtered out (self-authored, assigned to
        // someone else, stale or answered involvement)
        // never present, so a stored row that became
        // any of those purges with the terminal, and a
        // relation that weakened purges its stale
        // stronger row the same way.
        let mut present: std::collections::HashMap<String, u8> = std::collections::HashMap::new();
        for (repo, number, kind) in &read.present {
            let strength = present
                .entry(format!("github:{repo}#{number}"))
                .or_insert(kind.strength());
            *strength = (*strength).max(kind.strength());
        }
        queue
            .incoming_poll_state_mut()
            .escalations
            .retain(|escalation| {
                if escalation.instance != arm.host || !escalation.kind.starts_with("github-") {
                    return true;
                }
                let stored = github_kind_strength_of(&escalation.kind).unwrap_or(0);
                present
                    .get(&escalation.reference)
                    .is_some_and(|presented| *presented >= stored)
            });
    }
    stop_host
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
            escalation.external_url.as_deref(),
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
    // Self-authored stored rows purge every poll: an
    // incoming/review-requested SR the acting login
    // created asks the login to review their own work,
    // and a notification of the login's own action needs
    // no decision. Comments by others on an own SR and
    // the own-declined bucket stay: those ask for action.
    {
        let instance_url = canonical_instance_url(&arm.url);
        queue
            .incoming_poll_state_mut()
            .escalations
            .retain(|escalation| {
                !(canonical_instance_url(&escalation.instance_url) == instance_url
                    && escalation.author.eq_ignore_ascii_case(&arm.login)
                    && matches!(
                        escalation.kind.as_str(),
                        "incoming" | "review-requested" | "notification"
                    ))
            });
    }
    match arm.source.incoming_requests(&arm.login) {
        Ok(queue_read) => {
            // Terminal purge: a stored bucket escalation
            // whose request no bucket lists any more is
            // accepted, superseded, revoked, or decided —
            // it leaves the queue this poll. Comment and
            // notification findings purge on their
            // terminal state-change notification instead:
            // a comment on a request outside the buckets
            // is still a finding.
            {
                let instance_url = canonical_instance_url(&arm.url);
                let present: std::collections::HashSet<u64> = queue_read
                    .declined
                    .iter()
                    .chain(queue_read.incoming.iter())
                    .chain(queue_read.reviews.iter())
                    .map(|request| request.id)
                    .collect();
                queue
                    .incoming_poll_state_mut()
                    .escalations
                    .retain(|escalation| {
                        !(canonical_instance_url(&escalation.instance_url) == instance_url
                            && matches!(
                                escalation.kind.as_str(),
                                "own-declined" | "incoming" | "review-requested"
                            )
                            && escalation
                                .request_id
                                .is_some_and(|id| !present.contains(&id)))
                    });
            }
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

/// The canonical identity of an OBS instance URL: the
/// `same_api_url` equivalence (scheme, host, effective
/// port; path ignored) spelled one way, so a config
/// respelling — case, default port, trailing slash —
/// keys the same findings. An unparsable URL keeps its
/// raw spelling and matches only itself.
fn canonical_instance_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return url.to_string();
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return url.to_string();
    }
    let (host, port) = if let Some(close) = authority.strip_prefix('[').and_then(|a| a.find(']')) {
        let host = &authority[..close + 2];
        match authority[close + 2..].strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None if authority.len() == close + 2 => (host, None),
            None => return url.to_string(),
        }
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return url.to_string();
        }
        (host, Some(port))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return url.to_string();
    }
    let host = host.to_ascii_lowercase();
    let port = match port {
        None => None,
        Some(port) => match port.parse::<u16>() {
            Ok(443) if scheme == "https" => None,
            Ok(80) if scheme == "http" => None,
            Ok(port) => Some(port),
            Err(_) => return url.to_string(),
        },
    };
    match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

/// One stored dedupe key under the canonical instance
/// identity; GitHub keys (host prefix, no scheme) pass
/// through unchanged.
fn canonical_key(key: &str) -> String {
    match key.split_once('|') {
        Some((instance, rest)) if instance.contains("://") => {
            format!("{}|{rest}", canonical_instance_url(instance))
        }
        Some((host, rest)) if rest.starts_with("github:") => {
            format!("{}|{rest}", host.to_ascii_lowercase())
        }
        _ => key.to_string(),
    }
}

/// Migrate stored state to canonical instance identity,
/// so a watermark recorded under a respelled URL dedupes
/// against the canonical spelling instead of
/// re-escalating the whole queue.
fn canonicalize_stored_state(state: &mut IncomingPollState) {
    let mut seen: Vec<String> = Vec::with_capacity(state.seen_keys.len());
    let mut seen_set: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(state.seen_keys.len());
    for key in state.seen_keys.drain(..) {
        let key = canonical_key(&key);
        if seen_set.insert(key.clone()) {
            seen.push(key);
        }
    }
    state.seen_keys = seen;
    // Duplicates recorded under a respelled identity
    // collapse under the canonical key: the earliest copy
    // stands, notified if any copy was, so the duplicate
    // neither lists twice nor notifies a second time.
    let mut escalations: Vec<IncomingEscalation> = Vec::with_capacity(state.escalations.len());
    let mut escalation_index: std::collections::HashMap<String, usize> =
        std::collections::HashMap::with_capacity(state.escalations.len());
    for mut escalation in state.escalations.drain(..) {
        escalation.key = canonical_key(&escalation.key);
        escalation.instance_url = canonical_instance_url(&escalation.instance_url);
        match escalation_index.get(&escalation.key).copied() {
            Some(index) => {
                let kept = &mut escalations[index];
                kept.notified |= escalation.notified;
                if escalation.first_seen_unix < kept.first_seen_unix {
                    let notified = kept.notified;
                    *kept = escalation;
                    kept.notified = notified;
                }
            }
            None => {
                escalation_index.insert(escalation.key.clone(), escalations.len());
                escalations.push(escalation);
            }
        }
    }
    state.escalations = escalations;
    let mut checks: Vec<PendingCommentCheck> = Vec::new();
    let mut check_set: std::collections::HashSet<(String, String, u64)> =
        std::collections::HashSet::new();
    for mut check in state.pending_comment_checks.drain(..) {
        check.instance_url = canonical_instance_url(&check.instance_url);
        let identity = (
            check.instance.clone(),
            check.instance_url.clone(),
            check.request_id,
        );
        if check_set.insert(identity) {
            checks.push(check);
        } else if let Some(kept) = checks.iter_mut().find(|kept| kept.same_check(&check)) {
            kept.attempts = kept.attempts.max(check.attempts);
        }
    }
    state.pending_comment_checks = checks;
}

/// The deferred-counting identity of one comment's words,
/// shared by the comment leg and its notification copy.
fn comment_finding_id(instance_url: &str, request_id: u64, who: &str, body: &str) -> String {
    format!(
        "comment-words|{}|{request_id}|{who}|{}",
        canonical_instance_url(instance_url),
        excerpt(body)
    )
}

/// The shared identity of one decline, whichever leg
/// reports it first: request, decliner and the event
/// time both payloads carry. A genuinely new decline of
/// the same request keys differently (new event time)
/// and escalates again.
fn decline_identity(instance_url: &str, request_id: u64, who: &str, when: &str) -> String {
    format!("{instance_url}|decline:{request_id}:{who}:{when}")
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
    let instance_url = canonical_instance_url(&arm.url);
    let key = format!(
        "{instance_url}|bucket:{kind}:{}:{}:{}",
        request.id,
        request.state.name.as_str(),
        request.state.when
    );
    let audit = queue.trust().incoming == crate::config::TrustMode::Audit;
    let state = queue.incoming_poll_state_mut();
    if state.seen(&key) {
        return;
    }
    // The notification leg already escalated this exact
    // decline (the bucket read failed that poll): the
    // shared identity suppresses a second row/webhook,
    // but the comment check is still owed.
    let decline = (kind == "own-declined").then(|| {
        decline_identity(
            &instance_url,
            request.id,
            &request.state.who,
            &request.state.when,
        )
    });
    if let Some(identity) = &decline
        && state.seen(identity)
    {
        let check = PendingCommentCheck {
            instance: arm.alias.clone(),
            instance_url: instance_url.clone(),
            request_id: request.id,
            attempts: 0,
        };
        if state.comment_check_fits(&check) {
            state.mark_seen(key);
            state.queue_comment_check(check);
        } else {
            report.note_deferred(key);
        }
        return;
    }
    // Self-authored incoming/review-requested SRs never
    // escalate: the maintainer decision they await is
    // the acting login's own review of their own work.
    // The comment check is still owed — a comment by
    // someone else on the own SR is a finding.
    if kind != "own-declined" && request.creator.eq_ignore_ascii_case(&arm.login) {
        let check = PendingCommentCheck {
            instance: arm.alias.clone(),
            instance_url: instance_url.clone(),
            request_id: request.id,
            attempts: 0,
        };
        if state.comment_check_fits(&check) {
            state.mark_seen(key);
            state.queue_comment_check(check);
        } else {
            report.note_deferred(key);
        }
        return;
    }
    // Backpressure: the comment check is part of the
    // finding, so a bucket whose check cannot queue defers
    // whole and unseen — the bucket list re-reads it next
    // poll — instead of recording it and dropping its
    // comments, or draining an older live check for room.
    let check = PendingCommentCheck {
        instance: arm.alias.clone(),
        instance_url: instance_url.clone(),
        request_id: request.id,
        attempts: 0,
    };
    if *budget == 0 || !state.comment_check_fits(&check) {
        report.note_deferred(key);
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
    let mut escalation = IncomingEscalation {
        key,
        instance: arm.alias.clone(),
        instance_url,
        kind: kind.to_string(),
        request_id: Some(request.id),
        reference: format!("obs:{}", request.id),
        title: request_title(request),
        author: request.creator.clone(),
        summary,
        proposed_action,
        first_seen_unix: now_unix,
        external_url: None,
        notified: false,
        evidence: Vec::new(),
    };
    attach_audit_evidence(audit, &mut escalation);
    report.new_escalations.push(escalation.clone());
    state.record(escalation);
    if let Some(identity) = decline {
        state.mark_seen(identity);
    }
    state.queue_comment_check(check);
}

/// Read the comment lists this arm owes: checks queued by
/// newly seen bucket requests and checks a failed or
/// over-cap earlier poll left pending. A check clears only
/// when every comment on the list recorded or marked seen:
/// a comment the budget deferred keeps the check pending,
/// so the next poll re-reads the list instead of the
/// comment being lost behind a seen bucket request. A
/// failed read likewise leaves the check pending.
fn run_comment_checks(
    queue: &mut Queue,
    arm: &IncomingArm,
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
    fetched_comments: &mut Vec<(u64, String, String)>,
) {
    // Instance identity is by URL equivalence, not
    // spelling: a config respelling (trailing slash,
    // default port) must not orphan the checks it queued.
    let owed: Vec<u64> = queue
        .incoming_poll_state()
        .pending_comment_checks
        .iter()
        .filter(|check| same_api_url(&check.instance_url, &arm.url).unwrap_or(false))
        .map(|check| check.request_id)
        .collect();
    for request_id in owed.into_iter().take(MAX_COMMENT_CHECKS_PER_ARM) {
        if report.auth_failed {
            break;
        }
        match arm.source.list_comments(request_id) {
            Ok(comments) => {
                let mut all_handled = true;
                for comment in &comments {
                    let handled =
                        escalate_comment(queue, arm, request_id, comment, now_unix, budget, report);
                    if handled {
                        // Only a recorded/seen comment may
                        // suppress its notification copy; a
                        // deferred one escalates from
                        // whichever leg reaches it first.
                        fetched_comments.push((
                            request_id,
                            comment.who.clone(),
                            comment.body.trim().to_string(),
                        ));
                    } else {
                        all_handled = false;
                    }
                }
                if all_handled {
                    queue
                        .incoming_poll_state_mut()
                        .pending_comment_checks
                        .retain(|check| {
                            !(same_api_url(&check.instance_url, &arm.url).unwrap_or(false)
                                && check.request_id == request_id)
                        });
                }
            }
            Err(e) => {
                note_read_error(arm, &format!("comments on SR {request_id}"), &e, report);
                if !report.auth_failed {
                    fail_comment_check(queue, arm, request_id, now_unix, budget, report);
                }
            }
        }
    }
}

/// One failed comment read: count the attempt and rotate
/// the check to the back of the pending list, so the
/// next poll reads later checks first and a persistently
/// failing list cannot starve them (or, at the pending
/// cap, block new bucket findings forever). Past the
/// attempt bound the check drops and its failure
/// escalates visibly instead of retrying without end;
/// with no budget left it stays pending at the back and
/// escalates on a later poll.
fn fail_comment_check(
    queue: &mut Queue,
    arm: &IncomingArm,
    request_id: u64,
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
) {
    let audit = queue.trust().incoming == crate::config::TrustMode::Audit;
    let state = queue.incoming_poll_state_mut();
    let Some(position) = state.pending_comment_checks.iter().position(|check| {
        same_api_url(&check.instance_url, &arm.url).unwrap_or(false)
            && check.request_id == request_id
    }) else {
        return;
    };
    let mut check = state.pending_comment_checks.remove(position);
    check.attempts = check.attempts.saturating_add(1);
    let instance_url = canonical_instance_url(&arm.url);
    let key = format!("{instance_url}|comment-check-failed:{request_id}");
    // At the bound with the failure already escalated, the
    // check drops now — even with no budget — instead of
    // rotating as a deferred finding that never escalates.
    // Below the bound it keeps retrying: the read may yet
    // succeed and escalate the comments themselves.
    if check.attempts >= MAX_COMMENT_CHECK_ATTEMPTS && state.seen(&key) {
        return;
    }
    if check.attempts < MAX_COMMENT_CHECK_ATTEMPTS || *budget == 0 {
        if check.attempts >= MAX_COMMENT_CHECK_ATTEMPTS {
            report.note_deferred(format!(
                "{}|comment-check-failed:{request_id}",
                canonical_instance_url(&arm.url)
            ));
        }
        state.pending_comment_checks.push(check);
        return;
    }
    *budget -= 1;
    let mut escalation = IncomingEscalation {
        key,
        instance: arm.alias.clone(),
        instance_url,
        kind: "comment-check-failed".to_string(),
        request_id: Some(request_id),
        reference: format!("obs:{request_id}"),
        title: String::new(),
        author: String::new(),
        summary: format!(
            "Reading comments on SR {request_id} failed {} times; giving up on that comment list.",
            check.attempts
        ),
        proposed_action: format!(
            "Open SR {request_id} on OBS and read its comments there; freshcrab stopped retrying the comment read."
        ),
        first_seen_unix: now_unix,
        external_url: None,
        notified: false,
        evidence: Vec::new(),
    };
    attach_audit_evidence(audit, &mut escalation);
    report.new_escalations.push(escalation.clone());
    state.record(escalation);
}

/// True when this comment's words already escalated, from
/// either leg, in this poll or an earlier one: a retained
/// comment escalation with the same summary, or a retained
/// notification escalation carrying the same excerpt. The
/// cross-dedupe reads persisted state, so a notification
/// that arrives (or reads successfully) a poll after the
/// comment escalated does not escalate the same words
/// again, and neither does the comment list after its
/// notification escalated first.
fn comment_already_escalated(
    state: &IncomingPollState,
    arm: &IncomingArm,
    request_id: u64,
    who: &str,
    body: &str,
) -> bool {
    let comment_summary = format!("{who} commented on SR {request_id}: {}", excerpt(body));
    let notification_tail = format!(": {}", excerpt(body));
    let instance_url = canonical_instance_url(&arm.url);
    state.escalations.iter().any(|escalation| {
        escalation.request_id == Some(request_id)
            && escalation.author == who
            && ((escalation.kind == "comment" && escalation.summary == comment_summary)
                || (escalation.kind == "notification"
                    && escalation.summary.ends_with(&notification_tail)))
            && canonical_instance_url(&escalation.instance_url) == instance_url
    })
}

/// Escalate one comment by someone other than the acting
/// login. Own comments mark seen without escalating: the
/// human wrote them, and a later poll must not re-read
/// them as findings. The return value says whether the
/// comment is handled (recorded or seen) or deferred past
/// the budget, in which case it stays unseen and its
/// check stays pending.
fn escalate_comment(
    queue: &mut Queue,
    arm: &IncomingArm,
    request_id: u64,
    comment: &RequestComment,
    now_unix: u64,
    budget: &mut usize,
    report: &mut IncomingPollReport,
) -> bool {
    let instance_url = canonical_instance_url(&arm.url);
    let key = format!("{instance_url}|comment:{request_id}:{}", comment.id);
    let audit = queue.trust().incoming == crate::config::TrustMode::Audit;
    let state = queue.incoming_poll_state_mut();
    if state.seen(&key) {
        return true;
    }
    if comment.who == arm.login
        || comment_already_escalated(state, arm, request_id, &comment.who, &comment.body)
    {
        state.mark_seen(key);
        return true;
    }
    if *budget == 0 {
        report.note_deferred(comment_finding_id(
            &instance_url,
            request_id,
            &comment.who,
            &comment.body,
        ));
        return false;
    }
    *budget -= 1;
    let mut escalation = IncomingEscalation {
        key,
        instance: arm.alias.clone(),
        instance_url,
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
        external_url: None,
        notified: false,
        evidence: Vec::new(),
    };
    attach_audit_evidence(audit, &mut escalation);
    report.new_escalations.push(escalation.clone());
    state.record(escalation);
    true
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
    let instance_url = canonical_instance_url(&arm.url);
    let key = format!("{instance_url}|notification:{}", notification.id);
    let audit = queue.trust().incoming == crate::config::TrustMode::Audit;
    let state = queue.incoming_poll_state_mut();
    // The terminal purge runs before the seen return:
    // an accepted/superseded/revoked notification
    // purges every finding for its request, own-declined
    // included, even when the notification was already
    // seen in an earlier poll, and a decline supersedes
    // the incoming/review-requested row the same way
    // (the own-declined bucket row is the finding that
    // stays).
    if notification.event_type == "request_statechange"
        && let Some(request_id) = notification.request_number
        && matches!(
            notification.state.as_deref(),
            Some("accepted" | "superseded" | "revoked" | "declined")
        )
    {
        let declined = notification.state.as_deref() == Some("declined");
        state.escalations.retain(|escalation| {
            !(canonical_instance_url(&escalation.instance_url) == instance_url
                && escalation.request_id == Some(request_id)
                && if declined {
                    matches!(escalation.kind.as_str(), "incoming" | "review-requested")
                } else {
                    matches!(
                        escalation.kind.as_str(),
                        "incoming"
                            | "review-requested"
                            | "comment"
                            | "notification"
                            | "own-declined"
                    )
                })
        });
    }
    if state.seen(&key) {
        return;
    }
    // The own-declined bucket already represents this
    // decline (same poll or retained): the notification
    // copy is the same event under a different key, so it
    // marks seen instead of a second finding. With no
    // bucket copy — the bucket read failed or the request
    // aged out of it — the notification is the fallback
    // and escalates below.
    let decline = if notification.event_type == "request_statechange"
        && notification.state.as_deref() == Some("declined")
    {
        match (
            notification.request_number,
            notification.who.as_deref(),
            notification.when.as_deref(),
        ) {
            (Some(request_id), Some(who), Some(when)) => {
                Some(decline_identity(&instance_url, request_id, who, when))
            }
            _ => None,
        }
    } else {
        None
    };
    let bucket_declined = notification.event_type == "request_statechange"
        && notification.state.as_deref() == Some("declined")
        && (decline
            .as_deref()
            .is_some_and(|identity| state.seen(identity))
            || (decline.is_none()
                && notification.request_number.is_some_and(|request_id| {
                    state.escalations.iter().any(|escalation| {
                        escalation.kind == "own-declined"
                            && escalation.request_id == Some(request_id)
                            && canonical_instance_url(&escalation.instance_url) == instance_url
                    })
                })));
    let own = notification.who.as_deref() == Some(arm.login.as_str());
    let terminal_good = notification.event_type == "request_statechange"
        && matches!(
            notification.state.as_deref(),
            Some("accepted" | "superseded" | "revoked")
        );
    let already_escalated_comment = notification.event_type == "comment_for_request"
        && notification.request_number.is_some_and(|request_id| {
            let fetched = fetched_comments.iter().any(|(fetched_request, who, body)| {
                *fetched_request == request_id
                    && notification.who.as_deref() == Some(who.as_str())
                    && notification
                        .comment
                        .as_deref()
                        .is_some_and(|text| text.trim() == body)
            });
            // Persisted, not same-poll only: the comment
            // may have escalated in an earlier poll whose
            // notification read failed or had not arrived.
            let persisted = match (notification.who.as_deref(), notification.comment.as_deref()) {
                (Some(who), Some(text)) => {
                    comment_already_escalated(state, arm, request_id, who, text)
                }
                _ => false,
            };
            fetched || persisted
        });
    if own || terminal_good || bucket_declined || already_escalated_comment {
        state.mark_seen(key);
        return;
    }
    // The bucket copy deferred this poll (pending-check
    // cap or budget): it records on a later poll and the
    // notification then dedupes against it, so defer the
    // notification unseen rather than escalating a fallback
    // the bucket would duplicate. If the request ages out
    // of the bucket first, no deferred identity remains
    // and the fallback escalates then.
    let bucket_deferred = if notification.event_type == "request_statechange"
        && notification.state.as_deref() == Some("declined")
    {
        notification.request_number.and_then(|request_id| {
            let prefix = format!("{instance_url}|bucket:own-declined:{request_id}:");
            report
                .deferred_identities
                .iter()
                .find(|identity| identity.starts_with(&prefix))
                .cloned()
        })
    } else {
        None
    };
    if let Some(identity) = bucket_deferred {
        // Count the one decline once, under the bucket
        // identity it already deferred as.
        report.note_deferred(identity);
        return;
    }
    if *budget == 0 {
        let identity = match (
            notification.event_type.as_str(),
            notification.request_number,
            notification.who.as_deref(),
            notification.comment.as_deref(),
        ) {
            ("comment_for_request", Some(request_id), Some(who), Some(text)) => {
                comment_finding_id(&instance_url, request_id, who, text)
            }
            _ => key,
        };
        report.note_deferred(identity);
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
    let mut escalation = IncomingEscalation {
        key,
        instance: arm.alias.clone(),
        instance_url,
        kind: "notification".to_string(),
        request_id: notification.request_number,
        reference,
        title: excerpt(&notification.title),
        author: notification.who.clone().unwrap_or_default(),
        summary,
        proposed_action,
        first_seen_unix: now_unix,
        external_url: None,
        notified: false,
        evidence: Vec::new(),
    };
    attach_audit_evidence(audit, &mut escalation);
    report.new_escalations.push(escalation.clone());
    state.record(escalation);
    if let Some(identity) = decline {
        state.mark_seen(identity);
    }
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
        // The digest of the whole text rides the truncated
        // excerpt: dedupe identities built on the excerpt
        // must not suppress a distinct comment that merely
        // shares its first 280 characters.
        use sha2::Digest as _;
        use std::fmt::Write as _;
        let digest = sha2::Sha256::digest(flat.as_bytes());
        // Eight digest bytes: a four-byte tag is craftable
        // into a collision over untrusted comment text.
        let mut tag = String::with_capacity(16);
        for byte in &digest[..8] {
            write!(tag, "{byte:02x}").expect("writing to a String cannot fail");
        }
        let cut: String = flat
            .chars()
            .take(MAX_EXCERPT_CHARS - 3 - tag.len() - 1)
            .collect();
        format!("{cut}...#{tag}")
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
        failing_comments: Vec<u64>,
        auth_fails: bool,
        calls: RefCell<Vec<String>>,
    }

    impl FakeSource {
        fn new(incoming: IncomingRequests) -> Self {
            FakeSource {
                incoming,
                notifications: Vec::new(),
                comments: Vec::new(),
                failing_comments: Vec::new(),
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
            if self.failing_comments.contains(&request_id) {
                return Err(GeectlError::new(ErrorKind::ServerError, "boom"));
            }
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
        poll_incoming_on(queue, &live(), arms, &[], now_unix)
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
    fn excerpt_truncation_carries_a_digest_of_the_whole_text() {
        let shared = "x".repeat(400);
        let one = excerpt(&format!("{shared} first ending"));
        let two = excerpt(&format!("{shared} second ending"));
        assert_ne!(one, two);
        assert_eq!(one, excerpt(&format!("{shared} first ending")));
        assert!(one.chars().count() <= 280);
        // The tag is 8 digest bytes as hex: a shorter tag is
        // craftable into a collision that suppresses a
        // distinct comment sharing the excerpt prefix.
        let tag = one.rsplit('#').next().expect("excerpt carries a tag");
        assert_eq!(tag.len(), 16, "{one}");
        assert!(tag.bytes().all(|byte| byte.is_ascii_hexdigit()), "{one}");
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
    fn incoming_bucket_populates_the_whole_owned_queue() {
        // The ground-truth shape: six incoming requests
        // targeting maintained projects, two own declined,
        // no review-requested, with out-of-scope notification
        // noise beside them. One poll escalates every incoming
        // request and nothing else — the queue the operator
        // sees is the owned set, not a wider sweep.
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let incoming: Vec<Request> = (101..=106)
            .map(|id| request(id, "bob", "new", "bob"))
            .collect();
        let declined: Vec<Request> = (201..=202)
            .map(|id| request(id, "alice", "declined", "carol"))
            .collect();
        let mut source = FakeSource::new(buckets(declined, incoming, Vec::new()));
        // Out-of-scope noise beside the owned set: an own
        // comment, a terminal-good state change, and the
        // notification copy of a declined bucket request. None
        // escalates — the queue composition stays 6+2+0.
        let mut own_comment = notification(301, "comment_for_request", "alice", Some(101));
        own_comment.comment = Some("looking at it".to_string());
        let mut accepted = notification(302, "request_statechange", "carol", Some(401));
        accepted.state = Some("accepted".to_string());
        let mut decline_copy = notification(303, "request_statechange", "carol", Some(201));
        decline_copy.state = Some("declined".to_string());
        decline_copy.when = Some("2026-12-30T09:00:00".to_string());
        source.notifications = vec![own_comment, accepted, decline_copy];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        let incoming_refs: Vec<&str> = report
            .new_escalations
            .iter()
            .filter(|escalation| escalation.kind == "incoming")
            .map(|escalation| escalation.reference.as_str())
            .collect();
        assert_eq!(
            incoming_refs,
            vec![
                "obs:101", "obs:102", "obs:103", "obs:104", "obs:105", "obs:106"
            ],
            "{report:?}"
        );
        assert_eq!(
            report
                .new_escalations
                .iter()
                .filter(|escalation| escalation.kind == "own-declined")
                .count(),
            2,
            "{report:?}"
        );
        assert_eq!(queue.incoming_poll_state().escalations.len(), 8);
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
    #[test]
    fn failing_comment_checks_rotate_and_give_up_visibly() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // Fifty persistently failing checks ahead of one
        // readable list: rotation puts the readable check
        // first next poll instead of starving it forever.
        queue.incoming_poll_state_mut().pending_comment_checks = (1..=51)
            .map(|id| PendingCommentCheck {
                instance: "default".to_string(),
                instance_url: "https://api.opensuse.org".to_string(),
                request_id: id,
                attempts: 0,
            })
            .collect();
        let mut source = FakeSource::new(buckets(Vec::new(), Vec::new(), Vec::new()));
        source.failing_comments = (1..=50).collect();
        source.comments = vec![(51, vec![comment(5, "carol", "readable")])];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert_eq!(
            queue.incoming_poll_state().pending_comment_checks[0].request_id,
            51
        );
        let report =
            poll_obs(&mut queue, &[arm(&source)], 1_700_000_600).expect("second poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(report.new_escalations[0].kind, "comment");
        assert!(
            report.new_escalations[0].summary.contains("readable"),
            "{report:?}"
        );

        // Past the attempt bound the check drops and the
        // failure itself escalates, freeing its slot.
        let (_path, mut queue, _http) = open_queue();
        queue.incoming_poll_state_mut().pending_comment_checks = vec![PendingCommentCheck {
            instance: "default".to_string(),
            instance_url: "https://api.opensuse.org".to_string(),
            request_id: 61,
            attempts: MAX_COMMENT_CHECK_ATTEMPTS - 1,
        }];
        let mut source = FakeSource::new(buckets(Vec::new(), Vec::new(), Vec::new()));
        source.failing_comments = vec![61];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(report.new_escalations[0].kind, "comment-check-failed");
        assert!(
            queue
                .incoming_poll_state()
                .pending_comment_checks
                .is_empty()
        );

        // A state change re-queues the check; failing the
        // bound again drops it without a duplicate finding.
        queue.incoming_poll_state_mut().pending_comment_checks = vec![PendingCommentCheck {
            instance: "default".to_string(),
            instance_url: "https://api.opensuse.org".to_string(),
            request_id: 61,
            attempts: MAX_COMMENT_CHECK_ATTEMPTS - 1,
        }];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_001_200).expect("poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert!(
            queue
                .incoming_poll_state()
                .pending_comment_checks
                .is_empty()
        );
        assert_eq!(
            queue
                .incoming_poll_state()
                .escalations
                .iter()
                .filter(|escalation| escalation.kind == "comment-check-failed")
                .count(),
            1
        );
    }

    #[test]
    fn declined_notification_dedupes_against_bucket_with_fallback() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let mut source = FakeSource::new(buckets(
            vec![request(11, "alice", "declined", "carol")],
            Vec::new(),
            Vec::new(),
        ));
        let mut note = notification(7, "request_statechange", "carol", Some(11));
        note.state = Some("declined".to_string());
        note.when = Some("2026-12-30T09:00:00".to_string());
        source.notifications = vec![note];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        let kinds: Vec<&str> = report
            .new_escalations
            .iter()
            .map(|escalation| escalation.kind.as_str())
            .collect();
        assert_eq!(kinds, vec!["own-declined"], "{report:?}");

        // No bucket copy: the notification is the fallback.
        let (_path, mut queue, _http) = open_queue();
        let mut source = FakeSource::new(buckets(Vec::new(), Vec::new(), Vec::new()));
        let mut note = notification(7, "request_statechange", "carol", Some(11));
        note.state = Some("declined".to_string());
        note.when = Some("2026-12-30T09:00:00".to_string());
        source.notifications = vec![note];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(report.new_escalations[0].kind, "notification");

        // Bucket copy cap-deferred: the notification defers
        // unseen instead of escalating a fallback the bucket
        // would duplicate once the cap drains.
        let (_path, mut queue, _http) = open_queue();
        queue.incoming_poll_state_mut().pending_comment_checks = (1000..1200)
            .map(|id| PendingCommentCheck {
                instance: "default".to_string(),
                instance_url: "https://api.opensuse.org".to_string(),
                request_id: id,
                attempts: 0,
            })
            .collect();
        let mut source = FakeSource::new(buckets(
            vec![request(11, "alice", "declined", "carol")],
            Vec::new(),
            Vec::new(),
        ));
        let mut note = notification(7, "request_statechange", "carol", Some(11));
        note.state = Some("declined".to_string());
        note.when = Some("2026-12-30T09:00:00".to_string());
        source.notifications = vec![note];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert!(report.deferred > 0, "{report:?}");
        queue
            .incoming_poll_state_mut()
            .pending_comment_checks
            .clear();
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_600).expect("poll runs");
        let kinds: Vec<&str> = report
            .new_escalations
            .iter()
            .map(|escalation| escalation.kind.as_str())
            .collect();
        assert_eq!(kinds, vec!["own-declined"], "{report:?}");
    }

    #[test]
    fn decline_notification_first_then_bucket_recovery_dedupes() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, http) = open_queue();
        // Bucket read failed/empty: notification fallback
        // escalates and records the shared decline identity.
        let mut source = FakeSource::new(buckets(Vec::new(), Vec::new(), Vec::new()));
        let mut note = notification(7, "request_statechange", "carol", Some(11));
        note.state = Some("declined".to_string());
        note.when = Some("2026-12-30T09:00:00".to_string());
        source.notifications = vec![note];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(http.posted().len(), 1);
        // Bucket recovers with the same decline: no second
        // row or webhook.
        source.incoming = buckets(
            vec![request(11, "alice", "declined", "carol")],
            Vec::new(),
            Vec::new(),
        );
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_600).expect("poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert_eq!(queue.incoming_poll_state().escalations.len(), 1);
        assert_eq!(http.posted().len(), 1);
        // A genuinely new decline (new event time) still
        // escalates from the bucket.
        let xml = r#"<request creator="alice" id="11">
  <action type="submit">
    <source package="foo" project="home:alice" rev="6" />
    <target package="foo" project="devel:foo" />
  </action>
  <state name="declined" when="2026-12-30T12:00:00" who="carol"><comment>again</comment></state>
  <description>Update foo</description>
</request>"#;
        source.incoming = buckets(
            vec![geectl::obs::parse_request(xml).expect("fixture parses")],
            Vec::new(),
            Vec::new(),
        );
        source.notifications = Vec::new();
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_001_200).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(report.new_escalations[0].kind, "own-declined");
        // Reverse: a genuinely new decline notification
        // with the bucket absent is not suppressed by the
        // retained earlier decline.
        source.incoming = buckets(Vec::new(), Vec::new(), Vec::new());
        let mut note = notification(8, "request_statechange", "carol", Some(11));
        note.state = Some("declined".to_string());
        note.when = Some("2026-12-30T15:00:00".to_string());
        source.notifications = vec![note];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_001_800).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(report.new_escalations[0].kind, "notification");
    }

    /// The fake GitHub seam: one canned queue read, a call
    /// count, and an optional auth rejection.
    struct FakeGitHub {
        read: crate::sources::github::GitHubQueueRead,
        auth_fails: bool,
        rate_limited: bool,
        forbidden: bool,
        calls: RefCell<usize>,
    }

    impl GitHubQueueSource for FakeGitHub {
        fn queue_items(
            &self,
            _orgs: &[String],
            _repos: &[String],
            seen: &dyn Fn(&crate::sources::github::GitHubQueueItem) -> bool,
            _stored: &dyn Fn(&crate::sources::github::GitHubQueueItem) -> bool,
        ) -> Result<crate::sources::github::GitHubQueueRead, crate::sources::SourceError> {
            *self.calls.borrow_mut() += 1;
            // The fixture items are the presented set
            // unless the fixture names its own present
            // rows (a seen row that presents without
            // collecting, or one that stopped presenting).
            for item in &self.read.items {
                seen(item);
            }
            if self.auth_fails {
                Err(crate::sources::SourceError::AuthRejected(
                    "github token rejected".to_string(),
                ))
            } else if self.rate_limited {
                Err(crate::sources::SourceError::RateLimited(
                    "github rate limit reached".to_string(),
                ))
            } else if self.forbidden {
                Err(crate::sources::SourceError::Forbidden(
                    "github request forbidden".to_string(),
                ))
            } else {
                let mut read = self.read.clone();
                if read.present.is_empty() {
                    read.present = read
                        .items
                        .iter()
                        .map(|item| (item.repo.clone(), item.number, item.kind))
                        .collect();
                }
                Ok(read)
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
            assignees: Vec::new(),
            is_pull_request: true,
            draft: false,
            updated_at: "2026-12-30T10:00:00Z".to_string(),
            html_url: None,
            involvement: Vec::new(),
            involvement_evidence: Vec::new(),
        }
    }

    fn github_item_by(
        kind: crate::sources::github::GitHubQueueKind,
        repo: &str,
        number: u64,
        author: &str,
    ) -> crate::sources::github::GitHubQueueItem {
        let mut item = github_item(kind, repo, number);
        item.author = author.to_string();
        item
    }

    #[test]
    fn github_queue_escalates_to_ui_state_and_dedupes() {
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, http) = open_queue();
        // A changes-requested own PR and an org-queue issue
        // in a repo no watch list names: queue scope is
        // ownership, so both escalate.
        let mut issue = github_item(GitHubQueueKind::OrgQueue, "geckonia/buildcrab", 7);
        issue.is_pull_request = false;
        issue.html_url = Some("https://github.com/geckonia/buildcrab/issues/7".to_string());
        issue.author = "bob".to_string();
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![
                    github_item(GitHubQueueKind::ChangesRequested, "geckonia/freshcrab", 42),
                    issue,
                ],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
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
            orgs: Vec::new(),
            repos: Vec::new(),
            source: &github,
        };
        let report = poll_incoming_on(
            &mut queue,
            &live(),
            &[arm(&obs)],
            &[github_arm],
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
        let issue_row = incoming
            .iter()
            .find(|row| row.handle == "github:geckonia/buildcrab#7")
            .expect("org-queue issue row");
        // The exact html_url the search read carried, not a
        // derived /pull/ link relying on a redirect.
        assert_eq!(
            issue_row.external_url.as_deref(),
            Some("https://github.com/geckonia/buildcrab/issues/7")
        );
        assert!(incoming.iter().any(|row| row.handle == "obs:1407906"));

        // The notification copy links the exact issue page
        // the read carried, like the row above — not a
        // derived /pull/ link relying on a redirect.
        let posted: Vec<String> = http.posted().into_iter().map(|(_, body)| body).collect();
        assert!(
            posted
                .iter()
                .any(|body| body.contains("https://github.com/geckonia/buildcrab/issues/7")),
            "{posted:?}"
        );
        assert!(
            posted
                .iter()
                .all(|body| !body.contains("https://github.com/geckonia/buildcrab/pull/7")),
            "{posted:?}"
        );

        // Second poll over unchanged state: silent.
        let github_arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: Vec::new(),
            repos: Vec::new(),
            source: &github,
        };
        let report = poll_incoming_on(
            &mut queue,
            &live(),
            &[arm(&obs)],
            &[github_arm],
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
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: true,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let github_arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: Vec::new(),
            repos: Vec::new(),
            source: &github,
        };
        // No OBS arm either: both watching-nothing lines
        // persist for the banner.
        let report = poll_incoming_on(&mut queue, &live(), &[], &[github_arm], 1_700_000_000)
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
        let report =
            poll_incoming_on(&mut queue, &live(), &[], &[], 1_700_000_000).expect("poll runs");
        assert_eq!(report.arms_scanned, 0);
        assert_eq!(report.warnings.len(), 2, "{report:?}");
        assert_eq!(queue.incoming_poll_state().warnings, report.warnings);
        assert_eq!(queue.incoming_poll_state().last_poll_unix, 1_700_000_000);
    }

    #[test]
    fn budget_deferred_comments_stay_pending_and_escalate_next_poll() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // A first poll over a full budget of bucket findings:
        // every comment list read that poll defers past the
        // budget, so its check must stay pending and its
        // notification must not be suppressed as escalated.
        let requests: Vec<Request> = (1..=200)
            .map(|id| request(id, "bob", "new", "bob"))
            .collect();
        let mut source = FakeSource::new(buckets(Vec::new(), requests, Vec::new()));
        source.comments = (1..=50)
            .map(|id| (id, vec![comment(9000 + id, "carol", "please rebase")]))
            .collect();
        let mut note = notification(99, "comment_for_request", "carol", Some(1));
        note.comment = Some("please rebase".to_string());
        source.notifications = vec![note];

        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 200, "{report:?}");
        assert!(report.deferred > 0, "{report:?}");
        let state = queue.incoming_poll_state();
        assert_eq!(state.pending_comment_checks.len(), 200, "{state:?}");
        assert!(
            !state
                .seen_keys
                .iter()
                .any(|key| key.contains("notification:99")),
            "deferred comment suppressed its notification: {state:?}"
        );
        assert!(
            state.warnings.iter().any(|w| w.contains("deferred")),
            "deferred findings undisclosed: {:?}",
            state.warnings
        );

        // The next poll re-reads the pending checks and the
        // comments escalate; the notification dedupes against
        // the recorded comment instead of duplicating it.
        let report =
            poll_obs(&mut queue, &[arm(&source)], 1_700_000_600).expect("second poll runs");
        let comments = report
            .new_escalations
            .iter()
            .filter(|escalation| escalation.kind == "comment")
            .count();
        assert_eq!(comments, 50, "{report:?}");
        assert_eq!(report.new_escalations.len(), 50, "{report:?}");
        assert_eq!(
            queue.incoming_poll_state().pending_comment_checks.len(),
            150
        );
    }

    #[test]
    fn pending_comment_check_cap_defers_bucket_instead_of_dropping_oldest() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // A full pending backlog: a new bucket finding whose
        // comment check cannot queue defers unseen (the bucket
        // list re-reads it next poll) instead of draining the
        // oldest live pending check.
        queue.incoming_poll_state_mut().pending_comment_checks = (1..=200)
            .map(|id| PendingCommentCheck {
                instance: "other".to_string(),
                instance_url: "https://api.example.org".to_string(),
                request_id: id,
                attempts: 0,
            })
            .collect();
        let source = FakeSource::new(buckets(
            Vec::new(),
            vec![request(31, "bob", "new", "bob")],
            Vec::new(),
        ));
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert_eq!(report.deferred, 1, "{report:?}");
        let pending = &queue.incoming_poll_state().pending_comment_checks;
        assert_eq!(pending.len(), 200);
        assert_eq!(pending[0].request_id, 1, "oldest live check dropped");
        assert!(
            queue.incoming_poll_state().seen_keys.is_empty(),
            "deferred bucket marked seen"
        );
    }

    #[test]
    fn comment_notification_cross_dedupe_holds_across_polls() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // Poll one escalates the comment from the comment list
        // while its notification is absent; poll two reads the
        // unread notification and must not escalate the same
        // words again.
        let mut source = FakeSource::new(buckets(
            Vec::new(),
            vec![request(41, "bob", "new", "bob")],
            Vec::new(),
        ));
        source.comments = vec![(41, vec![comment(5, "carol", "please rebase")])];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 2, "{report:?}");

        let mut source = FakeSource::new(buckets(
            Vec::new(),
            vec![request(41, "bob", "new", "bob")],
            Vec::new(),
        ));
        let mut note = notification(99, "comment_for_request", "carol", Some(41));
        note.comment = Some("please rebase".to_string());
        source.notifications = vec![note];
        let report =
            poll_obs(&mut queue, &[arm(&source)], 1_700_000_600).expect("second poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");

        // The reverse order dedupes too: a notification that
        // escalated first suppresses the comment-list copy
        // when the bucket request appears later.
        let (_path, mut queue, _http) = open_queue();
        let mut source = FakeSource::new(buckets(Vec::new(), Vec::new(), Vec::new()));
        let mut note = notification(98, "comment_for_request", "carol", Some(42));
        note.comment = Some("please rebase".to_string());
        source.notifications = vec![note];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        let mut source = FakeSource::new(buckets(
            Vec::new(),
            vec![request(42, "bob", "new", "bob")],
            Vec::new(),
        ));
        source.comments = vec![(42, vec![comment(6, "carol", "please rebase")])];
        let report =
            poll_obs(&mut queue, &[arm(&source)], 1_700_000_600).expect("second poll runs");
        let kinds: Vec<&str> = report
            .new_escalations
            .iter()
            .map(|escalation| escalation.kind.as_str())
            .collect();
        assert_eq!(kinds, vec!["incoming"], "{report:?}");
    }

    #[test]
    fn obs_instance_url_respelling_does_not_re_escalate() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let mut source = FakeSource::new(buckets(
            Vec::new(),
            vec![request(31, "bob", "new", "bob")],
            Vec::new(),
        ));
        source.comments = vec![(31, vec![comment(5, "carol", "please rebase")])];
        let mut note = notification(99, "comment_for_request", "carol", Some(31));
        note.comment = Some("please rebase".to_string());
        source.notifications = vec![note];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 2, "{report:?}");
        // The same instance spelled with case, the default
        // port, and a trailing slash is the same instance:
        // nothing re-escalates.
        let respelled = IncomingArm {
            alias: "default".to_string(),
            url: "https://API.OpenSUSE.org:443/".to_string(),
            login: "alice".to_string(),
            source: &source,
        };
        let report =
            poll_obs(&mut queue, &[respelled], 1_700_000_600).expect("respelled poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert_eq!(queue.incoming_poll_state().escalations.len(), 2);
        // A watermark stored under a respelled URL migrates:
        // the bucket it already recorded does not escalate
        // again under the canonical spelling.
        let (_path, mut queue, _http) = open_queue();
        queue.incoming_poll_state_mut().seen_keys = vec![
            "https://api.opensuse.org:443/|bucket:incoming:31:new:2026-12-30T09:00:00".to_string(),
        ];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert!(
            report
                .new_escalations
                .iter()
                .all(|escalation| escalation.kind != "incoming"),
            "{report:?}"
        );
    }

    #[test]
    fn deferred_count_dedupes_one_finding_across_kinds_and_legs() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // The budget fills with bucket findings. One comment
        // defers from the comment list and again as its
        // notification under every notification kind; one
        // other notification defers under every kind. Two
        // findings wait, not nine.
        let requests: Vec<Request> = (1..=200)
            .map(|id| request(id, "bob", "new", "bob"))
            .collect();
        let mut source = FakeSource::new(buckets(Vec::new(), requests, Vec::new()));
        source.comments = vec![(1, vec![comment(9001, "carol", "please rebase")])];
        let mut note = notification(99, "comment_for_request", "carol", Some(1));
        note.comment = Some("please rebase".to_string());
        source.notifications = vec![
            note,
            notification(100, "request_statechange", "bob", Some(2)),
        ];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 200, "{report:?}");
        assert_eq!(report.deferred, 2, "{report:?}");
        assert!(
            queue
                .incoming_poll_state()
                .warnings
                .iter()
                .any(|w| w.contains("deferred 2 finding")),
            "{:?}",
            queue.incoming_poll_state().warnings
        );
    }

    #[test]
    fn github_partial_query_failure_escalates_read_items_and_names_query() {
        use crate::sources::SourceError;
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // One configured org 422s; the identity item the
        // other queries read still escalates and the
        // persisted warning names the failing query.
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![github_item_by(
                    GitHubQueueKind::Assigned,
                    "bob/widgets",
                    3,
                    "bob",
                )],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: vec![(
                    "is:open org:gone-org".to_string(),
                    SourceError::Down("github queue search failed".to_string()),
                )],
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let github_arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: vec!["gone-org".to_string()],
            repos: Vec::new(),
            source: &github,
        };
        let report = poll_incoming_on(&mut queue, &live(), &[], &[github_arm], 1_700_000_000)
            .expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert!(!report.auth_failed, "{report:?}");
        let warnings = &queue.incoming_poll_state().warnings;
        assert!(
            warnings.iter().any(|w| w.contains("is:open org:gone-org")),
            "{warnings:?}"
        );
        // An auth rejection mid-list latches the poll, but
        // the items already read still escalate.
        let (_path, mut queue, _http) = open_queue();
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![github_item_by(
                    GitHubQueueKind::Assigned,
                    "bob/widgets",
                    3,
                    "bob",
                )],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: vec![(
                    "is:pr is:open review-requested:alice -author:alice".to_string(),
                    SourceError::AuthRejected("github token rejected".to_string()),
                )],
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let github_arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: Vec::new(),
            repos: Vec::new(),
            source: &github,
        };
        let report = poll_incoming_on(&mut queue, &live(), &[], &[github_arm], 1_700_000_000)
            .expect("poll runs");
        assert!(report.auth_failed, "{report:?}");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn github_query_failures_collapse_by_error() {
        use crate::sources::SourceError;
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // Three queries failing the same way are one
        // banner line with a count and examples; a
        // different error keeps its own line naming its
        // query, and the item the other queries read
        // still escalates.
        let down = || SourceError::Down("github queue search failed".to_string());
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![github_item_by(
                    GitHubQueueKind::Assigned,
                    "bob/widgets",
                    3,
                    "bob",
                )],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: vec![
                    ("is:open org:one -author:alice".to_string(), down()),
                    ("is:open org:two -author:alice".to_string(), down()),
                    ("is:open org:three -author:alice".to_string(), down()),
                    (
                        "is:open repo:owner/widgets -author:alice".to_string(),
                        SourceError::WrongResponse("bad response".to_string()),
                    ),
                ],
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: Vec::new(),
            repos: Vec::new(),
            source: &github,
        };
        let report =
            poll_incoming_on(&mut queue, &live(), &[], &[arm], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        let warnings = &queue.incoming_poll_state().warnings;
        let read_failed: Vec<_> = warnings
            .iter()
            .filter(|w| w.contains("incoming queue read failed"))
            .collect();
        assert_eq!(read_failed.len(), 2, "{warnings:?}");
        assert!(
            read_failed[0].contains(
                "incoming queue read failed (github:github.com): \
                 queue search (3 queries: is:open org:one \
                 -author:alice, is:open org:two -author:alice \
                 (+1 more)): source down: github queue search failed"
            ),
            "{}",
            read_failed[0]
        );
        assert!(!read_failed[0].contains("org:three"), "{}", read_failed[0]);
        assert!(
            read_failed[1].contains(
                "queue search is:open repo:owner/widgets \
                 -author:alice: malformed forge response: bad response"
            ),
            "{}",
            read_failed[1]
        );
    }

    #[test]
    fn github_read_failures_collapse_across_arms_by_error() {
        use crate::sources::github::GitHubQueueRead;
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // The same read error on two hosts is one banner
        // line naming both arms, not one line per arm.
        let limited = |calls| FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: Vec::new(),
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: true,
            forbidden: false,
            calls: RefCell::new(calls),
        };
        let first = limited(0);
        let second = limited(0);
        let arms = [
            GitHubIncomingArm {
                host: "github.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: &first,
            },
            GitHubIncomingArm {
                host: "ghe.example.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: &second,
            },
        ];
        poll_incoming_on(&mut queue, &live(), &[], &arms, 1_700_000_000).expect("poll runs");
        let warnings = &queue.incoming_poll_state().warnings;
        let read_failed: Vec<_> = warnings
            .iter()
            .filter(|w| w.contains("incoming queue read failed"))
            .collect();
        assert_eq!(read_failed.len(), 1, "{warnings:?}");
        assert!(
            read_failed[0].contains(
                "incoming queue read failed (2 arms: \
                 github:github.com, github:ghe.example.com): \
                 source down: github rate limit reached"
            ),
            "{}",
            read_failed[0]
        );
    }

    #[test]
    fn github_org_row_seen_under_legacy_authored_does_not_re_escalate() {
        use crate::sources::github::GitHubQueueKind;
        let seen_keys: std::collections::HashSet<String> = [
            "github.com|github:github-authored:alice/widgets#3:2026-12-30T10:00:00Z".to_string(),
        ]
        .into_iter()
        .collect();
        let org_row = github_item(GitHubQueueKind::OrgQueue, "alice/widgets", 3);
        assert!(github_item_seen(&seen_keys, "github.com", &org_row));
        let other = github_item(GitHubQueueKind::OrgQueue, "alice/widgets", 4);
        assert!(!github_item_seen(&seen_keys, "github.com", &other));
        // New activity alone re-escalates nothing; a
        // stronger relation than the legacy authored key
        // still escalates.
        let mut org_new = org_row.clone();
        org_new.updated_at = "2026-12-30T11:00:00Z".to_string();
        assert!(github_item_seen(&seen_keys, "github.com", &org_new));
        let mut assigned = github_item(GitHubQueueKind::Assigned, "alice/widgets", 3);
        assigned.updated_at = "2026-12-30T11:00:00Z".to_string();
        assert!(!github_item_seen(&seen_keys, "github.com", &assigned));
    }

    #[test]
    fn github_weaker_relation_seen_under_stronger_does_not_re_escalate() {
        use crate::sources::github::GitHubQueueKind;
        let seen = |keys: &[&str]| -> std::collections::HashSet<String> {
            keys.iter().map(|key| key.to_string()).collect()
        };
        let at = |kind: GitHubQueueKind, updated_at: &str| {
            let mut item = github_item(kind, "alice/widgets", 3);
            item.updated_at = updated_at.to_string();
            item
        };
        let t1 = "2026-12-30T10:00:00Z";
        let t2 = "2026-12-30T11:00:00Z";
        assert_eq!(
            github_item_key("github.com", &at(GitHubQueueKind::OrgQueue, t1)),
            format!("github.com|github:github-org-queue:alice/widgets#3:{t1}")
        );
        // Seen at one strength is seen at that strength or
        // weaker whatever the activity stamp; only a
        // stronger relation is a new finding.
        let org_seen = seen(&[&format!(
            "github.com|github:github-org-queue:alice/widgets#3:{t1}"
        )]);
        assert!(github_item_seen(
            &org_seen,
            "github.com",
            &at(GitHubQueueKind::OrgQueue, t2)
        ));
        let legacy = seen(&["github.com|github:github-org-queue:alice/widgets#3"]);
        assert!(github_item_seen(
            &legacy,
            "github.com",
            &at(GitHubQueueKind::OrgQueue, t2)
        ));
        for kind in [
            GitHubQueueKind::ChangesRequested,
            GitHubQueueKind::ReviewRequested,
            GitHubQueueKind::Assigned,
        ] {
            assert!(
                !github_item_seen(&org_seen, "github.com", &at(kind, t2)),
                "{kind:?} after org"
            );
        }
        // A legacy authored key is the weakest strength.
        let authored_seen = seen(&[&format!(
            "github.com|github:github-authored:alice/widgets#3:{t1}"
        )]);
        assert!(github_item_seen(
            &authored_seen,
            "github.com",
            &at(GitHubQueueKind::OrgQueue, t2)
        ));
        for kind in [
            GitHubQueueKind::ChangesRequested,
            GitHubQueueKind::ReviewRequested,
            GitHubQueueKind::Assigned,
        ] {
            assert!(
                !github_item_seen(&authored_seen, "github.com", &at(kind, t2)),
                "{kind:?} after authored"
            );
        }
        let assigned_seen = seen(&[&format!(
            "github.com|github:github-assigned:alice/widgets#3:{t1}"
        )]);
        for kind in [GitHubQueueKind::OrgQueue, GitHubQueueKind::Assigned] {
            assert!(
                github_item_seen(&assigned_seen, "github.com", &at(kind, t2)),
                "{kind:?} after assigned"
            );
        }
        assert!(!github_item_seen(
            &assigned_seen,
            "github.com",
            &at(GitHubQueueKind::ReviewRequested, t2)
        ));
        let review_seen = seen(&[&format!(
            "github.com|github:github-review-requested:alice/widgets#3:{t1}"
        )]);
        for kind in [GitHubQueueKind::Assigned, GitHubQueueKind::ReviewRequested] {
            assert!(
                github_item_seen(&review_seen, "github.com", &at(kind, t2)),
                "{kind:?} after review-requested"
            );
        }
        assert!(!github_item_seen(
            &review_seen,
            "github.com",
            &at(GitHubQueueKind::ChangesRequested, t2)
        ));
        let changes_seen = seen(&[&format!(
            "github.com|github:github-changes-requested:alice/widgets#3:{t1}"
        )]);
        for kind in [
            GitHubQueueKind::OrgQueue,
            GitHubQueueKind::Assigned,
            GitHubQueueKind::ReviewRequested,
            GitHubQueueKind::ChangesRequested,
        ] {
            assert!(
                github_item_seen(&changes_seen, "github.com", &at(kind, t2)),
                "{kind:?} after changes-requested"
            );
        }
    }

    #[test]
    fn github_self_authored_items_do_not_escalate_except_changes_requested() {
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let mut github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![
                    github_item(GitHubQueueKind::ChangesRequested, "alice/widgets", 42),
                    github_item(GitHubQueueKind::Assigned, "alice/widgets", 3),
                    github_item_by(GitHubQueueKind::OrgQueue, "alice/widgets", 4, "Alice"),
                    github_item(GitHubQueueKind::ReviewRequested, "alice/widgets", 5),
                    github_item_by(GitHubQueueKind::Assigned, "bob/widgets", 6, "bob"),
                    github_item_by(GitHubQueueKind::OrgQueue, "bob/widgets", 7, "bob"),
                ],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let report = {
            let arm = GitHubIncomingArm {
                host: "github.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: &github,
            };
            poll_incoming_on(&mut queue, &live(), &[], &[arm], 1_700_000_000).expect("poll runs")
        };
        let references: Vec<&str> = report
            .new_escalations
            .iter()
            .map(|escalation| escalation.reference.as_str())
            .collect();
        assert_eq!(
            references,
            [
                "github:alice/widgets#42",
                "github:bob/widgets#6",
                "github:bob/widgets#7",
            ],
            "{report:?}"
        );
        // New activity on the same items escalates
        // nothing again.
        for item in &mut github.read.items {
            item.updated_at = "2026-12-30T11:00:00Z".to_string();
        }
        let arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: Vec::new(),
            repos: Vec::new(),
            source: &github,
        };
        let report = poll_incoming_on(&mut queue, &live(), &[], &[arm], 1_700_000_600)
            .expect("second poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert_eq!(queue.incoming_poll_state().escalations.len(), 3);
    }

    #[test]
    fn github_involved_finding_names_reasons_and_evidence() {
        use crate::sources::github::{GitHubInvolvement, GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let mut item = github_item_by(GitHubQueueKind::Involved, "bob/widgets", 7, "bob");
        item.involvement = vec![GitHubInvolvement::Mentioned, GitHubInvolvement::Commented];
        item.involvement_evidence = vec![
            "involvement: mentioned, commented".to_string(),
            "last activity: 2026-12-30T10:00:00Z".to_string(),
            "your last comment/review: 2026-12-29T09:00:00Z".to_string(),
        ];
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![item],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: Vec::new(),
            repos: Vec::new(),
            source: &github,
        };
        let report =
            poll_incoming_on(&mut queue, &live(), &[], &[arm], 1_700_000_000).expect("poll runs");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        let finding = &report.new_escalations[0];
        assert!(
            finding.summary.contains(
                "involves you (mentioned, commented; involvement: mentioned, commented; \
                 last activity: 2026-12-30T10:00:00Z; \
                 your last comment/review: 2026-12-29T09:00:00Z)"
            ),
            "{}",
            finding.summary
        );
        assert_eq!(finding.evidence.len(), 3, "{finding:?}");
    }

    #[test]
    fn github_poll_prunes_authored_self_and_duplicate_escalations() {
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let stored = |key: &str,
                      instance: &str,
                      kind: &str,
                      reference: &str,
                      author: &str,
                      first_seen: u64| {
            let mut escalation = stored_escalation(key, first_seen, true);
            escalation.instance = instance.to_string();
            escalation.instance_url = format!("https://{instance}");
            escalation.kind = kind.to_string();
            escalation.reference = reference.to_string();
            escalation.author = author.to_string();
            escalation.request_id = None;
            escalation
        };
        let escalations = vec![
            stored(
                "k-authored",
                "github.com",
                "github-authored",
                "github:alice/widgets#3",
                "alice",
                100,
            ),
            // A legacy authored row on another host is
            // that host's poll to retire, never this one's.
            stored(
                "k-authored-other-host",
                "ghe.example.com",
                "github-authored",
                "github:alice/widgets#3",
                "alice",
                100,
            ),
            stored(
                "k-self-assigned",
                "github.com",
                "github-assigned",
                "github:alice/widgets#4",
                "Alice",
                100,
            ),
            stored(
                "k-self-org",
                "github.com",
                "github-org-queue",
                "github:alice/widgets#5",
                "alice",
                100,
            ),
            stored(
                "k-changes",
                "github.com",
                "github-changes-requested",
                "github:alice/widgets#42",
                "alice",
                100,
            ),
            stored(
                "k-dup-org",
                "github.com",
                "github-org-queue",
                "github:bob/widgets#7",
                "bob",
                100,
            ),
            stored(
                "k-dup-assigned",
                "github.com",
                "github-assigned",
                "github:bob/widgets#7",
                "bob",
                90,
            ),
            stored(
                "k-dup-review",
                "github.com",
                "github-review-requested",
                "github:bob/widgets#7",
                "bob",
                80,
            ),
            stored(
                "k-tie-old",
                "github.com",
                "github-assigned",
                "github:bob/widgets#8",
                "bob",
                100,
            ),
            stored(
                "k-tie-new",
                "github.com",
                "github-assigned",
                "github:bob/widgets#8",
                "bob",
                200,
            ),
            stored(
                "k-other-host",
                "ghe.example.com",
                "github-assigned",
                "github:bob/widgets#7",
                "bob",
                100,
            ),
            stored(
                "k-other-host-self-name",
                "ghe.example.com",
                "github-assigned",
                "github:alice/widgets#4",
                "alice",
                100,
            ),
            stored_escalation("k-obs", 100, true),
        ];
        // The complete poll still presents the rows that
        // stay needs-action, and the watermark already
        // holds them at those relations, so nothing
        // re-escalates; the authored and self-authored
        // rows are not presented and prune.
        let presented = vec![
            github_item_by(
                GitHubQueueKind::ChangesRequested,
                "alice/widgets",
                42,
                "alice",
            ),
            github_item_by(GitHubQueueKind::ReviewRequested, "bob/widgets", 7, "bob"),
            github_item_by(GitHubQueueKind::Assigned, "bob/widgets", 8, "bob"),
        ];
        let mut seen_keys: Vec<String> = escalations
            .iter()
            .map(|escalation| escalation.key.clone())
            .collect();
        seen_keys.extend(
            presented
                .iter()
                .map(|item| github_item_key("github.com", item)),
        );
        {
            let state = queue.incoming_poll_state_mut();
            state.escalations = escalations;
            state.seen_keys = seen_keys.clone();
        }
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: presented,
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: Vec::new(),
            repos: Vec::new(),
            source: &github,
        };
        let report =
            poll_incoming_on(&mut queue, &live(), &[], &[arm], 1_700_000_000).expect("poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        let state = queue.incoming_poll_state();
        let kept: Vec<(&str, &str, &str, u64)> = state
            .escalations
            .iter()
            .map(|escalation| {
                (
                    escalation.instance.as_str(),
                    escalation.kind.as_str(),
                    escalation.reference.as_str(),
                    escalation.first_seen_unix,
                )
            })
            .collect();
        assert_eq!(
            kept,
            [
                (
                    "ghe.example.com",
                    "github-authored",
                    "github:alice/widgets#3",
                    100,
                ),
                (
                    "github.com",
                    "github-changes-requested",
                    "github:alice/widgets#42",
                    100,
                ),
                (
                    "github.com",
                    "github-review-requested",
                    "github:bob/widgets#7",
                    80,
                ),
                ("github.com", "github-assigned", "github:bob/widgets#8", 200),
                (
                    "ghe.example.com",
                    "github-assigned",
                    "github:bob/widgets#7",
                    100,
                ),
                (
                    "ghe.example.com",
                    "github-assigned",
                    "github:alice/widgets#4",
                    100,
                ),
                ("default", "incoming", "obs:31", 100),
            ],
            "{state:?}"
        );
        // The watermark stays, so pruned items cannot
        // escalate again.
        assert_eq!(state.seen_keys, seen_keys);
    }

    #[test]
    fn github_terminal_purge_absent_and_weakened_rows() {
        use crate::sources::SourceError;
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead, GitHubQueueTruncation};
        let _ = crate::error::take_auth_rejection();
        fn poll_github(queue: &mut Queue, read: GitHubQueueRead) -> IncomingPollReport {
            let github = FakeGitHub {
                read,
                auth_fails: false,
                rate_limited: false,
                forbidden: false,
                calls: RefCell::new(0),
            };
            let arm = GitHubIncomingArm {
                host: "github.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: &github,
            };
            poll_incoming_on(queue, &live(), &[], &[arm], 1_700_000_000).expect("poll runs")
        }
        fn read(items: Vec<crate::sources::github::GitHubQueueItem>) -> GitHubQueueRead {
            GitHubQueueRead {
                login: "alice".to_string(),
                items,
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            }
        }
        // Complete read: the review ask on #7 was answered
        // (only involvement presents), #8 was unassigned
        // (only involvement presents), and #9 is gone
        // entirely — all three stored rows purge. #11
        // still presents as assigned and stays; #12
        // strengthened to review-requested and replaces
        // its weaker stored row.
        let (_path, mut queue, _http) = open_queue();
        let presented = vec![
            github_item_by(GitHubQueueKind::Involved, "bob/widgets", 7, "bob"),
            github_item_by(GitHubQueueKind::Involved, "bob/widgets", 8, "bob"),
            github_item_by(GitHubQueueKind::Assigned, "bob/widgets", 11, "bob"),
            github_item_by(GitHubQueueKind::ReviewRequested, "bob/widgets", 12, "bob"),
        ];
        let escalations = vec![
            stored_github(
                "k-review-7",
                "github-review-requested",
                "github:bob/widgets#7",
                "bob",
            ),
            stored_github(
                "k-assigned-8",
                "github-assigned",
                "github:bob/widgets#8",
                "bob",
            ),
            stored_github(
                "k-assigned-9",
                "github-assigned",
                "github:bob/widgets#9",
                "bob",
            ),
            stored_github(
                "k-assigned-11",
                "github-assigned",
                "github:bob/widgets#11",
                "bob",
            ),
            stored_github(
                "k-involved-12",
                "github-involved",
                "github:bob/widgets#12",
                "bob",
            ),
        ];
        let mut seen_keys: Vec<String> = escalations
            .iter()
            .map(|escalation| escalation.key.clone())
            .collect();
        // The watermark holds #7/#8/#11 at the presented
        // relation and #12 at the weaker involved one, so
        // only the strengthening on #12 escalates.
        seen_keys.extend(
            presented[..3]
                .iter()
                .map(|item| github_item_key("github.com", item)),
        );
        seen_keys.push(github_item_key(
            "github.com",
            &github_item_by(GitHubQueueKind::Involved, "bob/widgets", 12, "bob"),
        ));
        {
            let state = queue.incoming_poll_state_mut();
            state.escalations = escalations;
            state.seen_keys = seen_keys;
        }
        let report = poll_github(&mut queue, read(presented));
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        let kept: Vec<(&str, &str)> = queue
            .incoming_poll_state()
            .escalations
            .iter()
            .map(|escalation| (escalation.kind.as_str(), escalation.reference.as_str()))
            .collect();
        assert_eq!(
            kept,
            [
                ("github-assigned", "github:bob/widgets#11"),
                ("github-review-requested", "github:bob/widgets#12"),
            ],
            "{:?}",
            queue.incoming_poll_state()
        );
        // An incomplete read proves no absence: a truncated
        // search and a failed search both retain the
        // stored row the read did not present.
        for incomplete in [
            GitHubQueueRead {
                present: Vec::new(),
                truncated: vec![(
                    "is:open assignee:alice -author:alice".to_string(),
                    GitHubQueueTruncation::UnseenCap,
                )],
                ..read(Vec::new())
            },
            GitHubQueueRead {
                failures: vec![(
                    "is:open assignee:alice -author:alice".to_string(),
                    SourceError::Down("boom".to_string()),
                )],
                ..read(Vec::new())
            },
        ] {
            let (_path, mut queue, _http) = open_queue();
            {
                let state = queue.incoming_poll_state_mut();
                state.escalations = vec![stored_github(
                    "k-assigned-9",
                    "github-assigned",
                    "github:bob/widgets#9",
                    "bob",
                )];
                state.seen_keys = vec!["k-assigned-9".to_string()];
            }
            let report = poll_github(&mut queue, incomplete);
            assert!(report.new_escalations.is_empty(), "{report:?}");
            assert_eq!(
                queue.incoming_poll_state().escalations.len(),
                1,
                "incomplete read retains: {:?}",
                queue.incoming_poll_state()
            );
        }
    }

    #[test]
    fn obs_self_authored_buckets_skip_escalation_but_check_comments() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // Stored self-authored rows purge; the own-declined
        // row and another author's comment stay.
        {
            let state = queue.incoming_poll_state_mut();
            state.escalations = vec![
                stored_obs("k-self-incoming", "incoming", 21, "alice"),
                stored_obs("k-self-review", "review-requested", 23, "Alice"),
                stored_obs("k-self-note", "notification", 22, "alice"),
                stored_obs("k-comment", "comment", 14, "bob"),
                stored_obs("k-declined", "own-declined", 15, "alice"),
            ];
            state.seen_keys = vec![
                "https://api.opensuse.org|bucket:own-declined:15:declined:2026-12-30T09:00:00"
                    .to_string(),
            ];
        }
        let mut source = FakeSource::new(buckets(
            vec![request(15, "alice", "declined", "carol")],
            vec![
                request(21, "alice", "new", "alice"),
                request(22, "bob", "new", "bob"),
            ],
            vec![request(23, "Alice", "new", "Alice")],
        ));
        // Comments by others on the self-authored SRs are
        // findings: the comment check is still owed.
        source.comments = vec![
            (21, vec![comment(1, "bob", "please rebase")]),
            (23, vec![comment(2, "carol", "looks good")]),
        ];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        let mut new: Vec<(&str, &str)> = report
            .new_escalations
            .iter()
            .map(|escalation| (escalation.kind.as_str(), escalation.reference.as_str()))
            .collect();
        new.sort();
        assert_eq!(
            new,
            [
                ("comment", "obs:21"),
                ("comment", "obs:23"),
                ("incoming", "obs:22"),
            ],
            "{report:?}"
        );
        let mut kept: Vec<(&str, &str)> = queue
            .incoming_poll_state()
            .escalations
            .iter()
            .map(|escalation| (escalation.kind.as_str(), escalation.reference.as_str()))
            .collect();
        kept.sort();
        assert_eq!(
            kept,
            [
                ("comment", "obs:14"),
                ("comment", "obs:21"),
                ("comment", "obs:23"),
                ("incoming", "obs:22"),
                ("own-declined", "obs:15"),
            ],
            "{:?}",
            queue.incoming_poll_state()
        );
    }

    #[test]
    fn obs_bucket_absence_purges_bucket_rows_only() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        {
            let state = queue.incoming_poll_state_mut();
            state.escalations = vec![
                stored_obs("k-declined", "own-declined", 31, "alice"),
                stored_obs("k-incoming", "incoming", 32, "bob"),
                stored_obs("k-review", "review-requested", 33, "bob"),
                stored_obs("k-comment", "comment", 34, "bob"),
                stored_obs("k-note", "notification", 35, "bob"),
            ];
        }
        // No bucket lists any stored request: the bucket
        // rows are decided and purge; comment and
        // notification findings purge on their terminal
        // state change, not bucket absence.
        let source = FakeSource::new(buckets(Vec::new(), Vec::new(), Vec::new()));
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        let kept: Vec<(&str, &str)> = queue
            .incoming_poll_state()
            .escalations
            .iter()
            .map(|escalation| (escalation.kind.as_str(), escalation.reference.as_str()))
            .collect();
        assert_eq!(
            kept,
            [("comment", "obs:34"), ("notification", "obs:35")],
            "{:?}",
            queue.incoming_poll_state()
        );
    }

    #[test]
    fn obs_terminal_notification_purges_own_declined() {
        let _ = crate::error::take_auth_rejection();
        // Accepted/superseded/revoked purge every stored
        // finding for the request, own-declined included,
        // even when the bucket still lists it declined.
        for terminal in ["accepted", "superseded", "revoked"] {
            let (_path, mut queue, _http) = open_queue();
            {
                let state = queue.incoming_poll_state_mut();
                state.escalations = vec![
                    stored_obs("k-declined", "own-declined", 41, "alice"),
                    stored_obs("k-incoming", "incoming", 41, "bob"),
                    stored_obs("k-comment", "comment", 41, "bob"),
                    stored_obs("k-note", "notification", 41, "bob"),
                ];
                // The terminal notification itself was
                // already seen in an earlier poll: the
                // purge still runs.
                state.seen_keys = vec![
                    "https://api.opensuse.org|bucket:own-declined:41:declined:2026-12-30T09:00:00"
                        .to_string(),
                    "https://api.opensuse.org|notification:99".to_string(),
                ];
            }
            let mut source = FakeSource::new(buckets(
                vec![request(41, "alice", "declined", "carol")],
                Vec::new(),
                Vec::new(),
            ));
            let mut note = notification(99, "request_statechange", "carol", Some(41));
            note.state = Some(terminal.to_string());
            source.notifications = vec![note];
            let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
            assert!(report.new_escalations.is_empty(), "{terminal}: {report:?}");
            assert!(
                queue.incoming_poll_state().escalations.is_empty(),
                "{terminal} purges all: {:?}",
                queue.incoming_poll_state()
            );
        }
        // A decline supersedes the incoming row but the
        // own-declined finding is the one that stays.
        let (_path, mut queue, _http) = open_queue();
        {
            let state = queue.incoming_poll_state_mut();
            state.escalations = vec![
                stored_obs("k-declined", "own-declined", 41, "alice"),
                stored_obs("k-incoming", "incoming", 41, "bob"),
                stored_obs("k-comment", "comment", 41, "bob"),
            ];
            state.seen_keys = vec![
                "https://api.opensuse.org|bucket:own-declined:41:declined:2026-12-30T09:00:00"
                    .to_string(),
                decline_identity(
                    "https://api.opensuse.org",
                    41,
                    "carol",
                    "2026-12-30T09:00:00",
                ),
            ];
        }
        let mut source = FakeSource::new(buckets(
            vec![request(41, "alice", "declined", "carol")],
            Vec::new(),
            Vec::new(),
        ));
        let mut note = notification(99, "request_statechange", "carol", Some(41));
        note.state = Some("declined".to_string());
        note.when = Some("2026-12-30T09:00:00".to_string());
        source.notifications = vec![note];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        assert!(report.new_escalations.is_empty(), "{report:?}");
        let kept: Vec<&str> = queue
            .incoming_poll_state()
            .escalations
            .iter()
            .map(|escalation| escalation.kind.as_str())
            .collect();
        assert_eq!(
            kept,
            ["own-declined", "comment"],
            "{:?}",
            queue.incoming_poll_state()
        );
    }

    #[test]
    fn github_strengthening_relation_replaces_weaker_row_same_poll() {
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let mut github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![github_item_by(
                    GitHubQueueKind::OrgQueue,
                    "bob/widgets",
                    7,
                    "bob",
                )],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let poll = |queue: &mut Queue, github: &FakeGitHub, now: u64| {
            let arm = GitHubIncomingArm {
                host: "github.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: github,
            };
            poll_incoming_on(queue, &live(), &[], &[arm], now).expect("poll runs")
        };
        let report = poll(&mut queue, &github, 1_700_000_000);
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(queue.incoming_poll_state().escalations.len(), 1);
        // The relation strengthens to assigned: the stronger
        // row escalates and the weaker stored row is gone
        // in the same poll, so the item lists once.
        github.read.items = vec![github_item_by(
            GitHubQueueKind::Assigned,
            "bob/widgets",
            7,
            "bob",
        )];
        let report = poll(&mut queue, &github, 1_700_000_600);
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(report.new_escalations[0].kind, "github-assigned");
        let escalations = &queue.incoming_poll_state().escalations;
        assert_eq!(escalations.len(), 1, "{escalations:?}");
        assert_eq!(escalations[0].kind, "github-assigned");
        assert_eq!(escalations[0].reference, "github:bob/widgets#7");
        // A repeat poll at the same strength escalates
        // nothing and still lists the item once.
        let report = poll(&mut queue, &github, 1_700_001_200);
        assert!(report.new_escalations.is_empty(), "{report:?}");
        assert_eq!(queue.incoming_poll_state().escalations.len(), 1);
    }

    fn stored_escalation(key: &str, first_seen_unix: u64, notified: bool) -> IncomingEscalation {
        IncomingEscalation {
            key: key.to_string(),
            instance: "default".to_string(),
            instance_url: "https://api.opensuse.org".to_string(),
            kind: "incoming".to_string(),
            request_id: Some(31),
            reference: "obs:31".to_string(),
            title: "t".to_string(),
            author: "bob".to_string(),
            summary: "s".to_string(),
            proposed_action: "a".to_string(),
            first_seen_unix,
            external_url: None,
            notified,
            evidence: Vec::new(),
        }
    }

    fn stored_github(key: &str, kind: &str, reference: &str, author: &str) -> IncomingEscalation {
        let mut escalation = stored_escalation(key, 100, true);
        escalation.instance = "github.com".to_string();
        escalation.instance_url = "https://github.com".to_string();
        escalation.kind = kind.to_string();
        escalation.reference = reference.to_string();
        escalation.author = author.to_string();
        escalation.request_id = None;
        escalation
    }

    fn stored_obs(key: &str, kind: &str, request_id: u64, author: &str) -> IncomingEscalation {
        let mut escalation = stored_escalation(key, 100, true);
        escalation.kind = kind.to_string();
        escalation.request_id = Some(request_id);
        escalation.reference = format!("obs:{request_id}");
        escalation.author = author.to_string();
        escalation
    }

    #[test]
    fn canonical_migration_dedupes_escalations_keeping_earliest_notified() {
        // Duplicates recorded under a respelled instance URL
        // collapse to one row under the canonical key: the
        // earliest copy, notified if any copy was, so the
        // duplicate neither lists twice nor notifies again.
        let mut later = stored_escalation(
            "https://API.OpenSUSE.org:443/|bucket:incoming:31:new:2026-12-30T09:00:00",
            200,
            false,
        );
        later.instance_url = "https://API.OpenSUSE.org:443/".to_string();
        let earlier = stored_escalation(
            "https://api.opensuse.org|bucket:incoming:31:new:2026-12-30T09:00:00",
            100,
            true,
        );
        let mut state = IncomingPollState {
            escalations: vec![later, earlier],
            seen_keys: vec![
                "https://API.OpenSUSE.org:443/|bucket:incoming:31:new:2026-12-30T09:00:00"
                    .to_string(),
                "https://api.opensuse.org|bucket:incoming:31:new:2026-12-30T09:00:00".to_string(),
            ],
            ..Default::default()
        };
        canonicalize_stored_state(&mut state);
        assert_eq!(state.escalations.len(), 1, "{state:?}");
        assert_eq!(state.escalations[0].first_seen_unix, 100);
        assert!(state.escalations[0].notified);
        assert_eq!(
            state.escalations[0].key,
            "https://api.opensuse.org|bucket:incoming:31:new:2026-12-30T09:00:00"
        );
        assert_eq!(state.seen_keys.len(), 1, "{state:?}");
    }

    #[test]
    fn retention_never_drops_a_seen_key_a_retained_escalation_holds() {
        // Retention dropping the older of two escalations
        // sharing a key keeps the shared seen key while the
        // retained copy stands, so it cannot re-escalate.
        let mut state = IncomingPollState::default();
        for index in 0..MAX_RETAINED_ESCALATIONS {
            let key = if index == 0 || index == MAX_RETAINED_ESCALATIONS - 1 {
                "shared".to_string()
            } else {
                format!("key-{index}")
            };
            if !state.seen_keys.contains(&key) {
                state.seen_keys.push(key.clone());
            }
            state
                .escalations
                .push(stored_escalation(&key, index as u64, true));
        }
        state.record(stored_escalation("new", 9_999, false));
        assert_eq!(state.escalations.len(), MAX_RETAINED_ESCALATIONS);
        assert!(state.seen("shared"), "{:?}", state.seen_keys.len());
        assert!(state.seen("new"));
        // The seen-key cap likewise never drains a retained
        // escalation's key.
        let mut state = IncomingPollState {
            escalations: vec![stored_escalation("kept", 1, true)],
            seen_keys: std::iter::once("kept".to_string())
                .chain((0..MAX_SEEN_KEYS - 1).map(|index| format!("seen-{index}")))
                .collect(),
            ..Default::default()
        };
        state.mark_seen("fresh".to_string());
        assert_eq!(state.seen_keys.len(), MAX_SEEN_KEYS);
        assert!(state.seen("kept"));
        assert!(state.seen("fresh"));
        assert!(!state.seen("seen-0"));
    }

    #[test]
    fn github_truncated_warning_distinguishes_cap_from_window() {
        use crate::sources::github::{GitHubQueueRead, GitHubQueueTruncation};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: Vec::new(),
                present: Vec::new(),
                truncated: vec![
                    (
                        "is:open assignee:alice -author:alice".to_string(),
                        GitHubQueueTruncation::UnseenCap,
                    ),
                    (
                        "is:open org:geckonia -author:alice".to_string(),
                        GitHubQueueTruncation::SearchWindow,
                    ),
                    (
                        "is:pr is:open review-requested:alice -author:alice".to_string(),
                        GitHubQueueTruncation::Incomplete,
                    ),
                ],
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: vec!["geckonia".to_string()],
            repos: Vec::new(),
            source: &github,
        };
        poll_incoming_on(&mut queue, &live(), &[], &[arm], 1_700_000_000).expect("poll runs");
        let warnings = &queue.incoming_poll_state().warnings;
        let cap = warnings
            .iter()
            .find(|w| w.contains("is:open assignee:alice -author:alice"))
            .expect("cap warning");
        assert!(cap.contains("later polls"), "{cap}");
        let window = warnings
            .iter()
            .find(|w| w.contains("is:open org:geckonia -author:alice"))
            .expect("window warning");
        assert!(window.contains("search window"), "{window}");
        assert!(!window.contains("escalate on later polls"), "{window}");
        let incomplete = warnings
            .iter()
            .find(|w| w.contains("is:pr is:open review-requested:alice -author:alice"))
            .expect("incomplete warning");
        assert!(
            !incomplete.contains("escalate on later polls"),
            "{incomplete}"
        );
    }

    #[test]
    fn github_truncated_warnings_collapse_by_reason() {
        use crate::sources::github::{GitHubQueueRead, GitHubQueueTruncation};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        // Three queries truncating at the unseen cap are
        // one banner line; the window reason stays its own.
        let github = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: Vec::new(),
                present: Vec::new(),
                truncated: vec![
                    (
                        "is:open org:one -author:alice".to_string(),
                        GitHubQueueTruncation::UnseenCap,
                    ),
                    (
                        "is:open org:two -author:alice".to_string(),
                        GitHubQueueTruncation::UnseenCap,
                    ),
                    (
                        "is:open repo:owner/widgets -author:alice".to_string(),
                        GitHubQueueTruncation::UnseenCap,
                    ),
                    (
                        "is:open assignee:alice -author:alice".to_string(),
                        GitHubQueueTruncation::SearchWindow,
                    ),
                ],
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let arm = GitHubIncomingArm {
            host: "github.com".to_string(),
            has_token: true,
            orgs: Vec::new(),
            repos: Vec::new(),
            source: &github,
        };
        poll_incoming_on(&mut queue, &live(), &[], &[arm], 1_700_000_000).expect("poll runs");
        let warnings = &queue.incoming_poll_state().warnings;
        let truncated: Vec<_> = warnings
            .iter()
            .filter(|w| w.contains("search truncated"))
            .collect();
        assert_eq!(truncated.len(), 2, "{warnings:?}");
        assert!(
            truncated[0].contains("truncated (3 queries: is:open org:one"),
            "{}",
            truncated[0]
        );
        assert!(truncated[0].contains("(+1 more)"), "{}", truncated[0]);
        assert!(truncated[1].contains("search window"), "{}", truncated[1]);
    }

    #[test]
    fn base_github_queue_scope_without_default_host_banners() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, http) = open_queue();
        let config = Config {
            github_queue_orgs: vec!["geckonia".to_string()],
            ..Config::default()
        };
        let scan = InstanceScan {
            instances: Vec::new(),
            unscannable: Vec::new(),
        };
        poll_incoming_scanned(
            &*http,
            &mut queue,
            &live(),
            &config,
            &[],
            Ok(scan),
            1_700_000_000,
        )
        .expect("poll runs");
        let warnings = &queue.incoming_poll_state().warnings;
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("names the default host")),
            "{warnings:?}"
        );
    }

    #[test]
    fn github_rate_limit_pauses_that_host_only_and_names_the_bound() {
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let limited = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: Vec::new(),
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: true,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let same_host = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![github_item_by(
                    GitHubQueueKind::Assigned,
                    "bob/widgets",
                    3,
                    "bob",
                )],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let other_host = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![github_item_by(
                    GitHubQueueKind::Assigned,
                    "bob/gadgets",
                    4,
                    "bob",
                )],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let arms = [
            GitHubIncomingArm {
                host: "github.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: &limited,
            },
            GitHubIncomingArm {
                host: "github.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: &same_host,
            },
            GitHubIncomingArm {
                host: "ghe.example.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: &other_host,
            },
        ];
        let report =
            poll_incoming_on(&mut queue, &live(), &[], &arms, 1_700_000_000).expect("poll runs");
        assert!(!report.auth_failed, "{report:?}");
        // The other host still polls and escalates; the same
        // host is not presented against the exhausted quota.
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        assert_eq!(*same_host.calls.borrow(), 0);
        assert_eq!(*other_host.calls.borrow(), 1);
        let warnings = &queue.incoming_poll_state().warnings;
        assert!(
            warnings.iter().any(|w| w.contains("rate limit")),
            "{warnings:?}"
        );
        assert!(
            !warnings
                .iter()
                .any(|w| w.contains("credential was rejected")),
            "{warnings:?}"
        );
    }

    #[test]
    fn github_forbidden_pauses_that_host_only_and_names_the_bound() {
        use crate::sources::github::{GitHubQueueKind, GitHubQueueRead};
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let forbidden = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: Vec::new(),
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: true,
            calls: RefCell::new(0),
        };
        let other_host = FakeGitHub {
            read: GitHubQueueRead {
                login: "alice".to_string(),
                items: vec![github_item_by(
                    GitHubQueueKind::Assigned,
                    "bob/gadgets",
                    4,
                    "bob",
                )],
                present: Vec::new(),
                truncated: Vec::new(),
                failures: Vec::new(),
            },
            auth_fails: false,
            rate_limited: false,
            forbidden: false,
            calls: RefCell::new(0),
        };
        let arms = [
            GitHubIncomingArm {
                host: "github.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: &forbidden,
            },
            GitHubIncomingArm {
                host: "ghe.example.com".to_string(),
                has_token: true,
                orgs: Vec::new(),
                repos: Vec::new(),
                source: &other_host,
            },
        ];
        let report =
            poll_incoming_on(&mut queue, &live(), &[], &arms, 1_700_000_000).expect("poll runs");
        assert!(!report.auth_failed, "{report:?}");
        assert_eq!(report.new_escalations.len(), 1, "{report:?}");
        let warnings = &queue.incoming_poll_state().warnings;
        assert!(
            warnings.iter().any(|w| w.contains("forbade the read")),
            "{warnings:?}"
        );
        assert!(
            !warnings
                .iter()
                .any(|w| w.contains("credential was rejected")),
            "{warnings:?}"
        );
    }

    #[test]
    fn incoming_rows_obey_day_and_activity_filters() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, _http) = open_queue();
        let source = FakeSource::new(buckets(
            Vec::new(),
            vec![request(51, "bob", "new", "bob")],
            Vec::new(),
        ));
        // 1_700_000_000 is 2023-11-14 UTC.
        poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        let snapshot = crate::api::QueueSnapshot::from_queue_at(&queue, 1_700_000_000);
        let config = Config::default();
        let incoming_rows = |query: &crate::api::ListQuery| {
            crate::api::dashboard_rows(&snapshot, &config, query, 1_700_000_000)
                .iter()
                .filter(|row| row.queue == "incoming")
                .count()
        };
        assert_eq!(incoming_rows(&crate::api::ListQuery::default()), 1);
        let same_day = crate::api::ListQuery {
            day: Some(1_699_920_000),
            ..Default::default()
        };
        assert_eq!(incoming_rows(&same_day), 1);
        let other_day = crate::api::ListQuery {
            day: Some(1_699_920_000 - 86_400),
            ..Default::default()
        };
        assert_eq!(incoming_rows(&other_day), 0);
        let activity = crate::api::ListQuery {
            activity: Some("reviewed".to_string()),
            ..Default::default()
        };
        assert_eq!(incoming_rows(&activity), 0);
    }

    #[test]
    fn configured_unscannable_instance_banners_synthesized_default_does_not() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, http) = open_queue();
        // A configured instance that cannot scan is unwatched
        // and banners by alias; the synthesized default of
        // the forge nobody configured stays silent.
        let scan = InstanceScan {
            instances: Vec::new(),
            unscannable: vec![
                UnscannableInstance::new(
                    "staging",
                    "https://api.example.org",
                    None,
                    "no OBS credentials and no Gitea token configured for this instance",
                ),
                UnscannableInstance::new(
                    "default",
                    "https://src.opensuse.org",
                    Some(ForgeKind::Gitea),
                    "Gitea default (https://src.opensuse.org): no OBS credentials and no Gitea token configured for this instance",
                ),
            ],
        };
        let report = poll_incoming_scanned(
            &*http,
            &mut queue,
            &live(),
            &Config::default(),
            &[],
            Ok(scan),
            1_700_000_000,
        )
        .expect("poll runs");
        let warnings = &queue.incoming_poll_state().warnings;
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("OBS incoming queue (staging) is not watched")),
            "{warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.contains("Gitea default")),
            "synthesized default bannered: {warnings:?}"
        );
        assert!(
            report
                .arms_skipped
                .iter()
                .any(|(alias, _)| alias == "staging"),
            "{report:?}"
        );
    }

    #[test]
    fn pending_checks_for_removed_instance_prune_live_ones_stay() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, http) = open_queue();
        queue.incoming_poll_state_mut().pending_comment_checks = vec![
            PendingCommentCheck {
                instance: "gone".to_string(),
                instance_url: "https://api.gone.example".to_string(),
                request_id: 1,
                attempts: 0,
            },
            PendingCommentCheck {
                instance: "staging".to_string(),
                instance_url: "https://api.example.org".to_string(),
                request_id: 2,
                attempts: 0,
            },
        ];
        let scan = InstanceScan {
            instances: Vec::new(),
            unscannable: vec![UnscannableInstance::new(
                "staging",
                "https://api.example.org",
                None,
                "no OBS credentials and no Gitea token configured for this instance",
            )],
        };
        poll_incoming_scanned(
            &*http,
            &mut queue,
            &live(),
            &Config::default(),
            &[],
            Ok(scan),
            1_700_000_000,
        )
        .expect("poll runs");
        let pending = &queue.incoming_poll_state().pending_comment_checks;
        assert_eq!(pending.len(), 1, "{pending:?}");
        assert_eq!(pending[0].instance, "staging");
    }

    #[test]
    fn enumerate_failure_stamps_warning_instead_of_stale_empty() {
        let _ = crate::error::take_auth_rejection();
        let (_path, mut queue, http) = open_queue();
        let result = poll_incoming_scanned(
            &*http,
            &mut queue,
            &live(),
            &Config::default(),
            &[],
            Err(GeectlError::new(ErrorKind::ServerError, "boom")),
            1_700_000_000,
        );
        assert!(result.is_err());
        let state = queue.incoming_poll_state();
        assert_eq!(state.last_poll_unix, 1_700_000_000);
        assert_eq!(state.arms_scanned, 0);
        assert!(
            state
                .warnings
                .iter()
                .any(|w| w.contains("cannot enumerate geectl instances")),
            "{state:?}"
        );
    }

    #[test]
    fn trust_incoming_audit_attaches_evidence_human_does_not() {
        let (_path, mut queue, _http) = open_queue();
        let escalation = |key: &str| IncomingEscalation {
            key: key.to_string(),
            instance: "default".to_string(),
            instance_url: "https://api.opensuse.org".to_string(),
            kind: "incoming".to_string(),
            request_id: Some(7),
            reference: "obs:7".to_string(),
            title: "Update foo".to_string(),
            author: "alice".to_string(),
            summary: "incoming request".to_string(),
            proposed_action: "review it".to_string(),
            first_seen_unix: 1,
            external_url: None,
            notified: false,
            evidence: Vec::new(),
        };
        let mut budget = 10;
        let mut report = IncomingPollReport::default();
        record_escalation(&mut queue, escalation("human"), &mut budget, &mut report);
        assert!(report.new_escalations[0].evidence.is_empty());
        let trust = crate::config::TrustSettings {
            incoming: crate::config::TrustMode::Audit,
            ..Default::default()
        };
        queue.set_trust(trust);
        record_escalation(&mut queue, escalation("audit"), &mut budget, &mut report);
        let evidence = &report.new_escalations[1].evidence;
        assert!(
            evidence.iter().any(|line| line.contains("escalate-only")),
            "audit evidence names the authority basis: {evidence:?}"
        );
        assert!(evidence.iter().any(|line| line.contains("alice")));

        // Every constructor attaches it, not only the GitHub
        // record_escalation path: bucket, comment, and
        // notification findings all carry audit evidence.
        let (_path, mut queue, _http) = open_queue();
        queue.set_trust(crate::config::TrustSettings {
            incoming: crate::config::TrustMode::Audit,
            ..Default::default()
        });
        let mut source = FakeSource::new(buckets(
            Vec::new(),
            vec![request(41, "bob", "new", "bob")],
            Vec::new(),
        ));
        source.comments = vec![(41, vec![comment(9, "carol", "please fix")])];
        source.notifications = vec![notification(10, "request_statechange", "dave", Some(42))];
        let report = poll_obs(&mut queue, &[arm(&source)], 1_700_000_000).expect("poll runs");
        let kinds: Vec<&str> = report
            .new_escalations
            .iter()
            .map(|escalation| escalation.kind.as_str())
            .collect();
        assert_eq!(
            kinds,
            vec!["incoming", "comment", "notification"],
            "{report:?}"
        );
        for escalation in &report.new_escalations {
            assert!(
                escalation
                    .evidence
                    .iter()
                    .any(|line| line.contains("escalate-only")),
                "{} carries audit evidence: {:?}",
                escalation.kind,
                escalation.evidence
            );
        }
    }
}
