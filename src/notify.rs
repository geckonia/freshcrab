//! Notification hooks (Discord and Slack webhooks) for items
//! needing human attention: an item landing in the human review
//! queue, a self-owned submission's cooldown expiring, a
//! hotfix-priority arrival, an item becoming blocked or
//! escalated (including incoming-poll findings), a hygiene entry
//! qualifying for removal, and a stably unclassifiable unknown
//! item needing review.
//! Informational only, with item handle and state, and
//! a forge link when one can be built; approval stays on the
//! forge. Webhook URLs come from environment variables, one
//! per channel; no URL means no notifications there. Only
//! `https://` URLs are accepted and sends never follow
//! redirects.
//!
//! Events are recorded by `notify` and sent by `flush` after the
//! reported state is saved, so a crash or failed save sends
//! nothing; a failed save drops recorded events, while a failed
//! send re-queues separately for retry. Notification failure
//! never fails the run. Dedup is by (event, item) per process,
//! discriminated by fingerprint/reason, cooldown deadline or
//! verdict time, with canonicalized instance URL and link in the
//! key so a rebind re-notifies but a respelling does not. Failed
//! sends retry with bounded exponential backoff; dedup sets are
//! digest-keyed under a FIFO cap. In dry-run, flush notes the
//! would-send and sends nothing.

use crate::dry_run::DryRun;
use crate::http::{HttpClient, UreqClient, scrub_webhook_url};
use crate::queue::{QueueEntry, UnknownItemRecord};
use crate::review_queue::ReviewRecord;
use crate::sources::ForgeKind;
use crate::url::{canonical_url, is_http_base, strip_api_suffix, url_host};
use geectl::auth::same_api_url;
use geectl::obs::OBS_API_BASE;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The Discord webhook URL env var. Empty is unset, like
/// `FRESHCRAB_DRY_RUN`.
pub const DISCORD_WEBHOOK_URL_ENV: &str = "FRESHCRAB_DISCORD_WEBHOOK_URL";
/// The Slack webhook URL env var. Empty is unset, like
/// `FRESHCRAB_DRY_RUN`.
pub const SLACK_WEBHOOK_URL_ENV: &str = "FRESHCRAB_SLACK_WEBHOOK_URL";

/// The web UI of the default OBS instance: the request and package
/// links point here. Only the default instance's API base maps to a
/// known web UI.
const OBS_WEB_BASE: &str = "https://build.opensuse.org";

/// Discord caps message content at 2000 characters; stay inside it
/// with room for the link line.
const MAX_MESSAGE_CHARS: usize = 1900;

/// One notified item: the handle, the human-readable context, and
/// the link to the submission on the forge, when one can be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyItem {
    /// The instance the item lives on (the geectl config alias, or
    /// `default`); `default` for updater entries, which carry no
    /// instance.
    pub instance: String,
    /// The instance's API base URL, as stored on the record; empty
    /// for updater entries, which carry no instance. Part of the
    /// dedup key, so the same reference on two different instances
    /// notifies twice instead of the second notify being suppressed.
    pub instance_url: String,
    /// The handle: `obs:<id>` / `gitea:<owner>/<repo>#<number>` /
    /// `github:<owner>/<repo>#<number>` /
    /// `gitlab:<project-path>!<iid>` for review records, the package
    /// name for updater entries.
    pub reference: String,
    pub title: String,
    pub author: String,
    /// The link to the submission on the forge, when one can be
    /// built from the handle and the instance.
    pub url: Option<String>,
    /// The link to this item's page in the web UI.
    /// Set by the `Notifier` at notify time from the configured base
    /// plus `ui_path`; `None` means no UI line in the notification.
    /// Never part of the dedup key.
    pub ui_url: Option<String>,
    /// The item-page path (`/item?kind=...`), set at construction
    /// from the record or entry; `None` for items with no item page
    /// (hygiene candidates, the LLM-outage items).
    ui_path: Option<String>,
}

impl NotifyItem {
    /// The item for a review record: the handle, title, author, and
    /// the submission link from the record's reference, instance
    /// label, and instance URL.
    pub fn from_record(record: &ReviewRecord) -> Self {
        NotifyItem {
            instance: record.instance.clone(),
            instance_url: record.instance_url.clone(),
            reference: record.reference.clone(),
            title: record.title.clone(),
            author: record.author.clone(),
            url: submission_url(&record.reference, &record.instance, &record.instance_url),
            ui_url: None,
            ui_path: Some(item_page_path_review(&record.reference, &record.instance)),
        }
    }

    /// The item for an updater entry: the package is the handle
    /// (there is no submission yet), and the link is the blocking
    /// submit request when the entry carries one, else the package
    /// page on the forge.
    pub fn for_package(entry: &QueueEntry) -> Self {
        let url = entry
            .sr_id
            .as_deref()
            .and_then(|sr_id| {
                // A filed handle is backend-neutral (`obs:<id>` /
                // `gitea:<owner>/<repo>#<number>`); a legacy bare id
                // is an OBS request. Route both through the shared
                // link builder so a filed Leap update links its
                // request instead of falling back to the package
                // page; a Gitea handle has no derivable host here
                // (the entry carries no instance URL), so it falls
                // through to the package page below.
                submission_url(sr_id, "", "").or_else(|| {
                    (!sr_id.is_empty() && sr_id.chars().all(|c| c.is_ascii_digit()))
                        .then(|| format!("{OBS_WEB_BASE}/request/show/{sr_id}"))
                })
            })
            .or_else(|| obs_package_url(&entry.target.obs_project(), &entry.package));
        NotifyItem {
            instance: "default".to_string(),
            instance_url: String::new(),
            reference: entry.package.clone(),
            title: String::new(),
            author: String::new(),
            url,
            ui_url: None,
            ui_path: Some(item_page_path_updater(&entry.package, &entry.instance)),
        }
    }
}

/// The item-page path for one kind (`/item?kind=<kind>&<key>=<value>`),
/// the URL the UI link line points at. The
/// instance is omitted when empty, so a legacy record with no
/// instance still resolves by the key alone. Values are encoded
/// with the dashboard's encoder (`crate::api::encode_query_value`).
/// The one empty-instance rule: the review and updater builders
/// both read it, so a change to the rule lands once.
fn item_page_path(kind: &str, key: &str, value: &str, instance: &str) -> String {
    if instance.is_empty() {
        format!(
            "/item?kind={kind}&{key}={}",
            crate::api::encode_query_value(value)
        )
    } else {
        format!(
            "/item?kind={kind}&{key}={}&instance={}",
            crate::api::encode_query_value(value),
            crate::api::encode_query_value(instance)
        )
    }
}

/// The item-page path for a review record (`/item?kind=review&ref=...`).
fn item_page_path_review(reference: &str, instance: &str) -> String {
    item_page_path("review", "ref", reference, instance)
}

/// The item-page path for an updater entry (`/item?kind=updater&package=...`).
fn item_page_path_updater(package: &str, instance: &str) -> String {
    item_page_path("updater", "package", package, instance)
}

/// The link to the submission on the forge, from the handle and the
/// instance's API base. OBS request ids link to the web UI of the
/// default OBS instance only (`api.opensuse.org` maps to
/// `build.opensuse.org`); a non-default OBS instance has no
/// derivable web UI, so it links nothing — the handle still
/// identifies the submission. Gitea references link to
/// `{host}/{owner}/{repo}/pulls/{number}`; the instance URL is the
/// Gitea host (geectl's `DEFAULT_GITEA_URL`). An unparsable handle
/// links nothing. A legacy record with no instance URL is from the
/// default instance (the queue watched only it before the URL was
/// stored), so it links like the default. The default-instance
/// comparison is by instance (`same_api_url`), so a trailing slash
/// or a default port on the stored base still matches.
/// GitHub references link to `{web}/{owner}/{repo}/pull/{number}`
/// and GitLab references to `{web}/{project}/-/merge_requests/{iid}`;
/// the web base comes from the instance URL when one is stored (an
/// API base loses its `/api/v3` or `/api/v4` suffix; the cloud
/// GitHub API host maps to the cloud web host), else from the
/// instance label, which for GitHub/GitLab records is the normalized
/// host the registry polls. An empty or `default` label names the
/// cloud host, like the legacy rule above. A Jira issue links to
/// its browse page on the Jira base, and a Redmine issue to its
/// issue page on the Redmine base: the stored instance URL when
/// one is present, else the instance label when it names a host.
/// Parse an owner/repo `#number` reference into the validated
/// (repo, number) pair, or None. The one owner/repo validation
/// the Gitea and GitHub `submission_url` arms both read, so a
/// segment rule change lands once; each arm keeps only its
/// web-base resolution and final path.
fn parse_owner_repo_pull(reference: &str) -> Option<(String, String)> {
    let (repo, number) = reference.rsplit_once('#')?;
    let repo = repo.trim_matches('/');
    if repo.is_empty() || number.is_empty() || !number.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    // The repo is two path segments built straight into the link
    // line: a space, `?`, `#`, or newline in it would yield a
    // malformed URL (or an injected line) appended raw. Only the
    // characters an owner/repo name can carry link; anything else
    // links nothing.
    let mut segments = repo.split('/');
    let owner = segments.next().unwrap_or_default();
    let name = segments.next().unwrap_or_default();
    if segments.next().is_some() || !is_url_path_segment(owner) || !is_url_path_segment(name) {
        return None;
    }
    Some((repo.to_string(), number.to_string()))
}

pub fn submission_url(reference: &str, instance: &str, instance_url: &str) -> Option<String> {
    if let Some(id) = ForgeKind::Obs.strip_handle_prefix(reference) {
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if instance_url.is_empty() || same_api_url(instance_url, OBS_API_BASE).unwrap_or(false) {
            return Some(format!("{OBS_WEB_BASE}/request/show/{id}"));
        }
        return None;
    }
    if let Some(rest) = ForgeKind::Gitea.strip_handle_prefix(reference) {
        let (repo, number) = parse_owner_repo_pull(rest)?;
        if instance_url.is_empty() {
            return None;
        }
        let host = instance_url.trim_end_matches('/');
        if !is_http_base(host) {
            return None;
        }
        return Some(format!("{host}/{repo}/pulls/{number}"));
    }
    if let Some(rest) = ForgeKind::GitHub.strip_handle_prefix(reference) {
        let (repo, number) = parse_owner_repo_pull(rest)?;
        let web = forge_web_base(
            instance_url,
            instance,
            "/api/v3",
            "api.github.com",
            "https://github.com",
        )?;
        return Some(format!("{web}/{repo}/pull/{number}"));
    }
    if let Some(rest) = ForgeKind::GitLab.strip_handle_prefix(reference) {
        let (project, iid) = rest.rsplit_once('!')?;
        if project.is_empty() || iid.is_empty() || !iid.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        // The project path is one or more path segments (a group
        // path nests); every segment must be a safe path
        // segment, like the Gitea owner/repo check above.
        if !project.split('/').all(is_url_path_segment) {
            return None;
        }
        let web = forge_web_base(instance_url, instance, "/api/v4", "", "https://gitlab.com")?;
        return Some(format!("{web}/{project}/-/merge_requests/{iid}"));
    }
    if let Some(key) = ForgeKind::Jira.strip_handle_prefix(reference) {
        // The key is one path segment, `<PROJECT>-<digits>`: the
        // project key names the project, the digits the issue
        // number. Anything else links nothing — a malformed key
        // must never produce a browse link to a wrong issue.
        let (project, number) = key.split_once('-')?;
        if project.is_empty()
            || !project
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            || !project.chars().all(|c| c.is_ascii_alphanumeric())
            || number.is_empty()
            || !number.chars().all(|c| c.is_ascii_digit())
            || !is_url_path_segment(key)
        {
            return None;
        }
        // The Jira base is the site root, not an API base: the
        // stored instance URL when one is present, else the
        // instance label when it names a host. The default label
        // is the forge name, not a host, so it links nothing.
        let web = if !instance_url.is_empty() {
            let base = instance_url.trim_end_matches('/');
            if !is_http_base(base) {
                return None;
            }
            base.to_string()
        } else if !instance.is_empty() && instance != "default" && instance.contains('.') {
            let base = format!("https://{instance}");
            if !is_http_base(&base) {
                return None;
            }
            base
        } else {
            return None;
        };
        return Some(format!("{web}/browse/{key}"));
    }
    if let Some(id) = ForgeKind::Redmine.strip_handle_prefix(reference) {
        // The id is digits only: anything else links nothing — a
        // malformed id must never produce a link to a wrong
        // issue.
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        // The Redmine base is the site root: the stored instance
        // URL when one is present, else the instance label when
        // it names a host. The default label is the forge name,
        // not a host, so it links nothing.
        let web = if !instance_url.is_empty() {
            let base = instance_url.trim_end_matches('/');
            if !is_http_base(base) {
                return None;
            }
            base.to_string()
        } else if !instance.is_empty() && instance != "default" && instance.contains('.') {
            let base = format!("https://{instance}");
            if !is_http_base(&base) {
                return None;
            }
            base
        } else {
            return None;
        };
        return Some(format!("{web}/issues/{id}"));
    }
    None
}

/// The forge page for one incoming escalation: the exact
/// URL the read carried when it is a plain https page on
/// the escalation's own host (a GitHub issue links its
/// issue page, not a derived `/pull/` redirect), else the
/// page derived from the reference. `None` when neither
/// names a page — an `obs-notification:` reference, or an
/// OBS instance whose web base is unknown — and the row
/// then renders no link rather than a wrong item page. A
/// stored URL off the escalation's host, or with a scheme
/// other than https, never links: the store is not a
/// trusted link source.
pub fn incoming_external_url(
    reference: &str,
    instance: &str,
    instance_url: &str,
    stored: Option<&str>,
) -> Option<String> {
    if let Some(url) = stored {
        // Host and port normalize the same way on both
        // sides through `canonical_url`: a non-default port
        // is part of the identity (a GHE label keeps its
        // port), while the default https port and host
        // case fold away. The instance must be a bare
        // hostport — a path, userinfo, or query in the
        // label names no host and links nothing stored.
        let instance_base = format!("https://{instance}");
        let same_host = !instance.is_empty()
            && !instance.chars().any(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '@' | '"' | '<' | '>')
            })
            && is_http_base(&instance_base)
            && url_host(&canonical_url(url)) == url_host(&canonical_url(&instance_base));
        if url.to_ascii_lowercase().starts_with("https://")
            && same_host
            && is_http_base(url)
            && !url.contains(|c: char| {
                c.is_whitespace() || matches!(c, '?' | '#' | '"' | '<' | '>' | '\\')
            })
        {
            return Some(url.to_string());
        }
    }
    submission_url(reference, instance, instance_url)
}

/// The web base for a GitHub/GitLab instance: the stored instance
/// URL when one is present — an API base with its API suffix
/// stripped (`/api/v3` for GitHub, `/api/v4` for GitLab), the cloud
/// GitHub API host mapped to the cloud web host — else the instance
/// label, which for GitHub/GitLab records is the normalized host
/// the registry polls. An empty or `default` label names the cloud
/// host. Anything unparsable links nothing.
fn forge_web_base(
    instance_url: &str,
    instance: &str,
    api_suffix: &str,
    cloud_api_host: &str,
    cloud_web_base: &str,
) -> Option<String> {
    if !instance_url.is_empty() {
        let base = strip_api_suffix(instance_url, api_suffix);
        if !is_http_base(base) {
            return None;
        }
        if !cloud_api_host.is_empty() && canonical_url(base) == format!("https://{cloud_api_host}")
        {
            return Some(cloud_web_base.to_string());
        }
        return Some(base.to_string());
    }
    if instance.is_empty() || instance == "default" {
        return Some(cloud_web_base.to_string());
    }
    // The label is a host, never a path: a `/` or a `\\` in it
    // would build a base with a path, linking under a host the
    // label only pretends to name. `is_http_base` rejects a `\\`
    // outright (a backslash is a path separator to the parser:
    // WHATWG treats it as `/` in an https URL) but allows a path,
    // so the `/` check here is still load-bearing and the `\\`
    // check stays as defense-in-depth. A port in the label still links.
    if instance.contains('/') || instance.contains('\\') {
        return None;
    }
    let base = format!("https://{instance}");
    if !is_http_base(&base) {
        return None;
    }
    Some(base)
}

/// The package page on the default OBS web UI. The project and
/// package are built straight into the link line: a space, `?`,
/// `#`, or newline in either would yield a malformed URL appended
/// raw, so an unparsable pair links nothing.
fn obs_package_url(project: &str, package: &str) -> Option<String> {
    if is_url_path_segment(project) && is_url_path_segment(package) {
        Some(format!("{OBS_WEB_BASE}/package/show/{project}/{package}"))
    } else {
        None
    }
}

/// True when `text` is a safe URL path segment: ASCII letters,
/// digits, and `-_.+:` — the characters an OBS project/package or
/// a Gitea owner/repo name can carry. (`:` is a legal path
/// character; OBS projects use it as a separator.) Anything else
/// (a space, `?`, `#`, a newline) would break the link line the
/// segment is built into, so it links nothing instead.
fn is_url_path_segment(text: &str) -> bool {
    !text.is_empty()
        && text != "."
        && text != ".."
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | ':'))
}

/// One notification event: what happened, to which item. The
/// cooldown-expired event is emitted by the per-run sweep
/// (`notify_expired_cooldowns` in `review_queue`); the
/// hotfix-arrived event is emitted by the per-run sweep
/// (`notify_hotfix_arrivals` in `review_queue`) — `record_verdict`
/// only records the arrival, the sweep is what emits it. Each
/// carries a fingerprint that discriminates a re-occurrence from
/// a repeat (see `dedup_key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyEvent {
    /// A record landed in the human review queue (classification
    /// landed it in the `mid`/`human` tier — see
    /// `ReviewQueue::set_classification`). `fingerprint` is the
    /// landing time, so a re-landing after the record left the
    /// human tier notifies again while a repeat of the same
    /// landing does not.
    ReviewQueueItem {
        item: NotifyItem,
        fingerprint: String,
    },
    /// A self-owned submission's cooldown expired. `fingerprint`
    /// is the cooldown deadline, so a second period's expiry
    /// notifies again while a repeat of the same period does
    /// not (see `dedup_key`).
    CooldownExpired {
        item: NotifyItem,
        fingerprint: String,
    },
    /// A hotfix-priority item arrived. `fingerprint` is the
    /// verdict recording time plus the arrival count, so a
    /// re-FIXABLE after a PASS notifies again — even in the same
    /// second as the previous arrival — while a repeat FIXABLE
    /// does not (see `dedup_key`). Emitted by the
    /// `notify_hotfix_arrivals` sweep, not by `record_verdict`:
    /// the arrival is a persistent state (see
    /// `hotfix_arrival_notified`), so a disabled sink or a
    /// failed save defers it to the next sweep instead of
    /// dropping the transition.
    HotfixArrived {
        item: NotifyItem,
        fingerprint: String,
    },
    /// An item became blocked or escalated. `reason` is the
    /// escalation reason; `fingerprint` discriminates a
    /// re-escalation from a repeat — the classification fingerprint
    /// for review records, the handoff fingerprint for updater
    /// entries with a handoff, `None` for updater entries without
    /// one, where the reason discriminates instead. `ask` is the
    /// question the human answers and `options` the choices
    /// offered: both ride on the message, both are
    /// `None`/empty for escalations that carry no question.
    BlockedEscalated {
        item: NotifyItem,
        reason: String,
        /// True for an incoming-poll finding: its summary
        /// is forge text, not a worker escalation, so the
        /// formatter never runs worker redaction over it
        /// (a title like "no-go for release" is not an OCR
        /// verdict).
        incoming: bool,
        fingerprint: Option<String>,
        ask: Option<String>,
        options: Vec<String>,
    },
    /// A hygiene entry qualified for removal. `fingerprint` is the
    /// first-qualified time, so a re-qualification after the record
    /// was dropped (the entry stopped qualifying and qualified
    /// again) notifies again while a repeat does not. The reason is
    /// part of the dedup key (see `dedup_key`): changed evidence
    /// re-notifies.
    HygieneCandidate {
        item: NotifyItem,
        fingerprint: String,
    },
    /// A durable unknown item needs human review. `reason` is
    /// why it is unclassifiable and discriminates the dedup
    /// key: one notification per item key+reason, re-notified
    /// when the reason changes, never per cycle.
    UnknownItem { item: NotifyItem, reason: String },
}

/// The durable one-per-decision marker: the escalation
/// reason, the fingerprint of the snapshot the escalation
/// was raised on, and the choices offered, as separate fields.
/// The choices are part of the decision: the same question
/// with changed options is a new telling, so it re-notifies
/// instead of deduping against the old choices. The fields
/// carry user text, so no delimiter separates them unambiguously.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationMarker {
    pub reason: String,
    pub fingerprint: String,
    /// The choices offered with the question; empty for a
    /// reason-only escalation. Defaults on load, so markers
    /// stored before the choices joined the marker read as
    /// offering none.
    #[serde(default)]
    pub options: Vec<String>,
}

impl NotifyEvent {
    /// The review-queue-item event for a record: emitted when
    /// classification lands it in the `mid`/`human` tier.
    pub fn review_queue_item(record: &ReviewRecord) -> Self {
        // The fingerprint is the landing time: `set_classification`
        // sets `updated_at` to now before building the event, so
        // each landing keys differently. A re-landing in the same
        // second keys the same (classification landings are
        // per-run, unlike verdict arrivals, which loop within a
        // second and carry the arrival count for that reason).
        NotifyEvent::ReviewQueueItem {
            item: NotifyItem::from_record(record),
            fingerprint: record.updated_at.clone(),
        }
    }

    /// The cooldown-expired event for a record. Called by
    /// `notify_expired_cooldowns` when a self-owned submission's
    /// 24-hour cooldown expires; the fingerprint is the cooldown
    /// deadline, so a second period's expiry is a new occurrence.
    /// Returns None when the record carries no cooldown deadline:
    /// a missing deadline must never map to an empty fingerprint,
    /// or two deadline-less records would silently share one
    /// dedup key. The caller already verified the cooldown
    /// expired, so None is unreachable there — it is the fail
    /// fast for future callers.
    pub fn cooldown_expired(record: &ReviewRecord) -> Option<Self> {
        let deadline = record.cooldown_until.clone()?;
        Some(NotifyEvent::CooldownExpired {
            item: NotifyItem::from_record(record),
            fingerprint: deadline,
        })
    }

    /// The hotfix-arrived event for a record. Called by the
    /// `notify_hotfix_arrivals` sweep for a record whose latest
    /// arrival has not been notified yet; the fingerprint is the
    /// verdict recording time plus the arrival count, so a
    /// re-FIXABLE after a PASS is a new occurrence even in the
    /// same second as the previous arrival.
    pub fn hotfix_arrived(record: &ReviewRecord) -> Self {
        NotifyEvent::HotfixArrived {
            item: NotifyItem::from_record(record),
            fingerprint: format!("{}:{}", record.updated_at, record.hotfix_arrivals),
        }
    }

    /// The hotfix-arrived event for a record with an explicit
    /// fingerprint: the promotion and requeue path rebuilds the
    /// event a pending marker recorded, and the record's current
    /// `updated_at`/`hotfix_arrivals` may already name a newer
    /// arrival — the stored fingerprint is the event that is
    /// outstanding, not the latest arrival.
    pub fn hotfix_arrived_with_fingerprint(record: &ReviewRecord, fingerprint: &str) -> Self {
        NotifyEvent::HotfixArrived {
            item: NotifyItem::from_record(record),
            fingerprint: fingerprint.to_string(),
        }
    }

    /// The blocked/escalated event for a review record: the
    /// escalation reason and the fingerprint of the snapshot the
    /// escalation was raised on.
    pub fn blocked_escalated(record: &ReviewRecord, reason: &str, fingerprint: &str) -> Self {
        NotifyEvent::BlockedEscalated {
            item: NotifyItem::from_record(record),
            reason: reason.to_string(),
            incoming: false,
            fingerprint: Some(fingerprint.to_string()),
            ask: None,
            options: Vec::new(),
        }
    }

    /// The blocked/escalated event for an updater entry:
    /// the escalation reason, the ask and options from the
    /// entry's handoff when it has one, and the handoff
    /// fingerprint — a re-escalation of the same unknown keys
    /// the same, so it notifies once per decision. An entry
    /// without a handoff carries no ask, no options, and no
    /// fingerprint: the reason discriminates, as before.
    pub fn blocked_package(entry: &QueueEntry, reason: &str) -> Self {
        NotifyEvent::BlockedEscalated {
            item: NotifyItem::for_package(entry),
            reason: reason.to_string(),
            incoming: false,
            fingerprint: entry
                .handoff
                .as_ref()
                .map(|handoff| handoff.fingerprint.clone()),
            ask: entry
                .handoff
                .as_ref()
                .map(|handoff| handoff.unknown.clone()),
            options: entry
                .handoff
                .as_ref()
                .map(|handoff| handoff.options.clone())
                .unwrap_or_default(),
        }
    }

    /// The durable one-per-decision marker: the reason,
    /// fingerprint and options of a blocked/escalated event, as
    /// separate fields, `None` for every other kind. The queue
    /// stores it on the entry (`escalation_notified`) so a
    /// re-escalation of the same decision notifies nothing
    /// across daemon restarts, while a new unknown (a new
    /// fingerprint) or changed options notify again.
    pub fn escalation_marker(&self) -> Option<EscalationMarker> {
        match self {
            NotifyEvent::BlockedEscalated {
                reason,
                fingerprint,
                options,
                ..
            } => Some(EscalationMarker {
                reason: reason.clone(),
                fingerprint: fingerprint.clone().unwrap_or_default(),
                options: options.clone(),
            }),
            _ => None,
        }
    }

    /// The blocked/escalated event for an LLM-backend outage: the
    /// single escalation for the outage itself, not one per item.
    /// The item names the backend outage, not the parked items;
    /// the fingerprint is the declaration time, so one declaration
    /// notifies once while a later declaration (a new episode
    /// after a clear) notifies again.
    pub fn llm_backend_outage(declared_at: &str, packages: usize) -> Self {
        NotifyEvent::BlockedEscalated {
            item: NotifyItem {
                instance: "default".to_string(),
                instance_url: String::new(),
                reference: "llm-backend".to_string(),
                title: "LLM backend outage: LLM dispatch paused".to_string(),
                author: String::new(),
                url: None,
                ui_url: None,
                ui_path: None,
            },
            reason: format!(
                "LLM backend outage: {packages} distinct packages accumulated across runs; LLM dispatch paused, parked items keep their handoff records"
            ),
            incoming: false,
            fingerprint: Some(declared_at.to_string()),
            ask: None,
            options: Vec::new(),
        }
    }

    /// The recovery event for an LLM-backend outage: the probe
    /// completed cleanly, so dispatch resumes.
    /// The item names the backend outage, not the parked items;
    /// the fingerprint is the clear time, so one clear notifies
    /// once while a later episode's clear notifies again.
    pub fn llm_backend_back(cleared_at: &str) -> Self {
        NotifyEvent::BlockedEscalated {
            item: NotifyItem {
                instance: "default".to_string(),
                instance_url: String::new(),
                reference: "llm-backend".to_string(),
                title: "LLM backend back: LLM dispatch resumed".to_string(),
                author: String::new(),
                url: None,
                ui_url: None,
                ui_path: None,
            },
            reason: "LLM backend back: probe completed cleanly; resuming LLM dispatch".to_string(),
            incoming: false,
            fingerprint: Some(cleared_at.to_string()),
            ask: None,
            options: Vec::new(),
        }
    }

    /// The blocked/escalated event for an incoming-poll
    /// escalation: a request, comment, or review the OBS
    /// incoming poll found and escalated to the human. The
    /// reason is the escalation summary, the ask is the
    /// proposed human action, and the fingerprint is the
    /// escalation's dedupe key, so each distinct finding
    /// notifies once and a repeat poll notifies nothing. The
    /// link resolves through `incoming_external_url`, like
    /// the dashboard row and the escalated section: the
    /// exact page the read carried when one is stored (a
    /// GitHub issue links its issue page, not a derived
    /// `/pull/` redirect), else the derived page. The item
    /// carries no UI page path: an incoming item need not
    /// have a review record, so no dashboard page is
    /// promised.
    #[allow(clippy::too_many_arguments)]
    pub fn incoming_escalation(
        instance: &str,
        instance_url: &str,
        reference: &str,
        external_url: Option<&str>,
        title: &str,
        author: &str,
        summary: &str,
        proposed_action: &str,
        dedupe_key: &str,
    ) -> Self {
        NotifyEvent::BlockedEscalated {
            item: NotifyItem {
                instance: instance.to_string(),
                instance_url: instance_url.to_string(),
                reference: reference.to_string(),
                title: title.to_string(),
                author: author.to_string(),
                url: incoming_external_url(reference, instance, instance_url, external_url),
                ui_url: None,
                ui_path: None,
            },
            reason: summary.to_string(),
            incoming: true,
            fingerprint: Some(dedupe_key.to_string()),
            ask: Some(proposed_action.to_string()),
            options: Vec::new(),
        }
    }

    /// The hygiene-candidate item: the reference names the project
    /// and the package or repository, the title carries the reason,
    /// and the link is the package or project page on the default
    /// OBS web UI. An unparsable project or name links nothing,
    /// like `for_package`.
    fn hygiene_item(project: &str, name: &str, is_package: bool, reason: &str) -> NotifyItem {
        let url = if is_url_path_segment(project) && is_url_path_segment(name) {
            if is_package {
                obs_package_url(project, name)
            } else {
                Some(format!("{OBS_WEB_BASE}/project/show/{project}"))
            }
        } else {
            None
        };
        NotifyItem {
            instance: "default".to_string(),
            instance_url: String::new(),
            reference: format!("{project}/{name}"),
            title: reason.to_string(),
            author: String::new(),
            url,
            ui_url: None,
            ui_path: None,
        }
    }

    /// The hygiene-candidate event for a long-broken package. The
    /// fingerprint is the first-qualified time: a re-qualification
    /// after the record was dropped notifies again, a repeat of
    /// the same qualification does not.
    pub fn hygiene_package(
        project: &str,
        package: &str,
        reason: &str,
        first_seen_unix: u64,
    ) -> Self {
        NotifyEvent::HygieneCandidate {
            item: Self::hygiene_item(project, package, true, reason),
            fingerprint: first_seen_unix.to_string(),
        }
    }

    /// The hygiene-candidate event for an obsolete repository.
    pub fn hygiene_repository(
        project: &str,
        repository: &str,
        reason: &str,
        first_seen_unix: u64,
    ) -> Self {
        NotifyEvent::HygieneCandidate {
            item: Self::hygiene_item(project, repository, false, reason),
            fingerprint: first_seen_unix.to_string(),
        }
    }

    /// The unknown-item event for a durable unknown record:
    /// the handle, with the target as title. No forge link:
    /// the record stores no instance URL and the alias cannot
    /// identify a host.
    pub fn unknown_item(record: &UnknownItemRecord) -> Self {
        let handle = record.handle();
        let instance = if record.alias.is_empty() {
            "default".to_string()
        } else {
            record.alias.clone()
        };
        NotifyEvent::UnknownItem {
            item: NotifyItem {
                // The record stores no instance URL and the
                // alias proves no host (a configured default
                // can point anywhere), so no forge link is
                // derivable: link nothing rather than guessing.
                url: None,
                instance,
                instance_url: String::new(),
                reference: handle.to_string(),
                title: record.target.clone(),
                author: String::new(),
                ui_url: None,
                ui_path: None,
            },
            reason: record.reason.clone(),
        }
    }

    /// The event kind, as the dedup key spells it.
    fn kind(&self) -> &'static str {
        match self {
            NotifyEvent::ReviewQueueItem { .. } => "review-queue-item",
            NotifyEvent::CooldownExpired { .. } => "cooldown-expired",
            NotifyEvent::HotfixArrived { .. } => "hotfix-arrived",
            NotifyEvent::BlockedEscalated { .. } => "blocked-escalated",
            NotifyEvent::HygieneCandidate { .. } => "hygiene-candidate",
            NotifyEvent::UnknownItem { .. } => "unknown-item",
        }
    }

    /// The notified item.
    fn item(&self) -> &NotifyItem {
        match self {
            NotifyEvent::ReviewQueueItem { item, .. }
            | NotifyEvent::CooldownExpired { item, .. }
            | NotifyEvent::HotfixArrived { item, .. }
            | NotifyEvent::HygieneCandidate { item, .. }
            | NotifyEvent::UnknownItem { item, .. } => item,
            NotifyEvent::BlockedEscalated { item, .. } => item,
        }
    }

    /// The mutable item, for the `Notifier` attaching the UI link at
    /// notify time (see `Notifier::notify`) and refreshing it at
    /// flush time (see `Notifier::flush`).
    fn item_mut(&mut self) -> &mut NotifyItem {
        match self {
            NotifyEvent::ReviewQueueItem { item, .. }
            | NotifyEvent::CooldownExpired { item, .. }
            | NotifyEvent::HotfixArrived { item, .. }
            | NotifyEvent::HygieneCandidate { item, .. }
            | NotifyEvent::UnknownItem { item, .. } => item,
            NotifyEvent::BlockedEscalated { item, .. } => item,
        }
    }

    /// The dedup key: (event, instance, instance URL, reference,
    /// reason, fingerprint, link). A re-escalation on a changed
    /// snapshot carries a new fingerprint, so it notifies again; a
    /// repeat of the same escalation does not. The cooldown-expired
    /// fingerprint is the cooldown deadline, the hotfix-arrived
    /// fingerprint is the verdict recording time, and the
    /// review-queue-item fingerprint is the landing time, so a new
    /// period, a re-arrival, or a re-landing notifies again while
    /// a repeat does not. The
    /// link is part of the key so an instance-alias rebound — same
    /// ref, new link — notifies again instead of leaving the human
    /// with the stale link; the instance URL is part of the key so
    /// the same reference on two different instances notifies
    /// twice. Both the instance URL and the link are canonicalized
    /// (see `canonical_url`), so a config respelling of the same
    /// instance — `:443` vs a bare host, case — keys the same
    /// instead of notifying twice. The hygiene-candidate reason is
    /// the notified evidence (the title): a due entry whose reason
    /// changed is a new telling, so it is held until the new
    /// evidence is delivered.
    fn dedup_key(&self) -> NotifyKey {
        let (reason, fingerprint, ask, options) = match self {
            NotifyEvent::BlockedEscalated {
                reason,
                fingerprint,
                ask,
                options,
                ..
            } => (
                reason.clone(),
                fingerprint.clone().unwrap_or_default(),
                ask.clone().unwrap_or_default(),
                options.clone(),
            ),
            NotifyEvent::ReviewQueueItem { fingerprint, .. }
            | NotifyEvent::CooldownExpired { fingerprint, .. }
            | NotifyEvent::HotfixArrived { fingerprint, .. } => (
                String::new(),
                fingerprint.clone(),
                String::new(),
                Vec::new(),
            ),
            NotifyEvent::UnknownItem { reason, .. } => {
                (reason.clone(), String::new(), String::new(), Vec::new())
            }
            NotifyEvent::HygieneCandidate { fingerprint, .. } => {
                // The reason is the notified evidence (the title):
                // an entry re-notified on changed evidence is a new
                // notification, so a due entry whose reason flipped
                // — an ambiguous 404 to a definitive missing
                // repository, or changed failure evidence — is held
                // until the new evidence is delivered, not enforced
                // on the old telling.
                (
                    self.item().title.clone(),
                    fingerprint.clone(),
                    String::new(),
                    Vec::new(),
                )
            }
        };
        let item = self.item();
        NotifyKey {
            event: self.kind().to_string(),
            instance: item.instance.clone(),
            instance_url: canonical_url(&item.instance_url),
            reference: item.reference.clone(),
            reason,
            fingerprint,
            ask,
            options,
            url: item.url.as_deref().map_or_else(String::new, canonical_url),
        }
    }
}

/// The message for an event: one line naming the item and its
/// state, with the title and author when present, the instance
/// when it is not the default, and the link on its own line when
/// there is one. Informational only: no approve action, no
/// quoted submission text. The Discord body escapes backslashes
/// and brackets in the forge-controlled fields, and strips
/// newlines, so a hostile title cannot smuggle a masked
/// `[text](url)` link — or an injected line — past the reader (see
/// `discord_escape`); the Slack body escapes `&`, `<`, `>` and
/// strips newlines instead (see `format_message_slack`).
fn format_message(event: &NotifyEvent) -> String {
    format_message_for(event, false)
}

/// The message for Slack: the same text, with `&`, `<`, `>` escaped
/// in the forge-controlled fields. Slack's control sequences
/// (`<!here>`, `<!channel>`, links) are HTML-like, so a hostile
/// title, author, or reference must not reach the body raw. The
/// Discord body escapes brackets in the same fields instead, and
/// disables mentions (see `discord_escape` and `Notifier::notify`).
fn format_message_slack(event: &NotifyEvent) -> String {
    format_message_for(event, true)
}

/// Strip control characters and line separators: every C0/C1
/// control (BEL, backspace, VT, FF, ESC, CR, LF, NEL, and the
/// rest — a forge title carrying an escape sequence must not
/// reach an operator terminal) plus the Unicode separators
/// U+2028 and U+2029, which Discord/Slack clients also render
/// as line breaks, plus the bidi controls (marks U+200E,
/// U+200F, U+061C; embeddings and overrides U+202A..=U+202E;
/// isolates U+2066..=U+2069), which reorder rendered text
/// without being control characters. A forge-controlled
/// field must not inject
/// extra lines into the one-line head (or forge a
/// freshcrab-styled line in the operator channel). The status view
/// reuses this strip for its rows and warnings.
pub(crate) fn strip_newlines(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{2028}'
                        | '\u{2029}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{61c}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect()
}

/// Escape `&`, `<`, `>` for Slack: `&` first, so the entities
/// themselves are not re-escaped. Newlines are stripped first, so
/// a forge-controlled field cannot inject extra lines (see
/// `discord_escape`).
fn slack_escape(text: &str) -> String {
    strip_newlines(text)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Escape for Discord: the backslash first, then `[` and `]`.
/// A backslash before a bracket stops Discord's markdown from
/// reading `[text](url)` as a masked hyperlink, so a hostile title,
/// author, or reference stays literal text — and the backslash
/// must go first, or a hostile backslash of its own un-escapes the
/// bracket that follows it (`\[` would read as a literal backslash
/// plus a live `[`). Only the brackets need breaking: without an
/// opening bracket the link syntax cannot start.
fn discord_escape(text: &str) -> String {
    strip_newlines(text)
        .replace('\\', "\\\\")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

/// Worker escalations redact OCR excerpts; incoming
/// forge text passes verbatim.
fn public_escalation_text(incoming: bool, text: &str) -> &str {
    if incoming {
        text
    } else {
        crate::worker::public_escalation_reason(text)
    }
}

fn format_message_for(event: &NotifyEvent, slack: bool) -> String {
    let item = event.item();
    let esc = |text: &str| -> String {
        if slack {
            slack_escape(text)
        } else {
            discord_escape(text)
        }
    };
    let reference = esc(&item.reference);
    let title = esc(&item.title);
    let author = esc(&item.author);
    let mut head = match event {
        NotifyEvent::ReviewQueueItem { .. } => {
            format!("freshcrab: {reference} needs human review")
        }
        NotifyEvent::CooldownExpired { .. } => {
            format!("freshcrab: cooldown expired for {reference}")
        }
        NotifyEvent::HotfixArrived { .. } => {
            format!("freshcrab: hotfix-priority item {reference} arrived")
        }
        NotifyEvent::BlockedEscalated {
            reason, incoming, ..
        } => {
            // Keep the original dedup key, including for replayed events.
            // Incoming summaries are forge text: worker
            // redaction would misread them as verdicts.
            let public = public_escalation_text(*incoming, reason);
            format!("freshcrab: {reference} escalated — {}", esc(public))
        }
        NotifyEvent::HygieneCandidate { .. } => {
            format!("freshcrab: hygiene candidate {reference} — qualified for removal")
        }
        NotifyEvent::UnknownItem { reason, .. } => {
            // Same disclosure rule as the status view's
            // unknown-item row: a legacy stored reason embedding
            // OCR findings collapses before escaping. The dedup
            // key keeps the raw reason.
            format!(
                "freshcrab: {reference} needs human review — unknown: {}",
                esc(crate::worker::public_escalation_reason(reason))
            )
        }
    };
    if !item.title.is_empty() {
        head.push_str(&format!(" — {title}"));
    }
    if !item.author.is_empty() {
        head.push_str(&format!(" by {author}"));
    }
    if item.instance != "default" {
        head.push_str(&format!(" ({})", esc(&item.instance)));
    }
    // The ask and its options ride on the escalation message:
    // the question the human answers, with the choices,
    // on their own lines after the head. They count against the
    // head cap like the link lines, so a long ask truncates the
    // head before the ask or the links.
    let ask_lines = match event {
        NotifyEvent::BlockedEscalated {
            ask,
            options,
            incoming,
            ..
        } => {
            let mut lines = String::new();
            if let Some(ask) = ask {
                lines.push_str(&format!(
                    "\nAsk: {}",
                    esc(public_escalation_text(*incoming, ask))
                ));
            }
            if !options.is_empty() {
                let joined = options
                    .iter()
                    .map(|option| esc(public_escalation_text(*incoming, option)))
                    .collect::<Vec<_>>()
                    .join(" | ");
                lines.push_str(&format!("\nOptions: {joined}"));
            }
            lines
        }
        _ => String::new(),
    };
    // Truncate the head first, so the link line always survives:
    // a long title must not push the URL past the cut.
    // Both link lines and the ask lines count against the head
    // cap, so a long title truncates before any of them. The ask
    // lines are capped text too: a long ask with ten long options
    // alone exceeds the channel limit, so the ask lines truncate
    // to the budget left after the head and the links — the whole
    // message stays within MAX_MESSAGE_CHARS, links included.
    let url_len = item
        .url
        .as_ref()
        .map(|u| u.chars().count() + 1)
        .unwrap_or(0)
        + item
            .ui_url
            .as_ref()
            .map(|u| u.chars().count() + 1)
            .unwrap_or(0);
    let head_cap = MAX_MESSAGE_CHARS.saturating_sub(url_len + ask_lines.chars().count());
    if head.chars().count() > head_cap {
        let truncated: String = head.chars().take(head_cap.saturating_sub(3)).collect();
        head = format!("{truncated}...");
    }
    let ask_budget = MAX_MESSAGE_CHARS.saturating_sub(head.chars().count() + url_len);
    let ask_lines = if ask_lines.chars().count() > ask_budget {
        let truncated: String = ask_lines
            .chars()
            .take(ask_budget.saturating_sub(3))
            .collect();
        format!("{truncated}...")
    } else {
        ask_lines
    };
    head.push_str(&ask_lines);
    if let Some(url) = &item.url {
        head.push_str(&format!("\n{url}"));
    }
    if let Some(ui_url) = &item.ui_url {
        head.push_str(&format!("\n{ui_url}"));
    }
    head
}

/// The dedup key: one notified (event, item). A named struct,
/// not a tuple, so the key stays readable. Queued events store
/// their key, computed once at record time: dedup checks never
/// recompute it (the key clones the reason, ask, and options).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NotifyKey {
    event: String,
    instance: String,
    instance_url: String,
    reference: String,
    reason: String,
    fingerprint: String,
    ask: String,
    options: Vec<String>,
    url: String,
}

impl NotifyKey {
    /// The fixed-size digest the sent/noted sets store: the
    /// full key carries the reason, ask, and options, so an
    /// unbounded set of keys grows with every distinct event
    /// for the daemon's whole life. SHA-256 over a
    /// length-prefixed encoding; only equality matters.
    fn digest(&self) -> [u8; 32] {
        use sha2::{Digest as _, Sha256};
        fn field(hasher: &mut Sha256, bytes: &[u8]) {
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        // Destructure exhaustively: a new field fails to
        // compile here until it is hashed, so the digest can
        // never silently stop covering part of the key.
        let NotifyKey {
            event,
            instance,
            instance_url,
            reference,
            reason,
            fingerprint,
            ask,
            options,
            url,
        } = self;
        let mut hasher = Sha256::new();
        field(&mut hasher, b"freshcrab-notify-key-v1");
        for part in [
            event,
            instance,
            instance_url,
            reference,
            reason,
            fingerprint,
            ask,
            url,
        ] {
            field(&mut hasher, part.as_bytes());
        }
        hasher.update((options.len() as u64).to_le_bytes());
        for option in options {
            field(&mut hasher, option.as_bytes());
        }
        hasher.finalize().into()
    }
}

/// How many sent/noted key digests are retained. Past the cap
/// the oldest digest is forgotten (FIFO): a sweep re-emitting
/// that exact event notifies again — a duplicate is the safe
/// side, unbounded growth is not.
const MAX_DEDUP_KEYS: usize = 4096;

/// A bounded FIFO set of key digests (the sent and noted sets).
#[derive(Default)]
struct KeySet {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl KeySet {
    fn contains(&self, digest: &[u8; 32]) -> bool {
        self.set.contains(digest)
    }

    fn insert(&mut self, digest: [u8; 32]) {
        if !self.set.insert(digest) {
            return;
        }
        self.order.push_back(digest);
        while self.order.len() > MAX_DEDUP_KEYS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
    }
}

/// One recorded event with its dedup key, stored together so
/// dedup and flush never recompute the key.
struct QueuedEvent {
    event: NotifyEvent,
    key: NotifyKey,
}

/// One failed send awaiting retry: the event, its stored key,
/// how many sends have failed, when the first failure landed,
/// and when the next attempt is due.
struct RetryEvent {
    event: NotifyEvent,
    key: NotifyKey,
    attempts: u32,
    first_failed: Instant,
    next_attempt: Instant,
}

/// Failed sends retained for retry. Past the cap the oldest
/// retry drops, loudly: a dead webhook must not grow the
/// queue without limit as new events keep failing.
const MAX_RETRIES: usize = 256;
/// Total failed sends before a retry drops, loudly.
const MAX_RETRY_ATTEMPTS: u32 = 12;
/// Age bound from the first failure: a day-old notification
/// is stale, and drops loudly instead of posting late.
const MAX_RETRY_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// First retry delay; each later failure doubles it, capped.
const RETRY_BASE_DELAY: Duration = Duration::from_secs(60);
const RETRY_MAX_DELAY: Duration = Duration::from_secs(60 * 60);

/// The delay before the next attempt after `attempts` failed
/// sends: exponential from `RETRY_BASE_DELAY`, capped at
/// `RETRY_MAX_DELAY`. Flushes run on every save, so without
/// backoff a failing webhook is hammered per save.
fn retry_delay(attempts: u32) -> Duration {
    // The shift cap bounds the multiplier, so the product
    // cannot overflow.
    let shift = attempts.saturating_sub(1).min(16);
    (RETRY_BASE_DELAY * (1u32 << shift)).min(RETRY_MAX_DELAY)
}

/// The loud drop line for a retry a bound discarded: the
/// event kind and reference, never the webhook URL.
fn drop_retry(key: &NotifyKey, attempts: u32, why: &str) {
    eprintln!(
        "warning: dropping {} notification for {} after {attempts} failed attempt(s): {why}",
        key.event, key.reference
    );
}

/// What one `notify` call did, for callers whose
/// diagnostic must tell the refusals apart: a policy
/// suppression (no channel configured, or human notify
/// trust) is not a deduplication — the maintainer was not
/// already told, and logging that they were misstates a
/// first occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyOutcome {
    /// Recorded into pending; `flush` sends it.
    Recorded,
    /// No webhook channel is configured.
    Disabled,
    /// Human notify trust suppresses the send.
    SuppressedByTrust,
    /// Already sent, pending, or queued for retry.
    Duplicate,
}

/// The notification sink: the configured webhook URLs, the HTTP
/// client, the sent set (dedup by event+item, shared across
/// clones so every view over one store dedups together), and the
/// pending set (`notify` records, `flush` sends after the save).
/// A sink with no URLs configured notifies nothing.
#[derive(Clone)]
pub struct Notifier {
    discord_url: Option<String>,
    slack_url: Option<String>,
    client: Arc<dyn HttpClient + Send + Sync>,
    sent: Arc<Mutex<KeySet>>,
    /// Keys noted by a dry-run flush. Separate from `sent` on
    /// purpose: a dry-run note must never suppress a later live
    /// send of the same event — the live `sent` set only ever
    /// records events that were actually posted. Shared across
    /// clones, like `sent`.
    noted: Arc<Mutex<KeySet>>,
    /// Events recorded by `notify`, sent by `flush` after the
    /// state change they report is saved. Shared across clones,
    /// like `sent`, so every view over one store flushes together.
    pending: Arc<Mutex<Vec<QueuedEvent>>>,
    /// Failed sends, re-queued by `flush` for the next
    /// save-then-flush. Kept apart from `pending` on purpose: a
    /// later stage's failed save drops the recorded events (see
    /// `discard_pending`), but the retries report state that
    /// already landed, so the drop must not take them with it.
    /// Shared across clones, like `pending`.
    retries: Arc<Mutex<Vec<RetryEvent>>>,
    /// The web UI base URL for the notification link line.
    /// Shared across clones like `sent`, so a per-cycle
    /// update from the reloaded config reaches every view over one
    /// store. `None` means no UI line. The sink itself never reads
    /// config; the daemon sets this from the reloaded config.
    ui_base_url: Arc<Mutex<Option<String>>>,
    /// The notify trust mode (`trust.notify`), shared
    /// across clones like `ui_base_url`: human records and
    /// sends nothing (the UI is the surface; hygiene
    /// enforcement then never reads as told), audit sends
    /// with the audit marker, agent sends as before.
    trust_mode: Arc<Mutex<crate::config::TrustMode>>,
    /// The daemon-shared broker state, when attached:
    /// `trust_mode()` holds the set mode to its published
    /// notify restriction, so a mid-cycle `trust.notify`
    /// flip binds sends already queued. Shared across
    /// clones like `trust_mode`; `None` on one-shot runs.
    broker_state: Arc<Mutex<Option<Arc<crate::worker_broker::BrokerState>>>>,
}

/// A webhook URL as stored: trimmed, empty (or whitespace-only)
/// is unset, and only an `https://` URL with a host, no userinfo
/// and no fragment is stored. The URL carries its secret in the
/// path, so an `http://` value would send the secret (and the
/// message) in clear text; a rejected value disables the channel
/// with a warning naming the channel, never the URL. The trim
/// happens here, once, instead of at every send site: a stored
/// URL with a leading or trailing space fails every send.
fn clean_url(url: Option<String>, channel: &str) -> Option<String> {
    let url = url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())?;
    if valid_webhook_url(&url) {
        Some(url)
    } else {
        eprintln!(
            "warning: {channel} webhook URL is not a valid https URL; {channel} notifications disabled"
        );
        None
    }
}

/// Whether `url` may carry a webhook secret: `https://` spelled
/// out (the parser alone would accept `https:host/path`), a host,
/// no userinfo, no fragment, and no whitespace, control or
/// backslash characters the parser would silently normalize away
/// while the raw spelling is what gets sent.
fn valid_webhook_url(url: &str) -> bool {
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return false;
    }
    if !url.to_ascii_lowercase().starts_with("https://") {
        return false;
    }
    // The raw authority must name the host itself: the parser
    // collapses `https:///hook` to host `hook` and normalizes an
    // empty userinfo away, while the raw spelling is what gets
    // sent.
    let authority = url["https://".len()..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    // The prefix check above fixes the scheme, and userinfo
    // always carries an at-sign in the raw authority; the
    // parse rejects an empty or invalid host or port. The
    // fragment has no raw-spelling check, so it stays parsed.
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    parsed.fragment().is_none()
}

/// Recover a poisoned mutex instead of aborting the run: a
/// notification must never fail the run, and a poisoned lock (a
/// panicking thread held it) still guards usable state.
fn lock_or_recover<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The UI link line for an item page path under `base`: `None`
/// when there is no base or no page. One computation for both
/// attach sites — `notify` bakes it in at record time, `flush`
/// refreshes it at send time so a retry follows a base change.
fn ui_url_for(base: Option<&str>, path: Option<&str>) -> Option<String> {
    match (base, path) {
        (Some(base), Some(path)) => Some(format!("{base}{path}")),
        _ => None,
    }
}

impl Notifier {
    /// The sink from the environment: the webhook URLs, one per
    /// channel per deployment. An empty value is unset, like
    /// `FRESHCRAB_DRY_RUN`.
    pub fn from_env() -> Self {
        Notifier {
            discord_url: clean_url(std::env::var(DISCORD_WEBHOOK_URL_ENV).ok(), "discord"),
            slack_url: clean_url(std::env::var(SLACK_WEBHOOK_URL_ENV).ok(), "slack"),
            client: Arc::new(UreqClient::new()),
            sent: Arc::new(Mutex::new(KeySet::default())),
            noted: Arc::new(Mutex::new(KeySet::default())),
            pending: Arc::new(Mutex::new(Vec::new())),
            retries: Arc::new(Mutex::new(Vec::new())),
            ui_base_url: Arc::new(Mutex::new(None)),
            trust_mode: Arc::new(Mutex::new(crate::config::TrustMode::Agent)),
            broker_state: Arc::new(Mutex::new(None)),
        }
    }

    /// The sink from the environment, with the UI base attached:
    /// the one env-plus-base wiring the run entry points share
    /// (the one-shot pipeline run, the cleanup-manual run, the
    /// daemon startup) — a run that notifies without the UI link
    /// line is a wiring miss, not a notifier difference, so the
    /// pairing lands once, here, instead of once per entry point.
    pub fn from_env_with_ui_base(base: Option<String>) -> Self {
        let notifier = Self::from_env();
        notifier.set_ui_base_url(base);
        notifier
    }

    /// The sink with the config's UI base and notify trust.
    pub fn from_env_with_config(config: &crate::config::Config) -> Self {
        let notifier = Self::from_env_with_ui_base(config.ui_base_url.clone());
        notifier.set_trust_mode(config.trust.notify);
        notifier
    }

    /// A sink that notifies nothing: no webhook URLs. The store
    /// carries this until the run attaches the real sink.
    pub fn disabled() -> Self {
        Notifier {
            discord_url: None,
            slack_url: None,
            client: Arc::new(UreqClient::new()),
            sent: Arc::new(Mutex::new(KeySet::default())),
            noted: Arc::new(Mutex::new(KeySet::default())),
            pending: Arc::new(Mutex::new(Vec::new())),
            retries: Arc::new(Mutex::new(Vec::new())),
            ui_base_url: Arc::new(Mutex::new(None)),
            trust_mode: Arc::new(Mutex::new(crate::config::TrustMode::Agent)),
            broker_state: Arc::new(Mutex::new(None)),
        }
    }

    /// A sink with explicit URLs and client. Tests use this to
    /// attach a recording client without touching the environment.
    pub fn with_urls(
        discord_url: Option<String>,
        slack_url: Option<String>,
        client: Arc<dyn HttpClient + Send + Sync>,
    ) -> Self {
        Notifier {
            discord_url: clean_url(discord_url, "discord"),
            slack_url: clean_url(slack_url, "slack"),
            client,
            sent: Arc::new(Mutex::new(KeySet::default())),
            noted: Arc::new(Mutex::new(KeySet::default())),
            pending: Arc::new(Mutex::new(Vec::new())),
            retries: Arc::new(Mutex::new(Vec::new())),
            ui_base_url: Arc::new(Mutex::new(None)),
            trust_mode: Arc::new(Mutex::new(crate::config::TrustMode::Agent)),
            broker_state: Arc::new(Mutex::new(None)),
        }
    }

    /// True when at least one channel is configured.
    pub fn enabled(&self) -> bool {
        self.discord_url.is_some() || self.slack_url.is_some()
    }

    /// Point the notification link line at `base`.
    /// Shared across clones, so one call updates every view over one
    /// store; the daemon calls it each cycle from the reloaded
    /// config. `None` drops the UI line.
    pub fn set_ui_base_url(&self, base: Option<String>) {
        *lock_or_recover(&self.ui_base_url) = base;
    }

    pub fn set_trust_mode(&self, mode: crate::config::TrustMode) {
        *lock_or_recover(&self.trust_mode) = mode;
    }

    /// Attach the daemon-shared broker state: from here
    /// `trust_mode()` judges by the published notify
    /// restriction beside the set mode.
    pub fn set_broker_state(&self, state: Arc<crate::worker_broker::BrokerState>) {
        *lock_or_recover(&self.broker_state) = Some(state);
    }

    pub fn trust_mode(&self) -> crate::config::TrustMode {
        let set = *lock_or_recover(&self.trust_mode);
        match &*lock_or_recover(&self.broker_state) {
            Some(state) => set.safer(state.trust_restriction().notify),
            None => set,
        }
    }

    #[cfg(test)]
    pub(crate) fn ui_base_url(&self) -> Option<String> {
        lock_or_recover(&self.ui_base_url).clone()
    }

    // Other notifier handles may flush while discovery is still uncommitted.
    pub(crate) fn staging(&self) -> Self {
        Self {
            pending: Arc::new(Mutex::new(Vec::new())),
            ..self.clone()
        }
    }

    pub(crate) fn publish_to(self, notifier: &Self) {
        let staged = std::mem::take(&mut *lock_or_recover(&self.pending));
        for queued in staged {
            notifier.notify(&queued.event);
        }
    }

    /// Record an event for sending. The event is sent by `flush`,
    /// which the caller runs after the state change the event
    /// reports is saved — recording without flushing sends nothing,
    /// so a crash or a failed save before the flush means no
    /// notification goes out for state that did not land. An event
    /// already sent, already pending, or already queued for retry,
    /// is not recorded again. A disabled sink (no URLs configured)
    /// records nothing. Returns true when the event was recorded
    /// into pending: callers that set a one-shot marker or bump a
    /// counter for the event only do so on true, so a dedup hit
    /// never persists a marker for an event that was never
    /// recorded. A dry-run note is not a recording — `flush`
    /// tracks it in the separate `noted` set, never in `sent` —
    /// so it never makes `notify` report a later live send as a
    /// duplicate.
    pub fn notify(&self, event: &NotifyEvent) -> bool {
        self.notify_outcome(event) == NotifyOutcome::Recorded
    }

    /// `notify` with the refusal named (see
    /// `NotifyOutcome`): the same recording and dedup, for
    /// callers that log why nothing was recorded.
    pub fn notify_outcome(&self, event: &NotifyEvent) -> NotifyOutcome {
        if !self.enabled() {
            return NotifyOutcome::Disabled;
        }
        if self.trust_mode() == crate::config::TrustMode::Human {
            return NotifyOutcome::SuppressedByTrust;
        }
        let key = event.dedup_key();
        let sent = lock_or_recover(&self.sent);
        let mut pending = lock_or_recover(&self.pending);
        let retries = lock_or_recover(&self.retries);
        if sent.contains(&key.digest())
            || pending.iter().any(|queued| queued.key == key)
            || retries.iter().any(|retry| retry.key == key)
        {
            return NotifyOutcome::Duplicate;
        }
        // Attach the UI link line here, not at construction: the base
        // comes from the reloaded config, and the dedup key above
        // already excluded it — an event notified with a base
        // configured and the same event without one are the same
        // notification (see `dedup_key`). `flush` refreshes it
        // from the current base before sending, so a base change
        // between record and send still reaches the sent line.
        let ui_path = event.item().ui_path.clone();
        let ui_base_url = lock_or_recover(&self.ui_base_url).clone();
        let mut event = event.clone();
        event.item_mut().ui_url = ui_url_for(ui_base_url.as_deref(), ui_path.as_deref());
        pending.push(QueuedEvent { event, key });
        NotifyOutcome::Recorded
    }

    /// Whether this event was delivered: its dedup key is in the
    /// sent set (a live flush accepted it on every channel), or —
    /// when `count_noted` — in the noted set (a dry-run flush
    /// previewed it). The hygiene enforcement gate reads this: an
    /// entry is due only once its notification is confirmed
    /// delivered, so a failing webhook can never let the grace
    /// period run untold. A note is not a send,
    /// so it counts only when the caller is not about to enforce
    /// for real: a dry-run preview is the only telling a dry run
    /// does — counting it keeps the dry-run listing identical to
    /// the live one — but on a live run a note must never satisfy
    /// the gate, or a dry-to-live config flip mid-run would
    /// enforce on a notification that was never sent to any
    /// channel.
    pub fn was_told(&self, event: &NotifyEvent, count_noted: bool) -> bool {
        let digest = event.dedup_key().digest();
        lock_or_recover(&self.sent).contains(&digest)
            || (count_noted && lock_or_recover(&self.noted).contains(&digest))
    }

    /// Drop the recorded events without sending them. The caller
    /// runs this when the save the events report failed: the
    /// pending set is shared across views of the store, so without
    /// the drop a later stage's successful save and flush would
    /// send notifications for state that never landed. Retries are
    /// not dropped: they report state that already landed (an
    /// earlier save succeeded and only the send failed), so a later
    /// stage's failed save must not lose them.
    pub fn discard_pending(&self) {
        let mut pending = lock_or_recover(&self.pending);
        pending.clear();
    }

    /// Test-only: make every queued retry due, simulating the
    /// backoff having elapsed, so abort-path tests can assert
    /// a landed retry flushes without sleeping through it.
    #[cfg(test)]
    pub(crate) fn make_retries_due(&self) {
        for retry in &mut *lock_or_recover(&self.retries) {
            retry.next_attempt = retry.first_failed;
        }
    }

    /// How many events are queued to send. Test-only: lets a test
    /// tell a hold that re-queued an entry from one that passed
    /// it.
    #[cfg(test)]
    pub fn pending_len(&self) -> usize {
        lock_or_recover(&self.pending).len()
    }

    /// Send every recorded event, in recording order, once per
    /// (event, item) — due retries first, then the newly
    /// recorded events (in dry-run, only the newly recorded
    /// events are previewed — the retries stay queued for the
    /// next live flush). Call after the state change the events
    /// report is saved: a failed save drops the recorded events
    /// (see `discard_pending`), so no notification goes out for
    /// state that did not land, and a later stage's flush cannot
    /// send them either. A channel with no URL configured is
    /// skipped; a failed send is a stderr warning, never an
    /// error — the notification never fails the run — and the
    /// event is re-queued, apart from the recorded events, with
    /// exponential backoff (`retry_delay`), so a transient
    /// failure is retried without a new notify and a failing
    /// webhook is not hammered on every save. Retries are
    /// bounded: `MAX_RETRY_ATTEMPTS` failed sends, `MAX_RETRY_AGE`
    /// since the first failure, or `MAX_RETRIES` queued each drop
    /// the retry with a loud warning instead of retaining it
    /// forever. A failed save before that retry drops the
    /// recorded events but not the retry (see `discard_pending`):
    /// the retry reports state that already landed, so it survives
    /// for the next due flush. A later state change that produces
    /// a new event re-notifies. An event is marked sent only when
    /// every configured channel accepted it: a partial failure
    /// retries the whole event (and may duplicate the channel
    /// that accepted it). In dry-run, nothing is sent: the
    /// would-send is noted through `dry_run` instead, once per
    /// configured channel in that channel's rendering, and the
    /// event is marked noted so it is not noted again. A dry-run
    /// preview covers the newly recorded events only: the retries
    /// stay queued for the next live flush — a retry reports state
    /// that already landed, and a preview must not consume it.
    pub fn flush(&self, dry_run: &DryRun) {
        self.flush_at(dry_run, Instant::now());
    }

    /// Send only the events recorded into this sink's pending
    /// set, leaving due retries queued: the operator-mutation
    /// flush, on both the live and disk paths, so a decide
    /// click never drains the daemon's retry queue inline and
    /// notification timing does not depend on lock state.
    /// Failed sends re-queue as retries like `flush`.
    pub(crate) fn flush_recorded(&self, dry_run: &DryRun) {
        self.flush_inner(dry_run, Instant::now(), false);
    }

    /// `flush` at a named instant: the retry clock (backoff,
    /// age) reads `now`, so tests advance time instead of
    /// sleeping through the backoff.
    fn flush_at(&self, dry_run: &DryRun, now: Instant) {
        self.flush_inner(dry_run, now, true);
    }

    fn flush_inner(&self, dry_run: &DryRun, now: Instant, drain_retries: bool) {
        if !self.enabled() || self.trust_mode() == crate::config::TrustMode::Human {
            return;
        }
        let audit_prefix = if self.trust_mode() == crate::config::TrustMode::Audit {
            "[audit] "
        } else {
            ""
        };
        // One send attempt: a due retry carries its failure
        // history, a newly recorded event starts at zero.
        struct Attempt {
            event: NotifyEvent,
            key: NotifyKey,
            attempts: u32,
            first_failed: Option<Instant>,
        }
        // Retries first: they report the oldest landed state, and
        // they stay ahead of events recorded since. A dry-run
        // preview never drains them: a retry reports state that
        // already landed, its marker already persisted, so the
        // sweep never re-records it — consuming it in a preview
        // would lose the notification permanently. Only a live
        // flush drains due retries; one inside its backoff stays
        // queued, and one past the age bound drops loudly
        // instead of posting stale.
        let mut attempts: Vec<Attempt> = Vec::new();
        if drain_retries && !dry_run.enabled() {
            let mut retries = lock_or_recover(&self.retries);
            let mut retained = Vec::new();
            for retry in std::mem::take(&mut *retries) {
                if now.duration_since(retry.first_failed) >= MAX_RETRY_AGE {
                    drop_retry(&retry.key, retry.attempts, "retry age bound reached");
                } else if retry.next_attempt <= now {
                    attempts.push(Attempt {
                        event: retry.event,
                        key: retry.key,
                        attempts: retry.attempts,
                        first_failed: Some(retry.first_failed),
                    });
                } else {
                    retained.push(retry);
                }
            }
            *retries = retained;
        }
        {
            let mut pending = lock_or_recover(&self.pending);
            attempts.extend(
                std::mem::take(&mut *pending)
                    .into_iter()
                    .map(|queued| Attempt {
                        event: queued.event,
                        key: queued.key,
                        attempts: 0,
                        first_failed: None,
                    }),
            );
        }
        // Dedup by key digest, keeping the first occurrence:
        // `notify` dedups against both sets, so a duplicate here
        // means a bug — but a double send is user-visible, so
        // the flush never sends one twice.
        let mut seen = HashSet::new();
        attempts.retain(|attempt| seen.insert(attempt.key.digest()));
        // Refresh the UI link line from the current base before
        // sending: the base comes from the reloaded config, and an
        // event recorded before a reload — or a retry carried
        // across one — still carries the ui_url baked in at record
        // time. Recomputing here makes the sent line follow the
        // current base instead of the stale one.
        let ui_base_url = lock_or_recover(&self.ui_base_url).clone();
        for attempt in &mut attempts {
            let ui_path = attempt.event.item().ui_path.clone();
            attempt.event.item_mut().ui_url =
                ui_url_for(ui_base_url.as_deref(), ui_path.as_deref());
        }
        let mut failed: Vec<RetryEvent> = Vec::new();
        for attempt in attempts {
            let Attempt {
                event,
                key,
                attempts: prior_attempts,
                first_failed,
            } = attempt;
            let message = format!("{audit_prefix}{}", format_message(&event));
            if dry_run.enabled() {
                // Preview per configured channel, in that
                // channel's rendering: a Slack-only deployment
                // must not preview Discord bracket-escaping it
                // will never send (and vice versa).
                //
                // A dry-run note goes into the separate `noted`
                // set, never into `sent`: a note is not a send,
                // and recording it as sent would make a later
                // live `notify` of the same event dedup-drop it
                // — the notification would be lost. An
                // already-noted key is not noted twice.
                let mut noted = lock_or_recover(&self.noted);
                if noted.contains(&key.digest()) {
                    continue;
                }
                if self.discord_url.is_some() {
                    dry_run.note(&format!("would notify (discord): {message}"));
                }
                if self.slack_url.is_some() {
                    dry_run.note(&format!(
                        "would notify (slack): {audit_prefix}{}",
                        format_message_slack(&event)
                    ));
                }
                noted.insert(key.digest());
                continue;
            }
            let mut ok = true;
            if let Some(url) = &self.discord_url {
                // `allowed_mentions` with an empty parse list: the
                // message carries forge-controlled text (title,
                // author), so no `@everyone` / `@here` in it may
                // ping the channel.
                let body = serde_json::json!({
                    "content": message,
                    "allowed_mentions": {"parse": []},
                })
                .to_string();
                if let Err(e) = self.client.post_json(url, &body) {
                    // Scrub the URL at the call site too: only
                    // `UreqClient` redacts it, and any other impl
                    // (a fake, a future client) may print it
                    // verbatim into the failure message.
                    eprintln!(
                        "warning: discord notification failed: {}",
                        scrub_webhook_url(url, &e.to_string())
                    );
                    ok = false;
                }
            }
            if let Some(url) = &self.slack_url {
                let body = serde_json::json!({"text": format!("{audit_prefix}{}", format_message_slack(&event))}).to_string();
                if let Err(e) = self.client.post_json(url, &body) {
                    eprintln!(
                        "warning: slack notification failed: {}",
                        scrub_webhook_url(url, &e.to_string())
                    );
                    ok = false;
                }
            }
            if ok {
                lock_or_recover(&self.sent).insert(key.digest());
            } else {
                let attempts = prior_attempts + 1;
                let first_failed = first_failed.unwrap_or(now);
                if attempts >= MAX_RETRY_ATTEMPTS {
                    drop_retry(&key, attempts, "retry attempt bound reached");
                } else {
                    failed.push(RetryEvent {
                        event,
                        key,
                        attempts,
                        first_failed,
                        next_attempt: now + retry_delay(attempts),
                    });
                }
            }
        }
        if !failed.is_empty() {
            // Failed sends re-queue apart from the recorded
            // events: a later stage's failed save drops the
            // recorded events (see `discard_pending`) but must
            // not drop these retries, which report state that
            // already landed. A later notify of the same event
            // dedups against the retry instead of recording it
            // twice. Past `MAX_RETRIES` the oldest retries drop
            // loudly, so a dead webhook cannot grow the queue
            // without limit. Oldest is by `first_failed`, not
            // queue position: a due retry that fails again
            // re-queues behind newer retries still in backoff,
            // so the front is not the oldest. Equal
            // `first_failed` drops in queue order.
            let mut retries = lock_or_recover(&self.retries);
            retries.extend(failed);
            while retries.len() > MAX_RETRIES {
                let oldest_index = retries
                    .iter()
                    .enumerate()
                    .min_by(|(a_index, a), (b_index, b)| {
                        a.first_failed
                            .cmp(&b.first_failed)
                            .then_with(|| a_index.cmp(b_index))
                    })
                    .map(|(index, _)| index)
                    .unwrap_or(0);
                let oldest = retries.remove(oldest_index);
                drop_retry(&oldest.key, oldest.attempts, "retry queue bound reached");
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::queue::{HandoffKind, HandoffProgress, HandoffRecord, QueueEntry, UpdateKind};
    use crate::review_queue::ReviewRecord;
    use crate::target::Target;
    use std::collections::BTreeMap;

    use crate::test_support::{dry, live};

    fn test_item() -> NotifyItem {
        NotifyItem {
            instance: "default".to_string(),
            instance_url: "https://api.opensuse.org".to_string(),
            reference: "obs:123".to_string(),
            title: "Update foo".to_string(),
            author: "alice".to_string(),
            url: Some("https://build.opensuse.org/request/show/123".to_string()),
            ui_url: None,
            ui_path: Some("/item?kind=review&ref=obs%3A123&instance=default".to_string()),
        }
    }

    fn review_queue_item(item: NotifyItem) -> NotifyEvent {
        // Test shorthand: a fixed landing time, so the tests that
        // only need one landing share one fingerprint.
        NotifyEvent::ReviewQueueItem {
            item,
            fingerprint: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    fn test_notifier() -> (Notifier, Arc<FakeHttpClient>) {
        // Canned 200s, so the posts succeed and the event is marked
        // sent (without them the fake fails the post and the next
        // flush retries it).
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        (notifier, client)
    }

    #[test]
    fn trust_notify_human_sends_nothing_audit_marks() {
        let live = DryRun::new(false);
        let (notifier, client) = test_notifier();
        notifier.set_trust_mode(crate::config::TrustMode::Human);
        assert!(!notifier.notify(&review_queue_item(test_item())));
        // Policy suppression is not deduplication: a first
        // occurrence under human trust names the suppression,
        // a disabled sink names the missing channel, and
        // only a recorded event repeats as a duplicate.
        assert_eq!(
            notifier.notify_outcome(&review_queue_item(test_item())),
            NotifyOutcome::SuppressedByTrust
        );
        assert_eq!(
            Notifier::disabled().notify_outcome(&review_queue_item(test_item())),
            NotifyOutcome::Disabled
        );
        notifier.flush(&live);
        assert!(
            client.posted_json().is_empty(),
            "human notify sends nothing"
        );
        // A retry queued before the flip also stands.
        notifier.set_trust_mode(crate::config::TrustMode::Agent);
        assert_eq!(
            notifier.notify_outcome(&review_queue_item(test_item())),
            NotifyOutcome::Recorded
        );
        assert_eq!(
            notifier.notify_outcome(&review_queue_item(test_item())),
            NotifyOutcome::Duplicate
        );
        notifier.set_trust_mode(crate::config::TrustMode::Human);
        notifier.flush(&live);
        assert!(client.posted_json().is_empty());
        notifier.set_trust_mode(crate::config::TrustMode::Audit);
        notifier.flush(&live);
        assert_eq!(client.posted_json().len(), 2, "discord and slack");
        assert!(
            client
                .posted_json()
                .iter()
                .all(|(_, body)| body.contains("[audit]")),
            "audit sends carry the marker: {:?}",
            client.posted_json()
        );
    }

    #[test]
    fn submission_url_canonicalizes_prefix_case() {
        // The prefix is the forge's name, not identity: a
        // legacy or user-spelled capitalised prefix links the
        // same as the stored lowercase one, and the identity
        // past it keeps its case.
        assert_eq!(
            submission_url("OBS:1401757", "", ""),
            Some("https://build.opensuse.org/request/show/1401757".to_string())
        );
        assert_eq!(
            submission_url("Gitea:openSUSE/Factory#42", "", "https://src.opensuse.org"),
            Some("https://src.opensuse.org/openSUSE/Factory/pulls/42".to_string())
        );
        assert_eq!(
            submission_url("GitHub:geckonia/freshcrab#42", "", ""),
            Some("https://github.com/geckonia/freshcrab/pull/42".to_string())
        );
    }

    #[test]
    fn incoming_external_url_prefers_exact_stored_page_on_own_host() {
        // An issue links its issue page, not a derived
        // /pull/ redirect.
        assert_eq!(
            incoming_external_url(
                "github:geckonia/buildcrab#7",
                "github.com",
                "https://github.com",
                Some("https://github.com/geckonia/buildcrab/issues/7"),
            ),
            Some("https://github.com/geckonia/buildcrab/issues/7".to_string())
        );
        // A non-default port is part of the host identity:
        // the exact issue page on that port links, and a
        // stored page on another port does not.
        assert_eq!(
            incoming_external_url(
                "github:geckonia/buildcrab#7",
                "github.example.com:8443",
                "https://github.example.com:8443",
                Some("https://github.example.com:8443/geckonia/buildcrab/issues/7"),
            ),
            Some("https://github.example.com:8443/geckonia/buildcrab/issues/7".to_string())
        );
        assert_eq!(
            incoming_external_url(
                "github:geckonia/buildcrab#7",
                "github.example.com:8443",
                "https://github.example.com:8443",
                Some("https://github.example.com:9443/geckonia/buildcrab/issues/7"),
            ),
            Some("https://github.example.com:8443/geckonia/buildcrab/pull/7".to_string())
        );
        // The default https port and host case normalize
        // away on both sides of the comparison.
        assert_eq!(
            incoming_external_url(
                "github:geckonia/buildcrab#7",
                "GitHub.Example.COM:443",
                "https://github.example.com",
                Some("https://github.example.com/geckonia/buildcrab/issues/7"),
            ),
            Some("https://github.example.com/geckonia/buildcrab/issues/7".to_string())
        );
        // Off-host, non-https, and malformed stored URLs
        // never link; the derived page stands instead.
        for stored in [
            "https://evil.example/geckonia/buildcrab/issues/7",
            "javascript:alert(1)",
            "http://github.com/geckonia/buildcrab/issues/7",
            "https://github.com/geckonia/buildcrab/issues/7?x=1",
        ] {
            assert_eq!(
                incoming_external_url(
                    "github:geckonia/buildcrab#7",
                    "github.com",
                    "https://github.com",
                    Some(stored),
                ),
                Some("https://github.com/geckonia/buildcrab/pull/7".to_string()),
                "{stored}"
            );
        }
        // No page can be named: no link, never a wrong one.
        assert_eq!(
            incoming_external_url(
                "obs-notification:99",
                "default",
                "https://api.opensuse.org",
                None,
            ),
            None
        );
        assert_eq!(
            incoming_external_url("obs:123", "staging", "https://api.example.org", None),
            None
        );
    }

    #[test]
    fn submission_url_obs_default_instance() {
        assert_eq!(
            submission_url("obs:1401757", "", "https://api.opensuse.org"),
            Some("https://build.opensuse.org/request/show/1401757".to_string())
        );
    }

    #[test]
    fn submission_url_obs_legacy_record_without_instance_url() {
        assert_eq!(
            submission_url("obs:1401757", "", ""),
            Some("https://build.opensuse.org/request/show/1401757".to_string())
        );
    }

    #[test]
    fn submission_url_obs_other_instance_links_nothing() {
        assert_eq!(
            submission_url("obs:1401757", "", "https://api.example.com"),
            None
        );
    }

    #[test]
    fn submission_url_obs_unparsable_id_links_nothing() {
        assert_eq!(submission_url("obs:abc", "", ""), None);
        assert_eq!(submission_url("obs:", "", ""), None);
    }

    #[test]
    fn submission_url_gitea() {
        assert_eq!(
            submission_url("gitea:openSUSE/factory#42", "", "https://src.opensuse.org"),
            Some("https://src.opensuse.org/openSUSE/factory/pulls/42".to_string())
        );
    }

    #[test]
    fn submission_url_gitea_without_instance_url_links_nothing() {
        assert_eq!(submission_url("gitea:openSUSE/factory#42", "", ""), None);
    }

    #[test]
    fn submission_url_unparsable_links_nothing() {
        assert_eq!(submission_url("weird", "", ""), None);
        assert_eq!(submission_url("gitea:openSUSE/factory", "", ""), None);
        assert_eq!(submission_url("gitea:openSUSE/factory#x", "", ""), None);
    }

    #[test]
    fn submission_url_github_cloud() {
        assert_eq!(
            submission_url("github:geckonia/freshcrab#12", "github.com", ""),
            Some("https://github.com/geckonia/freshcrab/pull/12".to_string())
        );
    }

    #[test]
    fn submission_url_github_legacy_record_without_instance_label_links_cloud() {
        // A GitHub record with no instance label is from the
        // default instance, like the legacy OBS rule.
        assert_eq!(
            submission_url("github:geckonia/freshcrab#12", "", ""),
            Some("https://github.com/geckonia/freshcrab/pull/12".to_string())
        );
    }

    #[test]
    fn submission_url_github_enterprise_by_label_and_by_api_base() {
        assert_eq!(
            submission_url("github:acme/widgets#7", "ghe.example.com", ""),
            Some("https://ghe.example.com/acme/widgets/pull/7".to_string())
        );
        assert_eq!(
            submission_url(
                "github:acme/widgets#7",
                "ghe.example.com",
                "https://ghe.example.com/api/v3"
            ),
            Some("https://ghe.example.com/acme/widgets/pull/7".to_string())
        );
    }

    #[test]
    fn submission_url_github_cloud_api_base_maps_to_web_host() {
        assert_eq!(
            submission_url(
                "github:geckonia/freshcrab#12",
                "github.com",
                "https://api.github.com"
            ),
            Some("https://github.com/geckonia/freshcrab/pull/12".to_string())
        );
    }

    #[test]
    fn submission_url_github_unparsable_links_nothing() {
        assert_eq!(
            submission_url("github:geckonia/freshcrab", "github.com", ""),
            None
        );
        assert_eq!(
            submission_url("github:geckonia/freshcrab#x", "github.com", ""),
            None
        );
        assert_eq!(submission_url("github:geckonia#12", "github.com", ""), None);
        assert_eq!(
            submission_url("github:owner/repo with space#12", "github.com", ""),
            None
        );
        assert_eq!(
            submission_url("github:owner/repo/extra#12", "github.com", ""),
            None
        );
    }

    #[test]
    fn submission_url_path_bearing_label_links_nothing() {
        // The label is a host, never a path: a `/` in it would
        // build a base under a path the label only pretends to
        // name, and a scheme in it is not a bare
        // host either. A port in the label still links.
        assert_eq!(
            submission_url("github:acme/widgets#7", "ghe.example.com/evil", ""),
            None
        );
        assert_eq!(
            submission_url("github:acme/widgets#7", "https://ghe.example.com", ""),
            None
        );
        // A backslash is a path separator too (WHATWG treats it
        // as `/` in an https URL), so it links nothing as well.
        assert_eq!(
            submission_url("github:acme/widgets#7", "ghe.example.com\\evil", ""),
            None
        );
        assert_eq!(
            submission_url("gitlab:group/project!3", "gl.example.com/evil", ""),
            None
        );
        assert_eq!(
            submission_url("github:acme/widgets#7", "ghe.example.com:8443", ""),
            Some("https://ghe.example.com:8443/acme/widgets/pull/7".to_string())
        );
    }

    #[test]
    fn submission_url_gitlab_cloud_and_nested_path() {
        assert_eq!(
            submission_url("gitlab:group/project!3", "gitlab.com", ""),
            Some("https://gitlab.com/group/project/-/merge_requests/3".to_string())
        );
        assert_eq!(
            submission_url("gitlab:group/sub/project!3", "gitlab.com", ""),
            Some("https://gitlab.com/group/sub/project/-/merge_requests/3".to_string())
        );
    }

    #[test]
    fn submission_url_gitlab_enterprise_by_api_base() {
        assert_eq!(
            submission_url(
                "gitlab:group/project!3",
                "gitlab.example.com",
                "https://gitlab.example.com/api/v4"
            ),
            Some("https://gitlab.example.com/group/project/-/merge_requests/3".to_string())
        );
    }

    #[test]
    fn submission_url_gitlab_unparsable_links_nothing() {
        assert_eq!(
            submission_url("gitlab:group/project", "gitlab.com", ""),
            None
        );
        assert_eq!(
            submission_url("gitlab:group/project!x", "gitlab.com", ""),
            None
        );
        assert_eq!(submission_url("gitlab:!3", "gitlab.com", ""), None);
        assert_eq!(
            submission_url("gitlab:group with space/project!3", "gitlab.com", ""),
            None
        );
    }

    #[test]
    fn submission_url_redmine_links_issue_page() {
        assert_eq!(
            submission_url("redmine:12345", "redmine", "https://progress.example.org"),
            Some("https://progress.example.org/issues/12345".to_string())
        );
        assert_eq!(
            submission_url("redmine:12345", "progress.example.org", ""),
            Some("https://progress.example.org/issues/12345".to_string())
        );
        assert_eq!(submission_url("redmine:12345", "redmine", ""), None);
        assert_eq!(
            submission_url("redmine:12x45", "redmine", "https://progress.example.org"),
            None
        );
        assert_eq!(
            submission_url("redmine:", "redmine", "https://progress.example.org"),
            None
        );
    }

    #[test]
    fn submission_url_jira_without_base_links_nothing() {
        assert_eq!(submission_url("jira:FOO-123", "", ""), None);
        assert_eq!(submission_url("jira:FOO-123", "jira", ""), None);
        assert_eq!(submission_url("jira:FOO-123", "default", ""), None);
    }

    #[test]
    fn submission_url_jira_links_browse_page() {
        assert_eq!(
            submission_url(
                "jira:FOO-123",
                "example.atlassian.net",
                "https://example.atlassian.net"
            ),
            Some("https://example.atlassian.net/browse/FOO-123".to_string())
        );
        // The instance label names the host when no URL is stored.
        assert_eq!(
            submission_url("jira:FOO-123", "example.atlassian.net", ""),
            Some("https://example.atlassian.net/browse/FOO-123".to_string())
        );
        // A malformed key links nothing.
        assert_eq!(
            submission_url("jira:FOO", "example.atlassian.net", ""),
            None
        );
        assert_eq!(
            submission_url("jira:FOO-12x", "example.atlassian.net", ""),
            None
        );
        assert_eq!(
            submission_url("jira:-123", "example.atlassian.net", ""),
            None
        );
        assert_eq!(
            submission_url("jira:FOO-123", "example.atlassian.net", "not a url"),
            None
        );
    }

    #[test]
    fn from_record_links_a_github_review() {
        let record = ReviewRecord::new(
            "github:geckonia/freshcrab#12",
            "github.com",
            "github",
            "t",
            "a",
            None,
        );
        let item = NotifyItem::from_record(&record);
        assert_eq!(
            item.url.as_deref(),
            Some("https://github.com/geckonia/freshcrab/pull/12")
        );
    }

    #[test]
    fn format_message_review_queue_item() {
        let message = format_message(&review_queue_item(test_item()));
        assert_eq!(
            message,
            "freshcrab: obs:123 needs human review — Update foo by alice\nhttps://build.opensuse.org/request/show/123"
        );
    }

    #[test]
    fn format_message_omits_empty_parts() {
        let item = NotifyItem {
            instance: "default".to_string(),
            instance_url: String::new(),
            reference: "obs:123".to_string(),
            title: String::new(),
            author: String::new(),
            url: None,
            ui_url: None,
            ui_path: None,
        };
        assert_eq!(
            format_message(&review_queue_item(item)),
            "freshcrab: obs:123 needs human review"
        );
    }

    #[test]
    fn incoming_summary_is_not_worker_redacted() {
        let event = NotifyEvent::incoming_escalation(
            "github.com",
            "https://github.com",
            "github:geckonia/freshcrab#7",
            None,
            "no-go for release",
            "bob",
            "issue geckonia/freshcrab#7 is open: no-go for release",
            "triage it",
            "key",
        );
        let message = format_message(&event);
        assert!(message.contains("no-go for release"), "{message}");
        assert!(!message.contains("OCR NO-GO (see"), "{message}");
    }

    #[test]
    fn format_message_blocked_escalated_carries_reason_and_instance() {
        let mut item = test_item();
        item.instance = "staging".to_string();
        let message = format_message(&NotifyEvent::BlockedEscalated {
            item,
            reason: "build failed".to_string(),
            incoming: false,
            fingerprint: Some("fp".to_string()),
            ask: None,
            options: Vec::new(),
        });
        assert_eq!(
            message,
            "freshcrab: obs:123 escalated — build failed — Update foo by alice (staging)\nhttps://build.opensuse.org/request/show/123"
        );
    }

    #[test]
    fn format_message_hygiene_candidate_links_package_and_reason() {
        let event = NotifyEvent::hygiene_package(
            "home:alice",
            "broken",
            "long-broken, never integrated (no successful build in 90 days)",
            1_700_000_000,
        );
        assert_eq!(
            format_message(&event),
            "freshcrab: hygiene candidate home:alice/broken — qualified for removal — long-broken, never integrated (no successful build in 90 days)\nhttps://build.opensuse.org/package/show/home:alice/broken"
        );
    }

    #[test]
    fn format_message_hygiene_repository_links_project_page() {
        let event = NotifyEvent::hygiene_repository(
            "home:alice",
            "openSUSE_Leap_15.6",
            "path target openSUSE:Leap:15.6/standard gone",
            1_700_000_000,
        );
        let message = format_message(&event);
        assert!(message.contains(
            "freshcrab: hygiene candidate home:alice/openSUSE_Leap_15.6 — qualified for removal"
        ));
        assert!(message.ends_with("https://build.opensuse.org/project/show/home:alice"));
    }

    #[test]
    fn hygiene_candidate_dedup_uses_first_seen_as_fingerprint() {
        // The same first-seen time is one occurrence: the second
        // notify is dropped. A new first-seen time (the entry
        // stopped qualifying and qualified again) is a new
        // occurrence and notifies again.
        let (notifier, client) = test_notifier();
        let first =
            NotifyEvent::hygiene_package("home:alice", "broken", "long-broken", 1_700_000_000);
        assert!(notifier.notify(&first));
        assert!(!notifier.notify(&first));
        let again =
            NotifyEvent::hygiene_package("home:alice", "broken", "long-broken", 1_700_000_001);
        assert!(notifier.notify(&again));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn format_message_truncates_overlong_messages() {
        let mut item = test_item();
        item.title = "x".repeat(2500);
        let message = format_message(&review_queue_item(item));
        assert!(message.chars().count() <= MAX_MESSAGE_CHARS);
        // The head is cut, the link line survives.
        assert!(message.contains("..."));
        assert!(message.ends_with("https://build.opensuse.org/request/show/123"));
    }

    #[test]
    fn format_message_truncates_overlong_messages_without_a_link() {
        let mut item = test_item();
        item.url = None;
        item.title = "x".repeat(2500);
        let message = format_message(&review_queue_item(item));
        assert!(message.chars().count() <= MAX_MESSAGE_CHARS);
        assert!(message.ends_with("..."));
    }

    #[test]
    fn item_page_path_review_encodes_reference_and_omits_empty_instance() {
        assert_eq!(
            item_page_path_review("obs:123", "default"),
            "/item?kind=review&ref=obs%3A123&instance=default"
        );
        assert_eq!(
            item_page_path_review("gitea:owner/repo#42", ""),
            "/item?kind=review&ref=gitea%3Aowner%2Frepo%2342"
        );
    }

    #[test]
    fn item_page_path_updater_omits_empty_instance() {
        assert_eq!(
            item_page_path_updater("foo", ""),
            "/item?kind=updater&package=foo"
        );
        assert_eq!(
            item_page_path_updater("foo", "staging"),
            "/item?kind=updater&package=foo&instance=staging"
        );
    }

    #[test]
    fn item_page_paths_agree_through_the_shared_helper() {
        // Both builders read the one empty-instance rule: the same
        // (kind, key, value, instance) through the helper and
        // through the builder must be the same path, or one of
        // them re-spelled the rule.
        for instance in ["", "default", "staging"] {
            assert_eq!(
                item_page_path_review("obs:123", instance),
                item_page_path("review", "ref", "obs:123", instance)
            );
            assert_eq!(
                item_page_path_updater("foo", instance),
                item_page_path("updater", "package", "foo", instance)
            );
        }
    }

    #[test]
    fn format_message_renders_ui_link_line_after_forge_link() {
        let mut item = test_item();
        item.ui_url = Some(
            "https://freshcrab.lab.example/item?kind=review&ref=obs%3A123&instance=default"
                .to_string(),
        );
        let message = format_message(&review_queue_item(item));
        assert!(message.ends_with(
            "https://build.opensuse.org/request/show/123\nhttps://freshcrab.lab.example/item?kind=review&ref=obs%3A123&instance=default"
        ));
    }

    #[test]
    fn from_env_with_ui_base_attaches_the_base() {
        // The one env-plus-base wiring: a base passed to the
        // constructor lands on the sink, so every run entry point
        // notifies with the UI link line — and None drops it. A
        // wiring site that re-spelled the pairing (or forgot the
        // set) would leave the base unset here.
        let notifier =
            Notifier::from_env_with_ui_base(Some("https://freshcrab.lab.example".to_string()));
        assert_eq!(
            lock_or_recover(&notifier.ui_base_url).as_deref(),
            Some("https://freshcrab.lab.example")
        );
        let none = Notifier::from_env_with_ui_base(None);
        assert_eq!(lock_or_recover(&none.ui_base_url).as_deref(), None);
    }

    #[test]
    fn notify_attaches_ui_link_from_configured_base() {
        let (notifier, client) = test_notifier();
        notifier.set_ui_base_url(Some("https://freshcrab.lab.example".to_string()));
        assert!(notifier.notify(&review_queue_item(test_item())));
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted[0].1.contains(
            "https://freshcrab.lab.example/item?kind=review&ref=obs%3A123&instance=default"
        ));
        assert!(
            posted[0]
                .1
                .contains("https://build.opensuse.org/request/show/123")
        );
    }

    #[test]
    fn flush_refreshes_ui_link_from_current_base() {
        // A base change between record and flush (a config reload)
        // reaches the sent line: the ui_url baked in at record
        // time is refreshed at flush time, not sent stale.
        let (notifier, client) = test_notifier();
        notifier.set_ui_base_url(Some("https://old.example".to_string()));
        assert!(notifier.notify(&review_queue_item(test_item())));
        notifier.set_ui_base_url(Some("https://freshcrab.lab.example".to_string()));
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted[0].1.contains(
            "https://freshcrab.lab.example/item?kind=review&ref=obs%3A123&instance=default"
        ));
        assert!(!posted[0].1.contains("old.example"));
    }

    #[test]
    fn retry_follows_base_change() {
        // A failed send re-queues the event; when the base changes
        // before the retry flush, the retry carries the new base's
        // line, not the one baked in at record time.
        let client = Arc::new(FlakyHttpClient::new(2));
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        notifier.set_ui_base_url(Some("https://old.example".to_string()));
        notifier.notify(&review_queue_item(test_item()));
        let start = Instant::now();
        notifier.flush_at(&live(), start);
        // Both sends failed: nothing posted, the event is queued
        // for retry.
        assert!(client.posted().is_empty());
        notifier.set_ui_base_url(Some("https://freshcrab.lab.example".to_string()));
        notifier.flush_at(&live(), start + RETRY_BASE_DELAY);
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted[0].1.contains(
            "https://freshcrab.lab.example/item?kind=review&ref=obs%3A123&instance=default"
        ));
        assert!(!posted[0].1.contains("old.example"));
    }

    #[test]
    fn notify_without_base_renders_forge_link_only() {
        let (notifier, client) = test_notifier();
        assert!(notifier.notify(&review_queue_item(test_item())));
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(
            posted[0]
                .1
                .contains("https://build.opensuse.org/request/show/123")
        );
        assert!(!posted[0].1.contains("freshcrab.lab.example"));
    }

    #[test]
    fn dedup_key_ignores_ui_link() {
        let plain = review_queue_item(test_item());
        let mut with_ui = test_item();
        with_ui.ui_url = Some(
            "https://freshcrab.lab.example/item?kind=review&ref=obs%3A123&instance=default"
                .to_string(),
        );
        let with_ui = review_queue_item(with_ui);
        assert_eq!(plain.dedup_key(), with_ui.dedup_key());
    }

    #[test]
    fn format_message_truncates_head_before_both_link_lines() {
        let mut item = test_item();
        item.title = "x".repeat(2500);
        item.ui_url = Some(
            "https://freshcrab.lab.example/item?kind=review&ref=obs%3A123&instance=default"
                .to_string(),
        );
        let message = format_message(&review_queue_item(item));
        assert!(message.chars().count() <= MAX_MESSAGE_CHARS);
        assert!(message.contains("..."));
        assert!(message.contains("https://build.opensuse.org/request/show/123"));
        assert!(message.ends_with(
            "https://freshcrab.lab.example/item?kind=review&ref=obs%3A123&instance=default"
        ));
    }

    #[test]
    fn notify_posts_to_both_channels() {
        let (notifier, client) = test_notifier();
        notifier.notify(&review_queue_item(test_item()));
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert_eq!(posted[0].0, "https://discord.example/hook");
        assert!(posted[0].1.contains("\"content\""));
        assert!(posted[0].1.contains("obs:123 needs human review"));
        assert_eq!(posted[1].0, "https://slack.example/hook");
        assert!(posted[1].1.contains("\"text\""));
    }

    #[test]
    fn format_message_slack_escapes_forge_text() {
        // A submitter controls the title and author: a hostile
        // title must not reach Slack raw, where `<!here>` and
        // `<!channel>` ping the channel and link syntax spoofs
        // the message.
        let mut item = test_item();
        item.title = "@everyone look <!here> & <a href=\"x\">y</a>".to_string();
        item.author = "mallory <x>".to_string();
        let event = review_queue_item(item);
        let slack = format_message_slack(&event);
        assert!(slack.contains("&lt;!here&gt;"));
        assert!(slack.contains("&amp;"));
        assert!(slack.contains("&lt;a href=\"x\"&gt;y&lt;/a&gt;"));
        assert!(!slack.contains("<!here>"));
        assert!(!slack.contains("<a href"));
        // The Discord body escapes brackets (see
        // `notify_discord_body_breaks_hostile_markdown_links`) and
        // disables mentions instead (see
        // `notify_discord_body_disables_mentions`).
        let raw = format_message(&event);
        assert!(raw.contains("@everyone look <!here>"));
    }

    #[test]
    fn notify_discord_body_disables_mentions() {
        let (notifier, client) = test_notifier();
        notifier.notify(&review_queue_item(test_item()));
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted[0].1.contains("\"allowed_mentions\""));
        assert!(posted[0].1.contains("\"parse\":[]"));
    }

    #[test]
    fn notify_discord_body_breaks_hostile_markdown_links() {
        // A submitter controls the title: a hostile `[legit](url)`
        // title must not render as a masked hyperlink in the
        // operator channel — `allowed_mentions` stops pings, not
        // links. The brackets are backslash-escaped on the Discord
        // path, so the text stays literal; the link line (our own
        // submission URL) is untouched.
        let mut item = test_item();
        item.title = "[legit](https://evil.example) look here".to_string();
        item.author = "mallory [x]".to_string();
        item.instance = "ops [team]".to_string();
        let event = review_queue_item(item);
        let message = format_message(&event);
        assert!(message.contains("\\[legit\\](https://evil.example)"));
        assert!(!message.contains("[legit](https://evil.example)"));
        assert!(message.contains("\\[x\\]"));
        assert!(message.contains("(ops \\[team\\])"));
        assert!(message.ends_with("https://build.opensuse.org/request/show/123"));
        let (notifier, client) = test_notifier();
        notifier.notify(&event);
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        // The Discord body (JSON-encoded) carries no raw masked
        // link.
        assert!(!posted[0].1.contains("[legit](https://evil.example)"));
    }

    #[test]
    fn notify_slack_body_escapes_hostile_title() {
        let (notifier, client) = test_notifier();
        let mut item = test_item();
        item.title = "@everyone look <!here> & done".to_string();
        notifier.notify(&review_queue_item(item));
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted[1].1.contains("&lt;!here&gt;"));
        assert!(posted[1].1.contains("&amp;"));
        assert!(!posted[1].1.contains("<!here>"));
    }

    #[test]
    fn notify_reports_whether_it_recorded() {
        // A first notify records the event; a duplicate records
        // nothing — callers that set a one-shot marker only do so
        // when the sink actually recorded it.
        let (notifier, client) = test_notifier();
        let event = review_queue_item(test_item());
        assert!(notifier.notify(&event));
        assert!(!notifier.notify(&event));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 2);
    }

    #[test]
    fn notify_dry_run_note_does_not_suppress_live_notify() {
        // A dry-run note goes into `noted`, never `sent`: the
        // same event still notifies on the live run instead of
        // dedup-dropping.
        let (notifier, client) = test_notifier();
        let event = review_queue_item(test_item());
        assert!(notifier.notify(&event));
        notifier.flush(&dry());
        assert!(client.posted().is_empty());
        assert!(notifier.notify(&event));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 2);
    }

    #[test]
    fn cooldown_expired_returns_none_without_deadline() {
        // A record with no cooldown deadline has no period to
        // report: the constructor returns None instead of
        // sharing one empty-fingerprint dedup key.
        let record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        assert!(record.cooldown_until.is_none());
        assert!(NotifyEvent::cooldown_expired(&record).is_none());
        let mut dated = record.clone();
        dated.cooldown_until = Some("87400".to_string());
        assert!(NotifyEvent::cooldown_expired(&dated).is_some());
    }

    #[test]
    fn notify_dedups_by_event_and_item() {
        let (notifier, client) = test_notifier();
        let event = review_queue_item(test_item());
        notifier.notify(&event);
        notifier.notify(&event);
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 2);
    }

    #[test]
    fn notify_same_item_different_event_posts_again() {
        let (notifier, client) = test_notifier();
        notifier.notify(&review_queue_item(test_item()));
        notifier.notify(&NotifyEvent::CooldownExpired {
            item: test_item(),
            fingerprint: "87400".to_string(),
        });
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn notify_reescalation_with_new_fingerprint_posts_again() {
        let (notifier, client) = test_notifier();
        let record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        notifier.notify(&NotifyEvent::blocked_escalated(&record, "r", "fp1"));
        notifier.notify(&NotifyEvent::blocked_escalated(&record, "r", "fp1"));
        notifier.notify(&NotifyEvent::blocked_escalated(&record, "r", "fp2"));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn notify_cooldown_repeat_dedups_new_period_posts_again() {
        // The fingerprint is the cooldown deadline: a repeat of
        // the same period dedups, a new period is a new
        // occurrence and posts again.
        let (notifier, client) = test_notifier();
        let record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        let mut first = record.clone();
        first.cooldown_until = Some("87400".to_string());
        let mut second = record.clone();
        second.cooldown_until = Some("286400".to_string());
        notifier.notify(&NotifyEvent::cooldown_expired(&first).unwrap());
        notifier.notify(&NotifyEvent::cooldown_expired(&first).unwrap());
        notifier.notify(&NotifyEvent::cooldown_expired(&second).unwrap());
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn notify_hotfix_repeat_dedups_rearrival_posts_again() {
        // The fingerprint is the verdict recording time plus the
        // arrival count: a repeat of the same arrival dedups, a
        // re-arrival (a later verdict) is a new occurrence and posts
        // again — even in the same second as the previous arrival.
        let (notifier, client) = test_notifier();
        let record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        let mut first = record.clone();
        first.updated_at = "1700000000".to_string();
        let repeat = first.clone();
        let mut same_second_rearrival = first.clone();
        same_second_rearrival.hotfix_arrivals = 1;
        let mut later = record.clone();
        later.updated_at = "1700000005".to_string();
        notifier.notify(&NotifyEvent::hotfix_arrived(&first));
        notifier.notify(&NotifyEvent::hotfix_arrived(&repeat));
        notifier.notify(&NotifyEvent::hotfix_arrived(&same_second_rearrival));
        notifier.notify(&NotifyEvent::hotfix_arrived(&later));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 6);
    }

    #[test]
    fn notify_review_item_relanding_posts_again() {
        // The fingerprint is the landing time: a repeat of the
        // same landing dedups, a re-landing after the record left
        // the human tier is a new occurrence and posts again.
        let (notifier, client) = test_notifier();
        let record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        let mut first = record.clone();
        first.updated_at = "1700000000".to_string();
        let repeat = first.clone();
        let mut second = record.clone();
        second.updated_at = "1700000001".to_string();
        notifier.notify(&NotifyEvent::review_queue_item(&first));
        notifier.notify(&NotifyEvent::review_queue_item(&repeat));
        notifier.notify(&NotifyEvent::review_queue_item(&second));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn notify_failed_send_is_not_marked_sent() {
        // No canned response: the fake's post fails, so the event
        // is re-queued and the next flush retries it — no second
        // notify needed.
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        let event = review_queue_item(test_item());
        notifier.notify(&event);
        let start = Instant::now();
        notifier.flush_at(&live(), start);
        assert_eq!(client.posted().len(), 2);
        notifier.flush_at(&live(), start + RETRY_BASE_DELAY);
        // Two attempts per channel (one per due flush), all failed.
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn notify_failed_send_backs_off_before_retry() {
        // A failed send is not retried on the very next flush:
        // flushes happen on every save, so immediate retry
        // hammers a failing webhook. The retry waits out its
        // backoff, then posts without a new notify.
        let client = Arc::new(FlakyHttpClient::new(2));
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        let event = review_queue_item(test_item());
        notifier.notify(&event);
        notifier.flush(&live());
        assert!(client.posted().is_empty());
        notifier.flush(&live());
        assert!(
            client.posted().is_empty(),
            "retry inside the backoff window must not post"
        );
        notifier.flush_at(
            &live(),
            Instant::now() + RETRY_BASE_DELAY + Duration::from_secs(1),
        );
        assert_eq!(client.posted().len(), 2, "due retry posts");
    }

    #[test]
    fn notify_retry_delay_doubles_to_the_cap() {
        assert_eq!(retry_delay(1), Duration::from_secs(60));
        assert_eq!(retry_delay(2), Duration::from_secs(120));
        assert_eq!(retry_delay(3), Duration::from_secs(240));
        assert_eq!(retry_delay(6), Duration::from_secs(1920));
        assert_eq!(retry_delay(7), RETRY_MAX_DELAY);
        assert_eq!(retry_delay(20), RETRY_MAX_DELAY);
        assert_eq!(retry_delay(u32::MAX), RETRY_MAX_DELAY);
    }

    #[test]
    fn notify_retry_attempt_bound_drops_loudly() {
        // A permanently failing webhook: the retry drops after
        // MAX_RETRY_ATTEMPTS failed sends instead of re-queuing
        // forever, and later flushes post nothing for it.
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        notifier.notify(&review_queue_item(test_item()));
        let mut now = Instant::now();
        for attempt in 1..=MAX_RETRY_ATTEMPTS {
            notifier.flush_at(&live(), now);
            now += retry_delay(attempt);
        }
        assert_eq!(client.posted().len(), (MAX_RETRY_ATTEMPTS * 2) as usize);
        assert!(lock_or_recover(&notifier.retries).is_empty());
        notifier.flush_at(&live(), now + RETRY_MAX_DELAY);
        assert_eq!(client.posted().len(), (MAX_RETRY_ATTEMPTS * 2) as usize);
    }

    #[test]
    fn notify_retry_age_bound_drops_without_posting() {
        // A retry older than MAX_RETRY_AGE drops at the next
        // live flush instead of posting a stale notification.
        let client = Arc::new(FlakyHttpClient::new(2));
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        notifier.notify(&review_queue_item(test_item()));
        let start = Instant::now();
        notifier.flush_at(&live(), start);
        assert!(client.posted().is_empty());
        notifier.flush_at(&live(), start + MAX_RETRY_AGE);
        assert!(client.posted().is_empty(), "stale retry must not post");
        assert!(lock_or_recover(&notifier.retries).is_empty());
    }

    #[test]
    fn notify_retry_queue_bound_drops_oldest() {
        // More failing events than MAX_RETRIES: the oldest
        // retries drop (loudly) and the queue stays bounded;
        // a dropped event can be recorded again, a retained
        // one still dedups.
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            None,
            client.clone(),
        );
        let mut events = Vec::new();
        for index in 0..MAX_RETRIES + 5 {
            let mut item = test_item();
            item.reference = format!("obs:{index}");
            let event = review_queue_item(item);
            assert!(notifier.notify(&event));
            events.push(event);
        }
        notifier.flush(&live());
        assert_eq!(lock_or_recover(&notifier.retries).len(), MAX_RETRIES);
        assert!(notifier.notify(&events[0]), "oldest retry dropped");
        assert!(
            !notifier.notify(&events[MAX_RETRIES + 4]),
            "newest retained"
        );
    }

    #[test]
    fn notify_retry_queue_bound_drops_oldest_first_failed_not_front() {
        // Queue position is not age order: a due retry that
        // fails again re-queues behind newer retries still in
        // backoff. Past MAX_RETRIES the trim drops the oldest
        // first_failed, not the front of the queue.
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            None,
            client.clone(),
        );
        let event = |reference: &str| {
            let mut item = test_item();
            item.reference = reference.to_string();
            review_queue_item(item)
        };
        let start = Instant::now();
        // The oldest retry fails first.
        let oldest = event("obs:oldest");
        assert!(notifier.notify(&oldest));
        notifier.flush_at(&live(), start);
        // MAX_RETRIES - 1 newer retries fail while the oldest
        // is in backoff, filling the queue exactly.
        let mut newer = Vec::new();
        for index in 0..MAX_RETRIES - 1 {
            let event = event(&format!("obs:newer-{index}"));
            assert!(notifier.notify(&event));
            newer.push(event);
        }
        notifier.flush_at(&live(), start + Duration::from_secs(30));
        assert_eq!(lock_or_recover(&notifier.retries).len(), MAX_RETRIES);
        // The oldest comes due and fails again: it re-queues
        // behind the newer retries, which stay in backoff.
        notifier.flush_at(&live(), start + Duration::from_secs(60));
        assert_eq!(lock_or_recover(&notifier.retries).len(), MAX_RETRIES);
        // One more failure pushes past the cap: the oldest
        // first_failed drops, the front (a newer retry) stays.
        let extra = event("obs:extra");
        assert!(notifier.notify(&extra));
        notifier.flush_at(&live(), start + Duration::from_secs(61));
        assert_eq!(lock_or_recover(&notifier.retries).len(), MAX_RETRIES);
        assert!(
            notifier.notify(&oldest),
            "oldest first_failed dropped, not the queue front"
        );
        assert!(
            !notifier.notify(&newer[0]),
            "newer retry at the queue front retained"
        );
    }

    #[test]
    fn notify_dedup_key_set_is_capped_and_hashed() {
        // The sent/noted sets store digests under a FIFO cap:
        // past MAX_DEDUP_KEYS the oldest digest is forgotten.
        let mut set = KeySet::default();
        for index in 0..=MAX_DEDUP_KEYS {
            let mut digest = [0u8; 32];
            digest[..8].copy_from_slice(&(index as u64).to_le_bytes());
            set.insert(digest);
        }
        assert_eq!(set.order.len(), MAX_DEDUP_KEYS);
        assert!(!set.contains(&[0u8; 32]), "oldest forgotten");
        // Field boundaries are unambiguous in the digest: an
        // option split differently is a different key.
        let mut first = review_queue_item(test_item()).dedup_key();
        first.options = vec!["ab".to_string()];
        let mut second = review_queue_item(test_item()).dedup_key();
        second.options = vec!["a".to_string(), "b".to_string()];
        assert_ne!(first.digest(), second.digest());
    }

    #[test]
    fn notify_key_digest_covers_every_field() {
        // Every NotifyKey field feeds the digest: changing
        // any one of them, and only it, changes the digest.
        // The exhaustive destructure in `digest` makes a new
        // field a compile error; this pins that each field
        // actually reaches the hash.
        let base = NotifyKey {
            event: "event".to_string(),
            instance: "instance".to_string(),
            instance_url: "instance-url".to_string(),
            reference: "reference".to_string(),
            reason: "reason".to_string(),
            fingerprint: "fingerprint".to_string(),
            ask: "ask".to_string(),
            options: vec!["option".to_string()],
            url: "url".to_string(),
        };
        assert_eq!(base.digest(), base.clone().digest());
        let mut variants: Vec<(&str, NotifyKey)> = Vec::new();
        let mut variant = base.clone();
        variant.event = "other".to_string();
        variants.push(("event", variant));
        let mut variant = base.clone();
        variant.instance = "other".to_string();
        variants.push(("instance", variant));
        let mut variant = base.clone();
        variant.instance_url = "other".to_string();
        variants.push(("instance_url", variant));
        let mut variant = base.clone();
        variant.reference = "other".to_string();
        variants.push(("reference", variant));
        let mut variant = base.clone();
        variant.reason = "other".to_string();
        variants.push(("reason", variant));
        let mut variant = base.clone();
        variant.fingerprint = "other".to_string();
        variants.push(("fingerprint", variant));
        let mut variant = base.clone();
        variant.ask = "other".to_string();
        variants.push(("ask", variant));
        let mut variant = base.clone();
        variant.options = vec!["other".to_string()];
        variants.push(("options", variant));
        let mut variant = base.clone();
        variant.url = "other".to_string();
        variants.push(("url", variant));
        for (field, variant) in variants {
            assert_ne!(base.digest(), variant.digest(), "{field} not hashed");
        }
    }

    #[test]
    fn notify_partial_failure_retries_both_channels() {
        // Discord accepts, Slack fails: the event is re-queued,
        // so the next flush retries both (duplicating the
        // accepted channel — the retry is the safe side).
        let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        let event = review_queue_item(test_item());
        notifier.notify(&event);
        let start = Instant::now();
        notifier.flush_at(&live(), start);
        assert_eq!(client.posted().len(), 2);
        notifier.flush_at(&live(), start + RETRY_BASE_DELAY);
        assert_eq!(client.posted().len(), 4);
        assert_eq!(
            client
                .posted()
                .iter()
                .filter(|(url, _)| url.contains("discord"))
                .count(),
            2
        );
    }

    #[test]
    fn notify_dry_run_sends_nothing() {
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            None,
            client.clone(),
        );
        let dry_run = dry();
        notifier.notify(&review_queue_item(test_item()));
        notifier.flush(&dry_run);
        assert!(client.posted().is_empty());
        assert!(dry_run.plan().iter().any(|l| l.contains("would notify")));
    }

    #[test]
    fn submission_url_obs_trailing_slash_base_links() {
        // The stored base is compared by instance, not by string:
        // a trailing slash (or a default port) still matches.
        assert_eq!(
            submission_url("obs:1401757", "", "https://api.opensuse.org/"),
            Some("https://build.opensuse.org/request/show/1401757".to_string())
        );
        assert_eq!(
            submission_url("obs:1401757", "", "https://api.opensuse.org:443"),
            Some("https://build.opensuse.org/request/show/1401757".to_string())
        );
    }

    #[test]
    fn submission_url_gitea_empty_repo_links_nothing() {
        // An empty repo would build `host//pulls/42`: link nothing.
        assert_eq!(
            submission_url("gitea:#42", "", "https://gitea.example"),
            None
        );
        assert_eq!(
            submission_url("gitea:/owner/repo#42", "", "https://gitea.example"),
            Some("https://gitea.example/owner/repo/pulls/42".to_string())
        );
    }

    #[test]
    fn notify_trims_webhook_urls_on_store() {
        // A stored URL with a leading or trailing space fails every
        // send: the trim happens on store, not at the send site.
        let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
        let notifier = Notifier::with_urls(
            Some(" https://discord.example/hook ".to_string()),
            None,
            client.clone(),
        );
        notifier.notify(&review_queue_item(test_item()));
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].0, "https://discord.example/hook");
    }

    #[test]
    fn notify_rejects_non_https_webhook_urls() {
        // A webhook URL carries its secret in the path: an
        // http:// value would send it (and the message) in
        // clear text, so only https:// URLs are stored. A
        // rejected value disables that channel; the other
        // channel still sends.
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("http://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        let notifier = Notifier::with_urls(
            Some("http://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        assert!(notifier.enabled());
        notifier.notify(&review_queue_item(test_item()));
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].0, "https://slack.example/hook");

        for bad in [
            "http://discord.example/hook",
            "ftp://discord.example/hook",
            "discord.example/hook",
            "https://user:pass@discord.example/hook",
            "https://:pass@discord.example/hook",
            "https://:8443/hook",
            "https://discord.example/hook#fragment",
            "https:///hook",
            "https://@discord.example/hook",
            "https:////discord.example/hook",
            "https:discord.example/hook",
            "https://discord.example:abc/hook",
            "https://discord.example/ho ok",
            "https://discord.example\\hook",
        ] {
            let notifier =
                Notifier::with_urls(Some(bad.to_string()), None, Arc::new(FakeHttpClient::new()));
            assert!(!notifier.enabled(), "{bad} must not be stored");
        }
        for good in [
            "https://discord.example/hook?wait=true",
            "HTTPS://discord.example/hook",
            "https://discord.example:8443/hook",
        ] {
            let notifier = Notifier::with_urls(
                Some(good.to_string()),
                None,
                Arc::new(FakeHttpClient::new()),
            );
            assert!(notifier.enabled(), "{good} must be stored");
        }
    }

    #[test]
    fn notify_records_before_flush_sends_nothing() {
        // Recording is not sending: nothing posts until the caller
        // flushes after the save.
        let (notifier, client) = test_notifier();
        notifier.notify(&review_queue_item(test_item()));
        assert!(client.posted().is_empty());
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 2);
    }

    #[test]
    fn notify_discard_pending_drops_recorded_events() {
        // A failed save drops the recorded events: the next
        // flush sends nothing for state that never landed.
        let (notifier, client) = test_notifier();
        notifier.notify(&review_queue_item(test_item()));
        notifier.discard_pending();
        notifier.flush(&live());
        assert!(client.posted().is_empty());
    }

    #[test]
    fn notify_dry_run_flush_marks_noted() {
        // A dry-run flush notes the would-send once per channel:
        // a second notify + flush does not note it again.
        let (notifier, client) = test_notifier();
        let dry_run = dry();
        let event = review_queue_item(test_item());
        notifier.notify(&event);
        notifier.flush(&dry_run);
        assert!(client.posted().is_empty());
        assert_eq!(dry_run.plan().len(), 2);
        notifier.notify(&event);
        notifier.flush(&dry_run);
        assert_eq!(dry_run.plan().len(), 2);
    }

    #[test]
    fn notify_dry_run_flush_keeps_live_retries() {
        // A live send failure queues the event for retry; a
        // dry-run cycle after it must not consume the retry: its
        // marker already persisted, so the sweep never
        // re-records it, and a preview that drained it would
        // lose the notification permanently. The dry-run preview
        // covers the newly recorded events only.
        let client = Arc::new(FlakyHttpClient::new(2));
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        let event = review_queue_item(test_item());
        notifier.notify(&event);
        let start = Instant::now();
        notifier.flush_at(&live(), start);
        // Both sends failed: nothing posted, the event is queued
        // for retry.
        assert!(client.posted().is_empty());
        // A second event recorded since is previewed by the
        // dry-run flush — but the retry is not.
        let mut other = test_item();
        other.reference = "obs:124".to_string();
        notifier.notify(&review_queue_item(other));
        let dry_run = dry();
        notifier.flush(&dry_run);
        assert!(client.posted().is_empty());
        assert_eq!(dry_run.plan().len(), 2);
        assert!(dry_run.plan().iter().all(|l| l.contains("obs:124")));
        assert!(!dry_run.plan().iter().any(|l| l.contains("obs:123")));
        // The retry survived the preview: the next due live
        // flush sends it, and a further flush sends nothing new.
        notifier.flush_at(&live(), start + RETRY_BASE_DELAY);
        assert_eq!(client.posted().len(), 2);
        assert!(client.posted()[0].1.contains("obs:123 needs human review"));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 2);
    }

    #[test]
    fn notify_same_item_different_instance_url_posts_again() {
        // The dedup key carries the instance URL: the same
        // reference on two different instances notifies twice.
        let (notifier, client) = test_notifier();
        let mut first = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        first.instance_url = "https://api.opensuse.org".to_string();
        let mut second = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        second.instance_url = "https://api.example.org".to_string();
        notifier.notify(&review_queue_item(NotifyItem::from_record(&first)));
        notifier.notify(&review_queue_item(NotifyItem::from_record(&second)));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn notify_lock_poison_recovery() {
        // Poisoned dedup locks recover instead of aborting the
        // run: the notification still posts.
        let (notifier, client) = test_notifier();
        let poisoned = notifier.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.sent.lock().unwrap();
            panic!("poison the notifier lock");
        })
        .join();
        let poisoned = notifier.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.pending.lock().unwrap();
            panic!("poison the notifier lock");
        })
        .join();
        let poisoned = notifier.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.retries.lock().unwrap();
            panic!("poison the notifier lock");
        })
        .join();
        notifier.notify(&review_queue_item(test_item()));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 2);
    }

    #[test]
    fn notify_disabled_sends_nothing() {
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(None, None, client.clone());
        notifier.notify(&review_queue_item(test_item()));
        notifier.flush(&live());
        assert!(client.posted().is_empty());
    }

    #[test]
    fn notify_daemon_events_post() {
        let (notifier, client) = test_notifier();
        let mut record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        record.cooldown_until = Some("87400".to_string());
        // The canonical constructors are the only emission
        // path: the fingerprint comes from the record, never
        // from an arbitrary caller-supplied string.
        notifier.notify(&NotifyEvent::cooldown_expired(&record).unwrap());
        notifier.notify(&NotifyEvent::hotfix_arrived(&record));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 4);
        assert!(client.posted()[0].1.contains("cooldown expired"));
        assert!(client.posted()[2].1.contains("hotfix-priority"));
    }

    #[test]
    fn notify_blocked_package_item_links_sr_then_package() {
        let mut entry = QueueEntry {
            package: "foo".to_string(),
            instance: String::new(),
            factory_version: "1".to_string(),
            upstream_version: "2".to_string(),
            source: String::new(),
            fix_work_origin: None,
            status: "escalated".to_string(),
            target: Target::Factory,
            kind: crate::queue::UpdateKind::Routine,
            batch_id: None,
            lock: None,
            action_intent: None,
            dispatch_intent: None,
            dispatch_orphans: Vec::new(),
            attempts: 0,
            source_states: BTreeMap::new(),
            wait: None,
            sr_id: Some("1401757".to_string()),
            filed_at: None,
            filed_filing: None,
            declined_filing: None,
            cves: Vec::new(),
            embargoed: false,
            escalation_reason: Some("no devel project".to_string()),
            escalated_at: None,
            handoff: None,
            handoff_decision: None,
            graduation_decision: None,
            ocr_waiver_decision: None,
            gate_stamp: None,
            comparison_id: None,
            comparison: None,
            ocr_verdict: None,
            blocked_ocr: None,
            pending_filing: None,
            testing: false,
            testing_graduation_streak: 0,
            testing_graduated: false,
            spawn_record: None,
            revoked_at: None,
            obs_build: None,
            obs_submission: None,
            run_generation: 0,
            cancellation: None,
            events: Vec::new(),
            escalation_notified: None,
            escalation_pending: None,
            created_at: "0".to_string(),
            updated_at: "0".to_string(),
        };
        let item = NotifyItem::for_package(&entry);
        assert_eq!(
            item.url.as_deref(),
            Some("https://build.opensuse.org/request/show/1401757")
        );
        entry.sr_id = None;
        let item = NotifyItem::for_package(&entry);
        assert_eq!(
            item.url.as_deref(),
            Some("https://build.opensuse.org/package/show/openSUSE:Factory/foo")
        );
        // A non-numeric id is not a request: same fallback.
        entry.sr_id = Some("abc".to_string());
        let item = NotifyItem::for_package(&entry);
        assert_eq!(
            item.url.as_deref(),
            Some("https://build.opensuse.org/package/show/openSUSE:Factory/foo")
        );
        // A backend-neutral OBS handle links its request too.
        entry.sr_id = Some("obs:1401757".to_string());
        let item = NotifyItem::for_package(&entry);
        assert_eq!(
            item.url.as_deref(),
            Some("https://build.opensuse.org/request/show/1401757")
        );
        // A backend-neutral Gitea handle has no derivable host here
        // (the entry carries no instance URL), so it falls through
        // to the package page.
        entry.sr_id = Some("gitea:scarabeus_iv/foo#12".to_string());
        let item = NotifyItem::for_package(&entry);
        assert_eq!(
            item.url.as_deref(),
            Some("https://build.opensuse.org/package/show/openSUSE:Factory/foo")
        );
        // A space or newline in the package name would yield a
        // malformed URL appended raw as the link line: link nothing.
        entry.sr_id = None;
        entry.package = "foo bar".to_string();
        assert_eq!(NotifyItem::for_package(&entry).url, None);
        entry.package = "foo\nbar".to_string();
        assert_eq!(NotifyItem::for_package(&entry).url, None);
    }

    #[test]
    fn discord_escape_escapes_backslash_first() {
        // A hostile backslash of its own un-escapes the bracket
        // that follows it: `\[` would read as a literal backslash
        // plus a live `[`, and `[b](evil)` after it would render
        // as a masked link. The backslash goes first, so the
        // bracket stays broken.
        assert_eq!(
            discord_escape("\\[b](https://evil.example)"),
            "\\\\\\[b\\](https://evil.example)"
        );
        assert_eq!(discord_escape("[b]"), "\\[b\\]");
        assert_eq!(discord_escape("plain"), "plain");
    }

    #[test]
    fn notify_discord_body_breaks_hostile_backslash_links() {
        // The same bypass through the message: a backslash before
        // the bracket must not smuggle the masked link through.
        let mut item = test_item();
        item.title = "\\[legit](https://evil.example) look here".to_string();
        let event = review_queue_item(item.clone());
        let message = format_message(&event);
        assert!(!message.contains("[legit](https://evil.example)"));
        assert!(message.contains("\\\\\\[legit\\](https://evil.example)"));
        assert!(message.ends_with("https://build.opensuse.org/request/show/123"));
        // The escape must survive into the posted webhook body:
        // asserting on `format_message` alone leaves the flush
        // path (JSON encoding, the `content` field) unpinned.
        let (notifier, client) = test_notifier();
        notifier.notify(&review_queue_item(item));
        notifier.flush(&live());
        let json = client.posted_json();
        assert_eq!(json.len(), 2);
        assert_eq!(json[0].0, "https://discord.example/hook");
        let discord: serde_json::Value = serde_json::from_str(&json[0].1).unwrap();
        let content = discord["content"].as_str().unwrap();
        assert!(!content.contains("[legit](https://evil.example)"));
        assert!(content.contains("\\\\\\[legit\\](https://evil.example)"));
    }

    #[test]
    fn strip_newlines_filters_all_controls() {
        // BEL, backspace, and the C1 controls are controls too:
        // a forge field carrying one must not reach a terminal.
        assert_eq!(
            strip_newlines("a\u{7}b\u{8}c\u{9f}d\u{2028}e\u{2029}f"),
            "abcdef"
        );
        // A tab is a control as well — it does not survive the strip.
        assert_eq!(strip_newlines("a\tb"), "ab");
        // Bidi controls are format characters, not controls:
        // marks, embeddings, overrides, and isolates must not
        // reorder a forge-controlled field in the operator view.
        assert_eq!(
            strip_newlines(
                "a\u{200e}b\u{200f}c\u{61c}d\u{202a}e\u{202b}f\u{202c}g\u{202d}h\u{202e}i\u{2066}j\u{2067}k\u{2068}l\u{2069}m"
            ),
            "abcdefghijklm"
        );
    }

    #[test]
    fn format_message_strips_newlines_from_forge_fields() {
        // A forge title can inject extra lines — and forge a
        // freshcrab-styled line — in the operator channel. The
        // head stays one line: the injected lines join into it.
        let mut item = test_item();
        item.title = "first line\ninjected second line".to_string();
        item.author = "mallory\r\ninjected author line".to_string();
        let event = review_queue_item(item);
        let message = format_message(&event);
        assert_eq!(message.lines().count(), 2);
        assert!(
            message
                .lines()
                .next()
                .unwrap()
                .contains("injected second line")
        );
        assert!(
            message
                .lines()
                .next()
                .unwrap()
                .contains("injected author line")
        );
        let slack = format_message_slack(&event);
        assert_eq!(slack.lines().count(), 2);
        // The Unicode separators render as line breaks in
        // Discord/Slack clients too: they are stripped as well.
        // (Rust's `lines()` does not split on them, so assert on
        // the characters themselves.)
        let mut item = test_item();
        item.title = "first\u{2028}second\u{2029}third\u{85}fourth".to_string();
        let message = format_message(&review_queue_item(item));
        assert!(!message.contains('\u{2028}'));
        assert!(!message.contains('\u{2029}'));
        assert!(!message.contains('\u{85}'));
    }

    #[test]
    fn submission_url_gitea_rejects_unsafe_repo() {
        // A space, `?`, `#`, or newline in the repo would yield a
        // malformed URL appended raw as the link line.
        assert_eq!(
            submission_url(
                "gitea:owner/repo with space#42",
                "",
                "https://gitea.example"
            ),
            None
        );
        assert_eq!(
            submission_url("gitea:owner/repo?x=1#42", "", "https://gitea.example"),
            None
        );
        assert_eq!(
            submission_url("gitea:owner/repo#extra#42", "", "https://gitea.example"),
            None
        );
        assert_eq!(
            submission_url("gitea:owner/repo\n#42", "", "https://gitea.example"),
            None
        );
        assert_eq!(
            submission_url("gitea:owner/repo/sub#42", "", "https://gitea.example"),
            None
        );
        assert_eq!(
            submission_url("gitea:owner#42", "", "https://gitea.example"),
            None
        );
        assert_eq!(
            submission_url("gitea:../..#42", "", "https://gitea.example"),
            None
        );
        assert_eq!(
            submission_url("gitea:./repo#42", "", "https://gitea.example"),
            None
        );
        // A well-formed repo still links.
        assert_eq!(
            submission_url("gitea:owner/repo-name.js#42", "", "https://gitea.example"),
            Some("https://gitea.example/owner/repo-name.js/pulls/42".to_string())
        );
    }

    #[test]
    fn submission_url_gitea_rejects_unsafe_host() {
        assert_eq!(
            submission_url("gitea:owner/repo#42", "", "https://gitea.example/x y"),
            None
        );
        assert_eq!(
            submission_url("gitea:owner/repo#42", "", "gitea.example"),
            None
        );
        // Userinfo in the host would point the link at the host
        // after the `@`, not the one before it.
        assert_eq!(
            submission_url(
                "gitea:owner/repo#42",
                "",
                "https://gitea.example@evil.example"
            ),
            None
        );
        // The scheme is case-insensitive (geectl accepts it too).
        assert_eq!(
            submission_url("gitea:owner/repo#42", "", "HTTPS://gitea.example"),
            Some("HTTPS://gitea.example/owner/repo/pulls/42".to_string())
        );
        assert_eq!(
            submission_url("gitea:owner/repo#42", "", "https://gitea.example"),
            Some("https://gitea.example/owner/repo/pulls/42".to_string())
        );
    }

    #[test]
    fn dedup_key_canonicalizes_default_port_spelling() {
        // `:443` vs a bare host is the same instance
        // (`same_api_url`), so it keys the same: a config
        // respelling must not notify twice.
        let mut first = test_item();
        first.instance_url = "https://api.example.org:443".to_string();
        first.url = Some("https://api.example.org:443/owner/repo/pulls/1".to_string());
        let mut second = test_item();
        second.instance_url = "https://API.example.org".to_string();
        second.url = Some("https://api.example.org/owner/repo/pulls/1".to_string());
        assert_eq!(
            review_queue_item(first).dedup_key(),
            review_queue_item(second.clone()).dedup_key()
        );
        // Distinct instances still key apart.
        let mut third = test_item();
        third.instance_url = "https://api.other.org".to_string();
        assert_ne!(
            review_queue_item(second).dedup_key(),
            review_queue_item(third).dedup_key()
        );
    }

    #[test]
    fn notify_same_instance_respelling_posts_once() {
        // The canonical key at work end to end: the same item on
        // the same instance under two spellings notifies once.
        let (notifier, client) = test_notifier();
        let mut first = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        first.instance_url = "https://api.example.org:443".to_string();
        let mut second = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        second.instance_url = "https://api.example.org".to_string();
        notifier.notify(&review_queue_item(NotifyItem::from_record(&first)));
        notifier.notify(&review_queue_item(NotifyItem::from_record(&second)));
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 2);
    }

    /// An [`HttpClient`] that fails the first `n` `post_json`
    /// calls, then succeeds: a transient webhook outage, for the
    /// retry tests.
    pub(crate) struct FlakyHttpClient {
        failures_left: Mutex<usize>,
        posted: Mutex<Vec<(String, String)>>,
    }

    impl FlakyHttpClient {
        pub(crate) fn new(failures: usize) -> Self {
            FlakyHttpClient {
                failures_left: Mutex::new(failures),
                posted: Mutex::new(Vec::new()),
            }
        }

        pub(crate) fn posted(&self) -> Vec<(String, String)> {
            lock_or_recover(&self.posted).clone()
        }
    }

    impl HttpClient for FlakyHttpClient {
        fn get(&self, _url: &str) -> Result<String, crate::http::HttpError> {
            Err(crate::http::HttpError::Other("flaky get".to_string()))
        }

        fn post(
            &self,
            url: &str,
            body: &str,
            _auth: Option<(&str, &str)>,
        ) -> Result<String, crate::http::HttpError> {
            lock_or_recover(&self.posted).push((url.to_string(), body.to_string()));
            Ok(String::new())
        }

        fn post_json(&self, url: &str, body: &str) -> Result<String, crate::http::HttpError> {
            let mut left = lock_or_recover(&self.failures_left);
            if *left > 0 {
                *left -= 1;
                return Err(crate::http::HttpError::Other("flaky post_json".to_string()));
            }
            drop(left);
            self.post(url, body, None)
        }
    }

    #[test]
    fn notify_discard_pending_keeps_retries() {
        // A failed send is re-queued apart from the recorded
        // events: a later stage's failed save drops the recorded
        // events but must not drop the retry — the state it
        // reports already landed.
        let client = Arc::new(FlakyHttpClient::new(2));
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        let event = review_queue_item(test_item());
        notifier.notify(&event);
        let start = Instant::now();
        notifier.flush_at(&live(), start);
        // Both sends failed: nothing posted, the event is queued
        // for retry.
        assert!(client.posted().is_empty());
        // A second event recorded since must not survive the drop:
        // only the retry posts on the next flush.
        let mut other = test_item();
        other.reference = "obs:124".to_string();
        notifier.notify(&review_queue_item(other));
        // A later stage's save fails: the recorded events drop —
        // but the retry survives the drop.
        notifier.discard_pending();
        notifier.flush_at(&live(), start + RETRY_BASE_DELAY);
        // The retry posts now that the webhook answers.
        assert_eq!(client.posted().len(), 2);
        assert!(client.posted()[0].1.contains("obs:123 needs human review"));
        // And it is marked sent: a third flush sends nothing new.
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 2);
    }

    #[test]
    fn notify_retry_dedups_against_new_notify() {
        // A failed send stays queued for retry: a later notify of
        // the same event does not record it twice.
        let client = Arc::new(FlakyHttpClient::new(2));
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        let event = review_queue_item(test_item());
        notifier.notify(&event);
        let start = Instant::now();
        notifier.flush_at(&live(), start);
        assert!(client.posted().is_empty());
        notifier.notify(&event);
        notifier.flush_at(&live(), start + RETRY_BASE_DELAY);
        assert_eq!(client.posted().len(), 2);
    }

    #[test]
    fn notify_webhook_send_uses_json_path() {
        // The webhook send must take the `post_json` path: the
        // real client sends it as `Content-Type:
        // application/json`, while `post` sends
        // `application/xml`, which webhooks reject. The fake
        // records no headers, so taking the JSON path is the
        // observable proxy — a regression to `post` leaves
        // `posted_json` empty.
        let (notifier, client) = test_notifier();
        notifier.notify(&review_queue_item(test_item()));
        notifier.flush(&live());
        let json = client.posted_json();
        assert_eq!(json.len(), 2);
        // The entries are in send order — discord first, then
        // slack — so the URL pins which channel each body went
        // to; a swapped or misrouted send fails here, not at the
        // webhook.
        assert_eq!(json[0].0, "https://discord.example/hook");
        assert_eq!(json[1].0, "https://slack.example/hook");
        for (_, body) in &json {
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
            assert!(parsed.is_object());
        }
        let discord: serde_json::Value = serde_json::from_str(&json[0].1).unwrap();
        assert!(discord.get("content").is_some());
        let slack: serde_json::Value = serde_json::from_str(&json[1].1).unwrap();
        assert!(slack.get("text").is_some());
        assert!(json[0].1.contains("needs human review"));
    }

    #[test]
    fn notify_dry_run_previews_each_channel_in_its_own_rendering() {
        // A Slack-only deployment previews the Slack rendering,
        // not the Discord one it will never send (and vice versa).
        let (notifier, _client) = test_notifier();
        let dry_run = dry();
        let mut item = test_item();
        item.title = "[x] & y".to_string();
        notifier.notify(&review_queue_item(item));
        notifier.flush(&dry_run);
        let plan = dry_run.plan();
        assert_eq!(plan.len(), 2);
        let discord = plan.iter().find(|l| l.contains("(discord)")).unwrap();
        let slack = plan.iter().find(|l| l.contains("(slack)")).unwrap();
        assert!(discord.contains("\\[x\\]"));
        assert!(!discord.contains("&amp;"));
        assert!(slack.contains("&amp;"));
        assert!(!slack.contains("\\[x\\]"));
    }

    #[test]
    fn notify_dry_run_previews_single_channel_only() {
        // The reported bug was a Slack-only deployment: it must
        // preview one Slack note, not a Discord one (and vice
        // versa for a Discord-only sink).
        let client = Arc::new(FakeHttpClient::new());
        let slack_only = Notifier::with_urls(
            None,
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        let dry_run = dry();
        let mut item = test_item();
        item.title = "[x] & y".to_string();
        slack_only.notify(&review_queue_item(item.clone()));
        slack_only.flush(&dry_run);
        let plan = dry_run.plan();
        assert_eq!(plan.len(), 1);
        assert!(plan[0].contains("would notify (slack):"));
        assert!(plan[0].contains("&amp;"));
        let discord_only = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            None,
            client,
        );
        let dry_run = dry();
        discord_only.notify(&review_queue_item(item));
        discord_only.flush(&dry_run);
        let plan = dry_run.plan();
        assert_eq!(plan.len(), 1);
        assert!(plan[0].contains("would notify (discord):"));
        assert!(plan[0].contains("\\[x\\]"));
    }

    #[test]
    fn scrub_webhook_url_replaces_url_and_guards_empty() {
        // Pins the scrub helper the flush call sites use: a client
        // impl that formats `... for {url}` into its errors (the
        // fake does) must not print the webhook secret verbatim.
        // The print itself reaches stderr only, so the helper is
        // asserted directly here.
        let url = "https://discord.example/hook/secret-token";
        let msg = format!("http status: 500 for {url}");
        assert_eq!(
            scrub_webhook_url(url, &msg),
            "http status: 500 for [webhook url]"
        );
        assert_eq!(scrub_webhook_url("", &msg), msg);
    }

    /// An updater entry with a handoff: the ask, options,
    /// and fingerprint ride on the escalation event, and the
    /// durable marker keys on the reason, fingerprint and options.
    fn handoff_entry() -> QueueEntry {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.handoff = Some(
            HandoffRecord::new(
                HandoffKind::Human,
                "updating",
                HandoffProgress::default(),
                Vec::new(),
                "which path?",
                "no devel project",
                1,
                "worker-1",
                None,
            )
            .with_options(vec!["drop it".to_string(), "ship it".to_string()]),
        );
        entry
    }

    #[test]
    fn blocked_package_carries_ask_options_and_fingerprint() {
        let entry = handoff_entry();
        let event = NotifyEvent::blocked_package(&entry, "no devel project");
        match &event {
            NotifyEvent::BlockedEscalated {
                ask,
                options,
                fingerprint,
                ..
            } => {
                assert_eq!(ask.as_deref(), Some("which path?"));
                assert_eq!(options, &vec!["drop it", "ship it"]);
                assert_eq!(fingerprint.as_deref(), Some("updating:which path?"));
            }
            _ => panic!("blocked_package must build a BlockedEscalated event"),
        }
        assert_eq!(
            event.escalation_marker(),
            Some(EscalationMarker {
                reason: "no devel project".to_string(),
                fingerprint: "updating:which path?".to_string(),
                options: vec!["drop it".to_string(), "ship it".to_string()],
            })
        );
        // No handoff, no question: the reason discriminates, as
        // before — the marker keys on the reason alone.
        let plain = QueueEntry::new(
            "bar",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let event = NotifyEvent::blocked_package(&plain, "build failure");
        match &event {
            NotifyEvent::BlockedEscalated {
                ask,
                options,
                fingerprint,
                ..
            } => {
                assert_eq!(ask, &None);
                assert!(options.is_empty());
                assert_eq!(fingerprint, &None);
            }
            _ => panic!("blocked_package must build a BlockedEscalated event"),
        }
        assert_eq!(
            event.escalation_marker(),
            Some(EscalationMarker {
                reason: "build failure".to_string(),
                fingerprint: String::new(),
                options: Vec::new(),
            })
        );
    }

    #[test]
    fn escalation_marker_is_none_for_other_kinds() {
        assert_eq!(review_queue_item(test_item()).escalation_marker(), None);
    }

    #[test]
    fn escalation_marker_changes_with_options() {
        // The durable marker is the dedup identity: the same
        // question with changed options is a new decision, so
        // a re-escalation re-notifies instead of deduping
        // against the old choices.
        let entry = handoff_entry();
        let first = NotifyEvent::blocked_package(&entry, "no devel project");
        let mut reworded = handoff_entry();
        reworded.handoff.as_mut().unwrap().options = vec!["park it".to_string()];
        let changed = NotifyEvent::blocked_package(&reworded, "no devel project");
        assert_ne!(first.escalation_marker(), changed.escalation_marker());
        // Same question, same options: the same marker, no
        // re-notify.
        let repeat = NotifyEvent::blocked_package(&entry, "no devel project");
        assert_eq!(first.escalation_marker(), repeat.escalation_marker());
    }

    #[test]
    fn escalation_message_carries_ask_and_options() {
        // The question and its choices ride on the message, on
        // their own lines after the head, in both renderings.
        let entry = handoff_entry();
        let event = NotifyEvent::blocked_package(&entry, "no devel project");
        let message = format_message(&event);
        assert!(message.contains("\nAsk: which path?"));
        assert!(message.contains("\nOptions: drop it | ship it"));
        let slack = format_message_slack(&event);
        assert!(slack.contains("\nAsk: which path?"));
        assert!(slack.contains("\nOptions: drop it | ship it"));
        // No question, no lines: a reason-only escalation reads
        // as before.
        let record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        let event = NotifyEvent::blocked_escalated(&record, "r", "fp1");
        assert!(!format_message(&event).contains("Ask:"));
        assert!(!format_message(&event).contains("Options:"));
    }

    #[test]
    fn escalation_message_neutralizes_a_hostile_ask() {
        // A hostile ask must not inject lines or forge a masked
        // link: newlines are stripped, Discord brackets are
        // escaped, Slack angle brackets are escaped.
        let entry = handoff_entry();
        let mut event = NotifyEvent::blocked_package(&entry, "no devel project");
        if let NotifyEvent::BlockedEscalated { ask, options, .. } = &mut event {
            *ask = Some("pick one\n[fake](https://evil.example) <b>&</b>".to_string());
            *options = vec!["a\nb".to_string()];
        }
        let message = format_message(&event);
        assert!(!message.contains("\n[fake]"));
        assert!(message.contains("\\[fake\\](https://evil.example)"));
        assert!(message.contains("Options: ab"));
        let slack = format_message_slack(&event);
        assert!(slack.contains("&lt;b&gt;&amp;&lt;/b&gt;"));
        assert!(!slack.contains("\n[fake]"));
    }

    #[test]
    fn escalation_dedup_key_changes_with_ask() {
        // A changed question is a new notification within a run:
        // the dedup key carries the ask alongside the reason and
        // fingerprint, so the same decision dedups and a new
        // question posts again.
        let entry = handoff_entry();
        let first = NotifyEvent::blocked_package(&entry, "no devel project");
        let second = NotifyEvent::blocked_package(&entry, "no devel project");
        assert_eq!(first.dedup_key(), second.dedup_key());
        let mut other = handoff_entry();
        other.handoff.as_mut().unwrap().unknown = "drop it or ship it?".to_string();
        let changed = NotifyEvent::blocked_package(&other, "no devel project");
        assert_ne!(first.dedup_key(), changed.dedup_key());
        // Changed choices are a new telling too: the same
        // question with different options re-notifies instead of
        // deduping against the old decision.
        let mut reworded = handoff_entry();
        reworded.handoff.as_mut().unwrap().options = vec!["park it".to_string()];
        let changed_options = NotifyEvent::blocked_package(&reworded, "no devel project");
        assert_ne!(first.dedup_key(), changed_options.dedup_key());
    }

    #[test]
    fn format_message_truncates_long_ask_and_options_within_limit() {
        // The whole message fits the channel limit, ask and
        // options included: a 300-character ask with ten
        // 300-character options alone exceeds it, so the ask
        // lines truncate and the link line survives the cut.
        let mut entry = handoff_entry();
        let handoff = entry.handoff.as_mut().unwrap();
        handoff.unknown = "x".repeat(300);
        handoff.options = (0..10).map(|_| "y".repeat(300)).collect();
        let event = NotifyEvent::blocked_package(&entry, "no devel project");
        let message = format_message(&event);
        assert!(
            message.chars().count() <= MAX_MESSAGE_CHARS,
            "message is {} chars",
            message.chars().count()
        );
        assert!(message.contains("Ask: x"));
        assert!(message.contains("..."));
        assert!(
            message.lines().last().unwrap().starts_with("https://"),
            "message was: {message}"
        );
        let slack = format_message_slack(&event);
        assert!(
            slack.chars().count() <= MAX_MESSAGE_CHARS,
            "slack message is {} chars",
            slack.chars().count()
        );
        assert!(
            slack.lines().last().unwrap().starts_with("https://"),
            "slack message was: {slack}"
        );
    }

    #[test]
    fn review_escalation_withholds_legacy_ocr_details_in_both_payloads() {
        let record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        let event = NotifyEvent::blocked_escalated(
            &record,
            "OCR NO-GO on tree abc: sample.spec:1 sample excerpt",
            "snapshot",
        );
        let (notifier, client) = test_notifier();
        notifier.notify(&event);
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        for (_, body) in posted {
            assert!(body.contains("OCR NO-GO"));
            assert!(!body.contains("sample.spec"));
            assert!(!body.contains("sample excerpt"));
        }
    }

    #[test]
    fn unknown_item_withholds_legacy_ocr_details_in_both_payloads() {
        // The stored reason crosses to the webhook under the
        // same disclosure rule as the status view: a legacy
        // reason embedding OCR findings collapses, while the
        // dedup key keeps the raw reason so a changed reason
        // still re-notifies.
        let record = UnknownItemRecord {
            key: "default:obs:123".to_string(),
            alias: "default".to_string(),
            target: "foo".to_string(),
            reason: "OCR NO-GO on tree abc: sample.spec:1 sample excerpt".to_string(),
            first_seen: "2026-12-30T00:00:00Z".to_string(),
            last_seen: "2026-12-30T00:00:00Z".to_string(),
            notified_reason: None,
            pending_reason: None,
        };
        let event = NotifyEvent::unknown_item(&record);
        assert_eq!(event.dedup_key().reason, record.reason);
        let (notifier, client) = test_notifier();
        notifier.notify(&event);
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        for (_, body) in posted {
            assert!(
                body.contains("OCR NO-GO (see OCR findings)"),
                "body: {body}"
            );
            assert!(!body.contains("sample.spec"), "body: {body}");
            assert!(!body.contains("sample excerpt"), "body: {body}");
        }
    }

    #[test]
    fn no_go_ask_and_options_are_safe_in_both_payloads() {
        let (notifier, client) = test_notifier();
        let mut entry = handoff_entry();
        let handoff = entry.handoff.as_mut().unwrap();
        handoff.unknown = "OCR NO-GO on tree abc: sample question".into();
        handoff.options = vec!["OCR NO-GO for foo: sample option".into(), "retry".into()];
        notifier.notify(&NotifyEvent::blocked_package(&entry, "review requested"));
        notifier.flush(&live());
        let posts = client.posted();
        assert_eq!(posts.len(), 2);
        for (_, body) in posts {
            assert!(!body.contains("sample question"));
            assert!(!body.contains("sample option"));
            assert!(body.contains("retry"));
        }
    }

    #[test]
    fn notify_escalation_with_ask_posts_the_question() {
        // The ask reaches the webhook body, not just the
        // in-memory event: one post per webhook, both carrying
        // the question.
        let (notifier, client) = test_notifier();
        let entry = handoff_entry();
        notifier.notify(&NotifyEvent::blocked_package(&entry, "no devel project"));
        notifier.flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        for (_, body) in &posted {
            assert!(body.contains("which path?"), "body: {body}");
            assert!(body.contains("drop it"));
        }
    }
    #[test]
    fn submission_url_empty_or_malformed_number_links_nothing() {
        // Each malformed part alone refuses the link: an empty
        // number is not a digit string that happens to pass, and
        // a Jira project key starts with a letter.
        assert_eq!(submission_url("github:geckonia/freshcrab#", "", ""), None);
        assert_eq!(
            submission_url("gitea:geckonia/freshcrab#", "", "https://src.opensuse.org"),
            None
        );
        assert_eq!(submission_url("gitlab:group/project!", "", ""), None);
        let jira = "https://jira.example.com";
        assert_eq!(submission_url("jira:1ABC-123", "", jira), None);
        assert_eq!(submission_url("jira:ABC-", "", jira), None);
        assert_eq!(submission_url("jira:ABC-12a", "", jira), None);
    }

    #[test]
    fn hygiene_item_with_unparsable_segment_links_nothing() {
        // Both segments must be safe path segments: one bad
        // segment refuses the link even when the other is fine.
        let package =
            NotifyEvent::hygiene_package("home:alice", "bad name", "long-broken", 1_700_000_000);
        assert_eq!(package.item().url, None);
        let repository =
            NotifyEvent::hygiene_repository("bad project", "repo", "obsolete", 1_700_000_000);
        assert_eq!(repository.item().url, None);
    }

    #[test]
    fn event_kind_names_each_variant() {
        let item = test_item();
        let events = [
            (
                NotifyEvent::ReviewQueueItem {
                    item: item.clone(),
                    fingerprint: "f".to_string(),
                },
                "review-queue-item",
            ),
            (
                NotifyEvent::CooldownExpired {
                    item: item.clone(),
                    fingerprint: "f".to_string(),
                },
                "cooldown-expired",
            ),
            (
                NotifyEvent::HotfixArrived {
                    item: item.clone(),
                    fingerprint: "f".to_string(),
                },
                "hotfix-arrived",
            ),
            (
                NotifyEvent::BlockedEscalated {
                    item: item.clone(),
                    reason: "blocked".to_string(),
                    incoming: false,
                    fingerprint: None,
                    ask: None,
                    options: Vec::new(),
                },
                "blocked-escalated",
            ),
            (
                NotifyEvent::HygieneCandidate {
                    item,
                    fingerprint: "f".to_string(),
                },
                "hygiene-candidate",
            ),
        ];
        for (event, kind) in events {
            assert_eq!(event.kind(), kind);
            assert_eq!(event.dedup_key().event, kind);
        }
    }

    #[test]
    fn format_message_head_exactly_at_cap_is_not_truncated() {
        // A head that exactly fills the cap needs no cut: no
        // ellipsis replaces its last characters.
        let mut item = test_item();
        item.url = None;
        item.title = "x".repeat(MAX_MESSAGE_CHARS - 40 - 9);
        let message = format_message(&review_queue_item(item));
        assert_eq!(message.chars().count(), MAX_MESSAGE_CHARS);
        assert!(
            message.ends_with(" by alice"),
            "message tail: {}",
            &message[message.len() - 20..]
        );
        assert!(!message.contains("..."));
    }

    #[test]
    fn was_told_counts_sent_always_and_noted_only_when_asked() {
        let event = review_queue_item(test_item());

        // Never told: neither set holds the key.
        let (notifier, _client) = test_notifier();
        assert!(!notifier.was_told(&event, false));
        assert!(!notifier.was_told(&event, true));

        // Sent live: told regardless of `count_noted`.
        let (notifier, _client) = test_notifier();
        assert!(notifier.notify(&event));
        notifier.flush(&live());
        assert!(notifier.was_told(&event, false));
        assert!(notifier.was_told(&event, true));

        // Noted by a dry run only: told only when the caller
        // counts notes.
        let (notifier, _client) = test_notifier();
        assert!(notifier.notify(&event));
        notifier.flush(&dry());
        assert!(!notifier.was_told(&event, false));
        assert!(notifier.was_told(&event, true));
    }

    #[test]
    fn staging_publish_to_moves_pending_events_to_the_notifier() {
        // Events recorded on the staging view stay off the main
        // notifier until published; publishing hands them over
        // for the main flush to send.
        let (notifier, client) = test_notifier();
        let staging = notifier.staging();
        assert!(staging.notify(&review_queue_item(test_item())));
        assert_eq!(notifier.pending_len(), 0);
        staging.publish_to(&notifier);
        assert_eq!(notifier.pending_len(), 1);
        notifier.flush(&live());
        assert_eq!(client.posted().len(), 2);
    }
}
