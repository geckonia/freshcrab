//! Notification hooks (Discord and Slack webhooks) for items needing
//! human attention (issue #38).
//!
//! The four events:
//!
//! - an item lands in the human review queue (classification
//!   lands it in the `mid`/`human` tier)
//! - a self-owned submission's cooldown expires (24 hours; emitted by
//!   the daemon — the cooldown mechanism lives there, so nothing in
//!   the queue calls that constructor yet)
//! - a hotfix-priority item arrives (agent-found small fixes, ordered
//!   first; emitted by the daemon — the hotfix queue lives there, so
//!   nothing in the queue calls that constructor yet)
//! - an item becomes blocked or escalated (`ReviewQueue::escalate`,
//!   `Queue::escalate`)
//!
//! Informational only: the message carries the item handle, its
//! state, and a link to the submission on the forge (and to the
//! package on the forge for updater entries). Approval stays on the
//! forge: a notification never carries an approve action.
//!
//! Webhook URLs live outside the repo, in environment variables
//! (`FRESHCRAB_DISCORD_WEBHOOK_URL`, `FRESHCRAB_SLACK_WEBHOOK_URL`),
//! like all other credentials. One URL per channel per deployment;
//! all events are on by default. No URL configured means no
//! notifications on that channel.
//!
//! Rate limiting is dedup by (event, item): each (event, instance,
//! reference, link) notifies at most once per process, with the
//! escalation fingerprint (review records) or the reason (updater
//! entries) discriminating a re-escalation from a repeat. The link
//! is part of the key so an instance-alias rebound — same ref, new
//! link — notifies again instead of leaving the human with the
//! stale link. A failed send is never marked sent, so a later
//! notify in the same process retries it; a later state change
//! re-notifies across runs. A notification failure never fails
//! the run: it is a stderr warning, and the queue state change
//! it reports still stands.
//!
//! In dry-run, nothing is sent: the would-send is printed to stderr
//! instead, like every other would-do in the codebase.

use crate::http::{HttpClient, UreqClient};
use crate::queue::QueueEntry;
use crate::review_queue::ReviewRecord;
use geectl::obs::OBS_API_BASE;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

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
    /// The handle: `obs:<id>` / `gitea:<owner>/<repo>#<number>` for
    /// review records, the package name for updater entries.
    pub reference: String,
    pub title: String,
    pub author: String,
    /// The link to the submission on the forge, when one can be
    /// built from the handle and the instance.
    pub url: Option<String>,
}

impl NotifyItem {
    /// The item for a review record: the handle, title, author, and
    /// the submission link from the record's reference and instance
    /// URL.
    pub fn from_record(record: &ReviewRecord) -> Self {
        NotifyItem {
            instance: record.instance.clone(),
            reference: record.reference.clone(),
            title: record.title.clone(),
            author: record.author.clone(),
            url: submission_url(&record.reference, &record.instance_url),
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
            .filter(|sr_id| !sr_id.is_empty() && sr_id.chars().all(|c| c.is_ascii_digit()))
            .map(|sr_id| format!("{OBS_WEB_BASE}/request/show/{sr_id}"))
            .or_else(|| {
                Some(format!(
                    "{OBS_WEB_BASE}/package/show/{}/{}",
                    entry.target.obs_project(),
                    entry.package
                ))
            });
        NotifyItem {
            instance: "default".to_string(),
            reference: entry.package.clone(),
            title: String::new(),
            author: String::new(),
            url,
        }
    }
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
/// stored), so it links like the default.
pub fn submission_url(reference: &str, instance_url: &str) -> Option<String> {
    if let Some(id) = reference.strip_prefix("obs:") {
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if instance_url.is_empty() || instance_url == OBS_API_BASE {
            return Some(format!("{OBS_WEB_BASE}/request/show/{id}"));
        }
        return None;
    }
    if let Some(rest) = reference.strip_prefix("gitea:") {
        let (repo, number) = rest.rsplit_once('#')?;
        if number.is_empty() || !number.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if instance_url.is_empty() {
            return None;
        }
        let host = instance_url.trim_end_matches('/');
        return Some(format!("{host}/{repo}/pulls/{number}"));
    }
    None
}

/// One notification event: what happened, to which item. The
/// cooldown-expired and hotfix-arrived events are emitted by the
/// daemon (#21): the cooldown (24 hours) and the hotfix queue live
/// there, so nothing in the queue calls those constructors yet —
/// they are the daemon's emission API, pinned here so the payload
/// shape is fixed before the daemon lands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyEvent {
    /// A record landed in the human review queue (classification
    /// landed it in the `mid`/`human` tier — see
    /// `ReviewQueue::set_classification`).
    ReviewQueueItem(NotifyItem),
    /// A self-owned submission's cooldown expired.
    CooldownExpired(NotifyItem),
    /// A hotfix-priority item arrived.
    HotfixArrived(NotifyItem),
    /// An item became blocked or escalated. `reason` is the
    /// escalation reason; `fingerprint` discriminates a
    /// re-escalation from a repeat — the classification fingerprint
    /// for review records, `None` for updater entries, where the
    /// reason discriminates instead.
    BlockedEscalated {
        item: NotifyItem,
        reason: String,
        fingerprint: Option<String>,
    },
}

impl NotifyEvent {
    /// The review-queue-item event for a record: emitted when
    /// classification lands it in the `mid`/`human` tier.
    pub fn review_queue_item(record: &ReviewRecord) -> Self {
        NotifyEvent::ReviewQueueItem(NotifyItem::from_record(record))
    }

    /// The cooldown-expired event for a record. Daemon emission
    /// API: the daemon calls this when a self-owned submission's
    /// 24-hour cooldown expires.
    pub fn cooldown_expired(record: &ReviewRecord) -> Self {
        NotifyEvent::CooldownExpired(NotifyItem::from_record(record))
    }

    /// The hotfix-arrived event for a record. Daemon emission API:
    /// the daemon calls this when a hotfix-priority item arrives.
    pub fn hotfix_arrived(record: &ReviewRecord) -> Self {
        NotifyEvent::HotfixArrived(NotifyItem::from_record(record))
    }

    /// The blocked/escalated event for a review record: the
    /// escalation reason and the fingerprint of the snapshot the
    /// escalation was raised on.
    pub fn blocked_escalated(record: &ReviewRecord, reason: &str, fingerprint: &str) -> Self {
        NotifyEvent::BlockedEscalated {
            item: NotifyItem::from_record(record),
            reason: reason.to_string(),
            fingerprint: Some(fingerprint.to_string()),
        }
    }

    /// The blocked/escalated event for an updater entry: the
    /// escalation reason, with no fingerprint (the reason
    /// discriminates).
    pub fn blocked_package(entry: &QueueEntry, reason: &str) -> Self {
        NotifyEvent::BlockedEscalated {
            item: NotifyItem::for_package(entry),
            reason: reason.to_string(),
            fingerprint: None,
        }
    }

    /// The event kind, as the dedup key spells it.
    fn kind(&self) -> &'static str {
        match self {
            NotifyEvent::ReviewQueueItem(_) => "review-queue-item",
            NotifyEvent::CooldownExpired(_) => "cooldown-expired",
            NotifyEvent::HotfixArrived(_) => "hotfix-arrived",
            NotifyEvent::BlockedEscalated { .. } => "blocked-escalated",
        }
    }

    /// The notified item.
    fn item(&self) -> &NotifyItem {
        match self {
            NotifyEvent::ReviewQueueItem(item)
            | NotifyEvent::CooldownExpired(item)
            | NotifyEvent::HotfixArrived(item) => item,
            NotifyEvent::BlockedEscalated { item, .. } => item,
        }
    }

    /// The dedup key: (event, instance, reference, reason,
    /// fingerprint, link). A re-escalation on a changed snapshot
    /// carries a new fingerprint, so it notifies again; a repeat
    /// of the same escalation does not. The link is part of the key
    /// so an instance-alias rebound — same ref, new link —
    /// notifies again instead of leaving the human with the stale
    /// link.
    fn dedup_key(&self) -> NotifyKey {
        let (reason, fingerprint) = match self {
            NotifyEvent::BlockedEscalated {
                reason,
                fingerprint,
                ..
            } => (reason.clone(), fingerprint.clone().unwrap_or_default()),
            _ => (String::new(), String::new()),
        };
        let item = self.item();
        NotifyKey {
            event: self.kind().to_string(),
            instance: item.instance.clone(),
            reference: item.reference.clone(),
            reason,
            fingerprint,
            url: item.url.clone().unwrap_or_default(),
        }
    }
}

/// The message for an event: one line naming the item and its
/// state, with the title and author when present, the instance
/// when it is not the default, and the link on its own line when
/// there is one. Informational only: no approve action, no
/// quoted submission text. The Discord body escapes brackets in
/// the forge-controlled fields, so a hostile title cannot smuggle
/// a masked `[text](url)` link past the reader (see
/// `discord_escape`); the Slack body escapes `&`, `<`, `>` instead
/// (see `format_message_slack`).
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

/// Escape `&`, `<`, `>` for Slack: `&` first, so the entities
/// themselves are not re-escaped.
fn slack_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Escape `[` and `]` for Discord: a backslash before a bracket
/// stops Discord's markdown from reading `[text](url)` as a masked
/// hyperlink, so a hostile title, author, or reference stays
/// literal text. Only the brackets need breaking: without an
/// opening bracket the link syntax cannot start.
fn discord_escape(text: &str) -> String {
    text.replace('[', "\\[").replace(']', "\\]")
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
        NotifyEvent::ReviewQueueItem(_) => {
            format!("freshcrab: {reference} needs human review")
        }
        NotifyEvent::CooldownExpired(_) => {
            format!("freshcrab: cooldown expired for {reference}")
        }
        NotifyEvent::HotfixArrived(_) => {
            format!("freshcrab: hotfix-priority item {reference} arrived")
        }
        NotifyEvent::BlockedEscalated { reason, .. } => {
            format!("freshcrab: {reference} escalated — {}", esc(reason))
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
    // Truncate the head first, so the link line always survives:
    // a long title must not push the URL past the cut.
    let url_len = item
        .url
        .as_ref()
        .map(|u| u.chars().count() + 1)
        .unwrap_or(0);
    let head_cap = MAX_MESSAGE_CHARS.saturating_sub(url_len);
    if head.chars().count() > head_cap {
        let truncated: String = head.chars().take(head_cap.saturating_sub(3)).collect();
        head = format!("{truncated}...");
    }
    if let Some(url) = &item.url {
        head.push_str(&format!("\n{url}"));
    }
    head
}

/// The dedup key: one notified (event, item). A named struct,
/// not a tuple, so the sent set stays readable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct NotifyKey {
    event: String,
    instance: String,
    reference: String,
    reason: String,
    fingerprint: String,
    url: String,
}

/// The notification sink: the configured webhook URLs, the HTTP
/// client, and the sent set (dedup by event+item, shared across
/// clones so every view over one store dedups together). A sink
/// with no URLs configured notifies nothing.
#[derive(Clone)]
pub struct Notifier {
    discord_url: Option<String>,
    slack_url: Option<String>,
    dry_run: bool,
    client: Arc<dyn HttpClient + Send + Sync>,
    sent: Arc<Mutex<HashSet<NotifyKey>>>,
}

impl Notifier {
    /// The sink from the environment: the webhook URLs, one per
    /// channel per deployment. An empty value is unset, like
    /// `FRESHCRAB_DRY_RUN`.
    pub fn from_env(dry_run: bool) -> Self {
        let discord_url = std::env::var(DISCORD_WEBHOOK_URL_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty());
        let slack_url = std::env::var(SLACK_WEBHOOK_URL_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty());
        Notifier {
            discord_url,
            slack_url,
            dry_run,
            client: Arc::new(UreqClient::new()),
            sent: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// A sink that notifies nothing: no webhook URLs. The store
    /// carries this until the run attaches the real sink.
    pub fn disabled() -> Self {
        Notifier {
            discord_url: None,
            slack_url: None,
            dry_run: false,
            client: Arc::new(UreqClient::new()),
            sent: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// A sink with explicit URLs and client. Tests use this to
    /// attach a recording client without touching the environment.
    pub fn with_urls(
        discord_url: Option<String>,
        slack_url: Option<String>,
        dry_run: bool,
        client: Arc<dyn HttpClient + Send + Sync>,
    ) -> Self {
        Notifier {
            discord_url,
            slack_url,
            dry_run,
            client,
            sent: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// True when at least one channel is configured.
    pub fn enabled(&self) -> bool {
        self.discord_url.is_some() || self.slack_url.is_some()
    }

    /// Send an event to every configured channel, once per
    /// (event, item). A channel with no URL configured is
    /// skipped; a failed send is a stderr warning, never an
    /// error — the notification never fails the run — and the
    /// event is not marked sent, so a later notify in the same
    /// process retries it; a later state change re-notifies.
    /// An event is marked sent only when every configured
    /// channel accepted it: a partial failure retries the whole
    /// event (and may duplicate the channel that accepted it).
    /// In dry-run, nothing is sent: the would-send is printed
    /// to stderr instead.
    pub fn notify(&self, event: &NotifyEvent) {
        if !self.enabled() {
            return;
        }
        let key = event.dedup_key();
        if self.sent.lock().unwrap().contains(&key) {
            return;
        }
        let message = format_message(event);
        if self.dry_run {
            eprintln!("[dry-run] would notify: {message}");
            return;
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
                eprintln!("warning: discord notification failed: {e}");
                ok = false;
            }
        }
        if let Some(url) = &self.slack_url {
            let body = serde_json::json!({"text": format_message_slack(event)}).to_string();
            if let Err(e) = self.client.post_json(url, &body) {
                eprintln!("warning: slack notification failed: {e}");
                ok = false;
            }
        }
        if ok {
            self.sent.lock().unwrap().insert(key);
        }
    }

    /// The cooldown-expired emission point for the daemon: notify
    /// that a self-owned submission's cooldown expired.
    pub fn notify_cooldown_expired(&self, item: NotifyItem) {
        self.notify(&NotifyEvent::CooldownExpired(item));
    }

    /// The hotfix-arrived emission point for the daemon: notify
    /// that a hotfix-priority item arrived.
    pub fn notify_hotfix_arrived(&self, item: NotifyItem) {
        self.notify(&NotifyEvent::HotfixArrived(item));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::queue::QueueEntry;
    use crate::review_queue::ReviewRecord;
    use crate::target::Target;

    fn test_item() -> NotifyItem {
        NotifyItem {
            instance: "default".to_string(),
            reference: "obs:123".to_string(),
            title: "Update foo".to_string(),
            author: "alice".to_string(),
            url: Some("https://build.opensuse.org/request/show/123".to_string()),
        }
    }

    fn test_notifier() -> (Notifier, Arc<FakeHttpClient>) {
        // Canned 200s, so the posts succeed and the event is marked
        // sent (without them the fake fails the post and the next
        // notify retries it).
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            false,
            client.clone(),
        );
        (notifier, client)
    }

    #[test]
    fn submission_url_obs_default_instance() {
        assert_eq!(
            submission_url("obs:1401757", "https://api.opensuse.org"),
            Some("https://build.opensuse.org/request/show/1401757".to_string())
        );
    }

    #[test]
    fn submission_url_obs_legacy_record_without_instance_url() {
        assert_eq!(
            submission_url("obs:1401757", ""),
            Some("https://build.opensuse.org/request/show/1401757".to_string())
        );
    }

    #[test]
    fn submission_url_obs_other_instance_links_nothing() {
        assert_eq!(
            submission_url("obs:1401757", "https://api.example.com"),
            None
        );
    }

    #[test]
    fn submission_url_obs_unparsable_id_links_nothing() {
        assert_eq!(submission_url("obs:abc", ""), None);
        assert_eq!(submission_url("obs:", ""), None);
    }

    #[test]
    fn submission_url_gitea() {
        assert_eq!(
            submission_url("gitea:openSUSE/factory#42", "https://src.opensuse.org"),
            Some("https://src.opensuse.org/openSUSE/factory/pulls/42".to_string())
        );
    }

    #[test]
    fn submission_url_gitea_without_instance_url_links_nothing() {
        assert_eq!(submission_url("gitea:openSUSE/factory#42", ""), None);
    }

    #[test]
    fn submission_url_unparsable_links_nothing() {
        assert_eq!(submission_url("weird", ""), None);
        assert_eq!(submission_url("gitea:openSUSE/factory", ""), None);
        assert_eq!(submission_url("gitea:openSUSE/factory#x", ""), None);
    }

    #[test]
    fn format_message_review_queue_item() {
        let message = format_message(&NotifyEvent::ReviewQueueItem(test_item()));
        assert_eq!(
            message,
            "freshcrab: obs:123 needs human review — Update foo by alice\nhttps://build.opensuse.org/request/show/123"
        );
    }

    #[test]
    fn format_message_omits_empty_parts() {
        let item = NotifyItem {
            instance: "default".to_string(),
            reference: "obs:123".to_string(),
            title: String::new(),
            author: String::new(),
            url: None,
        };
        assert_eq!(
            format_message(&NotifyEvent::ReviewQueueItem(item)),
            "freshcrab: obs:123 needs human review"
        );
    }

    #[test]
    fn format_message_blocked_escalated_carries_reason_and_instance() {
        let mut item = test_item();
        item.instance = "staging".to_string();
        let message = format_message(&NotifyEvent::BlockedEscalated {
            item,
            reason: "build failed".to_string(),
            fingerprint: Some("fp".to_string()),
        });
        assert_eq!(
            message,
            "freshcrab: obs:123 escalated — build failed — Update foo by alice (staging)\nhttps://build.opensuse.org/request/show/123"
        );
    }

    #[test]
    fn format_message_truncates_overlong_messages() {
        let mut item = test_item();
        item.title = "x".repeat(2500);
        let message = format_message(&NotifyEvent::ReviewQueueItem(item));
        assert!(message.chars().count() <= MAX_MESSAGE_CHARS);
        // The head is cut, the link line survives.
        assert!(message.contains("..."));
        assert!(message.ends_with("https://build.opensuse.org/request/show/123"));
    }

    #[test]
    fn notify_posts_to_both_channels() {
        let (notifier, client) = test_notifier();
        notifier.notify(&NotifyEvent::ReviewQueueItem(test_item()));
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
        let event = NotifyEvent::ReviewQueueItem(item);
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
        notifier.notify(&NotifyEvent::ReviewQueueItem(test_item()));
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
        let event = NotifyEvent::ReviewQueueItem(item);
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
        notifier.notify(&NotifyEvent::ReviewQueueItem(item));
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted[1].1.contains("&lt;!here&gt;"));
        assert!(posted[1].1.contains("&amp;"));
        assert!(!posted[1].1.contains("<!here>"));
    }

    #[test]
    fn notify_dedups_by_event_and_item() {
        let (notifier, client) = test_notifier();
        let event = NotifyEvent::ReviewQueueItem(test_item());
        notifier.notify(&event);
        notifier.notify(&event);
        assert_eq!(client.posted().len(), 2);
    }

    #[test]
    fn notify_same_item_different_event_posts_again() {
        let (notifier, client) = test_notifier();
        notifier.notify(&NotifyEvent::ReviewQueueItem(test_item()));
        notifier.notify(&NotifyEvent::CooldownExpired(test_item()));
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn notify_reescalation_with_new_fingerprint_posts_again() {
        let (notifier, client) = test_notifier();
        let record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        notifier.notify(&NotifyEvent::blocked_escalated(&record, "r", "fp1"));
        notifier.notify(&NotifyEvent::blocked_escalated(&record, "r", "fp1"));
        notifier.notify(&NotifyEvent::blocked_escalated(&record, "r", "fp2"));
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn notify_failed_send_is_not_marked_sent() {
        // No canned response: the fake's post fails, so the event
        // stays unsent and the next notify retries it.
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            false,
            client.clone(),
        );
        let event = NotifyEvent::ReviewQueueItem(test_item());
        notifier.notify(&event);
        notifier.notify(&event);
        // Two attempts per channel (one per notify call), all failed.
        assert_eq!(client.posted().len(), 4);
    }

    #[test]
    fn notify_partial_failure_retries_both_channels() {
        // Discord accepts, Slack fails: the event stays unsent,
        // so the next notify retries both (duplicating the
        // accepted channel — the retry is the safe side).
        let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            false,
            client.clone(),
        );
        let event = NotifyEvent::ReviewQueueItem(test_item());
        notifier.notify(&event);
        assert_eq!(client.posted().len(), 2);
        notifier.notify(&event);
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
            true,
            client.clone(),
        );
        notifier.notify(&NotifyEvent::ReviewQueueItem(test_item()));
        assert!(client.posted().is_empty());
    }

    #[test]
    fn notify_disabled_sends_nothing() {
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(None, None, false, client.clone());
        notifier.notify(&NotifyEvent::ReviewQueueItem(test_item()));
        assert!(client.posted().is_empty());
    }

    #[test]
    fn notify_daemon_events_post() {
        let (notifier, client) = test_notifier();
        let record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        notifier.notify_cooldown_expired(NotifyItem::from_record(&record));
        notifier.notify_hotfix_arrived(NotifyItem::from_record(&record));
        assert_eq!(client.posted().len(), 4);
        assert!(client.posted()[0].1.contains("cooldown expired"));
        assert!(client.posted()[2].1.contains("hotfix-priority"));
    }

    #[test]
    fn notify_blocked_package_item_links_sr_then_package() {
        let mut entry = QueueEntry {
            package: "foo".to_string(),
            factory_version: "1".to_string(),
            upstream_version: "2".to_string(),
            source: String::new(),
            status: "escalated".to_string(),
            target: Target::Factory,
            kind: crate::queue::UpdateKind::Routine,
            sr_id: Some("1401757".to_string()),
            cves: Vec::new(),
            escalation_reason: Some("no devel project".to_string()),
            escalated_at: None,
            gate_stamp: None,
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
    }
}
