//! The wire contract between the freshcrab daemon and the
//! freshcrab-ui process: DTOs for the published state, the config
//! view, the worker-log page, and the mutation request/response
//! bodies, plus [`API_VERSION`].
//!
//! This module is types and serialization only — no behaviour
//! lives here. The daemon serves these shapes as JSON; the UI
//! renders from them. Record types
//! (`QueueEntry`, `ReviewRecord`) embed without duplicated
//! shapes — duplicating them here would drift — but the served
//! entries are the daemon's redacted, spawn-scrubbed copy (see
//! `SnapshotDto`), not the raw store form.
//!
//! Dependency direction: `freshcrab-ui` -> `freshcrab-api` ->
//! `freshcrab` (lib). Nothing depends on the UI crate. The DTO
//! definitions live in the root lib (`crate::api_dto`) and the
//! `freshcrab-api` crate re-exports them: the daemon constructs
//! these exact types, and a root -> api -> root dependency cycle
//! is not expressible in Cargo, so the definition site is the
//! one place both sides can name. The wire surface is the
//! `freshcrab-api` crate either way.
//!
//! Mutation authorization is part of this contract, not an
//! implementation detail of the proxy: mutations authorize
//! on the TCP peer (loopback) or on the daemon-configured
//! bearer token (`FRESHCRAB_API_TOKEN[_FILE]`, unset means
//! loopback-only; an unknown peer is non-loopback) for
//! priority/decide/review-decide; update-check, worker-control
//! cancel/retry and scope read/preview/apply are loopback-only and
//! a bearer token does not open them. The UI enforces the edge
//! half before proxying a mutation — loopback peer or a
//! well-formed bearer header, forwarded transiently, never
//! held — and the daemon validates a presented token against
//! its own configuration even on a loopback peer, so the UI's
//! loopback hop never launders a wrong token; no
//! `X-Forwarded-For` trust anywhere. Without the UI-edge check
//! the daemon would see the UI process as a loopback peer for
//! every browser and the rule would silently widen to anyone
//! who can reach the UI bind. Audit lines log the peer and
//! auth method each hop actually saw, never the token. The
//! state DTO carries only whether a token is configured. For
//! every mutation (`POST /api/priority`, `/api/decide`,
//! `/api/review-decide`, `/api/update-check`,
//! `/api/item/cancel`, `/api/item/retry`, `/api/scope/preview`,
//! `/api/scope/apply`), both hops also reject a supplied
//! `Sec-Fetch-Site` other than `same-origin` and a browser
//! `Origin` that is not the UI's own (loopback UI for a
//! loopback peer, same-origin `Origin`/`Host` for a
//! non-loopback token mutation); scope additionally requires
//! a local `Host` at both hops. A client with no `Origin`
//! passes that gate. Browser reads from a loopback peer face
//! the same origin rule. The UI adds
//! `Freshcrab-Update-Check: v1` after validating an
//! update-check caller and the worker-control protocol header
//! after validating a cancel/retry caller; the daemon
//! requires exactly one such header on each of those routes,
//! so a proxy that omits either fails closed.
//!
//! DTO deserialization is not validation. Every mutation
//! handler deserializes a strict request struct
//! (`deny_unknown_fields`, so an unknown field — a presented
//! binding name the endpoint does not honor included — and a
//! duplicate JSON field both refuse instead of dropping or
//! last-wins; the object-shape guard in the handlers refuses
//! the positional arrays struct deserialization would accept)
//! and then applies its own rules (required fields present
//! non-empty strings, exactly one decide binding, the decide
//! approval-evidence pair travels together, a present-but-null
//! optional is malformed, unknown priority words refuse),
//! answering 400 on violation; a DTO that deserializes has
//! only the right shape. The mutation
//! content-type rule travels with the proxy: the UI checks
//! `application/json` at its edge (415) and forwards the
//! browser's Content-Type; the daemon enforces it again
//! (415); status and body pass
//! through the proxy unchanged.
//!
//! Rendering-helper surface: the data crosses in these DTOs,
//! and the pure helpers rendering reads are public in the root
//! lib for the UI crate — `status::{held_filings, escalated_entries,
//! escalated_records, in_progress_entries, in_progress_records,
//! parked_records, orphaned_records, credential_sources,
//! format_micros, format_cycle_time,
//! StatusData::config_warning_for}`,
//! `review_queue::{format_cap, format_cap_with, cap_reached,
//! parked_follow_up_intent, TERMINAL_RETENTION_DAYS}` and
//! `ReviewRecord::location`, `worker::public_escalation_reason`,
//! `observer::{package_totals, PackageTotal, PackageTotals,
//! TokenAttribution::overflow_status}`,
//! `queue::sr_filed_in_range`, `filing_diff::View::html`, and
//! the `api::{ocr, item_log, spend}` submodules. Two helpers
//! take `&Config`, which the UI does not hold: action-cap rows
//! and effective priority re-derive from the DTO caps and
//! priority overrides instead (first-match override over the
//! kind/hotfix default; cap rows from review action history
//! against the DTO day caps).

use crate::api::CycleStatus;
use crate::config::PriorityOverride;
pub use crate::daemon::{PollCounters, PollLatest, PollLatestOutcome, PollState, PollSuccess};
use crate::filing_diff::Record as ComparisonRecord;
use crate::observer::BudgetSnapshot;
use crate::queue::{LastCycleDispatch, QueueEntry};
use crate::review_queue::ReviewRecord;
use crate::worker::OcrFinding;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The wire-contract version. Same-repo lockstep releases make
/// skew a deployment error, not a compatibility surface: on a
/// mismatch the UI always renders the 503 page naming the
/// mismatch (with the last snapshot time when one was ever
/// fetched), never the stale cache and never a shape it does
/// not understand. Bump on any breaking DTO change. The UI
/// reads `api_version` on its own before trusting the full
/// state, and `daemon_version` only optionally for the
/// mismatch message, so a future change to any other field —
/// `daemon_version` renamed, dropped, or retyped included —
/// cannot mask a mismatch as an unreachable daemon. A
/// repeated `api_version` is a mismatch too: the probe
/// rejects the duplicate rather than collapsing it last-wins.
pub const API_VERSION: u32 = 4;

/// Older UI proxies forward JSON but cannot attest to a worker-control peer check.
pub const WORKER_CONTROL_HEADER: &str = "Freshcrab-Worker-Control";
pub const WORKER_CONTROL_PROTOCOL: &str = "1";

/// The published state as one DTO: what `GET /api/state`
/// serves and what the UI renders every page from. Per-entry
/// OCR/comparison views are not in here: the item page fetches
/// its one entry's view from `GET /api/entry-view`, so a page
/// fetch never ships every entry's patch and findings. Served from
/// the daemon's published snapshot; a read never blocks on a
/// cycle. Before the first publish there is no state to serve:
/// the daemon answers 503: there is no per-request take for
/// the state DTO, so unseeded is 503.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateDto {
    /// Only requested by the activity page; never ship the raw outcome ledger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<crate::api::ActivityStats>,
    /// Always [`API_VERSION`] as served; the UI refuses a shape
    /// it does not understand.
    pub api_version: u32,
    /// The daemon binary's version, for the skew message.
    pub daemon_version: String,
    pub snapshot: SnapshotDto,
    pub budget: BudgetDto,
    pub cycle: CycleStatus,
    /// The poll state: latest attempt outcome plus the
    /// retained last success, each timestamped. `None` before
    /// the first poll attempt.
    pub poll: Option<PollState>,
    pub config_view: ConfigViewDto,
    pub instances: InstancesDto,
    pub tool_metrics: ToolMetricsDto,
    /// Stage timings at publish time; the cycle tab renders
    /// them and `GET /api/metrics` serves the same shape.
    pub efficiency_metrics: EfficiencyMetricsDto,
    /// Whether the daemon has a mutation token configured:
    /// the UI offers the token field only then, and says why
    /// mutations are read-only on a non-loopback deployment
    /// without one. The token itself never crosses the wire.
    /// Defaulted for mixed peers at API v4: an older daemon's
    /// state omits the field and decodes as unconfigured,
    /// which is that daemon's loopback-only rule.
    #[serde(default)]
    pub mutation_token_configured: bool,
}

/// Efficiency metrics: the daemon's stage-timing store as
/// published. In-memory only — a daemon restart resets it, and
/// `started_unix` says since when the numbers accumulate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EfficiencyMetricsDto {
    pub cycle: u64,
    pub started_unix: u64,
    pub cycle_started_unix: u64,
    pub stages: BTreeMap<String, StageStatsDto>,
}

/// One stage's rolling record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageStatsDto {
    pub count: u64,
    pub total_ms: u64,
    pub avg_ms: u64,
    pub max_ms: u64,
    pub min_ms: u64,
    pub last_ms: u64,
    pub last_unix: u64,
    pub cycle_max_ms: u64,
}

impl From<&crate::metrics::MetricsSnapshot> for EfficiencyMetricsDto {
    fn from(snapshot: &crate::metrics::MetricsSnapshot) -> Self {
        Self {
            cycle: snapshot.cycle,
            started_unix: snapshot.started_unix,
            cycle_started_unix: snapshot.cycle_started_unix,
            stages: snapshot
                .stages
                .iter()
                .map(|(stage, stats)| {
                    (
                        stage.clone(),
                        StageStatsDto {
                            count: stats.count,
                            total_ms: stats.total_ms,
                            avg_ms: stats.avg_ms(),
                            max_ms: stats.max_ms,
                            min_ms: stats.min_ms,
                            last_ms: stats.last_ms,
                            last_unix: stats.last_unix,
                            cycle_max_ms: stats.cycle_max_ms,
                        },
                    )
                })
                .collect(),
        }
    }
}

/// The queue-store snapshot half of the published state: the
/// records cloned at publish time plus the counts the budget
/// panel reads. Entries are as the daemon publishes them —
/// redaction (`safe_record`) is applied daemon-side, with the
/// data, before serving, and the daemon-side publication also
/// scrubs the spawn record's filesystem paths and container
/// identity (`workdir`, `handover_path`, `container_id`,
/// `container_name`): the UI reads only spawn
/// presence, `run_id`, and `backend`, so the agent workdir root
/// never crosses the wire. The same scrub applies daemon-side
/// to the proxied `/api/item` record. The UI never re-derives
/// redaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotDto {
    #[serde(default)]
    pub check_instance: Option<String>,
    #[serde(default)]
    pub update_checks: Vec<UpdateCheckDto>,
    pub entries: Vec<QueueEntry>,
    pub reviews: Vec<ReviewRecord>,
    pub last_cycle_dispatch: Option<LastCycleDispatch>,
    /// SRs filed on the budget day, which may precede a decision
    /// refresh.
    pub srs_filed_today: usize,
    /// Daily-SR-cap slots reserved at snapshot time.
    pub reserved_sr_slots: usize,
    /// Packages the hygiene sweeps watch. A set on the wire is
    /// sorted (`BTreeSet`) so the encoding is deterministic.
    pub hygiene_watched: BTreeSet<String>,
    /// When the snapshot was taken, epoch seconds.
    pub snapshot_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckDto {
    pub id: u64,
    pub instance: String,
    pub package: String,
    pub label: String,
}

/// The daemon-computed view for one updater entry, served by
/// `GET /api/entry-view?package=&instance=&created_at=` as an
/// `Option<EntryViewDto>` (`null` when no entry matches that
/// generation, never 404 — the same contract as the
/// worker-log page). These cannot be re-derived UI-side: the
/// OCR view classifies the original entry, never the redacted
/// copy the snapshot carries, and the comparison record lives
/// in a daemon sidecar (`#[serde(skip)]` on the entry).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntryViewDto {
    pub package: String,
    pub instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_control: Option<WorkerControlDto>,
    pub ocr: OcrViewDto,
    pub comparison: ComparisonViewDto,
    /// Present only for an escalated entry carrying a handoff:
    /// the interactive-review binding. `None` exposes no
    /// decision actions for the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<DecisionViewDto>,
}

/// The interactive-review binding for one escalated entry.
/// The raw handoff fingerprint never crosses the wire — the
/// served record scrubs it when it carries withheld
/// evidence — so the decision binds by the opaque
/// per-question revision minted with the handoff record: a
/// random token, never a digest of the fingerprint,
/// evidence or any other field, so it cannot confirm
/// guesses about withheld content. The daemon resolves the
/// revision back to the current handoff and runs the same
/// recorder path as a fingerprint decide. Options and the
/// escalation reason are scrubbed exactly as the served
/// record scrubs them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionViewDto {
    pub decision_revision: String,
    pub options: Vec<String>,
    pub escalation_reason: Option<String>,
    pub escalated_at: Option<String>,
}

/// Only the daemon can check eligibility against the unscrubbed spawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerControlDto {
    Cancel(RunRequest),
    Retry(RunRequest),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub instance: String,
    pub package: String,
    pub expected_run_id: String,
    pub expected_generation: u64,
}

/// The OCR view as the item page and `/api/item` serve it
/// today, computed daemon-side from the original entry:
/// verdict and binding are the classification strings, findings
/// are the bounded, sorted set, `truncated` says findings or
/// text were omitted. Recomputing this from the redacted
/// snapshot copy would lose the truncation flag and re-derive
/// evidence withholding from clipped data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcrViewDto {
    pub verdict: String,
    pub binding: String,
    pub grader: Option<String>,
    pub tree: Option<String>,
    pub findings: Vec<OcrFinding>,
    pub truncated: bool,
}

/// The filing-comparison view as `/api/item` serves it today:
/// the pinned comparison record when it still matches the
/// filing, else the unavailable status with its reason
/// (mismatch, missing/evicted, or none recorded). Untagged, so
/// the wire shape is the record itself or `{status, reason}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ComparisonViewDto {
    Current(Box<ComparisonRecord>),
    Missing { status: String, reason: String },
}

/// The budget half of the published state: the observer snapshot
/// plus the degraded warning and the take's stamp. The
/// snapshot's money tuples serialize as bare arrays in
/// `(raw tokens, micro-dollars)` order (pacing adds days
/// remaining as the third element), as `BudgetSnapshot`
/// documents. Both stamps
/// (this and the snapshot's) travel, so a pair straddling two
/// cycle generations keeps both instead of one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetDto {
    pub snapshot: BudgetSnapshot,
    /// The observer-degraded warning, when the observer can no
    /// longer prove the spend it records.
    pub degraded: Option<String>,
    /// When the budget take was stamped, epoch seconds. The
    /// budget stamp determines the day for both caps.
    pub at: u64,
}

/// The config values the split resolves daemon-side: the ones
/// rendering reads, plus the daemon-resolved mutation inputs
/// (`dry_run`, `testing_graduate_after`, poll interval) the
/// decide/priority responses and banners name. The UI holds no
/// config file after the split.
/// Freshness is the daemon's per-request reload discipline
/// moved daemon-side: a failed reload serves defaults (never
/// last-good) and carries the error in `config_error`, which
/// also suppresses the orphaned section even when instances
/// are present — the present set is partial then.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigViewDto {
    pub kill_switch: bool,
    /// The config-load error when the last reload failed and
    /// defaults are being served; `None` when the config loaded.
    /// The UI derives the panel warning and the kill-switch
    /// "state unknown" banner from this — without it a broken
    /// config would silently read as kill switch off.
    pub config_error: Option<String>,
    /// Maximum submit requests filed per day; `None` is
    /// unlimited.
    pub daily_sr_cap: Option<u32>,
    /// Review-action day caps, total and per kind; `None` is
    /// unlimited. These are the caps the budget panel's action
    /// rows read.
    pub max_review_actions_per_day: Option<u32>,
    pub max_comment_actions_per_day: Option<u32>,
    pub max_request_changes_actions_per_day: Option<u32>,
    pub max_follow_up_actions_per_day: Option<u32>,
    pub max_accept_actions_per_day: Option<u32>,
    /// Seconds between poll cycles; also the mutations'
    /// next-cycle bound.
    pub poll_interval_seconds: u64,
    /// Per-package graduation threshold (consecutive clean-GO
    /// testing runs); unset means the default of one.
    pub testing_graduate_after: Option<u32>,
    /// Runtime priority overrides, in file order.
    pub priority_overrides: Vec<PriorityOverride>,
    /// The effective dry-run (startup override or config,
    /// resolved daemon-side): decide mutations report would-do
    /// when this is on.
    pub dry_run: bool,
}

/// The instance-scan result, resolved daemon-side where the
/// geectl config and the credential environment live. The UI
/// reads only the present-name set (for the orphaned section):
/// scannable and unscannable aliases both, plus the config's
/// forge instance labels. Credential material never crosses
/// the wire; a review record's `instance_url` does (the forge
/// link needs it) and is not a credential. Freshness: the
/// present set is recomputed per request from the daemon's
/// scan cache plus the reloaded config's forge labels — caching
/// this DTO at scan time would freeze the labels. A failed
/// rescan keeps serving the last-good scan with no warning;
/// only a failure before any good scan yields `present: None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstancesDto {
    /// Instance names still configured; `None` when the scan
    /// failed before any good scan, in which case the orphaned
    /// section says so instead of guessing.
    pub present: Option<BTreeSet<String>>,
    /// Why `present` is absent, as the fixed page text
    /// ("instance scan unavailable"); the raw scan error stays
    /// in the daemon's stderr log, as today. `None` whenever a
    /// scan has succeeded, including last-good after a failed
    /// rescan.
    pub warning: Option<String>,
}

/// Tool counters for the dashboard: geectl's process-wide
/// counters at publish time, and the rpmcrab counters summed
/// over the completions the daemon has collected. `rpmcrab`
/// is `None` until a collected completion reports them:
/// rpmcrab runs in the worker, so the daemon only sees the
/// counts a completion carries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolMetricsDto {
    pub geectl: GeectlMetricsDto,
    pub rpmcrab: Option<RpmcrabMetricsDto>,
}

/// The geectl counters, mirroring `geectl::metrics::snapshot()`
/// field for field so no geectl type crosses the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeectlMetricsDto {
    pub http_requests: u64,
    pub http_retries: u64,
    pub http_errors: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

/// The rpmcrab counters, in the `summary.metrics` shape
/// `rpmcrab --format json` reports: a completion carries the
/// object verbatim, and the daemon serves the sum over the
/// completions it collected. Unknown or missing fields fail
/// the completion read, like the other nested completion
/// shapes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmcrabMetricsDto {
    pub checks_run: u64,
    pub checks_skipped: u64,
    pub packages_parsed: u64,
    pub specfiles_parsed: u64,
    pub parse_failures: u64,
    pub findings_error: u64,
    pub findings_warning: u64,
    pub findings_info: u64,
    pub findings_filtered: u64,
}

/// One worker-activity report, owned: the in-process event
/// carries `&'static str` fields, which cannot deserialize, so
/// the wire form owns its strings. Same field names and values
/// as the `/api/item/log` page serves today.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerLogEventDto {
    pub seq: u64,
    pub time: u64,
    pub step: String,
    pub severity: String,
    pub message: String,
}

/// One page of worker activity for an item: the shape
/// `/api/item/log` serves today. The item page's initial
/// render fetches the daemon's
/// `GET /api/worker-log?package=<package>&instance=<instance>&created_at=<created_at>`,
/// which answers 200 with an `Option<WorkerLogPageDto>` JSON
/// body (`null` when there is no page), always the initial
/// page (`after=0`, limit 200, as the in-process render uses);
/// browser polling then continues on `/api/item/log` with the
/// page's `run_id`/`next`, proxied as today. Finished-run
/// discovery (matching package/instance/created-at against the
/// daemon's samples) happens daemon-side, since the UI cannot
/// know a finished run's id to poll with. `None` covers every
/// no-page case today: reviewer item, invalid run id, a lock
/// with no spawn, or no finished sample for the entry. The UI
/// then renders exactly as today — the lock heartbeat line
/// when the entry (or record) carries a lock, nothing
/// otherwise. The lookup names an updater entry only: the UI
/// does not fetch for a reviewer item. `created_at` is the
/// rendered entry's generation identity: the daemon resolves
/// the entry from its published snapshot and answers 200
/// `null` — never 404 — when no entry matches
/// `(package, instance, created_at)`, so a snapshot that
/// advanced between the state fetch and this fetch yields the
/// no-page fallback instead of a different run's page under
/// the older rendered entry. The UI renders that fallback
/// exactly as today.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerLogPageDto {
    pub run_id: String,
    /// `"OpenCode"` when the step stream is available,
    /// `"heartbeat only"` when it is not.
    pub source: String,
    pub events: Vec<WorkerLogEventDto>,
    /// The sequence to poll after for the next page.
    pub next: u64,
    /// Reports are missing (overload, restart, expiry, eviction).
    pub gap: bool,
    /// The run has ended.
    pub terminal: bool,
    /// More events exist past this page.
    pub more: bool,
    /// Last heartbeat, epoch seconds, when a lock records one.
    pub heartbeat: Option<u64>,
}

/// Deserialize an optional request field that, when presented,
/// must be a string: a present-but-null optional is malformed,
/// never the absent field (a null binding beside a valid one
/// must not parse as unpresented). Absence still defaults to
/// `None` through `#[serde(default)]`.
fn deserialize_present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// `POST /api/priority` request: store a priority override for
/// one handle. The priority word is validated by the handler
/// (`Priority::parse`), exactly as today — an unknown word is a
/// 400, never a guess, so the wire type stays the string the
/// browser sends. Unknown and duplicate fields refuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorityRequest {
    pub handle: String,
    pub priority: String,
}

/// `POST /api/priority` response, after read-back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorityResponse {
    pub handle: String,
    /// The stored override class word.
    pub priority: String,
    /// The effective class after the override (the override
    /// wins, so this is the stored word).
    pub effective: String,
    pub next_cycle_within_secs: u64,
    /// Present when no current item matches the handle: the
    /// override is stored and warns, never refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// `POST /api/decide` request: record a human decision on an
/// updater entry. Exactly one of `fingerprint` (the CLI form)
/// and `decision_revision` (the interactive-review binding,
/// see `DecisionViewDto`) is present; both or neither is
/// malformed. The approval-evidence pair travels together;
/// one without the other is malformed. Unknown fields —
/// `fingerprint_hash` included, a binding this endpoint does
/// not honor — and duplicate fields refuse, as does a
/// present-but-null optional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideRequest {
    pub package: String,
    /// The entry instance the decision binds to; required
    /// with `decision_revision`, optional with `fingerprint`.
    /// The empty string names the default instance.
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub instance: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub fingerprint: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub decision_revision: Option<String>,
    pub decision: String,
    pub decided_by: String,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub review_event_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub snapshot_hash: Option<String>,
}

/// `POST /api/decide` response: the outcome the CLI reports
/// (`unparked`, `recorded`, `graduated`, the `would-*` dry-run
/// forms, …) plus whether it was recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecideResponse {
    pub package: String,
    /// Echoed only when the request presented the raw
    /// fingerprint; a revision-bound decide never gets the raw
    /// fingerprint back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_revision: Option<String>,
    pub decision: String,
    pub decided_by: String,
    pub outcome: String,
    pub recorded: bool,
    pub dry_run: bool,
    pub next_cycle_within_secs: u64,
}

/// `POST /api/review-decide` request: record a human decision
/// (`approved` / `declined` / `dismissed`) on a review record.
/// `decision_revision` is the optional interactive-review
/// binding the form sends; absent keeps the CLI-shaped direct
/// decide. Unknown fields — `fingerprint_hash` included, a
/// binding this endpoint does not honor, whose dropping would
/// silently unbind the decision — and duplicate fields
/// refuse, as does a present-but-null `decision_revision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewDecideRequest {
    pub instance: String,
    pub reference: String,
    pub decision: String,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub decision_revision: Option<String>,
}

/// `POST /api/review-decide` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDecideResponse {
    pub instance: String,
    pub reference: String,
    pub decision: String,
    pub outcome: String,
    pub recorded: bool,
    pub dry_run: bool,
    pub next_cycle_within_secs: u64,
}

/// The `/api/*` error body: `{ "error": "..." }`, as every API
/// error serves today.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDto {
    pub error: String,
}
