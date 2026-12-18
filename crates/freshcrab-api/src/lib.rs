//! The wire contract between the freshcrab daemon and the
//! freshcrab-ui process: DTOs for the published state, the config
//! view, the worker-log page, and the mutation request/response
//! bodies, plus [`API_VERSION`].
//!
//! This crate is types and serialization only — nothing serves
//! yet, and no behaviour lives here. The daemon will serve these
//! shapes as JSON; the UI will render from them. Record types
//! (`QueueEntry`, `ReviewRecord`) embed without duplicated
//! shapes — duplicating them here would drift — but the served
//! entries are the daemon's redacted, spawn-scrubbed copy (see
//! `SnapshotDto`), not the raw store form.
//!
//! Dependency direction: `freshcrab-ui` -> `freshcrab-api` ->
//! `freshcrab` (lib). Nothing depends on the UI crate.
//!
//! Mutation authorization is part of this contract, not an
//! implementation detail of the proxy leaf: mutations authorize
//! on the TCP peer (loopback only, unknown peer refused, no
//! token). The UI must enforce that rule at its own edge before
//! proxying a mutation, and the daemon re-checks its peer; no
//! `X-Forwarded-For` trust anywhere. Without the UI-edge check
//! the daemon would see the UI process as a loopback peer for
//! every browser and the rule would silently widen to anyone
//! who can reach the UI bind. Audit lines log the peer each hop
//! actually saw.
//!
//! DTO deserialization is not validation. The daemon handlers
//! keep today's parse rules (required fields present non-empty
//! strings, the decide approval-evidence pair travels together,
//! a present-but-null optional is malformed, unknown priority
//! words refuse, duplicate JSON fields last-wins) and answer
//! 400 on violation; a DTO that deserializes has only the right
//! shape. Handlers therefore Value-parse first and apply the
//! rules, exactly as today — deserializing a request DTO
//! directly would accept null optionals and empty strings and
//! reject duplicates, all behaviour changes. The mutation
//! content-type rule travels with the proxy: the UI forwards
//! the browser's Content-Type verbatim and the daemon enforces
//! `application/json` (415) as today; status and body pass
//! through the proxy unchanged.
//!
//! Rendering-helper surface (the UI-crate leaf owns this): the
//! data crosses in these DTOs, but the pure helpers rendering
//! reads are `pub(crate)` today and must widen or move with the
//! UI code — `status::{held_filings, escalated_entries,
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
//! the `webui::{ocr, item_log, spend}` submodules. Two helpers
//! take `&Config`, which the UI will not hold: action-cap rows
//! and effective priority re-derive from the DTO caps and
//! priority overrides instead (first-match override over the
//! kind/hotfix default; cap rows from review action history
//! against the DTO day caps).

use freshcrab::config::PriorityOverride;
use freshcrab::daemon::PollSummary;
use freshcrab::filing_diff::Record as ComparisonRecord;
use freshcrab::observer::BudgetSnapshot;
use freshcrab::queue::{LastCycleDispatch, QueueEntry};
use freshcrab::review_queue::ReviewRecord;
use freshcrab::webui::CycleStatus;
use freshcrab::worker::OcrFinding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The wire-contract version. Same-repo lockstep releases make
/// skew a deployment error, not a compatibility surface: on a
/// mismatch the UI renders its daemon-unreachable page with the
/// mismatch named, rather than rendering a shape it does not
/// understand. Bump on any breaking DTO change.
pub const API_VERSION: u32 = 1;

/// The version-only probe shape: what a version check reads
/// before trusting a full [`StateDto`]. A breaking DTO change
/// can make the full state undeserializable exactly when the
/// mismatch matters; these two fields are the stable prefix
/// every state response carries, readable on their own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiVersionDto {
    pub api_version: u32,
    pub daemon_version: String,
}

/// The published state as one DTO: what `GET /api/state` will
/// serve and what the UI renders every page from. Served from
/// the daemon's published snapshot; a read never blocks on a
/// cycle. Before the first publish there is no state to serve:
/// the daemon answers 503 (today's dashboard falls back to a
/// per-request take and 503s only when that yields nothing;
/// the split has no per-request take, so unseeded is 503).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateDto {
    /// Always [`API_VERSION`] as served; the UI refuses a shape
    /// it does not understand.
    pub api_version: u32,
    /// The daemon binary's version, for the skew message.
    pub daemon_version: String,
    pub snapshot: SnapshotDto,
    pub budget: BudgetDto,
    pub cycle: CycleStatus,
    /// The last cycle's poll summary; `None` before the first
    /// poll that recorded one.
    pub poll: Option<PollSummary>,
    pub config_view: ConfigViewDto,
    pub instances: InstancesDto,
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
    /// Daemon-computed per-entry views (OCR classification,
    /// filing comparison), one per entry in `entries` in the
    /// same order, keyed by the entry identity (`package`,
    /// `instance` — unique per entry by queue compaction).
    /// These cannot be re-derived UI-side:
    /// the OCR view classifies the original entry, never the
    /// redacted copy the snapshot carries, and the comparison
    /// record lives in a daemon sidecar (`#[serde(skip)]` on the
    /// entry), so neither crosses inside `entries`.
    pub entry_views: Vec<EntryViewDto>,
}

/// The daemon-computed views for one updater entry, keyed by
/// the entry identity (`package`, `instance`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntryViewDto {
    pub package: String,
    pub instance: String,
    pub ocr: OcrViewDto,
    pub comparison: ComparisonViewDto,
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

/// `POST /api/priority` request: store a priority override for
/// one handle. The priority word is validated by the handler
/// (`Priority::parse`), exactly as today — an unknown word is a
/// 400, never a guess, so the wire type stays the string the
/// browser sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
/// updater entry. The approval-evidence pair travels together;
/// one without the other is malformed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecideRequest {
    pub package: String,
    pub fingerprint: String,
    pub decision: String,
    pub decided_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_hash: Option<String>,
}

/// `POST /api/decide` response: the outcome the CLI reports
/// (`unparked`, `recorded`, `graduated`, the `would-*` dry-run
/// forms, …) plus whether it was recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecideResponse {
    pub package: String,
    pub fingerprint: String,
    pub decision: String,
    pub decided_by: String,
    pub outcome: String,
    pub recorded: bool,
    pub dry_run: bool,
    pub next_cycle_within_secs: u64,
}

/// `POST /api/review-decide` request: record a human decision
/// (`approved` / `declined` / `dismissed`) on a review record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDecideRequest {
    pub instance: String,
    pub reference: String,
    pub decision: String,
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

#[cfg(test)]
mod tests {
    use super::*;
    use freshcrab::config::Priority;
    use freshcrab::dispatcher::ForgeDispatchCounts;
    use freshcrab::observer::TokenAttribution;
    use std::collections::BTreeMap;

    fn round_trip<T>(value: &T) -> T
    where
        T: Serialize + for<'de> Deserialize<'de>,
    {
        let json = serde_json::to_string(value).expect("serialize");
        serde_json::from_str(&json).expect("deserialize")
    }

    fn entry() -> QueueEntry {
        serde_json::from_value(serde_json::json!({
            "package": "tmux",
            "instance": "default",
            "factory_version": "3.5a",
            "upstream_version": "3.6",
            "source": "repology",
            "status": "pending",
            "attempts": 2,
            "comparison_id": "cmp-1",
            "spawn_record": {
                "run_id": "run-1",
                "backend": "opencode",
                "started_at": "1700000100",
                "workdir": "",
                "handover_path": null,
                "container_id": null
            },
            "created_at": "1700000000",
            "updated_at": "1700000300"
        }))
        .expect("entry fixture")
    }

    fn review() -> ReviewRecord {
        serde_json::from_value(serde_json::json!({
            "instance": "default",
            "reference": "obs:1234567",
            "status": "open",
            "created_at": "1700000000",
            "updated_at": "1700000300"
        }))
        .expect("review fixture")
    }

    fn state() -> StateDto {
        let mut by_forge = BTreeMap::new();
        by_forge.insert(
            "obs/default".to_string(),
            ForgeDispatchCounts {
                dispatched: 3,
                skipped: 1,
                cap_stopped: 2,
            },
        );
        StateDto {
            api_version: API_VERSION,
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            snapshot: SnapshotDto {
                entries: vec![entry()],
                reviews: vec![review()],
                last_cycle_dispatch: Some(LastCycleDispatch {
                    at: "1700000300".to_string(),
                    by_forge,
                    cap_stopped: 2,
                }),
                srs_filed_today: 4,
                reserved_sr_slots: 1,
                hygiene_watched: BTreeSet::from(["tmux".to_string(), "vim".to_string()]),
                snapshot_at: 1_700_000_300,
                entry_views: vec![EntryViewDto {
                    package: "tmux".to_string(),
                    instance: "default".to_string(),
                    ocr: OcrViewDto {
                        verdict: "GO".to_string(),
                        binding: "Stored stamp matches the filing tree".to_string(),
                        grader: Some("grader-a".to_string()),
                        tree: Some("tree-1".to_string()),
                        findings: vec![OcrFinding {
                            file: "tmux.spec".to_string(),
                            line: 12,
                            evidence: "nit evidence".to_string(),
                            grade: freshcrab::worker::OcrGrade::Nit,
                        }],
                        truncated: true,
                    },
                    comparison: ComparisonViewDto::Missing {
                        status: "unavailable".to_string(),
                        reason: "Comparison missing or evicted".to_string(),
                    },
                }],
            },
            budget: BudgetDto {
                snapshot: BudgetSnapshot {
                    month: "2026-12".to_string(),
                    spent_month: (1_000_000, 2_500_000),
                    month_caps: (Some(10_000_000), None),
                    spent_today: (50_000, 125_000),
                    daily_allowances: (Some(300_000), Some(750_000)),
                    reserved: (10_000, 25_000),
                    pacing: (Some(9_000_000), None, 14),
                    attribution_today: vec![TokenAttribution {
                        package: "tmux".to_string(),
                        step: "validate".to_string(),
                        model: "model-a".to_string(),
                        backend: "opencode".to_string(),
                        input: 100,
                        output: 200,
                        cache_read: 300,
                        cache_write: 400,
                        cost_micros: 1_234,
                        overflow: Some(false),
                        overflow_unknown: false,
                    }],
                    attribution_month: Vec::new(),
                },
                degraded: None,
                at: 1_700_000_300,
            },
            cycle: CycleStatus {
                in_progress: true,
                started_at: Some(1_700_000_600),
                finished_at: Some(1_700_000_300),
            },
            poll: Some(PollSummary {
                items: 7,
                polled_forges: 2,
                skipped_down: 1,
                upserted: 3,
                ..PollSummary::default()
            }),
            config_view: ConfigViewDto {
                kill_switch: false,
                config_error: None,
                daily_sr_cap: Some(10),
                max_review_actions_per_day: Some(100),
                max_comment_actions_per_day: Some(60),
                max_request_changes_actions_per_day: Some(40),
                max_follow_up_actions_per_day: Some(20),
                max_accept_actions_per_day: Some(60),
                poll_interval_seconds: 600,
                testing_graduate_after: Some(2),
                priority_overrides: vec![PriorityOverride {
                    handle: "tmux".to_string(),
                    priority: Priority::Security,
                }],
                dry_run: true,
            },
            instances: InstancesDto {
                present: Some(BTreeSet::from([
                    "default".to_string(),
                    "github.com".to_string(),
                ])),
                warning: None,
            },
        }
    }

    #[test]
    fn state_dto_round_trips_with_api_version_pinned() {
        let state = state();
        let json = serde_json::to_value(&state).expect("serialize");
        assert_eq!(json["api_version"], API_VERSION);
        assert_eq!(json["snapshot"]["entries"][0]["package"], "tmux");
        assert_eq!(json["snapshot"]["reviews"][0]["reference"], "obs:1234567");
        assert_eq!(
            json["config_view"]["priority_overrides"][0]["priority"],
            "security"
        );
        assert_eq!(json["snapshot"]["entry_views"][0]["ocr"]["truncated"], true);
        assert_eq!(
            json["snapshot"]["entry_views"][0]["comparison"]["status"],
            "unavailable"
        );
        // The version probe reads the stable prefix on its own.
        let probe: ApiVersionDto = serde_json::from_value(json.clone()).expect("version probe");
        assert_eq!(probe.api_version, API_VERSION);
        let back: StateDto = serde_json::from_value(json).expect("deserialize");
        assert_eq!(back, state);
    }

    #[test]
    fn state_dto_carries_scan_failure_and_config_error() {
        let mut state = state();
        state.instances = InstancesDto {
            present: None,
            warning: Some("instance scan unavailable".to_string()),
        };
        state.config_view.config_error = Some("bad yaml".to_string());
        state.poll = None;
        state.snapshot.last_cycle_dispatch = None;
        state.snapshot.entry_views[0].ocr.grader = None;
        state.snapshot.entry_views[0].ocr.tree = None;
        state.snapshot.entry_views[0].ocr.findings[0].grade = freshcrab::worker::OcrGrade::Low;
        state.config_view.daily_sr_cap = None;
        state.config_view.max_review_actions_per_day = None;
        state.budget.degraded = Some("ledger save failed".to_string());
        assert_eq!(round_trip(&state), state);
    }

    #[test]
    fn poll_summary_wire_form_omits_the_down_set() {
        // The down set is dispatch-internal; no rendering reads
        // it, so it never crosses the wire.
        let poll = PollSummary {
            items: 1,
            polled_forges: 1,
            skipped_down: 1,
            ..PollSummary::default()
        };
        let json = serde_json::to_value(&poll).expect("serialize");
        assert!(json.get("down").is_none());
        let back: PollSummary = serde_json::from_value(json).expect("deserialize");
        assert_eq!(back, poll);
    }

    #[test]
    fn priority_words_pin_every_spelling() {
        for (priority, word) in [
            (Priority::Security, "security"),
            (Priority::Hotfix, "hotfix"),
            (Priority::Routine, "routine"),
        ] {
            assert_eq!(
                serde_json::to_value(priority).expect("serialize"),
                serde_json::json!(word)
            );
            assert_eq!(round_trip(&priority), priority);
        }
    }

    #[test]
    fn comparison_current_round_trips_as_the_record() {
        let record: ComparisonRecord = serde_json::from_value(serde_json::json!({
            "version": 1, "instance": "default", "package": "tmux",
            "upstream": "3.6", "factory": "3.5a", "devel": "devel:tools",
            "branch": "home:scarabeus_iv:branches:tmux-3.6",
            "source_package": "tmux", "tree": "tree-1",
            "status": "available", "baseline": "a", "revision": "b",
            "patch": "--- a/tmux.spec\n+++ b/tmux.spec\n", "truncated": false
        }))
        .expect("comparison fixture");
        let view = ComparisonViewDto::Current(Box::new(record));
        let json = serde_json::to_value(&view).expect("serialize");
        assert_eq!(json["status"], "available");
        assert_eq!(json["package"], "tmux");
        assert_eq!(round_trip(&view), view);
        let unavailable: ComparisonViewDto = serde_json::from_value(serde_json::json!({
            "version": 1, "instance": "default", "package": "tmux",
            "upstream": "3.6", "factory": "3.5a", "devel": "devel:tools",
            "branch": "home:scarabeus_iv:branches:tmux-3.6",
            "source_package": "tmux", "tree": "tree-1",
            "status": "unavailable", "reason": "no devel snapshot"
        }))
        .expect("unavailable comparison fixture");
        assert!(matches!(unavailable, ComparisonViewDto::Current(_)));
        assert_eq!(round_trip(&unavailable), unavailable);
    }

    #[test]
    fn worker_log_page_round_trips() {
        let page = WorkerLogPageDto {
            run_id: "run-1".to_string(),
            source: "OpenCode".to_string(),
            events: vec![WorkerLogEventDto {
                seq: 1,
                time: 1_700_000_000,
                step: "build".to_string(),
                severity: "info".to_string(),
                message: "Worker reported step".to_string(),
            }],
            next: 1,
            gap: false,
            terminal: true,
            more: false,
            heartbeat: Some(1_700_000_100),
        };
        assert_eq!(round_trip(&page), page);
        let heartbeat_only = WorkerLogPageDto {
            source: "heartbeat only".to_string(),
            events: Vec::new(),
            gap: false,
            terminal: false,
            heartbeat: None,
            ..page
        };
        assert_eq!(round_trip(&heartbeat_only), heartbeat_only);
    }

    #[test]
    fn mutation_bodies_round_trip_and_omit_absent_optionals() {
        let priority = PriorityRequest {
            handle: "tmux".to_string(),
            priority: "security".to_string(),
        };
        assert_eq!(round_trip(&priority), priority);
        let priority_response = PriorityResponse {
            handle: "tmux".to_string(),
            priority: "security".to_string(),
            effective: "security".to_string(),
            next_cycle_within_secs: 600,
            warning: None,
        };
        let json = serde_json::to_value(&priority_response).expect("serialize");
        assert!(json.get("warning").is_none());
        assert_eq!(round_trip(&priority_response), priority_response);

        let decide = DecideRequest {
            package: "tmux".to_string(),
            fingerprint: "fp".to_string(),
            decision: "approve".to_string(),
            decided_by: "tom".to_string(),
            review_event_id: None,
            snapshot_hash: None,
        };
        let json = serde_json::to_value(&decide).expect("serialize");
        assert!(json.get("review_event_id").is_none());
        assert!(json.get("snapshot_hash").is_none());
        assert_eq!(round_trip(&decide), decide);
        let decide_with_evidence = DecideRequest {
            review_event_id: Some("evt-1".to_string()),
            snapshot_hash: Some("hash-1".to_string()),
            ..decide.clone()
        };
        assert_eq!(round_trip(&decide_with_evidence), decide_with_evidence);
        let warned = PriorityResponse {
            warning: Some("no current item matches this handle".to_string()),
            ..priority_response.clone()
        };
        assert_eq!(round_trip(&warned), warned);
        let decide_response = DecideResponse {
            package: "tmux".to_string(),
            fingerprint: "fp".to_string(),
            decision: "approve".to_string(),
            decided_by: "tom".to_string(),
            outcome: "would-record".to_string(),
            recorded: false,
            dry_run: true,
            next_cycle_within_secs: 600,
        };
        assert_eq!(round_trip(&decide_response), decide_response);

        let review = ReviewDecideRequest {
            instance: "default".to_string(),
            reference: "obs:1234567".to_string(),
            decision: "approved".to_string(),
        };
        assert_eq!(round_trip(&review), review);
        let review_response = ReviewDecideResponse {
            instance: "default".to_string(),
            reference: "obs:1234567".to_string(),
            decision: "approved".to_string(),
            outcome: "recorded".to_string(),
            recorded: true,
            dry_run: false,
            next_cycle_within_secs: 600,
        };
        assert_eq!(round_trip(&review_response), review_response);

        let error = ErrorDto {
            error: "bad request".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&error).expect("serialize"),
            serde_json::json!({"error": "bad request"})
        );
        assert_eq!(round_trip(&error), error);
    }
}
