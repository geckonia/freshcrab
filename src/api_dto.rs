//! Wire contract between daemon and freshcrab-ui: DTOs for published
//! state, config, worker log, queue/budget/item, scope and mutations,
//! plus [`API_VERSION`]. Types/serialization only; served entries are
//! the daemon's redacted, spawn-scrubbed copy, not the raw store form.
//! Definitions live in the root lib, re-exported by `freshcrab-api`
//! (root -> api -> root cycle inexpressible).
//!
//! Mutation authorization: loopback peer
//! or bearer <redacted> (`FRESHCRAB_API_TOKEN[_FILE]`; unset is
//! loopback-only, unknown peer is non-loopback) for
//! priority/decide/review-decide; update-check, worker-control,
//! scope and releaser switch are loopback-only: across the bridge
//! the UI attests with token plus route protocol header; direct
//! loopback needs no Authorization (POST protocol check
//! applies). The UI enforces its edge half before proxying
//! and holds the daemon credential server-side, forwarding it
//! only on authorized mutations and attestations; the daemon
//! validates a presented credential even on loopback. No
//! `X-Forwarded-For` trust; audit never logs the token; state
//! DTO carries only whether one is configured. Both
//! hops reject foreign `Origin` and cross-site `Sec-Fetch-Site` on
//! checked types; `none` is route-scoped: loopback reads accept it
//! only with no `Origin` and a local `Host` (scope reads: `Origin`
//! absent or matching that `Host`), as do `same_origin` and
//! loopback-trusted branches, while outside the latter
//! `local_origin` routes (scope mutations, worker control,
//! update-check, role switch; generic absent browser auth) reject
//! it even with a local `Host`. Exception: `same-site` with an
//! `http` `Origin` naming a local alias of a local `Host` on the
//! same port, attesting no peer; scope, update-check, worker
//! control and the role switch keep local-`Host` rules either way.
//! Exactly one protocol header where applicable; omission fails
//! closed.
//!
//! Deserialization is not validation: mutation handlers use strict
//! structs (`deny_unknown_fields`; unknown, duplicate and positional
//! fields refuse), then their own rules, answering 400 on violation.
//! `application/json` is enforced at both hops (415); status/body
//! pass through the proxy unchanged. Rendering helpers public in root
//! lib; `&Config` ones re-derive from DTO caps/priority overrides.

use crate::api::CycleStatus;
pub use crate::config::OperatingMode;
use crate::config::{Priority, PriorityOverride};
pub use crate::daemon::{PollCounters, PollLatest, PollLatestOutcome, PollState, PollSuccess};
use crate::filing_diff::Record as ComparisonRecord;
pub use crate::obs_build::Counts;
use crate::observer::BudgetSnapshot;
use crate::queue::{LastCycleDispatch, QueueEntry};
use crate::review_queue::{IncomingEscalation, ReviewRecord};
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
pub const API_VERSION: u32 = 6;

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
    pub activity: Option<ActivityStats>,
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
    /// Defaulted so an omitted flag in an otherwise
    /// compatible state decodes as unconfigured, the
    /// loopback-only rule. The default is not cross-version
    /// compatibility: API v5 requires `report_only`,
    /// `testing`, and `mode` in the config view, and the
    /// UI's version probe rejects an older `api_version`
    /// before the full state is decoded at all, so an older
    /// daemon's state never reaches this field.
    #[serde(default)]
    pub mutation_token_configured: bool,
    /// The last discovery sweep's coverage health: a partial
    /// sweep (lost sources, undetermined or failed packages)
    /// banners on every page instead of living only in the
    /// daemon log. `None` before the first sweep. Defaulted
    /// for mixed peers at API v4: an older daemon omits it.
    #[serde(default)]
    pub coverage: Option<CoverageHealthDto>,
    /// The last review classification's health: a ruleset
    /// that fails to load (or a classify stage that fails)
    /// banners on every page instead of living only in the
    /// daemon log while the daemon looks healthy. `None`
    /// when the daemon has recorded none. Defaulted for
    /// mixed peers: an older daemon omits it.
    #[serde(default)]
    pub review_classification: Option<ReviewClassificationHealthDto>,
    /// The releaser audit trail as last published: the
    /// bounded decision list the releaser tab renders.
    /// `None` when the daemon published none (an older
    /// daemon omits it): not served, never an empty trail.
    #[serde(default)]
    pub releaser_audit: Option<ReleaserAuditDto>,
    /// Configured forge legs that cannot poll (missing token,
    /// repo list, search, or identity; an OBS/Gitea leg with
    /// no client, no credentials, or a client construction
    /// the daemon would refuse): each banners on every page
    /// naming the missing piece, so watching-nothing is never
    /// silent. One entry with an empty forge names a config
    /// with no forge legs at all. Defaulted for mixed peers.
    #[serde(default)]
    pub watch_health: Vec<WatchHealthDto>,
}

/// One configured forge leg that cannot poll, as the operator
/// banner reads it: the forge, its instance label, and the
/// missing piece. Credential values never cross the wire;
/// only variable names do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchHealthDto {
    pub forge: String,
    pub instance: String,
    pub reason: String,
}

/// One discovery sweep's coverage as the operator banner reads
/// it: the verdict plus bounded evidence lists. The daemon
/// bounds every list and warning before publishing, so a
/// pathological sweep cannot bloat the state DTO.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageHealthDto {
    /// `complete`, `complete-except-deliberate`, or `partial`.
    pub verdict: String,
    /// Packages actually probed.
    pub checked: usize,
    /// Packages in the effective sweep scope (the resolved
    /// list plus any listed/discovered Leap packages the
    /// sweep augmented in), when the sweep recorded it:
    /// `Some(0)` is an empty effective scope, distinct from
    /// a scope not yet recorded (`None`, also an older
    /// daemon). Defaulted for mixed peers.
    #[serde(default)]
    pub scope_packages: Option<usize>,
    /// Sources lost for at least one package (partial only).
    pub lost: Vec<String>,
    /// Packages no source determined (partial only).
    pub undetermined: Vec<String>,
    /// Packages whose check errored before probing.
    pub failed: Vec<String>,
    /// Deliberate skips named on the verdict.
    pub deliberate_skips: Vec<String>,
    /// The sweep's warnings, bounded in count and length.
    pub warnings: Vec<String>,
    /// When the sweep finished, unix seconds.
    pub at: u64,
}

impl CoverageHealthDto {
    /// True when the sweep needs the operator's eye: a partial
    /// verdict, failed packages, any warning, or a sweep that
    /// checked nothing.
    pub fn degraded(&self) -> bool {
        self.verdict == "partial"
            || !self.failed.is_empty()
            || !self.warnings.is_empty()
            || self.checked == 0
    }

    /// True when the sweep watched nothing: it checked no
    /// package, or its effective scope was empty. A complete
    /// verdict over zero packages is not idle-healthy.
    pub fn watching_nothing(&self) -> bool {
        self.checked == 0 || self.scope_packages == Some(0)
    }

    /// Bound every evidence list in count and length: the one
    /// cap every coverage producer (watcher sweep, feed
    /// observation, failed sweep) publishes through, so a
    /// pathological sweep cannot bloat the state DTO or the
    /// banner whatever path produced it.
    pub fn bounded(mut self) -> Self {
        fn cap(items: &mut Vec<String>, max: usize, chars: usize) {
            items.truncate(max);
            for item in items.iter_mut() {
                *item = item.chars().take(chars).collect();
            }
        }
        cap(&mut self.lost, 20, 120);
        cap(&mut self.undetermined, 50, 120);
        cap(&mut self.failed, 50, 120);
        cap(&mut self.deliberate_skips, 20, 120);
        cap(&mut self.warnings, 8, 300);
        self
    }

    /// The health of a sweep that failed before it could report
    /// coverage: partial with the failure as its warning, so a
    /// failed discovery banners instead of leaving the previous
    /// sweep's verdict standing as if it were current.
    pub fn failed_sweep(at: u64, warning: String) -> Self {
        CoverageHealthDto {
            verdict: "partial".to_string(),
            checked: 0,
            scope_packages: None,
            lost: Vec::new(),
            undetermined: Vec::new(),
            failed: Vec::new(),
            deliberate_skips: Vec::new(),
            warnings: vec![warning],
            at,
        }
        .bounded()
    }
}

/// One review classification's health as the operator
/// banner reads it: the ruleset path it loaded, the failure
/// when it could not classify, and when it ran. The daemon
/// bounds the error before publishing, so a pathological
/// failure cannot bloat the state DTO.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewClassificationHealthDto {
    /// The ruleset file the classification loaded.
    pub ruleset_path: String,
    /// Why classification failed; `None` when it ran.
    pub error: Option<String>,
    /// When the classification ran, unix seconds.
    pub at: u64,
}

impl ReviewClassificationHealthDto {
    /// True when classification needs the operator's eye.
    pub fn degraded(&self) -> bool {
        self.error.is_some()
    }

    /// A classification that ran against `ruleset_path`.
    pub fn ok(ruleset_path: &str, at: u64) -> Self {
        ReviewClassificationHealthDto {
            ruleset_path: ruleset_path.to_string(),
            error: None,
            at,
        }
    }

    /// A classification that failed: the bounded error is
    /// what banners, so a missing or invalid ruleset cannot
    /// leave the previous healthy verdict standing as if it
    /// were current.
    pub fn failed(ruleset_path: &str, at: u64, error: String) -> Self {
        ReviewClassificationHealthDto {
            ruleset_path: ruleset_path.to_string(),
            error: Some(error.chars().take(300).collect()),
            at,
        }
    }
}

/// The most releaser audit records one state DTO carries:
/// the latest window of the trail, with `total` naming the
/// whole count so a truncated list never reads as complete.
pub const MAX_RELEASER_AUDIT_RECORDS_SERVED: usize = 50;

/// The most serialized releaser audit bytes one state DTO
/// carries, on top of the record-count cap: a validated
/// record can hold 64 gates of a 256-char name and a
/// 4096-char detail plus a 4096-char decline reason
/// repeated in the outcome (~290k ASCII bytes, more
/// multibyte), so the count cap
/// alone would serve ~14.5MB in every state read. The
/// window walks newest first and stops at the first record
/// that does not fit; the latest record always serves
/// whole, even alone over the cap, and no record field
/// ever truncates — a served record is the trail record.
pub const MAX_RELEASER_AUDIT_BYTES_SERVED: usize = 256 * 1024;

/// The releaser audit trail as served: how many decisions
/// the trail records in total, the latest bounded window of
/// them in trail order (oldest first), and the unreadable
/// marker when the store could not be read. The error text
/// is fixed: the raw read error names the store path and
/// stays daemon-side, where `freshcrab status` names it
/// locally. With `error` set, `total` is unknown, not zero
/// decisions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaserAuditDto {
    /// Decisions in the whole trail; unknown (0) when
    /// `error` is set.
    pub total: usize,
    /// The latest records, at most
    /// [`MAX_RELEASER_AUDIT_RECORDS_SERVED`] and within
    /// [`MAX_RELEASER_AUDIT_BYTES_SERVED`] serialized bytes
    /// (the latest record always whole), oldest first.
    pub records: Vec<crate::releaser::AuditRecord>,
    /// Fixed unreadable marker; `None` when the trail read.
    pub error: Option<String>,
}

impl ReleaserAuditDto {
    /// Bound one trail read for serving: the latest window
    /// plus the total, or the fixed unreadable marker with
    /// no records — a torn or forged trail never serves as
    /// a partial or empty history. The window is bounded in
    /// count and in serialized bytes, newest first, and
    /// stays contiguous: it stops at the first record that
    /// does not fit instead of cherry-picking a smaller
    /// older one past it, so the served list is always the
    /// latest records and `total` names the whole trail.
    pub fn from_trail(trail: Result<Vec<crate::releaser::AuditRecord>, String>) -> Self {
        match trail {
            Ok(records) => {
                let total = records.len();
                let mut served = Vec::new();
                let mut served_bytes = 0usize;
                for record in records.into_iter().rev() {
                    if served.len() >= MAX_RELEASER_AUDIT_RECORDS_SERVED {
                        break;
                    }
                    // The wire size is what the state read
                    // pays; a record that cannot serialize
                    // counts as unbounded, so only the latest
                    // (always served whole) can carry it.
                    let record_bytes = serde_json::to_vec(&record)
                        .map(|bytes| bytes.len())
                        .unwrap_or(usize::MAX);
                    if !served.is_empty()
                        && served_bytes.saturating_add(record_bytes)
                            > MAX_RELEASER_AUDIT_BYTES_SERVED
                    {
                        break;
                    }
                    served_bytes = served_bytes.saturating_add(record_bytes);
                    served.push(record);
                }
                served.reverse();
                ReleaserAuditDto {
                    total,
                    records: served,
                    error: None,
                }
            }
            Err(_) => ReleaserAuditDto {
                total: 0,
                records: Vec::new(),
                error: Some("releaser audit trail unreadable".to_string()),
            },
        }
    }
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
    /// The destructures are exhaustive: a new snapshot or
    /// stage field breaks this conversion until the DTO
    /// carries it. `last_cycle` and `last_seq` are the
    /// deliberate omissions — internal bookkeeping, not
    /// served.
    fn from(snapshot: &crate::metrics::MetricsSnapshot) -> Self {
        let crate::metrics::MetricsSnapshot {
            cycle,
            started_unix,
            cycle_started_unix,
            stages,
        } = snapshot;
        Self {
            cycle: *cycle,
            started_unix: *started_unix,
            cycle_started_unix: *cycle_started_unix,
            stages: stages
                .iter()
                .map(|(stage, stats)| {
                    let avg_ms = stats.avg_ms();
                    let crate::metrics::StageStats {
                        count,
                        total_ms,
                        max_ms,
                        min_ms,
                        last_ms,
                        last_unix,
                        cycle_max_ms,
                        last_cycle: _,
                        last_seq: _,
                    } = stats;
                    (
                        stage.clone(),
                        StageStatsDto {
                            count: *count,
                            total_ms: *total_ms,
                            avg_ms,
                            max_ms: *max_ms,
                            min_ms: *min_ms,
                            last_ms: *last_ms,
                            last_unix: *last_unix,
                            cycle_max_ms: *cycle_max_ms,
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
/// scrubs every identity record's filesystem paths and
/// container identity — spawn (`workdir`, `handover_path`,
/// `container_id`, `container_name`, extra sets), dispatch
/// intent, and each orphan alike: the UI reads only record
/// presence, `run_id`, and `backend`, so the agent workdir
/// root never crosses the wire. The same scrub applies
/// daemon-side to the proxied `/api/item` record. The UI
/// never re-derives redaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotDto {
    #[serde(default)]
    pub check_instance: Option<String>,
    #[serde(default)]
    pub update_checks: Vec<UpdateCheckDto>,
    pub entries: Vec<QueueEntry>,
    /// The review records, escalation reason/question/
    /// fingerprint and testing-decision text scrubbed
    /// daemon-side (`served_review`) like a served entry's.
    pub reviews: Vec<ReviewRecord>,
    /// The batched coordinated-release records, identity- and
    /// evidence-scrubbed daemon-side (`served_batch`, the
    /// escalation/handoff/outcome text scrubbed like an
    /// entry's): the
    /// dashboard held/escalated/in-progress sections read the
    /// batch beside the entries, or they read false none
    /// mid-batch. Defaulted so a state from a daemon that
    /// predates the field decodes with no batches.
    #[serde(default)]
    pub batches: Vec<crate::batch::BatchRecord>,
    /// Items needing human review that no queue row carries
    /// (the unknown-items list): the dashboard renders them
    /// beside the queue and counts them in Needs Human, the
    /// same view `status` renders. Defaulted so a state from
    /// a daemon that predates the field decodes with none.
    #[serde(default)]
    pub unknown_items: Vec<crate::queue::UnknownItemRecord>,
    pub last_cycle_dispatch: Option<LastCycleDispatch>,
    /// SRs filed on the budget day, which may precede a decision
    /// refresh.
    pub srs_filed_today: usize,
    /// Daily-SR-cap slots reserved at snapshot time.
    pub reserved_sr_slots: usize,
    /// Packages the hygiene sweeps watch. A set on the wire is
    /// sorted (`BTreeSet`) so the encoding is deterministic.
    pub hygiene_watched: BTreeSet<String>,
    /// The hygiene sweep state the dashboard's hygiene
    /// section renders: when the sweep last ran, the
    /// failure backoff standing over it, and every finding
    /// still qualifying (in its grace period or due).
    /// Defaulted so a state from a daemon that predates
    /// the field decodes as never-run with no findings,
    /// which the section states as unknown, not clean.
    #[serde(default)]
    pub hygiene: HygieneStateDto,
    /// When the snapshot was taken, epoch seconds.
    pub snapshot_at: u64,
    /// The incoming-queue escalations awaiting the human,
    /// latest first-seen last, bounded to the newest
    /// serving window; `incoming_total` carries the full
    /// retained count when the window cuts. Defaulted so
    /// a state from a daemon that predates the field
    /// decodes with an empty queue.
    #[serde(default)]
    pub incoming: Vec<IncomingEscalation>,
    #[serde(default)]
    pub incoming_total: usize,
    /// Why part or all of the incoming queue is not being
    /// watched, from the latest poll. The UI banners each
    /// line: watching nothing is loud, never a silent
    /// empty queue.
    #[serde(default)]
    pub incoming_warnings: Vec<String>,
    /// When the incoming poll last ran, epoch seconds; 0
    /// when it never has.
    #[serde(default)]
    pub incoming_last_poll_unix: u64,
    /// The arms the latest incoming poll scanned.
    #[serde(default)]
    pub incoming_arms_scanned: usize,
}

/// One hygiene finding still qualifying at snapshot time:
/// a stale package or an obsolete repository, the evidence
/// it was notified with, and when it first qualified. The
/// grace period runs from `first_seen_unix`; a finding the
/// recheck no longer qualifies is absent, which is how a
/// cleared finding reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneFindingDto {
    /// `package` or `repository`.
    pub kind: String,
    pub project: String,
    /// The package or repository name.
    pub name: String,
    pub first_seen_unix: u64,
    /// The notified evidence, scrubbed daemon-side like
    /// every other served reason.
    #[serde(default)]
    pub reason: String,
    /// True when the finding is notified but never
    /// enforced — an obsolete repository whose target
    /// project 404'd ambiguously. Held however old it
    /// gets: it never becomes due and no auto-fix is
    /// queued for it. Defaulted so a state from a daemon
    /// that predates the field decodes as not held.
    #[serde(default)]
    pub held_never_enforce: bool,
}

/// The hygiene sweep state as published: the checks are
/// the obsolete-repository sweep and the long-broken,
/// never-integrated package sweep over the maintained
/// devel and home projects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneStateDto {
    /// When a sweep last completed, epoch seconds; `None`
    /// when no sweep has run, which is unknown state,
    /// never a clean result.
    #[serde(default)]
    pub last_run_unix: Option<u64>,
    /// When a failed sweep may retry, epoch seconds.
    #[serde(default)]
    pub retry_after_unix: Option<u64>,
    /// Consecutive failed sweeps standing in the backoff.
    #[serde(default)]
    pub failure_count: u32,
    /// Findings still qualifying, oldest first-seen first.
    #[serde(default)]
    pub findings: Vec<HygieneFindingDto>,
    /// Qualified entries at the last completed sweep whose
    /// notification was not recorded because the notifier
    /// is disabled (no webhook): they never entered grace
    /// and stand outside `findings`, so an empty findings
    /// list beside a nonzero count is not clean.
    #[serde(default)]
    pub unrecorded_notifier_disabled: usize,
    /// Qualified-but-unrecorded entries whose notice was
    /// suppressed by notify trust human.
    #[serde(default)]
    pub unrecorded_notify_suppressed: usize,
    /// Qualified-but-unrecorded entries whose notice was a
    /// duplicate of one already recorded.
    #[serde(default)]
    pub unrecorded_duplicate: usize,
}

impl HygieneStateDto {
    /// Every qualified-but-unrecorded entry at the last
    /// completed sweep, all causes.
    pub fn unrecorded_total(&self) -> usize {
        self.unrecorded_notifier_disabled
            .saturating_add(self.unrecorded_notify_suppressed)
            .saturating_add(self.unrecorded_duplicate)
    }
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

/// A wire value outside the vocabulary its type pins: the
/// expected spelling(s) and the unknown value as received, so
/// diagnostics name what actually arrived instead of a bare
/// refusal. Callers that surface `got` bound and sanitize it
/// first — it is store/wire-controlled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownWireValue {
    /// The pinned spelling, or the `|`-joined vocabulary.
    pub expected: &'static str,
    /// The unknown value, preserved verbatim.
    pub got: String,
}

impl std::fmt::Display for UnknownWireValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "expected {:?}, got {:?}", self.expected, self.got)
    }
}

impl std::error::Error for UnknownWireValue {}

/// A constant wire discriminant pinned by its type: it
/// serializes as the one string its untagged variant carries
/// and refuses any other value on deserialize, so the
/// discriminant cannot drift from the variant it names.
macro_rules! wire_discriminant {
    ($name:ident, $wire:literal) => {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        pub struct $name;

        impl $name {
            /// The one wire value this discriminant carries.
            pub const fn as_str(&self) -> &'static str {
                $wire
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.as_str() == *other
            }
        }

        impl std::str::FromStr for $name {
            type Err = UnknownWireValue;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value {
                    $wire => Ok(Self),
                    other => Err(UnknownWireValue {
                        expected: $wire,
                        got: other.to_string(),
                    }),
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                match String::deserialize(deserializer)?.as_str() {
                    $wire => Ok(Self),
                    other => Err(serde::de::Error::custom(format!(
                        "expected discriminant {:?}, got {other:?}",
                        $wire
                    ))),
                }
            }
        }
    };
}

wire_discriminant!(FactoryForwardStatusDto, "Factory forward");
wire_discriminant!(ReviewRecordStatusDto, "Review record");
wire_discriminant!(UpdaterKindDto, "updater");
wire_discriminant!(ReviewKindDto, "review");
wire_discriminant!(IncomingKindDto, "incoming");
wire_discriminant!(UnavailableStatusDto, "unavailable");

/// The filing-comparison view as `/api/item` serves it today:
/// the pinned comparison record when it still matches the
/// filing, else the unavailable status with its reason
/// (mismatch, missing/evicted, or none recorded). Untagged, so
/// the wire shape is the record itself or `{status, reason}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ComparisonViewDto {
    Current(Box<ComparisonRecord>),
    Missing(ComparisonMissingDto),
}

/// The unavailable arm of the filing-comparison view: the
/// typed `status` discriminant and the reason the page shows.
/// Unknown fields refuse, so a drifted body matches no arm
/// instead of dropping fields into this subset shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComparisonMissingDto {
    pub status: UnavailableStatusDto,
    pub reason: String,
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
/// moved daemon-side: a failed reload keeps serving the last
/// good config (never the defaults, which would silently drop
/// the kill switch and the caps) and carries the error in
/// `config_error`, which also suppresses the orphaned section
/// even when instances are present — the present set is
/// partial then.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigViewDto {
    pub kill_switch: bool,
    /// The config-load error when the last reload failed and
    /// the last good config is being served; `None` when the
    /// config loaded. The UI derives the panel warning and the
    /// kill-switch banner from this — without it a broken
    /// config would silently read as the last good state with
    /// live stages running.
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
    /// The namespace of the snapshot shown: true when it is
    /// the dry-run shadow preview. This labels the store, not
    /// the gate: after a dry-on reload over a live daemon it
    /// stays false (live snapshot) while `mode` serves
    /// `dry-run`, until a restart into the shadow namespace.
    /// Decide mutations record into the matching namespace
    /// with `-shadow` labels, or answer 409 on a mismatch.
    pub dry_run: bool,
    /// Report-only mode as effectively loaded (a reload may
    /// turn it on, never off): the dispatcher does not run
    /// while this is on, whatever the config file now says.
    pub report_only: bool,
    /// The effective testing mode (startup override or
    /// config, resolved daemon-side): filings are held for
    /// human review while this is on, so a `--testing`
    /// startup serves testing and a `--no-testing` startup
    /// never does.
    pub testing: bool,
    /// The effective operating mode: the most restrictive
    /// mode holding, resolved daemon-side so the UI banner
    /// never derives a mode the daemon is not in. It
    /// follows the effective dry-run gate and testing mode,
    /// startup overrides included, and a shadow snapshot
    /// never serves a mode more live than `dry-run`. The
    /// wire form is
    /// one of the five [`OperatingMode`] labels
    /// (`kill-switch`, `dry-run`, `report-only`, `testing`,
    /// `live`); any other string does not decode.
    pub mode: OperatingMode,
    /// The releaser role mode as effectively loaded
    /// (`disabled`, `dry-run`, or `live`): the dashboard's
    /// releaser tab renders it beside the status section's
    /// wording. An omitted field (an older daemon) decodes
    /// as disabled, the refuse-by-default mode.
    #[serde(default)]
    pub releaser_mode: crate::releaser::ReleaserMode,
    /// The maintainer review stages as effectively loaded
    /// (a reload may turn a stage off, never on): the Roles
    /// tab states which stages run. Omitted (an older
    /// daemon) decodes as off, the refuse-by-default stage.
    #[serde(default)]
    pub review_comment_stage: bool,
    #[serde(default)]
    pub review_request_changes_stage: bool,
    #[serde(default)]
    pub review_accept_stage: bool,
    #[serde(default)]
    pub review_follow_up_stage: bool,
    /// True when the escalate-only incoming poll runs.
    /// Defaulted true for an older daemon: the poll's
    /// default is on, and the UI must not claim it is off.
    #[serde(default = "default_true")]
    pub incoming_poll: bool,
    /// The GitHub tracking repos (`github_queue_repos`)
    /// on the default host: every open unassigned issue
    /// and pull request in each queues for triage. The
    /// queue tab names them so the scope is visible
    /// where the rows land. Omitted (an older daemon)
    /// decodes as none.
    #[serde(default)]
    pub github_tracking_repos: Vec<String>,
    /// Per-host tracking repos
    /// (`github_queue_repos_<HOST>`), keyed by host.
    #[serde(default)]
    pub github_tracking_repos_by_host: BTreeMap<String, Vec<String>>,
    /// Why the review queue watches nothing, when it does
    /// (a watch list of bare package names admits no
    /// repository). The UI banners it instead of showing
    /// a silent empty queue.
    #[serde(default)]
    pub watch_warning: Option<String>,
    /// The per-surface trust modes as effectively loaded.
    /// Omitted (an older daemon) decodes as the defaults,
    /// which preserve the autonomous behaviour.
    #[serde(default)]
    pub trust: crate::config::TrustSettings,
}

fn default_true() -> bool {
    true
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
/// rescan keeps serving the last-good scan marked `stale`,
/// with no `warning` and the raw error only in the daemon
/// log; only a failure before any good scan yields
/// `present: None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstancesDto {
    /// Instance names still configured; `None` when the scan
    /// failed before any good scan, in which case the orphaned
    /// section says so instead of guessing.
    pub present: Option<BTreeSet<String>>,
    /// True when `present` is the last-good scan and the
    /// latest rescan failed: data is available but may lag
    /// the config on disk. Distinct from `warning`, which
    /// means no data at all; the raw rescan error stays in
    /// the daemon's stderr log. False while the served scan
    /// is current and when `present` is absent. Omitted on
    /// the wire when false, and an omitted flag decodes as
    /// current.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
    /// Why `present` is absent, as the fixed page text
    /// ("instance scan unavailable"); the raw scan error stays
    /// in the daemon's stderr log. `None` whenever a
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
/// as the `/api/item/log` page serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerLogEventDto {
    pub seq: u64,
    pub time: u64,
    pub step: String,
    pub severity: String,
    pub message: String,
}

/// One page of worker activity for an item: the shape
/// `/api/item/log` serves. The item page's initial
/// render fetches the daemon's
/// `GET /api/worker-log?package=<package>&instance=<instance>&created_at=<created_at>`,
/// which answers 200 with an `Option<WorkerLogPageDto>` JSON
/// body (`null` when there is no page), always the initial
/// page (`after=0`, limit 200, as the in-process render uses);
/// browser polling then continues on `/api/item/log` with the
/// page's `run_id`/`next`, proxied unchanged. Finished-run
/// discovery (matching package/instance/created-at against the
/// daemon's samples) happens daemon-side, since the UI cannot
/// know a finished run's id to poll with. `None` covers every
/// no-page case: reviewer item, invalid run id, a lock
/// with no spawn, or no finished sample for the entry. The UI
/// then renders the fallback — the lock heartbeat line
/// when the entry (or record) carries a lock, nothing
/// otherwise. The lookup names an updater entry only: the UI
/// does not fetch for a reviewer item. `created_at` is the
/// rendered entry's generation identity: the daemon resolves
/// the entry from its published snapshot and answers 200
/// `null` — never 404 — when no entry matches
/// `(package, instance, created_at)`, so a snapshot that
/// advanced between the state fetch and this fetch yields the
/// no-page fallback instead of a different run's page under
/// the older rendered entry. The UI renders the same
/// fallback.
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

/// One day of the per-day table: the counts for that
/// UTC day, zero-filled — a day with no activity still renders,
/// so the table (and the graph) never hides a quiet day.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DayActivity {
    pub date: String,
    pub reviewed: u64,
    pub req_changes: u64,
    pub human: u64,
    pub cohort_coverage: crate::api::cohorts::Coverage,
    #[serde(default)]
    pub unknown_run_start: bool,
    #[serde(flatten)]
    pub cohorts: crate::api::cohorts::Counts,
    /// Human declines that day: the subset of `human` that
    /// counts toward % rejected by us. Carried for the graph;
    /// the table shows the `human` column only.
    pub human_declined: u64,
    pub forwards: u64,
    pub declined_to_us: u64,
    /// % accepted by us that day, or null when nothing was
    /// decided (no denominator).
    pub accepted_pct: Option<f64>,
    /// % rejected by us that day, or null when nothing was decided.
    pub rejected_by_us_pct: Option<f64>,
    /// % rejected to us that day, or null when no forward was decided.
    pub rejected_to_us_pct: Option<f64>,
}

/// The activity stats for one range: the two headline
/// percentages, the supporting counts, the reason breakdowns,
/// and the per-day table the graph plots from. This is the
/// `GET /api/activity` body and `StateDto.activity`; the
/// cohort report/counts embed as the aggregate types they are
/// (see the module doc).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivityStats {
    pub from: String,
    pub to: String,
    #[serde(flatten)]
    pub cohorts: crate::api::cohorts::Report,
    /// Calendar days the range covers, inclusive of both ends:
    /// a 30-day preset covers 30 days (29 back plus today), so
    /// this equals `per_day.len()`.
    pub days: u64,
    pub reviewed: u64,
    pub rejected_by_us: u64,
    pub rejected_by_us_pct: f64,
    pub rejected_to_us: u64,
    pub forwards_decided: u64,
    pub rejected_to_us_pct: f64,
    /// Distinct records with a decided outcome in range.
    pub reviewed_records: u64,
    /// Decided-outcome events in range, by the record's tier
    /// (`unclassified` when the record carries none).
    pub reviewed_by_tier: BTreeMap<String, u64>,
    /// Decided-outcome events in range, by the record's backend
    /// (`unknown` when the record carries none).
    pub reviewed_by_backend: BTreeMap<String, u64>,
    /// Decided-outcome events in range on self-filed records.
    pub reviewed_self_filed: u64,
    /// Posted actions in range, by kind.
    pub actions_by_kind: BTreeMap<String, u64>,
    /// Human decisions in range, by decision.
    pub human_decisions: BTreeMap<String, u64>,
    pub escalations: u64,
    pub escalations_by_reason: BTreeMap<String, u64>,
    pub srs_filed: u64,
    pub cooldowns_expired: u64,
    /// Rejected-by-us events in range, by reason: the record's
    /// matched rule for a posted request-changes, `human
    /// declined` for a declined human decision.
    pub rejected_by_us_by_reason: BTreeMap<String, u64>,
    /// Self-filed forwards decided in range, by verdict.
    pub forward_verdicts: BTreeMap<String, u64>,
    pub per_day: Vec<DayActivity>,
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
/// (`Priority::parse`) — an unknown word is a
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

/// `POST /api/roles/releaser-mode` request: switch the
/// releaser role mode from the loopback dashboard. `mode`
/// and `expected_mode` are the mode labels the handler
/// parses (`ReleaserMode::parse`) — an unknown word is a
/// 400, never a guess. `expected_mode` binds the switch to
/// the mode the operator saw; a boundary that moved since
/// refuses stale. `confirm` must be exactly `live` when
/// switching toward live; toward safer it is not read.
/// Unknown and duplicate fields refuse, and a
/// present-but-null confirm is malformed, never absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaserModeRequest {
    pub mode: String,
    pub expected_mode: String,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub confirm: Option<String>,
}

/// `POST /api/roles/releaser-mode` response, after the
/// config persist and boundary switch both landed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaserModeResponse {
    pub mode: crate::releaser::ReleaserMode,
    pub previous_mode: crate::releaser::ReleaserMode,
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
/// (`unparked`, `recorded`, `graduated`, the `-shadow` dry-run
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

/// `POST /api/prepared-action` request: approve, edit, or
/// dismiss one prepared review action, bound by its opaque
/// revision. `body` carries the edited prepared body on
/// approve/edit; absent approves the prepared body as shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedActionRequest {
    pub instance: String,
    pub reference: String,
    pub action: String,
    pub prepared_revision: String,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<String>,
}

/// `POST /api/prepared-action` response. Approval records
/// the human click; execution runs next cycle through the
/// same arm after revalidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedActionResponse {
    pub instance: String,
    pub reference: String,
    pub action: String,
    pub outcome: String,
    pub recorded: bool,
    pub dry_run: bool,
    pub next_cycle_within_secs: u64,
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

/// The machine-readable kind of an `/api/*` error a client
/// branches on, so the branch keys on this value, never on
/// the human-readable message. Additive: only errors a
/// client distinguishes carry one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorKindDto {
    /// A revision-bound decision whose viewed question no
    /// longer resolves (409).
    StaleDecision,
}

/// The `/api/*` error body: `{ "error": "..." }`, plus a
/// `kind` on the errors a client branches on. The kind is
/// additive — absent on every other error, so existing
/// readers see the shape they always saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDto {
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ApiErrorKindDto>,
}

/// `POST /api/update-check` request: queue one Factory check
/// for a watched package on the current instance. Unknown and
/// duplicate fields refuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCheckRequest {
    pub instance: String,
    pub target: String,
    pub package: String,
}

/// `POST /api/update-check` response, on every status the
/// handler answers with a body: the check id when one exists
/// (queued, already pending, or rate-limited with a pending
/// check) and the status line the UI shows. Refusals that name
/// no check carry `id: null`, never an absent field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResponse {
    pub id: Option<u64>,
    pub status: String,
}

/// `POST /api/item/cancel` and `/api/item/retry` success
/// response: the run action was recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunControlResponse {
    pub recorded: bool,
}

/// One scope edit, as `POST /api/scope/preview` and
/// `/api/scope/apply` accept it and the preview echoes it: a
/// single-key object naming the selector change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeEditDto {
    AddPackage(String),
    RemovePackage(String),
    AddExclusion(String),
    RemoveExclusion(String),
    WatchAllPackages(bool),
}

/// `POST /api/scope/preview` request: the config revision the
/// editor read and the one edit to preview against it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopePreviewRequest {
    pub revision: String,
    pub edit: ScopeEditDto,
}

/// `POST /api/scope/apply` request: the previewed proposal,
/// the confirmation the preview issued for it, and the
/// expansion acknowledgement an expanding edit requires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeApplyRequest {
    pub proposal: ScopePreviewRequest,
    pub confirmation: String,
    pub confirm_expansion: bool,
}

/// Why one package override exists, as the scope page lists
/// it: the effective rules only, never the override's
/// selector values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeOverrideReasonDto {
    pub package: String,
    pub reasons: Vec<String>,
}

/// The scope view `GET /api/scope` serves and
/// `POST /api/scope/apply` answers with after the write: the
/// config revision the next preview binds to, the mode line,
/// and the selector lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeViewDto {
    pub revision: String,
    pub mode: String,
    pub packages: Vec<String>,
    pub exclusions: Vec<String>,
    pub watch_all_packages: bool,
    pub override_reasons: Vec<ScopeOverrideReasonDto>,
    /// Packages in the last sweep's effective scope:
    /// `Some(0)` is an empty effective scope (watching
    /// nothing), `None` is not yet recorded — never
    /// rendered as empty or healthy. Defaulted for mixed
    /// peers.
    #[serde(default)]
    pub resolved_scope_packages: Option<usize>,
}

/// Whether a Factory-forward impact row's destination is a
/// known in-scope name or only a potential one, as the scope
/// page reads it. The wire values are the strings the row
/// has always carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeImpactKindDto {
    Known,
    Potential,
}

impl ScopeImpactKindDto {
    /// The wire value this kind carries.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Potential => "potential",
        }
    }
}

impl std::str::FromStr for ScopeImpactKindDto {
    type Err = UnknownWireValue;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "known" => Ok(Self::Known),
            "potential" => Ok(Self::Potential),
            other => Err(UnknownWireValue {
                expected: "known|potential",
                got: other.to_string(),
            }),
        }
    }
}

/// The Factory-forward queue-impact row: the destination
/// analysis the other rows lack. `status` and `impact_kind`
/// are typed discriminants, so neither can drift from this
/// row; unknown fields refuse, so a drifted row matches no
/// variant instead of falling through to a subset row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeForwardImpactRowDto {
    pub package: String,
    pub instance: String,
    pub status: FactoryForwardStatusDto,
    pub before: String,
    pub after: String,
    pub last_destination: Option<String>,
    pub impact_kind: ScopeImpactKindDto,
    pub verdict_destination: Option<String>,
    pub testing_destination: Option<String>,
    pub before_mode: String,
    pub after_mode: String,
    pub before_unrestricted: bool,
    pub after_unrestricted: bool,
    pub before_shared: bool,
    pub after_shared: bool,
    pub before_candidates: BTreeSet<String>,
    pub after_candidates: BTreeSet<String>,
}

/// The queue-entry status an updater-entry impact row
/// carries: the entry vocabulary only, so an entry row can
/// never carry another arm's discriminant (`Factory forward`
/// / `Review record`) or an unknown word and blur the
/// untagged arms. The wire values are the entry statuses
/// the row has always carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeEntryStatusDto {
    Pending,
    InProgress,
    Done,
    Blocked,
    Escalated,
    Cancelled,
}

impl ScopeEntryStatusDto {
    /// The wire value this status carries.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Done => "done",
            Self::Blocked => "blocked",
            Self::Escalated => "escalated",
            Self::Cancelled => "cancelled",
        }
    }
}

impl std::str::FromStr for ScopeEntryStatusDto {
    type Err = UnknownWireValue;

    fn from_str(status: &str) -> Result<Self, Self::Err> {
        match status {
            "pending" => Ok(Self::Pending),
            "in_progress" => Ok(Self::InProgress),
            "done" => Ok(Self::Done),
            "blocked" => Ok(Self::Blocked),
            "escalated" => Ok(Self::Escalated),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(UnknownWireValue {
                expected: "pending|in_progress|done|blocked|escalated|cancelled",
                got: other.to_string(),
            }),
        }
    }
}

/// The updater-entry queue-impact row; its `status` is the
/// typed entry vocabulary, disjoint from the other arms'
/// discriminants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeEntryImpactRowDto {
    pub package: String,
    pub instance: String,
    pub status: ScopeEntryStatusDto,
    pub pending_filing: bool,
    pub before: String,
    pub after: String,
}

/// The contributor-review queue-impact row, the common subset
/// of the other rows; its `status` is a typed discriminant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeReviewImpactRowDto {
    pub package: String,
    pub instance: String,
    pub status: ReviewRecordStatusDto,
    pub before: String,
    pub after: String,
}

/// One queue-impact row of a scope preview: an updater entry,
/// a Factory forward, or a contributor review record whose
/// eligibility the edit changes. Untagged, so each row is the
/// bare object the scope page reads; the arms are disjoint by
/// their typed `status` vocabularies and field sets, so no
/// row matches two arms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ScopeImpactRowDto {
    Forward(ScopeForwardImpactRowDto),
    Entry(ScopeEntryImpactRowDto),
    Review(ScopeReviewImpactRowDto),
}

/// `POST /api/scope/preview` response: the scope before and
/// after the edit, whether it expands, the queue impact, and
/// the confirmation an apply must present. The confirmation
/// binds the whole preview plus the private work identities
/// behind the impact rows; it is present only on the preview
/// answer, never inside the hashed preview itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopePreviewDto {
    pub before: ScopeViewDto,
    pub after: ScopeViewDto,
    pub edit: ScopeEditDto,
    pub expands: bool,
    pub impact: Vec<ScopeImpactRowDto>,
    pub shared_candidates: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<String>,
}

/// The OBS build summary one queue row carries when the
/// entry's current spawn has an observation: counts and
/// staleness only, the same shape `/api/item` serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObsBuildSummaryDto {
    pub run_id: String,
    pub instance: String,
    pub project: String,
    pub package: String,
    pub unbound_progress: bool,
    pub revision: String,
    pub observed_at: u64,
    pub counts: Counts,
    pub age_secs: u64,
    pub stale: bool,
    pub incomplete: bool,
    pub omitted: usize,
}

/// One row of `GET /api/queue`: an updater entry or a review
/// record normalized to the dashboard columns. The handler
/// converts the dashboard row type into this shape with an
/// exhaustive destructure, so a new dashboard field cannot
/// silently stay off the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueRowDto {
    /// Stable per-row identity; defaulted for an older
    /// daemon, whose rows reconcile by handle as before.
    #[serde(default)]
    pub row_id: String,
    pub handle: String,
    pub title: String,
    pub author: String,
    pub instance: String,
    pub queue: String,
    pub is_record: bool,
    pub state: String,
    pub phase: String,
    pub stale: bool,
    pub ask: Option<String>,
    pub kind: String,
    pub priority: Priority,
    pub priority_overridden: bool,
    pub updated_at: String,
    pub cooldown_expired: bool,
    pub lock_holder: Option<String>,
    pub lock_step: Option<String>,
    pub cooldown_remaining_secs: Option<u64>,
    pub grace_remaining_secs: Option<u64>,
    pub obs_build: Option<ObsBuildSummaryDto>,
    /// The forge page for an incoming escalation, for the
    /// item page's action link; defaulted for an older
    /// daemon.
    #[serde(default)]
    pub external_url: Option<String>,
}

/// `GET /api/queue` response: one page of rows plus the
/// stamps and cycle/poll state the dashboard refresh reads.
/// `shown` is the page's row count, `total` the filtered
/// count before pagination.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueResponseDto {
    pub snapshot_at: u64,
    pub served_at: u64,
    pub total: usize,
    pub shown: usize,
    pub page: usize,
    pub rows: Vec<QueueRowDto>,
    pub cycle: CycleStatus,
    pub poll: Option<PollState>,
}

/// A spend amount on the budget wire: raw tokens and
/// micro-dollars, named instead of the snapshot's tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokensMicrosDto {
    pub tokens: u64,
    pub micros: u64,
}

/// A spend cap or allowance: `None` is unlimited/unset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokensMicrosCapDto {
    pub tokens: Option<u64>,
    pub micros: Option<u64>,
}

/// The budget pacing inputs: the month budget remaining per
/// cap and the days remaining in the month.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPacingDto {
    pub remaining_tokens: Option<u64>,
    pub remaining_micros: Option<u64>,
    pub days_remaining: u32,
}

/// One metered-use attribution row on the budget wire. The
/// overflow flags serialize only when set, and only a paged
/// read sets them: the unpaged arrays keep their original
/// shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionRowDto {
    pub package: String,
    pub step: String,
    pub model: String,
    pub backend: String,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cost_micros: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overflow: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overflow_unknown: bool,
}

/// One package's summed metered use on the budget wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageTotalDto {
    pub package: String,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cost_micros: u64,
}

/// Package totals per period on the budget wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageTotalsDto {
    pub today: Vec<PackageTotalDto>,
    pub month: Vec<PackageTotalDto>,
}

/// The coverage metadata of one attribution period: paging
/// state and the packages whose totals are unavailable
/// (overflow) or unknown (legacy data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageMetaDto {
    pub status: String,
    pub has_overflow: bool,
    pub has_unknown: bool,
    pub page: usize,
    pub page_size: usize,
    pub rows_paged: bool,
    pub packages: usize,
    pub overflow_packages: Vec<String>,
    pub unknown_packages: Vec<String>,
    pub rows: usize,
}

/// A wire leg that is always `null`, pinned by the type:
/// serializes as `null` and refuses any non-null value on
/// deserialize, so the leg cannot silently gain a value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AlwaysNull;

impl Serialize for AlwaysNull {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_none()
    }
}

impl<'de> Deserialize<'de> for AlwaysNull {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Option::<()>::deserialize(deserializer)? {
            None => Ok(Self),
            Some(()) => Err(serde::de::Error::custom("this leg is always null")),
        }
    }
}

/// Attribution coverage on the budget wire.
/// `unattributed_estimates` is always `null`: unattributed
/// spend is not estimated separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageCoverageDto {
    pub scope: String,
    pub unattributed_estimates: AlwaysNull,
    pub today: CoverageMetaDto,
    pub month: CoverageMetaDto,
}

/// One review-action day cap on the budget wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewActionCapDto {
    pub kind: String,
    pub used: usize,
    pub day_cap: Option<usize>,
    pub cap_reached: bool,
}

/// The review-action total against its day cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewActionTotalDto {
    pub used: usize,
    pub day_cap: Option<usize>,
    pub cap_reached: bool,
}

/// The daily SR cap state on the budget wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailySrCapDto {
    pub filed_today: usize,
    pub cap: Option<u32>,
    pub cap_reached: bool,
}

/// `GET /api/budget` response: the budget panel as JSON, the
/// same values the HTML panel renders. Both stamps travel:
/// `snapshot_at` is the budget take's, `queue_snapshot_at`
/// the queue snapshot's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetResponseDto {
    pub snapshot_at: u64,
    pub queue_snapshot_at: u64,
    pub month: String,
    pub spent_month: TokensMicrosDto,
    pub month_caps: TokensMicrosCapDto,
    pub spent_today: TokensMicrosDto,
    pub attribution_today: Vec<AttributionRowDto>,
    pub attribution_month: Vec<AttributionRowDto>,
    pub package_totals: PackageTotalsDto,
    pub package_coverage: PackageCoverageDto,
    pub daily_allowances: TokensMicrosCapDto,
    pub pacing: BudgetPacingDto,
    pub reserved: TokensMicrosDto,
    pub review_action_caps: Vec<ReviewActionCapDto>,
    pub review_action_total: ReviewActionTotalDto,
    pub daily_sr_cap: DailySrCapDto,
    pub last_cycle: Option<LastCycleDispatch>,
    pub warning: Option<String>,
    pub config_warning: Option<String>,
}

/// The updater arm of `GET /api/item`: the served, redacted
/// entry with its OCR and comparison views. `kind` is a typed
/// discriminant, so it cannot drift from this arm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemUpdaterResponseDto {
    pub snapshot_at: u64,
    pub served_at: u64,
    pub obs_build: Option<ObsBuildSummaryDto>,
    pub kind: UpdaterKindDto,
    pub item: Box<QueueEntry>,
    pub ocr: OcrViewDto,
    pub comparison: ComparisonViewDto,
}

/// The review arm of `GET /api/item`: one review record,
/// scrubbed daemon-side (`served_review`) exactly as the
/// `/api/state` snapshot serves it. `kind` is a typed
/// discriminant, so it cannot drift from this arm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemReviewResponseDto {
    pub snapshot_at: u64,
    pub served_at: u64,
    pub obs_build: Option<ObsBuildSummaryDto>,
    pub kind: ReviewKindDto,
    pub item: Box<ReviewRecord>,
}

/// The incoming arm of `GET /api/item`: one incoming
/// escalation, evidence scrubbed daemon-side
/// (`served_incoming`) exactly as the `/api/state` snapshot
/// serves it. `kind` is a typed discriminant, so it cannot
/// drift from this arm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemIncomingResponseDto {
    pub snapshot_at: u64,
    pub served_at: u64,
    pub obs_build: Option<ObsBuildSummaryDto>,
    pub kind: IncomingKindDto,
    pub item: Box<IncomingEscalation>,
}

/// `GET /api/item` response: one updater entry, one review
/// record, or one incoming escalation. Untagged; `kind`
/// names the arm (`"updater"` / `"review"` / `"incoming"`),
/// and `obs_build` is present on every arm, `null` when
/// there is no observation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ItemResponseDto {
    Updater(ItemUpdaterResponseDto),
    Review(ItemReviewResponseDto),
    Incoming(ItemIncomingResponseDto),
}

#[cfg(test)]
mod coverage_tests {
    use super::{
        ConfigViewDto, CoverageHealthDto, MAX_RELEASER_AUDIT_RECORDS_SERVED, ReleaserAuditDto,
        ReviewClassificationHealthDto,
    };

    #[test]
    fn coverage_bounds_every_list_and_failed_sweep_is_partial() {
        let dto = CoverageHealthDto {
            verdict: "partial".to_string(),
            checked: 3,
            scope_packages: Some(3),
            lost: vec!["x".repeat(500); 30],
            undetermined: vec!["y".repeat(500); 60],
            failed: vec!["z".repeat(500); 60],
            deliberate_skips: vec!["s".repeat(500); 30],
            warnings: vec!["w".repeat(900); 20],
            at: 42,
        }
        .bounded();
        assert_eq!(dto.lost.len(), 20);
        assert_eq!(dto.undetermined.len(), 50);
        assert_eq!(dto.failed.len(), 50);
        assert_eq!(dto.deliberate_skips.len(), 20);
        assert_eq!(dto.warnings.len(), 8);
        assert!(dto.lost.iter().all(|item| item.chars().count() == 120));
        assert!(dto.warnings.iter().all(|item| item.chars().count() == 300));
        let failed = CoverageHealthDto::failed_sweep(43, "boom ".repeat(200));
        assert_eq!(failed.verdict, "partial");
        assert!(failed.degraded());
        assert_eq!(failed.at, 43);
        assert_eq!(failed.warnings.len(), 1);
        assert_eq!(failed.warnings[0].chars().count(), 300);
    }

    #[test]
    fn releaser_audit_serves_latest_window_and_scrubs_the_error() {
        let record = |at: u64| {
            crate::releaser::record_decision(
                at,
                crate::releaser::ReleaserMode::DryRun,
                crate::releaser::ReleaserDecision::Accept {
                    request: format!("{at}"),
                },
                vec![crate::releaser::GateVerdict {
                    gate: "installcheck".to_string(),
                    verdict: crate::releaser::GateVerdictKind::Pass,
                    detail: "clean".to_string(),
                }],
            )
            .unwrap()
        };
        let total = MAX_RELEASER_AUDIT_RECORDS_SERVED + 2;
        let dto = ReleaserAuditDto::from_trail(Ok((0..total as u64).map(record).collect()));
        assert_eq!(dto.total, total);
        assert_eq!(dto.records.len(), MAX_RELEASER_AUDIT_RECORDS_SERVED);
        assert_eq!(dto.records[0].recorded_at, 2);
        assert_eq!(dto.records.last().unwrap().recorded_at, total as u64 - 1);
        assert_eq!(dto.error, None);
        // The raw error names the store path; the served
        // marker is fixed text with no path in it.
        let dto = ReleaserAuditDto::from_trail(Err(
            "releaser audit /home/operator/state/releaser-audit.jsonl line 1: torn".to_string(),
        ));
        assert_eq!(
            dto.error.as_deref(),
            Some("releaser audit trail unreadable")
        );
        assert!(dto.records.is_empty());
    }

    #[test]
    fn releaser_audit_served_window_is_byte_capped_whole_records() {
        // A validated record can carry 64 gates of a
        // 256-char name and a 4096-char detail plus a
        // 4096-char decline reason repeated in the outcome:
        // ~290k served ASCII bytes each, so the count cap alone
        // would serve ~14.5MB in every state DTO. The
        // window is byte-capped too, whole records only:
        // the latest always serves, fields never truncate,
        // and `total` still names the whole trail.
        let max_record = |at: u64| {
            crate::releaser::record_decision(
                at,
                crate::releaser::ReleaserMode::DryRun,
                crate::releaser::ReleaserDecision::Decline {
                    request: "r".repeat(256),
                    reason: "x".repeat(4096),
                },
                (0..64)
                    .map(|gate| crate::releaser::GateVerdict {
                        gate: format!("gate-{gate}-{}", "g".repeat(240)),
                        verdict: crate::releaser::GateVerdictKind::Pass,
                        detail: "d".repeat(4096),
                    })
                    .collect(),
            )
            .unwrap()
        };
        let dto = ReleaserAuditDto::from_trail(Ok((0..50).map(max_record).collect()));
        assert_eq!(dto.total, 50);
        assert_eq!(dto.records.len(), 1);
        let latest = &dto.records[0];
        assert_eq!(latest.recorded_at, 49);
        assert_eq!(latest.gates.len(), 64);
        assert!(latest.gates.iter().all(|gate| gate.detail.len() == 4096));
        match &latest.decision {
            crate::releaser::ReleaserDecision::Decline { reason, .. } => {
                assert_eq!(reason.len(), 4096);
            }
            other => panic!("latest record is the decline, got {other:?}"),
        }
        // Mid-size records accumulate against the byte cap:
        // ~103k served bytes each, so two fit the window
        // and the third-oldest does not.
        let mid_record = |at: u64| {
            crate::releaser::record_decision(
                at,
                crate::releaser::ReleaserMode::DryRun,
                crate::releaser::ReleaserDecision::Accept {
                    request: at.to_string(),
                },
                (0..25)
                    .map(|gate| crate::releaser::GateVerdict {
                        gate: format!("gate-{gate}"),
                        verdict: crate::releaser::GateVerdictKind::Pass,
                        detail: "d".repeat(4096),
                    })
                    .collect(),
            )
            .unwrap()
        };
        let dto = ReleaserAuditDto::from_trail(Ok((0..3).map(mid_record).collect()));
        assert_eq!(dto.total, 3);
        assert_eq!(
            dto.records
                .iter()
                .map(|record| record.recorded_at)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        // The window stays the contiguous latest records: a
        // small older record is not cherry-picked past a
        // max-shape record that does not fit.
        let small = crate::releaser::record_decision(
            0,
            crate::releaser::ReleaserMode::DryRun,
            crate::releaser::ReleaserDecision::Accept {
                request: "1".to_string(),
            },
            vec![crate::releaser::GateVerdict {
                gate: "installcheck".to_string(),
                verdict: crate::releaser::GateVerdictKind::Pass,
                detail: "clean".to_string(),
            }],
        )
        .unwrap();
        let dto = ReleaserAuditDto::from_trail(Ok(vec![small, max_record(1), max_record(2)]));
        assert_eq!(dto.total, 3);
        assert_eq!(dto.records.len(), 1);
        assert_eq!(dto.records[0].recorded_at, 2);
    }

    #[test]
    fn config_view_omitted_releaser_mode_decodes_disabled() {
        // An older daemon omits the field: the UI decodes
        // the refuse-by-default mode, never a permissive one.
        let view: ConfigViewDto = serde_json::from_value(serde_json::json!({
            "kill_switch": false,
            "config_error": null,
            "daily_sr_cap": null,
            "max_review_actions_per_day": null,
            "max_comment_actions_per_day": null,
            "max_request_changes_actions_per_day": null,
            "max_follow_up_actions_per_day": null,
            "max_accept_actions_per_day": null,
            "poll_interval_seconds": 600,
            "testing_graduate_after": null,
            "priority_overrides": [],
            "dry_run": false,
            "report_only": false,
            "testing": false,
            "mode": "live",
        }))
        .unwrap();
        assert_eq!(view.releaser_mode, crate::releaser::ReleaserMode::Disabled);
        // Omitted review stages decode off the same way.
        assert!(!view.review_comment_stage && !view.review_accept_stage);
        let mut value = serde_json::to_value(&view).unwrap();
        value["releaser_mode"] = serde_json::json!("dry-run");
        let view: ConfigViewDto = serde_json::from_value(value).unwrap();
        assert_eq!(view.releaser_mode, crate::releaser::ReleaserMode::DryRun);
    }

    #[test]
    fn review_classification_health_bounds_the_error() {
        let ok = ReviewClassificationHealthDto::ok("review_ruleset.json", 42);
        assert!(!ok.degraded());
        assert_eq!(ok.error, None);
        let failed = ReviewClassificationHealthDto::failed(
            "review_ruleset.json",
            43,
            "cannot read ruleset file ".repeat(50),
        );
        assert!(failed.degraded());
        assert_eq!(failed.at, 43);
        assert_eq!(
            failed.error.as_deref().map(|e| e.chars().count()),
            Some(300)
        );
    }
}
