//! The daemon-side JSON/mutation API server and the shared
//! dashboard data logic behind it.
//!
//! The daemon serves JSON only on `api_bind:api_port` (defaults
//! `127.0.0.1:8081`; `api_port: 0` disables the listener for a
//! headless daemon): `GET /api/state` (the published state as one
//! DTO, see `crate::api_dto`), `GET /api/entry-view` (one
//! entry's OCR/comparison view for the item page),
//! `GET /api/worker-log` (the item page's initial
//! worker-activity page), `GET /api/metrics` (the efficiency
//! metrics — once published, as of the last publish, the same
//! shape the cycle tab renders, so `api_request` counts lag
//! until the next publish; before the first publication, a
//! live fallback take, below), the existing
//! `/api/queue`, `/api/item`, `/api/item/log`, `/api/budget` and
//! `/api/activity` JSON handlers, `GET /api/scope`, and the mutations
//! (`POST /api/priority`, `/api/decide`, `/api/review-decide`,
//! `/api/update-check`, `/api/item/cancel`, `/api/item/retry`,
//! `/api/scope/preview`, `/api/scope/apply`,
//! `/api/roles/releaser-mode`)
//! with their peer rules (loopback-or-bearer-token for
//! priority/decide/review-decide, loopback-caller-only for update-check, worker-control, scope and the releaser role switch, attested by token plus protocol header across a bridge), `application/json`
//! requirement, audit lines, and coordinated disk writes
//! while a cycle holds the queue lock: a mutation lands
//! through the same guarded-save path the CLI operator
//! actions use, with its binding re-validated per attempt,
//! instead of refusing for the cycle's whole length. Every mutation parse rejects cross-site fetch metadata and any
//! `Sec-Fetch-Site` other than `same-origin` (the same-site
//! local-alias exception below aside) and a browser
//! `Origin` that is not the UI's own: a loopback peer must
//! name this loopback UI, a non-loopback token mutation must
//! be same-origin (`Origin` matching `Host`), and scope
//! additionally requires a local `Host`. The one exception
//! is `Sec-Fetch-Site: same-site` with an `http` `Origin`
//! naming a local alias of a local `Host` (localhost versus
//! a loopback address) on the same port: browsers treat
//! those names as different origins for the same machine,
//! so that shape passes the origin gate; the alias attests
//! no peer by itself, and the handler peer/token/CSRF
//! rules still decide. A client with no
//! `Origin` (the CLI, the UI proxy hop) passes that gate and
//! still faces the peer/token rule. Browser reads from a loopback peer face the same
//! origin rule, so a DNS-rebound site cannot read state through
//! the victim's browser; reads from a non-loopback peer keep the
//! documented unauthenticated LAN/bridge behaviour. With
//! browser password auth enabled, POSTs to the UI sign-in and
//! logout routes face the same-origin rule too, and so does
//! every `Authorization`-carrying request on any route:
//! cached Basic credentials are ambient, so the origin gate
//! is what stops a cross-site form or subresource riding
//! them into a session mint, a cookie clear, or an argon2
//! verify on a read or unknown route. Headerless,
//! same-origin, and `Sec-Fetch-Site: none` requests pass
//! that gate, as does a same-site local-alias
//! `Authorization` request; sign-in and logout POSTs from
//! a non-attested peer take no alias exception and keep
//! the same-origin rule. The
//! credential check still decides. The
//! `freshcrab-ui` process renders HTML from `/api/state` and
//! proxies `/api/*` here, adding `Freshcrab-Update-Check: v1`
//! after validating update-check callers and the worker-control
//! protocol header after validating cancel/retry callers. It holds the daemon token server-side, no queue or config file.
//!
//! Reads render from the daemon-published snapshot, never the
//! live queue: `ArcSwap<PublishedState>` seeded at startup,
//! refreshed during worker runs and at cycle stage boundaries
//! (poll, discovery, classify) via the queue `on_progress`
//! hook — entries, poll and coverage advancing together —
//! and re-published at cycle end. Before the first publish
//! `/api/state` answers 503; the other reads keep the
//! per-request fallback take. `/api/metrics` is one of those:
//! before the first publication it answers 200 from that
//! fallback take, so its efficiency metrics are a live
//! snapshot of the metrics store at request time (503 only
//! when no queue/budget take is available at all); after the
//! first publication it serves the published
//! `efficiency_metrics` as of the last publish, so counts
//! recorded since lag until the next publish. Redaction
//! (`safe_record`) and the identity-record scrub run here, with
//! the data, before anything crosses the wire.
//!
//! One request per connection, no keep-alive: a single-threaded
//! accept loop with socket timeouts bounds what one slow client
//! can hold up. A bind failure is fatal when the API is enabled,
//! matching the dashboard rule it replaces; disabling is the
//! explicit `api_port: 0` config choice.

pub mod builds;
pub mod item_log;
pub mod ocr;
mod scope;
pub mod spend;
pub mod theme;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

mod role_switch;
mod run_controls;

use arc_swap::ArcSwap;
use geectl::config as geectl_config;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};

use crate::api_dto::{
    API_VERSION, AlwaysNull, ApiErrorKindDto, BudgetDto, BudgetPacingDto, BudgetResponseDto,
    ComparisonMissingDto, ComparisonViewDto, ConfigViewDto, DailySrCapDto, DecideRequest,
    DecideResponse, DecisionViewDto, EfficiencyMetricsDto, EntryViewDto, ErrorDto,
    GeectlMetricsDto, InstancesDto, ItemResponseDto, ItemReviewResponseDto, ItemUpdaterResponseDto,
    ObsBuildSummaryDto, OcrViewDto, PackageCoverageDto, PackageTotalDto, PackageTotalsDto,
    PriorityRequest, PriorityResponse, QueueResponseDto, QueueRowDto, ReviewActionCapDto,
    ReviewActionTotalDto, ReviewDecideRequest, ReviewDecideResponse, ReviewKindDto, SnapshotDto,
    StateDto, TokensMicrosCapDto, TokensMicrosDto, ToolMetricsDto, UnavailableStatusDto,
    UpdaterKindDto,
};
mod update_check;
pub use crate::api_dto::{ActivityStats, DayActivity};
use crate::config::{
    Config, PreparedPriorityOverrides, Priority, SharedModeBoundary, load_config,
    set_priority_override, valid_override_handle,
};
use crate::daemon::{PollAttempt, PollState, effective_dry_run, effective_testing};
use crate::dry_run::DryRun;
use crate::forward::ForwardVerdict;
use crate::ident::identity_reference;
use crate::metrics::Metrics;
use crate::notify::{Notifier, submission_url};
use crate::observer::{BudgetSnapshot, Observer};
use crate::queue::{
    CoordinatedError, DAY_SECS, DiskRows, HandoffDecision, LastCycleDispatch, Queue, QueueEntry,
    UpdateKind, coordinated_disk_action, day_key, day_of_epoch, day_start, instance_key, now_unix,
    parse_day, sr_filed_in_range, testing_graduation_fingerprint_for, ts_in_range,
};
use crate::review_queue::{
    ActionCapRow, InstanceScan, ReviewQueue, ReviewRecord, TERMINAL_RETENTION_DAYS,
    action_cap_rows, cap_reached, enumerate_instances, today_action_usage_at,
};
pub use crate::status::format_cycle_time;
use crate::status::{StatusData, present_instance_names};

/// Maximum request head including the terminating blank line, excluding the body.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// The largest request body the parser accepts: 64 KiB.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// The socket timeout for one connection, and the total deadline
/// for reading its request.
pub const CONNECTION_TIMEOUT_SECS: u64 = 10;
/// The dashboard page size: 100 rows, the cut disclosed.
pub const PAGE_SIZE: usize = 100;

const MAX_LOG_VALUE_CHARS: usize = 500;

pub mod cohorts;
mod dto;
mod routes;
mod server;
use server::snapshot_entry_candidates;

#[cfg(test)]
pub(crate) use dto::{get_for_test, watch_test_cycle};
pub(crate) use dto::{refused_request, route_connection};
pub use dto::{route_api, state_dto};
pub use routes::{
    ACTIVITY_VALUES, ActivityQuery, BudgetPanel, CROSS_ORIGIN_UPDATE_CHECK_MESSAGE, DASHBOARD_TABS,
    Item, ItemLookupError, KIND_FILTER_VALUES,
};
pub use routes::{
    LOOPBACK_ONLY_CREDENTIAL_MESSAGE, LOOPBACK_ONLY_MESSAGE, LOOPBACK_TOKEN_CONFIG_MESSAGE,
    ListQuery, MUTATION_TOKEN_CONFIG_MESSAGE, MutationAuth, QUEUE_FILTER_VALUES, QueueRow,
};
pub use routes::{
    Response, SCOPE_PROTOCOL_MESSAGE, UPDATE_CHECK_PROTOCOL_MESSAGE,
    WORKER_CONTROL_PROTOCOL_MESSAGE, activity_stats, age_text, apply_status_and_sort,
    attested_peer,
};
pub use routes::{
    audit_scope_request, bearer_token, budget_response, canonical_ip, dashboard_rows,
    duration_text, encode_query_value, escape_html,
};
pub(crate) use routes::{
    bump_day, decision_revision_of, find_subslice, handle_decide, handle_priority,
    handle_review_decide, parse_mutation_body, requested_activity, spawn_api_server,
};
pub use routes::{
    filtered_sorted_rows, filtered_sorted_rows_at, forge_link_entry, grouped_tokens,
    has_duplicate_query_keys, ip_is_loopback, is_json_content_type, is_loopback_peer,
};
pub use routes::{
    is_worker_control, item_from_query, item_href_reviewer, item_href_updater,
    loopback_only_attestation_refusal, loopback_only_attested, matches_status, mutation_authorized,
};
pub use routes::{
    mutation_refusal, mutation_token_from_env, paginate, parse_query, pct_or_none, queue_of_entry,
    queue_of_record, record_row,
};
pub use routes::{
    resolve_activity_range, review_decision_revision, update_kind_str, updater_by_identity,
    utc_time, valid_mutation_token,
};
pub use server::{
    API_READ_ROUTES, AUDIT_LOG_PER_MINUTE, AUTH_ROUTES, ApiState, BudgetTake, CycleStatus,
    DashboardSnapshot, DeadlineReader,
};
pub(crate) use server::{
    ConfigCache, FallbackCache, OperatorQueue, RequestBoundary, audit_request_armed,
    coordinated_mutation, lock_observer, lock_queue, loopback_only_message, operator_queue,
    overlay_published_checks, overlay_published_entry, overlay_published_record, read_request_at,
    refresh_published_snapshot, snapshot_for_at, try_lock_queue,
};
pub use server::{
    FORWARDED_IDENTITY_HEADERS, ForbiddenKind, GENERIC_MUTATION_ROUTES, HttpRequest,
    LOOPBACK_ONLY_MUTATION_ROUTES, LOOPBACK_ONLY_READ_ROUTES, MethodPrefix, PAGE_READ_ROUTES,
};
pub use server::{
    PROTOCOL_ROUTES, ParseError, PublishedRead, PublishedState, QueueSnapshot, RouteClass,
    SCOPE_ROUTES, ScanCache,
};
pub use server::{
    audit_detail, audit_final_outcome, audit_log, audit_log_background, audit_log_outcome,
    audit_log_success, audit_request_end, audit_request_reset,
};
pub use server::{
    audit_request_seen, drain_after_response, forwarded_scheme, is_api_target,
    is_forwarded_identity_header, is_loopback_only_mutation_path, is_loopback_only_route,
    is_mutation_path,
};
pub use server::{
    loopback_only_refusal_message, protocol_header_for_route, read_method_prefix, read_request,
    read_request_ui, route_class, sanitize_for_log,
};
#[cfg(test)]
pub(crate) use server::{parse_request, parse_request_ui};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use dto::{entry_view, served_batch, served_entry, served_review, served_unknown_item};

#[cfg(test)]
pub(crate) use routes::{
    accept_log_due, decision_binding_matches, entry_row, handle_connection, list_day_matches_entry,
    list_day_matches_record, mutation_token_from, pct, priority_default_for, record_has_activity,
    record_has_activity_in, record_has_activity_on_day, serve,
};

#[cfg(test)]
pub(crate) use server::{
    AuditLogLimiter, FileStamp, PendingOverlay, ReloadGate, origin_null_read_path, parse_head,
    read_method_prefix_from, take_budget_at, take_cached,
};
