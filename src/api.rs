//! The daemon-side JSON/mutation API server and shared dashboard
//! data logic. JSON only on `api_bind:api_port` (default
//! `127.0.0.1:8081`; `api_port: 0` disables the listener). Reads:
//! state, entry-view, worker-log, metrics, queue/item/budget/
//! activity, scope. Mutations: priority, decide, review-decide,
//! update-check, cancel, retry, scope, releaser role.
//!
//! Peer rules: loopback-or-bearer-token for priority/decide/
//! review-decide; loopback-caller-only for update-check,
//! worker-control, scope and the releaser switch (token plus
//! protocol header across a bridge). Mutations require
//! `application/json`, audit, and land through the CLI guarded-save
//! path, binding re-validated per attempt, so a cycle holding the
//! queue lock does not refuse them. Checked types (mutations, auth
//! POSTs, browser reads, `Authorization`-carrying under browser
//! auth) reject cross-site fetch metadata, `Sec-Fetch-Site` other
//! than `same-origin` (`none` cases below), or foreign `Origin`,
//! except `same-site` with an `http` `Origin` naming a local alias
//! of a local `Host` on the same port, which attests no peer;
//! non-attested sign-in/logout POSTs take no exception. Loopback
//! browser reads take `read_origin_allowed`: with an `Origin`, the
//! local-origin rule; with no `Origin`, `Sec-Fetch-Site:
//! none`/`same-origin` plus a local `Host` passes, and with
//! neither header it passes with no `Host` check. Outside the
//! loopback-trusted branch, `local_origin` routes reject `none`
//! even with a local `Host` (scope mutations, worker control,
//! update-check, role switch; generic mutations absent browser
//! auth); `same_origin` branches, scope reads (local `Host`)
//! and that branch accept it. A non-loopback peer's read returns
//! early from `read_origin_allowed`, keeping LAN/bridge
//! behaviour. `freshcrab-ui` renders from `/api/state`,
//! proxies `/api/*`, holds the daemon token server-side, and holds
//! no queue or config file.
//!
//! Reads render from the published snapshot, refreshed at cycle
//! stage boundaries and cycle end, never the live queue. Before
//! first publish `/api/state` is 503, other reads use the fallback
//! take, and metrics are live; afterwards metrics are as of the
//! last publish. Redaction runs here, before the wire. One request
//! per connection; bind failure is fatal when enabled.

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
    GeectlMetricsDto, IncomingKindDto, InstancesDto, ItemIncomingResponseDto, ItemResponseDto,
    ItemReviewResponseDto, ItemUpdaterResponseDto, ObsBuildSummaryDto, OcrViewDto,
    PackageCoverageDto, PackageTotalDto, PackageTotalsDto, PreparedActionRequest,
    PreparedActionResponse, PriorityRequest, PriorityResponse, QueueResponseDto, QueueRowDto,
    ReviewActionCapDto, ReviewActionTotalDto, ReviewDecideRequest, ReviewDecideResponse,
    ReviewKindDto, SnapshotDto, StateDto, TokensMicrosCapDto, TokensMicrosDto, ToolMetricsDto,
    UnavailableStatusDto, UpdaterKindDto,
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
pub(crate) use dto::read_authorized;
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
    dedupe_rows_by_reference, duration_text, encode_query_value, escape_html,
    incoming_kind_richness,
};
pub(crate) use routes::{
    bump_day, decision_revision_of, find_subslice, handle_decide, handle_prepared_action,
    handle_priority, handle_review_decide, parse_mutation_body, requested_activity,
    spawn_api_server,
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
    list_day_matches_record, mutation_token_from, parse_prepared_action_body, pct,
    priority_default_for, record_has_activity, record_has_activity_in, record_has_activity_on_day,
    serve,
};

#[cfg(test)]
pub(crate) use server::{
    AuditLogLimiter, FileStamp, PendingOverlay, ReloadGate, origin_null_read_path, parse_head,
    read_method_prefix_from, take_budget_at, take_cached,
};
