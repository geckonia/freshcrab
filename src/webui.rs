//! The web UI dashboard (issue #39, leaf 1): a read-only view of
//! the daemon's queue store, served by the daemon itself on
//! loopback.
//!
//! Leaf 1 is the read API plus the dashboard page (§4 of the
//! design): the daemon spawns one server thread on
//! `ui_bind:ui_port` (defaults `127.0.0.1:8080`, config keys
//! `ui_bind` / `ui_port`), serving `GET /` (the server-rendered
//! dashboard), `GET /api/queue` (the same list as JSON),
//! `GET /item?...` and `GET /api/item?...` (one item as HTML or
//! JSON). There is no mutation in this leaf — leaf 3 adds it —
//! and no live forge section: every value is store-read, from the
//! last poll, labelled as such on every page.
//!
//! The server thread serves from the daemon's in-memory queue:
//! each request takes a fresh snapshot under a `try_lock` (the
//! daemon holds the lock for the whole of a cycle, which runs for
//! minutes — a request must never block on it), falling back to
//! the last snapshot taken while the daemon holds the lock, with
//! the snapshot time shown on the page. A request that arrives
//! before any snapshot exists gets 503. The thread never takes
//! the daemon down with it: a handler panic drops that
//! connection, and a server-thread panic ends the dashboard, not
//! the daemon.
//!
//! One request per connection, no keep-alive: the dashboard is a
//! lab tool, and a single-threaded accept loop with socket
//! timeouts bounds what one slow client can hold up.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use geectl::config as geectl_config;
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Serialize;

use crate::config::{load_config, Config, Priority};
use crate::notify::submission_url;
use crate::queue::{now_unix, LastCycleDispatch, Queue, QueueEntry, UpdateKind};
use crate::review_queue::{enumerate_instances, InstanceScan, ReviewRecord};
use crate::status::{
    credential_sources, escalated_entries, escalated_records, format_cycle_time, held_filings,
    in_progress_entries, in_progress_records, orphaned_records, parked_records,
    present_instance_names,
};

/// The largest request the parser accepts (headers + body): 64 KiB.
/// A dashboard request is a short GET line; anything larger is a
/// client error, never a read into an unbounded buffer.
const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// The largest request body the parser accepts: 64 KiB. Leaf 1
/// serves GET only, so a body is never read for routing — the cap
/// is the refusal boundary for a client that sends one anyway.
const MAX_BODY_BYTES: usize = 64 * 1024;
/// The socket timeout for one dashboard connection, and the total
/// deadline for reading its request: a slow client holds the
/// (single-threaded) accept loop for at most this long in total.
/// Each read is bounded by the smaller of the time left until
/// the deadline and the socket timeout, so a client that trickles
/// one byte at a time cannot hold the loop past the deadline.
const CONNECTION_TIMEOUT_SECS: u64 = 10;
/// The dashboard page size (§2.3): 100 rows, the cut disclosed.
const PAGE_SIZE: usize = 100;
/// The store-read label: every value on the page comes from the
/// queue store as of the last poll, never from a fresh forge read.
/// The dashboard is a view over stored state, and the label says
/// so on every page, so a stale value is never mistaken for live.
const STORE_READ_NOTE: &str = "values reflect the last poll, not a fresh forge read";

/// The longest value a log line may carry from request- or
/// remote-derived data: a crafted response is still diagnosable
/// from its prefix, and it cannot flood the log.
#[cfg(test)]
const MAX_LOG_VALUE_CHARS: usize = 500;

/// Render a value that may carry remote or request-derived bytes
/// safe against log-line forging: every Cc control character
/// (newline, carriage return, NUL, ...) becomes U+FFFD and the
/// result is capped, so a crafted value cannot forge a log line
/// or flood the log. Cf format characters (including bidi
/// overrides) pass through unchanged: they cannot start a new
/// log line, so they are outside this helper's scope. All
/// request-fed log sites go through this — never interpolate
/// raw remote data into a log message. Test-scoped:
/// no production log site interpolates request data, so the
/// helper's only callers are the socket smoke tests below.
#[cfg(test)]
fn sanitize_for_log(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(MAX_LOG_VALUE_CHARS));
    for ch in value.chars().take(MAX_LOG_VALUE_CHARS) {
        if ch.is_control() {
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    out
}

/// An immutable copy of the queue store at one instant, taken by
/// the server thread from the daemon's in-memory queue. Handlers
/// render from this alone — never from the live `Queue` — so a
/// render cannot race a cycle's mutation, and handler tests build
/// one from a canned `Queue` without binding a port.
#[derive(Debug, Clone)]
pub(crate) struct QueueSnapshot {
    pub(crate) entries: Vec<QueueEntry>,
    pub(crate) reviews: Vec<ReviewRecord>,
    pub(crate) last_cycle_dispatch: Option<LastCycleDispatch>,
    pub(crate) hygiene_watched: HashSet<String>,
    pub(crate) snapshot_at: u64,
}

impl QueueSnapshot {
    /// Copy the live queue into a snapshot, stamped with now.
    pub(crate) fn from_queue(queue: &Queue) -> Self {
        Self {
            entries: queue.entries().to_vec(),
            reviews: queue.reviews().to_vec(),
            last_cycle_dispatch: queue.last_cycle_dispatch().cloned(),
            hygiene_watched: queue.hygiene_watched_packages(),
            snapshot_at: now_unix(),
        }
    }
}

/// The state the server thread shares with the daemon: the
/// in-memory queue behind a mutex, and the config path the thread
/// reloads per request (last-good on a bad reload).
pub(crate) struct UiState {
    pub(crate) queue: Arc<Mutex<Queue>>,
    pub(crate) config_path: String,
}

/// The per-request config reload cache: the mtime of the config
/// file at the last load, and the last reload failure. A reload
/// runs only when the file changed since the last load; a
/// missing/unreadable file has no mtime and reloads on every
/// request, with the failure logged once per distinct error
/// instead of once per request. Last-good on failure, as before.
#[derive(Default)]
struct ConfigCache {
    mtime: Option<SystemTime>,
    last_error: Option<String>,
}

impl ConfigCache {
    /// Reload `config` from `path` when the file changed since
    /// the last load.
    fn reload_if_stale(&mut self, path: &str, config: &mut Config) {
        let mtime = std::fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok();
        if !mtime_changed(self.mtime, mtime) {
            return;
        }
        match load_config(path) {
            Ok(reloaded) => {
                *config = reloaded;
                self.mtime = mtime;
                self.last_error = None;
            }
            Err(e) => {
                let message = e.to_string();
                if self.last_error.as_deref() != Some(message.as_str()) {
                    eprintln!("freshcrab-ui: config reload failed: {message}, keeping last good");
                    self.last_error = Some(message);
                }
            }
        }
    }
}

/// The per-request instance-scan cache: the geectl config mtime
/// at the last scan, the last scan, and the last scan failure.
/// The scan runs only when the geectl config file changed since
/// the last scan; the mtime is compared by equality, so a missing
/// config file (no mtime, default config) caches like any other
/// unchanged file, while a file appearing later still rescans.
/// Last-good on failure, as before: a failed rescan keeps serving
/// the last scan and rescans on the next request, with the failure
/// logged once per distinct error instead of once per request,
/// and a request before any good scan renders the warning.
/// The scan also reads credentials from the process environment,
/// which does not change mid-process; the file mtime is what the
/// cache keys on.
#[derive(Default)]
struct ScanCache {
    mtime: Option<SystemTime>,
    scan: Option<Arc<InstanceScan>>,
    last_error: Option<String>,
}

impl ScanCache {
    /// The scan for this request: the cached scan when the geectl
    /// config file is unchanged since the last scan, a fresh scan
    /// otherwise.
    fn current(&mut self) -> Option<Arc<InstanceScan>> {
        let mtime = geectl_config::config_path()
            .ok()
            .and_then(|path| std::fs::metadata(path).and_then(|m| m.modified()).ok());
        self.current_with(mtime)
    }

    /// The scan for a given geectl config mtime, so tests pin the
    /// caching without touching the real config file.
    fn current_with(&mut self, mtime: Option<SystemTime>) -> Option<Arc<InstanceScan>> {
        // Equality, not mtime_changed: a missing config file has
        // no mtime, and a successful scan with mtime None (the
        // default config) caches like any other unchanged file.
        // mtime_changed treats unknown as changed, which is right
        // for the ConfigCache failure path but would rescan here
        // on every request.
        if self.scan.is_some() && self.mtime == mtime {
            return self.scan.clone();
        }
        match enumerate_instances() {
            Ok(scan) => {
                self.mtime = mtime;
                self.scan = Some(Arc::new(scan));
                self.last_error = None;
            }
            Err(e) => {
                let message = e.to_string();
                if self.last_error.as_deref() != Some(message.as_str()) {
                    eprintln!("freshcrab-ui: instance scan failed: {message}");
                    self.last_error = Some(message);
                }
            }
        }
        self.scan.clone()
    }
}

/// True when `current` is a different mtime from `last`, or when
/// either side has no mtime to compare: without a mtime the file
/// cannot be proven unchanged, so the caller reloads.
fn mtime_changed(last: Option<SystemTime>, current: Option<SystemTime>) -> bool {
    match (current, last) {
        (Some(current), Some(last)) => current != last,
        _ => true,
    }
}

/// Lock the shared queue, recovering from a poisoned mutex: a
/// cycle that panicked while holding the lock must not wedge the
/// daemon (or the dashboard) forever — the queue it held is still
/// readable.
pub(crate) fn lock_queue(queue: &Mutex<Queue>) -> MutexGuard<'_, Queue> {
    queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Spawn the dashboard server thread, bound once at startup to
/// `bind:port`. The thread starts from the daemon's already-loaded
/// config (`initial`) and reloads it per request for the
/// kill-switch banner and the effective priorities; the bind and
/// the port are startup-only, since the listener is bound once.
/// Seeding from the loaded config (rather than the defaults)
/// means the first request already renders the real priorities
/// and kill-switch state, even if the config file is unreadable
/// at that moment. A bind failure is fatal: the daemon exits 1,
/// since startup requires the port — the dashboard is not
/// optional.
pub(crate) fn spawn_ui_server(
    state: Arc<UiState>,
    bind: &str,
    port: u16,
    initial: Config,
) -> std::io::Result<JoinHandle<()>> {
    // Parse the bind as an IP literal and build the socket
    // address from it: formatting "{bind}:{port}" breaks IPv6
    // ("::1:8080" is not a valid socket address — v6 needs
    // "[::1]:8080"), so a `ui_bind` of `::1` could never bind.
    // Config load already rejects non-IP binds; this parse is the
    // defence for any other caller.
    let ip: IpAddr = bind
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let addr = SocketAddr::new(ip, port);
    let listener = TcpListener::bind(addr)?;
    // The dashboard has no authentication: a bind that is not
    // loopback exposes the queue to whoever can reach it, so it
    // logs a warning at startup rather than failing silently.
    if !ip.is_loopback() {
        eprintln!(
            "freshcrab-ui: WARNING: listening on {addr}, which is not loopback — the dashboard has no authentication, so anyone who can reach it can read the queue"
        );
    }
    eprintln!("freshcrab-ui: listening on {addr}");
    let handle = thread::Builder::new()
        .name("freshcrab-ui".to_string())
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| serve(listener, state, initial)));
            if result.is_err() {
                eprintln!(
                    "freshcrab-ui: server thread panicked, dashboard down (daemon continues)"
                );
            }
        })?;
    Ok(handle)
}

/// Whether an accept failure is worth logging: the first one
/// always, then at most once a second, so a persistent failure
/// (e.g. EMFILE) cannot flood stderr at the 10ms backoff rate.
fn accept_log_due(last: Option<Instant>) -> bool {
    last.is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
}

/// The accept loop: one connection at a time, each behind socket
/// timeouts and a panic boundary, so a bad client or a handler
/// panic drops that connection, never the loop.
fn serve(listener: TcpListener, state: Arc<UiState>, initial: Config) {
    let mut cached: Option<Arc<QueueSnapshot>> = None;
    let mut config = initial;
    let mut last_accept_log: Option<Instant> = None;
    let mut config_cache = ConfigCache::default();
    let mut scan_cache = ScanCache::default();
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                // A persistent accept failure (e.g. EMFILE) must not
                // busy-loop the thread — or flood the log: log the
                // cause at most once a second, back off briefly,
                // and retry.
                if accept_log_due(last_accept_log) {
                    eprintln!("freshcrab-ui: accept failed ({e}), backing off");
                    last_accept_log = Some(Instant::now());
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)));
        let result = catch_unwind(AssertUnwindSafe(|| {
            handle_connection(
                &mut stream,
                &state,
                &mut cached,
                &mut config,
                &mut config_cache,
                &mut scan_cache,
            )
        }));
        if result.is_err() {
            eprintln!("freshcrab-ui: handler panic, connection dropped");
        }
    }
}

/// One connection: read the request, snapshot the queue, reload
/// the config when the file changed (last-good on failure),
/// route, respond.
fn handle_connection(
    stream: &mut TcpStream,
    state: &UiState,
    cached: &mut Option<Arc<QueueSnapshot>>,
    config: &mut Config,
    config_cache: &mut ConfigCache,
    scan_cache: &mut ScanCache,
) {
    let deadline = Instant::now() + Duration::from_secs(CONNECTION_TIMEOUT_SECS);
    let response = match read_request(
        &mut DeadlineReader {
            inner: &mut *stream,
            deadline,
        },
        deadline,
    ) {
        Ok(request) => {
            let Some(snapshot) = snapshot_for(&state.queue, cached) else {
                respond(
                    stream,
                    &Response::service_unavailable(request.path.starts_with("/api/")),
                );
                return;
            };
            config_cache.reload_if_stale(&state.config_path, config);
            route(&request, &snapshot, config, &mut *scan_cache)
        }
        Err(ParseError::Oversized(target)) => {
            Response::payload_too_large(is_api_target(target.as_deref()))
        }
        Err(ParseError::Malformed(target)) => {
            Response::bad_request(is_api_target(target.as_deref()))
        }
        Err(ParseError::Incomplete) => Response::bad_request(false),
    };
    respond(stream, &response);
}

/// The snapshot for one request: a fresh copy when the daemon is
/// between cycles, the last snapshot taken while a cycle holds
/// the lock, and nothing when no snapshot exists yet (the daemon
/// has not finished its first cycle — 503, not a stale page).
fn snapshot_for(
    queue: &Mutex<Queue>,
    cached: &mut Option<Arc<QueueSnapshot>>,
) -> Option<Arc<QueueSnapshot>> {
    match queue.try_lock() {
        Ok(queue) => {
            let snapshot = Arc::new(QueueSnapshot::from_queue(&queue));
            *cached = Some(Arc::clone(&snapshot));
            Some(snapshot)
        }
        Err(TryLockError::Poisoned(poisoned)) => {
            let snapshot = Arc::new(QueueSnapshot::from_queue(&poisoned.into_inner()));
            *cached = Some(Arc::clone(&snapshot));
            Some(snapshot)
        }
        Err(TryLockError::WouldBlock) => cached.clone(),
    }
}

/// One parsed HTTP request: the method, the path, the query
/// pairs, and the (optional) body. Leaf 1 routes GET only; the
/// body is parsed (and capped) so a client that sends one is
/// refused cleanly instead of leaving unread bytes on the
/// connection.
#[derive(Debug, PartialEq, Eq)]
struct HttpRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Why a request could not be parsed: malformed (a bad request
/// line, a bad header, a non-UTF-8 head), oversized (past the
/// caps), or incomplete (the connection closed mid-request).
/// `Malformed` and `Oversized` carry the request target when the
/// request line parsed before the failure, so the error shape can
/// follow the path (`/api/*` errors are JSON); `None` is a
/// request whose line never parsed.
#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    Malformed(Option<String>),
    Oversized(Option<String>),
    Incomplete,
}

/// Whether a request target names an `/api/*` route, for the
/// error shape: `/api/*` errors are JSON, page errors are text.
/// `None` is a request whose line never parsed — text.
fn is_api_target(target: Option<&str>) -> bool {
    target.is_some_and(|t| t.starts_with("/api/"))
}

/// A reader that bounds each read by the time left until the
/// connection deadline: the socket timeout for a read is the
/// smaller of the remaining time and CONNECTION_TIMEOUT_SECS, so
/// a read that starts just before the deadline cannot block for
/// a full timeout past it. The loop-top check in `read_request`
/// is the backstop for readers that ignore the timeout (the
/// test readers below).
struct DeadlineReader<'a> {
    inner: &'a mut TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(CONNECTION_TIMEOUT_SECS));
        self.inner.set_read_timeout(Some(remaining))?;
        self.inner.read(buf)
    }
}

/// Read one request from a stream: the head first (capped), then
/// exactly the Content-Length body (capped). The read stops at
/// `deadline` with an `Incomplete`: the loop checks it before
/// every read, and a socket reader (`DeadlineReader`) also bounds
/// each read by the time left until it, so the deadline bounds
/// the whole request. Generic over `Read` so tests feed byte
/// slices instead of binding a socket.
fn read_request<R: Read>(reader: &mut R, deadline: Instant) -> Result<HttpRequest, ParseError> {
    let mut head: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if Instant::now() >= deadline {
            return Err(ParseError::Incomplete);
        }
        if head.len() > MAX_REQUEST_BYTES {
            return Err(ParseError::Oversized(None));
        }
        let n = reader
            .read(&mut chunk)
            .map_err(|_| ParseError::Malformed(None))?;
        if n == 0 {
            return Err(ParseError::Incomplete);
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(end) = find_subslice(&head, b"\r\n\r\n") {
            break end + 4;
        }
    };
    let (_, target, content_length) = parse_head(&head[..head_end])?;
    if content_length > MAX_BODY_BYTES {
        return Err(ParseError::Oversized(Some(target.clone())));
    }
    let mut body: Vec<u8> = head.split_off(head_end);
    while body.len() < content_length {
        if Instant::now() >= deadline {
            return Err(ParseError::Incomplete);
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(ParseError::Oversized(Some(target.clone())));
        }
        let n = reader
            .read(&mut chunk)
            .map_err(|_| ParseError::Malformed(Some(target.clone())))?;
        if n == 0 {
            return Err(ParseError::Incomplete);
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    let mut bytes = head;
    bytes.extend_from_slice(&body);
    parse_request(&bytes)
}

/// Parse a complete request (head + body) from bytes: the
/// request line, the headers, the Content-Length body. The
/// tests pin this directly; `read_request` feeds it.
fn parse_request(bytes: &[u8]) -> Result<HttpRequest, ParseError> {
    let end = find_subslice(bytes, b"\r\n\r\n").ok_or(ParseError::Incomplete)?;
    let (method, target, expected) = parse_head(&bytes[..end + 4])?;
    if expected > MAX_BODY_BYTES {
        return Err(ParseError::Oversized(Some(target)));
    }
    let body = &bytes[end + 4..];
    if body.len() < expected {
        return Err(ParseError::Incomplete);
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target.as_str(), ""),
    };
    Ok(HttpRequest {
        method,
        path: path.to_string(),
        query: parse_query(query),
        body: body[..expected].to_vec(),
    })
}

/// Parse the request line and the headers of one head (including
/// its trailing blank line): the method, the target, and the
/// Content-Length (0 when absent). A duplicate Content-Length,
/// a non-numeric one, a bad version, or a malformed line is a
/// 400, never a guess.
fn parse_head(bytes: &[u8]) -> Result<(String, String, usize), ParseError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ParseError::Malformed(None))?;
    let mut lines = text.lines();
    let request_line = lines.next().ok_or(ParseError::Malformed(None))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(ParseError::Malformed(None))?;
    let target = parts.next().ok_or(ParseError::Malformed(None))?;
    let version = parts
        .next()
        .ok_or_else(|| ParseError::Malformed(Some(target.to_string())))?;
    if parts.next().is_some() || method.is_empty() || target.is_empty() {
        return Err(ParseError::Malformed(Some(target.to_string())));
    }
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(ParseError::Malformed(Some(target.to_string())));
    }
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            // The blank line terminates the headers.
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| ParseError::Malformed(Some(target.to_string())))?;
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            let len = value
                .trim()
                .parse::<usize>()
                .map_err(|_| ParseError::Malformed(Some(target.to_string())))?;
            content_length = Some(len);
        }
    }
    Ok((
        method.to_string(),
        target.to_string(),
        content_length.unwrap_or(0),
    ))
}

/// The first offset of `needle` in `haystack`, if any.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Parse a query string into key/value pairs. A bare key (no
/// `=`) reads as an empty value; `+` is a space (form encoding),
/// and `%XX` sequences decode after that, so a literal `+`
/// arrives as `%2B`.
fn parse_query(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        })
        .map(|(key, value)| (decode_query_component(key), decode_query_component(value)))
        .collect()
}

fn decode_query_component(value: &str) -> String {
    let plus_as_space = value.replace('+', " ");
    percent_decode_str(&plus_as_space)
        .decode_utf8_lossy()
        .into_owned()
}

/// Percent-encode one query value for a link the dashboard
/// renders: everything but alphanumerics is escaped, so a
/// package, ref, or instance with a colon or a slash survives
/// the round trip.
fn encode_query_value(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

/// One HTTP response: the status, the content type, and the
/// body. Rendered as HTTP/1.1 with `Connection: close` — one
/// request per connection, no keep-alive.
struct Response {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: String,
}

impl Response {
    fn ok(content_type: &'static str, body: String) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            body,
        }
    }

    /// The error shape follows the path, like `not_found` and
    /// `method_not_allowed`: `/api/*` errors are JSON, page errors
    /// are text.
    fn bad_request(json: bool) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            content_type: if json {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            },
            body: if json {
                "{\"error\":\"bad request\"}\n".to_string()
            } else {
                "bad request\n".to_string()
            },
        }
    }

    /// A 400 for a query matching more than one item: distinct
    /// from `bad_request`, so an ambiguous lookup is never
    /// confused with a malformed one.
    fn ambiguous_item(json: bool) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            content_type: if json {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            },
            body: if json {
                "{\"error\":\"ambiguous item\"}\n".to_string()
            } else {
                "ambiguous item\n".to_string()
            },
        }
    }

    fn not_found(json: bool) -> Self {
        Self {
            status: 404,
            reason: "Not Found",
            content_type: if json {
                "application/json"
            } else {
                "text/html; charset=utf-8"
            },
            body: if json {
                "{\"error\":\"no such item\"}\n".to_string()
            } else {
                "<!DOCTYPE html><html><body><h1>404 no such item</h1><p><a href=\"/\">back to the queue</a></p></body></html>\n".to_string()
            },
        }
    }

    /// A 404 for an unknown route: distinct from `not_found`, so
    /// a bad path is never confused with a valid lookup that
    /// missed ("no such route" vs "no such item").
    fn not_found_route(json: bool) -> Self {
        Self {
            status: 404,
            reason: "Not Found",
            content_type: if json {
                "application/json"
            } else {
                "text/html; charset=utf-8"
            },
            body: if json {
                "{\"error\":\"no such route\"}\n".to_string()
            } else {
                "<!DOCTYPE html><html><body><h1>404 no such route</h1><p><a href=\"/\">back to the queue</a></p></body></html>\n".to_string()
            },
        }
    }

    fn method_not_allowed(json: bool) -> Self {
        Self {
            status: 405,
            reason: "Method Not Allowed",
            content_type: if json {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            },
            body: if json {
                "{\"error\":\"method not allowed, use GET\"}\n".to_string()
            } else {
                "method not allowed, use GET\n".to_string()
            },
        }
    }

    fn payload_too_large(json: bool) -> Self {
        Self {
            status: 413,
            reason: "Payload Too Large",
            content_type: if json {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            },
            body: if json {
                "{\"error\":\"request too large\"}\n".to_string()
            } else {
                "request too large\n".to_string()
            },
        }
    }

    fn service_unavailable(json: bool) -> Self {
        Self {
            status: 503,
            reason: "Service Unavailable",
            content_type: if json {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            },
            body: if json {
                "{\"error\":\"no queue snapshot yet, try again after the first cycle\"}\n"
                    .to_string()
            } else {
                "no queue snapshot yet, try again after the first cycle\n".to_string()
            },
        }
    }

    fn render(&self) -> String {
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.status,
            self.reason,
            self.content_type,
            self.body.len(),
            self.body
        )
    }
}

/// Write one response to a stream. Generic over `Write` so tests
/// capture the bytes instead of binding a socket.
fn respond<W: Write>(writer: &mut W, response: &Response) {
    let _ = writer.write_all(response.render().as_bytes());
    let _ = writer.flush();
}

/// Route one request (§2.2): `GET /` is the dashboard, `GET
/// /api/queue` the same list as JSON, `GET /item?...` and `GET
/// /api/item?...` one item as HTML or JSON. The path is matched
/// first: an unknown path is 404 whatever the method, a known
/// path with anything but GET is 405. A route 404 and an item
/// 404 are different errors ("no such route" vs "no such item").
/// The error shape follows the path: `/api/*` errors are JSON,
/// page errors are HTML or text.
fn route(
    request: &HttpRequest,
    snapshot: &QueueSnapshot,
    config: &Config,
    scan_cache: &mut ScanCache,
) -> Response {
    let json = request.path.starts_with("/api/");
    // The path is matched before the method: POST to an unknown
    // path is a 404 (there is no such route), not a 405.
    if !matches!(
        request.path.as_str(),
        "/" | "/api/queue" | "/item" | "/api/item"
    ) {
        return Response::not_found_route(json);
    }
    if request.method != "GET" {
        return Response::method_not_allowed(json);
    }
    match request.path.as_str() {
        "/" => {
            // The orphaned section needs the set of instances
            // still configured: the scan reads the geectl config
            // file, never the forges. The scan is cached on the
            // geectl config mtime (see ScanCache): a failed
            // rescan keeps the last scan, and only a request
            // before any good scan renders a warning in that
            // section, not a failed page.
            let present = scan_cache
                .current()
                .map(|scan| present_instance_names(&scan, config));
            Response::ok(
                "text/html; charset=utf-8",
                render_dashboard(
                    snapshot,
                    config,
                    &ListQuery::from_query(&request.query),
                    present.as_ref(),
                ),
            )
        }
        "/api/queue" => {
            let query = ListQuery::from_query(&request.query);
            let rows = filtered_sorted_rows(snapshot, config, &query);
            let total = rows.len();
            let (page_rows, page) = paginate(rows, query.page);
            let body = serde_json::json!({
                "snapshot_at": snapshot.snapshot_at,
                "total": total,
                "shown": page_rows.len(),
                "page": page,
                "rows": page_rows,
            });
            Response::ok(
                "application/json",
                serde_json::to_string_pretty(&body).unwrap_or_else(|_| "{}".to_string()),
            )
        }
        "/item" => match item_from_query(snapshot, &request.query) {
            Ok(Some(item)) => Response::ok(
                "text/html; charset=utf-8",
                render_item(snapshot, config, item),
            ),
            Ok(None) => Response::not_found(false),
            Err(ItemLookupError::Ambiguous) => Response::ambiguous_item(false),
            Err(ItemLookupError::BadRequest) => Response::bad_request(false),
        },
        "/api/item" => match item_from_query(snapshot, &request.query) {
            Ok(Some(Item::Updater(entry))) => Response::ok(
                "application/json",
                serde_json::to_string_pretty(&serde_json::json!({
                    "kind": "updater",
                    "item": entry,
                }))
                .unwrap_or_else(|_| "{}".to_string()),
            ),
            Ok(Some(Item::Reviewer(record))) => Response::ok(
                "application/json",
                serde_json::to_string_pretty(&serde_json::json!({
                    "kind": "review",
                    "item": record,
                }))
                .unwrap_or_else(|_| "{}".to_string()),
            ),
            Ok(None) => Response::not_found(true),
            Err(ItemLookupError::Ambiguous) => Response::ambiguous_item(true),
            Err(ItemLookupError::BadRequest) => Response::bad_request(true),
        },
        _ => Response::not_found_route(json),
    }
}

/// One item on the item page: an updater entry or a review
/// record, borrowed from the snapshot.
enum Item<'a> {
    Updater(&'a QueueEntry),
    Reviewer(&'a ReviewRecord),
}

/// Why an item lookup failed: a malformed query, or a query that
/// names more than one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemLookupError {
    /// A missing or unknown `kind`, or a missing package/ref.
    BadRequest,
    /// More than one item matches: the query does not identify
    /// one item. A query without `instance` matches any instance,
    /// so a package or reference present in several instances is
    /// ambiguous until the instance is named.
    Ambiguous,
}

/// Find the item an `/item` or `/api/item` query names:
/// `kind=updater&package=<package>&instance=<instance>` or
/// `kind=review&ref=<reference>&instance=<instance>`. `Ok(None)`
/// is a well-formed query naming nothing (404);
/// `Err(ItemLookupError::BadRequest)` is a missing or unknown
/// `kind`, or a missing package/ref (400);
/// `Err(ItemLookupError::Ambiguous)` is a query matching more
/// than one item (400). The instance narrows within a package
/// or ref; an empty or absent instance matches any, so an
/// unstamped entry (whose instance is empty) is reachable by
/// package alone — and a package in several instances is
/// ambiguous without one.
fn item_from_query<'a>(
    snapshot: &'a QueueSnapshot,
    query: &[(String, String)],
) -> Result<Option<Item<'a>>, ItemLookupError> {
    let get = |key: &str| {
        query
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    };
    let kind = get("kind").ok_or(ItemLookupError::BadRequest)?;
    let instance = get("instance").unwrap_or("");
    match kind {
        "updater" => {
            let package = get("package").ok_or(ItemLookupError::BadRequest)?;
            let matches: Vec<&QueueEntry> = snapshot
                .entries
                .iter()
                .filter(|entry| {
                    entry.package == package && (instance.is_empty() || entry.instance == instance)
                })
                .collect();
            match matches.as_slice() {
                [] => Ok(None),
                [entry] => Ok(Some(Item::Updater(entry))),
                _ => Err(ItemLookupError::Ambiguous),
            }
        }
        "review" => {
            let reference = get("ref").ok_or(ItemLookupError::BadRequest)?;
            let matches: Vec<&ReviewRecord> = snapshot
                .reviews
                .iter()
                .filter(|record| {
                    record.reference == reference
                        && (instance.is_empty() || record.instance == instance)
                })
                .collect();
            match matches.as_slice() {
                [] => Ok(None),
                [record] => Ok(Some(Item::Reviewer(record))),
                _ => Err(ItemLookupError::Ambiguous),
            }
        }
        _ => Err(ItemLookupError::BadRequest),
    }
}

/// The queue values the dashboard filter offers (§2.3): the
/// select lists exactly these, so anything else in the query
/// string is ignored (treated as "any") rather than rendering
/// the select with nothing selected.
const QUEUE_FILTER_VALUES: &[&str] = &["updater", "reviewer", "submitter", "hotfix", "cleanup"];
/// The kind values the dashboard filter offers.
const KIND_FILTER_VALUES: &[&str] = &["routine", "security", "hotfix"];

/// The dashboard list filters (§2.3), parsed from the query
/// string: the queue, the state, the forge/instance, the kind,
/// the text search, the needs-a-human preset, and the page.
/// Every filter is optional; an empty value means "any".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ListQuery {
    queue: Option<String>,
    state: Option<String>,
    instance: Option<String>,
    kind: Option<String>,
    text: Option<String>,
    needs_human: bool,
    page: usize,
}

impl ListQuery {
    fn from_query(query: &[(String, String)]) -> Self {
        let mut list = Self {
            page: 1,
            ..Self::default()
        };
        for (key, value) in query {
            match key.as_str() {
                "queue" if !value.is_empty() && QUEUE_FILTER_VALUES.contains(&value.as_str()) => {
                    list.queue = Some(value.clone())
                }
                "state" if !value.is_empty() => list.state = Some(value.clone()),
                "instance" if !value.is_empty() => list.instance = Some(value.clone()),
                "kind" if !value.is_empty() && KIND_FILTER_VALUES.contains(&value.as_str()) => {
                    list.kind = Some(value.clone())
                }
                "q" if !value.is_empty() => list.text = Some(value.clone()),
                "human" if value == "1" || value.eq_ignore_ascii_case("true") => {
                    list.needs_human = true;
                }
                "page" => {
                    if let Ok(page) = value.parse::<usize>() {
                        if page >= 1 {
                            list.page = page;
                        }
                    }
                }
                _ => {}
            }
        }
        list
    }

    /// The query string for a link to this filter set at `page`,
    /// with the values encoded, so the page navigation keeps the
    /// active filters.
    fn to_query_string(&self, page: usize) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(queue) = &self.queue {
            parts.push(format!("queue={}", encode_query_value(queue)));
        }
        if let Some(state) = &self.state {
            parts.push(format!("state={}", encode_query_value(state)));
        }
        if let Some(instance) = &self.instance {
            parts.push(format!("instance={}", encode_query_value(instance)));
        }
        if let Some(kind) = &self.kind {
            parts.push(format!("kind={}", encode_query_value(kind)));
        }
        if let Some(text) = &self.text {
            parts.push(format!("q={}", encode_query_value(text)));
        }
        if self.needs_human {
            parts.push("human=1".to_string());
        }
        parts.push(format!("page={page}"));
        format!("?{}", parts.join("&"))
    }
}

/// One row of the dashboard list (§2.3): an updater entry or a
/// review record, normalized to the same columns. The same struct
/// feeds the HTML table and the `/api/queue` JSON, so the two
/// views cannot disagree.
#[derive(Debug, Clone, Serialize)]
struct QueueRow {
    /// The handle: a package name for an updater entry, a review
    /// ref for a review record.
    handle: String,
    /// The title: the package for an entry, the record title.
    title: String,
    /// The author, for the text search (empty for entries, which
    /// carry no author).
    author: String,
    /// The forge/instance the item belongs to.
    instance: String,
    /// The queue the item belongs to: updater / reviewer /
    /// submitter / hotfix / cleanup.
    queue: &'static str,
    /// True when the row is a review record (false for an updater
    /// entry): the submitter queue holds both, so the item-page
    /// link kind cannot be read off the queue alone.
    is_record: bool,
    /// The store state string.
    state: String,
    /// The update kind: routine / security / hotfix for entries;
    /// hotfix for a hotfix record, empty for other records
    /// (records carry no update kind).
    kind: String,
    /// The effective priority word (security / hotfix / routine).
    priority: String,
    /// True when a config priority override names this handle.
    priority_overridden: bool,
    /// The last-update epoch seconds, as stored.
    updated_at: String,
    /// True when the record's cooldown expired (the operator must
    /// act); false for entries, which carry no cooldown.
    cooldown_expired: bool,
    /// The lock holder, while the item is in progress.
    lock_holder: Option<String>,
    /// The lock's step, while the item is in progress.
    lock_step: Option<String>,
    /// Seconds of cooldown remaining, while a cooldown is active.
    cooldown_remaining_secs: Option<u64>,
    /// Seconds of grace remaining, while a grace is running.
    grace_remaining_secs: Option<u64>,
}

/// The queue an updater entry belongs to (§2.3). Precedence is
/// hotfix first (a hotfix entry is hotfix even while its filing
/// is pending), then submitter (a pending filing), then cleanup
/// (a package the hygiene sweep is watching), then updater.
fn queue_of_entry(entry: &QueueEntry, hygiene_watched: &HashSet<String>) -> &'static str {
    if entry.kind == UpdateKind::Hotfix {
        return "hotfix";
    }
    if entry.pending_filing.is_some() {
        return "submitter";
    }
    if hygiene_watched.contains(&entry.package) {
        return "cleanup";
    }
    "updater"
}

/// The queue a review record belongs to (§2.3). Precedence is
/// hotfix first, then submitter (a forward verdict of DUE — the
/// submitter has something to file), then reviewer. A pending
/// action intent does NOT put a record in the submitter queue:
/// the only production writer of that field is the reviewer
/// follow-up path, so an intent-bearing record is still the
/// reviewer's, not the submitter's.
fn queue_of_record(record: &ReviewRecord) -> &'static str {
    if record.hotfix {
        return "hotfix";
    }
    // ForwardVerdict::Due spells "DUE" in the store.
    if record.forward_verdict.as_deref() == Some("DUE") {
        return "submitter";
    }
    "reviewer"
}

/// The update kind as a word, for the row and the kind filter.
fn update_kind_str(kind: UpdateKind) -> &'static str {
    match kind {
        UpdateKind::Routine => "routine",
        UpdateKind::Security => "security",
        UpdateKind::Hotfix => "hotfix",
    }
}

/// The effective priority rank for the default sort: security
/// (0) before hotfix (1) before routine (2).
fn priority_rank(priority: &str) -> u8 {
    match priority {
        "security" => 0,
        "hotfix" => 1,
        _ => 2,
    }
}

/// The effective priority of one item, with whether a config
/// override names its handle.
fn effective_priority(config: &Config, handle: &str, default: Priority) -> (Priority, bool) {
    let overridden = config
        .priority_overrides
        .iter()
        .any(|entry| entry.handle == handle);
    (config.effective_priority(handle, default), overridden)
}

/// The epoch seconds a stored timestamp names, or 0 when it does
/// not parse (a store written by hand).
fn updated_at_secs(updated_at: &str) -> u64 {
    updated_at.parse::<u64>().unwrap_or(0)
}

/// The seconds remaining until an epoch-seconds deadline, or
/// None when the deadline is absent, unparsable, or past.
fn remaining_secs(until: Option<&str>, now: u64) -> Option<u64> {
    let until = until?.parse::<u64>().ok()?;
    until.checked_sub(now)
}

/// One updater entry as a dashboard row.
fn entry_row(entry: &QueueEntry, snapshot: &QueueSnapshot, config: &Config) -> QueueRow {
    let (priority, overridden) =
        effective_priority(config, &entry.package, entry.kind.default_priority());
    QueueRow {
        handle: entry.package.clone(),
        title: entry.package.clone(),
        author: String::new(),
        instance: entry.instance.clone(),
        queue: queue_of_entry(entry, &snapshot.hygiene_watched),
        is_record: false,
        state: entry.status.clone(),
        kind: update_kind_str(entry.kind).to_string(),
        priority: priority.as_str().to_string(),
        priority_overridden: overridden,
        updated_at: entry.updated_at.clone(),
        cooldown_expired: false,
        lock_holder: entry.lock.as_ref().map(|lock| lock.locked_by.clone()),
        lock_step: entry.lock.as_ref().and_then(|lock| lock.step.clone()),
        cooldown_remaining_secs: None,
        grace_remaining_secs: None,
    }
}

/// One review record as a dashboard row. A record's default
/// priority is hotfix when flagged hotfix, routine otherwise —
/// records carry no update kind to derive one from.
fn record_row(record: &ReviewRecord, config: &Config, now: u64) -> QueueRow {
    let default = if record.hotfix {
        Priority::Hotfix
    } else {
        Priority::Routine
    };
    let (priority, overridden) = effective_priority(config, &record.reference, default);
    QueueRow {
        handle: record.reference.clone(),
        title: record.title.clone(),
        author: record.author.clone(),
        instance: record.instance.clone(),
        queue: queue_of_record(record),
        is_record: true,
        state: record.status.clone(),
        kind: if record.hotfix {
            "hotfix".to_string()
        } else {
            String::new()
        },
        priority: priority.as_str().to_string(),
        priority_overridden: overridden,
        updated_at: record.updated_at.clone(),
        cooldown_expired: record.cooldown_expired(now),
        lock_holder: record.lock.as_ref().map(|lock| lock.locked_by.clone()),
        lock_step: record.lock.as_ref().and_then(|lock| lock.step.clone()),
        cooldown_remaining_secs: remaining_secs(record.cooldown_until.as_deref(), now),
        grace_remaining_secs: remaining_secs(record.grace_until.as_deref(), now),
    }
}

/// The dashboard list (§2.3): every entry and record as rows,
/// filtered, then sorted by effective priority rank and oldest
/// first (the handle breaks an exact tie, so the order is
/// total). The text search is a case-insensitive substring over
/// the package/reference, the title, and the author. The
/// needs-a-human preset keeps blocked and escalated items and
/// records whose cooldown expired (parked is the escalated
/// records, so it is subsumed by the escalated state).
fn filtered_sorted_rows(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
) -> Vec<QueueRow> {
    let now = now_unix();
    let mut rows: Vec<QueueRow> = snapshot
        .entries
        .iter()
        .map(|entry| entry_row(entry, snapshot, config))
        .chain(
            snapshot
                .reviews
                .iter()
                .map(|record| record_row(record, config, now)),
        )
        .collect();
    // Lowercase the search needle once, not once per row.
    let needle = query.text.as_ref().map(|text| text.to_lowercase());
    rows.retain(|row| {
        if let Some(queue) = &query.queue {
            if row.queue != queue.as_str() {
                return false;
            }
        }
        if let Some(state) = &query.state {
            if row.state != *state {
                return false;
            }
        }
        if let Some(instance) = &query.instance {
            if row.instance != *instance {
                return false;
            }
        }
        if let Some(kind) = &query.kind {
            if row.kind != *kind {
                return false;
            }
        }
        if let Some(needle) = &needle {
            let haystack = format!("{} {} {}", row.handle, row.title, row.author).to_lowercase();
            if !haystack.contains(needle.as_str()) {
                return false;
            }
        }
        !query.needs_human
            || row.state == "blocked"
            || row.state == "escalated"
            || row.cooldown_expired
    });
    rows.sort_by(|a, b| {
        priority_rank(&a.priority)
            .cmp(&priority_rank(&b.priority))
            .then_with(|| updated_at_secs(&a.updated_at).cmp(&updated_at_secs(&b.updated_at)))
            .then_with(|| a.handle.cmp(&b.handle))
    });
    rows
}

/// One page of rows (§2.3): 100 rows, the cut disclosed by the
/// caller as "N of M shown". A page past the end renders empty
/// rather than clamping — the navigation offers the way back.
fn paginate(rows: Vec<QueueRow>, page: usize) -> (Vec<QueueRow>, usize) {
    let page = page.max(1);
    let total = rows.len();
    let start = (page - 1).saturating_mul(PAGE_SIZE).min(total);
    let end = (start + PAGE_SIZE).min(total);
    (rows[start..end].to_vec(), page)
}

/// Escape the five HTML-significant characters, so a store value
/// can never break out of the markup it renders in.
fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// A duration in seconds as the largest whole unit: `45s`,
/// `12m`, `3h`, `2d`.
fn duration_text(secs: u64) -> String {
    if secs >= 86_400 {
        format!("{}d", secs / 86_400)
    } else if secs >= 3_600 {
        format!("{}h", secs / 3_600)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// An age: how long ago an epoch-seconds timestamp was, or
/// "just now" within a few seconds.
fn age_text(updated_at: &str, now: u64) -> String {
    let diff = now.saturating_sub(updated_at_secs(updated_at));
    if diff < 5 {
        "just now".to_string()
    } else {
        format!("{} ago", duration_text(diff))
    }
}

/// The link to one updater entry's item page.
fn item_href_updater(entry: &QueueEntry) -> String {
    format!(
        "/item?kind=updater&package={}&instance={}",
        encode_query_value(&entry.package),
        encode_query_value(&entry.instance),
    )
}

/// The link to one review record's item page.
fn item_href_reviewer(record: &ReviewRecord) -> String {
    format!(
        "/item?kind=review&ref={}&instance={}",
        encode_query_value(&record.reference),
        encode_query_value(&record.instance),
    )
}

/// The forge link for one item (§2.4): the submission URL for a
/// review record; for an updater entry the OBS request page when
/// an SR id is recorded. Entries carry no instance URL, so the
/// entry link assumes the default OBS instance.
fn forge_link_entry(entry: &QueueEntry) -> Option<String> {
    let sr_id = entry.sr_id.as_deref()?;
    submission_url(&format!("obs:{sr_id}"), "", "")
}

/// The dashboard page (§2.3 + §2.4): the filter form, the list,
/// and the store-read sections below it. `present` is the set of
/// instance names still configured (for the orphaned section);
/// None when the instance scan failed, in which case the
/// orphaned section says so instead of guessing.
fn render_dashboard(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
    present: Option<&HashSet<String>>,
) -> String {
    let rows = filtered_sorted_rows(snapshot, config, query);
    let total = rows.len();
    let (page_rows, page) = paginate(rows, query.page);
    let shown = page_rows.len();
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>freshcrab queue</title>\n<style>body{font-family:sans-serif;margin:1em;max-width:1200px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}th{background:#eee}.store-read{color:#555}.banner{background:#fdd;padding:8px;border:1px solid #c00}code{font-size:90%}</style></head>\n<body>\n");
    out.push_str("<h1>freshcrab queue</h1>\n");
    out.push_str(&format!(
        "<p class=\"store-read\">Store-read snapshot as of {} &mdash; {}.</p>\n",
        escape_html(&format_cycle_time(&snapshot.snapshot_at.to_string())),
        STORE_READ_NOTE
    ));
    if config.kill_switch {
        out.push_str("<p class=\"banner\">Kill switch is ON &mdash; the daemon is paused (kill_switch in config.yaml).</p>\n");
    }
    out.push_str("<form method=\"get\" action=\"/\">\n");
    out.push_str(&format!(
        "<label>Queue <select name=\"queue\">{}</select></label>\n",
        select_options(QUEUE_FILTER_VALUES, query.queue.as_deref())
    ));
    out.push_str(&format!(
        "<label>State <input name=\"state\" value=\"{}\"></label>\n",
        escape_html(query.state.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Instance <input name=\"instance\" value=\"{}\"></label>\n",
        escape_html(query.instance.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Kind <select name=\"kind\">{}</select></label>\n",
        select_options(KIND_FILTER_VALUES, query.kind.as_deref())
    ));
    out.push_str(&format!(
        "<label>Search <input name=\"q\" value=\"{}\"></label>\n",
        escape_html(query.text.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label><input type=\"checkbox\" name=\"human\" value=\"1\"{}> Needs a human</label>\n",
        if query.needs_human { " checked" } else { "" }
    ));
    out.push_str("<button type=\"submit\">Filter</button>\n</form>\n");
    out.push_str(&format!("<p>{shown} of {total} shown (page {page})</p>\n"));
    out.push_str("<table><thead><tr><th>Handle</th><th>Title</th><th>Queue</th><th>State</th><th>Kind</th><th>Priority</th><th>Updated</th><th>Lock</th><th>Cooldown</th><th>Grace</th></tr></thead>\n<tbody>\n");
    for row in &page_rows {
        out.push_str(&format!(
            "<tr><td><a href=\"{}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}{}</td><td>{} ({})</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            escape_html(&row_href(row)),
            escape_html(&row.handle),
            escape_html(&row.title),
            escape_html(row.queue),
            escape_html(&row.state),
            escape_html(&row.kind),
            escape_html(&row.priority),
            if row.priority_overridden { " (override)" } else { "" },
            escape_html(&format_cycle_time(&row.updated_at)),
            escape_html(&age_text(&row.updated_at, now_unix())),
            escape_html(&lock_text(row)),
            escape_html(&cooldown_text(row)),
            escape_html(&remaining_text(row.grace_remaining_secs)),
        ));
    }
    out.push_str("</tbody></table>\n");
    if page_rows.is_empty() {
        if total > 0 {
            out.push_str(&format!(
                "<p>Page {page} is past the end of the list &mdash; {total} items in total.</p>\n"
            ));
        } else {
            out.push_str("<p>No items match these filters.</p>\n");
        }
    }
    out.push_str("<p>");
    if page > 1 {
        out.push_str(&format!(
            "<a href=\"/{}\">Previous</a> ",
            escape_html(&query.to_query_string(page - 1))
        ));
    }
    if shown.saturating_add((page - 1).saturating_mul(PAGE_SIZE)) < total {
        out.push_str(&format!(
            "<a href=\"/{}\">Next</a>",
            escape_html(&query.to_query_string(page.saturating_add(1)))
        ));
    }
    out.push_str("</p>\n");
    out.push_str(&render_held_section(snapshot));
    out.push_str(&render_escalated_section(snapshot));
    out.push_str(&render_in_progress_section(snapshot));
    out.push_str(&render_parked_section(snapshot));
    out.push_str(&render_orphaned_section(snapshot, present));
    out.push_str(&render_last_cycle_section(snapshot));
    out.push_str("</body></html>\n");
    out
}

/// The item-page link for one row: entries link by package,
/// records by ref, each with the instance.
fn row_href(row: &QueueRow) -> String {
    if row.is_record {
        format!(
            "/item?kind=review&ref={}&instance={}",
            encode_query_value(&row.handle),
            encode_query_value(&row.instance),
        )
    } else {
        format!(
            "/item?kind=updater&package={}&instance={}",
            encode_query_value(&row.handle),
            encode_query_value(&row.instance),
        )
    }
}

/// The `<option>` elements for a filter select: "any" first,
/// then the values, with the active one selected.
fn select_options(values: &[&str], active: Option<&str>) -> String {
    let mut out = String::from("<option value=\"\"");
    if active.is_none() {
        out.push_str(" selected");
    }
    out.push_str(">any</option>");
    for value in values {
        out.push_str(&format!("<option value=\"{value}\""));
        if active == Some(*value) {
            out.push_str(" selected");
        }
        out.push_str(&format!(">{value}</option>"));
    }
    out
}

/// The lock cell: holder and step while in progress, "—" when
/// the item holds no lock.
fn lock_text(row: &QueueRow) -> String {
    match (&row.lock_holder, &row.lock_step) {
        (Some(holder), Some(step)) => format!("{holder} — {step}"),
        (Some(holder), None) => holder.clone(),
        (None, _) => "—".to_string(),
    }
}

/// A remaining-seconds cell: the duration while active, "—" when
/// there is no deadline.
fn remaining_text(remaining: Option<u64>) -> String {
    match remaining {
        Some(secs) => duration_text(secs),
        None => "—".to_string(),
    }
}

/// The cooldown cell: "expired" once the cooldown lapsed (the
/// operator must act), the remaining time while it runs, "—"
/// when the row carries no cooldown at all. An expired cooldown
/// must not render like no cooldown — the two states need
/// opposite actions.
fn cooldown_text(row: &QueueRow) -> String {
    if row.cooldown_expired {
        "expired".to_string()
    } else {
        remaining_text(row.cooldown_remaining_secs)
    }
}

/// The held-filings section: the testing-mode filings the
/// submitter held for human review, with the pending filing
/// rendered in full. The predicate is the status view's
/// (`status::held_filings`), so the two surfaces cannot drift.
fn render_held_section(snapshot: &QueueSnapshot) -> String {
    let held = held_filings(&snapshot.entries);
    let mut out = format!("<h2>Held filings (store-read): {}</h2>\n", held.len());
    if held.is_empty() {
        out.push_str("<p>none held</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for (entry, filing) in held {
        let filing_json = serde_json::to_string(filing).unwrap_or_else(|_| "{}".to_string());
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> &mdash; held, pending filing: <code>{}</code></li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(&filing_json),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The escalated section: entries and records the daemon parked
/// for human triage, with the escalation reason. The predicates
/// are the status view's, so the two surfaces cannot drift.
fn render_escalated_section(snapshot: &QueueSnapshot) -> String {
    let entries = escalated_entries(&snapshot.entries);
    let records = escalated_records(&snapshot.reviews);
    let mut out = format!(
        "<h2>Escalated (store-read): {}</h2>\n",
        entries.len() + records.len()
    );
    if entries.is_empty() && records.is_empty() {
        out.push_str("<p>none escalated</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for entry in entries {
        let reason = entry
            .escalation_reason
            .as_deref()
            .unwrap_or("no reason recorded");
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> escalated &mdash; {}</li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(reason),
        ));
    }
    for record in records {
        let reason = record
            .escalation_reason
            .as_deref()
            .unwrap_or("no reason recorded");
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> escalated &mdash; {}</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(reason),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The in-progress section: the items holding a live assignment
/// lock, with the lock holder and step. The predicates are the
/// status view's, so the two surfaces cannot drift.
fn render_in_progress_section(snapshot: &QueueSnapshot) -> String {
    let entries = in_progress_entries(&snapshot.entries);
    let records = in_progress_records(&snapshot.reviews);
    let mut out = format!(
        "<h2>In progress (store-read): {}</h2>\n",
        entries.len() + records.len()
    );
    if entries.is_empty() && records.is_empty() {
        out.push_str("<p>none in progress</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for (entry, lock) in entries {
        let step = lock.step.as_deref().unwrap_or("no step yet");
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> in progress &mdash; {} &mdash; {}</li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(&lock.locked_by),
            escape_html(step),
        ));
    }
    for (record, lock) in records {
        let step = lock.step.as_deref().unwrap_or("no step yet");
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> in progress &mdash; {} &mdash; {}</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(&lock.locked_by),
            escape_html(step),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The parked section: the escalated review records with their
/// reconciliation state. The predicate is the status view's, so
/// the two surfaces cannot drift.
fn render_parked_section(snapshot: &QueueSnapshot) -> String {
    let parked = parked_records(&snapshot.reviews);
    let mut out = format!("<h2>Parked (store-read): {}</h2>\n", parked.len());
    if parked.is_empty() {
        out.push_str("<p>none parked</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for record in parked {
        let state = match crate::review_queue::parked_follow_up_intent(record) {
            Some(intent) => format!("intent {intent} (reconcile candidate)"),
            None => {
                let reason = record
                    .escalation_reason
                    .as_deref()
                    .unwrap_or("no reason recorded");
                format!("no follow-up intent: {reason}")
            }
        };
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> parked &mdash; {}</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(&state),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The orphaned section: the non-terminal review records whose
/// instance left the config, grouped under the missing instance
/// with the credential source each instance's records name. The
/// predicate is the status view's, so the two surfaces cannot
/// drift. When the instance scan failed (`present` is None) the
/// section says so instead of guessing: a GitHub record would
/// read as orphaned on an empty present set.
fn render_orphaned_section(snapshot: &QueueSnapshot, present: Option<&HashSet<String>>) -> String {
    let Some(present) = present else {
        return "<h2>Orphaned (store-read)</h2>\n<p>instance scan unavailable, orphaned state unknown</p>\n"
            .to_string();
    };
    let orphaned = orphaned_records(&snapshot.reviews, present);
    let total: usize = orphaned.values().map(Vec::len).sum();
    let mut out = format!(
        "<h2>Orphaned (store-read): {total} orphaned on {} missing instance(s)</h2>\n",
        orphaned.len()
    );
    if total == 0 {
        out.push_str("<p>none orphaned</p>\n");
        return out;
    }
    for (instance, records) in &orphaned {
        let sources = credential_sources(records);
        let sources = if sources.is_empty() {
            "unknown".to_string()
        } else {
            sources.join(", ")
        };
        out.push_str(&format!(
            "<h3>orphaned instance {}: {} record(s), credential source: {}</h3>\n<ul>\n",
            escape_html(instance),
            records.len(),
            escape_html(&sources),
        ));
        for record in records {
            out.push_str(&format!(
                "<li><a href=\"{}\">{}</a> orphaned &mdash; instance {} not in the current scan</li>\n",
                escape_html(&item_href_reviewer(record)),
                escape_html(&record.location()),
                escape_html(&record.instance),
            ));
        }
        out.push_str("</ul>\n");
    }
    out
}

/// The last-cycle dispatch line: when the last counts-changing
/// pass ran, with the per-forge dispatched/skipped counts.
fn render_last_cycle_section(snapshot: &QueueSnapshot) -> String {
    let Some(dispatch) = &snapshot.last_cycle_dispatch else {
        return "<h2>Last cycle dispatch (store-read)</h2>\n<p>none recorded</p>\n".to_string();
    };
    let mut out = format!(
        "<h2>Last cycle dispatch (store-read): {}</h2>\n<ul>\n",
        escape_html(&format_cycle_time(&dispatch.at))
    );
    for (key, counts) in &dispatch.by_forge {
        out.push_str(&format!(
            "<li>{}: {} dispatched, {} skipped</li>\n",
            escape_html(key),
            counts.dispatched,
            counts.skipped,
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The item page (§2.4): the key fields as a readable list, the
/// forge link, and the full record as JSON, so every field is
/// present. Values are store-read, labelled as such.
fn render_item(snapshot: &QueueSnapshot, config: &Config, item: Item<'_>) -> String {
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>freshcrab item</title>\n<style>body{font-family:sans-serif;margin:1em;max-width:1200px}.store-read{color:#555}dt{font-weight:bold}dd{margin:0 0 4px 1em}</style></head>\n<body>\n");
    out.push_str("<p><a href=\"/\">&larr; queue</a></p>\n");
    out.push_str(&format!(
        "<p class=\"store-read\">Store-read snapshot as of {} &mdash; {}.</p>\n",
        escape_html(&format_cycle_time(&snapshot.snapshot_at.to_string())),
        STORE_READ_NOTE
    ));
    match item {
        Item::Updater(entry) => {
            let (priority, overridden) =
                effective_priority(config, &entry.package, entry.kind.default_priority());
            out.push_str(&format!("<h1>{}</h1>\n", escape_html(&entry.package)));
            out.push_str("<dl>\n");
            item_field(
                &mut out,
                "Queue",
                queue_of_entry(entry, &snapshot.hygiene_watched),
            );
            item_field(&mut out, "State", &entry.status);
            item_field(&mut out, "Kind", update_kind_str(entry.kind));
            item_field(
                &mut out,
                "Priority",
                &format!(
                    "{}{}",
                    priority.as_str(),
                    if overridden { " (override)" } else { "" }
                ),
            );
            item_field(&mut out, "Instance", &entry.instance);
            item_field(&mut out, "Factory version", &entry.factory_version);
            item_field(&mut out, "Upstream version", &entry.upstream_version);
            item_field(&mut out, "Source", &entry.source);
            item_field(&mut out, "Target", &entry.target.to_string());
            item_field(
                &mut out,
                "Testing",
                if entry.testing { "yes" } else { "no" },
            );
            item_field(&mut out, "SR id", entry.sr_id.as_deref().unwrap_or("—"));
            item_field(&mut out, "CVEs", &entry.cves.join(", "));
            item_field(
                &mut out,
                "Escalation reason",
                entry.escalation_reason.as_deref().unwrap_or("—"),
            );
            item_field(&mut out, "Created", &format_cycle_time(&entry.created_at));
            item_field(&mut out, "Updated", &format_cycle_time(&entry.updated_at));
            if let Some(lock) = &entry.lock {
                item_field(&mut out, "Lock holder", &lock.locked_by);
                item_field(
                    &mut out,
                    "Lock step",
                    lock.step.as_deref().unwrap_or("no step yet"),
                );
            }
            out.push_str("</dl>\n");
            if let Some(link) = forge_link_entry(entry) {
                out.push_str(&format!(
                    "<p>Forge: <a href=\"{}\">{}</a></p>\n",
                    escape_html(&link),
                    escape_html(&link)
                ));
            }
            let json = serde_json::to_string_pretty(entry).unwrap_or_else(|_| "{}".to_string());
            out.push_str("<h2>Full record (store-read)</h2>\n<pre>");
            out.push_str(&escape_html(&json));
            out.push_str("</pre>\n");
        }
        Item::Reviewer(record) => {
            let default = if record.hotfix {
                Priority::Hotfix
            } else {
                Priority::Routine
            };
            let (priority, overridden) = effective_priority(config, &record.reference, default);
            out.push_str(&format!(
                "<h1>{} {}</h1>\n",
                escape_html(&record.instance),
                escape_html(&record.reference)
            ));
            out.push_str("<dl>\n");
            item_field(&mut out, "Queue", queue_of_record(record));
            item_field(&mut out, "State", &record.status);
            item_field(&mut out, "Title", &record.title);
            item_field(&mut out, "Author", &record.author);
            item_field(&mut out, "Instance", &record.instance);
            item_field(&mut out, "Backend", &record.backend);
            item_field(&mut out, "Tier", &record.tier);
            item_field(
                &mut out,
                "Priority",
                &format!(
                    "{}{}",
                    priority.as_str(),
                    if overridden { " (override)" } else { "" }
                ),
            );
            item_field(&mut out, "Kind", if record.hotfix { "hotfix" } else { "—" });
            item_field(
                &mut out,
                "Verdict",
                record.verdict.as_deref().unwrap_or("—"),
            );
            item_field(&mut out, "Hold", if record.hold { "yes" } else { "no" });
            item_field(
                &mut out,
                "Forward verdict",
                record.forward_verdict.as_deref().unwrap_or("—"),
            );
            item_field(
                &mut out,
                "Cooldown until",
                record
                    .cooldown_until
                    .as_deref()
                    .map(format_cycle_time)
                    .as_deref()
                    .unwrap_or("—"),
            );
            item_field(
                &mut out,
                "Grace until",
                record
                    .grace_until
                    .as_deref()
                    .map(format_cycle_time)
                    .as_deref()
                    .unwrap_or("—"),
            );
            item_field(&mut out, "Created", &format_cycle_time(&record.created_at));
            item_field(&mut out, "Updated", &format_cycle_time(&record.updated_at));
            if let Some(lock) = &record.lock {
                item_field(&mut out, "Lock holder", &lock.locked_by);
                item_field(
                    &mut out,
                    "Lock step",
                    lock.step.as_deref().unwrap_or("no step yet"),
                );
            }
            out.push_str("</dl>\n");
            if let Some(link) =
                submission_url(&record.reference, &record.instance, &record.instance_url)
            {
                out.push_str(&format!(
                    "<p>Forge: <a href=\"{}\">{}</a></p>\n",
                    escape_html(&link),
                    escape_html(&link)
                ));
            }
            let json = serde_json::to_string_pretty(record).unwrap_or_else(|_| "{}".to_string());
            out.push_str("<h2>Full record (store-read)</h2>\n<pre>");
            out.push_str(&escape_html(&json));
            out.push_str("</pre>\n");
        }
    }
    out.push_str("</body></html>\n");
    out
}

/// One definition-list field on the item page.
fn item_field(out: &mut String, name: &str, value: &str) {
    out.push_str(&format!(
        "<dt>{}</dt><dd>{}</dd>\n",
        escape_html(name),
        escape_html(value)
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatcher::ForgeDispatchCounts;
    use crate::queue::{DedupChecks, ItemLock, PendingFiling};
    use crate::target::Target;
    use std::collections::BTreeMap;

    fn test_entry(package: &str, kind: UpdateKind) -> QueueEntry {
        QueueEntry::new(package, "1.0", "1.1", "test", &Target::Factory, kind)
    }

    fn test_record(reference: &str, instance: &str) -> ReviewRecord {
        ReviewRecord::new(reference, instance, "gitea", "Some title", "alice", None)
    }

    fn test_filing() -> PendingFiling {
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:alice".to_string(),
            source_packages: vec!["delta".to_string()],
            target_project: "openSUSE:Factory".to_string(),
            target_releaseproject: None,
            description: "test filing".to_string(),
            changes_entry: "- test".to_string(),
            cves: Vec::new(),
            tree: "abc123".to_string(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
        }
    }

    /// A canned snapshot covering every queue, every filter axis,
    /// and every store-read section. Updated-ats are small fixed
    /// epoch strings, so the default sort is deterministic.
    fn canned_snapshot() -> QueueSnapshot {
        let mut alpha = test_entry("alpha", UpdateKind::Routine);
        alpha.updated_at = "300".to_string();
        let mut beta = test_entry("beta", UpdateKind::Security);
        beta.updated_at = "100".to_string();
        let mut gamma = test_entry("gamma", UpdateKind::Hotfix);
        gamma.pending_filing = Some(test_filing());
        gamma.updated_at = "200".to_string();
        let mut delta = test_entry("delta", UpdateKind::Routine);
        delta.testing = true;
        delta.pending_filing = Some(test_filing());
        delta.updated_at = "400".to_string();
        let mut epsilon = test_entry("epsilon", UpdateKind::Routine);
        epsilon.status = "escalated".to_string();
        epsilon.escalation_reason = Some("content silence".to_string());
        epsilon.updated_at = "500".to_string();
        let mut zeta = test_entry("zeta", UpdateKind::Routine);
        zeta.updated_at = "600".to_string();

        let mut one = test_record("obs:1", "default");
        one.updated_at = "150".to_string();
        let mut two = test_record("obs:2", "default");
        two.hotfix = true;
        two.status = "escalated".to_string();
        two.escalation_reason = Some("needs a human".to_string());
        two.updated_at = "250".to_string();
        let mut three = test_record("obs:3", "default");
        three.forward_verdict = Some("DUE".to_string());
        three.updated_at = "350".to_string();
        let mut four = test_record("obs:4", "default");
        // Self-filed, so the lapsed cooldown counts as expired:
        // the needs-human and expired-render tests pin that state.
        four.self_filed = true;
        four.cooldown_until = Some((now_unix() - 60).to_string());
        four.updated_at = "450".to_string();
        let mut five = test_record("obs:5", "default");
        five.lock = Some(ItemLock::new("worker-1", now_unix()));
        five.updated_at = "550".to_string();
        let mut six = test_record("obs:6", "gone");
        six.status = "terminal".to_string();
        six.updated_at = "650".to_string();
        let mut seven = test_record("obs:7", "gone");
        seven.updated_at = "700".to_string();
        let mut eight = test_record("obs:8", "default");
        eight.reference = "obs:123".to_string();
        eight.updated_at = "800".to_string();
        let mut nine = test_entry("theta", UpdateKind::Routine);
        nine.sr_id = Some("456".to_string());
        nine.updated_at = "900".to_string();

        QueueSnapshot {
            entries: vec![alpha, beta, gamma, delta, epsilon, zeta, nine],
            reviews: vec![one, two, three, four, five, six, seven, eight],
            last_cycle_dispatch: Some(LastCycleDispatch {
                at: "1700000000".to_string(),
                by_forge: BTreeMap::from([(
                    "obs/default".to_string(),
                    ForgeDispatchCounts {
                        dispatched: 2,
                        skipped: 1,
                    },
                )]),
            }),
            hygiene_watched: HashSet::from(["zeta".to_string()]),
            snapshot_at: 1_700_000_000,
        }
    }

    fn canned_config() -> Config {
        Config::default()
    }

    fn handles(rows: &[QueueRow]) -> Vec<&str> {
        rows.iter().map(|row| row.handle.as_str()).collect()
    }

    fn get(path: &str) -> HttpRequest {
        let (path, query) = match path.split_once('?') {
            Some((path, query)) => (path, query),
            None => (path, ""),
        };
        HttpRequest {
            method: "GET".to_string(),
            path: path.to_string(),
            query: parse_query(query),
            body: Vec::new(),
        }
    }

    /// Route one request in tests, with a fresh scan cache: the
    /// production  takes the cache the server thread owns.
    fn route_test(request: &HttpRequest, snapshot: &QueueSnapshot, config: &Config) -> Response {
        route(request, snapshot, config, &mut ScanCache::default())
    }

    #[test]
    fn queue_classification_pins() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
        let by_handle = |handle: &str| {
            rows.iter()
                .find(|row| row.handle == handle)
                .unwrap_or_else(|| panic!("no row for {handle}"))
        };
        assert_eq!(by_handle("alpha").queue, "updater");
        assert_eq!(by_handle("beta").queue, "updater");
        // A hotfix entry is hotfix even with a pending filing.
        assert_eq!(by_handle("gamma").queue, "hotfix");
        // A testing entry with a pending filing is submitter.
        assert_eq!(by_handle("delta").queue, "submitter");
        assert_eq!(by_handle("epsilon").queue, "updater");
        assert_eq!(by_handle("zeta").queue, "cleanup");
        assert_eq!(by_handle("obs:1").queue, "reviewer");
        assert_eq!(by_handle("obs:2").queue, "hotfix");
        // A forward verdict of DUE is submitter.
        assert_eq!(by_handle("obs:3").queue, "submitter");
        assert_eq!(by_handle("obs:4").queue, "reviewer");
    }

    #[test]
    fn default_sort_is_priority_then_oldest() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
        assert_eq!(
            handles(&rows),
            vec![
                "beta", "gamma", "obs:2", "obs:1", "alpha", "obs:3", "delta", "obs:4", "epsilon",
                "obs:5", "zeta", "obs:6", "obs:7", "obs:123", "theta",
            ]
        );
    }

    #[test]
    fn queue_state_kind_instance_and_text_filters() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let query = ListQuery {
            queue: Some("hotfix".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["gamma", "obs:2"]
        );
        let query = ListQuery {
            state: Some("escalated".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:2", "epsilon"]
        );
        let query = ListQuery {
            kind: Some("security".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["beta"]
        );
        let query = ListQuery {
            instance: Some("gone".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:6", "obs:7"]
        );
        let query = ListQuery {
            text: Some("ALPHA".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["alpha"]
        );
        let query = ListQuery {
            text: Some("alice".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)).len(),
            8,
            "every record is authored by alice"
        );
    }

    #[test]
    fn needs_human_preset_keeps_blocked_escalated_and_cooldown_expired() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let query = ListQuery {
            needs_human: true,
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:2", "obs:4", "epsilon"]
        );
    }

    #[test]

    fn cooldown_expired_requires_self_filed_and_excludes_hotfix() {
        let config = canned_config();
        let now = now_unix();
        // Self-filed, lapsed cooldown: expired, as before.
        let mut self_filed = test_record("obs:10", "default");
        self_filed.self_filed = true;
        self_filed.cooldown_until = Some((now - 60).to_string());
        assert!(record_row(&self_filed, &config, now).cooldown_expired);
        // Self-filed hotfix, lapsed cooldown: the cooldown never
        // held it back, so the row is not expired and the cell
        // reads like no cooldown, not "expired".
        let mut hotfix = test_record("obs:11", "default");
        hotfix.self_filed = true;
        hotfix.hotfix = true;
        hotfix.cooldown_until = Some((now - 60).to_string());
        let hotfix_row = record_row(&hotfix, &config, now);
        assert!(!hotfix_row.cooldown_expired);
        assert_eq!(cooldown_text(&hotfix_row), "—");
        // Never self-filed, lapsed cooldown: no cooldown to expire.
        let mut never_filed = test_record("obs:12", "default");
        never_filed.cooldown_until = Some((now - 60).to_string());
        assert!(!record_row(&never_filed, &config, now).cooldown_expired);
        // Neither gated-out row matches the needs-human filter
        // through its cooldown.
        let mut snapshot = canned_snapshot();
        snapshot.reviews.push(hotfix);
        snapshot.reviews.push(never_filed);
        let query = ListQuery {
            needs_human: true,
            ..ListQuery::default()
        };
        let rows = filtered_sorted_rows(&snapshot, &config, &query);
        let found = handles(&rows);
        assert!(!found.contains(&"obs:11"));
        assert!(!found.contains(&"obs:12"));
    }

    #[test]
    fn pending_action_intent_alone_does_not_put_a_record_in_the_submitter_queue() {
        // The only production writer of the intent is the reviewer
        // follow-up path: an intent-bearing record is still the
        // reviewer's, not the submitter's.
        let mut intent = test_record("obs:intent", "default");
        intent.pending_action_intent = Some("comment".to_string());
        assert_eq!(queue_of_record(&intent), "reviewer");
        let mut due = test_record("obs:due", "default");
        due.forward_verdict = Some("DUE".to_string());
        assert_eq!(queue_of_record(&due), "submitter");
        let mut both = test_record("obs:both", "default");
        both.forward_verdict = Some("DUE".to_string());
        both.pending_action_intent = Some("comment".to_string());
        assert_eq!(queue_of_record(&both), "submitter");
        let mut hotfix = test_record("obs:hotfix", "default");
        hotfix.hotfix = true;
        hotfix.forward_verdict = Some("DUE".to_string());
        assert_eq!(queue_of_record(&hotfix), "hotfix");
    }

    #[test]
    fn priority_override_wins_and_marks_the_row() {
        let snapshot = canned_snapshot();
        let mut config = canned_config();
        config
            .priority_overrides
            .push(crate::config::PriorityOverride {
                handle: "alpha".to_string(),
                priority: Priority::Security,
            });
        let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
        let alpha = rows.iter().find(|row| row.handle == "alpha").unwrap();
        assert_eq!(alpha.priority, "security");
        assert!(alpha.priority_overridden);
        assert_eq!(
            handles(&rows)[..2],
            ["beta", "alpha"],
            "the override joins beta at the security rank, oldest first"
        );
        let beta = rows.iter().find(|row| row.handle == "beta").unwrap();
        assert!(!beta.priority_overridden);
    }

    #[test]
    fn huge_page_number_does_not_panic_and_renders_empty() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(
            &get("/api/queue?page=18446744073709551615"),
            &snapshot,
            &config,
        );
        assert_eq!(response.status, 200);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["shown"], 0);
        assert_eq!(json["total"], 15);
        let html = render_dashboard(
            &snapshot,
            &config,
            &ListQuery::from_query(&parse_query("page=99")),
            Some(&HashSet::new()),
        );
        assert!(
            html.contains("Page 99 is past the end of the list"),
            "got: {html}"
        );
    }

    #[test]
    fn pagination_discloses_the_cut_at_100_rows() {
        let mut snapshot = canned_snapshot();
        for i in 0..150 {
            let mut entry = test_entry(&format!("pkg-{i:03}"), UpdateKind::Routine);
            entry.updated_at = format!("{}", 1_000 + i);
            snapshot.entries.push(entry);
        }
        let config = canned_config();
        let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
        assert_eq!(rows.len(), 165);
        let (page_one, _) = paginate(rows.clone(), 1);
        assert_eq!(page_one.len(), 100);
        let (page_two, _) = paginate(rows, 2);
        assert_eq!(page_two.len(), 65);
    }

    #[test]
    fn expired_cooldown_renders_expired_not_a_dash() {
        // The canned snapshot's obs:4 record has a cooldown that
        // lapsed a minute ago: its cooldown cell must say so, not
        // render the same "—" as a row with no cooldown at all.
        let snapshot = canned_snapshot();
        let config = canned_config();
        let html = render_dashboard(&snapshot, &config, &ListQuery::default(), None);
        assert!(html.contains("<td>expired</td>"), "got: {html}");
    }

    #[test]
    fn dashboard_labels_store_read_and_renders_sections() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let present = HashSet::from(["default".to_string()]);
        let html = render_dashboard(&snapshot, &config, &ListQuery::default(), Some(&present));
        assert!(html.contains("Store-read snapshot as of"), "got: {html}");
        assert!(html.contains("values reflect the last poll"), "got: {html}");
        assert!(html.contains("15 of 15 shown (page 1)"), "got: {html}");
        assert!(
            html.contains("<h2>Held filings (store-read): 1</h2>"),
            "got: {html}"
        );
        assert!(
            html.contains("<h2>Escalated (store-read): 2</h2>"),
            "got: {html}"
        );
        assert!(
            html.contains("<h2>In progress (store-read): 1</h2>"),
            "got: {html}"
        );
        assert!(
            html.contains("<h2>Parked (store-read): 1</h2>"),
            "got: {html}"
        );
        assert!(
            html.contains("<h2>Orphaned (store-read): 1 orphaned on 1 missing instance(s)</h2>"),
            "got: {html}"
        );
        assert!(
            html.contains("Last cycle dispatch (store-read)"),
            "got: {html}"
        );
        assert!(
            html.contains("obs/default: 2 dispatched, 1 skipped"),
            "got: {html}"
        );
        assert!(
            html.contains("/item?kind=updater&amp;package=alpha&amp;instance="),
            "got: {html}"
        );
    }

    #[test]
    fn dashboard_shows_kill_switch_banner() {
        let snapshot = canned_snapshot();
        let mut config = canned_config();
        config.kill_switch = true;
        let html = render_dashboard(&snapshot, &config, &ListQuery::default(), None);
        assert!(html.contains("Kill switch is ON"), "got: {html}");
        assert!(
            html.contains("instance scan unavailable, orphaned state unknown"),
            "got: {html}"
        );
    }

    #[test]
    fn dashboard_escapes_store_values() {
        let mut snapshot = canned_snapshot();
        let mut evil = test_entry("<b>evil</b>", UpdateKind::Routine);
        evil.updated_at = "50".to_string();
        snapshot.entries.push(evil);
        let html = render_dashboard(
            &snapshot,
            &canned_config(),
            &ListQuery::default(),
            Some(&HashSet::new()),
        );
        assert!(html.contains("&lt;b&gt;evil&lt;/b&gt;"), "got: {html}");
        assert!(!html.contains("<b>evil</b>"), "got: {html}");
    }

    #[test]
    fn item_page_shows_every_field_and_the_forge_link() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let item = item_from_query(&snapshot, &parse_query("kind=review&ref=obs:123"))
            .unwrap()
            .unwrap();
        let html = render_item(&snapshot, &config, item);
        assert!(html.contains("Store-read snapshot as of"), "got: {html}");
        assert!(
            html.contains("https://build.opensuse.org/request/show/123"),
            "got: {html}"
        );
        assert!(
            html.contains("&quot;reference&quot;: &quot;obs:123&quot;"),
            "got: {html}"
        );
        let item = item_from_query(&snapshot, &parse_query("kind=updater&package=theta"))
            .unwrap()
            .unwrap();
        let html = render_item(&snapshot, &config, item);
        assert!(
            html.contains("https://build.opensuse.org/request/show/456"),
            "got: {html}"
        );
        assert!(
            html.contains("&quot;package&quot;: &quot;theta&quot;"),
            "got: {html}"
        );
    }

    #[test]
    fn item_lookup_needs_kind_and_names_nothing_unknown() {
        let snapshot = canned_snapshot();
        assert!(item_from_query(&snapshot, &parse_query("package=alpha")).is_err());
        assert!(item_from_query(&snapshot, &parse_query("kind=other&package=alpha")).is_err());
        assert!(item_from_query(&snapshot, &parse_query("kind=updater")).is_err());
        assert!(
            item_from_query(&snapshot, &parse_query("kind=updater&package=nope"))
                .unwrap()
                .is_none()
        );
        assert!(item_from_query(
            &snapshot,
            &parse_query("kind=review&ref=obs:1&instance=default")
        )
        .unwrap()
        .is_some());
        assert!(item_from_query(
            &snapshot,
            &parse_query("kind=review&ref=obs:1&instance=other")
        )
        .unwrap()
        .is_none());
        // A query matching more than one item is ambiguous (400),
        // not the first match: a package in two instances, or a
        // reference in two instances, with no instance given.
        let mut ambiguous = canned_snapshot();
        let mut second_theta = test_entry("theta", UpdateKind::Routine);
        second_theta.instance = "other".to_string();
        ambiguous.entries.push(second_theta);
        ambiguous.reviews.push(test_record("obs:1", "other"));
        assert!(matches!(
            item_from_query(&ambiguous, &parse_query("kind=updater&package=theta")),
            Err(ItemLookupError::Ambiguous)
        ));
        assert!(matches!(
            item_from_query(&ambiguous, &parse_query("kind=review&ref=obs:1")),
            Err(ItemLookupError::Ambiguous)
        ));
        // Naming the instance disambiguates.
        assert!(item_from_query(
            &ambiguous,
            &parse_query("kind=updater&package=theta&instance=other")
        )
        .unwrap()
        .is_some());
        assert!(item_from_query(
            &ambiguous,
            &parse_query("kind=review&ref=obs:1&instance=other")
        )
        .unwrap()
        .is_some());
        // And the route answers 400 with the ambiguous wording.
        let config = canned_config();
        let response = route_test(
            &get("/api/item?kind=updater&package=theta"),
            &ambiguous,
            &config,
        );
        assert_eq!(response.status, 400);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["error"], "ambiguous item");
        let response = route_test(&get("/item?kind=review&ref=obs:1"), &ambiguous, &config);
        assert_eq!(response.status, 400);
        assert_eq!(response.body, "ambiguous item\n");
    }

    #[test]
    fn router_serves_pages_json_and_errors() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(&get("/"), &snapshot, &config);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("freshcrab queue"));
        let response = route_test(&get("/api/queue"), &snapshot, &config);
        assert_eq!(response.status, 200);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["total"], 15);
        assert_eq!(json["shown"], 15);
        assert_eq!(json["rows"][0]["handle"], "beta");
        let response = route_test(&get("/api/queue?queue=hotfix"), &snapshot, &config);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["total"], 2);
        let response = route_test(&get("/api/item?kind=review&ref=obs:1"), &snapshot, &config);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"kind\": \"review\""));
        let response = route_test(&get("/item?kind=updater&package=nope"), &snapshot, &config);
        assert_eq!(response.status, 404);
        assert!(response.body.contains("no such item"));
        let response = route_test(
            &get("/api/item?kind=updater&package=nope"),
            &snapshot,
            &config,
        );
        assert_eq!(response.status, 404);
        assert!(response.body.contains("\"error\""));
        let response = route_test(&get("/item"), &snapshot, &config);
        assert_eq!(response.status, 400);
        let response = route_test(&get("/nope"), &snapshot, &config);
        assert_eq!(response.status, 404);
        assert!(response.body.contains("no such route"));
        let mut post = get("/");
        post.method = "POST".to_string();
        let response = route_test(&post, &snapshot, &config);
        assert_eq!(response.status, 405);
        // An unknown path is a 404 whatever the method; a known
        // path with a wrong method stays a 405.
        let mut post = get("/nope");
        post.method = "POST".to_string();
        let response = route_test(&post, &snapshot, &config);
        assert_eq!(response.status, 404);
        assert!(response.body.contains("no such route"));
        let mut post = get("/api/nope");
        post.method = "POST".to_string();
        let response = route_test(&post, &snapshot, &config);
        assert_eq!(response.status, 404);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["error"], "no such route");
    }

    #[test]
    fn api_errors_are_json() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(&get("/api/item"), &snapshot, &config);
        assert_eq!(response.status, 400);
        assert_eq!(response.content_type, "application/json");
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["error"], "bad request");
        let response = route_test(&get("/item"), &snapshot, &config);
        assert_eq!(response.status, 400);
        assert_eq!(response.content_type, "text/plain; charset=utf-8");
        assert_eq!(response.body, "bad request\n");
        let response = Response::service_unavailable(true);
        assert_eq!(response.status, 503);
        assert_eq!(response.content_type, "application/json");
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            json["error"],
            "no queue snapshot yet, try again after the first cycle"
        );
        let response = Response::service_unavailable(false);
        assert_eq!(response.status, 503);
        assert_eq!(response.content_type, "text/plain; charset=utf-8");
        let response = Response::payload_too_large(true);
        assert_eq!(response.status, 413);
        assert_eq!(response.content_type, "application/json");
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["error"], "request too large");
        let response = Response::payload_too_large(false);
        assert_eq!(response.status, 413);
        assert_eq!(response.content_type, "text/plain; charset=utf-8");
        assert_eq!(response.body, "request too large\n");
    }

    #[test]
    fn dashboard_pagination_hrefs_escape_ampersands() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(
            &get("/?page=2&queue=hotfix&kind=security"),
            &snapshot,
            &config,
        );
        assert_eq!(response.status, 200);
        assert!(
            response
                .body
                .contains("href=\"/?queue=hotfix&amp;kind=security&amp;page=1\""),
            "got: {}",
            response.body
        );
    }

    #[test]
    fn list_query_ignores_unknown_filter_values() {
        let query = ListQuery::from_query(&parse_query("kind=bogus&queue=bogus"));
        assert_eq!(query.kind, None);
        assert_eq!(query.queue, None);
        let query = ListQuery::from_query(&parse_query("kind=security&queue=hotfix"));
        assert_eq!(query.kind.as_deref(), Some("security"));
        assert_eq!(query.queue.as_deref(), Some("hotfix"));
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(&get("/api/queue?kind=bogus"), &snapshot, &config);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["total"], 15);
    }

    #[test]
    fn parser_accepts_a_get_and_a_post_with_body() {
        let request =
            parse_request(b"GET /api/queue?queue=hotfix HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/api/queue");
        assert_eq!(
            request.query,
            vec![("queue".to_string(), "hotfix".to_string())]
        );
        assert!(request.body.is_empty());
        let request =
            parse_request(b"POST /item HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello").unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.body, b"hello");
    }

    #[test]
    fn parser_refuses_malformed_oversized_and_short_requests() {
        assert_eq!(
            parse_request(b"GET / HTTP/9.9\r\n\r\n"),
            Err(ParseError::Malformed(Some("/".to_string())))
        );
        assert_eq!(
            parse_request(b"GET  HTTP/1.1\r\n\r\n"),
            Err(ParseError::Malformed(Some(String::new())))
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nBadHeader\r\n\r\n"),
            Err(ParseError::Malformed(Some("/".to_string())))
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"),
            Err(ParseError::Malformed(Some("/".to_string())))
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nContent-Length: 65537\r\n\r\n"),
            Err(ParseError::Oversized(Some("/".to_string())))
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhel"),
            Err(ParseError::Incomplete)
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nContent-Length: notanumber\r\n\r\n"),
            Err(ParseError::Malformed(Some("/".to_string())))
        );
    }

    #[test]
    fn parse_errors_carry_the_request_target() {
        assert_eq!(
            parse_request(b"GET /api/queue HTTP/1.1\r\nContent-Length: 70000\r\n\r\n"),
            Err(ParseError::Oversized(Some("/api/queue".to_string())))
        );
        assert_eq!(
            parse_request(
                b"GET /api/queue HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"
            ),
            Err(ParseError::Malformed(Some("/api/queue".to_string())))
        );
        assert_eq!(
            parse_request(b"GET /api/queue HTTP/1.1\r\nContent-Length: notanumber\r\n\r\n"),
            Err(ParseError::Malformed(Some("/api/queue".to_string())))
        );
    }

    #[test]
    fn query_decoding_turns_plus_into_a_space() {
        assert_eq!(
            parse_query("q=hello+world&kind="),
            vec![
                ("q".to_string(), "hello world".to_string()),
                ("kind".to_string(), String::new()),
            ]
        );
        assert_eq!(
            parse_query("q=a%2Bb"),
            vec![("q".to_string(), "a+b".to_string())]
        );
        assert_eq!(
            parse_query("bare"),
            vec![("bare".to_string(), String::new())]
        );
    }

    /// A reader that yields one byte per read, pinning the
    /// incremental head/body logic in `read_request`.
    struct OneByteReader<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl Read for OneByteReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.bytes.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.bytes[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    #[test]
    fn read_request_reads_a_head_and_body_one_byte_at_a_time() {
        let raw = b"GET /?q=a+b HTTP/1.1\r\nContent-Length: 3\r\n\r\nxyz";
        let mut reader = OneByteReader { bytes: raw, pos: 0 };
        let request = read_request(&mut reader, Instant::now() + Duration::from_secs(60)).unwrap();
        assert_eq!(request.path, "/");
        assert_eq!(request.query, vec![("q".to_string(), "a b".to_string())]);
        assert_eq!(request.body, b"xyz");
    }

    #[test]
    fn read_request_refuses_an_oversized_head() {
        let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
        raw.extend(std::iter::repeat_n(b'a', MAX_REQUEST_BYTES));
        let mut reader = raw.as_slice();
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(60)),
            Err(ParseError::Oversized(None))
        );
    }

    #[test]
    fn read_request_stops_at_the_deadline() {
        // A trickling client must not hold the accept loop past
        // the total deadline: with the deadline already past, a
        // well-formed request still in the reader is refused.
        let raw = b"GET / HTTP/1.1\r\n\r\n";
        let mut reader = raw.as_slice();
        assert_eq!(
            read_request(&mut reader, Instant::now() - Duration::from_secs(1)),
            Err(ParseError::Incomplete)
        );
    }

    #[test]
    fn read_request_times_out_a_stalled_client_at_the_deadline() {
        // The Slowloris pin: a client that connects, sends a
        // partial head, then stalls must not hold the read past
        // the deadline — each read is bounded by the time left
        // until it, not by the full socket timeout.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Mirror serve(): the socket carries the full
            // CONNECTION_TIMEOUT_SECS read timeout; the deadline
            // reader tightens each read to the time left.
            stream
                .set_read_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)))
                .unwrap();
            let deadline = Instant::now() + Duration::from_millis(200);
            let started = Instant::now();
            let result = read_request(
                &mut DeadlineReader {
                    inner: &mut stream,
                    deadline,
                },
                deadline,
            );
            (result, started.elapsed())
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        // Stall: hold the connection open, send nothing more.
        let (result, elapsed) = server.join().unwrap();
        assert_eq!(result, Err(ParseError::Malformed(None)));
        assert!(
            elapsed < Duration::from_secs(5),
            "stalled client held the read for {elapsed:?}"
        );
    }

    #[test]
    fn accept_failures_log_at_most_once_a_second() {
        assert!(accept_log_due(None));
        assert!(!accept_log_due(Some(Instant::now())));
        assert!(accept_log_due(Some(
            Instant::now() - Duration::from_secs(2)
        )));
    }

    #[test]
    fn snapshot_for_serves_fresh_cached_or_nothing() {
        let path =
            std::env::temp_dir().join(format!("freshcrab-webui-test-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let shared = Arc::new(Mutex::new(queue));
        let mut cached: Option<Arc<QueueSnapshot>> = None;
        // Fresh: a snapshot is taken.
        let fresh = snapshot_for(&shared, &mut cached).unwrap();
        assert!(fresh.entries.is_empty());
        // Locked, no cache: nothing to serve.
        let guard = shared.lock().unwrap();
        let mut empty: Option<Arc<QueueSnapshot>> = None;
        assert!(snapshot_for(&shared, &mut empty).is_none());
        // Locked, with a cache: the last snapshot serves.
        assert!(snapshot_for(&shared, &mut cached).is_some());
        drop(guard);
        // A poisoned mutex recovers instead of failing.
        let poisoned = Arc::clone(&shared);
        let handle = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("test poison");
        });
        assert!(handle.join().is_err());
        assert!(snapshot_for(&shared, &mut cached).is_some());
        drop(shared);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    /// An ephemeral loopback port for the socket tests: bind :0
    /// and read the port back. The probe listener is dropped
    /// before the server re-binds, so another process can steal
    /// the port in between (TOCTOU) — `spawn_ui_on_free_port`
    /// retries on AddrInUse instead of failing the test.
    fn ephemeral_port(bind: &str) -> u16 {
        let ip: IpAddr = bind.parse().unwrap();
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    /// Spawn the dashboard on a free loopback port, retrying
    /// when the probed port is stolen before the bind.
    fn spawn_ui_on_free_port(state: Arc<UiState>, bind: &str) -> (JoinHandle<()>, u16) {
        for _ in 0..16 {
            let port = ephemeral_port(bind);
            match spawn_ui_server(Arc::clone(&state), bind, port, Config::default()) {
                Ok(handle) => return (handle, port),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("spawn_ui_server failed: {e}"),
            }
        }
        panic!("could not bind a free loopback port after 16 attempts");
    }

    #[test]
    fn server_serves_the_dashboard_over_loopback() {
        // The one test that binds a port: it pins the socket path
        // (spawn, accept, handle, respond) the port-free handler
        // tests cannot reach. Loopback only, ephemeral port.
        let path =
            std::env::temp_dir().join(format!("freshcrab-webui-smoke-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue
            .add(
                test_entry("smoke", UpdateKind::Routine),
                DedupChecks::none(),
                &crate::dry_run::DryRun::new(false),
            )
            .unwrap();
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        });
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "127.0.0.1");
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("freshcrab queue"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("smoke"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("Store-read snapshot as of"),
            "got: {}",
            sanitize_for_log(&response)
        );
        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn server_starts_on_a_non_loopback_bind() {
        // A `ui_bind` of `0.0.0.0` still starts the server — the
        // off-loopback bind logs a warning, it does not refuse
        // to listen. Reached over loopback, the dashboard answers
        // as usual.
        let path = std::env::temp_dir().join(format!(
            "freshcrab-webui-smoke-v4-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        });
        let port = {
            let listener = TcpListener::bind("0.0.0.0:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let _server =
            spawn_ui_server(Arc::clone(&state), "0.0.0.0", port, Config::default()).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("freshcrab queue"),
            "got: {}",
            sanitize_for_log(&response)
        );
        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn server_binds_ipv6_loopback() {
        // The IPv6 half of the loopback smoke test: a `ui_bind`
        // of `::1` binds as "[::1]:port", never "::1:port", which
        // TcpListener::bind rejects outright.
        let path = std::env::temp_dir().join(format!(
            "freshcrab-webui-smoke-v6-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue
            .add(
                test_entry("smoke-v6", UpdateKind::Routine),
                DedupChecks::none(),
                &crate::dry_run::DryRun::new(false),
            )
            .unwrap();
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        });
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "::1");
        let mut stream = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("smoke-v6"),
            "got: {}",
            sanitize_for_log(&response)
        );
        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn api_parse_errors_are_json_over_the_socket() {
        // The OCR repro, end to end: a 413 for /api/* is JSON,
        // and a 400 on a malformed /api/* request is JSON too.
        let path = std::env::temp_dir().join(format!(
            "freshcrab-webui-smoke-api-err-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        });
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "127.0.0.1");
        let request = |raw: &[u8]| -> String {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(raw).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        };
        let response = request(b"GET /api/queue HTTP/1.1\r\nContent-Length: 70000\r\n\r\n");
        assert!(
            response.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("Content-Type: application/json\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("{\"error\":\"request too large\"}"),
            "got: {}",
            sanitize_for_log(&response)
        );
        let response =
            request(b"GET /api/queue HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx");
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("Content-Type: application/json\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("{\"error\":\"bad request\"}"),
            "got: {}",
            sanitize_for_log(&response)
        );
        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn response_renders_content_length_and_close() {
        let response = Response::ok("text/html; charset=utf-8", "<h1>x</h1>".to_string());
        let rendered = response.render();
        assert!(rendered.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(rendered.contains("Content-Length: 10\r\n"));
        assert!(rendered.contains("Connection: close\r\n"));
        assert!(rendered.ends_with("\r\n\r\n<h1>x</h1>"));
    }

    #[test]
    fn sanitize_for_log_neutralizes_log_injection() {
        // A crafted value with an embedded newline must not be able
        // to forge a log line: no control character survives, and
        // the value is capped at one line.
        let crafted = "ok\nFAKE freshcrab-ui: listening on 1.2.3.4\r\nmore\x00tail";
        let clean = sanitize_for_log(crafted);
        assert_eq!(sanitize_for_log("a\nb"), "a\u{FFFD}b");
        assert!(
            clean.chars().all(|ch| !ch.is_control()),
            "control characters survived: {clean:?}"
        );
        assert!(
            !clean.contains('\n') && !clean.contains('\r'),
            "forged line break intact: {clean:?}"
        );
        // Cf format characters pass through: a bidi override cannot
        // start a new log line, so neutralizing it is out of scope.
        assert_eq!(sanitize_for_log("a\u{202E}b"), "a\u{202E}b");
        let long = "x".repeat(2000);
        assert!(sanitize_for_log(&long).chars().count() <= 500);
    }

    #[test]
    fn mtime_changed_needs_a_new_mtime() {
        let t0 = SystemTime::UNIX_EPOCH;
        let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        assert!(!mtime_changed(Some(t0), Some(t0)));
        assert!(mtime_changed(Some(t0), Some(t1)));
        assert!(mtime_changed(Some(t0), None));
        assert!(mtime_changed(None, Some(t0)));
        assert!(mtime_changed(None, None));
    }

    #[test]
    fn config_cache_reloads_only_when_the_file_changed() {
        let path =
            std::env::temp_dir().join(format!("freshcrab-webui-cache-{}.yaml", std::process::id()));
        let _ = std::fs::remove_file(&path);
        std::fs::write(
            &path,
            "ui_port: 9001
",
        )
        .unwrap();
        let mut cache = ConfigCache::default();
        let mut config = Config::default();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.ui_port, 9001);
        assert_eq!(
            cache.mtime,
            std::fs::metadata(&path).unwrap().modified().ok()
        );
        // A changed file reloads; a missing file keeps last-good.
        std::fs::write(
            &path,
            "ui_port: 9002
",
        )
        .unwrap();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.ui_port, 9002);
        std::fs::remove_file(&path).unwrap();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.ui_port, 9002);
        assert!(cache.last_error.is_some());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scan_cache_reuses_the_scan_when_the_config_file_is_missing() {
        let mut cache = ScanCache::default();
        let first = cache.current_with(None).unwrap();
        let second = cache.current_with(None).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        // A config file appearing later still rescans.
        let third = cache.current_with(Some(SystemTime::UNIX_EPOCH)).unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
    }

    #[test]
    fn scan_cache_reuses_the_scan_while_the_config_is_unchanged() {
        let mut cache = ScanCache::default();
        let first = cache.current_with(Some(SystemTime::UNIX_EPOCH));
        assert!(first.is_some(), "the empty geectl config still scans");
        let first = first.unwrap();
        let second = cache.current_with(Some(SystemTime::UNIX_EPOCH)).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let third = cache
            .current_with(Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)))
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
    }
}
