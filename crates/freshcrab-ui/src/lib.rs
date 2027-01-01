//! The standalone dashboard process: HTML from the daemon's `GET /api/state`, `/api/*`
//! proxied to the daemon. Protocol headers follow caller validation. Foreign browser
//! origins reject on mutations and loopback browser reads; with password auth,
//! same-origin under any Host is allowed instead.
//!
//! Browser auth is opt-in on loopback, required off it. With a password, an attested
//! host-loopback caller (local Host, no forwarded or unknown headers), or a configured
//! or discovered loopback-publish peer attested the same way, is passwordless; every
//! other peer needs a session or Basic credential, sign-in routes and no-op logout
//! excepted. Session and loopback mutations carry a CSRF token; a live session outranks
//! ambient `Authorization`; sign-in POSTs verify the credential and rotate the session.
//! Login failures rate-limit per peer and globally. Without a password: loopback-only,
//! non-loopback bind refuses to start, local Host required.
//!
//! The daemon token stays server-side, forwarded only on authorized mutations and
//! loopback attestation to a daemon advertising token validation, never to the browser;
//! a browser-presented token is never forwarded. A presented `Authorization` header is
//! ignored in the password-enabled branch of `authenticate`, beside an attested
//! loopback caller or a live session, which return before parsing it (neither verified
//! nor counted toward lockout); `logout` likewise handles a live session or loopback
//! caller first; its Authorization branch verifies, not ignores, a presented
//! credential. The parser can still refuse a foreign-origin request carrying it
//! first, live session or not. Without a password a presented
//! header is refused even on loopback. Update-check, worker-control, scope and releaser
//! switch stay loopback-caller-only. No `X-Forwarded-For` trust; `X-Forwarded-Proto`
//! alone pins the Origin scheme and cookie `Secure` flag. Daemon unreachable renders
//! stale state under a banner or a 503 page; proxied `/api/*` answers 503 JSON; an
//! `api_version` mismatch always renders the 503 page.
//!
//! Liveness: fragments plus a bounded authenticated SSE
//! count stream; strict CSP, no unsafe-inline/eval.

pub mod auth;
pub mod webui;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use freshcrab::api::{
    ActivityQuery, CONNECTION_TIMEOUT_SECS, DeadlineReader, HttpRequest, ParseError, Response,
    encode_query_value, escape_html, is_api_target, is_json_content_type, parse_query,
    read_request_ui, sanitize_for_log,
};

use auth::{AuthState, UiAuth, VerifyError};
use freshcrab_api::{API_VERSION, EntryViewDto, StateDto, WorkerLogPageDto};

/// The daemon API endpoint the UI talks to: an `http://` base
/// URL with a host (IP literal or name, resolved per request)
/// and a port. No path, query, or userinfo: the API surface is
/// the daemon's root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonUrl {
    pub host: String,
    pub port: u16,
}

impl DaemonUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        // Refuse non-canonical forms loudly: `url` normalizes
        // whitespace/control/backslash and scheme-slash
        // variants, and the explicit-port scan below reads the
        // raw authority, so accepting them could silently
        // remap an explicit `:80` to the default port.
        if raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
            || !raw
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
            || raw[7..].starts_with('/')
        {
            return Err(format!(
                "daemon URL must be canonical http://host:port, got {raw:?}"
            ));
        }
        let url = url::Url::parse(raw)
            .map_err(|e| format!("daemon URL is not a valid URL ({e}), got {raw:?}"))?;
        if url.scheme() != "http" {
            return Err(format!("daemon URL must start with http://, got {raw:?}"));
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(format!(
                "daemon URL must be http://host:port with no path, query, or userinfo, got {raw:?}"
            ));
        }
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| format!("daemon URL needs a host, got {raw:?}"))?;
        // `url` normalizes IPv4 shorthand (127.1) and
        // percent-encoded hosts; an IPv6 host comes back
        // bracketed, store it bare.
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_string();
        // WHATWG URL accepts underscore hosts; a daemon host
        // is an IP literal or LDH labels, nothing else.
        if host.parse::<IpAddr>().is_err()
            && !host
                .strip_suffix('.')
                .unwrap_or(&host)
                .split('.')
                .all(|label| {
                    !label.is_empty()
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
        {
            return Err(format!("daemon URL host is not a valid host, got {raw:?}"));
        }
        // `url.port()` is None for the scheme-default port, so
        // an explicit `:80` would silently remap to 8081 under
        // unwrap_or: detect an explicit port in the authority
        // and honour it.
        let authority = raw
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(raw)
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let explicit_port = authority
            .rsplit_once(':')
            .filter(|(host_part, _)| !host_part.contains('[') || host_part.contains(']'))
            .and_then(|(_, port)| port.parse::<u16>().ok());
        let port = match (url.port(), explicit_port) {
            (Some(port), _) => port,
            (None, Some(port)) => port,
            (None, None) => 8081,
        };
        if port == 0 {
            return Err(format!("daemon URL needs a port, got {raw:?}"));
        }
        Ok(Self { host, port })
    }

    pub fn display(&self) -> String {
        format!("http://{}:{}", self.host_header(), self.port)
    }

    fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    fn connect(&self) -> std::io::Result<TcpStream> {
        // Resolution and connect are each bounded in total
        // (see `freshcrab::bounded_net`): a hung resolver
        // cannot hold this request thread indefinitely, and
        // the resolved addresses share one connect budget
        // instead of a fresh timeout each.
        let stop = std::sync::atomic::AtomicBool::new(false);
        let host = self.host.clone();
        let port = self.port;
        let addrs: Vec<SocketAddr> = freshcrab::bounded_net::resolve_bounded(
            &self.host,
            std::time::Instant::now() + Duration::from_secs(5),
            &stop,
            move || {
                (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|addrs| addrs.collect())
                    .map_err(|e| {
                        std::io::Error::new(e.kind(), format!("cannot resolve {host}: {e}"))
                    })
            },
        )?;
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "daemon host did not resolve",
            ));
        }
        freshcrab::bounded_net::connect_bounded(
            &addrs,
            std::time::Instant::now() + Duration::from_secs(5),
            &stop,
            |addr, timeout| TcpStream::connect_timeout(&addr, timeout),
        )
    }
}

/// One raw HTTP response from the daemon, proxied or parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResponse {
    pub status: u16,
    pub reason: String,
    pub content_type: String,
    pub body: Vec<u8>,
    /// Extra response headers (cookies, redirects, cache
    /// policy), rendered after the frame policy. Values are
    /// built by this process only, never copied from a
    /// request; the one daemon-derived value is the
    /// validated `Allow` method list on a proxied 405.
    pub headers: Vec<(String, String)>,
}

impl RawResponse {
    fn from_response(response: &Response) -> Self {
        Self {
            status: response.status,
            reason: response.reason.to_string(),
            content_type: response.content_type.to_string(),
            body: response.body.clone().into_bytes(),
            headers: response
                .allow
                .map(|allow| vec![("Allow".to_string(), allow.to_string())])
                .unwrap_or_default(),
        }
    }

    /// Add one header. Every header but `Set-Cookie` has a
    /// single owner: setting it again replaces the earlier
    /// value instead of rendering a duplicate (the 405
    /// `Allow` duplication this replaces). `Set-Cookie`
    /// legitimately repeats.
    fn with_header(mut self, name: &str, value: String) -> Self {
        debug_assert!(!value.chars().any(|c| c.is_control()));
        if !name.eq_ignore_ascii_case("set-cookie") {
            self.headers
                .retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
        }
        self.headers.push((name.to_string(), value));
        self
    }

    fn with_status(mut self, status: u16, reason: &str) -> Self {
        self.status = status;
        self.reason = reason.to_string();
        self
    }

    fn redirect(location: &str) -> Self {
        Self {
            status: 303,
            reason: "See Other".to_string(),
            content_type: "text/plain; charset=utf-8".to_string(),
            body: b"see other\n".to_vec(),
            headers: vec![("Location".to_string(), location.to_string())],
        }
    }

    fn html(status: u16, reason: &str, body: String) -> Self {
        Self {
            status,
            reason: reason.to_string(),
            content_type: "text/html; charset=utf-8".to_string(),
            body: body.into_bytes(),
            headers: Vec::new(),
        }
    }

    fn render(&self, head_only: bool) -> Vec<u8> {
        let frame_policy = if self.content_type.starts_with("text/html") {
            format!(
                "X-Frame-Options: DENY\r\nContent-Security-Policy: {}\r\n",
                content_security_policy()
            )
        } else {
            String::new()
        };
        let mut extra = String::new();
        for (name, value) in &self.headers {
            if !name.chars().any(|c| c.is_control()) && !value.chars().any(|c| c.is_control()) {
                extra.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{frame_policy}{extra}Connection: close\r\n\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        let mut out = head.into_bytes();
        if !head_only {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

/// The strict content-security-policy every HTML answer
/// carries. Same-origin script/style files (htmx, the
/// islands) plus a hash for each remaining inline block in
/// the trusted page sources; no `unsafe-inline`, no
/// `unsafe-eval`, no inline handlers anywhere in the
/// markup. htmx runs with `allowEval: false` (its config
/// meta tag), so nothing needs eval. Built once from the
/// compile-time sources, never from response bytes.
pub fn content_security_policy() -> &'static str {
    static POLICY: OnceLock<String> = OnceLock::new();
    POLICY.get_or_init(|| {
        let hashes = |bodies: Vec<String>| {
            let mut seen: Vec<String> = Vec::new();
            for body in bodies {
                let hash = csp_hash(&body);
                if !seen.contains(&hash) {
                    seen.push(hash);
                }
            }
            seen.iter()
                .map(|hash| format!(" 'sha256-{hash}'"))
                .collect::<String>()
        };
        format!(
            "default-src 'none'; script-src 'self'{}; style-src 'self'{}; \
             connect-src 'self'; img-src 'self' data:; font-src 'self'; \
             form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            hashes(webui::inline_script_bodies()),
            hashes(webui::inline_style_bodies()),
        )
    })
}

fn csp_hash(body: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body.as_bytes()))
}

/// What handling one request produced: a complete
/// response, or a liveness stream the connection layer
/// runs (a stream cannot ride a `RawResponse`).
pub enum HandleOutcome {
    Response(RawResponse),
    // Boxed: the plan (request + session) dwarfs a
    // response, and every outcome would carry its size.
    Liveness(Box<LivenessPlan>),
}

/// An authorized liveness stream: the daemon to poll and
/// the request/peer to re-authenticate the session
/// against while it runs.
pub struct LivenessPlan {
    daemon: DaemonUrl,
    daemon_token: Option<String>,
    request: HttpRequest,
    remote: Option<SocketAddr>,
    /// The session to re-judge each poll, when the caller
    /// signed in with one. Loopback, anonymous and Basic
    /// callers carry none: their standing cannot change
    /// mid-stream, and the bounded duration is their
    /// re-authentication interval.
    session_id: Option<String>,
}

/// Send one request to the daemon and read its response: one
/// request per connection, `Connection: close`, socket
/// timeouts on both directions.
fn daemon_request(
    daemon: &DaemonUrl,
    method: &str,
    target: &str,
    content_type: Option<&str>,
    body: &[u8],
    authorized_mutation: bool,
    authorization: Option<&str>,
) -> std::io::Result<RawResponse> {
    if let Some(content_type) = content_type
        && content_type.chars().any(|c| c.is_control())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "content type contains control characters",
        ));
    }
    let mut stream = daemon.connect()?;
    stream.set_write_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)))?;
    let mut head = format!(
        "{method} {target} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nContent-Length: {}\r\n",
        daemon.host_header(),
        daemon.port,
        body.len()
    );
    if let Some(content_type) = content_type {
        head.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if authorized_mutation
        && let Some((name, value)) = target
            .split('?')
            .next()
            .and_then(freshcrab::api::protocol_header_for_route)
    {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    // Forwarded for authorized mutations and API reads: the
    // token is the server-side configured one, never a
    // browser value.
    if let Some(authorization) = authorization {
        if authorization.chars().any(|c| c.is_control()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "authorization contains control characters",
            ));
        }
        head.push_str(&format!("Authorization: {authorization}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    let mut raw = Vec::new();
    // The state DTO carries the whole queue; bound the read so a
    // broken daemon cannot make the UI buffer without limit.
    // One byte past the cap proves overflow instead of silently
    // truncating into a parse failure. One deadline bounds the
    // whole read, not a fresh socket timeout per chunk: a
    // slow-drip daemon cannot hold this single-threaded server
    // past the connection timeout.
    const MAX_RESPONSE: u64 = 64 * 1024 * 1024;
    let deadline = Instant::now() + Duration::from_secs(CONNECTION_TIMEOUT_SECS);
    Read::by_ref(&mut DeadlineReader::new(&mut stream, deadline))
        .take(MAX_RESPONSE + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_RESPONSE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "daemon response exceeds the 64 MiB cap",
        ));
    }
    parse_raw_response(&raw)
}

/// Parse one daemon response strictly: the daemon always
/// answers HTTP/1.1 with one `Content-Type` and one
/// `Content-Length` and exactly that many body bytes, so
/// anything else — a short body (early EOF), extra bytes past
/// the declared length, a missing Content-Type, a missing,
/// malformed, or duplicate length, chunked framing, a
/// malformed header line — is refused whole. A truncated
/// body must never be proxied under the daemon's success status with a rewritten shorter
/// `Content-Length`, passing incomplete JSON off as complete.
fn parse_raw_response(raw: &[u8]) -> std::io::Result<RawResponse> {
    let bad = |message: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| bad("daemon response has no header terminator"))?;
    let head = std::str::from_utf8(&raw[..head_end])
        .map_err(|_| bad("daemon response head is not UTF-8"))?;
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| bad("daemon response is empty"))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(bad("daemon response version is malformed"));
    }
    let status: u16 = parts
        .next()
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|status| (200..=599).contains(status))
        .ok_or_else(|| bad("daemon response status is malformed"))?;
    let reason = parts.next().unwrap_or("").to_string();
    if reason.chars().any(char::is_control) {
        return Err(bad("daemon response reason is malformed"));
    }
    let mut content_type: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut allow: Option<String> = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| bad("daemon response header is malformed"))?;
        let value = value.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || value.chars().any(|c| c.is_control() && c != '\t')
        {
            return Err(bad("daemon response header is malformed"));
        }
        if name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err(bad("daemon response has duplicate Content-Type"));
            }
            if value.is_empty() {
                return Err(bad("daemon response Content-Type is empty"));
            }
            content_type = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(bad("daemon response has duplicate Content-Length"));
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("daemon response Content-Length is malformed"));
            }
            content_length = Some(
                value
                    .parse()
                    .map_err(|_| bad("daemon response Content-Length is malformed"))?,
            );
        } else if name.eq_ignore_ascii_case("allow") {
            // The daemon's 405 advice crosses the proxy hop:
            // capture its single Allow, validated as a method
            // list, instead of dropping it. A duplicate or a
            // value outside the method-list shape is a daemon
            // framing error like any other.
            if allow.is_some() {
                return Err(bad("daemon response has duplicate Allow"));
            }
            if value.is_empty()
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b',' | b' ' | b'-' | b'_'))
            {
                return Err(bad("daemon response Allow is malformed"));
            }
            allow = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(bad("daemon response uses transfer encoding"));
        }
    }
    let content_type = content_type.ok_or_else(|| bad("daemon response has no Content-Type"))?;
    let content_length =
        content_length.ok_or_else(|| bad("daemon response has no Content-Length"))?;
    let body = &raw[head_end + 4..];
    if body.len() < content_length {
        return Err(bad("daemon response body is truncated"));
    }
    if body.len() != content_length {
        return Err(bad(
            "daemon response body does not match its Content-Length",
        ));
    }
    Ok(RawResponse {
        status,
        reason,
        content_type,
        body: body.to_vec(),
        headers: allow
            .map(|allow| vec![("Allow".to_string(), allow)])
            .unwrap_or_default(),
    })
}

/// Why the daemon state could not be used for rendering.
#[derive(Debug)]
pub enum StateError {
    /// The daemon could not be reached or answered an error.
    Unreachable(String),
    /// The daemon answered a state shape this build does not
    /// understand.
    VersionMismatch {
        daemon_api: String,
        daemon_version: String,
    },
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateError::Unreachable(message) => write!(f, "{message}"),
            StateError::VersionMismatch {
                daemon_api,
                daemon_version,
            } => write!(
                f,
                "daemon API version {daemon_api} (daemon {daemon_version}) does not match this UI's API version {API_VERSION}"
            ),
        }
    }
}

impl std::error::Error for StateError {}

/// Fetch and validate `GET /api/state` from the daemon. The
/// version probe reads `api_version` alone first: a breaking
/// DTO change can make the full state undeserializable
/// exactly when the mismatch matters, and `daemon_version`
/// renamed, dropped, or retyped must not mask it either, so
/// that field is read only optionally, for the message. Any
/// `api_version` present but not this build's is a mismatch,
/// and so is a repeated `api_version`: the probe rejects the
/// duplicate instead of letting a map parse collapse it
/// last-wins, which would let a mismatch-first body carrying
/// a compatible second value render as live state. Only a
/// body with no readable `api_version` at all is unreachable.
pub fn fetch_state(daemon: &DaemonUrl) -> Result<StateDto, StateError> {
    fetch_state_at(daemon, "/api/state", None)
}

/// `fetch_state` carrying the server-side daemon token:
/// the bridge hop peer is not loopback, and daemon reads
/// require the token from such a peer.
fn fetch_state_token(daemon: &DaemonUrl, token: Option<&str>) -> Result<StateDto, StateError> {
    fetch_state_at(daemon, "/api/state", token)
}

fn fetch_state_at(
    daemon: &DaemonUrl,
    target: &str,
    token: Option<&str>,
) -> Result<StateDto, StateError> {
    let authorization = token.map(|token| format!("Bearer {token}"));
    let response = daemon_request(
        daemon,
        "GET",
        target,
        None,
        &[],
        false,
        authorization.as_deref(),
    )
    .map_err(|e| StateError::Unreachable(e.to_string()))?;
    if response.status != 200 {
        return Err(StateError::Unreachable(format!(
            "daemon answered {} for /api/state",
            response.status
        )));
    }
    let probe: ApiVersionProbe = serde_json::from_slice(&response.body)
        .map_err(|e| StateError::Unreachable(format!("daemon state is not readable: {e}")))?;
    let Some(api_version) = &probe.api_version else {
        return Err(StateError::Unreachable(
            "daemon state is not readable: no api_version".to_string(),
        ));
    };
    if probe.duplicate_api_version || *api_version != ApiVersion::U64(u64::from(API_VERSION)) {
        return Err(StateError::VersionMismatch {
            daemon_api: api_version.render(),
            daemon_version: probe
                .daemon_version
                .as_deref()
                .unwrap_or("unknown")
                .chars()
                .take(64)
                .collect(),
        });
    }
    serde_json::from_slice(&response.body)
        .map_err(|e| StateError::Unreachable(format!("daemon state is not readable: {e}")))
}

/// The version probe: `api_version` (first occurrence, plus
/// whether it was repeated) and `daemon_version` when it is a
/// string, read off the state body without trusting the rest
/// of the shape. Deserialized by hand because a derived or
/// map parse cannot express the rule: a map collapses a
/// repeated `api_version` last-wins (a mismatch-first body
/// would render), and a derived struct errors on the
/// duplicate, which would read as unreachable and serve the
/// stale cache. Keys are compared after JSON string decoding,
/// so an escaped spelling of `api_version` still counts.
/// Every other field — `daemon_version` renamed, dropped,
/// retyped, or repeated included — is skipped or read only
/// for the mismatch message, never masking the verdict.
struct ApiVersionProbe {
    api_version: Option<ApiVersion>,
    duplicate_api_version: bool,
    daemon_version: Option<String>,
}

/// A captured `api_version` value, read from its raw JSON text:
/// the exact `u64` when it is one, otherwise a bounded render
/// for the mismatch message. Capturing raw text (never a
/// materialized `Value`) means a compound or deeply nested
/// value cannot fail the probe and mask the verdict as
/// unreachable — the same reason other fields are skipped
/// with `IgnoredAny`.
#[derive(PartialEq)]
enum ApiVersion {
    U64(u64),
    Other(String),
}

impl ApiVersion {
    fn from_raw(raw: &str) -> Self {
        let raw = raw.trim();
        if let Ok(value) = raw.parse::<u64>() {
            return ApiVersion::U64(value);
        }
        if raw.starts_with('[') || raw.starts_with('{') {
            return ApiVersion::Other("non-numeric".to_string());
        }
        ApiVersion::Other(raw.chars().take(64).collect())
    }

    fn render(&self) -> String {
        match self {
            ApiVersion::U64(value) => value.to_string(),
            ApiVersion::Other(rendered) => rendered.clone(),
        }
    }
}

impl<'de> serde::Deserialize<'de> for ApiVersionProbe {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ProbeVisitor;

        impl<'de> serde::de::Visitor<'de> for ProbeVisitor {
            type Value = ApiVersionProbe;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a daemon state object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut probe = ApiVersionProbe {
                    api_version: None,
                    duplicate_api_version: false,
                    daemon_version: None,
                };
                while let Some(raw_key) = map.next_key::<&serde_json::value::RawValue>()? {
                    // Keys are captured raw like the values: an
                    // undecodable key (a lone-surrogate escape is
                    // valid JSON grammar) cannot be either probe
                    // field, both pure ASCII, so it is skipped as
                    // an other field instead of failing the probe
                    // and masking the verdict as unreachable.
                    let key = serde_json::from_str::<String>(raw_key.get()).unwrap_or_default();
                    match key.as_str() {
                        "api_version" => {
                            let raw = map.next_value::<&serde_json::value::RawValue>()?;
                            if probe.api_version.is_some() {
                                probe.duplicate_api_version = true;
                            } else {
                                probe.api_version = Some(ApiVersion::from_raw(raw.get()));
                            }
                        }
                        "daemon_version" => {
                            let raw = map.next_value::<&serde_json::value::RawValue>()?;
                            if probe.daemon_version.is_none() {
                                // Only a readable string names the
                                // daemon in the message; a retyped,
                                // nested, or undecodable value is
                                // skipped, never masking the verdict.
                                probe.daemon_version =
                                    serde_json::from_str::<String>(raw.get()).ok();
                            }
                        }
                        _ => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(probe)
            }
        }

        deserializer.deserialize_map(ProbeVisitor)
    }
}

/// Fetch the item page's initial worker-activity page. Any
/// failure is the no-page fallback: the item page still
/// renders, with the lock heartbeat line when there is one.
pub fn fetch_worker_log(
    daemon: &DaemonUrl,
    package: &str,
    instance: &str,
    created_at: &str,
    token: Option<&str>,
) -> Option<WorkerLogPageDto> {
    let target = format!(
        "/api/worker-log?package={}&instance={}&created_at={}",
        encode_query_value(package),
        encode_query_value(instance),
        encode_query_value(created_at)
    );
    let authorization = token.map(|token| format!("Bearer {token}"));
    let response = daemon_request(
        daemon,
        "GET",
        &target,
        None,
        &[],
        false,
        authorization.as_deref(),
    )
    .ok()?;
    if response.status != 200 {
        return None;
    }
    serde_json::from_slice(&response.body).ok().flatten()
}

/// Fetch one entry's daemon-computed view (OCR classification
/// and filing comparison) for the item page. Any failure is
/// the no-view fallback: the item page renders without those
/// sections, as it does for a reviewer item. The view is
/// fetched per item instead of riding in `/api/state`, so a
/// page fetch never ships every entry's patch and findings.
pub fn fetch_entry_view(
    daemon: &DaemonUrl,
    package: &str,
    instance: &str,
    created_at: &str,
    token: Option<&str>,
) -> Option<EntryViewDto> {
    let target = format!(
        "/api/entry-view?package={}&instance={}&created_at={}",
        encode_query_value(package),
        encode_query_value(instance),
        encode_query_value(created_at)
    );
    let authorization = token.map(|token| format!("Bearer {token}"));
    let response = daemon_request(
        daemon,
        "GET",
        &target,
        None,
        &[],
        false,
        authorization.as_deref(),
    )
    .ok()?;
    if response.status != 200 {
        return None;
    }
    serde_json::from_slice(&response.body).ok().flatten()
}

/// Who is calling: nobody (no password configured), the
/// host-loopback caller (passwordless, CSRF token on
/// mutations), a session-cookie browser, or a per-request
/// Basic header.
#[derive(Clone, PartialEq, Eq)]
enum Caller {
    Anonymous,
    Loopback,
    Session { csrf_token: String },
    Basic,
}

/// The UI server's shared state: the daemon endpoint, the
/// last successfully fetched state for the stale banner, the
/// optional browser auth state, and the optional server-side
/// daemon bearer token.
pub struct UiServer {
    pub daemon: DaemonUrl,
    /// Stale-fallback cache, keyed by fetch shape: the
    /// plain state and the activity-enriched state are
    /// separate slots, so a background fragment fetch of
    /// plain state can never evict the activity data an
    /// operator loaded, and the activity page never
    /// falls back to a plainer cache than it had.
    cached_plain: Option<StateDto>,
    cached_activity: Option<(String, StateDto)>,
    auth: Option<AuthState>,
    daemon_token: Option<String>,
    loopback_peers: Vec<IpAddr>,
}

impl UiServer {
    pub fn new(daemon: DaemonUrl) -> Self {
        Self {
            daemon,
            cached_plain: None,
            cached_activity: None,
            auth: None,
            daemon_token: None,
            loopback_peers: Vec::new(),
        }
    }

    /// Configure browser password auth and the server-side
    /// daemon bearer token. Either may be absent: no password
    /// keeps the loopback-only behaviour, no token means
    /// mutations rely on the daemon seeing a loopback peer.
    pub fn with_auth(mut self, auth: Option<UiAuth>, daemon_token: Option<String>) -> Self {
        self.auth = auth.map(AuthState::new);
        self.daemon_token = daemon_token;
        self
    }

    /// Operator-listed loopback-publish source peers; see
    /// `auth::loopback_peers_from_env`.
    pub fn with_loopback_peers(mut self, peers: Vec<IpAddr>) -> Self {
        self.loopback_peers = peers;
        self
    }

    /// Cache one fetched state in its shape's slot only:
    /// a plain fetch (page or fragment) never evicts the
    /// activity cache, and an activity fetch never fills
    /// the plain slot, whose fallback computes stats for
    /// the requested range instead of serving the
    /// range-baked ones another projection cached.
    fn store_state(&mut self, target: &str, state: &StateDto) {
        if target.contains("include=activity") {
            self.cached_activity = Some((target.to_string(), state.clone()));
        } else {
            self.cached_plain = Some(state.clone());
        }
    }

    /// The stale fallback for one page: the activity page
    /// takes its exact-target activity cache (the stats
    /// are range-baked) or the plain cache it can compute
    /// stats from; every other page takes the fresher
    /// snapshot of the two slots.
    fn stale_state(&self, path: &str, target: &str) -> Option<&StateDto> {
        if path == "/activity" {
            if let Some((cached_target, state)) = &self.cached_activity
                && cached_target == target
            {
                return Some(state);
            }
            return self.cached_plain.as_ref();
        }
        [
            self.cached_plain.as_ref(),
            self.cached_activity.as_ref().map(|(_, state)| state),
        ]
        .into_iter()
        .flatten()
        .max_by_key(|state| state.snapshot.snapshot_at)
    }

    fn last_snapshot_at(&self) -> Option<u64> {
        [
            self.cached_plain.as_ref(),
            self.cached_activity.as_ref().map(|(_, state)| state),
        ]
        .into_iter()
        .flatten()
        .map(|state| state.snapshot.snapshot_at)
        .max()
    }

    /// The parser attestation, re-checked against the peer
    /// this handler actually sees: the flag alone never
    /// authorizes a different (or unknown) peer.
    fn loopback_caller(&self, request: &HttpRequest, remote: Option<SocketAddr>) -> bool {
        request.loopback_trusted
            && !request.forwarded_present
            && request.forwarded_proto.is_none()
            && remote.is_some_and(|addr| {
                freshcrab::api::ip_is_loopback(addr.ip())
                    || self.loopback_peers.iter().any(|peer| {
                        freshcrab::api::canonical_ip(*peer)
                            == freshcrab::api::canonical_ip(addr.ip())
                    })
            })
    }

    /// The validated loopback caller for loopback-only
    /// routes: the passwordless loopback caller, or the
    /// no-password anonymous caller the parser attested.
    /// One expression for the scope page and the proxy
    /// edge, so the two cannot drift.
    fn attested_loopback(
        &self,
        caller: &Caller,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
    ) -> bool {
        matches!(caller, Caller::Loopback)
            || (matches!(caller, Caller::Anonymous) && self.loopback_caller(request, remote))
    }

    pub fn auth_enabled(&self) -> bool {
        self.auth.is_some()
    }

    /// Handle one parsed request: the auth guard runs first
    /// (only the sign-in routes and logout are reachable
    /// unauthenticated, and only when a password is
    /// configured), then HTML routes
    /// render from a fresh state fetch (stale cache or
    /// unreachable page on failure) and `/api/*` proxies to
    /// the daemon after enforcing mutation authorization at
    /// this edge.
    pub fn handle(&mut self, request: &HttpRequest, remote: Option<SocketAddr>) -> RawResponse {
        match self.handle_outcome(request, remote) {
            HandleOutcome::Response(response) => response,
            // A stream cannot ride a RawResponse; the
            // connection layer runs it through
            // `handle_outcome`. Direct callers get a plain
            // refusal, never a half-open stream.
            HandleOutcome::Liveness(_) => RawResponse {
                status: 503,
                reason: "Service Unavailable".to_string(),
                content_type: "text/plain; charset=utf-8".to_string(),
                body: b"liveness stream unavailable through this entry point\n".to_vec(),
                headers: vec![("X-Content-Type-Options".to_string(), "nosniff".to_string())],
            },
        }
    }

    /// Handle one request, streaming included: the
    /// connection layer's entry point.
    pub fn handle_outcome(
        &mut self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
    ) -> HandleOutcome {
        let now = Instant::now();
        match self.handle_at(request, remote, now) {
            HandleOutcome::Liveness(plan) => HandleOutcome::Liveness(plan),
            HandleOutcome::Response(response) => {
                let response =
                    response.with_header("X-Content-Type-Options", "nosniff".to_string());
                let response = if self.auth_enabled() {
                    // Versioned static assets carry their own
                    // cache policy; everything else is
                    // no-store under password auth.
                    let response = if response
                        .headers
                        .iter()
                        .any(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
                    {
                        response
                    } else {
                        response.with_header("Cache-Control", "no-store".to_string())
                    };
                    response.with_header("Referrer-Policy", "no-referrer".to_string())
                } else {
                    response
                };
                HandleOutcome::Response(response)
            }
        }
    }

    fn handle_at(
        &mut self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
        now: Instant,
    ) -> HandleOutcome {
        let was_head = request.method == "HEAD";
        // HEAD is GET without a body; the connection layer
        // strips the body and keeps the GET Content-Length.
        let head_request;
        let request = if request.method == "HEAD" {
            head_request = HttpRequest {
                method: "GET".to_string(),
                ..request.clone()
            };
            &head_request
        } else {
            request
        };
        match request.path.as_str() {
            "/login" | "/login/basic" => {
                return HandleOutcome::Response(self.login(request, remote, now));
            }
            "/logout" => return HandleOutcome::Response(self.logout(request, remote, now)),
            _ => {}
        }
        let caller = match self.authenticate(request, remote, now) {
            Ok(caller) => caller,
            Err(response) => return HandleOutcome::Response(response),
        };
        // Static script assets, htmx fragments and the
        // liveness stream sit behind the same auth as the
        // pages; none of them proxies or mutates.
        match request.path.as_str() {
            "/assets/htmx.min.js" | "/assets/islands.js" => {
                return HandleOutcome::Response(self.asset(request));
            }
            "/events/liveness" => {
                if request.method != "GET" || was_head {
                    return HandleOutcome::Response(RawResponse::from_response(
                        &Response::method_not_allowed_with(
                            false,
                            "GET",
                            "method not allowed, use GET",
                        ),
                    ));
                }
                let session_id = if matches!(caller, Caller::Session { .. }) {
                    auth::cookie_value(request.cookie.as_deref(), auth::SESSION_COOKIE).flatten()
                } else {
                    None
                };
                return HandleOutcome::Liveness(Box::new(LivenessPlan {
                    daemon: self.daemon.clone(),
                    daemon_token: self.daemon_token.clone(),
                    request: request.clone(),
                    remote,
                    session_id,
                }));
            }
            "/fragments/needs-you" | "/fragments/trust-strip" => {
                return HandleOutcome::Response(self.fragment(request, &caller, remote));
            }
            _ => {}
        }
        // The /scope page guards are read guards: a wrong
        // method falls through to the 405 with Allow below
        // instead of hearing a topology refusal fixing the
        // method cannot cure. HEAD already normalized to
        // GET above, so reads keep the guard.
        if request.path == "/scope"
            && request.method == "GET"
            && self.attested_loopback(&caller, request, remote)
            && self.daemon_token.is_none()
            && !freshcrab::api::is_loopback_peer(remote)
        {
            freshcrab::api::audit_scope_request("freshcrab-ui", Some(&request.path), remote, 403);
            return HandleOutcome::Response(RawResponse::from_response(
                &Response::forbidden_message(false, freshcrab::api::LOOPBACK_TOKEN_CONFIG_MESSAGE),
            ));
        }
        if request.path == "/scope"
            && request.method == "GET"
            && !self.attested_loopback(&caller, request, remote)
        {
            // No dead shell whose data fetch 403s: name the
            // topology rule on the page itself.
            freshcrab::api::audit_scope_request("freshcrab-ui", Some(&request.path), remote, 403);
            return HandleOutcome::Response(RawResponse::from_response(
                &Response::forbidden_message(false, freshcrab::api::LOOPBACK_ONLY_MESSAGE),
            ));
        }
        if is_api_target(Some(&request.path)) {
            return HandleOutcome::Response(self.proxy(request, remote, &caller));
        }
        if !matches!(
            freshcrab::api::route_class(&request.path),
            Some(
                freshcrab::api::RouteClass::PageRead | freshcrab::api::RouteClass::LoopbackOnlyRead
            )
        ) || request.path == "/api/scope"
        {
            return HandleOutcome::Response(RawResponse::from_response(
                &Response::not_found_route(false),
            ));
        }
        if request.method != "GET" {
            return HandleOutcome::Response(RawResponse::from_response(
                &Response::method_not_allowed(false),
            ));
        }
        let mut target = "/api/state".to_owned();
        if request.path == "/activity" {
            target.push_str("?include=activity");
            // Forward the parsed query's effective values, one
            // pair per key: the daemon refuses duplicate query
            // keys, so forwarding duplicates verbatim would
            // fail the page instead of rendering the range the
            // parser effectively chose.
            for (key, value) in ActivityQuery::from_query(&request.query).to_query_pairs() {
                target.push_str(&format!("&{key}={}", encode_query_value(&value)));
            }
        }
        let response = match fetch_state_at(&self.daemon, &target, self.daemon_token.as_deref()) {
            Ok(state) => {
                self.store_state(&target, &state);
                RawResponse::from_response(&self.render(request, &state, None, &caller, remote))
            }
            // A version mismatch is never the stale cache: the
            // daemon answered, with a shape this build does not
            // understand, so the named 503 is the answer even
            // when a previous load cached state.
            Err(error @ StateError::VersionMismatch { .. }) => {
                let last = self.last_snapshot_at();
                RawResponse::from_response(&unreachable_page(&self.daemon, &error, last))
            }
            Err(error) => match self.stale_state(&request.path, &target) {
                Some(state) => {
                    let banner = format!(
                        "<p><mark>Warning</mark> Daemon unreachable at {} ({}) — showing the stale last known state, snapshot at {}.</p>\n",
                        escape_html(&self.daemon.display()),
                        escape_html(&error.to_string()),
                        state.snapshot.snapshot_at
                    );
                    RawResponse::from_response(&self.render(
                        request,
                        state,
                        Some(&banner),
                        &caller,
                        remote,
                    ))
                }
                None => RawResponse::from_response(&unreachable_page(&self.daemon, &error, None)),
            },
        };
        HandleOutcome::Response(self.inject_session_chrome(
            response,
            &caller,
            request.cookie.as_deref(),
        ))
    }

    /// One static script asset: the vendored htmx file or
    /// the vanilla islands. A versioned URL (the `v` query
    /// the page markup carries) caches immutably; an
    /// unversioned or stale-version request still serves
    /// the current file, uncached, so it can never pin a
    /// browser to an old island.
    fn asset(&self, request: &HttpRequest) -> RawResponse {
        if request.method != "GET" {
            return RawResponse::from_response(&Response::method_not_allowed(false));
        }
        let (body, version) = if request.path == "/assets/htmx.min.js" {
            (webui::HTMX_JS, webui::HTMX_VERSION.to_string())
        } else {
            (webui::ISLANDS_JS, webui::islands_version())
        };
        let versioned = query_value(request, "v") == Some(version.as_str());
        RawResponse {
            status: 200,
            reason: "OK".to_string(),
            content_type: "text/javascript; charset=utf-8".to_string(),
            body: body.as_bytes().to_vec(),
            headers: vec![
                (
                    "Cache-Control".to_string(),
                    if versioned {
                        "private, max-age=31536000, immutable".to_string()
                    } else {
                        "no-store".to_string()
                    },
                ),
                (
                    "Content-Security-Policy".to_string(),
                    "default-src 'none'; sandbox".to_string(),
                ),
            ],
        }
    }

    /// One htmx fragment from a fresh state fetch, the
    /// stale cache when the daemon is unreachable, or a
    /// plain 503 htmx does not swap (the page keeps its
    /// last fragment) when neither stands. No session
    /// chrome and no stale banner ride a fragment: it is
    /// markup for one element, not a document.
    fn fragment(
        &mut self,
        request: &HttpRequest,
        caller: &Caller,
        remote: Option<SocketAddr>,
    ) -> RawResponse {
        if request.method != "GET" {
            return RawResponse::from_response(&Response::method_not_allowed(false));
        }
        let unavailable = || RawResponse {
            status: 503,
            reason: "Service Unavailable".to_string(),
            content_type: "text/plain; charset=utf-8".to_string(),
            body: b"fragment unavailable\n".to_vec(),
            headers: Vec::new(),
        };
        match fetch_state_at(&self.daemon, "/api/state", self.daemon_token.as_deref()) {
            Ok(state) => {
                // Plain slot only: a fragment refresh must
                // not downgrade the activity cache.
                self.store_state("/api/state", &state);
                RawResponse::from_response(&self.render(request, &state, None, caller, remote))
            }
            Err(StateError::VersionMismatch { .. }) => unavailable(),
            Err(_) => match self.stale_state(&request.path, "/api/state") {
                Some(state) => {
                    RawResponse::from_response(&self.render(request, state, None, caller, remote))
                }
                None => unavailable(),
            },
        }
    }

    /// The auth guard for every route but login/logout. With
    /// no password configured a presented `Authorization`
    /// header fails closed — the browser bearer-token flow is
    /// gone, the token lives server-side — and the loopback
    /// rules downstream decide. With a password, a live
    /// session cookie or a valid Basic header is required
    /// from every non-loopback peer (a loopback caller needs
    /// no password); anything else is a login redirect for
    /// page reads and 401 for the API. A live session takes
    /// precedence over any `Authorization` header the
    /// request also carries: cached browser Basic is ambient
    /// and may be stale, so the header is ignored — never
    /// verified, never counted toward lockout — and the
    /// session CSRF rules still decide mutations. Without a
    /// live session the header decides: Basic is verified,
    /// anything else records a failure. Logout applies the
    /// same precedence.
    fn authenticate(
        &mut self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
        now: Instant,
    ) -> Result<Caller, RawResponse> {
        let loopback_caller = self.loopback_caller(request, remote);
        let Some(auth) = self.auth.as_mut() else {
            if request.authorization.is_some() {
                // Static outcome + peer only: nothing the
                // caller presented (method, path, credential)
                // rides an audit line.
                freshcrab::api::audit_log(format!(
                    "freshcrab-ui: refused presented credential, no UI password configured, from {}",
                    remote
                        .map(|addr| addr.to_string())
                        .unwrap_or_else(|| "unknown".into())
                ));
                // Loopback-only routes never accept a
                // credential; name that instead of the
                // topology rule, matching the daemon. The
                // shared route/credential decision names
                // every loopback-only route, the `/scope`
                // page included.
                if let Some(message) = freshcrab::api::loopback_only_refusal_message(
                    &request.path,
                    remote,
                    request.authorization.as_deref(),
                    false,
                    loopback_caller,
                ) {
                    return Err(RawResponse::from_response(&Response::forbidden_message(
                        true, message,
                    )));
                }
                return Err(RawResponse::from_response(&Response::forbidden(
                    is_api_target(Some(&request.path)),
                )));
            }
            return Ok(Caller::Anonymous);
        };
        // The host-loopback caller needs no password. The
        // parser attested peer + local Host + no forwarded
        // headers; a presented Authorization header is
        // ambient cached Basic here, neither verified nor
        // counted toward lockout.
        if loopback_caller {
            return Ok(Caller::Loopback);
        }
        if let Some(Some(session_id)) =
            auth::cookie_value(request.cookie.as_deref(), auth::SESSION_COOKIE)
            && let Some(csrf_token) = auth.session_csrf(&session_id, remote, now)
        {
            return Ok(Caller::Session { csrf_token });
        }
        if request.authorization.is_some() {
            return match auth::parse_basic(request.authorization.as_deref()) {
                Some((user, password)) => match auth.verify(&user, &password, remote, now) {
                    Ok(()) => Ok(Caller::Basic),
                    Err(VerifyError::Invalid) => Err(unauthenticated(request)),
                    Err(VerifyError::Locked(retry)) => Err(locked(request, retry)),
                },
                None => match auth.record_unparsable_credential(remote, now) {
                    Some(retry) => Err(locked(request, retry)),
                    None => Err(unauthenticated(request)),
                },
            };
        }
        Err(unauthenticated(request))
    }

    /// `/login` and `/login/basic`: the unauthenticated
    /// sign-in routes, and only when a password is
    /// configured (else 404, the loopback dashboard has no
    /// login). A form submission or a POSTed Basic header is
    /// exchanged for a session cookie. GET never exchanges:
    /// cached browser Basic credentials are ambient, so a
    /// cross-site subresource riding them must not mint a
    /// session (or burn an argon2 verify) — GET serves the
    /// form or the Basic prompt page, and the exchange is
    /// the POST both forms submit. The parser additionally
    /// refuses cross-site POSTs to these routes.
    fn login(
        &mut self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
        now: Instant,
    ) -> RawResponse {
        if self.auth.is_none() {
            return RawResponse::from_response(&Response::not_found_route(false));
        }
        if self.loopback_caller(request, remote)
            && matches!(request.method.as_str(), "GET" | "HEAD" | "POST")
        {
            return RawResponse::redirect("/");
        }
        let secure = auth::forwarded_https(request.forwarded_proto.as_deref());
        match (request.path.as_str(), request.method.as_str()) {
            ("/login", "GET") => {
                // Already signed in: no second login form.
                if self.session_caller(request, remote, now).is_some() {
                    return RawResponse::redirect("/");
                }
                let next = safe_next(query_value(request, "next"));
                self.login_form(&next, None, secure, remote)
            }
            ("/login/basic", "GET") => {
                if self.session_caller(request, remote, now).is_some() {
                    return RawResponse::redirect("/");
                }
                basic_login_page()
            }
            ("/login/basic", "POST") => self.basic_exchange(request, remote, now, secure),
            ("/login", "POST") => self.login_submit(request, remote, now, secure),
            _ => RawResponse::from_response(&Response::method_not_allowed_with(
                false,
                "GET, HEAD, POST",
                "method not allowed, use GET or POST",
            )),
        }
    }

    fn session_caller(
        &mut self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
        now: Instant,
    ) -> Option<Caller> {
        let auth = self.auth.as_mut()?;
        let session_id = auth::cookie_value(request.cookie.as_deref(), auth::SESSION_COOKIE)??;
        // Prefix-bound like authenticate: a session minted
        // on another network does not bounce /login to the
        // dashboard, it gets the sign-in form.
        auth.session_csrf(&session_id, remote, now)
            .map(|csrf_token| Caller::Session { csrf_token })
    }

    /// Exchange a POSTed Basic header for a session. A
    /// missing or invalid header answers 401 with
    /// `WWW-Authenticate`; the browser prompts and retries
    /// the POST with the credential.
    fn basic_exchange(
        &mut self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
        now: Instant,
        secure: bool,
    ) -> RawResponse {
        let auth = self.auth.as_mut().expect("login checked auth");
        let verified = match auth::parse_basic(request.authorization.as_deref()) {
            Some((user, password)) => auth.verify(&user, &password, remote, now),
            None if request.authorization.is_none() => {
                // No credential yet: challenge, not a failure.
                return basic_challenge();
            }
            None => match auth.record_unparsable_credential(remote, now) {
                Some(retry) => Err(VerifyError::Locked(retry)),
                None => Err(VerifyError::Invalid),
            },
        };
        match verified {
            Ok(()) => self.start_session(request, remote, now, secure, "/", None),
            Err(VerifyError::Locked(retry)) => locked(request, retry),
            Err(VerifyError::Invalid) => basic_challenge(),
        }
    }

    fn login_submit(
        &mut self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
        now: Instant,
        secure: bool,
    ) -> RawResponse {
        let Some(fields) = parse_login_form(request) else {
            // A form the parser cannot read (wrong content
            // type, duplicated or unknown fields) is a
            // browser-shape failure, not a credential
            // failure: answer a fresh sign-in form with
            // guidance instead of a bare bad-request dead
            // end. No session is minted and the password
            // is not checked.
            freshcrab::api::audit_log(format!(
                "freshcrab-ui: login form unreadable from {} (fields: {})",
                remote
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                login_field_names(request)
            ));
            return self
                .login_form("/", Some("That sign-in submission could not be read. Open this page over the same scheme and address you sign in from, then try again."), secure, remote)
                .with_status(400, "Bad Request");
        };
        let next = safe_next(fields.next.as_deref());
        // CSRF: the form field and the cookie must agree,
        // and the token must carry this process's signature
        // inside its lifetime (stateless double-submit).
        let cookie_token =
            auth::cookie_value(request.cookie.as_deref(), auth::LOGIN_CSRF_COOKIE).flatten();
        let auth = self.auth.as_mut().expect("login checked auth");
        let csrf_ok = cookie_token.as_deref().is_some_and(|cookie| {
            freshcrab::constant_time_eq(cookie.as_bytes(), fields.csrf_token.as_bytes())
        }) && auth.verify_login_csrf(&fields.csrf_token, SystemTime::now());
        if !csrf_ok {
            // Not a credential failure: the form token is
            // stale (30-minute lifetime, or a restart since
            // issuance) or forged. Say so, with a fresh form
            // to retry from, instead of blaming the password;
            // the password is not checked either way.
            freshcrab::api::audit_log(auth::auth_audit_line(
                remote,
                "login refused (CSRF token mismatch)",
            ));
            return self
                .login_form(
                    &next,
                    Some("This sign-in form has expired or is invalid. Please try again."),
                    secure,
                    remote,
                )
                .with_status(403, "Forbidden");
        }
        match auth.verify(&fields.username, fields.password.as_bytes(), remote, now) {
            Ok(()) => self.start_session(
                request,
                remote,
                now,
                secure,
                &next,
                Some(&fields.csrf_token),
            ),
            Err(VerifyError::Locked(retry)) => locked(request, retry),
            Err(VerifyError::Invalid) => self
                .login_form(&next, Some("Invalid username or password."), secure, remote)
                .with_status(401, "Unauthorized"),
        }
    }

    /// Mint a session, invalidating every session id the
    /// request already carried — a duplicated session
    /// cookie ends both ids (fixation) — and redirect with
    /// the session cookie set and the login CSRF cookie
    /// cleared.
    fn start_session(
        &mut self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
        now: Instant,
        secure: bool,
        next: &str,
        login_csrf: Option<&str>,
    ) -> RawResponse {
        let auth = self.auth.as_mut().expect("login checked auth");
        for old in auth::cookie_values(request.cookie.as_deref(), auth::SESSION_COOKIE) {
            auth.invalidate_session(&old);
        }
        match auth.create_session(remote, now) {
            Ok((session_id, _csrf)) => {
                if let Some(token) = login_csrf {
                    auth.consume_login_csrf(token, SystemTime::now());
                }
                freshcrab::api::audit_log_success(auth::auth_audit_line(remote, "login success"));
                RawResponse::redirect(next)
                    .with_header("Set-Cookie", auth::session_cookie(&session_id, secure))
                    .with_header("Set-Cookie", auth::clear_login_csrf_cookie(secure))
            }
            Err(e) => {
                // Not a successful sign-in (session limit or
                // randomness failure): the login CSRF token
                // stays live so the same form can retry, and
                // only a minted session consumes it.
                freshcrab::api::audit_log(format!(
                    "{}: {e}",
                    auth::auth_audit_line(remote, "login success, session refused")
                ));
                RawResponse::from_response(&Response::service_unavailable(
                    false,
                    "cannot create session",
                ))
            }
        }
    }

    fn login_form(
        &mut self,
        next: &str,
        error: Option<&str>,
        secure: bool,
        remote: Option<SocketAddr>,
    ) -> RawResponse {
        let auth = self.auth.as_mut().expect("login checked auth");
        let csrf_token = match auth.issue_login_csrf(SystemTime::now()) {
            Ok(token) => token,
            Err(e) => {
                freshcrab::api::audit_detail(format!("cannot issue login CSRF token: {e}"));
                return RawResponse::from_response(&Response::service_unavailable(
                    false,
                    "cannot issue login form",
                ));
            }
        };
        let error_html = error
            .map(|error| format!("<p role=\"alert\">{}</p>\n", escape_html(error)))
            .unwrap_or_default();
        // Plain HTTP off loopback: the password and session
        // are sniffable; say so on the form itself.
        let tls_warning = if !secure && !freshcrab::api::is_loopback_peer(remote) {
            "<p role=\"alert\">This connection is not encrypted: the password and session \
             can be read on the network. Use a TLS reverse proxy.</p>\n"
        } else {
            ""
        };
        let head = sign_in_head();
        let skip = freshcrab::api::theme::SKIP_LINK;
        let body = format!(
            "{head}\
             <body>{skip}<main id=\"main\" tabindex=\"-1\"><h1>freshcrab</h1>\n{error_html}{tls_warning}\
             <form method=\"post\" action=\"/login\">\n\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_token}\">\n\
             <input type=\"hidden\" name=\"next\" value=\"{}\">\n\
             <label>Username <input type=\"text\" name=\"username\" autocomplete=\"username\" required></label>\n\
             <label>Password <input type=\"password\" name=\"password\" \
             autocomplete=\"current-password\" required></label>\n\
             <button type=\"submit\">Sign in</button>\n</form>\n\
             <p><a href=\"/login/basic\">Use the browser Basic sign-in prompt</a></p>\n\
             </main></body></html>\n",
            escape_html(next)
        );
        RawResponse::html(200, "OK", body)
            .with_header("Set-Cookie", auth::login_csrf_cookie(&csrf_token, secure))
    }

    /// Fresh sign-in form for a malformed sign-in
    /// request refused at parse time, when the target is
    /// a login route and password auth is configured.
    /// None keeps the generic bad-request answer for
    /// every other route. The CSRF cookie is not marked
    /// Secure: the refusal may itself be a scheme
    /// mismatch, and the retry must be able to carry
    /// the cookie back over the scheme the operator
    /// actually used; a successful sign-in re-pins the
    /// session cookie from the forwarded proto.
    pub fn login_bad_request(
        &mut self,
        target: Option<&str>,
        remote: Option<SocketAddr>,
    ) -> Option<RawResponse> {
        self.auth.as_ref()?;
        let path = target?.split('?').next()?;
        if !matches!(path, "/login" | "/login/basic") {
            return None;
        }
        // The auth response headers handle() adds to every
        // parsed request: this path bypasses handle(), and
        // the form carries a live login-CSRF token.
        freshcrab::api::audit_log(format!(
            "freshcrab-ui: login request refused at parse from {} (target {})",
            remote
                .map(|a| a.to_string())
                .unwrap_or_else(|| "unknown".into()),
            sanitize_for_log(path)
        ));
        Some(
            self.login_form("/", Some("That sign-in submission could not be read. Open this page over the same scheme and address you sign in from, then try again."), false, remote)
                .with_status(400, "Bad Request")
                .with_header("Cache-Control", "no-store".to_string())
                .with_header("Referrer-Policy", "no-referrer".to_string()),
        )
    }

    /// `POST /logout`: invalidate the session server-side
    /// (both ids when the session cookie is duplicated) and
    /// clear the cookie, but only on proof of intent: a
    /// live session with its CSRF token (form field or
    /// header), or a valid Basic header with no live
    /// session. Anything else — no cookie, an unknown
    /// session, the cross-site form POST whose
    /// SameSite=Strict cookie was withheld — is a no-op
    /// redirect that clears nothing, so it cannot log the
    /// operator out. `GET` is 405 so a cross-site image
    /// cannot either. The parser additionally refuses
    /// cross-site POSTs here.
    fn logout(
        &mut self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
        now: Instant,
    ) -> RawResponse {
        if self.auth.is_none() {
            return RawResponse::from_response(&Response::not_found_route(false));
        }
        if request.method != "POST" {
            return RawResponse::from_response(&Response::method_not_allowed_post(false));
        }
        // The loopback caller stays signed in by topology,
        // but a presented live session still ends here on
        // proof of intent, so it cannot be replayed remotely
        // until expiry.
        let loopback = self.loopback_caller(request, remote);
        let secure = auth::forwarded_https(request.forwarded_proto.as_deref());
        // Every presented session id: a duplicated session
        // cookie ends both ids, on either proof of intent.
        let session_ids = auth::cookie_values(request.cookie.as_deref(), auth::SESSION_COOKIE);
        if !session_ids.is_empty() {
            let presented = request
                .csrf_token
                .clone()
                .or_else(|| form_field(request, "csrf_token"));
            let auth = self.auth.as_mut().expect("logout checked auth");
            let csrf_ok = presented.as_deref().is_some_and(|presented| {
                session_ids.iter().any(|session_id| {
                    // Prefix-bound, except the attested
                    // loopback caller, which may end a
                    // remotely minted session on CSRF proof.
                    let csrf = if loopback {
                        auth.session_csrf_for_loopback(session_id, now)
                    } else {
                        auth.session_csrf(session_id, remote, now)
                    };
                    csrf.is_some_and(|csrf_token| {
                        freshcrab::constant_time_eq(presented.as_bytes(), csrf_token.as_bytes())
                    })
                }) || (loopback
                    && auth::cookie_value(request.cookie.as_deref(), auth::LOOPBACK_CSRF_COOKIE)
                        .flatten()
                        .is_some_and(|cookie| {
                            freshcrab::constant_time_eq(presented.as_bytes(), cookie.as_bytes())
                                && auth.verify_loopback_csrf(presented, SystemTime::now())
                        }))
            });
            if csrf_ok {
                for session_id in &session_ids {
                    auth.invalidate_session(session_id);
                }
                freshcrab::api::audit_log_success(auth::auth_audit_line(remote, "logout"));
                return RawResponse::redirect(if loopback { "/" } else { "/login" })
                    .with_header("Set-Cookie", auth::clear_session_cookie(secure));
            }
            // A live session with no matching CSRF token
            // refuses here and never falls through to Basic:
            // the session takes precedence, as on guarded
            // routes.
            if session_ids.iter().any(|session_id| {
                if loopback {
                    auth.session_csrf_for_loopback(session_id, now)
                } else {
                    auth.session_csrf(session_id, remote, now)
                }
                .is_some()
            }) {
                // Stale form (page rendered before a
                // restart or session rotation): not a bare
                // forbidden dead end. Back to the dashboard,
                // whose fresh page carries the current CSRF
                // token; the session stays live, nothing is
                // cleared on an unproven intent.
                return RawResponse::redirect("/");
            }
        }
        if loopback {
            return RawResponse::redirect("/");
        }
        // Origin: null reaches logout only on a CSRF proof
        // (the session arm above). A Basic logout carries
        // no CSRF token, so a null origin — a sandboxed
        // cross-site form riding cached Basic — refuses
        // here instead of clearing the session.
        if request.origin_null {
            return RawResponse::redirect("/");
        }
        if request.authorization.is_some() {
            let auth = self.auth.as_mut().expect("logout checked auth");
            let verified = match auth::parse_basic(request.authorization.as_deref()) {
                Some((user, password)) => auth.verify(&user, &password, remote, now),
                None => match auth.record_unparsable_credential(remote, now) {
                    Some(retry) => Err(VerifyError::Locked(retry)),
                    None => Err(VerifyError::Invalid),
                },
            };
            return match verified {
                Ok(()) => {
                    for session_id in &session_ids {
                        auth.invalidate_session(session_id);
                    }
                    freshcrab::api::audit_log_success(auth::auth_audit_line(remote, "logout"));
                    RawResponse::redirect("/login")
                        .with_header("Set-Cookie", auth::clear_session_cookie(secure))
                }
                Err(VerifyError::Locked(retry)) => locked(request, retry),
                Err(VerifyError::Invalid) => unauthenticated(request),
            };
        }
        RawResponse::redirect("/login")
    }

    /// Add the CSRF meta tag (and, for a session caller,
    /// the logout form) to an HTML page, at the shared
    /// layer so every page — dashboard, item, scope, stale
    /// banner, unreachable — carries it. The mutation
    /// scripts read the meta tag and send `X-CSRF-Token`.
    /// The loopback caller gets a signed double-submit
    /// token in the meta tag and its cookie, reusing a
    /// still-valid presented one; there is no session to
    /// log out of.
    fn inject_session_chrome(
        &mut self,
        mut response: RawResponse,
        caller: &Caller,
        cookie: Option<&str>,
    ) -> RawResponse {
        if !response.content_type.starts_with("text/html")
            || !response.body.windows(5).any(|window| window == b"<html")
        {
            // Fragments are markup for one element, not a
            // document: no CSRF meta or logout form rides
            // a swap.
            return response;
        }
        let (csrf_token, logout_form) = match caller {
            Caller::Session { csrf_token } => (csrf_token.clone(), true),
            Caller::Loopback => {
                let Some(auth) = self.auth.as_mut() else {
                    return response;
                };
                // Reuse a still-valid presented token so a
                // second tab does not invalidate the first
                // tab's meta token.
                // Attested loopback chrome: the explicit
                // prefix exception, only to show the logout
                // form for a remotely minted session.
                let live_session = auth::cookie_values(cookie, auth::SESSION_COOKIE)
                    .iter()
                    .any(|id| auth.session_csrf_for_loopback(id, Instant::now()).is_some());
                if let Some(Some(presented)) =
                    auth::cookie_value(cookie, auth::LOOPBACK_CSRF_COOKIE)
                    && auth.verify_loopback_csrf(&presented, SystemTime::now())
                {
                    (presented, live_session)
                } else {
                    match auth.issue_loopback_csrf(SystemTime::now()) {
                        Ok(token) => (token, live_session),
                        Err(e) => {
                            freshcrab::api::audit_detail(format!(
                                "cannot issue loopback CSRF token: {e}"
                            ));
                            return response;
                        }
                    }
                }
            }
            _ => return response,
        };
        let mut body = String::from_utf8_lossy(&response.body).into_owned();
        let meta = format!(
            "<meta name=\"csrf-token\" content=\"{csrf_token}\">
"
        );
        let at = ["<head", "<html"]
            .iter()
            .find_map(|tag| {
                body.find(tag)
                    .and_then(|pos| body[pos..].find('>').map(|end| pos + end + 1))
            })
            .unwrap_or(0);
        body.insert_str(at, &meta);
        if logout_form {
            let logout = format!(
                "<form method=\"post\" action=\"/logout\" aria-label=\"Sign out\">\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_token}\">\
                 <button type=\"submit\">Log out</button></form>
"
            );
            match body.rfind("</body>").or_else(|| body.rfind("</html>")) {
                Some(pos) => body.insert_str(pos, &logout),
                None => body.push_str(&logout),
            }
        }
        response.body = body.into_bytes();
        if matches!(caller, Caller::Loopback) {
            response = response.with_header("Set-Cookie", auth::loopback_csrf_cookie(&csrf_token));
        }
        response
    }

    fn render(
        &self,
        request: &HttpRequest,
        state: &StateDto,
        stale_banner: Option<&str>,
        caller: &Caller,
        remote: Option<SocketAddr>,
    ) -> Response {
        let (worker_log, entry_view) = if request.path == "/item" && stale_banner.is_none() {
            (
                self.item_worker_log(request, state),
                self.item_entry_view(request, state),
            )
        } else {
            (None, None)
        };
        let mut response = webui::route_html(
            request,
            state,
            worker_log.as_ref(),
            entry_view.as_ref(),
            self.attested_loopback(caller, request, remote),
        );
        if let Some(banner) = stale_banner {
            // Every render carries the banner, including the
            // 404/400 item pages: a stale page must never
            // read as live.
            let at = ["<main", "<body"]
                .iter()
                .find_map(|tag| {
                    response
                        .body
                        .find(tag)
                        .and_then(|pos| response.body[pos..].find('>').map(|end| pos + end + 1))
                })
                .unwrap_or(0);
            response.body.insert_str(at, banner);
        }
        response
    }

    fn item_entry_view(&self, request: &HttpRequest, state: &StateDto) -> Option<EntryViewDto> {
        let entry = self.item_entry(request, state)?;
        fetch_entry_view(
            &self.daemon,
            &entry.package,
            &entry.instance,
            &entry.created_at,
            self.daemon_token.as_deref(),
        )
    }

    fn item_entry<'a>(
        &self,
        request: &HttpRequest,
        state: &'a StateDto,
    ) -> Option<&'a freshcrab::queue::QueueEntry> {
        let get = |key: &str| {
            request
                .query
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
        };
        if get("kind") != Some("updater") {
            return None;
        }
        let package = get("package")?;
        let instance = get("instance");
        let mut rows = state.snapshot.entries.iter().filter(|entry| {
            entry.package == package && instance.is_none_or(|pin| entry.instance == pin)
        });
        let row = rows.next()?;
        rows.next().is_none().then_some(row)
    }

    fn item_worker_log(&self, request: &HttpRequest, state: &StateDto) -> Option<WorkerLogPageDto> {
        let entry = self.item_entry(request, state)?;
        fetch_worker_log(
            &self.daemon,
            &entry.package,
            &entry.instance,
            &entry.created_at,
            self.daemon_token.as_deref(),
        )
    }

    /// The server-side token is forwarded only to a daemon
    /// that advertises token validation. An older daemon
    /// ignores `Authorization` and trusts this process as
    /// its loopback peer; a current daemon with no token
    /// configured refuses any presented token. Either way a
    /// token configured here but not there is a
    /// misconfiguration that fails closed at this edge
    /// instead of silently mutating under loopback trust,
    /// named by route class. A state that cannot be read
    /// at all is the usual daemon-unreachable 503. `None`
    /// means the token may ride; the one check both the
    /// mutation arm and the loopback-attestation arm share.
    fn token_advertised_refusal(&self, loopback_only: bool) -> Option<RawResponse> {
        self.daemon_token.as_ref()?;
        match fetch_state_token(&self.daemon, self.daemon_token.as_deref()) {
            Ok(state) if state.mutation_token_configured => None,
            Ok(_) => Some(RawResponse::from_response(&Response::forbidden_message(
                true,
                if loopback_only {
                    freshcrab::api::LOOPBACK_TOKEN_CONFIG_MESSAGE
                } else {
                    freshcrab::api::MUTATION_TOKEN_CONFIG_MESSAGE
                },
            ))),
            // The capability read presents the token: a 403
            // is the daemon refusing that token on reads,
            // which is the same mismatch named above, not an
            // unreachable daemon.
            Err(StateError::Unreachable(message)) if message.contains("answered 403") => {
                Some(RawResponse::from_response(&Response::forbidden_message(
                    true,
                    if loopback_only {
                        freshcrab::api::LOOPBACK_TOKEN_CONFIG_MESSAGE
                    } else {
                        freshcrab::api::MUTATION_TOKEN_CONFIG_MESSAGE
                    },
                )))
            }
            Err(error) => Some(RawResponse::from_response(&Response::service_unavailable(
                true,
                &format!("daemon unreachable: {error}"),
            ))),
        }
    }

    fn proxy(
        &self,
        request: &HttpRequest,
        remote: Option<SocketAddr>,
        caller: &Caller,
    ) -> RawResponse {
        let scope = matches!(
            request.path.as_str(),
            "/api/scope" | "/api/scope/preview" | "/api/scope/apply"
        );
        // Loopback-only routes gate at this edge for every
        // method, not only POST: forwarding a wrong-method
        // request would let the daemon see this process as
        // its loopback peer and answer method advice for a
        // refusal fixing the method cannot cure. Scope is
        // loopback-caller-only for reads too, even for an
        // authenticated caller: the password widens who may
        // read and decide, not who may rewrite scope. The
        // auth guard already consumed any presented
        // credential (verified Basic, a stale header ignored
        // beside a live session, or a no-password refusal
        // naming the credential), so only the topology
        // refusal remains to name here.
        let loopback_only_path = freshcrab::api::is_loopback_only_route(&request.path);
        // A raw loopback peer is not enough: a signed-in
        // remote caller arriving through a same-host proxy
        // presents a loopback peer with forwarded/public
        // shape, and the password does not widen scope.
        // Only the validated loopback caller, or the
        // no-password anonymous loopback peer, attests.
        let attested = self.attested_loopback(caller, request, remote);
        if loopback_only_path
            && let Some(refusal) = Response::loopback_only_refusal(
                attested.then_some(remote).flatten(),
                None,
                attested,
            )
        {
            if scope {
                freshcrab::api::audit_scope_request(
                    "freshcrab-ui",
                    Some(&request.path),
                    remote,
                    403,
                );
            } else {
                let remote_str = remote
                    .map(|addr| addr.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                freshcrab::api::audit_log(format!(
                    "freshcrab-ui: refused mutation {} from {remote_str} (mutation not authorized)",
                    sanitize_for_log(&request.path)
                ));
            }
            return RawResponse::from_response(&refusal);
        }
        if loopback_only_path && attested {
            let allowed = if request.path == "/api/scope" {
                matches!(request.method.as_str(), "GET" | "HEAD")
            } else {
                request.method == "POST"
            };
            if !allowed {
                freshcrab::api::audit_scope_request(
                    "freshcrab-ui",
                    Some(&request.path),
                    remote,
                    405,
                );
                return RawResponse::from_response(&if request.path == "/api/scope" {
                    Response::method_not_allowed(true)
                } else {
                    Response::method_not_allowed_post(true)
                });
            }
            if self.daemon_token.is_none() && !freshcrab::api::is_loopback_peer(remote) {
                freshcrab::api::audit_scope_request(
                    "freshcrab-ui",
                    Some(&request.path),
                    remote,
                    403,
                );
                return RawResponse::from_response(&Response::forbidden_message(
                    true,
                    freshcrab::api::LOOPBACK_TOKEN_CONFIG_MESSAGE,
                ));
            }
        }
        let mutation = request.method == "POST" && freshcrab::api::is_mutation_path(&request.path);
        let loopback_only = freshcrab::api::is_loopback_only_mutation_path(&request.path);
        if mutation {
            let remote_str = remote
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            // Session mutations require the session CSRF
            // token; the cookie is ambient, so a cross-site
            // form must not ride it. Basic needs no CSRF
            // token: the parser's origin gate refuses
            // cross-site mutation POSTs, so cached Basic
            // credentials cannot be ridden either. The
            // no-password loopback path keeps its origin and
            // JSON gates.
            let csrf_ok = match caller {
                Caller::Session { csrf_token } => {
                    request.csrf_token.as_deref().is_some_and(|presented| {
                        freshcrab::constant_time_eq(presented.as_bytes(), csrf_token.as_bytes())
                    })
                }
                // Loopback mutations prove intent with the
                // signed double-submit token: header and
                // cookie agree and the signature verifies.
                Caller::Loopback => {
                    let cookie_token =
                        auth::cookie_value(request.cookie.as_deref(), auth::LOOPBACK_CSRF_COOKIE)
                            .flatten();
                    match (request.csrf_token.as_deref(), cookie_token.as_deref()) {
                        (Some(presented), Some(cookie)) => {
                            freshcrab::constant_time_eq(presented.as_bytes(), cookie.as_bytes())
                                && self.auth.as_ref().is_some_and(|auth| {
                                    auth.verify_loopback_csrf(presented, SystemTime::now())
                                })
                        }
                        _ => false,
                    }
                }
                _ => true,
            };
            if request.origin_null && !matches!(caller, Caller::Session { .. } | Caller::Loopback) {
                freshcrab::api::audit_log(format!(
                    "freshcrab-ui: refused mutation {} from {remote_str} (Origin null without a verifiable CSRF proof)",
                    sanitize_for_log(&request.path)
                ));
                return RawResponse::from_response(&Response::forbidden(true));
            }
            if matches!(caller, Caller::Session { .. } | Caller::Loopback) && !csrf_ok {
                freshcrab::api::audit_log(format!(
                    "freshcrab-ui: refused mutation {} from {remote_str} (CSRF token missing or forged)",
                    sanitize_for_log(&request.path)
                ));
                return RawResponse::from_response(&Response::forbidden(true));
            }
            // Update-check, worker-control, scope and the
            // releaser mode switch stay
            // loopback-caller-only at this edge even when
            // authenticated. Priority/decide/review-decide
            // take an authenticated caller from any peer, or
            // the attested loopback caller when no password
            // is configured. A raw loopback peer with
            // forwarded shape is a same-host proxy client.
            // A loopback-only refusal names the topology, as
            // on the scope read above; the credential arm is
            // the auth guard's, already decided.
            let edge_authorized = if loopback_only {
                attested
            } else {
                match caller {
                    Caller::Session { .. } | Caller::Basic | Caller::Loopback => true,
                    Caller::Anonymous => attested,
                }
            };
            if !edge_authorized {
                freshcrab::api::audit_log(format!(
                    "freshcrab-ui: refused mutation {} from {remote_str} (mutation not authorized)",
                    sanitize_for_log(&request.path)
                ));
                if loopback_only
                    && let Some(refusal) = Response::loopback_only_refusal(
                        attested.then_some(remote).flatten(),
                        None,
                        attested,
                    )
                {
                    return RawResponse::from_response(&refusal);
                }
                return RawResponse::from_response(&Response::forbidden(true));
            }
            if !is_json_content_type(request.content_type.as_deref()) {
                if scope {
                    freshcrab::api::audit_scope_request(
                        "freshcrab-ui",
                        Some(&request.path),
                        remote,
                        415,
                    );
                } else {
                    freshcrab::api::audit_log(format!(
                        "freshcrab-ui: refused mutation {} from {remote_str} (content type is not application/json)",
                        sanitize_for_log(&request.path)
                    ));
                }
                return RawResponse::from_response(&Response::unsupported_media_type(true));
            }
            if (!loopback_only || attested)
                && let Some(refusal) = self.token_advertised_refusal(loopback_only)
            {
                freshcrab::api::audit_log(format!(
                    "freshcrab-ui: refused mutation {} from {remote_str} (daemon token not advertised)",
                    sanitize_for_log(&request.path)
                ));
                return refusal;
            }
        }
        let target = request_target(request);
        // Authorized mutations carry the server-side token
        // onward, and so do loopback-only routes for the
        // validated loopback caller: the token plus the
        // route protocol header attest that caller to a
        // daemon whose bridge hop peer is not loopback. No
        // browser credential is ever forwarded.
        let attest_loopback = attested
            && (loopback_only || (scope && matches!(request.method.as_str(), "GET" | "HEAD")));
        if attest_loopback
            && !mutation
            && let Some(refusal) = self.token_advertised_refusal(true)
        {
            freshcrab::api::audit_scope_request(
                "freshcrab-ui",
                Some(&request.path),
                remote,
                refusal.status,
            );
            return refusal;
        }
        // API reads forward the token too: on the bridge
        // hop this process is not a loopback peer, and the
        // daemon requires the token for reads from such a
        // peer. No browser credential ever rides along.
        let api_read = matches!(
            freshcrab::api::route_class(&request.path),
            Some(freshcrab::api::RouteClass::ApiRead)
        );
        let authorization = ((mutation && !loopback_only) || attest_loopback || api_read)
            .then(|| {
                self.daemon_token
                    .as_ref()
                    .map(|token| format!("Bearer {token}"))
            })
            .flatten();
        match daemon_request(
            &self.daemon,
            &request.method,
            &target,
            request.content_type.as_deref(),
            &request.body,
            mutation || attest_loopback,
            authorization.as_deref(),
        ) {
            Ok(response) => response,
            Err(_) if scope => {
                freshcrab::api::audit_scope_request(
                    "freshcrab-ui",
                    Some(&request.path),
                    remote,
                    503,
                );
                let message = if mutation && request.path == "/api/scope/apply" {
                    "No valid daemon response. The config file may have been replaced."
                } else {
                    "No valid daemon response."
                };
                RawResponse::from_response(&Response::service_unavailable(true, message))
            }
            Err(e) => {
                freshcrab::api::audit_scope_request(
                    "freshcrab-ui",
                    Some(&request.path),
                    remote,
                    503,
                );
                RawResponse::from_response(&Response::service_unavailable(
                    true,
                    &format!("daemon unreachable: {e}"),
                ))
            }
        }
    }
}

/// The request target to proxy: the path plus the query pairs
/// re-encoded, which the daemon parses back to the same pairs.
fn request_target(request: &HttpRequest) -> String {
    if request.query.is_empty() {
        return request.path.clone();
    }
    let query = request
        .query
        .iter()
        .map(|(key, value)| format!("{}={}", encode_query_value(key), encode_query_value(value)))
        .collect::<Vec<_>>()
        .join("&");
    format!("{}?{query}", request.path)
}

/// The first value of query parameter `key`, if present.
fn query_value<'a>(request: &'a HttpRequest, key: &str) -> Option<&'a str> {
    request
        .query
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// A post-login redirect target: a local path only, never
/// protocol-relative, backslashed, or back to login/logout.
/// Anything else is the dashboard root.
fn safe_next(next: Option<&str>) -> String {
    let Some(next) = next else {
        return "/".to_string();
    };
    let path = next.split(['?', '#']).next().unwrap_or_default();
    if next.len() <= 512
        && next.starts_with('/')
        && !next.starts_with("//")
        && !next.contains('\\')
        && !next.chars().any(|c| c.is_control())
        && !matches!(path, "/login" | "/login/basic" | "/logout")
    {
        next.to_string()
    } else {
        "/".to_string()
    }
}

struct LoginForm {
    username: String,
    password: String,
    csrf_token: String,
    next: Option<String>,
}

/// Field names of an unreadable login form for the audit
/// line: known names verbatim, anything else counted as
/// unknown. Values never log.
fn login_field_names(request: &HttpRequest) -> String {
    let Some(fields) = form_fields(request) else {
        return format!(
            "unparsable body, content-type {}",
            sanitize_for_log(request.content_type.as_deref().unwrap_or("absent"))
        );
    };
    let total = fields.len();
    let mut names: Vec<String> = fields
        .iter()
        .take(16)
        .map(|(name, _)| {
            if matches!(
                name.as_str(),
                "username" | "password" | "csrf_token" | "next"
            ) {
                name.clone()
            } else {
                "unknown".to_string()
            }
        })
        .collect();
    if total > names.len() {
        names.push(format!("+{} more", total - names.len()));
    }
    names.join(",")
}

/// Parse the login form body strictly: form content type,
/// known fields only, each at most once, username/password/
/// CSRF present. Anything else is `None` (400), never a guess.
fn parse_login_form(request: &HttpRequest) -> Option<LoginForm> {
    let fields = form_fields(request)?;
    let mut form = LoginForm {
        username: String::new(),
        password: String::new(),
        csrf_token: String::new(),
        next: None,
    };
    let (mut seen_user, mut seen_password, mut seen_csrf) = (false, false, false);
    for (name, value) in fields {
        match name.as_str() {
            "username" if !seen_user => {
                seen_user = true;
                form.username = value;
            }
            "password" if !seen_password => {
                seen_password = true;
                form.password = value;
            }
            "csrf_token" if !seen_csrf => {
                seen_csrf = true;
                form.csrf_token = value;
            }
            "next" if form.next.is_none() => form.next = Some(value),
            _ => return None,
        }
    }
    (seen_user && seen_password && seen_csrf).then_some(form)
}

/// One form field value from a form-encoded body.
fn form_field(request: &HttpRequest, name: &str) -> Option<String> {
    form_fields(request)?
        .into_iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value)
}

fn form_fields(request: &HttpRequest) -> Option<Vec<(String, String)>> {
    let content_type = request.content_type.as_deref()?;
    let media = content_type.split(';').next()?.trim();
    if !media.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        return None;
    }
    let body = std::str::from_utf8(&request.body).ok()?;
    Some(parse_query(body))
}

/// The unauthenticated answer: 401 JSON for the API, a login
/// redirect (carrying the local target) for page reads, 401
/// text for anything else.
fn unauthenticated(request: &HttpRequest) -> RawResponse {
    // Fragments, the liveness stream and script assets
    // never redirect to the login page: htmx would swap
    // the login document into the fragment target, and
    // EventSource would retry it as a stream. A plain 401
    // swaps nothing and the island stops retrying.
    if request.path.starts_with("/fragments/")
        || request.path.starts_with("/events/")
        || request.path.starts_with("/assets/")
    {
        return RawResponse {
            status: 401,
            reason: "Unauthorized".to_string(),
            content_type: "text/plain; charset=utf-8".to_string(),
            body: b"authentication required\n".to_vec(),
            headers: Vec::new(),
        };
    }
    if is_api_target(Some(&request.path)) {
        return RawResponse {
            status: 401,
            reason: "Unauthorized".to_string(),
            content_type: "application/json".to_string(),
            body: Response::json_error_body("authentication required").into_bytes(),
            headers: Vec::new(),
        };
    }
    if request.method == "GET" {
        let mut target = request.path.clone();
        if !request.query.is_empty() {
            let query = request
                .query
                .iter()
                .map(|(key, value)| {
                    format!("{}={}", encode_query_value(key), encode_query_value(value))
                })
                .collect::<Vec<_>>()
                .join("&");
            target.push_str(&format!("?{query}"));
        }
        return RawResponse::redirect(&format!(
            "/login?next={}",
            encode_query_value(&safe_next(Some(&target)))
        ));
    }
    RawResponse {
        status: 401,
        reason: "Unauthorized".to_string(),
        content_type: "text/plain; charset=utf-8".to_string(),
        body: b"authentication required\n".to_vec(),
        headers: Vec::new(),
    }
}

/// The rate-limited answer: 429 with `Retry-After`, JSON for
/// the API and text for pages. The password was not checked.
fn locked(request: &HttpRequest, retry: Duration) -> RawResponse {
    let seconds = retry.as_secs().max(1) + u64::from(retry.subsec_nanos() > 0);
    let (content_type, body) = if is_api_target(Some(&request.path)) {
        (
            "application/json",
            Response::json_error_body("too many failed sign-in attempts"),
        )
    } else {
        (
            "text/plain; charset=utf-8",
            "too many failed sign-in attempts\n".to_string(),
        )
    };
    RawResponse {
        status: 429,
        reason: "Too Many Requests".to_string(),
        content_type: content_type.to_string(),
        body: body.into_bytes(),
        headers: vec![("Retry-After".to_string(), seconds.to_string())],
    }
}

/// The `GET /login/basic` page: a form whose POST starts
/// the Basic exchange. GET itself never exchanges, so the
/// native prompt is one explicit submit away.
fn basic_login_page() -> RawResponse {
    let head = sign_in_head();
    let skip = freshcrab::api::theme::SKIP_LINK;
    let body = format!(
        "{head}\
             <body>{skip}<main id=\"main\" tabindex=\"-1\"><h1>freshcrab</h1>\n\
             <form method=\"post\" action=\"/login/basic\">\n\
             <button type=\"submit\">Sign in with the browser Basic prompt</button>\n</form>\n\
             <p><a href=\"/login\">Use the sign-in form</a></p>\n\
             </main></body></html>\n"
    );
    RawResponse::html(200, "OK", body)
}

/// The Basic challenge for `POST /login/basic`.
fn basic_challenge() -> RawResponse {
    RawResponse {
        status: 401,
        reason: "Unauthorized".to_string(),
        content_type: "text/plain; charset=utf-8".to_string(),
        body: b"authentication required\n".to_vec(),
        headers: vec![(
            "WWW-Authenticate".to_string(),
            "Basic realm=\"freshcrab\", charset=\"UTF-8\"".to_string(),
        )],
    }
}

/// The sign-in pages' head: the same vendored token sheet
/// every dashboard page inlines, so sign-in renders in the
/// dashboard theme (light/dark from one token set, no CDN)
/// instead of unstyled. No site nav: nothing behind it is
/// reachable pre-auth.
fn sign_in_head() -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n{theme_color}\
         <title>freshcrab sign in</title>\n<style>{theme}</style></head>\n",
        theme = freshcrab::api::theme::THEME_CSS,
        theme_color = freshcrab::api::theme::page_head_meta()
    )
}

/// The daemon-unreachable page: 503, naming the daemon URL,
/// the failure, and the last successful snapshot time when
/// one is known.
pub fn unreachable_page(
    daemon: &DaemonUrl,
    error: &StateError,
    last_snapshot_at: Option<u64>,
) -> Response {
    let last = match last_snapshot_at {
        Some(at) => format!("<p>Last successful snapshot at {at} (Unix time).</p>"),
        None => "<p>No successful snapshot yet.</p>".to_string(),
    };
    let body = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"color-scheme\" content=\"light dark\">{}\
         <title>freshcrab daemon unreachable</title><style>{}</style></head>\
         <body>{skip}<main id=\"main\" tabindex=\"-1\"><h1>Daemon unreachable</h1><p>The freshcrab daemon API at {} could not be used: {}.</p>{last}</main></body></html>",
        freshcrab::api::theme::page_head_meta(),
        freshcrab::api::theme::THEME_CSS,
        escape_html(&daemon.display()),
        escape_html(&error.to_string()),
        skip = freshcrab::api::theme::SKIP_LINK
    );
    Response {
        status: 503,
        reason: "Service Unavailable",
        content_type: "text/html; charset=utf-8",
        body: format!("{body}\n"),
        allow: None,
    }
}

/// Bind and serve the UI until the process exits: one request
/// per connection on bounded connection threads (liveness
/// streams hold theirs), a panic boundary per connection,
/// socket timeouts. A bind failure is fatal; a non-loopback bind
/// without a password refuses before binding, and with one
/// warns that plain HTTP exposes the password and session.
pub fn serve(
    daemon: DaemonUrl,
    bind: &str,
    port: u16,
    auth: Option<UiAuth>,
    daemon_token: Option<String>,
    loopback_peers: Vec<IpAddr>,
) -> std::io::Result<()> {
    let ip: IpAddr = bind
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    auth::validate_bind(ip, auth.as_ref())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let listener = TcpListener::bind(SocketAddr::new(ip, port))?;
    // The bound address, not the requested one: --port 0 binds
    // an ephemeral port, and the log must name the real one.
    let addr = listener.local_addr()?;
    if !freshcrab::api::ip_is_loopback(ip) {
        eprintln!(
            "freshcrab-ui: WARNING: listening on {addr}, which is not loopback — sign-in is required, but plain HTTP exposes the password and session cookie to the network; terminate TLS in a reverse proxy (and have it set X-Forwarded-Proto) or bind loopback"
        );
    }
    eprintln!(
        "freshcrab-ui: listening on {addr}, daemon API at {}{}",
        daemon.display(),
        if auth.is_some() {
            ", password sign-in enabled"
        } else {
            ""
        }
    );
    if !loopback_peers.is_empty() {
        eprintln!(
            "freshcrab-ui: {} loopback-publish source peer(s) attested passwordless; the published port must stay host-loopback only",
            loopback_peers.len()
        );
    }
    let server = Arc::new(Mutex::new(
        UiServer::new(daemon)
            .with_auth(auth, daemon_token)
            .with_loopback_peers(loopback_peers),
    ));
    let connections = Arc::new(AtomicUsize::new(0));
    let streams = Arc::new(AtomicUsize::new(0));
    let mut last_accept_log: Option<Instant> = None;
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                if last_accept_log.is_none_or(|at| at.elapsed() >= Duration::from_secs(1)) {
                    eprintln!(
                        "freshcrab-ui: accept failed ({}), backing off",
                        sanitize_for_log(&e.to_string())
                    );
                    last_accept_log = Some(Instant::now());
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)));
        // One thread per connection, bounded: a liveness
        // stream holds its thread for minutes and must not
        // starve page loads, and a slow client must not
        // hold the server lock while its request arrives.
        // Normal handling still serializes on the server
        // mutex, exactly as the single-threaded loop did.
        if connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            connections.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\nunavailable\n",
            );
            let _ = stream.flush();
            continue;
        }
        let server = Arc::clone(&server);
        let streams = Arc::clone(&streams);
        // The slot is a drop guard, so a panic anywhere in
        // the connection path releases it on unwind, not
        // only on the normal return.
        let _connection_slot = CounterSlot(Arc::clone(&connections));
        // Builder::spawn, never thread::spawn: an OS thread
        // creation failure must not panic in the accept
        // loop and end the server. The failed spawn drops
        // the closure, releasing the connection slot and
        // the stream, and accepting continues.
        if let Err(e) = spawn_connection(move || {
            let _connection_slot = _connection_slot;
            let result = catch_unwind(AssertUnwindSafe(|| {
                handle_connection(&mut stream, &server, &streams)
            }));
            if result.is_err() {
                freshcrab::api::audit_log_background(
                    "freshcrab-ui: handler panic, connection dropped".to_string(),
                );
            }
        }) {
            if last_accept_log.is_none_or(|at| at.elapsed() >= Duration::from_secs(1)) {
                eprintln!(
                    "freshcrab-ui: connection thread spawn failed ({}), connection dropped",
                    sanitize_for_log(&e.to_string())
                );
                last_accept_log = Some(Instant::now());
            }
            continue;
        }
    }
    Ok(())
}

/// Spawn one connection thread, reporting OS thread
/// creation failure instead of panicking like
/// `thread::spawn`: the accept loop drops that connection
/// and keeps accepting.
fn spawn_connection<F>(job: F) -> std::io::Result<()>
where
    F: FnOnce() + Send + 'static,
{
    spawn_with(|job| std::thread::Builder::new().spawn(job).map(drop), job)
}

/// The spawn seam, so a failed spawn is testable: on
/// error the job (and the connection slot and stream it
/// owns) is dropped, never leaked or run.
fn spawn_with<F, S>(spawn: S, job: F) -> std::io::Result<()>
where
    F: FnOnce() + Send + 'static,
    S: FnOnce(F) -> std::io::Result<()>,
{
    spawn(job)
}

/// One held counter slot (a connection thread, a
/// liveness stream): released on drop, so a panic in the
/// held path unwinds through the release instead of
/// leaking the slot for the process lifetime.
struct CounterSlot(Arc<AtomicUsize>);

impl Drop for CounterSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Concurrent connection threads the UI will run; past
/// this, new connections answer 503 at once.
const MAX_CONNECTIONS: usize = 32;
/// Concurrent liveness streams; past this, the stream
/// request answers a short retry stream (see
/// `liveness_capacity_response`) until a slot frees.
const MAX_LIVENESS_STREAMS: usize = 8;

fn lock_server(server: &Arc<Mutex<UiServer>>) -> MutexGuard<'_, UiServer> {
    // A handler panic must not wedge every later request
    // behind a poisoned mutex: recover the guard and keep
    // serving, as the single-threaded loop did.
    server
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn handle_connection(
    stream: &mut TcpStream,
    server: &Arc<Mutex<UiServer>>,
    streams: &Arc<AtomicUsize>,
) {
    freshcrab::api::audit_request_reset();
    let deadline = Instant::now() + Duration::from_secs(CONNECTION_TIMEOUT_SECS);
    let peer = stream.peer_addr().ok();
    // HEAD semantics hold on parse refusals too: the same
    // bounded method-prefix read the daemon hop uses.
    let prefix = freshcrab::api::read_method_prefix(stream, deadline);
    let mut head_only = prefix.head_only;
    // Clone the parser inputs under the lock, then read
    // without it: a slow request must not serialize every
    // other connection behind its arrival.
    let (auth_enabled, loopback_peers) = {
        let server = lock_server(server);
        (server.auth_enabled(), server.loopback_peers.clone())
    };
    let outcome = match read_request_ui(
        &mut prefix.chain(stream, deadline),
        deadline,
        peer,
        auth_enabled,
        &loopback_peers,
    ) {
        Ok(request) => {
            head_only = request.method == "HEAD";
            lock_server(server).handle_outcome(&request, stream.peer_addr().ok())
        }
        Err(ParseError::Oversized(target)) => {
            freshcrab::api::audit_scope_request(
                "freshcrab-ui",
                target.as_deref(),
                stream.peer_addr().ok(),
                413,
            );
            HandleOutcome::Response(RawResponse::from_response(&Response::payload_too_large(
                is_api_target(target.as_deref()),
            )))
        }
        Err(ParseError::Malformed(target) | ParseError::Incomplete(target)) => {
            freshcrab::api::audit_scope_request(
                "freshcrab-ui",
                target.as_deref(),
                stream.peer_addr().ok(),
                400,
            );
            // A malformed sign-in request (scheme/origin
            // mismatch, duplicated headers) gets the same
            // fresh-form answer as an unparsable form:
            // the operator can retry from a known-good
            // page instead of a bare bad request.
            HandleOutcome::Response(
                match lock_server(server)
                    .login_bad_request(target.as_deref(), stream.peer_addr().ok())
                {
                    Some(response) => response,
                    None => RawResponse::from_response(&Response::bad_request(is_api_target(
                        target.as_deref(),
                    ))),
                },
            )
        }
        Err(ParseError::Forbidden(_, message, target)) => {
            freshcrab::api::audit_scope_request(
                "freshcrab-ui",
                target.as_deref(),
                stream.peer_addr().ok(),
                403,
            );
            HandleOutcome::Response(RawResponse::from_response(&Response::forbidden_message(
                true, message,
            )))
        }
    };
    let response = match outcome {
        HandleOutcome::Response(response) => response,
        HandleOutcome::Liveness(plan) => {
            if streams.fetch_add(1, Ordering::SeqCst) >= MAX_LIVENESS_STREAMS {
                streams.fetch_sub(1, Ordering::SeqCst);
                // (slot refused; nothing held)
                audit_stream_outcome("capacity", peer);
                liveness_capacity_response()
            } else {
                // Held by drop guard: a panic in the stream
                // path releases the slot on unwind instead
                // of leaking one of the bounded stream slots
                // per panic until every stream answers 503.
                let _stream_slot = CounterSlot(Arc::clone(streams));
                // The stream writes its own head and events;
                // the outcome line records it when it ends.
                let mut fetch = || {
                    fetch_state_token(&plan.daemon, plan.daemon_token.as_deref())
                        .ok()
                        .map(|state| webui::liveness_payload(&state))
                };
                let server = Arc::clone(server);
                let session_id = plan.session_id.clone();
                let mut reauth = move |_: &HttpRequest, remote: Option<SocketAddr>| {
                    // Only a session can expire or be logged
                    // out mid-stream; re-judge it directly,
                    // never through full authentication (no
                    // Basic re-verify, no lockout counting).
                    let Some(session_id) = session_id.as_deref() else {
                        return true;
                    };
                    let mut server = lock_server(&server);
                    server.auth.as_mut().is_some_and(|auth| {
                        auth.session_csrf(session_id, remote, Instant::now())
                            .is_some()
                    })
                };
                let end = match stream_liveness(
                    stream,
                    &plan,
                    &mut fetch,
                    &mut reauth,
                    LivenessLimits::default(),
                ) {
                    Ok(StreamEnd::Completed) => "completed",
                    Ok(StreamEnd::ReauthEnded) => "reauth-ended",
                    Err(_) => "write-failed",
                };
                // The head already carried 200; the line
                // names how the stream actually ended, so a
                // reauth refusal or a dead browser never
                // reads as a clean five-minute stream.
                audit_stream_outcome(end, peer);
                freshcrab::api::audit_request_end();
                return;
            }
        }
    };
    // handle() already sets nosniff; parse-refusal responses
    // built here get it exactly once.
    let response = if response
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("x-content-type-options"))
    {
        response
    } else {
        response.with_header("X-Content-Type-Options", "nosniff".to_string())
    };
    freshcrab::api::audit_final_outcome(
        format!(
            "freshcrab-ui: outcome status={} peer={}",
            response.status,
            peer.map_or_else(|| "unknown".to_string(), |addr| addr.to_string())
        ),
        response.status,
    );
    let _ = stream.write_all(&response.render(head_only));
    let _ = stream.flush();
    if response.status >= 400 {
        freshcrab::api::drain_after_response(stream);
    }
    freshcrab::api::audit_request_end();
}

/// Liveness stream bounds: poll the daemon state, send an
/// event only when the fingerprint moves, heartbeat as a
/// comment, and close at the poll cap so the browser
/// reconnects through full auth again.
#[derive(Clone, Copy)]
struct LivenessLimits {
    poll: Duration,
    heartbeat_polls: usize,
    max_polls: usize,
}

impl Default for LivenessLimits {
    fn default() -> Self {
        // 5s polls, a heartbeat every 15s, five minutes
        // per stream.
        Self {
            poll: Duration::from_secs(5),
            heartbeat_polls: 3,
            max_polls: 60,
        }
    }
}

/// How a liveness stream ended, for the audit outcome
/// line: the poll cap, or the session stopping
/// re-authentication. A write failure is the `Err` arm.
#[derive(Debug, PartialEq, Eq)]
enum StreamEnd {
    Completed,
    ReauthEnded,
}

/// The capacity answer for a liveness stream over the
/// concurrent cap: a short 200 `text/event-stream`
/// carrying only a retry hint, then close. EventSource
/// stops reconnecting on an HTTP error status, so a 503
/// would leave the tab stale after a slot frees; the
/// retry stream reconnects through full auth again.
/// Authorization refusals stay terminal (401 before a
/// stream plan exists), never this answer.
fn liveness_capacity_response() -> RawResponse {
    RawResponse {
        status: 200,
        reason: "OK".to_string(),
        content_type: "text/event-stream".to_string(),
        body: b"retry: 5000\n\n".to_vec(),
        headers: vec![
            ("Cache-Control".to_string(), "no-store".to_string()),
            ("Referrer-Policy".to_string(), "no-referrer".to_string()),
            ("X-Accel-Buffering".to_string(), "no".to_string()),
        ],
    }
}

/// The one audit outcome line for a liveness stream,
/// however it ended (completed, reauth-ended,
/// write-failed, or capacity-refused). The head already
/// carried 200, so the end rides as deferred detail:
/// that is what makes the final-outcome line emit on
/// the success budget instead of dropping a bare 200,
/// and the per-request audit slot keeps it to exactly
/// one line per stream.
fn audit_stream_outcome(end: &str, peer: Option<SocketAddr>) {
    freshcrab::api::audit_detail(format!("stream_end={end}"));
    freshcrab::api::audit_final_outcome(
        format!(
            "freshcrab-ui: outcome status=200 peer={}",
            peer.map_or_else(|| "unknown".to_string(), |addr| addr.to_string())
        ),
        200,
    );
}

/// Run one authorized liveness stream: SSE head, a retry
/// hint, then `liveness` events carrying the bare
/// needs-you count. `fetch` judges the current state
/// (None: daemon unreachable, heartbeat only); `reauth`
/// re-judges the session each poll. A write failure (the
/// browser went away) ends the stream quietly.
fn stream_liveness<W: Write>(
    writer: &mut W,
    plan: &LivenessPlan,
    fetch: &mut dyn FnMut() -> Option<(usize, String)>,
    reauth: &mut dyn FnMut(&HttpRequest, Option<SocketAddr>) -> bool,
    limits: LivenessLimits,
) -> std::io::Result<StreamEnd> {
    writer.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nX-Accel-Buffering: no\r\nConnection: close\r\n\r\nretry: 5000\n\n",
    )?;
    writer.flush()?;
    let mut last_fingerprint: Option<String> = None;
    let mut polls_since_write = 0usize;
    for poll in 0..limits.max_polls {
        if poll > 0 && !limits.poll.is_zero() {
            std::thread::sleep(limits.poll);
        }
        if !reauth(&plan.request, plan.remote) {
            return Ok(StreamEnd::ReauthEnded);
        }
        let mut wrote = false;
        if let Some((count, fingerprint)) = fetch()
            && last_fingerprint.as_deref() != Some(fingerprint.as_str())
        {
            writer.write_all(format!("event: liveness\ndata: {count}\n\n").as_bytes())?;
            last_fingerprint = Some(fingerprint);
            wrote = true;
        }
        if wrote {
            polls_since_write = 0;
        } else {
            polls_since_write += 1;
            if polls_since_write >= limits.heartbeat_polls {
                writer.write_all(b": heartbeat\n\n")?;
                polls_since_write = 0;
            }
        }
        writer.flush()?;
    }
    Ok(StreamEnd::Completed)
}

/// Parse a query string into pairs (re-exported for tests and
/// callers building requests).
pub fn query_pairs(query: &str) -> Vec<(String, String)> {
    parse_query(query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_limit_refusal_keeps_login_csrf_for_retry() {
        // A session-limit refusal is not a successful
        // sign-in, so the login CSRF token stays live: the
        // same form retries once a slot frees, and only the
        // successful retry consumes it.
        // Per-process generated credential, as in the
        // integration tests: no hard-coded password value.
        let password = format!(
            "test-{}-{}-credential",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let hash = auth::hash_password(password.as_bytes()).unwrap();
        let mut server = UiServer::new(DaemonUrl::parse("http://127.0.0.1:1").unwrap())
            .with_auth(Some(UiAuth::new("operator", &hash).unwrap()), None);
        let now = Instant::now();
        let mut first = None;
        for index in 1..=200u32 {
            let peer: Option<SocketAddr> = Some(
                format!("10.0.{}.{}:12345", index / 250, index % 250)
                    .parse()
                    .unwrap(),
            );
            match server.auth.as_mut().unwrap().create_session(peer, now) {
                Ok((id, _)) => {
                    first.get_or_insert(id);
                }
                Err(_) => break,
            }
        }
        let token = server
            .auth
            .as_mut()
            .unwrap()
            .issue_login_csrf(SystemTime::now())
            .unwrap();
        let request = HttpRequest {
            method: "POST".to_string(),
            path: "/login".to_string(),
            query: Vec::new(),
            body: Vec::new(),
            content_type: None,
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        };
        let remote: Option<SocketAddr> = Some("198.51.100.1:12345".parse().unwrap());
        let refused = server.start_session(&request, remote, now, false, "/", Some(&token));
        assert_eq!(refused.status, 503);
        assert!(
            server
                .auth
                .as_mut()
                .unwrap()
                .verify_login_csrf(&token, SystemTime::now()),
            "session-limit refusal must not consume the login CSRF token"
        );
        server
            .auth
            .as_mut()
            .unwrap()
            .invalidate_session(&first.unwrap());
        let retry = server.start_session(&request, remote, now, false, "/", Some(&token));
        assert_eq!(retry.status, 303);
        assert!(
            !server
                .auth
                .as_mut()
                .unwrap()
                .verify_login_csrf(&token, SystemTime::now()),
            "successful sign-in consumes the login CSRF token"
        );
    }

    fn test_request(method: &str, path: &str) -> HttpRequest {
        let (path, query) = match path.split_once('?') {
            Some((path, query)) => (path, query),
            None => (path, ""),
        };
        HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: parse_query(query),
            body: Vec::new(),
            content_type: None,
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        }
    }

    #[test]
    fn csp_is_strict_and_hashes_every_inline_block() {
        let policy = content_security_policy();
        assert!(!policy.contains("unsafe-inline"), "{policy}");
        assert!(!policy.contains("unsafe-eval"), "{policy}");
        assert!(policy.contains("default-src 'none'"), "{policy}");
        assert!(policy.contains("script-src 'self'"), "{policy}");
        assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
        for body in webui::inline_script_bodies()
            .into_iter()
            .chain(webui::inline_style_bodies())
        {
            assert!(
                policy.contains(&format!("'sha256-{}'", csp_hash(&body))),
                "inline block missing from CSP: {body:.80}"
            );
        }
    }

    #[test]
    fn assets_serve_versioned_immutable_and_unversioned_uncached() {
        let mut server = UiServer::new(DaemonUrl::parse("http://127.0.0.1:1").unwrap());
        let versioned = server.handle(
            &test_request(
                "GET",
                &format!("/assets/htmx.min.js?v={}", webui::HTMX_VERSION),
            ),
            None,
        );
        assert_eq!(versioned.status, 200);
        assert_eq!(versioned.body, webui::HTMX_JS.as_bytes());
        assert!(
            versioned
                .headers
                .iter()
                .any(|(name, value)| { name == "Cache-Control" && value.contains("immutable") }),
            "{:?}",
            versioned.headers
        );
        let unversioned = server.handle(&test_request("GET", "/assets/islands.js"), None);
        assert_eq!(unversioned.status, 200);
        assert_eq!(unversioned.body, webui::ISLANDS_JS.as_bytes());
        assert!(
            unversioned
                .headers
                .iter()
                .any(|(name, value)| { name == "Cache-Control" && value == "no-store" }),
            "{:?}",
            unversioned.headers
        );
        let post = server.handle(&test_request("POST", "/assets/islands.js"), None);
        assert_eq!(post.status, 405);
    }

    #[test]
    fn liveness_assets_and_fragments_require_auth_without_redirect() {
        // With a password configured, a non-loopback caller
        // with no session gets a plain 401 for the stream,
        // fragments and assets -- never a login redirect
        // htmx would swap into the page.
        let password = format!(
            "test-{}-{}-credential",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let hash = auth::hash_password(password.as_bytes()).unwrap();
        let mut server = UiServer::new(DaemonUrl::parse("http://127.0.0.1:1").unwrap())
            .with_auth(Some(UiAuth::new("operator", &hash).unwrap()), None);
        let remote: Option<SocketAddr> = Some("198.51.100.1:12345".parse().unwrap());
        for path in [
            "/events/liveness",
            "/fragments/needs-you",
            "/fragments/trust-strip",
            "/assets/htmx.min.js",
            "/assets/islands.js",
        ] {
            let response = server.handle(&test_request("GET", path), remote);
            assert_eq!(response.status, 401, "{path}");
        }
        // The loopback caller is passwordless, as on pages.
        let mut loopback = test_request("GET", "/events/liveness");
        loopback.loopback_trusted = true;
        let remote: Option<SocketAddr> = Some("127.0.0.1:12345".parse().unwrap());
        assert!(matches!(
            server.handle_outcome(&loopback, remote),
            HandleOutcome::Liveness(_)
        ));
        // HEAD never streams.
        let mut head = test_request("HEAD", "/events/liveness");
        head.loopback_trusted = true;
        assert_eq!(server.handle(&head, remote).status, 405);
    }

    #[test]
    fn liveness_stream_events_heartbeat_and_bounds() {
        let plan = LivenessPlan {
            daemon: DaemonUrl::parse("http://127.0.0.1:1").unwrap(),
            daemon_token: None,
            request: test_request("GET", "/events/liveness"),
            remote: None,
            session_id: None,
        };
        // Count changes event, an unchanged fingerprint
        // heartbeats, a daemon outage heartbeats, and the
        // poll cap closes the stream.
        let mut states = vec![
            Some((1, "a".to_string())),
            Some((1, "a".to_string())),
            None,
            Some((2, "b".to_string())),
            Some((2, "b".to_string())),
        ]
        .into_iter();
        let mut fetch = move || states.next().flatten();
        let mut reauth = |_: &HttpRequest, _: Option<SocketAddr>| true;
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            stream_liveness(
                &mut out,
                &plan,
                &mut fetch,
                &mut reauth,
                LivenessLimits {
                    poll: Duration::ZERO,
                    heartbeat_polls: 2,
                    max_polls: 5,
                },
            )
            .unwrap(),
            StreamEnd::Completed
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Content-Type: text/event-stream"), "{text}");
        assert!(text.contains("retry: 5000\n\n"), "{text}");
        assert_eq!(
            text.matches("event: liveness\ndata: 1\n\n").count(),
            1,
            "{text}"
        );
        assert_eq!(
            text.matches("event: liveness\ndata: 2\n\n").count(),
            1,
            "{text}"
        );
        assert!(text.contains(": heartbeat\n\n"), "{text}");
        // A session that stops re-authenticating ends the
        // stream at the next poll.
        let mut fetch = || Some((1, "a".to_string()));
        let mut calls = 0;
        let mut reauth = move |_: &HttpRequest, _: Option<SocketAddr>| {
            calls += 1;
            calls < 2
        };
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            stream_liveness(
                &mut out,
                &plan,
                &mut fetch,
                &mut reauth,
                LivenessLimits {
                    poll: Duration::ZERO,
                    heartbeat_polls: 2,
                    max_polls: 5,
                },
            )
            .unwrap(),
            StreamEnd::ReauthEnded
        );
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("event: liveness").count(), 1, "{text}");
    }

    #[test]
    fn liveness_capacity_answer_is_a_retry_stream_not_an_error() {
        // EventSource stops reconnecting on an HTTP error
        // status: the capacity answer must be a 200
        // event-stream carrying a retry hint, so the tab
        // reconnects once a slot frees.
        let response = liveness_capacity_response();
        assert_eq!(response.status, 200);
        assert_eq!(response.content_type, "text/event-stream");
        assert_eq!(response.body, b"retry: 5000\n\n");
    }

    #[test]
    fn failed_connection_spawn_releases_the_slot() {
        // An OS thread creation failure in the accept loop
        // drops the connection instead of panicking the
        // server down: the job never runs and the slot it
        // owns is released on drop.
        let connections = Arc::new(AtomicUsize::new(1));
        let slot = CounterSlot(Arc::clone(&connections));
        let ran = Arc::new(AtomicUsize::new(0));
        let job_ran = Arc::clone(&ran);
        let result = spawn_with(
            |_job: Box<dyn FnOnce() + Send>| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "thread creation refused",
                ))
            },
            Box::new(move || {
                let _slot = slot;
                job_ran.fetch_add(1, Ordering::SeqCst);
            }) as Box<dyn FnOnce() + Send>,
        );
        assert!(result.is_err());
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        assert_eq!(connections.load(Ordering::SeqCst), 0);
        // The production spawner runs the job.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        spawn_connection(move || {
            let _ = done_tx.send(());
        })
        .expect("spawn connection thread");
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("connection job ran");
    }

    #[test]
    fn audit_stream_outcome_emits_exactly_one_line() {
        // The stream head carried 200: the terminal
        // outcome must still reach the audit log (the
        // success budget), exactly once per stream even
        // if the outcome is reported twice.
        let exe = std::env::current_exe().expect("test binary path");
        let out = std::process::Command::new(exe)
            .arg("--exact")
            .arg("tests::audit_stream_outcome_child")
            .arg("--nocapture")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output()
            .expect("spawn test subprocess");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "child failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let lines: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("stream_end="))
            .collect();
        assert_eq!(lines.len(), 1, "{stderr}");
        assert!(
            lines[0].contains("status=200")
                && lines[0].contains("peer=127.0.0.1:54321")
                && lines[0].contains("stream_end=write-failed"),
            "{}",
            lines[0]
        );
    }

    #[test]
    fn audit_stream_outcome_child() {
        freshcrab::api::audit_request_reset();
        let peer: Option<SocketAddr> = Some("127.0.0.1:54321".parse().unwrap());
        audit_stream_outcome("write-failed", peer);
        audit_stream_outcome("write-failed", peer);
        freshcrab::api::audit_request_end();
    }

    #[test]
    fn counter_slot_releases_on_panic_unwind() {
        // The stream/connection slot guard: a panic in the
        // held path must not leak the bounded slot.
        let counter = Arc::new(AtomicUsize::new(1));
        let held = CounterSlot(Arc::clone(&counter));
        let result = catch_unwind(AssertUnwindSafe(move || {
            let _held = held;
            panic!("stream path panic");
        }));
        assert!(result.is_err());
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn audit_lines_name_the_peer_or_defer_as_detail() {
        // Grep gate for the audit-slot rule, UI side: a
        // handler audit line either names the peer itself
        // or is recorded as deferred detail for the final
        // peer/status outcome line. A detail-only audit
        // line consumes the per-request slot and suppresses
        // that outcome line, losing peer and status.
        let needles = [
            ["audit", "log("].join("_"),
            ["audit", "log", "success("].join("_"),
            ["audit", "log", "outcome("].join("_"),
        ];
        for (name, source) in [
            ("lib.rs", include_str!("lib.rs")),
            ("auth.rs", include_str!("auth.rs")),
        ] {
            let lines: Vec<&str> = source.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                if line.contains("contains(") {
                    continue;
                }
                if needles.iter().any(|needle| line.contains(needle.as_str())) {
                    let context = lines[index..(index + 9).min(lines.len())].join(" ");
                    assert!(
                        context.contains("remote")
                            || context.contains("peer")
                            || context.contains("auth_audit_line"),
                        "{name}:{} audit line names no peer and is not deferred detail: {line}",
                        index + 1
                    );
                }
            }
        }
    }
}
