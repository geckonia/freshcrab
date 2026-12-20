//! The standalone dashboard process: HTML rendering from the
//! daemon's `GET /api/state`, `/api/*` proxied to the daemon.
//! The proxy adds `Freshcrab-Update-Check: v1` only after
//! validating the update-check caller, and the worker-control
//! protocol header only after validating a cancel/retry
//! caller. The shared request parser rejects browser origins
//! that are not the UI's own on every mutation (loopback UI
//! for a loopback peer, same-origin for a non-loopback token
//! mutation, local `Host` for scope) and on browser reads
//! from a loopback peer.
//!
//! This process holds no credentials, no queue file, and no
//! config file. The daemon is the only writer: mutations are
//! authorized at this edge (loopback peer or a well-formed
//! bearer header, JSON content type) before proxying, the
//! bearer header is forwarded transiently on mutations only,
//! and the daemon validates it against its configured token
//! (or its own loopback peer) — no `X-Forwarded-For` trust
//! anywhere. When the daemon is
//! unreachable, HTML routes render the last successful state
//! under a stale banner, or a 503 unreachable page naming the
//! daemon URL when no state was ever fetched; proxied `/api/*`
//! answers 503 JSON. An `api_version` mismatch always renders
//! the 503 unreachable page naming the mismatch — never the
//! stale cache, and never a shape this build does not
//! understand.
//!
//! Priority/decide/review-decide mutations require a
//! loopback peer or the daemon's bearer token at both hops;
//! update-check, worker-control and scope stay loopback-only
//! at both hops and never carry a token onward. Shared loopback (same host or network
//! namespace, e.g. host networking) needs no token; on a
//! bridge/container network the browser presents the token
//! and this process forwards it without holding it. A
//! presented token must validate at the daemon even when this
//! process reaches it over loopback — the forwarded header is
//! never laundered by the loopback hop, and with no token
//! configured on the daemon any presented token is refused.
//! With no token configured, off-loopback mutations answer
//! 403 and the deployment is read-only. A presented token is
//! forwarded only when the daemon's state advertises token
//! validation (`mutation_token_configured`): an older daemon
//! ignores `Authorization` and trusts its loopback peer, so
//! forwarding a presented token to it would launder any
//! bearer value — remote or loopback — into a mutation.

pub mod webui;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use freshcrab::api::{
    CONNECTION_TIMEOUT_SECS, DeadlineReader, HttpRequest, ParseError, Response, encode_query_value,
    escape_html, is_api_target, is_json_content_type, mutation_edge_authorized, parse_query,
    read_request, sanitize_for_log,
};
use freshcrab_api::{
    API_VERSION, EntryViewDto, StateDto, WORKER_CONTROL_HEADER, WORKER_CONTROL_PROTOCOL,
    WorkerLogPageDto,
};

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
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port).to_socket_addrs()?.collect();
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "daemon host did not resolve")
        }))
    }
}

/// One raw HTTP response from the daemon, proxied or parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResponse {
    pub status: u16,
    pub reason: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl RawResponse {
    fn from_response(response: &Response) -> Self {
        Self {
            status: response.status,
            reason: response.reason.to_string(),
            content_type: response.content_type.to_string(),
            body: response.body.clone().into_bytes(),
        }
    }

    fn render(&self) -> Vec<u8> {
        let frame_policy = if self.content_type.starts_with("text/html") {
            "X-Frame-Options: DENY\r\nContent-Security-Policy: frame-ancestors 'none'\r\n"
        } else {
            ""
        };
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{frame_policy}Connection: close\r\n\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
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
    if authorized_mutation {
        match target.split('?').next() {
            Some("/api/update-check") => head.push_str("Freshcrab-Update-Check: v1\r\n"),
            Some("/api/scope/preview" | "/api/scope/apply") => {
                head.push_str("X-Freshcrab-Scope: 1\r\n")
            }
            Some(path) if freshcrab::api::is_worker_control(path) => head.push_str(&format!(
                "{WORKER_CONTROL_HEADER}: {WORKER_CONTROL_PROTOCOL}\r\n"
            )),
            _ => {}
        }
    }
    // Forwarded transiently for mutations only: the UI holds
    // no credential, the daemon validates the token.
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
    fetch_state_at(daemon, "/api/state")
}

fn fetch_state_at(daemon: &DaemonUrl, target: &str) -> Result<StateDto, StateError> {
    let response = daemon_request(daemon, "GET", target, None, &[], false, None)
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
) -> Option<WorkerLogPageDto> {
    let target = format!(
        "/api/worker-log?package={}&instance={}&created_at={}",
        encode_query_value(package),
        encode_query_value(instance),
        encode_query_value(created_at)
    );
    let response = daemon_request(daemon, "GET", &target, None, &[], false, None).ok()?;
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
) -> Option<EntryViewDto> {
    let target = format!(
        "/api/entry-view?package={}&instance={}&created_at={}",
        encode_query_value(package),
        encode_query_value(instance),
        encode_query_value(created_at)
    );
    let response = daemon_request(daemon, "GET", &target, None, &[], false, None).ok()?;
    if response.status != 200 {
        return None;
    }
    serde_json::from_slice(&response.body).ok().flatten()
}

/// The UI server's shared state: the daemon endpoint and the
/// last successfully fetched state, for the stale banner.
pub struct UiServer {
    pub daemon: DaemonUrl,
    cached: Option<StateDto>,
    cached_target: String,
}

impl UiServer {
    pub fn new(daemon: DaemonUrl) -> Self {
        Self {
            daemon,
            cached: None,
            cached_target: String::new(),
        }
    }

    /// Handle one parsed request: HTML routes render from a
    /// fresh state fetch (stale cache or unreachable page on
    /// failure); `/api/*` proxies to the daemon after enforcing
    /// mutation authorization at this edge.
    pub fn handle(&mut self, request: &HttpRequest, remote: Option<SocketAddr>) -> RawResponse {
        if is_api_target(Some(&request.path)) {
            return self.proxy(request, remote);
        }
        if !matches!(
            request.path.as_str(),
            "/" | "/budget" | "/item" | "/activity" | "/scope"
        ) {
            return RawResponse::from_response(&Response::not_found_route(false));
        }
        if request.method != "GET" {
            return RawResponse::from_response(&Response::method_not_allowed(false));
        }
        let mut target = "/api/state".to_owned();
        if request.path == "/activity" {
            target.push_str("?include=activity");
            for (key, value) in &request.query {
                if matches!(key.as_str(), "range" | "from" | "to" | "sample" | "page") {
                    target.push_str(&format!("&{key}={}", encode_query_value(value)));
                }
            }
        }
        match fetch_state_at(&self.daemon, &target) {
            Ok(state) => {
                self.cached_target = target;
                self.cached = Some(state.clone());
                RawResponse::from_response(&self.render(request, &state, None))
            }
            // A version mismatch is never the stale cache: the
            // daemon answered, with a shape this build does not
            // understand, so the named 503 is the answer even
            // when a previous load cached state.
            Err(error @ StateError::VersionMismatch { .. }) => {
                let last = self.cached.as_ref().map(|state| state.snapshot.snapshot_at);
                RawResponse::from_response(&unreachable_page(&self.daemon, &error, last))
            }
            Err(error) => match self.cached.as_ref().filter(|state| {
                request.path != "/activity"
                    || target == self.cached_target
                    || (self.cached_target == "/api/state" && state.activity.is_none())
            }) {
                Some(state) => {
                    let banner = format!(
                        "<p><mark>Warning</mark> Daemon unreachable at {} ({}) — showing the stale last known state, snapshot at {}.</p>\n",
                        escape_html(&self.daemon.display()),
                        escape_html(&error.to_string()),
                        state.snapshot.snapshot_at
                    );
                    RawResponse::from_response(&self.render(request, state, Some(&banner)))
                }
                None => RawResponse::from_response(&unreachable_page(&self.daemon, &error, None)),
            },
        }
    }

    fn render(
        &self,
        request: &HttpRequest,
        state: &StateDto,
        stale_banner: Option<&str>,
    ) -> Response {
        let (worker_log, entry_view) = if request.path == "/item" && stale_banner.is_none() {
            (
                self.item_worker_log(request, state),
                self.item_entry_view(request, state),
            )
        } else {
            (None, None)
        };
        let mut response =
            webui::route_html(request, state, worker_log.as_ref(), entry_view.as_ref());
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
        )
    }

    fn proxy(&self, request: &HttpRequest, remote: Option<SocketAddr>) -> RawResponse {
        let scope = matches!(
            request.path.as_str(),
            "/api/scope" | "/api/scope/preview" | "/api/scope/apply"
        );
        // Scope is loopback-only for reads too, and a presented
        // credential fails closed there like the daemon: pass
        // it into the check instead of stripping it. The
        // other loopback-only routes gate at this edge for
        // every method, not only POST: forwarding a
        // wrong-method request would let the daemon see this
        // process as its loopback peer and answer method
        // advice (with a presented credential silently
        // stripped) for a refusal fixing the method cannot
        // cure.
        let loopback_only_path =
            scope || freshcrab::api::is_loopback_only_mutation_path(&request.path);
        if loopback_only_path
            && let Some(refusal) =
                Response::loopback_only_refusal(remote, request.authorization.as_deref())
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
                if request.authorization.is_some() {
                    eprintln!(
                        "freshcrab-ui: refused mutation {} from {remote_str} (credential presented on a loopback-only route)",
                        sanitize_for_log(&request.path)
                    );
                } else {
                    eprintln!(
                        "freshcrab-ui: refused mutation {} from {remote_str} (mutation not authorized)",
                        sanitize_for_log(&request.path)
                    );
                }
            }
            return RawResponse::from_response(&refusal);
        }
        let mutation = request.method == "POST" && freshcrab::api::is_mutation_path(&request.path);
        if mutation {
            let remote_str = remote
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            // Update-check, worker-control and scope stay
            // loopback-only at this edge: the bearer token
            // authorizes priority/decide/review-decide, not the
            // wake, cancel/retry or scope endpoints, and the
            // daemon would otherwise see this process as its
            // loopback peer.
            let loopback_only = freshcrab::api::is_loopback_only_mutation_path(&request.path);
            let edge_authorized = if loopback_only {
                freshcrab::api::is_loopback_peer(remote)
            } else {
                mutation_edge_authorized(remote, request.authorization.as_deref())
            };
            // A presented credential on a loopback-only route
            // already failed closed at the any-method edge
            // gate above, matching the daemon handlers.
            if !loopback_only && !edge_authorized {
                eprintln!(
                    "freshcrab-ui: refused mutation {} from {remote_str} (mutation not authorized)",
                    sanitize_for_log(&request.path)
                );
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
                    eprintln!(
                        "freshcrab-ui: refused mutation {} from {remote_str} (content type is not application/json)",
                        sanitize_for_log(&request.path)
                    );
                }
                return RawResponse::from_response(&Response::unsupported_media_type(true));
            }
            // A presented credential is forwarded only to a
            // daemon that advertises token validation. An older
            // daemon's state carries no
            // `mutation_token_configured` (decoding as false)
            // and it ignores `Authorization`, trusting this
            // process as its loopback peer: forwarding would
            // launder any bearer value, from a remote peer or a
            // loopback one presenting an invalid credential.
            // Fail closed on a readable state without the
            // advertisement; a state that cannot be read at all
            // is the usual daemon-unreachable 503, and the
            // mutation is never forwarded either way.
            if !loopback_only && request.authorization.is_some() {
                match fetch_state(&self.daemon) {
                    Ok(state) if state.mutation_token_configured => {}
                    Ok(_) => {
                        eprintln!(
                            "freshcrab-ui: refused mutation {} from {remote_str} (daemon does not advertise token validation)",
                            sanitize_for_log(&request.path)
                        );
                        return RawResponse::from_response(&Response::forbidden(true));
                    }
                    Err(error) => {
                        return RawResponse::from_response(&Response::service_unavailable(
                            true,
                            &format!("daemon unreachable: {error}"),
                        ));
                    }
                }
            }
        }
        let target = request_target(request);
        match daemon_request(
            &self.daemon,
            &request.method,
            &target,
            request.content_type.as_deref(),
            &request.body,
            mutation,
            // Only token-authorized mutations carry the token
            // onward; a read never forwards a credential it does
            // not need, and the loopback-only routes
            // (update-check, worker-control, scope) never carry
            // one.
            (mutation && !freshcrab::api::is_loopback_only_mutation_path(&request.path))
                .then_some(request.authorization.as_deref())
                .flatten(),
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
            Err(e) => RawResponse::from_response(&Response::service_unavailable(
                true,
                &format!("daemon unreachable: {e}"),
            )),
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
         <body><main><h1>Daemon unreachable</h1><p>The freshcrab daemon API at {} could not be used: {}.</p>{last}</main></body></html>",
        freshcrab::api::theme::theme_color_meta(),
        freshcrab::api::theme::THEME_CSS,
        escape_html(&daemon.display()),
        escape_html(&error.to_string())
    );
    Response {
        status: 503,
        reason: "Service Unavailable",
        content_type: "text/html; charset=utf-8",
        body: format!("{body}\n"),
    }
}

/// Bind and serve the UI until the process exits: one request
/// per connection, a panic boundary per connection, socket
/// timeouts. A bind failure is fatal; a non-loopback bind
/// warns loudly (the dashboard has no authentication).
pub fn serve(daemon: DaemonUrl, bind: &str, port: u16) -> std::io::Result<()> {
    let ip: IpAddr = bind
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let listener = TcpListener::bind(SocketAddr::new(ip, port))?;
    // The bound address, not the requested one: --port 0 binds
    // an ephemeral port, and the log must name the real one.
    let addr = listener.local_addr()?;
    if !freshcrab::api::ip_is_loopback(ip) {
        eprintln!(
            "freshcrab-ui: WARNING: listening on {addr}, which is not loopback — the dashboard has no authentication, so anyone who can reach it can read the queue, and mutations from non-loopback peers need the daemon bearer token"
        );
    }
    eprintln!(
        "freshcrab-ui: listening on {addr}, daemon API at {}",
        daemon.display()
    );
    let mut server = UiServer::new(daemon);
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
        let result = catch_unwind(AssertUnwindSafe(|| {
            handle_connection(&mut stream, &mut server)
        }));
        if result.is_err() {
            eprintln!("freshcrab-ui: handler panic, connection dropped");
        }
    }
    Ok(())
}

fn handle_connection(stream: &mut TcpStream, server: &mut UiServer) {
    let deadline = Instant::now() + Duration::from_secs(CONNECTION_TIMEOUT_SECS);
    let peer = stream.peer_addr().ok();
    let response = match read_request(&mut DeadlineReader::new(stream, deadline), deadline, peer) {
        Ok(request) => server.handle(&request, stream.peer_addr().ok()),
        Err(ParseError::Oversized(target)) => {
            freshcrab::api::audit_scope_request(
                "freshcrab-ui",
                target.as_deref(),
                stream.peer_addr().ok(),
                413,
            );
            RawResponse::from_response(&Response::payload_too_large(is_api_target(
                target.as_deref(),
            )))
        }
        Err(ParseError::Malformed(target) | ParseError::Incomplete(target)) => {
            freshcrab::api::audit_scope_request(
                "freshcrab-ui",
                target.as_deref(),
                stream.peer_addr().ok(),
                400,
            );
            RawResponse::from_response(&Response::bad_request(is_api_target(target.as_deref())))
        }
        Err(ParseError::Forbidden(message, target)) => {
            freshcrab::api::audit_scope_request(
                "freshcrab-ui",
                target.as_deref(),
                stream.peer_addr().ok(),
                403,
            );
            RawResponse::from_response(&Response::forbidden_message(true, message))
        }
    };
    let _ = stream.write_all(&response.render());
    let _ = stream.flush();
}

/// Parse a query string into pairs (re-exported for tests and
/// callers building requests).
pub fn query_pairs(query: &str) -> Vec<(String, String)> {
    parse_query(query)
}
