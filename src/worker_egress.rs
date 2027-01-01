//! Allowlisted egress for the opencode worker.
//!
//! The worker container runs with `--network=none`: it has no
//! route to the model provider, to upstream hosts, or to
//! anything else. The one egress path is the daemon-side proxy
//! served here over a Unix socket in the per-run workdir. An
//! in-container forwarder (`freshcrab worker-egress-proxy`)
//! listens on loopback, injects the per-run broker token as
//! `Proxy-Authorization`, and hands each connection to this
//! proxy; the proxy judges the target host and port against
//! `agent.egress_allowlist`, resolves the name daemon-side,
//! refuses the whole answer when any resolved address is not
//! public, and connects to a resolved public address itself.
//! A name the operator did not list, a private or special-use
//! address, and a DNS answer mixing public and non-public
//! addresses all fail closed. The one exception is a local
//! model endpoint the operator lists explicitly as
//! `127.0.0.1:<port>`: plain HTTP only, never CONNECT, and
//! only the model API paths (`/v1/*`, plus `GET /api/tags`
//! for model discovery) forward to it, so a container can
//! reach a model server on the daemon host without gaining
//! a route to anything else on that host. The provider key and the broker
//! token stay readable inside the container; the allowlist is
//! the boundary that decides where they could be sent, so
//! listing a host is a trust decision about that host — and,
//! for CONNECT, about co-tenants sharing its resolved IP
//! (shared hosting / CDN addresses): the proxy connects to a
//! resolved address, so TLS SNI routing at that address is
//! within the blast radius of a listing. Plain HTTP forwards
//! exactly one framed request (Content-Length bytes or a
//! chunked body to its terminator), then half-closes; a
//! pipelined second request is dropped, never forwarded.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::url::redact_url_for_error;

/// The egress proxy socket file name inside the per-run
/// workdir. The workdir mounts at `/work` in the container, so
/// the forwarder reaches the socket at `/work/.egress-proxy`.
pub const EGRESS_SOCKET_FILE: &str = ".egress-proxy";
/// The loopback address the in-container forwarder listens on:
/// the child process's `HTTP_PROXY` / `HTTPS_PROXY` target.
pub const EGRESS_LISTEN: &str = "127.0.0.1:18080";

/// The largest proxy request header block either side reads.
/// Real proxy requests carry a request line and a handful of
/// headers; 64 KiB is generous headroom and bounds what a
/// worker can make the daemon allocate before authorization.
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// How long a connection may take to present its headers.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// How long resolving one upstream name may take. The
/// resolver runs on a detached counted thread
/// (`crate::bounded_net`): past this bound (or the run
/// deadline, or abandon) the handler fails closed and
/// releases its connection slot even if getaddrinfo lingers.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// The total budget for connecting to a resolved upstream,
/// shared across every resolved address: each attempt gets
/// only the time left, never a fresh per-address timeout.
/// An attempt already in flight when the run is abandoned
/// (or its deadline passes) runs to the end of the budget
/// remaining when it started, so its connection slot frees
/// at that attempt's end; nothing is delivered after it —
/// the handler re-checks expiry before writing the CONNECT
/// 200 or the forwarded head.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A tunnel with no bytes in either direction for this long is
/// closed: a stalled peer cannot hold a connection slot for
/// the whole run.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// The most concurrent proxy connections one run may hold.
pub(crate) const MAX_CONNECTIONS: usize = 64;
/// The pump read timeout: short, so the stop flag, the run
/// deadline, and the idle bound are re-checked promptly.
const PUMP_POLL: Duration = Duration::from_millis(500);
/// The longest run deadline the proxy represents as an
/// `Instant`: a configured `max_run_secs` beyond this caps
/// here instead of overflowing `Instant + Duration` (the
/// stop flag and abandon still bound the proxy). A year is
/// far past any real run; the cap only absorbs absurd
/// configuration values.
const MAX_PROXY_DEADLINE: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// One `agent.egress_allowlist` entry: a host (exact,
/// `*.suffix` single-label wildcard, or public IP literal)
/// and the one
/// port it may be reached on. An entry naming no port allows
/// port 443 only; reaching an `http://` upstream takes an
/// explicit entry such as `host:80`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressAllowEntry {
    host: AllowHost,
    port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AllowHost {
    Exact(String),
    Wildcard(String),
    Ip(IpAddr),
    /// A model server on the daemon host, listed explicitly
    /// as `127.0.0.1:<port>`. Plain HTTP model API paths
    /// only; never CONNECT.
    LocalModel,
}

impl EgressAllowEntry {
    /// Parse one allowlist entry: `host`, `*.suffix`, a public
    /// IP literal (`203.0.113.7` is documentation space and
    /// refused; `[2001:4860:4860::8888]` for IPv6), each with
    /// an optional `:port`, or a local model endpoint
    /// `127.0.0.1:<port>` with the port required. Schemes,
    /// paths, userinfo, underscores, single-label names,
    /// `localhost`, and the special-use suffixes (`.localhost`,
    /// `.local`, `.internal`, `.home.arpa`) are refused, as is
    /// any other non-public IP literal: an entry that can only
    /// ever name a denied target fails at config load, not at
    /// first use.
    pub fn parse(raw: &str) -> Result<Self, String> {
        // Deferred: the redacted spelling is only needed
        // when an error is constructed, never on success.
        let shown = || shown_entry(raw);
        if raw.is_empty() || raw.trim() != raw || raw.chars().any(|c| c.is_control() || c == ' ') {
            return Err(format!(
                "egress allowlist entry {shown:?} is not a plain host",
                shown = shown()
            ));
        }
        let (wildcard, rest) = match raw.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, raw),
        };
        if rest.contains('*') {
            return Err(format!(
                "egress allowlist entry {shown:?}: only a leading *. wildcard is allowed",
                shown = shown()
            ));
        }
        // Bracketed IPv6 literal, with an optional port.
        if let Some(rest) = rest.strip_prefix('[') {
            if wildcard {
                return Err(format!(
                    "egress allowlist entry {shown:?}: an IP literal cannot be a wildcard",
                    shown = shown()
                ));
            }
            let Some((inside, tail)) = rest.split_once(']') else {
                return Err(format!(
                    "egress allowlist entry {shown:?} is not a plain host",
                    shown = shown()
                ));
            };
            let port = parse_port_tail(raw, tail)?;
            let ip: IpAddr = inside.parse().map_err(|_| {
                format!(
                    "egress allowlist entry {shown:?} is not a plain host",
                    shown = shown()
                )
            })?;
            if !matches!(ip, IpAddr::V6(_)) || !is_public_ip(ip) {
                return Err(format!(
                    "egress allowlist entry {shown:?}: only a public IP literal may be listed",
                    shown = shown()
                ));
            }
            return Ok(Self {
                host: AllowHost::Ip(ip),
                port,
            });
        }
        if rest.contains(['[', ']']) {
            return Err(format!(
                "egress allowlist entry {shown:?} is not a plain host",
                shown = shown()
            ));
        }
        let (host, port, explicit_port) = match rest.split_once(':') {
            Some((host, port)) => {
                if port.contains(':') {
                    return Err(format!(
                        "egress allowlist entry {shown:?}: an IPv6 literal needs brackets",
                        shown = shown()
                    ));
                }
                (host, parse_port(raw, port)?, true)
            }
            None => (rest, 443, false),
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            if wildcard {
                return Err(format!(
                    "egress allowlist entry {shown:?}: an IP literal cannot be a wildcard",
                    shown = shown()
                ));
            }
            if ip == IpAddr::V4(Ipv4Addr::LOCALHOST) {
                if !explicit_port {
                    return Err(format!(
                        "egress allowlist entry {shown:?}: a local model endpoint needs an explicit port",
                        shown = shown()
                    ));
                }
                return Ok(Self {
                    host: AllowHost::LocalModel,
                    port,
                });
            }
            if !is_public_ip(ip) {
                return Err(format!(
                    "egress allowlist entry {shown:?}: only a public IP literal may be listed",
                    shown = shown()
                ));
            }
            return Ok(Self {
                host: AllowHost::Ip(ip),
                port,
            });
        }
        let name = normalize_hostname(host).map_err(|_| {
            format!(
                "egress allowlist entry {shown:?} is not a plain host",
                shown = shown()
            )
        })?;
        if special_use_name(&name) {
            return Err(format!(
                "egress allowlist entry {shown:?}: localhost and special-use names are never allowed",
                shown = shown()
            ));
        }
        if name.split('.').count() < 2 {
            return Err(format!(
                "egress allowlist entry {shown:?}: a host needs at least two labels",
                shown = shown()
            ));
        }
        Ok(Self {
            host: if wildcard {
                AllowHost::Wildcard(name)
            } else {
                AllowHost::Exact(name)
            },
            port,
        })
    }

    /// The one port this entry allows.
    pub fn port(&self) -> u16 {
        self.port
    }

    fn matches(&self, host: &NormalizedHost, port: u16) -> bool {
        if self.port != port {
            return false;
        }
        match (&self.host, host) {
            (AllowHost::Exact(name), NormalizedHost::Name(candidate)) => name == candidate,
            // TLS wildcard semantics: exactly one label in
            // front of the suffix. `*.example.com` matches
            // `www.example.com`, never the apex and never
            // `a.b.example.com`; a deeper host needs its own
            // entry (exact, or `*.b.example.com`).
            (AllowHost::Wildcard(suffix), NormalizedHost::Name(candidate)) => candidate
                .strip_suffix(suffix.as_str())
                .and_then(|prefix| prefix.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.')),
            (AllowHost::Ip(ip), NormalizedHost::Ip(candidate)) => ip == candidate,
            (AllowHost::LocalModel, NormalizedHost::Ip(candidate)) => {
                *candidate == IpAddr::V4(Ipv4Addr::LOCALHOST)
            }
            (AllowHost::LocalModel, NormalizedHost::Name(candidate)) => {
                candidate == LOCAL_MODEL_HOST
            }
            _ => false,
        }
    }

    /// Whether this entry is a local model endpoint.
    pub fn is_local_model(&self) -> bool {
        matches!(self.host, AllowHost::LocalModel)
    }
}

/// The reserved request host naming the listed local model
/// endpoint. Agent HTTP clients commonly bypass the proxy
/// for loopback literals, so the provider base URL names
/// this host instead; it is not a DNS name, resolves
/// nowhere, and the proxy maps it onto the listed
/// `127.0.0.1:<port>` endpoint or refuses it.
pub const LOCAL_MODEL_HOST: &str = "freshcrab-local-model";

fn is_local_model_host(host: &str) -> bool {
    host.strip_suffix('.')
        .unwrap_or(host)
        .eq_ignore_ascii_case(LOCAL_MODEL_HOST)
}

/// Whether the allowlist lists a local model endpoint for
/// exactly this port, addressed by loopback literal or by
/// the reserved local-model host name.
fn local_model_listed(allowlist: &[EgressAllowEntry], host: &str, port: u16) -> bool {
    (is_local_model_host(host) || host.parse::<IpAddr>() == Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)))
        && allowlist
            .iter()
            .any(|entry| entry.is_local_model() && entry.port == port)
}

/// The plain-HTTP paths a local model endpoint serves: the
/// OpenAI-compatible model API under `/v1/`, plus model
/// discovery at `GET /api/tags`. Everything else on that
/// host — model management included — stays unreachable.
fn local_model_path_allowed(method: &str, path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    if path.contains('\\')
        || path.split('/').any(|segment| {
            let segment = segment.to_ascii_lowercase();
            segment == "."
                || segment == ".."
                || segment.contains("%2e")
                || segment.contains("%2f")
                || segment.contains("%5c")
        })
    {
        return false;
    }
    path.starts_with("/v1/") || (method == "GET" && path == "/api/tags")
}

impl std::fmt::Display for EgressAllowEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.host {
            AllowHost::Exact(name) => write!(f, "{name}")?,
            AllowHost::Wildcard(suffix) => write!(f, "*.{suffix}")?,
            AllowHost::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]")?,
            AllowHost::Ip(ip) => write!(f, "{ip}")?,
            AllowHost::LocalModel => write!(f, "127.0.0.1")?,
        }
        if self.port != 443 || self.is_local_model() {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

/// An allowlist entry safe to echo in an error: the URL
/// redactor's reading (a schemeless host-shaped value is
/// ambiguous with a dotted credential and redacts; the
/// `localhost` literal echoes), with a validated bracketed
/// IPv6 hostport kept — structural, never secret.
fn shown_entry(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("*.") {
        let shown = redact_url_for_error(rest);
        return if shown == "<redacted>" {
            shown
        } else {
            format!("*.{shown}")
        };
    }
    if let Some(rest) = raw.strip_prefix('[')
        && let Some((inside, tail)) = rest.split_once(']')
        && inside
            .parse::<IpAddr>()
            .is_ok_and(|ip| matches!(ip, IpAddr::V6(_)))
        && (tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())))
    {
        return raw.to_string();
    }
    redact_url_for_error(raw)
}

/// Parse the configured allowlist: every entry validated,
/// duplicates after normalization dropped first-seen, like the
/// other config lists. Entries are not trimmed: surrounding
/// whitespace refuses here exactly as in
/// `EgressAllowEntry::parse`, one reading everywhere.
pub fn parse_allowlist(entries: &[String]) -> Result<Vec<EgressAllowEntry>, String> {
    let mut out: Vec<EgressAllowEntry> = Vec::new();
    for raw in entries {
        let entry = EgressAllowEntry::parse(raw)?;
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    Ok(out)
}

fn parse_port(raw: &str, text: &str) -> Result<u16, String> {
    let shown = || shown_entry(raw);
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(format!(
            "egress allowlist entry {shown:?} has an invalid port",
            shown = shown()
        ));
    }
    match text.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!(
            "egress allowlist entry {shown:?} has an invalid port",
            shown = shown()
        )),
        Ok(port) => Ok(port),
    }
}

fn parse_port_tail(raw: &str, tail: &str) -> Result<u16, String> {
    let shown = || shown_entry(raw);
    if tail.is_empty() {
        return Ok(443);
    }
    let Some(port) = tail.strip_prefix(':') else {
        return Err(format!(
            "egress allowlist entry {shown:?} is not a plain host",
            shown = shown()
        ));
    };
    parse_port(raw, port)
}

/// A target host after normalization: a lowercase hostname
/// with any trailing dot stripped, or an IP literal.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NormalizedHost {
    Name(String),
    Ip(IpAddr),
}

/// Normalize and validate a hostname: ASCII labels of letters,
/// digits, and interior hyphens (punycode `xn--` included),
/// lowercased, one trailing dot stripped. A numeric final
/// label or a `0x` label is an IP literal in disguise and is
/// refused rather than resolved.
fn normalize_hostname(raw: &str) -> Result<String, String> {
    // Deferred: redaction parses and allocates, and the
    // spelling is only needed when an error is constructed
    // — never on the successful connection path.
    let shown = || redact_url_for_error(raw);
    let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return Err(format!(
            "host {shown:?} is not a plain hostname",
            shown = shown()
        ));
    }
    let labels: Vec<&str> = name.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || label.starts_with("0x")
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "host {shown:?} is not a plain hostname",
                shown = shown()
            ));
        }
    }
    if labels
        .last()
        .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "host {shown:?} is not a plain hostname",
            shown = shown()
        ));
    }
    Ok(name)
}

/// Names that name this host or a private naming realm, never
/// a public upstream.
pub(crate) fn special_use_name(name: &str) -> bool {
    name == "localhost"
        || name.ends_with(".localhost")
        || name.ends_with(".local")
        || name.ends_with(".internal")
        // Cluster service names (`*.svc`, `*.svc.cluster.local`
        // via `.local` above) are internal-only.
        || name.ends_with(".svc")
        || name == "home.arpa"
        || name.ends_with(".home.arpa")
}

fn normalize_host(raw: &str) -> Result<NormalizedHost, String> {
    let raw = raw
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(NormalizedHost::Ip(ip));
    }
    Ok(NormalizedHost::Name(normalize_hostname(raw)?))
}

/// Whether an address is a public unicast address the proxy
/// may connect to. Everything else — private, loopback,
/// link-local, multicast, broadcast, unspecified, CGNAT,
/// documentation, benchmarking, reserved, and the
/// translation/embedding prefixes whose inner address the
/// proxy cannot judge — is denied.
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0, _, _)
            | (10, _, _)
            | (100, 64..=127, _)
            | (127, _, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0)
            | (192, 0, 2)
            | (192, 12, 109)
            | (192, 31, 196)
            | (192, 52, 193)
            | (192, 88, 99)
            | (192, 168, _)
            | (192, 175, 48)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224..=255, _, _)
    )
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    // Global unicast is 2000::/3; loopback, ULA, link-local,
    // multicast, unspecified, and IPv4-mapped forms all sit
    // outside it.
    if seg[0] & 0xe000 != 0x2000 {
        return false;
    }
    !matches!(
        (seg[0], seg[1]),
        // Teredo, benchmarking, AMT, ORCHID, documentation.
        (0x2001, 0x0000)
            | (0x2001, 0x0002)
            | (0x2001, 0x0003)
            | (0x2001, 0x0db8)
            // 6to4 embeds an IPv4 address the judge cannot see.
            | (0x2002, _)
            // SRv6 SIDs.
            | (0x5f00, _)
    ) && !(seg[0] == 0x2001 && seg[1] & 0xfff0 == 0x0020)
        && !(seg[0] == 0x2001 && seg[1] & 0xfff0 == 0x0010)
        && !(seg[0] == 0x3fff && seg[1] & 0xf000 == 0)
}

/// Judge one target against the allowlist: the host must be
/// listed for exactly this port (a `*.suffix` entry matches
/// exactly one label in front of the suffix, never the apex
/// and never a deeper subdomain), a special-use name is denied
/// even if listed, and an IP literal must be public and
/// listed exactly — or be the local model endpoint listed
/// for exactly this port.
pub fn judge(allowlist: &[EgressAllowEntry], host: &str, port: u16) -> Result<(), String> {
    let normalized = normalize_host(host)?;
    match &normalized {
        NormalizedHost::Name(name) if special_use_name(name) => {
            return Err(format!("egress to {host} is denied"));
        }
        NormalizedHost::Ip(ip)
            if !is_public_ip(*ip) && !local_model_listed(allowlist, host, port) =>
        {
            return Err(format!("egress to {host} is denied"));
        }
        _ => {}
    }
    if allowlist
        .iter()
        .any(|entry| entry.matches(&normalized, port))
    {
        Ok(())
    } else {
        Err(format!("egress to {host}:{port} is not allowlisted"))
    }
}

/// Judge a DNS answer for an allowlisted target: an empty
/// answer denies, and any non-public address in the answer
/// denies the whole answer, so a name cannot smuggle a
/// private address in beside a public one. The returned
/// socket addresses are the only ones the proxy connects to;
/// the name is never re-resolved at connect time.
fn judge_resolved(
    allowlist: &[EgressAllowEntry],
    host: &str,
    port: u16,
    resolved: Vec<IpAddr>,
) -> Result<Vec<SocketAddr>, String> {
    judge(allowlist, host, port)?;
    if local_model_listed(allowlist, host, port) {
        // The local model endpoint resolves to loopback by
        // construction; anything else in the answer denies.
        if resolved == [IpAddr::V4(Ipv4Addr::LOCALHOST)] {
            return Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]);
        }
        return Err(format!(
            "egress to {host}:{port} resolved away from the local model endpoint; refusing"
        ));
    }
    if resolved.is_empty() {
        return Err(format!("egress to {host}:{port} resolved to no address"));
    }
    if let Some(ip) = resolved.iter().find(|ip| !is_public_ip(**ip)) {
        return Err(format!(
            "egress to {host}:{port} resolved to non-public address {ip}; refusing the whole answer"
        ));
    }
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for ip in resolved {
        let addr = SocketAddr::new(ip, port);
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    Ok(addrs)
}

/// A broker token the forwarder may place in a header: one
/// non-blank token with no whitespace or control characters,
/// so a malformed environment value cannot inject headers.
fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
}

/// How the proxy resolves a judged name. Production resolves
/// daemon-side through the system resolver; tests inject a
/// canned answer, including mixed public/private answers.
pub(crate) type Resolver = Arc<dyn Fn(&str, u16) -> std::io::Result<Vec<IpAddr>> + Send + Sync>;
/// How the proxy connects to a judged address. Production
/// connects to the resolved public address itself; tests map
/// the judged address onto a local upstream.
pub(crate) type Connector =
    Arc<dyn Fn(SocketAddr, Duration) -> std::io::Result<TcpStream> + Send + Sync>;

fn production_resolver() -> Resolver {
    Arc::new(|host: &str, port: u16| {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        (host, port)
            .to_socket_addrs()
            .map(|addrs| addrs.map(|addr| addr.ip()).collect())
            .map_err(|e| std::io::Error::new(e.kind(), format!("cannot resolve {host}: {e}")))
    })
}

fn production_connector() -> Connector {
    Arc::new(|addr, timeout| TcpStream::connect_timeout(&addr, timeout))
}

struct ProxyCtx {
    allowlist: Vec<EgressAllowEntry>,
    token: String,
    stop: Arc<AtomicBool>,
    deadline: Instant,
    resolver: Resolver,
    connector: Connector,
    active: Arc<AtomicUsize>,
}

/// One held connection slot: dropping the guard releases it,
/// so a handler panic or a failed thread spawn (the closure
/// is dropped unrun) cannot leak one of the bounded slots.
struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ProxyCtx {
    fn expired(&self) -> bool {
        self.stop.load(Ordering::SeqCst) || Instant::now() >= self.deadline
    }
    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

/// A running egress proxy: the stop flag and the socket path.
/// The serving thread exits at the run deadline, on `stop`, or
/// when the socket file is removed.
pub struct EgressHandle {
    stop: Arc<AtomicBool>,
    socket_path: PathBuf,
    socket_id: Option<(u64, u64)>,
}

impl EgressHandle {
    /// Stop serving and remove the socket file. Idempotent.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        crate::worker_broker::remove_own_socket(&self.socket_path, self.socket_id);
    }
}

/// Live egress proxies by run id, so collect and abandon paths
/// can stop a run's proxy without holding the handle. The
/// registry is separate from the broker's; every production
/// site that abandons the broker abandons the proxy beside it.
type EgressRegistry = Mutex<Vec<(String, Arc<AtomicBool>, PathBuf, Option<(u64, u64)>)>>;
static PROXIES: EgressRegistry = Mutex::new(Vec::new());

/// Register a proxy under its run id. A proxy already
/// registered for the run is stopped first: abandon must stop
/// every proxy the run ever had, never only the newest.
pub fn register(run_id: &str, handle: &EgressHandle) {
    {
        let mut proxies = crate::worker_broker::lock_recovering(&PROXIES);
        proxies.retain(|(id, stop, path, socket)| {
            if id == run_id {
                stop.store(true, Ordering::SeqCst);
                crate::worker_broker::remove_own_socket(path, *socket);
                false
            } else {
                true
            }
        });
        proxies.push((
            run_id.to_string(),
            Arc::clone(&handle.stop),
            handle.socket_path.clone(),
            handle.socket_id,
        ));
    }
}

/// Whether a proxy is registered for the run: the queue's
/// merged-away capture keys on it beside the broker, so a run
/// whose broker already stopped still retires its proxy.
pub(crate) fn registered(run_id: &str) -> bool {
    crate::worker_broker::lock_recovering(&PROXIES)
        .iter()
        .any(|(id, ..)| id == run_id)
}

/// Stop and forget one run's proxy. Unknown runs are a no-op:
/// a daemon restart orphans the socket, and the worker then
/// fails closed at its next egress attempt.
pub fn abandon(run_id: &str) {
    {
        let mut proxies = crate::worker_broker::lock_recovering(&PROXIES);
        proxies.retain(|(id, stop, path, socket)| {
            if id == run_id {
                stop.store(true, Ordering::SeqCst);
                crate::worker_broker::remove_own_socket(path, *socket);
                false
            } else {
                true
            }
        });
    }
}

/// Removes the bound socket file on drop while armed: every
/// `serve_with` error path after bind cleans up, and success
/// disarms it because the serving thread owns removal then.
struct SocketFileGuard {
    path: PathBuf,
    id: Option<(u64, u64)>,
    armed: bool,
}

impl Drop for SocketFileGuard {
    fn drop(&mut self) {
        if self.armed {
            match self.id {
                Some(_) => crate::worker_broker::remove_own_socket(&self.path, self.id),
                // The socket was just bound by this call and
                // its identity could not be read: remove the
                // path directly rather than leave it behind.
                None => {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }
    }
}

/// Bind and serve one run's egress proxy in the workdir.
/// Binding fails the spawn closed: a worker with no proxy has
/// no egress at all under `--network=none`, and spawning it
/// would only strand the run. An empty allowlist refuses
/// here too, so a hand-built settings value cannot serve an
/// unrestricted or a silently useless proxy.
pub fn serve(
    workdir: &Path,
    run_id: &str,
    allowlist: Vec<EgressAllowEntry>,
    token: String,
    deadline: Duration,
) -> Result<EgressHandle, String> {
    serve_with(
        workdir,
        run_id,
        allowlist,
        token,
        deadline,
        production_resolver(),
        production_connector(),
    )
}

pub(crate) fn serve_with(
    workdir: &Path,
    run_id: &str,
    allowlist: Vec<EgressAllowEntry>,
    token: String,
    deadline: Duration,
    resolver: Resolver,
    connector: Connector,
) -> Result<EgressHandle, String> {
    if allowlist.is_empty() {
        return Err(
            "worker egress allowlist is empty: refusing to serve an egress proxy".to_string(),
        );
    }
    if !valid_token(&token) {
        return Err(
            "worker egress proxy token is empty or malformed: refusing to serve".to_string(),
        );
    }
    // Cap and check the deadline before binding anything: an
    // absurd max_run_secs must fail the spawn closed with an
    // error, never panic on Instant overflow after the socket
    // exists.
    let deadline_instant = Instant::now()
        .checked_add(deadline.min(MAX_PROXY_DEADLINE))
        .ok_or_else(|| {
            "worker egress proxy deadline is not representable: refusing to serve".to_string()
        })?;
    let socket_path = workdir.join(EGRESS_SOCKET_FILE);
    let _ = std::fs::remove_file(&socket_path);
    // The host workdir can exceed sockaddr_un even though the
    // in-container /work path is short: Linux binds through
    // /proc/self/fd, other platforms bind directly and fail
    // closed when the address does not fit.
    #[cfg(target_os = "linux")]
    let directory = std::fs::File::open(workdir).map_err(|e| {
        format!(
            "cannot open the run workdir {} for the worker egress proxy: {e}",
            workdir.display()
        )
    })?;
    #[cfg(target_os = "linux")]
    let bind_path = {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!(
            "/proc/self/fd/{}/{EGRESS_SOCKET_FILE}",
            directory.as_raw_fd()
        ))
    };
    #[cfg(not(target_os = "linux"))]
    let bind_path = socket_path.clone();
    let listener = UnixListener::bind(&bind_path).map_err(|e| {
        format!(
            "cannot bind the worker egress proxy socket {}: {e}",
            socket_path.display()
        )
    })?;
    // Every error path after bind removes the socket file:
    // the guard owns cleanup until the serving thread does.
    let bound_id = crate::worker_broker::socket_id(&socket_path);
    let mut socket_guard = SocketFileGuard {
        path: socket_path.clone(),
        id: bound_id,
        armed: true,
    };
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot set the worker egress proxy socket nonblocking: {e}"))?;
    // Owner-only: the token is the authorization, and the
    // socket needs no wider reach than the worker's own uid. A
    // chmod failure fails the spawn closed instead of silently
    // leaving the wider umask mode.
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) =
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        {
            return Err(format!(
                "cannot set the worker egress proxy socket {} owner-only: {e}",
                socket_path.display()
            ));
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let ctx = Arc::new(ProxyCtx {
        allowlist,
        token,
        stop: Arc::clone(&stop),
        deadline: deadline_instant,
        resolver,
        connector,
        active: Arc::new(AtomicUsize::new(0)),
    });
    let thread_path = socket_path.clone();
    let spawned = std::thread::Builder::new()
        .name(format!("worker-egress-{run_id}"))
        .spawn(move || {
            #[cfg(target_os = "linux")]
            let _directory = directory;
            while !ctx.expired() {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if ctx.active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                            ctx.active.fetch_sub(1, Ordering::SeqCst);
                            let mut stream = stream;
                            respond(&mut stream, 503, "Service Unavailable", &[]);
                            continue;
                        }
                        let conn_ctx = Arc::clone(&ctx);
                        let guard = ActiveGuard(Arc::clone(&ctx.active));
                        // A failed spawn drops the closure and
                        // its guard, releasing the slot; a
                        // handler panic unwinds through the
                        // guard the same way.
                        let _ = std::thread::Builder::new()
                            .name("worker-egress-conn".to_string())
                            .spawn(move || {
                                let _guard = guard;
                                handle_connection(stream, &conn_ctx);
                            });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
            crate::worker_broker::remove_own_socket(&thread_path, bound_id);
        });
    match spawned {
        Ok(_) => socket_guard.armed = false,
        Err(e) => {
            return Err(format!("cannot spawn the worker egress proxy thread: {e}"));
        }
    }
    Ok(EgressHandle {
        stop,
        socket_path,
        socket_id: bound_id,
    })
}

/// One parsed proxy request header block.
struct ParsedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl ParsedRequest {
    fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Read one header block: bytes up to and including the blank
/// line, plus any bytes already read past it (a CONNECT
/// tunnel's first bytes, an HTTP body). The block is capped;
/// a peer that never terminates its headers is cut off at the
/// cap instead of buffering without bound.
#[cfg(test)]
fn read_header_block<R: Read>(reader: &mut R) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut scanned = 0;
    loop {
        if let Some(end) = header_block_end(&buf, scanned) {
            if end > MAX_HEADER_BYTES {
                return Err(invalid_data("proxy headers exceed the size bound"));
            }
            let leftover = buf.split_off(end);
            return Ok((buf, leftover));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(invalid_data("proxy headers exceed the size bound"));
        }
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Err(invalid_data("proxy connection closed before its headers"));
        }
        scanned = buf.len();
        buf.extend_from_slice(&chunk[..read]);
    }
}

/// A stream whose read timeout the header phase can shrink
/// as its total deadline approaches.
trait HeaderStream: Read {
    fn set_header_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()>;
}

impl HeaderStream for UnixStream {
    fn set_header_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(timeout)
    }
}

impl HeaderStream for TcpStream {
    fn set_header_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(timeout)
    }
}

/// Read one header block under a total deadline: the read
/// timeout is recomputed from the time left before every
/// read, so a slowloris drip cannot reset the clock byte by
/// byte, and the stop flag is re-checked at least every
/// `PUMP_POLL`. Both the daemon proxy (deadline = the sooner
/// of the header bound and the run deadline) and the
/// forwarder (the header bound) read through here.
fn read_header_block_deadline<S: HeaderStream>(
    stream: &mut S,
    deadline: Instant,
    stop: &AtomicBool,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut scanned = 0;
    loop {
        if let Some(end) = header_block_end(&buf, scanned) {
            if end > MAX_HEADER_BYTES {
                return Err(invalid_data("proxy headers exceed the size bound"));
            }
            // The stop or the deadline can land while the
            // completing read is in flight: the block is
            // refused at delivery, not handed over late.
            if stop.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "proxy headers stopped",
                ));
            }
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "proxy headers exceeded their total deadline",
                ));
            }
            let leftover = buf.split_off(end);
            return Ok((buf, leftover));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(invalid_data("proxy headers exceed the size bound"));
        }
        let now = Instant::now();
        if stop.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "proxy headers stopped",
            ));
        }
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "proxy headers exceeded their total deadline",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        stream.set_header_read_timeout(Some(remaining.min(PUMP_POLL)))?;
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(invalid_data("proxy connection closed before its headers"));
            }
            Ok(read) => {
                scanned = buf.len();
                buf.extend_from_slice(&chunk[..read]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// The end of the header block in `buf`, resuming the scan
/// at `scanned`: the caller has already established that no
/// delimiter ends within the first `scanned` bytes, so a
/// delimiter completing in the new bytes starts at most
/// three bytes before `scanned` (a split `\r\n\r\n`).
/// Resuming there keeps short reads linear instead of
/// rescanning the whole accumulated buffer per read.
fn header_block_end(buf: &[u8], scanned: usize) -> Option<usize> {
    let from = scanned.saturating_sub(3).min(buf.len());
    let crlf = buf[from..]
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| from + at + 4);
    let lf = buf[from..]
        .windows(2)
        .position(|window| window == b"\n\n")
        .map(|at| from + at + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn invalid_data(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.to_string())
}

/// Parse a header block strictly: one request line
/// (`METHOD target HTTP/1.0|1.1`) and `Name: value` headers.
/// Folded headers, control characters, and non-ASCII bytes
/// refuse: the proxy forwards what it parsed, never a second
/// reading of the same bytes.
fn parse_request(block: &[u8]) -> Result<ParsedRequest, String> {
    let text =
        std::str::from_utf8(block).map_err(|_| "proxy headers are not valid UTF-8".to_string())?;
    if text
        .chars()
        .any(|c| c.is_control() && c != '\r' && c != '\n' && c != '\t')
        || text.replace("\r\n", "").contains('\r')
    {
        // A lone CR inside a header value would reach the
        // upstream as a second line ending on parsers that
        // split on it: header injection, refused here.
        return Err("proxy headers carry control characters".to_string());
    }
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("proxy request line is malformed".to_string());
    };
    if method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        || target.is_empty()
        || target.contains(char::is_whitespace)
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return Err("proxy request line is malformed".to_string());
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return Err("proxy headers are folded".to_string());
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err("proxy header line is malformed".to_string());
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("proxy header name is malformed".to_string());
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Ok(ParsedRequest {
        method: method.to_string(),
        target: target.to_string(),
        headers,
    })
}

/// The `Proxy-Authorization: Bearer <token>` check: exactly
/// one header, the bearer scheme, and a constant-time token
/// comparison shared with the broker.
fn authorized(request: &ParsedRequest, token: &str) -> bool {
    let mut values = request.header_values("proxy-authorization");
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let mut parts = value.split_whitespace();
    let (Some(scheme), Some(presented), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    scheme.eq_ignore_ascii_case("bearer")
        && crate::digest::constant_time_eq(presented.as_bytes(), token.as_bytes())
}

/// Parse an authority (`host`, `host:port`, `[v6]`,
/// `[v6]:port`) with a default port. Userinfo, paths, and
/// bare IPv6 refuse.
fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if authority.is_empty() || authority.contains(['@', '/', '?', '#', '%', ' ', '\t']) {
        return Err(format!("proxy authority {authority:?} is malformed"));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((inside, tail)) = rest.split_once(']') else {
            return Err(format!("proxy authority {authority:?} is malformed"));
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port) = tail.strip_prefix(':') {
            parse_authority_port(authority, port)?
        } else {
            return Err(format!("proxy authority {authority:?} is malformed"));
        };
        // Validate the literal here so a bracketed name cannot
        // reach the judge spelled as an address.
        if !matches!(inside.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
            return Err(format!("proxy authority {authority:?} is malformed"));
        }
        return Ok((inside.to_string(), port));
    }
    if authority.contains(['[', ']']) {
        return Err(format!("proxy authority {authority:?} is malformed"));
    }
    match authority.split_once(':') {
        Some((host, port)) => {
            if host.is_empty() || port.contains(':') {
                return Err(format!("proxy authority {authority:?} is malformed"));
            }
            Ok((host.to_string(), parse_authority_port(authority, port)?))
        }
        None => Ok((authority.to_string(), default_port)),
    }
}

fn parse_authority_port(authority: &str, text: &str) -> Result<u16, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("proxy authority {authority:?} has an invalid port"));
    }
    match text.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("proxy authority {authority:?} has an invalid port")),
        Ok(port) => Ok(port),
    }
}

fn respond<W: Write>(writer: &mut W, code: u16, reason: &str, extra: &[(&str, &str)]) {
    let body = format!("{code} {reason}\n");
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = writer.write_all(head.as_bytes());
    let _ = writer.write_all(body.as_bytes());
    let _ = writer.flush();
}

/// A stream the pump can half-close and time out: the
/// worker-side Unix socket and the upstream TCP socket.
trait PumpStream: Read + Write + Send + 'static {
    fn shutdown_write(&self);
    fn set_pump_timeouts(&self);
    fn try_clone_stream(&self) -> std::io::Result<Self>
    where
        Self: Sized;
}

impl PumpStream for UnixStream {
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
    fn set_pump_timeouts(&self) {
        let _ = self.set_read_timeout(Some(PUMP_POLL));
        let _ = self.set_write_timeout(Some(PUMP_POLL));
    }
    fn try_clone_stream(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
}

impl PumpStream for TcpStream {
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
    fn set_pump_timeouts(&self) {
        let _ = self.set_read_timeout(Some(PUMP_POLL));
        let _ = self.set_write_timeout(Some(PUMP_POLL));
    }
    fn try_clone_stream(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
}

/// Copy one direction until EOF, the stop flag, the run
/// deadline, or the shared idle bound; a chunk whose read
/// was in flight when the stop or the deadline landed is
/// dropped, not written. EOF half-closes the
/// peer so the other direction can drain its answer. With a
/// framed limiter (the plain-HTTP client direction) copying
/// stops at the exact end of the one framed body — or at the
/// first malformed framing byte — and half-closes upstream:
/// anything pipelined past the body is dropped, never
/// forwarded to the judged address.
/// Write one chunk in bounded slices, re-judging the stop
/// flag, the deadline and the shared idle bound between
/// them: a chunk blocked in a single `write_all` could
/// otherwise land whole after any of them fired, and a
/// peer that stops reading would pin the direction until
/// the run deadline. The write timeout is the poll
/// cadence; bytes the peer accepts count as activity, so
/// a slow but progressing write is not idle. Bytes already
/// accepted before a bound fires are the peer's, the
/// remainder is dropped.
fn write_bounded<W: PumpStream>(
    to: &mut W,
    mut bytes: &[u8],
    stop: &AtomicBool,
    deadline: Instant,
    activity: &Mutex<Instant>,
) -> bool {
    while !bytes.is_empty() {
        if stop.load(Ordering::SeqCst)
            || Instant::now() >= deadline
            || crate::worker_broker::lock_recovering(activity).elapsed() >= IDLE_TIMEOUT
        {
            return false;
        }
        match to.write(bytes) {
            Ok(0) => return false,
            Ok(written) => {
                bytes = &bytes[written..];
                *crate::worker_broker::lock_recovering(activity) = Instant::now();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return false,
        }
    }
    true
}

fn pump_direction<R: PumpStream, W: PumpStream>(
    mut from: R,
    mut to: W,
    stop: &AtomicBool,
    deadline: Instant,
    activity: &Mutex<Instant>,
    mut limiter: Option<FramedBody>,
    response_done: Option<&AtomicBool>,
) {
    from.set_pump_timeouts();
    to.set_pump_timeouts();
    let mut buf = [0u8; 16 * 1024];
    loop {
        if stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
            break;
        }
        if crate::worker_broker::lock_recovering(activity).elapsed() >= IDLE_TIMEOUT {
            break;
        }
        if limiter.as_ref().is_some_and(FramedBody::is_done) {
            // A local model server reads the half-close as a
            // client disconnect and cancels the request, so
            // that direction parks — forwarding nothing more
            // — until the response drains instead.
            match response_done {
                Some(done) if !done.load(Ordering::SeqCst) => {
                    std::thread::sleep(PUMP_POLL);
                    continue;
                }
                _ => break,
            }
        }
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => {
                // The stop or the deadline can land while the
                // read is in flight: the chunk it returned is
                // dropped, never written after either.
                if stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
                    break;
                }
                *crate::worker_broker::lock_recovering(activity) = Instant::now();
                // Unframed bytes write straight from the read
                // buffer; only the framed limiter allocates,
                // because it rewrites and truncates the body.
                let ok = match &mut limiter {
                    Some(limiter) => {
                        let (forwarded, ok) = limiter.feed(&buf[..read]);
                        if !forwarded.is_empty()
                            && !write_bounded(&mut to, &forwarded, stop, deadline, activity)
                        {
                            break;
                        }
                        ok
                    }
                    None => {
                        if !write_bounded(&mut to, &buf[..read], stop, deadline, activity) {
                            break;
                        }
                        true
                    }
                };
                let _ = to.flush();
                if !ok {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    if response_done.is_none() {
        to.shutdown_write();
    }
}

/// Pump both directions between the client and the upstream.
/// `initial` is the client bytes already read past the
/// headers; they reach the upstream first, through the same
/// framing limiter as the rest of the client direction.
/// `framing` is `None` only for a CONNECT tunnel; plain HTTP
/// forwards exactly its one framed body. A failed response
/// thread spawn closes both directions instead of panicking
/// the connection thread (whose slot guard then releases).
fn pump_both<C: PumpStream, U: PumpStream>(
    client: C,
    upstream: U,
    initial: &[u8],
    stop: &Arc<AtomicBool>,
    deadline: Instant,
    framing: Option<BodyFraming>,
    keep_upstream_open: bool,
) {
    let activity = Arc::new(Mutex::new(Instant::now()));
    let (Ok(client_read), Ok(mut upstream_write)) =
        (client.try_clone_stream(), upstream.try_clone_stream())
    else {
        client.shutdown_write();
        upstream.shutdown_write();
        return;
    };
    let thread_stop = Arc::clone(stop);
    let thread_activity = Arc::clone(&activity);
    let response_done = Arc::new(AtomicBool::new(false));
    let thread_response_done = Arc::clone(&response_done);
    let upstream_to_client = std::thread::Builder::new()
        .name("worker-egress-response".to_string())
        .spawn(move || {
            pump_direction(
                upstream,
                client,
                &thread_stop,
                deadline,
                &thread_activity,
                None,
                None,
            );
            thread_response_done.store(true, Ordering::SeqCst);
        });
    let upstream_to_client = match upstream_to_client {
        Ok(handle) => handle,
        Err(_) => {
            upstream_write.shutdown_write();
            client_read.shutdown_write();
            return;
        }
    };
    // Leftover bytes are delivery too: if the stop flag or
    // the deadline landed before the pump starts, they never
    // reach the upstream.
    if stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
        upstream_write.shutdown_write();
        client_read.shutdown_write();
        let _ = upstream_to_client.join();
        return;
    }
    let mut limiter = framing.map(FramedBody::new);
    if !initial.is_empty() {
        upstream_write.set_pump_timeouts();
        let written = match &mut limiter {
            Some(limiter) => {
                let (forwarded, ok) = limiter.feed(initial);
                (forwarded.is_empty()
                    || write_bounded(&mut upstream_write, &forwarded, stop, deadline, &activity))
                    && ok
            }
            None => write_bounded(&mut upstream_write, initial, stop, deadline, &activity),
        };
        if !written {
            upstream_write.shutdown_write();
            let _ = upstream_to_client.join();
            return;
        }
        let _ = upstream_write.flush();
    }
    pump_direction(
        client_read,
        upstream_write,
        stop,
        deadline,
        &activity,
        limiter,
        keep_upstream_open.then_some(&response_done),
    );
    let _ = upstream_to_client.join();
}

/// The Host header, when present, must name the same target
/// the request line judged: one authority, one reading.
fn host_header_matches(request: &ParsedRequest, host: &str, port: u16) -> bool {
    let mut values = request.header_values("host");
    match (values.next(), values.next()) {
        (None, _) => true,
        (Some(value), None) => match parse_authority(value, port) {
            Ok((named_host, named_port)) => {
                named_port == port
                    && normalize_host(&named_host).ok() == normalize_host(host).ok()
                    && normalize_host(host).is_ok()
            }
            Err(_) => false,
        },
        (Some(_), Some(_)) => false,
    }
}

/// The one body framing a plain-HTTP request may carry:
/// exactly `Content-Length` bytes, a chunked body to its
/// terminator, or no body at all. Ambiguous framing (both,
/// duplicates, a non-digit length, a non-chunked encoding)
/// refuses, so the proxy and the upstream cannot hold two
/// readings of where the request ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    Length(u64),
    Chunked,
}

fn body_framing(request: &ParsedRequest) -> Option<BodyFraming> {
    let lengths: Vec<&str> = request.header_values("content-length").collect();
    let encodings: Vec<&str> = request.header_values("transfer-encoding").collect();
    if lengths.len() > 1 || encodings.len() > 1 {
        return None;
    }
    if !lengths.is_empty() && !encodings.is_empty() {
        return None;
    }
    if let Some(value) = lengths.first() {
        // Digits only: a sign or padding is a second reading
        // some upstream parser might accept differently.
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return value.parse::<u64>().ok().map(BodyFraming::Length);
    }
    if let Some(value) = encodings.first() {
        return value
            .eq_ignore_ascii_case("chunked")
            .then_some(BodyFraming::Chunked);
    }
    Some(BodyFraming::Length(0))
}

/// The longest chunk-size line forwarded: a size, extensions,
/// and CRLF fit far inside this; a longer line is malformed
/// framing and stops the forward.
const MAX_CHUNK_LINE_BYTES: usize = 8192;

/// A streaming exact-framing filter for one request body.
/// `feed` returns the bytes that may reach the upstream and
/// whether framing is still valid; bytes past the framed end
/// (a pipelined second request) are dropped, and malformed
/// chunk framing forwards nothing of the malformed unit and
/// reports invalid so the caller half-closes upstream.
/// Chunk-size and trailer lines forward only once validated
/// whole, so a line split across reads is never half-sent.
struct FramedBody {
    state: FramedState,
}

enum FramedState {
    Length(u64),
    ChunkSize(Vec<u8>),
    ChunkData(u64),
    ChunkDataEnd(Vec<u8>),
    Trailers { line: Vec<u8>, total: usize },
    Done,
}

impl FramedBody {
    fn new(framing: BodyFraming) -> Self {
        let state = match framing {
            BodyFraming::Length(0) => FramedState::Done,
            BodyFraming::Length(remaining) => FramedState::Length(remaining),
            BodyFraming::Chunked => FramedState::ChunkSize(Vec::new()),
        };
        Self { state }
    }

    fn is_done(&self) -> bool {
        matches!(self.state, FramedState::Done)
    }

    fn feed(&mut self, mut input: &[u8]) -> (Vec<u8>, bool) {
        let mut out: Vec<u8> = Vec::new();
        while !input.is_empty() && !self.is_done() {
            let state = std::mem::replace(&mut self.state, FramedState::Done);
            self.state = match state {
                FramedState::Done => FramedState::Done,
                FramedState::Length(remaining) => {
                    let take =
                        usize::try_from(remaining.min(input.len() as u64)).unwrap_or(input.len());
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if remaining == take as u64 {
                        FramedState::Done
                    } else {
                        FramedState::Length(remaining - take as u64)
                    }
                }
                FramedState::ChunkSize(mut line) => match take_line(&mut line, &mut input) {
                    Line::Incomplete => FramedState::ChunkSize(line),
                    Line::TooLong => return (out, false),
                    Line::Complete => match parse_chunk_size_line(&line) {
                        Some(0) => {
                            out.extend_from_slice(&line);
                            FramedState::Trailers {
                                line: Vec::new(),
                                total: 0,
                            }
                        }
                        Some(size) => {
                            out.extend_from_slice(&line);
                            FramedState::ChunkData(size)
                        }
                        None => return (out, false),
                    },
                },
                FramedState::ChunkData(remaining) => {
                    let take =
                        usize::try_from(remaining.min(input.len() as u64)).unwrap_or(input.len());
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if remaining == take as u64 {
                        FramedState::ChunkDataEnd(Vec::new())
                    } else {
                        FramedState::ChunkData(remaining - take as u64)
                    }
                }
                FramedState::ChunkDataEnd(mut seen) => {
                    let take = (2 - seen.len()).min(input.len());
                    seen.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if seen != b"\r\n"[..seen.len()] {
                        return (out, false);
                    }
                    if seen.len() == 2 {
                        out.extend_from_slice(b"\r\n");
                        FramedState::ChunkSize(Vec::new())
                    } else {
                        FramedState::ChunkDataEnd(seen)
                    }
                }
                FramedState::Trailers {
                    mut line,
                    mut total,
                } => {
                    let before = input.len();
                    let taken = take_line(&mut line, &mut input);
                    total += before - input.len();
                    if total > MAX_HEADER_BYTES {
                        return (out, false);
                    }
                    match taken {
                        Line::Incomplete => FramedState::Trailers { line, total },
                        Line::TooLong => return (out, false),
                        Line::Complete => match trailer_line(&line) {
                            Some(true) => {
                                out.extend_from_slice(&line);
                                FramedState::Done
                            }
                            Some(false) => {
                                out.extend_from_slice(&line);
                                FramedState::Trailers {
                                    line: Vec::new(),
                                    total,
                                }
                            }
                            None => return (out, false),
                        },
                    }
                }
            };
        }
        (out, true)
    }
}

enum Line {
    Incomplete,
    Complete,
    TooLong,
}

/// Consume up to and including the next LF into `line`,
/// bounded by the chunk-line cap (trailers share it per
/// line; their total is bounded separately).
fn take_line(line: &mut Vec<u8>, input: &mut &[u8]) -> Line {
    match input.iter().position(|b| *b == b'\n') {
        Some(pos) => {
            line.extend_from_slice(&input[..=pos]);
            *input = &input[pos + 1..];
            if line.len() > MAX_CHUNK_LINE_BYTES {
                Line::TooLong
            } else {
                Line::Complete
            }
        }
        None => {
            line.extend_from_slice(input);
            *input = &[];
            if line.len() > MAX_CHUNK_LINE_BYTES {
                Line::TooLong
            } else {
                Line::Incomplete
            }
        }
    }
}

/// One validated chunk-size line: hex size, optional
/// `;extensions` of printable text, strict CRLF. An LF-only
/// line refuses rather than risk the upstream reading the
/// body boundary differently.
fn parse_chunk_size_line(line: &[u8]) -> Option<u64> {
    let content = line.strip_suffix(b"\r\n")?;
    let (size, extensions) = match content.iter().position(|b| *b == b';') {
        Some(at) => (&content[..at], &content[at..]),
        None => (content, &[][..]),
    };
    if size.is_empty() || !size.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if !extensions
        .iter()
        .all(|b| *b == b'\t' || (0x20..=0x7e).contains(b))
    {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()
}

/// One trailer line: `Some(true)` for the terminating blank
/// line, `Some(false)` for a valid `Name: value` header,
/// `None` for anything else.
fn trailer_line(line: &[u8]) -> Option<bool> {
    let content = line.strip_suffix(b"\r\n")?;
    if content.is_empty() {
        return Some(true);
    }
    let colon = content.iter().position(|b| *b == b':')?;
    let (name, value) = content.split_at(colon);
    if name.is_empty() || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
        return None;
    }
    if !value[1..]
        .iter()
        .all(|b| *b == b'\t' || (0x20..=0x7e).contains(b) || *b >= 0x80)
    {
        return None;
    }
    Some(false)
}

fn handle_connection(mut stream: UnixStream, ctx: &ProxyCtx) {
    // The listener is nonblocking so the serve loop can poll
    // the stop flag and the deadline, and on macOS an accepted
    // socket inherits that mode. Restore blocking mode and
    // bound the header phase; a socket that cannot be
    // configured this way is dropped without judging anything.
    let header_timeout = HEADER_TIMEOUT.min(ctx.remaining());
    if header_timeout.is_zero()
        || stream.set_nonblocking(false).is_err()
        || stream.set_write_timeout(Some(header_timeout)).is_err()
    {
        return;
    }
    // One total deadline for the whole header block, the
    // sooner of the header bound and the run deadline: a drip
    // cannot hold the slot past either.
    let header_deadline = Instant::now() + header_timeout;
    let (block, leftover) =
        match read_header_block_deadline(&mut stream, header_deadline, &ctx.stop) {
            Ok(pair) => pair,
            Err(_) => {
                respond(&mut stream, 400, "Bad Request", &[]);
                return;
            }
        };
    let request = match parse_request(&block) {
        Ok(request) => request,
        Err(_) => {
            respond(&mut stream, 400, "Bad Request", &[]);
            return;
        }
    };
    if !authorized(&request, &ctx.token) {
        respond(
            &mut stream,
            407,
            "Proxy Authentication Required",
            &[("Proxy-Authenticate", "Bearer")],
        );
        return;
    }
    if ctx.expired() {
        respond(&mut stream, 403, "Forbidden", &[]);
        return;
    }
    // Resolve the target and, for plain HTTP, the origin-form
    // request head to forward. CONNECT tunnels TLS to an
    // allowlisted authority; absolute-form http:// forwards
    // one request; every other scheme, form, and method is
    // denied. A CONNECT to a non-443 port needs an allowlist
    // entry pinning that port, which the judge enforces: an
    // entry without a port allows 443 only.
    let (host, port, forward_head, plain_path) = if request.method == "CONNECT" {
        if request.header_values("content-length").next().is_some()
            || request.header_values("transfer-encoding").next().is_some()
        {
            respond(&mut stream, 400, "Bad Request", &[]);
            return;
        }
        match parse_authority(&request.target, 443) {
            Ok((host, port)) => (host, port, None, String::new()),
            Err(_) => {
                respond(&mut stream, 400, "Bad Request", &[]);
                return;
            }
        }
    } else if matches!(
        request.method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        match absolute_http_target(&request) {
            Ok(triple) => triple,
            Err(code) => {
                respond(
                    &mut stream,
                    code,
                    if code == 403 {
                        "Forbidden"
                    } else {
                        "Bad Request"
                    },
                    &[],
                );
                return;
            }
        }
    } else {
        respond(&mut stream, 405, "Method Not Allowed", &[]);
        return;
    };
    let framing = body_framing(&request);
    if !host_header_matches(&request, &host, port) || framing.is_none() {
        respond(&mut stream, 400, "Bad Request", &[]);
        return;
    }
    if judge(&ctx.allowlist, &host, port).is_err() {
        respond(&mut stream, 403, "Forbidden", &[]);
        return;
    }
    // A local model endpoint serves plain-HTTP model API
    // paths only: CONNECT would tunnel past the path judge,
    // and every other path on that host stays unreachable.
    if local_model_listed(&ctx.allowlist, &host, port)
        && (forward_head.is_none() || !local_model_path_allowed(&request.method, &plain_path))
    {
        respond(&mut stream, 403, "Forbidden", &[]);
        return;
    }
    // Resolution is bounded by the sooner of the resolver
    // bound and the run deadline, and abandon (the stop flag)
    // releases the wait promptly: a hung getaddrinfo cannot
    // hold this connection slot past either. The detached
    // resolver thread may linger, counted against the
    // process-wide cap in `crate::bounded_net`.
    // A listed local model endpoint needs no resolution:
    // the reserved host name resolves nowhere by design and
    // the endpoint is loopback by construction.
    let resolved = if local_model_listed(&ctx.allowlist, &host, port) {
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    } else {
        let resolve_deadline = (Instant::now() + RESOLVE_TIMEOUT).min(ctx.deadline);
        let resolver = Arc::clone(&ctx.resolver);
        let resolve_host = host.clone();
        match crate::bounded_net::resolve_bounded(&host, resolve_deadline, &ctx.stop, move || {
            resolver(&resolve_host, port)
        }) {
            Ok(resolved) => resolved,
            Err(e) => {
                eprintln!("egress proxy: resolve {host}:{port} failed: {e}");
                // Abandon or the run deadline during resolve
                // is a refusal (403), a resolver failure or
                // its own bound is a gateway error (502).
                if ctx.expired() {
                    respond(&mut stream, 403, "Forbidden", &[]);
                } else {
                    respond(&mut stream, 502, "Bad Gateway", &[]);
                }
                return;
            }
        }
    };
    let addrs = match judge_resolved(&ctx.allowlist, &host, port, resolved) {
        Ok(addrs) => addrs,
        Err(_) => {
            respond(&mut stream, 403, "Forbidden", &[]);
            return;
        }
    };
    if ctx.expired() {
        respond(&mut stream, 403, "Forbidden", &[]);
        return;
    }
    // One total connect budget across every resolved
    // address, capped by the run deadline; the stop flag is
    // re-checked between attempts.
    let connect_deadline = (Instant::now() + CONNECT_TIMEOUT).min(ctx.deadline);
    let connector = Arc::clone(&ctx.connector);
    let upstream = crate::bounded_net::connect_bounded(
        &addrs,
        connect_deadline,
        &ctx.stop,
        move |addr, timeout| connector(addr, timeout),
    );
    let Ok(mut upstream) = upstream else {
        eprintln!("egress proxy: connect {host}:{port} failed");
        // Abandon or the run deadline during connect is a
        // refusal (403), a connect failure or its own budget
        // is a gateway error (502).
        if ctx.expired() {
            respond(&mut stream, 403, "Forbidden", &[]);
        } else {
            respond(&mut stream, 502, "Bad Gateway", &[]);
        }
        return;
    };
    // The attempt in flight when abandon (or the run
    // deadline) landed can still succeed: re-check expiry
    // before delivering anything, so neither the CONNECT
    // 200 nor the forwarded plain-HTTP head — and no
    // leftover client bytes behind them — reach either side
    // after abandon. The slot frees here, at the attempt's
    // end.
    if ctx.expired() {
        drop(upstream);
        respond(&mut stream, 403, "Forbidden", &[]);
        return;
    }
    match &forward_head {
        None => {
            let head = "HTTP/1.1 200 Connection Established\r\n\r\n";
            if stream.write_all(head.as_bytes()).is_err() {
                return;
            }
            let _ = stream.flush();
        }
        Some(head) => {
            upstream.set_pump_timeouts();
            if upstream.write_all(head.as_bytes()).is_err() {
                respond(&mut stream, 502, "Bad Gateway", &[]);
                return;
            }
            let _ = upstream.flush();
        }
    }
    // CONNECT tunnels unbounded; plain HTTP forwards exactly
    // its one framed body, then half-closes upstream and
    // drops anything pipelined behind it.
    let framing = if forward_head.is_some() {
        framing
    } else {
        None
    };
    pump_both(
        stream,
        upstream,
        &leftover,
        &ctx.stop,
        ctx.deadline,
        framing,
        local_model_listed(&ctx.allowlist, &host, port),
    );
}

/// The absolute-form `http://authority/path` target: the
/// judged host and port plus the origin-form head to forward
/// (`Proxy-*` and hop-by-hop headers stripped,
/// `Connection: close` pinned, Host supplied when absent).
/// Another scheme or form is 403; a malformed http target is
/// 400.
fn absolute_http_target(
    request: &ParsedRequest,
) -> Result<(String, u16, Option<String>, String), u16> {
    let target = &request.target;
    let Some(rest) = target
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("http://"))
        .map(|_| &target[7..])
    else {
        return Err(403);
    };
    if rest.contains('#') {
        return Err(400);
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(authority_end);
    let path = if path.is_empty() {
        "/".to_string()
    } else if let Some(query) = path.strip_prefix('?') {
        format!("/?{query}")
    } else {
        path.to_string()
    };
    let (host, port) = parse_authority(authority, 80).map_err(|_| 400u16)?;
    // Headers the Connection header names are hop-by-hop too.
    let connection_tokens: Vec<String> = request
        .header_values("connection")
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .collect();
    let mut head = format!("{} {} HTTP/1.1\r\n", request.method, path);
    let mut saw_host = false;
    for (name, value) in &request.headers {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("proxy-")
            || lower == "connection"
            || lower == "keep-alive"
            || connection_tokens.contains(&lower)
        {
            continue;
        }
        if lower == "host" {
            saw_host = true;
            if is_local_model_host(&host) {
                // The reserved name is proxy-side only: the
                // local model server sees its own loopback
                // authority (model servers refuse foreign
                // Host headers as a rebinding guard).
                head.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
                continue;
            }
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !saw_host {
        let authority = if is_local_model_host(&host) {
            format!("127.0.0.1:{port}")
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else if port == 80 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        head.push_str(&format!("Host: {authority}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    Ok((host, port, Some(head), path))
}

/// The in-container forwarder (`freshcrab
/// worker-egress-proxy`): listen on loopback, hand each TCP
/// connection to the daemon proxy over the Unix socket with
/// the broker token injected as `Proxy-Authorization`, and
/// run the child command with the proxy environment set. The
/// container has no network namespace route out
/// (`--network=none`); loopback plus the workdir socket are
/// the whole path. Returns the child's exit code.
pub fn run_forwarder(
    socket: &Path,
    listen: SocketAddr,
    token: &str,
    command: &[String],
) -> Result<i32, String> {
    if !listen.ip().is_loopback() {
        return Err(format!(
            "worker egress forwarder listen address {listen} is not loopback; refusing"
        ));
    }
    if !valid_token(token) {
        return Err(
            "worker egress forwarder has no usable broker token; refusing to forward unauthenticated"
                .to_string(),
        );
    }
    let Some((program, args)) = command.split_first() else {
        return Err("worker egress forwarder has no child command".to_string());
    };
    let listener = TcpListener::bind(listen)
        .map_err(|e| format!("cannot bind the worker egress forwarder on {listen}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot set the worker egress forwarder nonblocking: {e}"))?;
    let bound = listener
        .local_addr()
        .map_err(|e| format!("cannot read the worker egress forwarder address: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let accept_stop = Arc::clone(&stop);
    let socket_path = socket.to_path_buf();
    let accept_token = token.to_string();
    let accept_thread = std::thread::Builder::new()
        .name("worker-egress-forwarder".to_string())
        .spawn(move || {
            while !accept_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                            active.fetch_sub(1, Ordering::SeqCst);
                            let mut stream = stream;
                            respond(&mut stream, 503, "Service Unavailable", &[]);
                            continue;
                        }
                        let conn_socket = socket_path.clone();
                        let conn_token = accept_token.clone();
                        let conn_stop = Arc::clone(&accept_stop);
                        let guard = ActiveGuard(Arc::clone(&active));
                        let _ = std::thread::Builder::new()
                            .name("worker-egress-forward-conn".to_string())
                            .spawn(move || {
                                let _guard = guard;
                                forward_connection(
                                    stream,
                                    &conn_socket,
                                    &conn_token,
                                    conn_stop,
                                    HEADER_TIMEOUT,
                                );
                            });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("cannot spawn the worker egress forwarder thread: {e}"))?;
    let proxy_url = format!("http://{bound}");
    let child = forwarder_child_command(program, args, &proxy_url).spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(e) => {
            stop.store(true, Ordering::SeqCst);
            let _ = accept_thread.join();
            return Err(format!(
                "cannot spawn the worker command {program:?} behind the egress forwarder: {e}"
            ));
        }
    };
    let status = child.wait();
    stop.store(true, Ordering::SeqCst);
    let _ = accept_thread.join();
    let status = status.map_err(|e| format!("cannot wait for the worker command: {e}"))?;
    Ok(exit_code(status))
}

/// The child command with its proxy environment pinned to
/// the forwarder: HTTP(S) and ALL_PROXY (both cases) point
/// at the loopback listener, and the FTP/SOCKS proxy
/// variables an image ENV might carry are removed, so no
/// inherited variable diverts a tool away from the judged
/// path or breaks it against a dead address. The
/// `127.0.0.1` literal is deliberately absent from NO_PROXY: a listed local
/// model endpoint is reached through the judged proxy like
/// any other egress, and an unlisted loopback target is
/// refused there instead of connecting directly.
fn forwarder_child_command(
    program: &str,
    args: &[String],
    proxy_url: &str,
) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .env("HTTP_PROXY", proxy_url)
        .env("HTTPS_PROXY", proxy_url)
        .env("http_proxy", proxy_url)
        .env("https_proxy", proxy_url)
        .env("ALL_PROXY", proxy_url)
        .env("all_proxy", proxy_url)
        .env("NO_PROXY", "localhost,::1")
        .env("no_proxy", "localhost,::1")
        .env_remove("FTP_PROXY")
        .env_remove("ftp_proxy")
        .env_remove("SOCKS_PROXY")
        .env_remove("socks_proxy");
    command
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}

/// One forwarded connection: read the request headers, strip
/// any `Proxy-Authorization` the child supplied, inject the
/// broker token, and pump bytes between the child and the
/// daemon proxy socket. A malformed or oversized header block
/// is answered locally and never reaches the daemon.
fn forward_connection(
    mut client: TcpStream,
    socket: &Path,
    token: &str,
    stop: Arc<AtomicBool>,
    header_timeout: Duration,
) {
    if client.set_nonblocking(false).is_err()
        || client
            .set_write_timeout(Some(header_timeout.min(HEADER_TIMEOUT)))
            .is_err()
    {
        return;
    }
    let header_deadline = Instant::now()
        .checked_add(header_timeout)
        .unwrap_or_else(Instant::now);
    let (block, leftover) = match read_header_block_deadline(&mut client, header_deadline, &stop) {
        Ok(pair) => pair,
        Err(_) => {
            respond(&mut client, 400, "Bad Request", &[]);
            return;
        }
    };
    let request = match parse_request(&block) {
        Ok(request) => request,
        Err(_) => {
            respond(&mut client, 400, "Bad Request", &[]);
            return;
        }
    };
    let mut head = format!("{} {} HTTP/1.1\r\n", request.method, request.target);
    head.push_str(&format!("Proxy-Authorization: Bearer {token}\r\n"));
    for (name, value) in &request.headers {
        if name.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut upstream = match UnixStream::connect(socket) {
        Ok(upstream) => upstream,
        Err(e) => {
            eprintln!(
                "worker-egress-proxy: cannot connect daemon socket {}: {e}",
                socket.display()
            );
            respond(&mut client, 502, "Bad Gateway", &[]);
            return;
        }
    };
    upstream.set_pump_timeouts();
    // The child may have exited while connecting: deliver
    // no head (and, through the pump's own guard, no
    // leftover bytes) after the stop lands.
    if stop.load(Ordering::SeqCst) {
        return;
    }
    if upstream.write_all(head.as_bytes()).is_err() {
        respond(&mut client, 502, "Bad Gateway", &[]);
        return;
    }
    let _ = upstream.flush();
    // Pump both directions with the same bounds as the daemon
    // side. CONNECT tunnels unbounded; plain HTTP forwards
    // exactly its one framed body (an unframable request
    // forwards no body at all and the daemon refuses the
    // head), so a pipelined second request never reaches the
    // daemon socket from here either. The forwarder has no
    // run deadline of its own; the stop flag (child exit) and
    // the shared idle bound end a tunnel, and the daemon side
    // enforces the run deadline.
    let framing = if request.method == "CONNECT" {
        None
    } else {
        Some(body_framing(&request).unwrap_or(BodyFraming::Length(0)))
    };
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(24 * 60 * 60))
        .unwrap_or_else(Instant::now);
    pump_both(client, upstream, &leftover, &stop, deadline, framing, false);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowlist(entries: &[&str]) -> Vec<EgressAllowEntry> {
        parse_allowlist(
            &entries
                .iter()
                .map(|entry| entry.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    #[test]
    fn entry_parse_accepts_host_wildcard_port_and_public_ips() {
        assert_eq!(
            EgressAllowEntry::parse("api.anthropic.com")
                .unwrap()
                .to_string(),
            "api.anthropic.com"
        );
        assert_eq!(
            EgressAllowEntry::parse("*.Example.COM.")
                .unwrap()
                .to_string(),
            "*.example.com"
        );
        assert_eq!(
            EgressAllowEntry::parse("downloads.example.com:80")
                .unwrap()
                .to_string(),
            "downloads.example.com:80"
        );
        assert_eq!(
            EgressAllowEntry::parse("8.8.8.8").unwrap().to_string(),
            "8.8.8.8"
        );
        assert_eq!(
            EgressAllowEntry::parse("[2606:4700:4700::1111]:8443")
                .unwrap()
                .to_string(),
            "[2606:4700:4700::1111]:8443"
        );
        assert_eq!(EgressAllowEntry::parse("example.com").unwrap().port(), 443);
        // Duplicates after normalization drop first-seen.
        assert_eq!(
            allowlist(&["example.com", "EXAMPLE.com.", "example.com:443"]).len(),
            1
        );
        // Whitespace refuses consistently: parse_allowlist does
        // not trim what EgressAllowEntry::parse refuses.
        assert!(parse_allowlist(&[" api.example.com ".to_string()]).is_err());
    }

    #[test]
    fn entry_parse_refuses_non_hosts_and_non_public_targets() {
        for raw in [
            "",
            " https://example.com",
            "https://example.com",
            "example.com/path",
            "user@example.com",
            "example.com?x=1",
            "example.com#frag",
            "exa_mple.com",
            "localhost",
            "*.localhost",
            "printer.local",
            "*.local",
            "host.internal",
            "host.home.arpa",
            "intranet",
            "*.com",
            "*.*.example.com",
            "example.*.com",
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "0.0.0.0",
            "[::1]",
            "[fe80::1]",
            "[fd00::1]",
            "[::ffff:127.0.0.1]",
            "[2001:db8::1]",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "example.com:0",
            "example.com:65536",
            "example.com:https",
            "example.com:",
            ":443",
            "-example.com",
            "example-.com",
            "example..com",
        ] {
            assert!(EgressAllowEntry::parse(raw).is_err(), "{raw:?} must refuse");
        }
    }

    #[test]
    fn judge_matches_exact_wildcard_and_pinned_ports_only() {
        let list = allowlist(&[
            "api.anthropic.com",
            "*.example.com",
            "downloads.example.org:80",
            "8.8.8.8",
        ]);
        assert!(judge(&list, "api.anthropic.com", 443).is_ok());
        assert!(judge(&list, "API.Anthropic.COM.", 443).is_ok());
        // The port is pinned: no entry, no other port.
        assert!(judge(&list, "api.anthropic.com", 80).is_err());
        assert!(judge(&list, "api.anthropic.com", 8443).is_err());
        // Wildcard matches exactly one label (TLS semantics),
        // never the apex and never a deeper subdomain.
        assert!(judge(&list, "www.example.com", 443).is_ok());
        assert!(judge(&list, "a.b.example.com", 443).is_err());
        assert!(judge(&list, "a.b.c.example.com", 443).is_err());
        assert!(judge(&list, "example.com", 443).is_err());
        assert!(judge(&list, "badexample.com", 443).is_err());
        assert!(judge(&list, "example.com.evil.com", 443).is_err());
        // An explicit :80 entry allows http and only http.
        assert!(judge(&list, "downloads.example.org", 80).is_ok());
        assert!(judge(&list, "downloads.example.org", 443).is_err());
        // A public IP literal matches exactly.
        assert!(judge(&list, "8.8.8.8", 443).is_ok());
        assert!(judge(&list, "8.8.4.4", 443).is_err());
        // Unlisted, special-use, and non-public targets deny
        // even beside a permissive wildcard.
        for (host, port) in [
            ("evil.com", 443),
            ("localhost", 443),
            ("x.localhost", 443),
            ("printer.local", 443),
            ("127.0.0.1", 443),
            ("10.1.2.3", 443),
            ("[::1]", 443),
            ("::1", 443),
            ("169.254.169.254", 80),
        ] {
            assert!(judge(&list, host, port).is_err(), "{host}:{port}");
        }
    }

    #[test]
    fn judge_resolved_denies_mixed_and_non_public_answers() {
        let list = parse_allowlist(&["api.example.com".to_string()]).unwrap();
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let other_public: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        assert_eq!(
            judge_resolved(&list, "api.example.com", 443, vec![public, other_public])
                .unwrap()
                .len(),
            2
        );
        // One private address in the answer denies the whole
        // answer: DNS rebinding cannot smuggle it in.
        for bad in ["127.0.0.1", "10.0.0.1", "192.168.0.1", "::1", "fe80::1"] {
            let bad: IpAddr = bad.parse().unwrap();
            assert!(
                judge_resolved(&list, "api.example.com", 443, vec![public, bad]).is_err(),
                "{bad}"
            );
            assert!(
                judge_resolved(&list, "api.example.com", 443, vec![bad]).is_err(),
                "{bad}"
            );
        }
        assert!(judge_resolved(&list, "api.example.com", 443, Vec::new()).is_err());
        assert!(judge_resolved(&list, "other.example.com", 443, vec![public]).is_err());
    }

    #[test]
    fn local_model_entry_parses_judges_and_resolves_loopback_only() {
        let entry = EgressAllowEntry::parse("127.0.0.1:11434").unwrap();
        assert!(entry.is_local_model());
        assert_eq!(entry.to_string(), "127.0.0.1:11434");
        // The port is required and pinned; no other loopback
        // or private literal lists.
        for raw in [
            "127.0.0.1",
            "127.0.0.2:11434",
            "192.168.1.1:11434",
            "*.127.0.0.1:11434",
        ] {
            assert!(EgressAllowEntry::parse(raw).is_err(), "{raw:?} must refuse");
        }
        let list = allowlist(&["127.0.0.1:11434"]);
        assert!(judge(&list, "127.0.0.1", 11434).is_ok());
        assert!(judge(&list, "127.0.0.1", 11435).is_err());
        assert!(judge(&list, "127.0.0.2", 11434).is_err());
        assert!(judge(&list, "localhost", 11434).is_err());
        assert!(judge(&list, LOCAL_MODEL_HOST, 11434).is_ok());
        assert!(judge(&list, LOCAL_MODEL_HOST, 11435).is_err());
        assert!(judge(&allowlist(&["api.example.com"]), LOCAL_MODEL_HOST, 11434).is_err());
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        assert_eq!(
            judge_resolved(&list, "127.0.0.1", 11434, vec![loopback]).unwrap(),
            vec!["127.0.0.1:11434".parse::<SocketAddr>().unwrap()]
        );
        assert!(judge_resolved(&list, "127.0.0.1", 11434, vec![public]).is_err());
        assert!(judge_resolved(&list, "127.0.0.1", 11434, vec![loopback, public]).is_err());
        assert!(judge_resolved(&list, "127.0.0.1", 11434, Vec::new()).is_err());
        // Case and trailing-dot spellings of the reserved
        // host judge as the local model endpoint, never as
        // a DNS name that could resolve elsewhere.
        for spelling in ["FRESHCRAB-LOCAL-MODEL", "freshcrab-local-model."] {
            judge(&list, spelling, 11434).unwrap_or_else(|e| panic!("{spelling}: {e}"));
            assert_eq!(
                judge_resolved(&list, spelling, 11434, vec![loopback]).unwrap(),
                vec!["127.0.0.1:11434".parse::<SocketAddr>().unwrap()]
            );
            assert!(judge_resolved(&list, spelling, 11434, vec![public]).is_err());
        }
    }

    #[test]
    fn local_model_paths_are_the_model_api_only() {
        for (method, path) in [
            ("POST", "/v1/chat/completions"),
            ("GET", "/v1/models"),
            ("GET", "/api/tags"),
            ("GET", "/api/tags?x=1"),
        ] {
            assert!(local_model_path_allowed(method, path), "{method} {path}");
        }
        for (method, path) in [
            ("POST", "/api/pull"),
            ("DELETE", "/api/delete"),
            ("POST", "/api/generate"),
            ("POST", "/api/tags"),
            ("GET", "/"),
            ("GET", "/v1"),
            ("GET", "/v1/../api/pull"),
            ("GET", "/v1/%2e%2e/api/pull"),
            ("GET", "/v1/chat%2f..%2fapi/pull"),
        ] {
            assert!(!local_model_path_allowed(method, path), "{method} {path}");
        }
    }

    #[test]
    fn parse_request_refuses_lone_cr_and_folded_headers() {
        for block in [
            &b"GET http://example.com/ HTTP/1.1\r\nX-Test: a\rInjected: b\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nX-Test: a\r\n folded\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nBad Header: x\r\n\r\n"[..],
        ] {
            assert!(parse_request(block).is_err(), "{block:?}");
        }
        assert!(
            parse_request(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n").is_ok()
        );
    }

    #[test]
    fn header_block_delimiter_spanning_reads_is_found() {
        // Chunks split both delimiters across reads (the
        // resumed scan starts three bytes before the previous
        // length), with bytes past the delimiter in the final
        // chunk so the leftover is pinned too.
        struct Chunks<'a>(Vec<&'a [u8]>);
        impl Read for Chunks<'_> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                let chunk = self.0.remove(0);
                out[..chunk.len()].copy_from_slice(chunk);
                Ok(chunk.len())
            }
        }
        for (chunks, block, leftover) in [
            (
                vec![
                    &b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r"[..],
                    &b"\n\r"[..],
                    &b"\nTLS"[..],
                ],
                &b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
                &b"TLS"[..],
            ),
            (
                vec![
                    &b"GET http://example.com/ HTTP/1.1\nHost: example.com\n"[..],
                    &b"\nbody"[..],
                ],
                &b"GET http://example.com/ HTTP/1.1\nHost: example.com\n\n"[..],
                &b"body"[..],
            ),
            // The LF LF inside a split CRLF CRLF must not win
            // over the earlier CRLF end.
            (
                vec![&b"X: y\r\n\r"[..], &b"\n\nrest"[..]],
                &b"X: y\r\n\r\n"[..],
                &b"\nrest"[..],
            ),
            // One byte per read through the whole delimiter.
            (
                vec![&b"X: y"[..], &b"\r"[..], &b"\n"[..], &b"\r"[..], &b"\n"[..]],
                &b"X: y\r\n\r\n"[..],
                &b""[..],
            ),
        ] {
            let (got_block, got_leftover) = read_header_block(&mut Chunks(chunks)).unwrap();
            assert_eq!(got_block, block);
            assert_eq!(got_leftover, leftover);
        }
    }

    #[test]
    fn framed_body_forwards_exactly_one_body_across_split_feeds() {
        // Chunked with an extension and a trailer, fed in
        // pieces that split lines, then a pipelined request.
        let mut body = FramedBody::new(BodyFraming::Chunked);
        let mut out = Vec::new();
        for piece in [
            &b"5;ext=1\r"[..],
            &b"\nhel"[..],
            &b"lo\r"[..],
            &b"\n0\r\nX-Trailer: t\r\n\r"[..],
            &b"\nGET /steal HTTP/1.1\r\n\r\n"[..],
        ] {
            let (forwarded, ok) = body.feed(piece);
            assert!(ok);
            out.extend_from_slice(&forwarded);
        }
        assert_eq!(out, b"5;ext=1\r\nhello\r\n0\r\nX-Trailer: t\r\n\r\n");
        assert!(body.is_done());
        assert_eq!(body.feed(b"more"), (Vec::new(), true));

        // Content-Length forwards exactly that many bytes.
        let mut body = FramedBody::new(BodyFraming::Length(5));
        assert_eq!(body.feed(b"helloGET /steal"), (b"hello".to_vec(), true));
        assert!(body.is_done());
        let mut body = FramedBody::new(BodyFraming::Length(0));
        assert!(body.is_done());
        assert_eq!(body.feed(b"GET /steal"), (Vec::new(), true));
    }

    #[test]
    fn framed_body_malformed_chunking_forwards_nothing_of_the_bad_unit() {
        for (input, forwarded) in [
            (&b"zz\r\nhello\r\n"[..], &b""[..]),
            (&b"5\nhello\n"[..], &b""[..]),
            (&b"5\r\nhelloXX"[..], &b"5\r\nhello"[..]),
            (&b"0\r\n folded\r\n\r\n"[..], &b"0\r\n"[..]),
            (&b"0\r\nBad Trailer\r\n\r\n"[..], &b"0\r\n"[..]),
        ] {
            let mut body = FramedBody::new(BodyFraming::Chunked);
            let (out, ok) = body.feed(input);
            assert!(!ok, "{input:?}");
            assert_eq!(out, forwarded, "{input:?}");
        }
    }

    #[test]
    fn body_framing_refuses_ambiguous_or_signed_lengths() {
        let request = |headers: &str| {
            parse_request(format!("POST http://example.com/ HTTP/1.1\r\n{headers}\r\n").as_bytes())
                .unwrap()
        };
        assert_eq!(body_framing(&request("")), Some(BodyFraming::Length(0)));
        assert_eq!(
            body_framing(&request("Content-Length: 005\r\n")),
            Some(BodyFraming::Length(5))
        );
        assert_eq!(
            body_framing(&request("Transfer-Encoding: Chunked\r\n")),
            Some(BodyFraming::Chunked)
        );
        for headers in [
            "Content-Length: +5\r\n",
            "Content-Length: 5 5\r\n",
            "Content-Length: 5\r\nContent-Length: 5\r\n",
            "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: gzip, chunked\r\n",
        ] {
            assert_eq!(body_framing(&request(headers)), None, "{headers:?}");
        }
    }

    #[test]
    fn public_ip_table() {
        for ip in ["8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "64:ff9b::8.8.8.8",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002:0808:0808::1",
            "3fff::1",
            "5f00::1",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }
}

#[cfg(test)]
mod proxy_tests {
    use super::*;
    use std::sync::atomic::AtomicBool as TestAtomicBool;

    const TOKEN: &str = "test-broker-token";

    /// A local upstream the injected connector maps judged
    /// public addresses onto: the production judge and
    /// resolved-answer checks run unchanged, only the final
    /// connect lands on loopback.
    struct Upstream {
        addr: SocketAddr,
        accepted: Arc<TestAtomicBool>,
    }

    fn upstream_echo() -> Upstream {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(TestAtomicBool::new(false));
        let thread_accepted = Arc::clone(&accepted);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                thread_accepted.store(true, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if stream.write_all(&buf[..read]).is_err() {
                                    break;
                                }
                                let _ = stream.flush();
                            }
                        }
                    }
                });
            }
        });
        Upstream { addr, accepted }
    }

    fn serve_test_proxy(
        dir: &Path,
        entries: &[&str],
        upstream: SocketAddr,
        resolved: Vec<IpAddr>,
    ) -> EgressHandle {
        serve_test_proxy_deadline(dir, entries, upstream, resolved, Duration::from_secs(30))
    }

    fn serve_test_proxy_deadline(
        dir: &Path,
        entries: &[&str],
        upstream: SocketAddr,
        resolved: Vec<IpAddr>,
        deadline: Duration,
    ) -> EgressHandle {
        let resolver: Resolver = Arc::new(move |_, _| Ok(resolved.clone()));
        let connector: Connector =
            Arc::new(move |_, timeout| TcpStream::connect_timeout(&upstream, timeout));
        serve_with(
            dir,
            "egress-test-run",
            parse_allowlist(
                &entries
                    .iter()
                    .map(|entry| entry.to_string())
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
            TOKEN.to_string(),
            deadline,
            resolver,
            connector,
        )
        .unwrap()
    }

    fn public_ip() -> IpAddr {
        "93.184.216.34".parse().unwrap()
    }

    fn proxy_client(dir: &Path) -> UnixStream {
        let stream = UnixStream::connect(dir.join(EGRESS_SOCKET_FILE)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
    }

    fn read_until(stream: &mut UnixStream, needle: &str) -> String {
        let mut text = String::new();
        let mut buf = [0u8; 1024];
        while !text.contains(needle) {
            let read = stream.read(&mut buf).unwrap();
            assert!(read > 0, "closed before {needle:?}");
            text.push_str(&String::from_utf8_lossy(&buf[..read]));
        }
        text
    }

    fn read_to_end(stream: &mut UnixStream) -> String {
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        text
    }

    /// Assert the parsed HTTP status code. The response text
    /// came off a socket: it is compared, never interpolated
    /// into the panic message, so a peer cannot inject log
    /// lines through a failing test's output.
    fn assert_status(response: &str, expected: u16) {
        let status = response
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok());
        assert!(status == Some(expected), "unexpected proxy status");
    }

    #[test]
    fn local_model_proxy_forwards_model_paths_only_and_refuses_connect() {
        let dir = crate::test_support::ShortWorkdir::new("egress-local");
        let upstream = upstream_echo();
        let port = upstream.addr.port();
        let entry = format!("127.0.0.1:{port}");
        let handle = serve_test_proxy(
            dir.path(),
            &[entry.as_str()],
            upstream.addr,
            vec!["127.0.0.1".parse().unwrap()],
        );

        // A model API request forwards to the local endpoint.
        let mut client = proxy_client(dir.path());
        client
            .write_all(
                format!(
                    "POST http://127.0.0.1:{port}/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Bearer {TOKEN}\r\nContent-Length: 2\r\n\r\n{{}}"
                )
                .as_bytes(),
            )
            .unwrap();
        let echoed = read_until(&mut client, "/v1/chat/completions");
        assert!(
            echoed.contains("POST /v1/chat/completions"),
            "forward mismatch"
        );
        drop(client);
        assert!(upstream.accepted.load(Ordering::SeqCst));

        // CONNECT and non-model paths deny before connecting.
        upstream.accepted.store(false, Ordering::SeqCst);
        let mut client = proxy_client(dir.path());
        client
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        assert_status(&read_to_end(&mut client), 403);
        for (method, path) in [
            ("POST", "/api/pull"),
            ("DELETE", "/api/delete"),
            ("GET", "/"),
        ] {
            let mut client = proxy_client(dir.path());
            client
                .write_all(
                    format!(
                        "{method} http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Bearer {TOKEN}\r\nContent-Length: 0\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            assert_status(&read_to_end(&mut client), 403);
        }
        assert!(!upstream.accepted.load(Ordering::SeqCst));
        handle.stop();
    }

    #[test]
    fn connect_allowlisted_tunnels_and_denied_targets_never_connect() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let upstream = upstream_echo();
        let handle = serve_test_proxy(
            dir.path(),
            &["api.example.com", "pinned.example.com:8443"],
            upstream.addr,
            vec![public_ip()],
        );

        // Allowlisted CONNECT tunnels bytes both ways.
        let mut client = proxy_client(dir.path());
        client
            .write_all(
                format!(
                    "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let head = read_until(&mut client, "\r\n\r\n");
        assert_status(&head, 200);
        client.write_all(b"ping").unwrap();
        assert!(read_until(&mut client, "ping") == "ping", "echo mismatch");
        drop(client);
        assert!(upstream.accepted.load(Ordering::SeqCst));

        // A pinned non-443 port tunnels; the same host on 443
        // and an unlisted host deny.
        let mut client = proxy_client(dir.path());
        client
            .write_all(
                format!(
                    "CONNECT pinned.example.com:8443 HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        assert_status(&read_until(&mut client, "\r\n\r\n"), 200);
        drop(client);
        for target in [
            "pinned.example.com:443",
            "api.example.com:8443",
            "evil.example.net:443",
            "localhost:443",
            "127.0.0.1:443",
        ] {
            let mut client = proxy_client(dir.path());
            client
                .write_all(
                    format!(
                        "CONNECT {target} HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            let response = read_to_end(&mut client);
            assert_status(&response, 403);
        }
        handle.stop();
    }

    #[test]
    fn proxy_requires_the_broker_token() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let upstream = upstream_echo();
        let handle = serve_test_proxy(
            dir.path(),
            &["api.example.com"],
            upstream.addr,
            vec![public_ip()],
        );
        for auth in [
            String::new(),
            "Proxy-Authorization: Bearer wrong\r\n".to_string(),
            format!("Proxy-Authorization: Basic {TOKEN}\r\n"),
            format!(
                "Proxy-Authorization: Bearer {TOKEN}\r\nProxy-Authorization: Bearer {TOKEN}\r\n"
            ),
        ] {
            let mut client = proxy_client(dir.path());
            client
                .write_all(format!("CONNECT api.example.com:443 HTTP/1.1\r\n{auth}\r\n").as_bytes())
                .unwrap();
            let response = read_to_end(&mut client);
            assert_status(&response, 407);
        }
        assert!(!upstream.accepted.load(Ordering::SeqCst));
        handle.stop();
    }

    #[test]
    fn mixed_dns_answer_denies_before_connecting() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let upstream = upstream_echo();
        let handle = serve_test_proxy(
            dir.path(),
            &["api.example.com"],
            upstream.addr,
            vec![public_ip(), "127.0.0.1".parse().unwrap()],
        );
        let mut client = proxy_client(dir.path());
        client
            .write_all(
                format!(
                    "CONNECT api.example.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let response = read_to_end(&mut client);
        assert_status(&response, 403);
        assert!(!upstream.accepted.load(Ordering::SeqCst));
        handle.stop();
    }

    #[test]
    fn http_absolute_form_forwards_origin_form_without_proxy_headers() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        // One-shot upstream that records the forwarded head.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let (block, _) = read_header_block(&mut stream).unwrap();
                tx.send(String::from_utf8_lossy(&block).into_owned())
                    .unwrap();
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
                    )
                    .unwrap();
            }
        });
        let handle = serve_test_proxy(
            dir.path(),
            &["downloads.example.org:80"],
            upstream_addr,
            vec![public_ip()],
        );
        let mut client = proxy_client(dir.path());
        client
            .write_all(
                format!(
                    "GET http://downloads.example.org/path?q=1 HTTP/1.1\r\nHost: downloads.example.org\r\nProxy-Authorization: Bearer {TOKEN}\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nX-Test: yes\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let response = read_to_end(&mut client);
        assert_status(&response, 200);
        assert!(response.ends_with("hi"), "unexpected response body");
        let forwarded = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            forwarded.starts_with("GET /path?q=1 HTTP/1.1\r\n"),
            "origin-form request line must forward"
        );
        assert!(
            !forwarded.to_ascii_lowercase().contains("proxy-"),
            "proxy headers must not forward"
        );
        assert!(
            forwarded.contains("Connection: close"),
            "Connection: close must be pinned"
        );
        assert!(
            forwarded.contains("Host: downloads.example.org"),
            "Host must forward"
        );
        assert!(forwarded.contains("X-Test: yes"), "headers must forward");
        handle.stop();
    }

    #[test]
    fn http_other_schemes_forms_and_methods_deny() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let upstream = upstream_echo();
        let handle = serve_test_proxy(
            dir.path(),
            &["downloads.example.org:80"],
            upstream.addr,
            vec![public_ip()],
        );
        for (request, code) in [
            (
                format!(
                    "GET https://downloads.example.org/ HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                ),
                403,
            ),
            (
                format!(
                    "GET / HTTP/1.1\r\nHost: downloads.example.org\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                ),
                403,
            ),
            (
                format!(
                    "TRACE http://downloads.example.org/ HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                ),
                405,
            ),
            (
                format!(
                    "GET http://downloads.example.org:443/ HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                ),
                403,
            ),
            (
                format!(
                    "GET http://user@downloads.example.org/ HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                ),
                400,
            ),
        ] {
            let mut client = proxy_client(dir.path());
            client.write_all(request.as_bytes()).unwrap();
            let response = read_to_end(&mut client);
            assert_status(&response, code);
        }
        assert!(!upstream.accepted.load(Ordering::SeqCst));
        handle.stop();
    }

    #[test]
    fn serve_refuses_empty_allowlist_and_abandon_stops_the_proxy() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let err = serve(
            dir.path(),
            "egress-test-run",
            Vec::new(),
            TOKEN.to_string(),
            Duration::from_secs(30),
        )
        .err()
        .expect("empty allowlist must refuse");
        assert!(err.contains("allowlist is empty"));

        let upstream = upstream_echo();
        let handle = serve_test_proxy(
            dir.path(),
            &["api.example.com"],
            upstream.addr,
            vec![public_ip()],
        );
        let run_id = format!("egress-test-{}", std::process::id());
        register(&run_id, &handle);
        assert!(registered(&run_id));
        assert!(dir.path().join(EGRESS_SOCKET_FILE).exists());
        abandon(&run_id);
        assert!(!registered(&run_id));
        assert!(!dir.path().join(EGRESS_SOCKET_FILE).exists());
        handle.stop();
    }

    #[test]
    fn forwarder_injects_auth_sets_proxy_env_and_returns_child_code() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let upstream = upstream_echo();
        let handle = serve_test_proxy(
            dir.path(),
            &["api.example.com"],
            upstream.addr,
            vec![public_ip()],
        );
        // Pick a free loopback port for the forwarder.
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = probe.local_addr().unwrap();
        drop(probe);
        let env_file = dir.path().join("child-env.txt");
        let script = format!(
            "printf '%s|%s|%s|%s|%s|%s|%s' \"$HTTP_PROXY\" \"$https_proxy\" \"$NO_PROXY\" \"$ALL_PROXY\" \"$all_proxy\" \"${{FTP_PROXY-unset}}\" \"${{ftp_proxy-unset}}\" > {}; sleep 3; exit 7",
            env_file.display()
        );
        let socket = dir.path().join(EGRESS_SOCKET_FILE);
        let forwarder = std::thread::spawn(move || {
            run_forwarder(
                &socket,
                listen,
                TOKEN,
                &["sh".to_string(), "-c".to_string(), script],
            )
        });
        // Wait for the listener, then CONNECT through it with
        // no auth header of our own: the forwarder injects it.
        let mut client = None;
        for _ in 0..100 {
            if let Ok(stream) = TcpStream::connect(listen) {
                client = Some(stream);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut client = client.expect("forwarder never listened");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")
            .unwrap();
        let mut head = String::new();
        let mut buf = [0u8; 1024];
        while !head.contains("\r\n\r\n") {
            let read = client.read(&mut buf).unwrap();
            assert!(read > 0, "closed before the CONNECT answer");
            head.push_str(&String::from_utf8_lossy(&buf[..read]));
        }
        assert_status(&head, 200);
        client.write_all(b"ping").unwrap();
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).unwrap();
        assert!(echoed == *b"ping", "echo mismatch");
        drop(client);
        assert_eq!(forwarder.join().unwrap().unwrap(), 7);
        let env = std::fs::read_to_string(&env_file).unwrap();
        assert_eq!(
            env,
            format!(
                "http://{listen}|http://{listen}|localhost,::1|http://{listen}|http://{listen}|unset|unset"
            )
        );
        handle.stop();
    }

    /// One-shot capturing upstream: reads until EOF (the
    /// proxy half-closes after the framed body) or a 2s
    /// timeout, records everything, answers 200, closes.
    fn upstream_capture(count: usize) -> (SocketAddr, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            for _ in 0..count {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut captured = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => captured.extend_from_slice(&buf[..read]),
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&captured).into_owned());
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
                );
                let _ = stream.flush();
            }
        });
        (addr, rx)
    }

    #[test]
    fn http_pipelined_second_request_never_reaches_upstream() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let (upstream_addr, rx) = upstream_capture(3);
        let handle = serve_test_proxy(
            dir.path(),
            &["downloads.example.org:80"],
            upstream_addr,
            vec![public_ip()],
        );
        let pipelined =
            "GET /steal HTTP/1.1\r\nHost: attacker-tenant.example\r\nX-Second: SECOND\r\n\r\n";
        for (request, body_tail) in [
            (
                format!(
                    "GET http://downloads.example.org/ HTTP/1.1\r\nHost: downloads.example.org\r\nContent-Length: 0\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                ),
                "Content-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                format!(
                    "POST http://downloads.example.org/up HTTP/1.1\r\nHost: downloads.example.org\r\nContent-Length: 5\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\nhello"
                ),
                "\r\n\r\nhello",
            ),
            (
                format!(
                    "POST http://downloads.example.org/up HTTP/1.1\r\nHost: downloads.example.org\r\nTransfer-Encoding: chunked\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: t\r\n\r\n"
                ),
                "5\r\nhello\r\n0\r\nX-Trailer: t\r\n\r\n",
            ),
        ] {
            let mut client = proxy_client(dir.path());
            client
                .write_all(format!("{request}{pipelined}").as_bytes())
                .unwrap();
            let response = read_to_end(&mut client);
            assert_status(&response, 200);
            let captured = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                !captured.contains("steal")
                    && !captured.contains("attacker-tenant")
                    && !captured.contains("SECOND"),
                "pipelined request reached upstream"
            );
            assert!(
                captured.ends_with(body_tail),
                "exactly the framed body must forward"
            );
        }
        handle.stop();
    }

    #[test]
    fn forwarder_pipelined_second_request_never_reaches_daemon() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        // Fake daemon socket capturing what the forwarder sends.
        let socket = dir.path().join(EGRESS_SOCKET_FILE);
        let listener = UnixListener::bind(&socket).unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut captured = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => captured.extend_from_slice(&buf[..read]),
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&captured).into_owned());
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
                );
                let _ = stream.flush();
            }
        });
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = probe.local_addr().unwrap();
        drop(probe);
        let forwarder_socket = socket.clone();
        let forwarder = std::thread::spawn(move || {
            run_forwarder(
                &forwarder_socket,
                listen,
                TOKEN,
                &["sleep".to_string(), "3".to_string()],
            )
        });
        let mut client = None;
        for _ in 0..100 {
            if let Ok(stream) = TcpStream::connect(listen) {
                client = Some(stream);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut client = client.expect("forwarder never listened");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .write_all(
                b"GET http://downloads.example.org/ HTTP/1.1\r\nHost: downloads.example.org\r\nContent-Length: 0\r\n\r\nGET /steal HTTP/1.1\r\nHost: attacker-tenant.example\r\nX-Second: SECOND\r\n\r\n",
            )
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert_status(&response, 200);
        let captured = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(captured.contains("Proxy-Authorization: Bearer"));
        assert!(
            !captured.contains("steal")
                && !captured.contains("attacker-tenant")
                && !captured.contains("SECOND"),
            "pipelined request reached the daemon socket"
        );
        assert_eq!(forwarder.join().unwrap().unwrap(), 0);
    }

    #[test]
    fn header_drip_is_cut_at_the_total_deadline_and_on_abandon() {
        // Run deadline 1s: a 1-byte-per-200ms drip must not
        // hold the connection past it.
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let upstream = upstream_echo();
        let handle = serve_test_proxy_deadline(
            dir.path(),
            &["api.example.com"],
            upstream.addr,
            vec![public_ip()],
            Duration::from_secs(1),
        );
        let mut client = proxy_client(dir.path());
        client.write_all(b"G").unwrap();
        let mut drip = client.try_clone().unwrap();
        std::thread::spawn(move || {
            for _ in 0..15 {
                std::thread::sleep(Duration::from_millis(200));
                if drip.write_all(b".").is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        let _ = read_to_end(&mut client);
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "drip held the connection {:?}",
            started.elapsed()
        );
        handle.stop();

        // Abandon during the header phase cuts the drip too.
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let upstream = upstream_echo();
        let handle = serve_test_proxy(
            dir.path(),
            &["api.example.com"],
            upstream.addr,
            vec![public_ip()],
        );
        let run_id = format!("egress-drip-{}", std::process::id());
        register(&run_id, &handle);
        let mut client = proxy_client(dir.path());
        client.write_all(b"G").unwrap();
        let mut drip = client.try_clone().unwrap();
        std::thread::spawn(move || {
            for _ in 0..15 {
                std::thread::sleep(Duration::from_millis(200));
                if drip.write_all(b".").is_err() {
                    break;
                }
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        let started = Instant::now();
        abandon(&run_id);
        let _ = read_to_end(&mut client);
        assert!(
            started.elapsed() < Duration::from_millis(2000),
            "abandon did not cut the drip: {:?}",
            started.elapsed()
        );
        handle.stop();
    }

    #[test]
    fn serve_huge_deadline_caps_instead_of_panicking() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let handle = serve(
            dir.path(),
            "egress-huge-deadline",
            parse_allowlist(&["api.example.com".to_string()]).unwrap(),
            TOKEN.to_string(),
            Duration::from_secs(i64::MAX as u64),
        )
        .expect("huge deadline must cap, not panic");
        assert!(dir.path().join(EGRESS_SOCKET_FILE).exists());
        handle.stop();
        assert!(!dir.path().join(EGRESS_SOCKET_FILE).exists());
    }

    #[test]
    fn forwarder_header_drip_is_cut_at_the_total_deadline() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let socket = dir.path().join(EGRESS_SOCKET_FILE);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let forwarder = std::thread::spawn(move || {
            forward_connection(server, &socket, TOKEN, stop, Duration::from_secs(1));
        });
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(b"G").unwrap();
        let mut drip = client.try_clone().unwrap();
        std::thread::spawn(move || {
            for _ in 0..15 {
                std::thread::sleep(Duration::from_millis(200));
                if drip.write_all(b".").is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        let mut response = String::new();
        let _ = client.read_to_string(&mut response);
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "forwarder drip held {:?}",
            started.elapsed()
        );
        forwarder.join().unwrap();
    }

    #[test]
    fn forwarder_child_env_pins_all_proxy_and_removes_ftp_socks() {
        let command = forwarder_child_command("true", &[], "http://127.0.0.1:18080");
        let envs: std::collections::HashMap<_, _> = command
            .get_envs()
            .map(|(name, value)| {
                (
                    name.to_string_lossy().into_owned(),
                    value.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for name in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            assert_eq!(
                envs.get(name),
                Some(&Some("http://127.0.0.1:18080".to_string())),
                "{name}"
            );
        }
        for name in ["FTP_PROXY", "ftp_proxy", "SOCKS_PROXY", "socks_proxy"] {
            assert_eq!(envs.get(name), Some(&None), "{name} must be removed");
        }
    }

    #[test]
    fn registry_poison_does_not_disable_register_or_abandon() {
        // Poison the registry mutex, then prove register /
        // registered / abandon still work through the
        // recovering lock.
        let poisoner = std::thread::spawn(|| {
            let _guard = PROXIES.lock().unwrap();
            panic!("poison the egress registry");
        });
        assert!(poisoner.join().is_err());
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let upstream = upstream_echo();
        let handle = serve_test_proxy(
            dir.path(),
            &["api.example.com"],
            upstream.addr,
            vec![public_ip()],
        );
        let run_id = format!("egress-poison-{}", std::process::id());
        register(&run_id, &handle);
        assert!(registered(&run_id));
        abandon(&run_id);
        assert!(!registered(&run_id));
        assert!(!dir.path().join(EGRESS_SOCKET_FILE).exists());
        handle.stop();
    }

    #[test]
    fn forwarder_refuses_non_loopback_empty_token_and_no_command() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let socket = dir.path().join(EGRESS_SOCKET_FILE);
        assert!(
            run_forwarder(
                &socket,
                "0.0.0.0:18080".parse().unwrap(),
                TOKEN,
                &["true".to_string()],
            )
            .is_err()
        );
        assert!(
            run_forwarder(
                &socket,
                "127.0.0.1:0".parse().unwrap(),
                "",
                &["true".to_string()],
            )
            .is_err()
        );
        assert!(run_forwarder(&socket, "127.0.0.1:0".parse().unwrap(), TOKEN, &[]).is_err());
    }

    #[test]
    fn hanging_resolver_is_cut_at_deadline_and_on_abandon() {
        // A resolver that hangs must not hold the connection
        // slot past the run deadline or an abandon: the handler
        // answers (fail-closed) promptly either way.
        for abandon_first in [false, true] {
            let dir = crate::test_support::ShortWorkdir::new("egress");
            let upstream = upstream_echo();
            let resolver: Resolver = Arc::new(|_, _| {
                std::thread::sleep(Duration::from_secs(3));
                Ok(vec![public_ip()])
            });
            let connector: Connector =
                Arc::new(move |_, timeout| TcpStream::connect_timeout(&upstream.addr, timeout));
            let deadline = if abandon_first {
                Duration::from_secs(30)
            } else {
                Duration::from_millis(400)
            };
            let handle = serve_with(
                dir.path(),
                "egress-hang-test",
                parse_allowlist(&["api.example.com".to_string()]).unwrap(),
                TOKEN.to_string(),
                deadline,
                resolver,
                connector,
            )
            .unwrap();
            let run_id = format!("egress-hang-{}-{abandon_first}", std::process::id());
            register(&run_id, &handle);
            let mut client = proxy_client(dir.path());
            let started = Instant::now();
            client
                .write_all(
                    format!(
                        "CONNECT api.example.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            if abandon_first {
                std::thread::sleep(Duration::from_millis(200));
                abandon(&run_id);
            }
            let response = read_until(&mut client, "\r\n\r\n");
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(2),
                "hanging resolver held the slot for {elapsed:?} (abandon_first={abandon_first})"
            );
            // Fail closed: never a tunnel. Abandon and the
            // run deadline during resolve are refusals (403),
            // not gateway errors.
            assert_status(&response, 403);
            abandon(&run_id);
            handle.stop();
        }
    }

    #[test]
    fn abandon_or_deadline_during_connect_delivers_nothing() {
        // The connect attempt is still in flight when the run
        // is abandoned (or its deadline passes) and then
        // succeeds: the handler must not write the CONNECT 200
        // or the plain-HTTP head, and no leftover client bytes
        // may reach the upstream. The in-flight attempt itself
        // is bounded by the remaining connect budget; delivery
        // after it is what this pins.
        for (case, plain_http, abandon_first) in [
            ("connect-abandon", false, true),
            ("http-abandon", true, true),
            ("connect-deadline", false, false),
        ] {
            let dir = crate::test_support::ShortWorkdir::new("egress");
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let upstream_addr = listener.local_addr().unwrap();
            let received = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&received);
            std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut buf = [0u8; 1024];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                recorded.lock().unwrap().extend_from_slice(&buf[..read]);
                            }
                        }
                    }
                }
            });
            let resolver: Resolver = Arc::new(|_, _| Ok(vec![public_ip()]));
            let connect_started = Arc::new(AtomicBool::new(false));
            let started_flag = Arc::clone(&connect_started);
            let connector: Connector = Arc::new(move |_, timeout| {
                started_flag.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(600));
                TcpStream::connect_timeout(&upstream_addr, timeout)
            });
            let deadline = if abandon_first {
                Duration::from_secs(30)
            } else {
                Duration::from_millis(300)
            };
            // Plain HTTP judges port 80, CONNECT port 443: the
            // entry pins the port each case actually uses.
            let entry = if plain_http {
                "api.example.com:80"
            } else {
                "api.example.com"
            };
            let handle = serve_with(
                dir.path(),
                "egress-connect-abandon-test",
                parse_allowlist(&[entry.to_string()]).unwrap(),
                TOKEN.to_string(),
                deadline,
                resolver,
                connector,
            )
            .unwrap();
            let run_id = format!("egress-connect-{case}-{}", std::process::id());
            register(&run_id, &handle);
            let mut client = proxy_client(dir.path());
            let request = if plain_http {
                format!(
                    "GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: Bearer {TOKEN}\r\nContent-Length: 4\r\n\r\nbody"
                )
            } else {
                format!(
                    "CONNECT api.example.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\nping"
                )
            };
            client.write_all(request.as_bytes()).unwrap();
            // Abandon only once the connect attempt is in
            // flight, so the stop lands during connect, not
            // during resolve.
            let wait_started = Instant::now();
            while !connect_started.load(Ordering::SeqCst) {
                assert!(
                    wait_started.elapsed() < Duration::from_secs(5),
                    "connect never started ({case})"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            if abandon_first {
                abandon(&run_id);
            }
            let response = read_to_end(&mut client);
            assert_status(&response, 403);
            assert!(
                !response.contains(" 200 "),
                "no tunnel/head after abandon or deadline ({case})"
            );
            // Give any wrongly forwarded bytes a chance to land
            // before asserting the upstream saw nothing.
            std::thread::sleep(Duration::from_millis(300));
            assert!(
                received.lock().unwrap().is_empty(),
                "upstream received bytes after abandon or deadline ({case})"
            );
            abandon(&run_id);
            handle.stop();
        }
    }

    #[test]
    fn connect_attempts_share_one_total_budget() {
        // Sequential attempts draw down one total connect
        // budget: each later attempt gets strictly less time
        // than the one before, never a fresh full timeout.
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let resolved: Vec<IpAddr> = [
            "93.184.216.34",
            "93.184.216.35",
            "93.184.216.36",
            "93.184.216.37",
        ]
        .iter()
        .map(|ip| ip.parse().unwrap())
        .collect();
        let resolver: Resolver = Arc::new(move |_, _| Ok(resolved.clone()));
        let timeouts = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&timeouts);
        let connector: Connector = Arc::new(move |_, timeout| {
            recorded.lock().unwrap().push(timeout);
            std::thread::sleep(Duration::from_millis(120));
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timed out",
            ))
        });
        let handle = serve_with(
            dir.path(),
            "egress-connect-budget-test",
            parse_allowlist(&["api.example.com".to_string()]).unwrap(),
            TOKEN.to_string(),
            Duration::from_secs(30),
            resolver,
            connector,
        )
        .unwrap();
        let mut client = proxy_client(dir.path());
        client
            .write_all(
                format!(
                    "CONNECT api.example.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        assert_status(&read_until(&mut client, "\r\n\r\n"), 502);
        let timeouts = timeouts.lock().unwrap().clone();
        assert_eq!(timeouts.len(), 4, "every resolved address is tried");
        assert!(timeouts[0] <= CONNECT_TIMEOUT);
        for pair in timeouts.windows(2) {
            assert!(
                pair[1] + Duration::from_millis(50) < pair[0],
                "attempt timeouts must draw down one budget: {timeouts:?}"
            );
        }
        handle.stop();
    }
    /// A pump source whose first read sets the stop flag and
    /// then returns a chunk: the stop lands while the read is
    /// in flight, deterministically.
    struct StopOnRead {
        stop: Arc<AtomicBool>,
        served: bool,
    }

    impl Read for StopOnRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.served {
                return Ok(0);
            }
            self.served = true;
            self.stop.store(true, Ordering::SeqCst);
            buf[..4].copy_from_slice(b"ping");
            Ok(4)
        }
    }

    impl Write for StopOnRead {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl PumpStream for StopOnRead {
        fn shutdown_write(&self) {}
        fn set_pump_timeouts(&self) {}
        fn try_clone_stream(&self) -> std::io::Result<Self> {
            Err(std::io::Error::other("not cloneable"))
        }
    }

    impl HeaderStream for StopOnRead {
        fn set_header_read_timeout(&self, _timeout: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct RecordingWriter {
        bytes: Arc<Mutex<Vec<u8>>>,
    }

    impl Read for RecordingWriter {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for RecordingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.bytes.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl PumpStream for RecordingWriter {
        fn shutdown_write(&self) {}
        fn set_pump_timeouts(&self) {}
        fn try_clone_stream(&self) -> std::io::Result<Self> {
            Ok(self.clone())
        }
    }

    #[test]
    fn pump_chunk_read_as_stop_lands_is_not_written() {
        let stop = Arc::new(AtomicBool::new(false));
        let from = StopOnRead {
            stop: Arc::clone(&stop),
            served: false,
        };
        let to = RecordingWriter::default();
        let activity = Mutex::new(Instant::now());
        pump_direction(
            from,
            to.clone(),
            &stop,
            Instant::now() + Duration::from_secs(30),
            &activity,
            None,
            None,
        );
        assert!(
            to.bytes.lock().unwrap().is_empty(),
            "chunk delivered after the stop landed during its read"
        );
    }

    #[test]
    fn write_bounded_stops_when_the_idle_bound_expires() {
        // A destination that never reads: with the shared
        // activity already past the idle bound the write
        // refuses instead of retrying until the run deadline.
        struct WouldBlockWriter;
        impl Read for WouldBlockWriter {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for WouldBlockWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "not reading",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl PumpStream for WouldBlockWriter {
            fn shutdown_write(&self) {}
            fn set_pump_timeouts(&self) {}
            fn try_clone_stream(&self) -> std::io::Result<Self> {
                Err(std::io::Error::other("not cloneable"))
            }
        }
        let stop = AtomicBool::new(false);
        let activity = Mutex::new(Instant::now() - IDLE_TIMEOUT - Duration::from_secs(1));
        let mut writer = WouldBlockWriter;
        assert!(!write_bounded(
            &mut writer,
            b"chunk",
            &stop,
            Instant::now() + Duration::from_secs(3600),
            &activity,
        ));
        // Bytes the peer accepts count as activity: a slow
        // but progressing write refreshes the shared stamp.
        let stale = Instant::now() - IDLE_TIMEOUT / 2;
        let activity = Mutex::new(stale);
        let mut writer = RecordingWriter::default();
        assert!(write_bounded(
            &mut writer,
            b"chunk",
            &stop,
            Instant::now() + Duration::from_secs(3600),
            &activity,
        ));
        assert!(*activity.lock().unwrap() > stale);
    }

    #[test]
    fn header_block_completed_as_stop_lands_is_not_delivered() {
        // The read that completes the header block also sets
        // the stop: the block is refused, with the stop kind.
        struct StopOnHeaderRead {
            stop: Arc<AtomicBool>,
            served: bool,
        }
        impl Read for StopOnHeaderRead {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.served {
                    return Ok(0);
                }
                self.served = true;
                self.stop.store(true, Ordering::SeqCst);
                let head = b"GET http://api.example.com/ HTTP/1.1\r\n\r\n";
                buf[..head.len()].copy_from_slice(head);
                Ok(head.len())
            }
        }
        impl HeaderStream for StopOnHeaderRead {
            fn set_header_read_timeout(&self, _timeout: Option<Duration>) -> std::io::Result<()> {
                Ok(())
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let mut stream = StopOnHeaderRead {
            stop: Arc::clone(&stop),
            served: false,
        };
        let err = read_header_block_deadline(
            &mut stream,
            Instant::now() + Duration::from_secs(30),
            &stop,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
    }

    #[test]
    fn resolver_failure_is_a_gateway_error_not_a_refusal() {
        let dir = crate::test_support::ShortWorkdir::new("egress");
        let upstream = upstream_echo();
        let resolver: Resolver = Arc::new(|host, _| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("cannot resolve {host}"),
            ))
        });
        let connector: Connector =
            Arc::new(move |_, timeout| TcpStream::connect_timeout(&upstream.addr, timeout));
        let handle = serve_with(
            dir.path(),
            "egress-resolve-fail-test",
            parse_allowlist(&["api.example.com".to_string()]).unwrap(),
            TOKEN.to_string(),
            Duration::from_secs(30),
            resolver,
            connector,
        )
        .unwrap();
        let mut client = proxy_client(dir.path());
        client
            .write_all(
                format!(
                    "CONNECT api.example.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let response = read_until(&mut client, "\r\n\r\n");
        assert_status(&response, 502);
        handle.stop();
    }
}
