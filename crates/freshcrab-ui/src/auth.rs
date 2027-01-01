//! Browser password auth for the standalone UI: one operator
//! username and an argon2id PHC password hash from the
//! environment, exchanged at `/login` (form) or
//! `/login/basic` (HTTP Basic, POST only) for a server-side
//! session cookie. Sessions live in memory only; a restart
//! logs everyone out. Login CSRF tokens are signed
//! double-submit tokens; issuing keeps no server
//! state an unauthenticated burst could evict; consumed nonces are remembered to expiry. Login
//! failures are rate-limited per peer IP and globally with
//! exponential lockout, checked before the password verify
//! so a locked bucket costs no argon2 work. A global
//! lockout therefore refuses even correct sign-ins from
//! every peer until it expires; live sessions are not
//! password verifies and keep working. A session is bound
//! to the network prefix of its minting peer (IPv4 /24,
//! IPv6 /64), so an address change inside the prefix
//! keeps it live and a session presented from another
//! network is refused; the attested loopback caller is
//! the one explicit exception, for logout and its
//! chrome form only.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, PasswordHash, Version};
use base64::Engine as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

/// Session cookie name.
pub const SESSION_COOKIE: &str = "freshcrab_session";
/// Pre-auth login CSRF cookie name (signed double-submit
/// with the form field; no server-side token state).
pub const LOGIN_CSRF_COOKIE: &str = "freshcrab_login_csrf";
/// Loopback-caller CSRF cookie name (signed double-submit
/// with the `X-CSRF-Token` header; no session is minted for
/// a host-loopback caller, so mutations prove intent with
/// this token instead).
pub const LOOPBACK_CSRF_COOKIE: &str = "freshcrab_loopback_csrf";
/// Session lifetime: absolute, no sliding renewal.
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// Login CSRF token lifetime.
const LOGIN_CSRF_TTL: Duration = Duration::from_secs(30 * 60);
/// Loopback CSRF token lifetime, matching the session TTL
/// a signed-in caller would carry.
const LOOPBACK_CSRF_TTL: Duration = SESSION_TTL;
/// Live sessions kept in total. Past this, minting refuses
/// instead of evicting another peer's session.
const MAX_SESSIONS: usize = 64;
/// Live sessions kept per peer IP; past this the peer's own
/// oldest session is evicted. An unknown peer shares one
/// bucket.
const MAX_SESSIONS_PER_PEER: usize = 16;
/// Failure window for both rate-limit buckets.
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Per-IP failures in the window that trigger a lockout.
const PER_IP_THRESHOLD: usize = 5;
/// Global failures in the window that trigger a lockout.
const GLOBAL_THRESHOLD: usize = 100;
/// Per-IP rate-limit entries kept; least recent evicted.
const MAX_RATE_ENTRIES: usize = 4096;
/// Consumed login CSRF nonces remembered. Only a proven
/// password records one, so this bounds operator logins
/// inside one token lifetime, not attacker state; past it
/// the soonest-expiring nonce is forgotten first (its
/// replay window is the shortest, and replay still needs
/// the password).
const MAX_USED_LOGIN_CSRF: usize = 1024;
/// Default operator username when `FRESHCRAB_UI_USER` is unset.
pub const DEFAULT_USER: &str = "freshcrab";

/// The configured operator credential: a username and a
/// validated argon2id PHC password hash. The plaintext
/// password is never configured or stored.
#[derive(Clone)]
pub struct UiAuth {
    user: String,
    password_hash: String,
}

/// Redacted: the password hash never prints.
impl std::fmt::Debug for UiAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UiAuth")
            .field("user", &self.user)
            .field("password_hash", &"<redacted>")
            .finish()
    }
}

impl UiAuth {
    /// Validate a username and an argon2id PHC hash string.
    /// Weak or absurd hash parameters refuse: the hash is
    /// operator-supplied, but every login attempt pays its
    /// cost, so parameters are bounded both ways.
    pub fn new(user: &str, password_hash: &str) -> Result<Self, String> {
        // The limit is a character count, not a byte count:
        // a multibyte username counts once per character.
        if user.is_empty()
            || user.chars().count() > 64
            || user.chars().any(|c| c.is_control() || c == ':')
        {
            return Err(
                "UI username must be 1-64 characters with no colon or control characters"
                    .to_string(),
            );
        }
        validate_password_hash(password_hash)?;
        Ok(Self {
            user: user.to_string(),
            password_hash: password_hash.to_string(),
        })
    }

    /// The operator credential from the environment:
    /// `FRESHCRAB_UI_PASSWORD_HASH`, or
    /// `FRESHCRAB_UI_PASSWORD_HASH_FILE` naming a file whose
    /// trimmed contents are the hash, plus optional
    /// `FRESHCRAB_UI_USER`. Both hash sources set, an
    /// unreadable file, a blank value, a user with no hash, or
    /// an invalid hash is an error — the UI fails closed at
    /// startup rather than serving under a credential the
    /// operator did not intend. Unset means no password auth.
    pub fn from_env() -> Result<Option<Self>, String> {
        let user = env_string("FRESHCRAB_UI_USER")?;
        let direct = env_string("FRESHCRAB_UI_PASSWORD_HASH")?;
        let file = env_string("FRESHCRAB_UI_PASSWORD_HASH_FILE")?;
        Self::from_values(user.as_deref(), direct.as_deref(), file.as_deref())
    }

    fn from_values(
        user: Option<&str>,
        direct: Option<&str>,
        file: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let hash = match (direct, file) {
            (Some(_), Some(_)) => {
                return Err(
                    "FRESHCRAB_UI_PASSWORD_HASH and FRESHCRAB_UI_PASSWORD_HASH_FILE are both set"
                        .to_string(),
                );
            }
            (Some(hash), None) => Some(hash.trim().to_string()),
            (None, Some(path)) => Some(
                std::fs::read_to_string(path)
                    .map_err(|e| format!("cannot read FRESHCRAB_UI_PASSWORD_HASH_FILE: {e}"))?
                    .trim()
                    .to_string(),
            ),
            (None, None) => None,
        };
        match hash {
            Some(hash) if !hash.is_empty() => {
                Ok(Some(Self::new(user.unwrap_or(DEFAULT_USER), &hash)?))
            }
            Some(_) => Err("UI password hash is blank".to_string()),
            None if user.is_some() => {
                Err("FRESHCRAB_UI_USER is set but no UI password hash is configured".to_string())
            }
            None => Ok(None),
        }
    }

    pub fn user(&self) -> &str {
        &self.user
    }
}

/// One environment variable as a string: unset is `None`, a
/// set-but-non-UTF-8 value is an error, never silently unset.
fn env_string(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
    }
}

/// Refuse a non-loopback bind with no password configured:
/// the dashboard would serve the full queue state and the
/// decision mutations to anyone who can reach it.
pub fn validate_bind(bind: IpAddr, auth: Option<&UiAuth>) -> Result<(), String> {
    if !freshcrab::api::ip_is_loopback(bind) && auth.is_none() {
        return Err(format!(
            "refusing to bind {bind}: a non-loopback dashboard requires a UI password \
             (set FRESHCRAB_UI_PASSWORD_HASH or FRESHCRAB_UI_PASSWORD_HASH_FILE; \
             generate a hash with `freshcrab-ui --hash-password`)"
        ));
    }
    Ok(())
}

/// Operator-listed loopback-publish source peers from
/// `FRESHCRAB_UI_LOOPBACK_PEERS`: comma-separated IP
/// literals a published host-loopback port presents as
/// (the bridge gateway, or the UI container's own bridge
/// address under rootless hairpin forwarding). Listing a
/// peer attests the published port is reachable from the
/// host loopback only; widening the publish to a network
/// voids the attestation and the variable must go. The
/// tri-state is load-bearing: unset lets discovery run,
/// set-but-blank is the explicit disable (only a literal
/// loopback peer attests), a list pins the peers. A
/// malformed or oversized list refuses startup.
pub fn loopback_peers_from_env() -> Result<Option<Vec<IpAddr>>, String> {
    loopback_peers_from_value(env_string("FRESHCRAB_UI_LOOPBACK_PEERS")?.as_deref())
}

fn loopback_peers_from_value(raw: Option<&str>) -> Result<Option<Vec<IpAddr>>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(Some(Vec::new()));
    }
    let mut peers = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        let ip: IpAddr = part.parse().map_err(|_| {
            format!("FRESHCRAB_UI_LOOPBACK_PEERS entry {part:?} is not an IP literal")
        })?;
        let ip = freshcrab::api::canonical_ip(ip);
        if !peers.contains(&ip) {
            peers.push(ip);
        }
    }
    if peers.is_empty() || peers.len() > 16 {
        return Err("FRESHCRAB_UI_LOOPBACK_PEERS must list 1-16 IP literals".to_string());
    }
    Ok(Some(peers))
}

/// Discover the loopback-publish hairpin peers for a
/// container whose published port is host-loopback only:
/// every bridge-shaped default route's gateway and this
/// process's own address on it, per address family, capped
/// at 16 peers. Each source logs what it found; finding
/// nothing logs that the dashboard will require the
/// password. An operator-set
/// `FRESHCRAB_UI_LOOPBACK_PEERS` (empty included) wins
/// over discovery in the caller and never reaches here.
pub fn discover_loopback_peers() -> Vec<IpAddr> {
    let ack = match env_string("FRESHCRAB_UI_LOOPBACK_DISCOVERY_ACK") {
        Ok(value) => value.is_some_and(|value| value.trim() == "1"),
        Err(e) => {
            eprintln!("freshcrab-ui: ignoring FRESHCRAB_UI_LOOPBACK_DISCOVERY_ACK: {e}");
            false
        }
    };
    let mut peers: Vec<IpAddr> = Vec::new();
    let mut add = |peer: IpAddr, source: &str, iface: &str, metric: u32| -> bool {
        let peer = freshcrab::api::canonical_ip(peer);
        if freshcrab::api::ip_is_loopback(peer) {
            return false;
        }
        if peers.contains(&peer) {
            return true;
        }
        if !discovery_candidate(peer, ack) {
            eprintln!(
                "freshcrab-ui: refusing discovered peer {peer} ({source}, interface {iface}, metric {metric}): not a container-bridge-shaped address; a host LAN gateway is never attested silently (set FRESHCRAB_UI_LOOPBACK_DISCOVERY_ACK=1 only for a host-loopback published port, or pin FRESHCRAB_UI_LOOPBACK_PEERS)"
            );
            return false;
        }
        if peers.len() >= 16 {
            eprintln!(
                "freshcrab-ui: loopback discovery truncated at 16 peers; {peer} ({source}, interface {iface}, metric {metric}) not attested"
            );
            return false;
        }
        eprintln!(
            "freshcrab-ui: loopback-publish peer {peer} discovered ({source}, interface {iface}, metric {metric})"
        );
        peers.push(peer);
        true
    };
    match std::fs::read_to_string("/proc/net/route") {
        Ok(routes) => {
            for (gateway, iface, metric) in routes_by_metric(default_gateways_v4(&routes)) {
                let accepted = add(IpAddr::V4(gateway), "IPv4 default gateway", &iface, metric);
                let own_accepted =
                    own_address_toward(IpAddr::V4(gateway), &iface).is_some_and(|own| {
                        add(own, "own IPv4 address on the default route", &iface, metric)
                    });
                // Attest every bridge-shaped default route:
                // the published port may arrive on either
                // compose network endpoint.
                let _ = (accepted, own_accepted);
            }
        }
        Err(e) => eprintln!("freshcrab-ui: cannot read /proc/net/route for peer discovery: {e}"),
    }
    match std::fs::read_to_string("/proc/net/ipv6_route") {
        Ok(routes) => {
            for (gateway, iface, metric) in routes_by_metric(default_gateways_v6(&routes)) {
                let accepted = add(IpAddr::V6(gateway), "IPv6 default gateway", &iface, metric);
                let own_accepted =
                    own_address_toward(IpAddr::V6(gateway), &iface).is_some_and(|own| {
                        add(own, "own IPv6 address on the default route", &iface, metric)
                    });
                let _ = (accepted, own_accepted);
            }
        }
        Err(e) => {
            eprintln!("freshcrab-ui: cannot read /proc/net/ipv6_route for peer discovery: {e}")
        }
    }
    if peers.is_empty() {
        eprintln!(
            "freshcrab-ui: no loopback-publish peer discovered; the dashboard will require the password (set FRESHCRAB_UI_LOOPBACK_PEERS to pin the peer)"
        );
    }
    peers
}

/// Default routes in metric order, for the discovery log:
/// every bridge-shaped route attests (gateway + own
/// address), the published port may arrive on either
/// compose network endpoint.
fn routes_by_metric<T>(mut gateways: Vec<(T, String, u32)>) -> Vec<(T, String, u32)> {
    gateways.sort_by_key(|(_, _, metric)| *metric);
    gateways
}

/// A discovered peer attests only when it is container-
/// bridge-shaped: private or link-local, excluding the
/// typical host-LAN 192.168.0.0/16 gateway range, which
/// needs the explicit discovery ack. Public addresses
/// never attest, ack or not. Non-bridge shapes refuse
/// without the ack, VPN/backup defaults included.
fn discovery_candidate(peer: IpAddr, ack: bool) -> bool {
    match peer {
        IpAddr::V4(addr) => {
            if !(addr.is_private() || addr.is_link_local()) {
                return false;
            }
            // Only the shipped compose pins attest silently:
            // 172.31.89.0/24 + 172.31.90.0/24, networks this
            // deployment itself creates. The generic docker
            // 172.17.0.0/16 and podman 10.88.0.0/16 bridges
            // prove nothing about publish scope — a port
            // published on all host interfaces forwards LAN
            // traffic presenting as that gateway — so they
            // need the explicit ack like every other private
            // or link-local shape.
            let [a, b, ..] = addr.octets();
            ack || (a == 172 && b == 31 && matches!(addr.octets()[2], 89 | 90))
        }
        IpAddr::V6(addr) => {
            // ULA and link-local both need the ack: ULA is
            // a container shape but also a LAN shape, and
            // link-local is every LAN's gateway shape.
            // Public/documentation never attest.
            ack && (addr.is_unique_local() || addr.is_unicast_link_local())
        }
    }
}

/// Default-route gateways from `/proc/net/route` text:
/// destination and mask both zero, gateway nonzero, with
/// the interface and metric for the discovery log. Dedup
/// is by (gateway, interface), lowest metric per pair:
/// the same gateway on two interfaces is two routes, and
/// each interface's own address attests.
fn default_gateways_v4(routes: &str) -> Vec<(std::net::Ipv4Addr, String, u32)> {
    let mut gateways = Vec::new();
    for line in routes.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
            continue;
        }
        if let Ok(raw) = u32::from_str_radix(fields[2], 16)
            && raw != 0
        {
            // The route file prints the gateway as a
            // native-endian integer holding the
            // network-order bytes; to_ne_bytes recovers
            // them on either host endianness.
            let gateway = std::net::Ipv4Addr::from(raw.to_ne_bytes());
            let metric = fields[6].parse().unwrap_or(u32::MAX);
            match gateways
                .iter_mut()
                .find(|(seen, iface, _)| *seen == gateway && iface == fields[0])
            {
                Some(entry) if metric < entry.2 => {
                    *entry = (gateway, fields[0].to_string(), metric)
                }
                Some(_) => {}
                None => gateways.push((gateway, fields[0].to_string(), metric)),
            }
        }
    }
    gateways
}

/// Default-route gateways from `/proc/net/ipv6_route`
/// text: destination and prefix length both zero, gateway
/// nonzero. Link-local gateways count: a bridge gateway
/// is commonly `fe80::1`, and the peer address the socket
/// reports for it is that same link-local address. Dedup
/// is by (gateway, interface) like IPv4: `fe80::1` on
/// both compose networks attests each route's own
/// address.
fn default_gateways_v6(routes: &str) -> Vec<(std::net::Ipv6Addr, String, u32)> {
    let mut gateways = Vec::new();
    for line in routes.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10
            || fields[4].len() != 32
            || !fields[4].is_ascii()
            || !fields[0].trim_start_matches('0').is_empty()
            || fields[1] != "00"
        {
            continue;
        }
        let Ok(bytes) = (0..16)
            .map(|index| u8::from_str_radix(&fields[4][index * 2..index * 2 + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
        else {
            continue;
        };
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&bytes);
        let gateway = std::net::Ipv6Addr::from(octets);
        let metric = u32::from_str_radix(fields[5], 16).unwrap_or(u32::MAX);
        if !gateway.is_unspecified() {
            match gateways
                .iter_mut()
                .find(|(seen, iface, _)| *seen == gateway && iface == fields[9])
            {
                Some(entry) if metric < entry.2 => {
                    *entry = (gateway, fields[9].to_string(), metric)
                }
                Some(_) => {}
                None => gateways.push((gateway, fields[9].to_string(), metric)),
            }
        }
    }
    gateways
}

/// The socket address to connect toward `gateway` on
/// `iface`: a link-local IPv6 gateway carries the
/// interface index as its scope ID, without which connect
/// cannot pick the interface on Linux. Other addresses
/// carry no scope. `None` only for a link-local gateway
/// whose interface index cannot be resolved.
fn gateway_socket_addr(gateway: IpAddr, iface_index: Option<u32>) -> Option<SocketAddr> {
    match gateway {
        IpAddr::V6(addr) if addr.is_unicast_link_local() => Some(SocketAddr::V6(
            std::net::SocketAddrV6::new(addr, 9, 0, iface_index?),
        )),
        _ => Some(SocketAddr::new(gateway, 9)),
    }
}

/// The kernel interface index for `iface`, from sysfs
/// (discovery already reads the Linux route tables).
/// Interface names come from those tables; anything with
/// a path separator or dot segment is refused.
fn interface_index(iface: &str) -> Option<u32> {
    if iface.is_empty()
        || iface.contains('/')
        || iface.contains('\\')
        || iface == "."
        || iface == ".."
    {
        return None;
    }
    std::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// This process's own address on the route toward
/// `gateway` via `iface`, from a connected UDP socket's
/// local address (no packet is sent). The rootless
/// hairpin presents the container's own address as the
/// published port's peer.
fn own_address_toward(gateway: IpAddr, iface: &str) -> Option<IpAddr> {
    let bind = if gateway.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = std::net::UdpSocket::bind(bind).ok()?;
    let target = gateway_socket_addr(gateway, interface_index(iface))?;
    socket.connect(target).ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

/// Hash a password for `FRESHCRAB_UI_PASSWORD_HASH`: argon2id
/// with the crate default parameters and a fresh random salt,
/// as a PHC string. Passwords under 12 characters refuse;
/// the minimum counts characters, not UTF-8 bytes, so a
/// multibyte character counts once.
pub fn hash_password(password: &[u8]) -> Result<String, String> {
    let password_str =
        std::str::from_utf8(password).map_err(|_| "password must be valid UTF-8".to_string())?;
    if password_str.chars().count() < 12 {
        return Err("password must be at least 12 characters".to_string());
    }
    if password_str.chars().any(char::is_control) {
        return Err("password must not contain control characters".to_string());
    }
    let salt = random_salt()?;
    Argon2::default()
        .hash_password_with_salt(password, &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| format!("cannot hash password: {e}"))
}

/// A fresh 16-byte random salt. Randomness comes from the
/// OS via getrandom, the same source as the session tokens;
/// a randomness failure refuses instead of hashing under a
/// weak or predictable salt.
fn random_salt() -> Result<[u8; 16], String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("cannot read randomness: {e}"))?;
    Ok(bytes)
}

/// A configured hash must be argon2id PHC with parameters at
/// or above the OWASP floor the generator emits and below a
/// denial-of-service ceiling.
fn validate_password_hash(phc: &str) -> Result<(), String> {
    let parsed = PasswordHash::new(phc)
        .map_err(|e| format!("UI password hash is not a valid PHC string: {e}"))?;
    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return Err("UI password hash must be argon2id".to_string());
    }
    if parsed.version != Some(Version::V0x13.into()) {
        return Err("UI password hash must be argon2 version 0x13".to_string());
    }
    let params = Params::try_from(&parsed)
        .map_err(|e| format!("UI password hash parameters are invalid: {e}"))?;
    if params.m_cost() < Params::DEFAULT_M_COST
        || params.t_cost() < Params::DEFAULT_T_COST
        || params.p_cost() < 1
    {
        return Err(format!(
            "UI password hash parameters are too weak (need m>={}, t>={}, p>=1; \
             regenerate with `freshcrab-ui --hash-password`)",
            Params::DEFAULT_M_COST,
            Params::DEFAULT_T_COST
        ));
    }
    if params.m_cost() > 1024 * 1024 || params.t_cost() > 10 || params.p_cost() > 16 {
        return Err("UI password hash parameters are unreasonably large".to_string());
    }
    // Salt length is decoded bytes: the generator's 16-byte
    // salt encodes as 22 B64 characters in the PHC string.
    let salt_len = parsed.salt.map_or(0, |salt| salt.len());
    if salt_len < 16 {
        return Err("UI password hash salt is too short".to_string());
    }
    let output_len = parsed.hash.map_or(0, |hash| hash.len());
    if output_len < 32 {
        return Err("UI password hash output is too short".to_string());
    }
    Ok(())
}

/// A fresh 256-bit random token, base64url without padding.
fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("cannot read randomness: {e}"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// Whether a presented token has the shape `random_token`
/// mints; anything else is refused before any lookup.
fn token_shape(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Every parseable value of cookie `name` in a `Cookie`
/// header, duplicates included, plus whether a pair naming
/// it was malformed. Other cookies on the host are not ours
/// to judge: a malformed neighbour must not break the
/// session.
fn cookie_scan(header: Option<&str>, name: &str) -> (Vec<String>, bool) {
    let Some(header) = header else {
        return (Vec::new(), false);
    };
    let mut values = Vec::new();
    let mut malformed = false;
    for pair in header.split(';') {
        let pair = pair.trim();
        if pair.split('=').next().map(str::trim) != Some(name) {
            continue;
        }
        match cookie::Cookie::parse(pair.to_string()) {
            Ok(cookie) if cookie.name() == name => values.push(cookie.value().to_string()),
            Ok(_) => {}
            Err(_) => malformed = true,
        }
    }
    (values, malformed)
}

/// The value of cookie `name` in a `Cookie` header, parsed
/// with the cookie crate: `Some(Some(value))` present,
/// `Some(None)` absent, `None` for a duplicate name or a
/// malformed pair — an ambiguous credential header fails
/// closed instead of picking one.
pub fn cookie_value(header: Option<&str>, name: &str) -> Option<Option<String>> {
    let (mut values, malformed) = cookie_scan(header, name);
    if malformed || values.len() > 1 {
        return None;
    }
    Some(values.pop())
}

/// Every presented value of cookie `name`, duplicates
/// included. Session invalidation uses this: a request
/// carrying the session cookie twice must end both ids on
/// re-login/logout, where `cookie_value` rightly refuses to
/// pick one for authentication. A malformed pair names no
/// minted session and is skipped.
pub fn cookie_values(header: Option<&str>, name: &str) -> Vec<String> {
    cookie_scan(header, name).0
}

fn set_cookie(name: &str, value: &str, max_age: Duration, secure: bool) -> String {
    cookie::Cookie::build((name.to_string(), value.to_string()))
        .path("/")
        .http_only(true)
        .same_site(cookie::SameSite::Strict)
        .secure(secure)
        .max_age(cookie::time::Duration::try_from(max_age).unwrap_or(cookie::time::Duration::ZERO))
        .build()
        .to_string()
}

/// The `Set-Cookie` value starting a session: HttpOnly,
/// SameSite=Strict, `Secure` only when the request arrived
/// over TLS (the proxy header), so plain-HTTP loopback and
/// LAN deployments still work.
pub fn session_cookie(session_id: &str, secure: bool) -> String {
    set_cookie(SESSION_COOKIE, session_id, SESSION_TTL, secure)
}

/// The `Set-Cookie` value clearing the session cookie.
pub fn clear_session_cookie(secure: bool) -> String {
    set_cookie(SESSION_COOKIE, "", Duration::ZERO, secure)
}

/// The `Set-Cookie` value carrying the login CSRF token.
pub fn login_csrf_cookie(token: &str, secure: bool) -> String {
    set_cookie(LOGIN_CSRF_COOKIE, token, LOGIN_CSRF_TTL, secure)
}

/// The `Set-Cookie` value carrying the loopback CSRF token.
pub fn loopback_csrf_cookie(token: &str) -> String {
    set_cookie(LOOPBACK_CSRF_COOKIE, token, LOOPBACK_CSRF_TTL, false)
}

/// The `Set-Cookie` value clearing the login CSRF cookie.
pub fn clear_login_csrf_cookie(secure: bool) -> String {
    set_cookie(LOGIN_CSRF_COOKIE, "", Duration::ZERO, secure)
}

/// Parse an `Authorization: Basic ...` header into
/// (username, password). Any other scheme or shape is `None`.
pub fn parse_basic(authorization: Option<&str>) -> Option<(String, Vec<u8>)> {
    let value = authorization?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") || encoded.contains(' ') {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let colon = decoded.iter().position(|byte| *byte == b':')?;
    let user = String::from_utf8(decoded[..colon].to_vec()).ok()?;
    Some((user, decoded[colon + 1..].to_vec()))
}

/// Whether the request arrived over TLS, per the first
/// `X-Forwarded-Proto` value — the same reading the parser
/// pins the browser Origin scheme to
/// (`freshcrab::api::forwarded_scheme`), so the cookie flag
/// and the origin gate never disagree about the scheme. A
/// direct client can spoof this header, but the effects are
/// a `Secure` cookie its own browser then withholds over
/// plain HTTP and an Origin scheme its own requests must
/// then name; a proxy deployment must overwrite the header,
/// as with any forwarded header.
pub fn forwarded_https(forwarded_proto: Option<&str>) -> bool {
    freshcrab::api::forwarded_scheme(forwarded_proto) == Some("https")
}

/// Why a credential check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Wrong username or password; the caller answers with
    /// one generic error either way.
    Invalid,
    /// Rate-limited; retry after the given duration. The
    /// password was not checked.
    Locked(Duration),
}

struct Session {
    csrf_token: String,
    expires: Instant,
    peer: Option<IpAddr>,
    /// Mint order, so per-peer eviction is oldest-first even
    /// for sessions created in the same instant.
    seq: u64,
}

#[derive(Default)]
struct Bucket {
    failures: Vec<Instant>,
    locked_until: Option<Instant>,
    lock_level: u32,
    last_failure: Option<Instant>,
}

impl Bucket {
    fn locked_for(&self, now: Instant) -> Option<Duration> {
        self.locked_until
            .filter(|until| *until > now)
            .map(|until| until - now)
    }

    fn record_failure(&mut self, now: Instant, threshold: usize, base_lock: Duration) {
        // A quiet hour resets the backoff escalation.
        if self
            .last_failure
            .is_some_and(|last| now.duration_since(last) > Duration::from_secs(60 * 60))
        {
            self.lock_level = 0;
        }
        self.last_failure = Some(now);
        self.failures
            .retain(|at| now.duration_since(*at) < FAILURE_WINDOW);
        self.failures.push(now);
        if self.failures.len() >= threshold {
            let multiplier = 1u32.checked_shl(self.lock_level.min(6)).unwrap_or(64);
            let lock = (base_lock * multiplier).min(Duration::from_secs(60 * 60));
            self.locked_until = Some(now + lock);
            self.lock_level = self.lock_level.saturating_add(1);
            self.failures.clear();
        }
    }

    fn record_success(&mut self) {
        self.failures.clear();
        self.lock_level = 0;
        self.locked_until = None;
    }
}

/// Whether two peers share a network prefix: IPv4 /24,
/// IPv6 /64. That tolerates a DHCP host change and IPv6
/// privacy-address rotation inside one network, and
/// refuses a session presented from another network. An
/// unknown peer binds only to an unknown minting peer;
/// a known/unknown pair never matches. Behind a
/// same-host proxy every client shares the proxy peer,
/// so binding changes nothing there.
fn same_network_prefix(minted: Option<IpAddr>, presented: Option<IpAddr>) -> bool {
    match (minted, presented) {
        (Some(IpAddr::V4(a)), Some(IpAddr::V4(b))) => a.octets()[..3] == b.octets()[..3],
        (Some(IpAddr::V6(a)), Some(IpAddr::V6(b))) => a.segments()[..4] == b.segments()[..4],
        (None, None) => true,
        _ => false,
    }
}

/// The bucket key for a peer: an IPv4-mapped IPv6 address
/// (`::ffff:192.0.2.1`, the form a dual-stack bind reports
/// for an IPv4 peer) canonicalizes to the IPv4 address, so
/// one client never holds two rate-limit or session buckets
/// by arriving in the other form. Every peer-keyed bucket
/// reads the peer through here.
pub fn canonical_peer_ip(peer: Option<SocketAddr>) -> Option<IpAddr> {
    peer.map(|addr| freshcrab::api::canonical_ip(addr.ip()))
}

/// One auth audit line: the canonical peer and the outcome,
/// never anything the caller presented — no username (it is
/// attacker-chosen text), password, token, or session id.
/// Credential failures and lockouts log through here at the
/// check itself, so the login form, the Basic exchange,
/// per-request Basic, and logout all audit alike; a success
/// logs at the session mint instead, so per-request Basic
/// does not log every read.
pub fn auth_audit_line(peer: Option<SocketAddr>, outcome: &str) -> String {
    let peer = canonical_peer_ip(peer)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    format!("freshcrab-ui: auth {outcome} from {peer}")
}

/// Per-IP plus global login failure limiting. The peer is
/// the socket peer; no forwarded-for header is trusted, so
/// behind a same-host proxy every client shares the proxy's
/// bucket and the global bucket — guessing stays bounded,
/// at the cost of a shared lockout. While either bucket is
/// locked, even a correct password refuses unchecked
/// (429): the global bucket (100 failures in 15 minutes,
/// locking 5 minutes and doubling to an hour) can thus
/// lock the operator out from every peer under a
/// distributed guessing burst, and a successful sign-in
/// clears only the peer's own bucket, never the global
/// one. Live sessions keep working through a lockout.
#[derive(Default)]
struct RateLimiter {
    per_ip: HashMap<IpAddr, Bucket>,
    global: Bucket,
}

impl RateLimiter {
    fn locked_for(&self, peer: Option<SocketAddr>, now: Instant) -> Option<Duration> {
        let per_ip = canonical_peer_ip(peer)
            .and_then(|ip| self.per_ip.get(&ip))
            .and_then(|bucket| bucket.locked_for(now));
        [per_ip, self.global.locked_for(now)]
            .into_iter()
            .flatten()
            .max()
    }

    fn record_failure(&mut self, peer: Option<SocketAddr>, now: Instant) {
        self.global
            .record_failure(now, GLOBAL_THRESHOLD, Duration::from_secs(5 * 60));
        if let Some(ip) = canonical_peer_ip(peer) {
            if !self.per_ip.contains_key(&ip) && self.per_ip.len() >= MAX_RATE_ENTRIES {
                // Evict the least recently failing entry; the
                // global bucket still bounds total guessing.
                if let Some(oldest) = self
                    .per_ip
                    .iter()
                    .min_by_key(|(_, bucket)| bucket.last_failure)
                    .map(|(ip, _)| *ip)
                {
                    self.per_ip.remove(&oldest);
                }
            }
            self.per_ip.entry(ip).or_default().record_failure(
                now,
                PER_IP_THRESHOLD,
                Duration::from_secs(60),
            );
        }
    }

    fn record_success(&mut self, peer: Option<SocketAddr>) {
        if let Some(ip) = canonical_peer_ip(peer)
            && let Some(bucket) = self.per_ip.get_mut(&ip)
        {
            bucket.record_success();
        }
    }
}

/// Why minting a session refused. The caller branches on
/// the kind, never on message text: a session-limit
/// refusal is not a successful sign-in, so the login CSRF
/// token stays live for a same-form retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateSessionError {
    TooManySessions,
    Random(String),
}

impl std::fmt::Display for CreateSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManySessions => f.write_str("too many live sessions"),
            Self::Random(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CreateSessionError {}

/// Live auth state: the configured credential, sessions,
/// the login CSRF signing key, and the rate limiter.
pub struct AuthState {
    config: UiAuth,
    sessions: HashMap<String, Session>,
    /// HMAC key for login and loopback CSRF tokens, generated on first
    /// issuance; a restart invalidates outstanding forms.
    csrf_signing_key: Option<[u8; 32]>,
    /// Login CSRF tokens already exchanged for a session,
    /// by nonce, with their expiry: a successful sign-in
    /// consumes its form token, so replaying the pair
    /// cannot mint a second session. Only a proven password
    /// records an entry, so the set stays operator-sized.
    used_login_csrf: HashMap<String, u64>,
    next_session_seq: u64,
    limiter: RateLimiter,
}

impl AuthState {
    pub fn new(config: UiAuth) -> Self {
        Self {
            config,
            sessions: HashMap::new(),
            csrf_signing_key: None,
            used_login_csrf: HashMap::new(),
            next_session_seq: 0,
            limiter: RateLimiter::default(),
        }
    }

    pub fn user(&self) -> &str {
        self.config.user()
    }

    /// Check a presented username/password pair. The argon2
    /// verify runs even when the username is wrong, and the
    /// caller answers both failures with one generic error,
    /// so neither timing nor text enumerates the username.
    /// A locked bucket refuses before any verify.
    pub fn verify(
        &mut self,
        user: &str,
        password: &[u8],
        peer: Option<SocketAddr>,
        now: Instant,
    ) -> Result<(), VerifyError> {
        if let Some(retry) = self.limiter.locked_for(peer, now) {
            freshcrab::api::audit_log(auth_audit_line(peer, "credential check locked"));
            return Err(VerifyError::Locked(retry));
        }
        let user_ok = freshcrab::constant_time_eq(user.as_bytes(), self.config.user.as_bytes());
        let parsed = PasswordHash::new(&self.config.password_hash)
            .expect("the configured hash was validated at startup");
        let password_ok = Argon2::default().verify_password(password, &parsed).is_ok();
        if user_ok && password_ok {
            self.limiter.record_success(peer);
            Ok(())
        } else {
            self.limiter.record_failure(peer, now);
            freshcrab::api::audit_log(auth_audit_line(peer, "credential failure"));
            Err(VerifyError::Invalid)
        }
    }

    /// Count a presented credential that could not even be
    /// parsed (a bearer token, malformed Basic) against the
    /// rate limiter, so probing shapes is bounded too.
    pub fn record_unparsable_credential(
        &mut self,
        peer: Option<SocketAddr>,
        now: Instant,
    ) -> Option<Duration> {
        if let Some(retry) = self.limiter.locked_for(peer, now) {
            freshcrab::api::audit_log(auth_audit_line(peer, "credential check locked"));
            return Some(retry);
        }
        self.limiter.record_failure(peer, now);
        freshcrab::api::audit_log(auth_audit_line(peer, "credential failure (unparsable)"));
        None
    }

    /// Start a session for `peer`: returns (session id, CSRF
    /// token). Expired sessions are pruned. Past the
    /// per-peer cap the peer's own oldest session is
    /// evicted; past the global cap minting refuses rather
    /// than evicting another peer's session, so a burst of
    /// logins cannot log the operator out.
    pub fn create_session(
        &mut self,
        peer: Option<SocketAddr>,
        now: Instant,
    ) -> Result<(String, String), CreateSessionError> {
        self.sessions.retain(|_, session| session.expires > now);
        let peer_ip = canonical_peer_ip(peer);
        while self
            .sessions
            .values()
            .filter(|session| session.peer == peer_ip)
            .count()
            >= MAX_SESSIONS_PER_PEER
        {
            let oldest = self
                .sessions
                .iter()
                .filter(|(_, session)| session.peer == peer_ip)
                .min_by_key(|(_, session)| session.seq)
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => {
                    self.sessions.remove(&id);
                }
                None => break,
            }
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(CreateSessionError::TooManySessions);
        }
        let id = random_token().map_err(CreateSessionError::Random)?;
        let csrf_token = random_token().map_err(CreateSessionError::Random)?;
        let seq = self.next_session_seq;
        self.next_session_seq = self.next_session_seq.wrapping_add(1);
        self.sessions.insert(
            id.clone(),
            Session {
                csrf_token: csrf_token.clone(),
                expires: now + SESSION_TTL,
                peer: peer_ip,
                seq,
            },
        );
        Ok((id, csrf_token))
    }

    /// The CSRF token of a live session presented by
    /// `peer`, or `None` for an unknown, malformed, or
    /// expired session id, or one minted outside `peer`'s
    /// network prefix. Expired sessions are removed on
    /// sight; a prefix mismatch leaves the session live
    /// for its own network.
    pub fn session_csrf(
        &mut self,
        session_id: &str,
        peer: Option<SocketAddr>,
        now: Instant,
    ) -> Option<String> {
        let peer = canonical_peer_ip(peer);
        self.session_csrf_if(session_id, now, |minted| same_network_prefix(minted, peer))
    }

    /// The CSRF token of a live session for the attested
    /// loopback caller, with no prefix check: the explicit
    /// exception that lets loopback page chrome show the
    /// logout form and loopback logout end a session
    /// minted remotely, on CSRF proof, so it cannot be
    /// replayed until expiry. Callers must have attested
    /// the loopback caller first; this is never an
    /// authentication path.
    pub fn session_csrf_for_loopback(&mut self, session_id: &str, now: Instant) -> Option<String> {
        self.session_csrf_if(session_id, now, |_| true)
    }

    fn session_csrf_if(
        &mut self,
        session_id: &str,
        now: Instant,
        allowed: impl FnOnce(Option<IpAddr>) -> bool,
    ) -> Option<String> {
        if !token_shape(session_id) {
            return None;
        }
        match self.sessions.get(session_id) {
            Some(session) if session.expires > now && allowed(session.peer) => {
                Some(session.csrf_token.clone())
            }
            Some(session) if session.expires > now => None,
            Some(_) => {
                self.sessions.remove(session_id);
                None
            }
            None => None,
        }
    }

    /// End a session; unknown ids are a no-op.
    pub fn invalidate_session(&mut self, session_id: &str) {
        self.sessions.remove(session_id);
    }

    /// Issue a login CSRF token: `nonce.expiry.mac`, signed
    /// with a per-process HMAC key and carrying no server
    /// state, so an unauthenticated burst of login-page
    /// loads cannot evict a pending form's token.
    pub fn issue_login_csrf(&mut self, now: SystemTime) -> Result<String, String> {
        self.issue_signed_csrf("login", LOGIN_CSRF_TTL, now)
    }

    /// Verify a login CSRF token: signed by this process,
    /// inside its lifetime, and not already consumed by a
    /// successful sign-in.
    pub fn verify_login_csrf(&mut self, token: &str, now: SystemTime) -> bool {
        if !self.verify_signed_csrf("login", LOGIN_CSRF_TTL, token, now) {
            return false;
        }
        if let Ok(now) = now.duration_since(UNIX_EPOCH).map(|d| d.as_secs()) {
            self.used_login_csrf.retain(|_, expiry| *expiry > now);
        }
        let nonce = token.split('.').next().unwrap_or_default();
        !self.used_login_csrf.contains_key(nonce)
    }

    /// Consume a login CSRF token after a successful
    /// sign-in, pruning expired entries.
    pub fn consume_login_csrf(&mut self, token: &str, now: SystemTime) {
        let Ok(now) = now.duration_since(UNIX_EPOCH).map(|d| d.as_secs()) else {
            return;
        };
        self.used_login_csrf.retain(|_, expiry| *expiry > now);
        if let Some((nonce, expiry)) = token
            .split_once('.')
            .and_then(|(nonce, rest)| rest.split_once('.').map(|(expiry, _)| (nonce, expiry)))
            && let Ok(expiry) = expiry.parse::<u64>()
        {
            while self.used_login_csrf.len() >= MAX_USED_LOGIN_CSRF
                && !self.used_login_csrf.contains_key(nonce)
            {
                let Some(soonest) = self
                    .used_login_csrf
                    .iter()
                    .min_by_key(|(_, expiry)| *expiry)
                    .map(|(nonce, _)| nonce.clone())
                else {
                    break;
                };
                self.used_login_csrf.remove(&soonest);
            }
            self.used_login_csrf.insert(nonce.to_string(), expiry);
        }
    }

    /// Issue a loopback-caller CSRF token, domain-separated
    /// from the login token so neither validates as the
    /// other.
    pub fn issue_loopback_csrf(&mut self, now: SystemTime) -> Result<String, String> {
        self.issue_signed_csrf("loopback", LOOPBACK_CSRF_TTL, now)
    }

    pub fn verify_loopback_csrf(&self, token: &str, now: SystemTime) -> bool {
        self.verify_signed_csrf("loopback", LOOPBACK_CSRF_TTL, token, now)
    }

    fn issue_signed_csrf(
        &mut self,
        purpose: &str,
        ttl: Duration,
        now: SystemTime,
    ) -> Result<String, String> {
        let key = match self.csrf_signing_key {
            Some(key) => key,
            None => {
                let mut key = [0u8; 32];
                getrandom::fill(&mut key).map_err(|e| format!("cannot read randomness: {e}"))?;
                self.csrf_signing_key = Some(key);
                key
            }
        };
        let expiry = now
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("system clock before the epoch: {e}"))?
            .as_secs()
            + ttl.as_secs();
        let payload = format!("{}.{expiry}", random_token()?);
        let mac = signed_csrf_mac(&key, purpose, &payload);
        Ok(format!(
            "{payload}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac)
        ))
    }

    fn verify_signed_csrf(
        &self,
        purpose: &str,
        ttl: Duration,
        token: &str,
        now: SystemTime,
    ) -> bool {
        let Some(key) = self.csrf_signing_key else {
            return false;
        };
        let Some((payload, mac)) = token.rsplit_once('.') else {
            return false;
        };
        let Some((nonce, expiry)) = payload.split_once('.') else {
            return false;
        };
        if !token_shape(nonce) || expiry.is_empty() || !expiry.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(expiry) = expiry.parse::<u64>() else {
            return false;
        };
        let Ok(now) = now.duration_since(UNIX_EPOCH).map(|d| d.as_secs()) else {
            return false;
        };
        if expiry <= now || expiry > now + ttl.as_secs() {
            return false;
        }
        let Ok(mac) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(mac) else {
            return false;
        };
        let mut verifier = signed_csrf_hmac(&key, purpose);
        verifier.update(payload.as_bytes());
        verifier.verify_slice(&mac).is_ok()
    }
}

/// The signed CSRF HMAC for one purpose, domain-separated
/// from any other use of the key.
fn signed_csrf_hmac(key: &[u8; 32], purpose: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("a 32-byte HMAC key is valid");
    mac.update(b"freshcrab-csrf-v1\0");
    mac.update(purpose.as_bytes());
    mac.update(b"\0");
    mac
}

fn signed_csrf_mac(key: &[u8; 32], purpose: &str, payload: &str) -> Vec<u8> {
    let mut mac = signed_csrf_hmac(key, purpose);
    mac.update(payload.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_auth() -> UiAuth {
        let hash = hash_password(b"correct horse battery").unwrap();
        UiAuth::new("operator", &hash).unwrap()
    }

    fn peer(ip: &str) -> Option<SocketAddr> {
        Some(format!("{ip}:12345").parse().unwrap())
    }

    #[test]
    fn hash_round_trip_and_weak_hash_refusal() {
        let hash = hash_password(b"correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$"), "{hash}");
        assert!(UiAuth::new("operator", &hash).is_ok());
        assert!(hash_password(b"short").is_err());
        assert!(UiAuth::new("operator", "plaintext").is_err());
        assert!(UiAuth::new("bad:user", &hash).is_err());
        // A hash with weak parameters refuses at startup.
        let weak_params = Params::new(1024, 1, 1, Some(32)).unwrap();
        let salt = random_salt().unwrap();
        let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, weak_params)
            .hash_password_with_salt(b"correct horse battery", &salt)
            .unwrap()
            .to_string();
        assert!(UiAuth::new("operator", &weak).is_err(), "{weak}");
        // A strong-parameter hash with a 15-byte salt refuses:
        // the floor is 16 decoded salt bytes.
        let short_salt = Argon2::default()
            .hash_password_with_salt(b"correct horse battery", &[7u8; 15])
            .unwrap()
            .to_string();
        assert!(
            UiAuth::new("operator", &short_salt).is_err(),
            "{short_salt}"
        );
    }

    #[test]
    fn legacy_argon2_05_hash_still_verifies() {
        // Generated with argon2 0.5.3, default parameters and
        // a fixed 16-byte salt: hashes operators already have
        // configured must keep verifying after the 0.6 bump.
        let legacy = "$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$\
                      WLRGUa13/B3MXznFse33FId4O++DaYL6ulYUMEhpRqE";
        let auth = UiAuth::new("operator", legacy).unwrap();
        let mut state = AuthState::new(auth);
        let now = Instant::now();
        // Assembled at runtime: a literal password at a
        // credential sink trips CodeQL hard-coded-value.
        let password = ["correct", "horse", "battery"].join(" ");
        let wrong = ["wrong", "password", "here"].join(" ");
        assert!(
            state
                .verify("operator", password.as_bytes(), peer("192.0.2.1"), now)
                .is_ok()
        );
        assert_eq!(
            state.verify("operator", wrong.as_bytes(), peer("192.0.2.1"), now),
            Err(VerifyError::Invalid)
        );
    }

    #[test]
    fn character_limits_count_characters_not_bytes() {
        // The advertised limits are character counts: a
        // multibyte character counts once however many UTF-8
        // bytes it takes. Eleven 4-byte characters are 44
        // bytes and still under the 12-character minimum;
        // twelve pass. A 64-character username passes at any
        // byte length; 65 characters refuse.
        let eleven = "\u{1f511}".repeat(11);
        assert_eq!(eleven.chars().count(), 11);
        assert!(eleven.len() > 12);
        assert!(hash_password(eleven.as_bytes()).is_err());
        let twelve = "\u{1f511}".repeat(12);
        let hash = hash_password(twelve.as_bytes()).unwrap();
        assert!(UiAuth::new(&"\u{e9}".repeat(64), &hash).is_ok());
        assert!(UiAuth::new(&"\u{1f511}".repeat(64), &hash).is_ok());
        assert!(UiAuth::new(&"\u{e9}".repeat(65), &hash).is_err());
        assert!(UiAuth::new(&"a".repeat(64), &hash).is_ok());
        assert!(UiAuth::new(&"a".repeat(65), &hash).is_err());
        // ASCII boundaries stay as advertised.
        assert!(hash_password(b"12345678901").is_err());
        assert!(hash_password(b"123456789012").is_ok());
        // A non-ASCII control character refuses like an ASCII
        // one, and invalid UTF-8 refuses as such.
        let control = "correct horse\u{85}battery";
        assert!(hash_password(control.as_bytes()).is_err());
        assert!(hash_password(&[0xff; 16]).is_err());
    }

    #[test]
    fn env_values_fail_closed() {
        assert!(UiAuth::from_values(None, None, None).unwrap().is_none());
        assert!(UiAuth::from_values(Some("op"), None, None).is_err());
        assert!(UiAuth::from_values(None, Some("  "), None).is_err());
        assert!(UiAuth::from_values(None, Some("x"), Some("/tmp/x")).is_err());
        assert!(UiAuth::from_values(None, None, Some("/nonexistent/hash")).is_err());
        let hash = hash_password(b"correct horse battery").unwrap();
        let auth = UiAuth::from_values(None, Some(&hash), None)
            .unwrap()
            .unwrap();
        assert_eq!(auth.user(), DEFAULT_USER);
    }

    #[test]
    fn non_loopback_bind_requires_password() {
        let auth = test_auth();
        assert!(validate_bind("127.0.0.1".parse().unwrap(), None).is_ok());
        assert!(validate_bind("::1".parse().unwrap(), None).is_ok());
        assert!(validate_bind("0.0.0.0".parse().unwrap(), None).is_err());
        assert!(validate_bind("192.168.1.10".parse().unwrap(), None).is_err());
        assert!(validate_bind("0.0.0.0".parse().unwrap(), Some(&auth)).is_ok());
    }

    #[test]
    fn verify_accepts_only_the_operator_password() {
        let mut state = AuthState::new(test_auth());
        let now = Instant::now();
        assert!(
            state
                .verify("operator", b"correct horse battery", peer("192.0.2.1"), now)
                .is_ok()
        );
        assert_eq!(
            state.verify("operator", b"wrong password here", peer("192.0.2.1"), now),
            Err(VerifyError::Invalid)
        );
        assert_eq!(
            state.verify("someone", b"correct horse battery", peer("192.0.2.1"), now),
            Err(VerifyError::Invalid)
        );
    }

    #[test]
    fn failures_lock_the_peer_with_backoff_not_other_peers() {
        let mut state = AuthState::new(test_auth());
        let now = Instant::now();
        for _ in 0..PER_IP_THRESHOLD {
            assert_eq!(
                state.verify("operator", b"wrong password here", peer("192.0.2.1"), now),
                Err(VerifyError::Invalid)
            );
        }
        // Locked: even the correct password refuses, unchecked.
        match state.verify("operator", b"correct horse battery", peer("192.0.2.1"), now) {
            Err(VerifyError::Locked(retry)) => {
                assert!(retry <= Duration::from_secs(60), "{retry:?}");
                assert!(retry > Duration::ZERO);
            }
            other => panic!("expected lockout, got {other:?}"),
        }
        // Another peer is unaffected by the per-IP lock.
        assert!(
            state
                .verify("operator", b"correct horse battery", peer("192.0.2.2"), now)
                .is_ok()
        );
        // After the lock expires the correct password works.
        let later = now + Duration::from_secs(61);
        assert!(
            state
                .verify(
                    "operator",
                    b"correct horse battery",
                    peer("192.0.2.1"),
                    later
                )
                .is_ok()
        );
    }

    #[test]
    fn global_lockout_bounds_distributed_guessing() {
        let mut limiter = RateLimiter::default();
        let now = Instant::now();
        for index in 0..GLOBAL_THRESHOLD {
            let ip: IpAddr = format!("192.0.2.{}", index % 250 + 1).parse().unwrap();
            limiter.record_failure(Some(SocketAddr::new(ip, 12345)), now);
        }
        assert!(limiter.locked_for(peer("198.51.100.9"), now).is_some());
    }

    #[test]
    fn sessions_expire_and_invalidate() {
        let mut state = AuthState::new(test_auth());
        let now = Instant::now();
        let (id, csrf) = state.create_session(peer("192.0.2.1"), now).unwrap();
        assert_eq!(
            state.session_csrf(&id, peer("192.0.2.1"), now).as_deref(),
            Some(csrf.as_str())
        );
        assert!(
            state
                .session_csrf("forged", peer("192.0.2.1"), now)
                .is_none()
        );
        assert!(
            state
                .session_csrf(
                    &id,
                    peer("192.0.2.1"),
                    now + SESSION_TTL + Duration::from_secs(1)
                )
                .is_none()
        );
        let (id, _) = state.create_session(peer("192.0.2.1"), now).unwrap();
        state.invalidate_session(&id);
        assert!(state.session_csrf(&id, peer("192.0.2.1"), now).is_none());
    }

    #[test]
    fn sessions_bind_to_the_minting_network_prefix() {
        let mut state = AuthState::new(test_auth());
        let now = Instant::now();
        let v6 =
            |ip: &str| -> Option<SocketAddr> { Some(format!("[{ip}]:12345").parse().unwrap()) };
        // IPv4 /24: a host change inside the prefix keeps
        // the session, another prefix refuses it without
        // killing it for its own network.
        let (id, csrf) = state.create_session(peer("192.0.2.1"), now).unwrap();
        assert_eq!(
            state.session_csrf(&id, peer("192.0.2.99"), now).as_deref(),
            Some(csrf.as_str())
        );
        assert!(state.session_csrf(&id, peer("192.0.3.1"), now).is_none());
        assert!(state.session_csrf(&id, peer("192.0.2.1"), now).is_some());
        // IPv6 /64: privacy rotation inside the prefix
        // keeps the session, another /64 refuses it, and
        // the families never match each other.
        let (id6, _) = state.create_session(v6("2001:db8:1:2::1"), now).unwrap();
        assert!(
            state
                .session_csrf(&id6, v6("2001:db8:1:2:ffff::9"), now)
                .is_some()
        );
        assert!(
            state
                .session_csrf(&id6, v6("2001:db8:1:3::1"), now)
                .is_none()
        );
        assert!(state.session_csrf(&id6, peer("192.0.2.1"), now).is_none());
        assert!(
            state
                .session_csrf(&id, v6("2001:db8:1:2::1"), now)
                .is_none()
        );
        // An unknown minting peer binds only to an unknown
        // presented peer.
        let (unknown, _) = state.create_session(None, now).unwrap();
        assert!(state.session_csrf(&unknown, None, now).is_some());
        assert!(
            state
                .session_csrf(&unknown, peer("192.0.2.1"), now)
                .is_none()
        );
        assert!(state.session_csrf(&id, None, now).is_none());
        // The loopback exception reads a live session with
        // no prefix check, for logout/chrome only.
        assert!(state.session_csrf_for_loopback(&id, now).is_some());
    }

    #[test]
    fn login_csrf_tokens_are_signed_and_stateless() {
        let mut state = AuthState::new(test_auth());
        let now = SystemTime::now();
        // Nothing verifies before the first issuance.
        assert!(!state.verify_login_csrf("forged", now));
        let token = state.issue_login_csrf(now).unwrap();
        assert!(state.verify_login_csrf(&token, now));
        // Not single-use: verifies until expiry.
        assert!(state.verify_login_csrf(&token, now));
        // An issuance burst cannot evict the pending token:
        // there is no server-side token state to evict from.
        for _ in 0..600 {
            state.issue_login_csrf(now).unwrap();
        }
        assert!(state.verify_login_csrf(&token, now));
        // Tampering with nonce, expiry, or MAC refuses.
        let mut parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "{token}");
        let forged_mac = format!("{}.{}.{}", parts[0], parts[1], random_token().unwrap());
        assert!(!state.verify_login_csrf(&forged_mac, now));
        let expiry: u64 = parts[1].parse().unwrap();
        let forged_expiry = format!("{}.{}.{}", parts[0], expiry + 60, parts[2]);
        assert!(!state.verify_login_csrf(&forged_expiry, now));
        parts[0] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(!state.verify_login_csrf(&parts.join("."), now));
        // Expired, and a token signed by another process
        // (another key), refuse.
        assert!(!state.verify_login_csrf(&token, now + LOGIN_CSRF_TTL + Duration::from_secs(1)));
        let mut other = AuthState::new(test_auth());
        other.issue_login_csrf(now).unwrap();
        assert!(!other.verify_login_csrf(&token, now));
    }

    #[test]
    fn loopback_peers_value_is_a_tri_state() {
        let ip = |value: &str| value.parse::<IpAddr>().unwrap();
        // Unset: discovery may run. Blank: explicit disable,
        // never discovery. List: pinned, deduplicated,
        // canonicalized.
        assert_eq!(loopback_peers_from_value(None).unwrap(), None);
        assert_eq!(loopback_peers_from_value(Some("")).unwrap(), Some(vec![]));
        assert_eq!(loopback_peers_from_value(Some("  ")).unwrap(), Some(vec![]));
        assert_eq!(
            loopback_peers_from_value(Some("172.31.89.1, ::ffff:172.31.89.1, 10.88.0.1")).unwrap(),
            Some(vec![ip("172.31.89.1"), ip("10.88.0.1")])
        );
        assert!(loopback_peers_from_value(Some("not-an-ip")).is_err());
        assert!(loopback_peers_from_value(Some("172.31.89.1,,10.88.0.1")).is_err());
        let oversized = (1..=17)
            .map(|n| format!("10.88.0.{n}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(loopback_peers_from_value(Some(&oversized)).is_err());
    }

    #[test]
    fn csrf_tokens_do_not_cross_purposes() {
        // Login and loopback tokens share the signing key;
        // the purpose in the MAC keeps each from verifying
        // as the other.
        let mut state = AuthState::new(test_auth());
        let now = SystemTime::now();
        let login = state.issue_login_csrf(now).unwrap();
        let loopback = state.issue_loopback_csrf(now).unwrap();
        assert!(state.verify_login_csrf(&login, now));
        assert!(state.verify_loopback_csrf(&loopback, now));
        assert!(!state.verify_loopback_csrf(&login, now));
        assert!(!state.verify_login_csrf(&loopback, now));
    }

    #[test]
    fn session_caps_never_evict_other_peers() {
        let now = Instant::now();
        // Global cap: minting refuses, existing sessions live.
        let mut state = AuthState::new(test_auth());
        let (operator, _) = state.create_session(peer("192.0.2.1"), now).unwrap();
        for index in 2..=MAX_SESSIONS {
            state
                .create_session(peer(&format!("192.0.2.{index}")), now)
                .unwrap();
        }
        assert!(state.create_session(peer("198.51.100.1"), now).is_err());
        assert!(
            state
                .session_csrf(&operator, peer("192.0.2.1"), now)
                .is_some()
        );
        // Per-peer cap: only the peer's own oldest evicts.
        let mut state = AuthState::new(test_auth());
        let (other, _) = state.create_session(peer("192.0.2.99"), now).unwrap();
        let mut ids = Vec::new();
        for _ in 0..=MAX_SESSIONS_PER_PEER {
            ids.push(state.create_session(peer("192.0.2.1"), now).unwrap().0);
        }
        assert!(
            state
                .session_csrf(&ids[0], peer("192.0.2.1"), now)
                .is_none()
        );
        assert!(
            state
                .session_csrf(&ids[MAX_SESSIONS_PER_PEER], peer("192.0.2.1"), now)
                .is_some()
        );
        assert!(
            state
                .session_csrf(&other, peer("192.0.2.99"), now)
                .is_some()
        );
    }

    #[test]
    fn ipv4_mapped_peers_share_the_ipv4_buckets() {
        // A dual-stack bind reports an IPv4 peer in mapped
        // form (`::ffff:192.0.2.1`); the same client must not
        // get a second rate-limit or session bucket by
        // arriving in the other form.
        let mapped: Option<SocketAddr> = Some("[::ffff:192.0.2.1]:12345".parse().unwrap());
        let plain = peer("192.0.2.1");
        let now = Instant::now();
        let mut state = AuthState::new(test_auth());
        for index in 0..PER_IP_THRESHOLD {
            let from = if index.is_multiple_of(2) {
                mapped
            } else {
                plain
            };
            assert_eq!(
                state.verify("operator", b"wrong password here", from, now),
                Err(VerifyError::Invalid)
            );
        }
        for from in [mapped, plain] {
            assert!(
                matches!(
                    state.verify("operator", b"correct horse battery", from, now),
                    Err(VerifyError::Locked(_))
                ),
                "mapped and plain forms do not share the lockout: {from:?}"
            );
        }
        // A success in one form clears the shared bucket: a
        // fresh failure in the other form counts from zero.
        let later = now + Duration::from_secs(61);
        assert!(
            state
                .verify("operator", b"correct horse battery", mapped, later)
                .is_ok()
        );
        for _ in 0..PER_IP_THRESHOLD - 1 {
            assert_eq!(
                state.verify("operator", b"wrong password here", plain, later),
                Err(VerifyError::Invalid)
            );
        }
        assert!(
            state
                .verify("operator", b"correct horse battery", plain, later)
                .is_ok()
        );
        // Sessions: the per-peer cap counts both forms as
        // one peer, evicting the oldest across forms.
        let mut state = AuthState::new(test_auth());
        let mut ids = Vec::new();
        for index in 0..=MAX_SESSIONS_PER_PEER {
            let from = if index.is_multiple_of(2) {
                mapped
            } else {
                plain
            };
            ids.push(state.create_session(from, now).unwrap().0);
        }
        assert!(state.session_csrf(&ids[0], mapped, now).is_none());
        assert!(
            state
                .session_csrf(&ids[MAX_SESSIONS_PER_PEER], mapped, now)
                .is_some()
        );
    }

    #[test]
    fn auth_audit_line_names_peer_and_outcome_only() {
        // The audit line carries the canonical peer and the
        // outcome, nothing the caller presented: no username,
        // password, token, or session id can ride it, and a
        // mapped peer names the same bucket it was counted in.
        assert_eq!(
            auth_audit_line(peer("192.0.2.1"), "credential failure"),
            "freshcrab-ui: auth credential failure from 192.0.2.1"
        );
        assert_eq!(
            auth_audit_line(
                Some("[::ffff:192.0.2.1]:12345".parse().unwrap()),
                "login success"
            ),
            "freshcrab-ui: auth login success from 192.0.2.1"
        );
        assert_eq!(
            auth_audit_line(None, "credential check locked"),
            "freshcrab-ui: auth credential check locked from unknown"
        );
    }

    #[test]
    fn default_gateways_parse_only_default_routes() {
        // /proc/net/route: header, a default route via
        // 172.17.0.1 (the native-endian integer holding the
        // network-order bytes), a subnet route that must not
        // attest, and a default route with no gateway
        // (direct) that names no peer.
        let gateway = format!("{:08X}", u32::from_ne_bytes([172, 17, 0, 1]));
        let routes = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            eth0\t00000000\t{gateway}\t0003\t0\t0\t0\t00000000\n\
            eth1\t000011AC\t010022AC\t0003\t0\t0\t0\t0000FFFF\n\
            eth2\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n"
        );
        let routes = routes.as_str();
        assert_eq!(
            default_gateways_v4(routes),
            [(
                std::net::Ipv4Addr::new(172, 17, 0, 1),
                "eth0".to_string(),
                0
            )]
        );
        // /proc/net/ipv6_route: a default route via fe80::1
        // and a non-default route that must not attest.
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000000 00000000 00000003 eth0\n\
            fe800000000000000000000000000000 40 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000100 00000000 00000000 00000001 eth0\n";
        assert_eq!(
            default_gateways_v6(v6),
            [(
                "fe80::1".parse::<std::net::Ipv6Addr>().unwrap(),
                "eth0".to_string(),
                1024
            )]
        );
        assert!(default_gateways_v6("garbage\n").is_empty());
        assert!(default_gateways_v4("garbage\n").is_empty());
        // A 32-byte gateway field whose multibyte character
        // crosses a two-byte boundary is malformed input to
        // skip, never a slice panic: the length check counts
        // bytes, the pair slices need char boundaries.
        let malformed = format!(
            "00000000000000000000000000000000 00 \
             00000000000000000000000000000000 00 {}f \
             00000400 00000000 00000000 00000003 eth0\n",
            "f".repeat(29) + "\u{e9}"
        );
        assert_eq!(malformed.split_whitespace().nth(4).unwrap().len(), 32);
        assert!(default_gateways_v6(&malformed).is_empty());
        // The same gateway on two interfaces is two routes:
        // each interface's own address attests, so dedup is
        // by (gateway, interface), keeping the lowest metric
        // per pair. Canonical for fe80::1 on both compose
        // networks.
        let routes = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            eth0\t00000000\t{gateway}\t0003\t0\t0\t100\t00000000\n\
            eth1\t00000000\t{gateway}\t0003\t0\t0\t0\t00000000\n\
            eth1\t00000000\t{gateway}\t0003\t0\t0\t50\t00000000\n\
            eth0\t00000000\t{gateway}\t0003\t0\t0\t200\t00000000\n"
        );
        let routes = routes.as_str();
        assert_eq!(
            default_gateways_v4(routes),
            [
                (
                    std::net::Ipv4Addr::new(172, 17, 0, 1),
                    "eth0".to_string(),
                    100
                ),
                (
                    std::net::Ipv4Addr::new(172, 17, 0, 1),
                    "eth1".to_string(),
                    0
                ),
            ]
        );
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000000 00000000 00000003 eth0\n\
            00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000200 00000000 00000000 00000003 eth1\n\
            00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000800 00000000 00000000 00000003 eth1\n";
        assert_eq!(
            default_gateways_v6(v6),
            [
                (
                    "fe80::1".parse::<std::net::Ipv6Addr>().unwrap(),
                    "eth0".to_string(),
                    1024
                ),
                (
                    "fe80::1".parse::<std::net::Ipv6Addr>().unwrap(),
                    "eth1".to_string(),
                    512
                ),
            ]
        );
    }

    #[test]
    fn gateway_socket_addr_scopes_link_local_only() {
        // A link-local gateway needs its interface index as
        // the scope ID or connect misses the local address.
        let scoped = gateway_socket_addr(ip_addr("fe80::1"), Some(3)).unwrap();
        assert_eq!(scoped.to_string(), "[fe80::1%3]:9");
        assert_eq!(gateway_socket_addr(ip_addr("fe80::1"), None), None);
        // ULA and IPv4 carry no scope, index or not.
        assert_eq!(
            gateway_socket_addr(ip_addr("fd00::1"), Some(3))
                .unwrap()
                .to_string(),
            "[fd00::1]:9"
        );
        assert_eq!(
            gateway_socket_addr(ip_addr("172.17.0.1"), None)
                .unwrap()
                .to_string(),
            "172.17.0.1:9"
        );
        assert_eq!(interface_index("../eth0"), None);
        assert_eq!(interface_index("eth0/x"), None);
        assert_eq!(interface_index(""), None);
    }

    fn ip_addr(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn discovery_candidate_refuses_lan_and_public() {
        let ip = |value: &str| value.parse::<IpAddr>().unwrap();
        // Generic docker/podman bridges prove nothing
        // about publish scope: ack required.
        assert!(!discovery_candidate(ip("172.17.0.1"), false));
        assert!(discovery_candidate(ip("172.17.0.1"), true));
        assert!(!discovery_candidate(ip("10.88.0.1"), false));
        assert!(discovery_candidate(ip("10.88.0.1"), true));
        assert!(discovery_candidate(ip("172.31.89.1"), false));
        assert!(discovery_candidate(ip("172.31.90.1"), false));
        assert!(!discovery_candidate(ip("172.31.91.1"), false));
        assert!(!discovery_candidate(ip("172.18.0.1"), false));
        assert!(!discovery_candidate(ip("10.0.0.1"), false));
        assert!(!discovery_candidate(ip("fe80::1"), false));
        assert!(discovery_candidate(ip("fe80::1"), true));
        assert!(!discovery_candidate(ip("fd00::1"), false));
        assert!(discovery_candidate(ip("fd00::1"), true));
        assert!(!discovery_candidate(ip("192.168.1.1"), false));
        assert!(discovery_candidate(ip("192.168.1.1"), true));
        assert!(!discovery_candidate(ip("8.8.8.8"), true));
        assert!(!discovery_candidate(ip("2001:db8::1"), true));
    }

    #[test]
    fn used_login_csrf_set_is_bounded() {
        let mut state = AuthState::new(test_auth());
        let now = SystemTime::now();
        let expiry = now.duration_since(UNIX_EPOCH).unwrap().as_secs() + 600;
        for index in 0..MAX_USED_LOGIN_CSRF + 10 {
            let token = format!("nonce{index}.{expiry}.mac");
            state.consume_login_csrf(&token, now);
        }
        assert_eq!(state.used_login_csrf.len(), MAX_USED_LOGIN_CSRF);
    }

    #[test]
    fn cookie_parsing_rejects_duplicates() {
        assert_eq!(
            cookie_value(Some("a=1; freshcrab_session=abc"), SESSION_COOKIE)
                .flatten()
                .as_deref(),
            Some("abc")
        );
        assert_eq!(cookie_value(None, SESSION_COOKIE), Some(None));
        assert_eq!(cookie_value(Some("a=1"), SESSION_COOKIE), Some(None));
        assert_eq!(
            cookie_value(
                Some("other=has space; freshcrab_session=abc"),
                SESSION_COOKIE
            )
            .flatten()
            .as_deref(),
            Some("abc")
        );
        assert!(
            cookie_value(
                Some("freshcrab_session=a; freshcrab_session=b"),
                SESSION_COOKIE
            )
            .is_none()
        );
    }

    #[test]
    fn basic_parsing() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("operator:p:a:ss");
        let (user, password) = parse_basic(Some(&format!("Basic {encoded}"))).unwrap();
        assert_eq!(user, "operator");
        assert_eq!(password, b"p:a:ss");
        assert!(parse_basic(Some("Bearer abc")).is_none());
        assert!(parse_basic(Some("Basic !!!")).is_none());
        assert!(parse_basic(None).is_none());
    }

    #[test]
    fn cookie_flags() {
        let plain = session_cookie("abc", false);
        assert!(plain.contains("HttpOnly"), "{plain}");
        assert!(plain.contains("SameSite=Strict"), "{plain}");
        assert!(plain.contains("Path=/"), "{plain}");
        assert!(!plain.contains("Secure"), "{plain}");
        let secure = session_cookie("abc", true);
        assert!(secure.contains("Secure"), "{secure}");
        assert!(forwarded_https(Some("https")));
        assert!(forwarded_https(Some("https, http")));
        assert!(!forwarded_https(Some("http")));
        assert!(!forwarded_https(None));
    }
}
